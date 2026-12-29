//! Read GitHub objects by immutable ID. A tree is inspected before any blob is
//! fetched. Symlinks, executables, submodules and unknown media are rejected.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use funfleet_core::source::{PinnedRepository, TreeBudget, relative_name};

const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

fn safe_file(path: &str) -> bool {
    relative_name(path) && matches!(path.rsplit_once('.'), Some((_, "md" | "txt" | "json")))
}

async fn object(client: &reqwest::Client, url: String, test_port: Option<u16>) -> Res<Value> {
    // Only a debug Hub whose own origin is loopback can enter fixture mode.
    // The client still constructs all paths from a validated public Git pin.
    let url = if let Some(port) = test_port {
        let path = url.strip_prefix("https://api.github.com/").ok_or(BAD)?;
        format!("http://127.0.0.1:{port}/{path}")
    } else {
        url
    };
    let mut response = client.get(url).send().await.map_err(|_| UNAVAILABLE)?;
    if !response.status().is_success() {
        return Err(UNAVAILABLE);
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| UNAVAILABLE)? {
        if data.len() + chunk.len() > 768 * 1024 {
            return Err(BAD);
        }
        data.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&data).map_err(|_| BAD)
}

fn sha(item: &Value) -> Res<&str> {
    item["sha"].as_str().ok_or(BAD)
}

fn tree<'a>(body: &'a Value, expected: &str) -> Res<&'a Vec<Value>> {
    if body["truncated"] != false || sha(body)? != expected {
        return Err(BAD);
    }
    body["tree"].as_array().ok_or(BAD)
}

async fn fetch(
    pin: &PinnedRepository,
    path: &str,
    commit: &str,
    testing: bool,
) -> Res<(String, Value)> {
    let test_port = if testing {
        if !cfg!(debug_assertions) {
            return Err(UNAVAILABLE);
        }
        Some(
            std::env::var("FUNFLEET_TEAM_GIT_TEST_PORT")
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|p| *p > 0)
                .ok_or(UNAVAILABLE)?,
        )
    } else {
        None
    };
    let client = reqwest::Client::builder()
        .no_proxy()
        .https_only(test_port.is_none())
        .user_agent("FunFleet-skill-preview")
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|_| INTERNAL)?;
    let point = object(&client, pin.commit_url(), test_port).await?;
    if !sha(&point)?.eq_ignore_ascii_case(commit) {
        return Err(BAD);
    }
    let mut subtree = sha(&point["tree"])?.to_owned();
    let base = path.strip_suffix("/SKILL.md").unwrap_or(path);
    if !matches!(base, "" | "SKILL.md") {
        if !relative_name(base) {
            return Err(BAD);
        }
        for directory in base.split('/') {
            let level = object(&client, pin.tree_url(&subtree).ok_or(BAD)?, test_port).await?;
            let entry = tree(&level, &subtree)?
                .iter()
                .find(|obj| obj["path"] == directory)
                .ok_or(HIDDEN)?;
            if entry["type"] != "tree" || entry["mode"] != "040000" {
                return Err(BAD);
            }
            subtree = sha(entry)?.to_owned();
        }
    }
    let root = object(
        &client,
        format!("{}?recursive=1", pin.tree_url(&subtree).ok_or(BAD)?),
        test_port,
    )
    .await?;
    let entries = tree(&root, &subtree)?;
    if entries.len() > 32 {
        return Err(BAD);
    }
    let mut budget = TreeBudget::new(16, 196_608);
    let mut blobs = Vec::new();
    for item in entries {
        let path = item["path"].as_str().ok_or(BAD)?;
        if item["type"] == "tree" && item["mode"] == "040000" && relative_name(path) {
            continue;
        }
        let size = item["size"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(BAD)?;
        if item["type"] != "blob"
            || !safe_file(path)
            || !budget.reserve(path, item["mode"].as_str().ok_or(BAD)?, size)
        {
            return Err(BAD);
        }
        blobs.push((path, size, sha(item)?));
    }
    let mut files = Vec::new();
    let mut content = None;
    for (path, size, hash) in blobs {
        let blob = object(&client, pin.blob_url(hash).ok_or(BAD)?, test_port).await?;
        if sha(&blob)? != hash || blob["encoding"] != "base64" {
            return Err(BAD);
        }
        let clean = blob["content"]
            .as_str()
            .ok_or(BAD)?
            .replace(['\n', '\r'], "");
        let bytes = STANDARD.decode(clean).map_err(|_| BAD)?;
        if bytes.len() != size {
            return Err(BAD);
        }
        let text = String::from_utf8(bytes).map_err(|_| BAD)?;
        if path == "SKILL.md" {
            content = Some(text)
        } else {
            files.push(json!({"path":path,"content":text}))
        }
    }
    Ok((content.ok_or(BAD)?, json!(files)))
}

pub(super) async fn prepare(body: &mut Value, testing: bool) -> Res<()> {
    if body["source"] != "git" {
        return Ok(());
    }
    if body.get("content").is_some() || body.get("files").is_some() {
        return Err(BAD);
    }
    let repo = body["repository"].as_str().ok_or(BAD)?;
    let commit = body["commit"].as_str().ok_or(BAD)?;
    let pin = PinnedRepository::github(repo, commit).ok_or(BAD)?;
    let path = match body.get("path") {
        None => "SKILL.md",
        Some(v) => v.as_str().ok_or(BAD)?,
    };
    if !path.is_empty() && !relative_name(path) {
        return Err(BAD);
    }
    let (content, files) =
        tokio::time::timeout(Duration::from_secs(20), fetch(&pin, path, commit, testing))
            .await
            .map_err(|_| UNAVAILABLE)??;
    body["path"] = json!(path);
    body["content"] = json!(content);
    body["files"] = files;
    Ok(())
}

fn check_markdown(content: &str) -> Res<Option<&str>> {
    if content.trim().is_empty() || content.len() > 96 * 1024 || content.contains('\0') {
        return Err(BAD);
    }
    let mut engine = None;
    let mut lines = content
        .trim_start_matches('\u{feff}')
        .lines()
        .skip_while(|line| line.trim().is_empty());
    if lines.next().map(str::trim) == Some("---") {
        let mut closed = false;
        for line in lines {
            if line.trim() == "---" {
                closed = true;
                break;
            }
            if let Some((k, v)) = line.trim().split_once(':') {
                match k
                    .trim()
                    .trim_matches(['\'', '"'])
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "requires" | "requirements" | "dependencies" | "tools" | "allowed-tools"
                    | "mcp" | "scripts"
                        if v.trim() != "[]" =>
                    {
                        return Err(BAD);
                    }
                    "engine" => {
                        if engine.is_some() || !matches!(v.trim(), "codex" | "chat") {
                            return Err(BAD);
                        }
                        engine = Some(v.trim());
                    }
                    _ => {}
                }
            }
        }
        if !closed {
            return Err(BAD);
        }
    }
    // Markdown remains inert text. Refuse linked objects that could load an
    // external resource or resolve outside the supplied directory.
    for link in content.split("](").skip(1) {
        let target = link.split(')').next().unwrap_or_default().trim();
        if !target.starts_with('#') && !relative_name(target.split('#').next().unwrap_or_default())
        {
            return Err(BAD);
        }
    }
    let lowercase = content.to_ascii_lowercase();
    if [
        "<script",
        "<iframe",
        "<img",
        "javascript:",
        "file://",
        "data:text/html",
    ]
    .iter()
    .any(|pattern| lowercase.contains(pattern))
    {
        return Err(BAD);
    }
    Ok(engine)
}

// The header in the reviewed document is authoritative, including versions
// imported before required_engine was exposed in catalog responses.
pub(super) fn check_engine(skill: &Value, agent: &Value) -> Res<()> {
    let unavailable = StatusCode::UNPROCESSABLE_ENTITY;
    let required =
        check_markdown(skill["content"].as_str().ok_or(unavailable)?).map_err(|_| unavailable)?;
    if required.is_some() && required != agent["engine"].as_str() {
        return Err(unavailable);
    }
    Ok(())
}

fn content_digest(body: &Value) -> Res<Value> {
    let values = serde_json::to_vec(&(&body["content"], &body["files"])).map_err(|_| INTERNAL)?;
    Ok(json!(
        ring::digest::digest(&ring::digest::SHA256, &values)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}

// Resolve only direct, inline Markdown links in the reviewed SKILL.md. No
// filesystem, Git or network access occurs here. A referenced file is data,
// never another entry point into the bundle.
pub(super) fn references(body: &Value) -> Res<Vec<&Value>> {
    if body["digest"] != content_digest(body)? {
        return Err(BAD);
    }
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut fence: Option<&str> = None;
    let mut comment = false;
    for line in body["content"].as_str().ok_or(BAD)?.lines() {
        let trimmed = line.trim_start();
        if let Some(end) = fence {
            if trimmed.starts_with(end) {
                fence = None;
            }
            continue;
        }
        if comment || trimmed.contains("<!--") {
            comment = !trimmed.contains("-->");
            continue;
        }
        if let Some(marker) = ["```", "~~~"].into_iter().find(|m| trimmed.starts_with(m)) {
            fence = Some(marker);
            continue;
        }
        if line.starts_with("    ") || line.starts_with('\t') {
            continue;
        }
        let mut inline_code = false;
        let mut rest = trimmed;
        while let Some((label, tail)) = rest.split_once("](") {
            let (raw, next) = tail.split_once(')').ok_or(BAD)?;
            rest = next;
            inline_code ^= label.matches('`').count() % 2 == 1;
            let Some((before, title)) = label.rsplit_once('[') else {
                continue;
            };
            if inline_code || before.ends_with(['!', '\\']) || title.contains(']') {
                continue;
            }
            let path = raw.trim().split('#').next().ok_or(BAD)?;
            if path.is_empty() || path == "SKILL.md" || !seen.insert(path) {
                continue;
            }
            if !safe_file(path) {
                return Err(BAD);
            }
            let file = body["files"]
                .as_array()
                .ok_or(BAD)?
                .iter()
                .find(|item| item["path"] == path)
                .ok_or(BAD)?;
            if file.as_object().is_none_or(|obj| obj.len() != 2) || !file["content"].is_string() {
                return Err(BAD);
            }
            found.push(file);
        }
    }
    Ok(found)
}

pub(super) fn validate(body: &mut Value) -> Res<()> {
    if ["source", "path"]
        .iter()
        .any(|field| body.get(*field).is_some_and(|v| !v.is_string()))
    {
        return Err(BAD);
    }
    let source = body["source"].as_str().unwrap_or("manual").to_owned();
    let path = body["path"].as_str().unwrap_or("SKILL.md");
    if !relative_name(path) && !(source == "git" && path.is_empty()) {
        return Err(BAD);
    }
    if source == "git" {
        PinnedRepository::github(
            body["repository"].as_str().ok_or(BAD)?,
            body["commit"].as_str().ok_or(BAD)?,
        )
        .ok_or(BAD)?;
    } else if !matches!(source.as_str(), "manual" | "local")
        || !body["repository"].is_null()
        || !body["commit"].is_null()
        || path.rsplit('/').next() != Some("SKILL.md")
    {
        return Err(BAD);
    }
    let content = body["content"].as_str().ok_or(BAD)?;
    let required = json!(check_markdown(content)?);
    let mut budget = TreeBudget::new(16, 196_608);
    if !budget.reserve("SKILL.md", "100644", content.len()) {
        return Err(BAD);
    }
    if let Some(files) = body.get("files") {
        for file in files.as_array().ok_or(BAD)? {
            if file.as_object().is_none_or(|object| object.len() != 2) {
                return Err(BAD);
            }
            let path = file["path"].as_str().ok_or(BAD)?;
            let text = file["content"].as_str().ok_or(BAD)?;
            if !safe_file(path)
                || !budget.reserve(path, "100644", text.len())
                || text.contains('\0')
            {
                return Err(BAD);
            }
            if path.ends_with(".md") {
                check_markdown(text)?;
            }
        }
    }
    if let Some(dependencies) = body.get("dependencies") {
        if dependencies.as_array().is_none_or(|v| !v.is_empty()) {
            return Err(BAD);
        }
    }
    body["required_engine"] = required;
    body["digest"] = content_digest(body)?;
    body["source"] = json!(source);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_is_pinned_by_the_reviewed_header() {
        let mut skill = json!({"content":"Unrestricted"});
        validate(&mut skill).unwrap();
        assert!(skill["required_engine"].is_null());
        let chat = json!({"engine":"chat"});
        let codex = json!({"engine":"codex"});
        assert!(check_engine(&skill, &chat).is_ok());
        assert!(check_engine(&skill, &codex).is_ok());
        for (engine, allowed, blocked) in [("codex", &codex, &chat), ("chat", &chat, &codex)] {
            skill["content"] = json!(format!("\u{feff}---\nengine: {engine}\n---\nScoped"));
            validate(&mut skill).unwrap();
            assert_eq!(skill["required_engine"], engine);
            skill.as_object_mut().unwrap().remove("required_engine");
            assert!(check_engine(&skill, allowed).is_ok());
            assert_eq!(
                check_engine(&skill, blocked),
                Err(StatusCode::UNPROCESSABLE_ENTITY)
            );
        }
    }

    #[test]
    fn accepts_bounded_inert_documents_and_hashes_references() {
        let mut body = json!({
            "source":"local", "path":"review/SKILL.md",
            "content":"---\nengine: codex\nallowed-tools: []\n---\n[指南](refs/指南.md#limits)",
            "files":[{"path":"refs/指南.md","content":"one"}]
        });
        validate(&mut body).unwrap();
        let original = body["digest"].clone();
        validate(&mut body).unwrap();
        assert_eq!(original, body["digest"]);
        body["files"][0]["content"] = json!("two");
        validate(&mut body).unwrap();
        assert_ne!(original, body["digest"]);
        for path in ["md", "/a.txt", "../a.md", "A.sh", "a.md.exe", "skill.md"] {
            body["files"][0]["path"] = json!(path);
            assert_eq!(validate(&mut body), Err(BAD), "{path}");
        }
    }

    #[test]
    fn only_direct_reviewed_text_is_attached_once() {
        let mut body = json!({
            "content":concat!(
                "[Guide](refs/a.md) [Again](refs/a.md#one) [Data](refs/b.json) [Here](#top)\n",
                "`[Example](example.txt)`\n~~~text\n[Fenced](fenced.md)\n~~~\n",
                "<!-- [Comment](comment.md) -->\n\\[Escaped](escaped.md)"
            ),
            "files":[
                {"path":"refs/a.md","content":"[Nested](extra.md)"},
                {"path":"refs/b.json","content":"{}"},
                {"path":"extra.md","content":"unused"}
            ]
        });
        validate(&mut body).unwrap();
        let files = references(&body).unwrap();
        assert_eq!(files, [&body["files"][0], &body["files"][1]]);
        body["files"][0]["content"] = json!("changed");
        assert_eq!(references(&body), Err(BAD));
        for text in ["[Absent](other.md)", "[Not text](entry.sh)"] {
            body["content"] = json!(text);
            validate(&mut body).unwrap();
            assert_eq!(references(&body), Err(BAD));
        }
    }

    #[test]
    fn rejects_truncation_unsupported_dependencies_and_unsafe_links() {
        assert!(tree(&json!({"sha":"x","truncated":true,"tree":[]}), "x").is_err());
        assert!(tree(&json!({"sha":"x","tree":[]}), "x").is_err());
        assert!(tree(&json!({"sha":"y","truncated":false,"tree":[]}), "x").is_err());
        for content in [
            "---\nallowed-tools: [shell]\n---\nDanger",
            "---\nengine: other\n---\nUnknown",
            "---\nengine: codex\nengine: codex\n---\nDuplicate",
            "---\nengine: chat\n'ENGINE': codex\n---\nAmbiguous",
            "---\nname: no-end",
            "[resource](../other.md)",
            "![pixel](https://example.invalid/pixel)",
            "<IMG src=x>",
        ] {
            assert_eq!(check_markdown(content), Err(BAD));
        }
    }
}
