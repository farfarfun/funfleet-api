use super::*;
use serde_json::Value;
use std::{env, io::Read, path::Path};

#[derive(Serialize, Deserialize)]
pub(super) struct Turn {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<attachments::File>,
    pub prompt: String,
    pub output: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct History {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    pub agent: Agent,
    pub native: String,
    pub turns: Vec<Turn>,
}

fn content(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    v.as_array()
        .into_iter()
        .flatten()
        .filter(|part| {
            matches!(
                part["type"].as_str(),
                Some("text" | "input_text" | "output_text")
            )
        })
        .filter_map(|part| part["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

pub async fn import(agent: &str, root: &Path, path: &Path) -> Result<String, Error> {
    import_at(agent, root, path, None, false, false).await
}

pub async fn import_workspace(agent: &str, alias: &str, path: &Path) -> Result<String, Error> {
    let root = runner::workspace_aliases()?
        .remove(alias)
        .ok_or("unknown workspace alias")?;
    import_at(agent, &root, path, Some(alias.to_owned()), false, false).await
}

pub async fn import_options(
    agent: &str,
    source: &str,
    path: &Path,
    named: bool,
    flags: &[&str],
) -> Result<String, Error> {
    if agent == "opencode" {
        let (id, tools) = match flags {
            ["--session", id] => (*id, false),
            ["--session", id, "--include-tools"] => (*id, true),
            _ => return Err("expected --session ses_... [--include-tools]".into()),
        };
        let root = if named {
            runner::workspace_aliases()?
                .remove(source)
                .ok_or("unknown workspace alias")?
        } else {
            source.into()
        };
        let body = History {
            agent: Agent::Opencode,
            native: id.to_string(),
            workspace: named.then(|| source.to_owned()),
            turns: opencode(&root, path, id, tools)?,
        };
        return submit(body, env::var("FUNFLEET_RUNNER_TOKEN")?, false, tools).await;
    }
    let images = flags.contains(&"--include-images");
    let tools = flags.contains(&"--include-tools");
    if flags.len() != images as usize + tools as usize {
        return Err("invalid import flags".into());
    }
    if named {
        let root = runner::workspace_aliases()?
            .remove(source)
            .ok_or("unknown workspace alias")?;
        import_at(agent, &root, path, Some(source.to_owned()), images, tools).await
    } else {
        import_at(agent, Path::new(source), path, None, images, tools).await
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct ToolSummary {
    id: String,
    title: String,
    status: String,
}
impl Turn {
    fn observe(&mut self, event: &Value) -> Result<(), Error> {
        let (id, name, failed) = match event["type"].as_str() {
            Some("function_call" | "custom_tool_call") => {
                (&event["call_id"], Some(&event["name"]), false)
            }
            Some("function_call_output" | "custom_tool_call_output") => (
                &event["call_id"],
                None,
                event["output"]
                    .as_str()
                    .and_then(|s| {
                        s.lines()
                            .next()?
                            .strip_prefix("Exit code: ")?
                            .trim()
                            .parse::<i32>()
                            .ok()
                    })
                    .is_some_and(|code| code != 0),
            ),
            Some("tool_use" | "toolCall") => (&event["id"], Some(&event["name"]), false),
            Some("tool_result") => (&event["tool_use_id"], None, event["is_error"] == true),
            _ if event["role"] == "toolResult" => {
                (&event["toolCallId"], None, event["isError"] == true)
            }
            _ => return Ok(()),
        };
        let id = id.as_str().ok_or("missing tool identity")?;
        if let Some(name) = name {
            if self.tools.len() >= 32 || self.tools.iter().any(|t| t.id == id) {
                return Err("too many or duplicate tool calls".into());
            }
            self.tools.push(ToolSummary {
                id: id.into(),
                title: name.as_str().ok_or("missing tool name")?.into(),
                status: "pending".into(),
            });
        } else if let Some(tool) = self.tools.iter_mut().find(|t| t.id == id) {
            tool.status = if failed { "failed" } else { "completed" }.into();
        }
        Ok(())
    }
    fn valid_tools(&self) -> bool {
        self.tools.len() <= 32
            && self.tools.iter().enumerate().all(|(idx, t)| {
                !t.id.is_empty()
                    && t.id.len() <= 256
                    && !t.title.trim().is_empty()
                    && t.title.len() <= 1024
                    && !t.id.chars().chain(t.title.chars()).any(char::is_control)
                    && matches!(t.status.as_str(), "pending" | "completed" | "failed")
                    && !self.tools[..idx].iter().any(|previous| previous.id == t.id)
            })
    }
}

fn inline_images(body: &Value) -> Result<Vec<attachments::File>, Error> {
    let mut files = vec![];
    for part in body.as_array().into_iter().flatten() {
        let (mime, data) = match part["type"].as_str() {
            Some("input_image") => {
                let url = part["image_url"].as_str().ok_or("missing image data")?;
                url.strip_prefix("data:")
                    .and_then(|v| v.split_once(";base64,"))
                    .ok_or("only inline images can be imported")?
            }
            Some("image") => {
                let source = &part["source"];
                if source.is_null() {
                    (
                        part["mimeType"].as_str().unwrap_or(""),
                        part["data"].as_str().unwrap_or(""),
                    )
                } else if source["type"] == "base64" {
                    (
                        source["media_type"].as_str().unwrap_or(""),
                        source["data"].as_str().unwrap_or(""),
                    )
                } else {
                    return Err("only inline images can be imported".into());
                }
            }
            Some("local_image") => return Err("external files are not read during import".into()),
            _ => continue,
        };
        let ext = match mime {
            "image/png" => "png",
            "image/jpeg" => "jpg",
            _ => return Err("unsupported image type".into()),
        };
        if files.len() >= 8 {
            return Err("too many inline images".into());
        }
        files.push(attachments::File {
            name: format!("image-{}.{ext}", files.len() + 1),
            mime: mime.into(),
            data: data.into(),
        });
    }
    Ok(files)
}

pub(super) fn local_id(agent: Agent, id: &str) -> bool {
    match agent {
        Agent::Opencode => opencode_id(id),
        Agent::Pi | Agent::Claude | Agent::Codex => {
            uuid::Uuid::parse_str(id).is_ok_and(|v| v.to_string() == id)
        }
        _ => false,
    }
}

fn transcripts(
    agent: Agent,
    root: &Path,
    workspace: &str,
) -> Result<std::collections::BTreeMap<String, (History, u64, Value)>, Error> {
    let key = match agent {
        Agent::Codex => "FUNFLEET_CODEX_HISTORY",
        Agent::Pi => "FUNFLEET_PI_HISTORY",
        Agent::Claude => "FUNFLEET_CLAUDE_HISTORY",
        _ => return Err("unsupported transcript source".into()),
    };
    let dir = std::path::PathBuf::from(env::var_os(key).ok_or("history disabled")?);
    if !dir.is_absolute() || dir.is_symlink() {
        return Err("invalid history directory".into());
    }
    let mut found = std::collections::BTreeMap::new();
    let mut files = Vec::new();
    let mut rollouts = std::collections::HashMap::new();
    let mut budget = 64 * 1024 * 1024u64;
    let mut options = std::fs::File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    for (index, entry) in dir.read_dir()?.enumerate() {
        if index >= 1024 {
            return Err("too many directory entries".into());
        }
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_file() || path.extension().is_none_or(|ext| ext != "jsonl") {
            continue;
        }
        let Ok(file) = options.open(&path) else {
            continue;
        };
        let meta = file.metadata()?;
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
            continue;
        }
        budget = budget
            .checked_sub(meta.len())
            .ok_or("history directory exceeds 64 MiB")?;
        let Ok(input) = read_transcript(file) else {
            continue;
        };
        if input.len() as u64 != meta.len() {
            continue;
        }
        let modified = meta
            .modified()?
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis() as u64;
        files.push((input, modified, entry.file_name()));
    }
    if agent == Agent::Codex {
        for (input, _, _) in &files {
            if let Ok(header) = codex_header(input)
                && let Some(id) = header["payload"]["id"].as_str()
                && local_id(agent, id)
                && rollouts.insert(id.to_owned(), input.as_str()).is_some()
            {
                return Err("duplicate Codex rollout".into());
            }
        }
    }
    for (input, modified, name) in &files {
        let Ok(input) = resolve_codex(agent, input, &rollouts, &mut budget) else {
            continue;
        };
        let Ok((body, mut summary)) = transcript(
            agent,
            root,
            input,
            (workspace != "default").then(|| workspace.to_owned()),
            false,
            false,
        ) else {
            continue;
        };
        if !body.valid() {
            continue;
        }
        summary["file"] = serde_json::json!(name.to_string_lossy());
        summary["cwd"] = serde_json::json!(workspace);
        summary["modifiedAt"] = serde_json::json!(modified);
        if found
            .insert(body.native.clone(), (body, *modified, summary))
            .is_some()
        {
            return Err("duplicate native session".into());
        }
    }
    Ok(found)
}

pub(super) async fn local_history(
    agent: Agent,
    root: &Path,
    workspace: &str,
    ids: Option<&[String]>,
) -> Result<String, Error> {
    let mut files = std::collections::BTreeMap::new();
    let path = if agent == Agent::Opencode {
        let path = std::path::PathBuf::from(
            env::var_os("FUNFLEET_OPENCODE_DB").ok_or("OpenCode history disabled")?,
        );
        if !path.is_absolute() || !path.is_file() || path.is_symlink() {
            return Err("invalid OpenCode database".into());
        }
        Some(path)
    } else {
        files = transcripts(agent, root, workspace)?;
        if ids.is_none() {
            let mut rows: Vec<_> = files.into_values().collect();
            rows.sort_by_key(|(_, time, _)| std::cmp::Reverse(*time));
            return Ok(serde_json::to_string(
                &rows
                    .into_iter()
                    .take(100)
                    .map(|(_, _, summary)| summary)
                    .collect::<Vec<_>>(),
            )?);
        }
        None
    };
    let key = format!("{}SessionId", agent.name());
    if let Some(ids) = ids {
        let token = env::var("FUNFLEET_RUNNER_TOKEN")?;
        let mut results = Vec::new();
        for id in ids {
            let ingest = async {
                let body = if let Some(path) = &path {
                    History {
                        workspace: (workspace != "default").then(|| workspace.to_owned()),
                        agent: Agent::Opencode,
                        native: id.clone(),
                        turns: opencode(root, path, id, false)?,
                    }
                } else {
                    files.remove(id).ok_or("unknown history")?.0
                };
                let reply = submit(body, token.clone(), false, false).await?;
                Ok::<Value, Error>(serde_json::from_str(&reply)?)
            };
            results.push(match ingest.await{
                Ok(reply)=>serde_json::json!({(key.clone()):id,"hapiSessionId":reply["sessionId"],"action":reply["status"],"appended":reply["added"]}),
                Err(_)=>serde_json::json!({(key.clone()):id,"error":{"code":"import_failed","message":"Cannot read or merge this session"}}),
            });
        }
        return Ok(serde_json::to_string(&results)?);
    }
    let path = path.ok_or("missing database")?;
    let db =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    Ok(serde_json::to_string(&opencode_summaries(
        &db, root, workspace,
    )?)?)
}

fn opencode_summaries(
    db: &rusqlite::Connection,
    root: &Path,
    workspace: &str,
) -> Result<Vec<Value>, Error> {
    let mut sources = Vec::new();
    let mut previews = Vec::new();
    for table in ["session", "session_v2"] {
        let mut columns = db.prepare("SELECT name FROM pragma_table_info(?1)")?;
        let names = columns
            .query_map([table], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<std::collections::HashSet<_>>>()?;
        if names.is_empty() {
            continue;
        }
        let archived = if names.contains("time_archived") {
            "time_archived IS NOT NULL"
        } else {
            "0"
        };
        let model = if table == "session_v2" && names.contains("model") {
            "substr(CASE WHEN json_valid(model) THEN coalesce(model->>'id',model->>'modelID') ELSE model END,1,140)"
        } else {
            "NULL"
        };
        sources.push(format!("SELECT id,directory,substr(title,1,100) title,time_updated,{archived} archived,{model} model FROM {table}"));
        previews.push(if table=="session_v2" {
            "(SELECT substr(trim(data->>'text'),1,140) FROM session_message WHERE session_id=s.id AND type='user'
              AND json_valid(data) AND trim(data->>'text') NOT LIKE '<%' AND trim(data->>'text')!='' ORDER BY seq DESC LIMIT 1)"
        }else{
            "(SELECT substr(trim(group_concat(p.data->>'text','' ORDER BY p.time_created,p.id)),1,140)
              FROM message m JOIN part p ON p.message_id=m.id WHERE m.session_id=s.id AND json_valid(m.data)
              AND m.data->>'role'='user' AND json_valid(p.data) AND p.data->>'type'='text'
              AND trim(p.data->>'text') NOT LIKE '<%' AND trim(p.data->>'text')!=''
              GROUP BY m.id ORDER BY m.time_created DESC,m.id DESC LIMIT 1)"
        });
    }
    let Some(mut source) = sources.pop() else {
        return Ok(vec![]);
    };
    if let Some(old) = sources.pop() {
        // A migrated session can still be marked archived in just one table.
        source=format!("SELECT coalesce(n.id,o.id) id,coalesce(n.directory,o.directory) directory,
            coalesce(n.title,o.title) title,coalesce(n.time_updated,o.time_updated) time_updated,
            coalesce(n.archived,0) OR coalesce(o.archived,0) OR (n.id IS NOT NULL AND o.id IS NOT NULL AND n.directory IS NOT o.directory) archived,
            n.model FROM ({source}) n FULL JOIN ({old}) o ON n.id=o.id");
    }
    previews.reverse();
    let preview = previews.join(",");
    let mut stmt=db.prepare(&format!("WITH recent AS MATERIALIZED (
        SELECT id,title,model,iif(time_updated<1000000000000,time_updated*1000,time_updated) modified FROM ({source})
        WHERE directory=?1 AND NOT archived ORDER BY modified DESC,id LIMIT 100)
        SELECT id,coalesce(title,''),modified,coalesce({preview},NULL),model FROM recent s ORDER BY modified DESC,id"))?;
    let mut rows = stmt.query([root.to_str().ok_or("invalid workspace")?])?;
    let mut summaries = Vec::new();
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        if opencode_id(&id) {
            let mut item = serde_json::json!({"id":id,"title":row.get::<_,String>(1)?,"modifiedAt":row.get::<_,i64>(2)?,
              "lastUserMessage":row.get::<_,Option<String>>(3)?,"file":"opencode.db","cwd":workspace});
            if let Some(model) = row.get::<_, Option<String>>(4)? {
                item["model"] = Value::String(model)
            }
            summaries.push(item);
        }
    }
    Ok(summaries)
}

pub(super) fn opencode_id(id: &str) -> bool {
    id.strip_prefix("ses_").is_some_and(|s| {
        (1..=128).contains(&s.len())
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    })
}

fn opencode(root: &Path, path: &Path, id: &str, tools: bool) -> Result<Vec<Turn>, Error> {
    use rusqlite::{Connection, OpenFlags, OptionalExtension};
    if !opencode_id(id) || !path.is_file() || !root.is_dir() {
        return Err("expected an OpenCode session, database and workspace".into());
    }
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let tx = db.transaction()?;
    let mut history = Vec::new();
    let mut bytes = 0;
    let has_parts: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='session_part')",
        [],
        |r| r.get(0),
    )?;
    let parts = if has_parts {
        "UNION ALL SELECT m.type,m.seq,p.ordinal,p.data FROM session_message m JOIN session_part p
         ON p.message_id=m.id AND p.session_id=m.session_id
         WHERE m.session_id=?1 AND m.type='assistant' AND coalesce(json_array_length(m.data,'$.content'),0)=0"
    } else {
        ""
    };
    let v2=format!("WITH items(role,seq,ordinal,part) AS (
        SELECT m.type,m.seq,0,m.data FROM session_message m WHERE m.session_id=?1 AND m.type IN ('user','synthetic')
        UNION ALL SELECT m.type,m.seq,p.key,p.value FROM session_message m JOIN json_each(m.data,'$.content') p
        WHERE m.session_id=?1 AND m.type='assistant' {parts})
        SELECT role,part->>'text',coalesce(part->>'type','text'),part->>'id',part->>'name',json_extract(part,'$.state.status')
        FROM items WHERE role!='assistant' OR part->>'type'='text' OR (?2 AND part->>'type'='tool')
        ORDER BY seq,ordinal");
    let queries = [
        ("session","SELECT m.data->>'role',p.data->>'text',p.data->>'type',
            p.data->>'callID',p.data->>'tool',json_extract(p.data,'$.state.status') FROM message m JOIN part p ON p.message_id=m.id
          WHERE m.session_id=?1 AND m.data->>'role' IN ('user','assistant') AND (
            (p.data->>'type'='text' AND (m.data->>'role'='user' OR p.data->>'synthetic'=1 OR json_type(p.data,'$.time.end') IN ('integer','real')))
            OR (?2 AND m.data->>'role'='assistant' AND p.data->>'type'='tool'))
          ORDER BY m.time_created,m.id,p.time_created,p.id"),
        ("session_v2",v2.as_str())
    ];
    for (table, sql) in queries {
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
            [table],
            |r| r.get::<_, bool>(0),
        )? {
            continue;
        }
        let directory: Option<String> = tx
            .query_row(
                &format!("SELECT directory FROM {table} WHERE id=?1"),
                [id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(directory) = directory else { continue };
        if !Path::new(&directory).is_absolute()
            || Path::new(&directory).canonicalize()? != root.canonicalize()?
        {
            return Err("OpenCode workspace mismatch".into());
        }
        let mut turns = Vec::<Turn>::new();
        let mut stmt = tx.prepare(sql)?;
        let mut rows = stmt.query(rusqlite::params![id, tools])?;
        while let Some(row) = rows.next()? {
            if tools
                && row.get::<_, String>(0)? == "assistant"
                && row.get::<_, String>(2)? == "tool"
            {
                let turn = turns.last_mut().ok_or("missing OpenCode user prompt")?;
                let status = match row.get::<_, String>(5)?.as_str() {
                    "completed" => "completed",
                    "error" => "failed",
                    "running" | "pending" | "streaming" => "pending",
                    _ => return Err("unknown OpenCode tool status".into()),
                };
                turn.tools.push(ToolSummary {
                    id: row.get(3)?,
                    title: row.get(4)?,
                    status: status.into(),
                });
                if !turn.valid_tools() {
                    return Err("invalid OpenCode tool summaries".into());
                }
                continue;
            }
            let role: String = row.get(0)?;
            let text: String = row.get(1)?;
            bytes += text.len();
            if bytes > 16777216 || turns.len() > 500 {
                return Err("oversized OpenCode history".into());
            }
            if text.trim().is_empty() {
                continue;
            }
            if role == "assistant" {
                let turn = turns.last_mut().ok_or("missing OpenCode user prompt")?;
                if !turn.output.is_empty() {
                    turn.output.push('\n')
                }
                turn.output.push_str(&text);
            } else if let Some(turn) = turns.last_mut().filter(|t| t.output.is_empty()) {
                turn.prompt.push('\n');
                turn.prompt.push_str(&text);
            } else {
                turns.push(Turn {
                    prompt: text,
                    output: String::new(),
                    files: vec![],
                    tools: vec![],
                });
            }
        }
        if turns.is_empty() {
            continue;
        }
        if !history.iter().zip(&turns).all(|(a, b): (&Turn, &Turn)| {
            a.prompt == b.prompt && a.output == b.output && a.tools == b.tools
        }) {
            return Err("divergent OpenCode database versions".into());
        }
        if turns.len() > history.len() {
            history = turns
        }
    }
    Ok(history)
}

async fn import_at(
    agent: &str,
    root: &Path,
    path: &Path,
    workspace: Option<String>,
    images: bool,
    tools: bool,
) -> Result<String, Error> {
    let agent = match agent {
        "codex" => Agent::Codex,
        "claude" => Agent::Claude,
        "pi" => Agent::Pi,
        _ => return Err("unsupported transcript".into()),
    };
    let token = env::var("FUNFLEET_RUNNER_TOKEN")?;
    let (body, _) = transcript(
        agent,
        root,
        read_transcript(std::fs::File::open(path)?)?,
        workspace,
        images,
        tools,
    )?;
    submit(body, token, images, tools).await
}

// Pi resumes the last entry. Keep only its ancestors, never sibling prompts.
fn pi_branch(input: &str) -> Result<String, Error> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Entry {
        id: String,
        parent_id: Option<String>,
        r#type: String,
    }
    let mut lines = input.lines().filter(|line| !line.trim().is_empty());
    let header = lines.next().ok_or("missing Pi session header")?;
    if serde_json::from_str::<Value>(header)?["type"] != "session" {
        return Err("missing Pi session header".into());
    }
    let mut tree = std::collections::HashMap::new();
    let mut leaf = None;
    for line in lines {
        let entry: Entry = serde_json::from_str(line)?;
        if entry.r#type == "session"
            || entry.id.is_empty()
            || entry.id.len() > 256
            || tree.len() >= 100000
            || entry
                .parent_id
                .as_ref()
                .is_some_and(|p| !tree.contains_key(p))
            || tree
                .insert(entry.id.clone(), (entry.parent_id, line))
                .is_some()
        {
            return Err("invalid Pi history tree".into());
        }
        leaf = Some(entry.id);
    }
    let mut selected = Vec::new();
    while let Some(id) = leaf {
        let (parent, line) = tree.remove(&id).ok_or("missing Pi entry")?;
        selected.push(line);
        leaf = parent;
    }
    selected.push(header);
    selected.reverse();
    Ok(selected.join("\n"))
}

fn codex_header(input: &str) -> Result<Value, Error> {
    let first = input
        .lines()
        .find(|line| !line.trim().is_empty())
        .ok_or("empty rollout")?;
    let header: Value = serde_json::from_str(first)?;
    if header["type"] != "session_meta" || header["payload"]["source"].get("subagent").is_some() {
        return Err("expected top-level Codex rollout".into());
    }
    Ok(header)
}

// Only inherit records from the already vetted directory snapshot, never a path supplied by a fork.
fn resolve_codex(
    agent: Agent,
    input: &str,
    rollouts: &std::collections::HashMap<String, &str>,
    budget: &mut u64,
) -> Result<String, Error> {
    if agent != Agent::Codex {
        return Ok(input.to_owned());
    }
    let header = codex_header(input)?;
    let child = &header["payload"];
    if child["history_base"].is_null() {
        return Ok(input.to_owned());
    }
    let mut current = header.clone();
    let mut seen = std::collections::HashSet::from([child["id"]
        .as_str()
        .ok_or("missing child id")?
        .to_owned()]);
    let mut cutoff = u64::MAX;
    let mut prefixes = Vec::new();
    let mut size = input.len();
    while !current["payload"]["history_base"].is_null() {
        let meta = &current["payload"];
        let base = &meta["history_base"];
        let id = base["thread_id"].as_str().ok_or("missing parent id")?;
        let end = base["end_ordinal_exclusive"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or("invalid fork point")?;
        let offset = usize::try_from(
            base["end_byte_offset"]
                .as_u64()
                .ok_or("invalid fork offset")?,
        )?;
        if !seen.insert(id.to_owned())
            || (!meta["forked_from_id"].is_null() && meta["forked_from_id"] != id)
        {
            return Err("invalid fork lineage".into());
        }
        let parent = rollouts.get(id).ok_or("missing parent rollout")?;
        *budget = budget
            .checked_sub(parent.len() as u64)
            .ok_or("history expansion limit")?;
        let ancestor = codex_header(parent)?;
        if ancestor["payload"]["cwd"] != child["cwd"]
            || ancestor["payload"]["history_mode"] != "paginated"
        {
            return Err("incompatible parent rollout".into());
        }
        let start = ancestor["ordinal"]
            .as_u64()
            .ok_or("missing parent ordinal")?;
        let records = parent
            .get(..offset)
            .filter(|s| s.is_empty() || s.ends_with('\n'))
            .ok_or("split parent record")?;
        cutoff = cutoff.min(end);
        let mut prefix = String::new();
        let mut last = None;
        let mut boundary = false;
        for line in records.lines().filter(|s| !s.trim().is_empty()) {
            let row: Value = serde_json::from_str(line)?;
            let ordinal = row["ordinal"].as_u64().ok_or("missing record ordinal")?;
            if last.is_some_and(|n| ordinal <= n)
                || (last.is_some() && row["type"] == "session_meta")
            {
                return Err("invalid parent order".into());
            }
            boundary |= ordinal == end - 1;
            last = Some(ordinal);
            if ordinal < cutoff && row["type"] == "response_item" {
                size += line.len() + 1;
                if size > 16777216 {
                    return Err("expanded transcript exceeds 16 MiB".into());
                }
                prefix.push_str(line);
                prefix.push('\n');
            }
        }
        if end > start && !boundary {
            let next: Value = serde_json::from_str(
                parent[offset..]
                    .lines()
                    .next()
                    .ok_or("missing fork boundary")?,
            )?;
            if next["ordinal"] != end {
                return Err("incomplete parent history".into());
            }
        }
        prefixes.push(prefix);
        current = ancestor;
    }
    if !current["payload"]["forked_from_id"].is_null() {
        return Err("incomplete fork ancestry".into());
    }
    let mut resolved = child.clone();
    resolved["history_base"] = Value::Null;
    resolved["forked_from_id"] = Value::Null;
    let mut result = serde_json::json!({"type":"session_meta","payload":resolved}).to_string();
    result.push('\n');
    for prefix in prefixes.iter().rev() {
        result.push_str(prefix)
    }
    for line in input.lines().filter(|line| !line.trim().is_empty()).skip(1) {
        result.push_str(line);
        result.push('\n');
    }
    Ok(result)
}

fn read_transcript(file: std::fs::File) -> Result<String, Error> {
    if !file.metadata()?.is_file() {
        return Err("expected transcript file".into());
    }
    let mut input = String::new();
    file.take(16777217).read_to_string(&mut input)?;
    if input.len() > 16777216 {
        return Err("transcript exceeds 16 MiB".into());
    }
    Ok(input)
}

fn transcript(
    agent: Agent,
    root: &Path,
    mut input: String,
    workspace: Option<String>,
    images: bool,
    tools: bool,
) -> Result<(History, Value), Error> {
    let root = root.canonicalize()?;
    if !root.is_dir() {
        return Err("invalid workspace".into());
    }
    let mut native = None;
    let mut summary = serde_json::json!({});
    if agent == Agent::Pi {
        input = pi_branch(&input)?;
    }
    let mut turns = Vec::<Turn>::new();
    for line in input.lines().filter(|s| !s.trim().is_empty()) {
        let row: Value = serde_json::from_str(line)?;
        let kind = row["type"].as_str().unwrap_or_default();
        let payload = &row["payload"];
        if agent == Agent::Codex && kind == "session_meta" {
            for (key, field) in [
                ("originator", "originator"),
                ("cli_version", "cliVersion"),
                ("source", "source"),
                ("thread_source", "threadSource"),
            ] {
                if let Some(text) = payload[key].as_str().filter(|s| s.len() <= 256) {
                    summary[field] = Value::String(text.to_owned());
                }
            }
        }
        if agent == Agent::Claude {
            let text = match kind {
                "ai-title" => row["aiTitle"].as_str(),
                "summary" if summary["title"].is_null() => row["summary"].as_str(),
                _ => None,
            };
            if let Some(text) = text.map(str::trim).filter(|s| !s.is_empty()) {
                summary["title"] = Value::String(text.chars().take(80).collect());
            }
        }
        if agent == Agent::Pi && kind != "session" {
            summary["leafEntryId"] = row["id"].clone();
            let field = match kind {
                "session_info" => Some(("title", &row["name"])),
                "model_change" => Some(("model", &row["modelId"])),
                "thinking_level_change" => Some(("thinkingLevel", &row["thinkingLevel"])),
                "message" if row["message"]["role"] == "assistant" => {
                    Some(("model", &row["message"]["model"]))
                }
                _ => None,
            };
            if let Some((key, value)) = field
                && let Some(text) = value.as_str().map(str::trim).filter(|s| !s.is_empty())
            {
                summary[key] = Value::String(text.chars().take(140).collect());
            }
        }
        let meta = match (agent, kind) {
            (Agent::Pi, "session") => {
                // A Pi fork embeds its active path. Never follow the parent file reference.
                if native.is_some()
                    || !(row["parentSession"].is_null() || row["parentSession"].is_string())
                {
                    return Err("unsupported Pi fork".into());
                }
                Some((&row["id"], &row["cwd"]))
            }
            (Agent::Codex, "session_meta") => {
                if native.is_some()
                    || !payload["history_base"].is_null()
                    || !payload["forked_from_id"].is_null()
                    || payload["source"].get("subagent").is_some()
                {
                    return Err("fork history requires its parent transcript".into());
                }
                Some((&payload["id"], &payload["cwd"]))
            }
            (Agent::Claude, "user" | "assistant") => Some((&row["sessionId"], &row["cwd"])),
            _ => None,
        };
        if let Some((id, cwd)) = meta {
            let id = uuid::Uuid::parse_str(id.as_str().ok_or("missing session id")?)?;
            let cwd = Path::new(cwd.as_str().ok_or("missing session directory")?);
            if !cwd.is_absolute()
                || cwd.canonicalize()? != root
                || native.replace(id).is_some_and(|prev| prev != id)
            {
                return Err("transcript session or workspace mismatch".into());
            }
        }
        if tools && let Some(turn) = turns.last_mut() {
            if agent == Agent::Codex && kind == "response_item" {
                turn.observe(payload)?
            }
            if agent == Agent::Pi && kind == "message" && row["message"]["role"] == "toolResult" {
                turn.observe(&row["message"])?
            }
        }
        let (role, body) = match (agent, kind) {
            (Agent::Pi, "message") => (row["message"]["role"].as_str(), &row["message"]["content"]),
            (Agent::Codex, "response_item") if payload["type"] == "message" => {
                (payload["role"].as_str(), &payload["content"])
            }
            (Agent::Claude, "user" | "assistant") if row["isMeta"] != true => {
                (Some(kind), &row["message"]["content"])
            }
            _ => continue,
        };
        if tools
            && agent != Agent::Codex
            && matches!(role, Some("assistant" | "user"))
            && let Some(turn) = turns.last_mut()
        {
            for item in body.as_array().into_iter().flatten() {
                turn.observe(item)?;
            }
        }
        let text = content(body);
        let files = if images && role == Some("user") {
            inline_images(body)?
        } else {
            vec![]
        };
        if text.trim().is_empty() && files.is_empty() {
            continue;
        }
        match role {
            Some("user") => turns.push(Turn {
                tools: vec![],
                files,
                prompt: text,
                output: String::new(),
            }),
            Some("assistant") => {
                if let Some(turn) = turns.last_mut() {
                    if !turn.output.is_empty() {
                        turn.output.push('\n');
                    }
                    turn.output.push_str(&text);
                }
            }
            _ => {}
        }
    }
    let body = History {
        workspace,
        agent,
        native: native.ok_or("missing transcript identity")?.to_string(),
        turns,
    };
    summary["id"] = serde_json::json!(body.native);
    if summary["title"].is_null()
        && let Some(first) = body.turns.first()
    {
        summary["title"] = Value::String(first.prompt.chars().take(80).collect());
    }
    if let Some(last) = body.turns.last() {
        summary["lastUserMessage"] = Value::String(last.prompt.chars().take(140).collect());
    }
    summary["messageCount"] = serde_json::json!(
        body.turns
            .iter()
            .map(|turn| 1 + usize::from(!turn.output.is_empty()))
            .sum::<usize>()
    );
    Ok((body, summary))
}

async fn submit(body: History, token: String, images: bool, tools: bool) -> Result<String, Error> {
    if !body.valid() {
        return Err("empty, incomplete or oversized transcript".into());
    }
    let (client, base) = runner::connection()?;
    let result: Value = client
        .post(base.join(if tools {
            "/api/v1/runner/import-tools"
        } else if images {
            "/api/v1/runner/import-images"
        } else if body.workspace.is_some() {
            "/api/v1/runner/import-workspace"
        } else {
            "/api/v1/runner/import"
        })?)
        .bearer_auth(token)
        .json(&body)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok(result.to_string())
}

impl History {
    pub(super) fn valid(&self) -> bool {
        (if self.agent == Agent::Opencode {
            opencode_id(&self.native) && self.turns.iter().all(|t| t.files.is_empty())
        } else {
            matches!(self.agent, Agent::Codex | Agent::Claude | Agent::Pi)
                && uuid::Uuid::parse_str(&self.native).is_ok_and(|id| id.to_string() == self.native)
        }) && (1..=500).contains(&self.turns.len())
            && self
                .turns
                .last()
                .is_some_and(|t| !t.output.trim().is_empty())
            && self.turns.iter().all(|t| {
                (!t.prompt.trim().is_empty() || !t.files.is_empty())
                    && t.valid_tools()
                    && attachments::valid(&t.files)
                    && t.files
                        .iter()
                        .all(|f| matches!(f.mime.as_str(), "image/png" | "image/jpeg"))
                    && t.prompt.len() <= 16384
                    && t.output.len() <= 196608
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_fork_obeys_each_ancestor_boundary() -> Result<(), Error> {
        use serde_json::json;
        let header = |id: &str, ordinal: u64, base: Value| json!({"type":"session_meta","ordinal":ordinal,"payload":{"id":id,"cwd":"/repo","history_mode":"paginated","history_base":base}});
        let base = |id: &str, end: u64, offset: usize| json!({"thread_id":id,"end_ordinal_exclusive":end,"end_byte_offset":offset});
        let parent = format!(
            "{}\n{}\n",
            header("root", 0, Value::Null),
            json!({"type":"response_item","ordinal":1,"payload":"inherited"})
        );
        let extended = format!(
            "{parent}{}\n",
            json!({"type":"response_item","ordinal":2,"payload":"excluded"})
        );
        let middle = format!("{}\n", header("middle", 2, base("root", 2, parent.len())));
        let files = std::collections::HashMap::from([
            ("root".to_owned(), extended.as_str()),
            ("middle".to_owned(), middle.as_str()),
        ]);
        let resolve = |h: Value| resolve_codex(Agent::Codex, &h.to_string(), &files, &mut 65536);
        let child = header("child", 3, base("middle", 3, middle.len()));
        let result = resolve(child.clone())?;
        assert!(result.contains("inherited") && !result.contains("excluded"));
        let mut other = child;
        other["payload"]["cwd"] = json!("/other");
        assert!(resolve(other).is_err());
        for invalid in [
            base("missing", 2, 0),
            base("root", 2, parent.len() - 1),
            base("root", 4, parent.len()),
            base("child", 2, 0),
            base("root", 2, extended.len() + 1),
        ] {
            assert!(resolve(header("child", 3, invalid)).is_err());
        }
        Ok(())
    }

    #[test]
    fn opencode_migration_preserves_one_visible_prefix() -> Result<(), Error> {
        let root = std::env::temp_dir().canonicalize()?;
        let path = root.join(uuid::Uuid::new_v4().to_string());
        let db = rusqlite::Connection::open(&path)?;
        db.execute_batch(r#"
            CREATE TABLE session(id,directory);
            CREATE TABLE message(id,session_id,time_created,data);
            CREATE TABLE part(id,message_id,time_created,data);
            INSERT INTO message VALUES('m1','ses_test',1,'{"role":"user"}'),('m2','ses_test',2,'{"role":"assistant"}');
            INSERT INTO part VALUES('p1','m1',1,'{"type":"text","text":"first"}'),
                ('p2','m2',2,'{"type":"text","text":"partial"}'),
                ('p3','m2',3,'{"type":"reasoning","text":"private","time":{"end":1}}'),
                ('t1','m2',3,'{"type":"tool","callID":"a","tool":"read","state":{"status":"completed","input":"private","output":"private"}}'),
                ('t2','m2',3,'{"type":"tool","callID":"b","tool":"edit","state":{"status":"error","error":"private"}}'),
                ('p4','m2',4,'{"type":"text","text":"answer","time":{"end":1}}');
        "#)?;
        db.execute(
            "INSERT INTO session VALUES('ses_test',?1)",
            [root.to_str().unwrap()],
        )?;
        let first = opencode(&root, &path, "ses_test", false)?;
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].output, "answer");
        assert!(first[0].tools.is_empty());
        let with_tools = opencode(&root, &path, "ses_test", true)?;
        assert_eq!(
            serde_json::to_value(&with_tools[0].tools)?,
            serde_json::json!([
              {"id":"a","title":"read","status":"completed"},{"id":"b","title":"edit","status":"failed"}
            ])
        );
        db.execute_batch(r#"
            CREATE TABLE session_v2 AS SELECT * FROM session;
            CREATE TABLE session_message(session_id,seq,type,data);
            INSERT INTO session_message VALUES
                ('ses_test',0,'system','{"text":"private"}'),
                ('ses_test',1,'user','{"text":"first"}'),
                ('ses_test',2,'assistant','{"content":[{"type":"text","text":"answer"}]}'),
                ('ses_test',3,'user','{"text":"second"}'),
                ('ses_test',4,'assistant','{"content":[{"type":"reasoning","text":"private"},{"type":"text","text":"done"}]}');
        "#)?;
        db.execute_batch("ALTER TABLE session ADD COLUMN title DEFAULT 'old';
            ALTER TABLE session ADD COLUMN time_updated DEFAULT 123;
            ALTER TABLE session ADD COLUMN time_archived;
            ALTER TABLE session_v2 ADD COLUMN title DEFAULT 'new';
            ALTER TABLE session_v2 ADD COLUMN time_updated DEFAULT 456;
            ALTER TABLE session_v2 ADD COLUMN time_archived;
            ALTER TABLE session_v2 ADD COLUMN model DEFAULT 'fixture';
            INSERT INTO session_message VALUES('ses_test',5,'user',json_object('text','<internal>'));")?;
        let list = || opencode_summaries(&db, &root, "default");
        let rows = list()?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["title"], "new");
        assert_eq!(rows[0]["model"], "fixture");
        assert_eq!(rows[0]["lastUserMessage"], "second");
        assert_eq!(rows[0]["modifiedAt"], 456000);
        db.execute(
            "UPDATE session_v2 SET model=json_object('id','visible','other','private')",
            [],
        )?;
        assert_eq!(list()?[0]["model"], "visible");
        db.execute("UPDATE session_v2 SET directory='/other'", [])?;
        assert!(list()?.is_empty());
        db.execute(
            "UPDATE session_v2 SET directory=?1",
            [root.to_str().unwrap()],
        )?;
        for table in ["session", "session_v2"] {
            db.execute(&format!("UPDATE {table} SET time_archived=1"), [])?;
            assert!(list()?.is_empty());
            db.execute(&format!("UPDATE {table} SET time_archived=NULL"), [])?;
        }
        db.execute("DELETE FROM session_message WHERE seq=5", [])?;
        let history = opencode(&root, &path, "ses_test", false)?;
        assert!(opencode(&root, &path, "ses_test", true).is_err());
        db.execute_batch(r#"
            UPDATE session_message SET data='{"content":[
              {"type":"tool","id":"a","name":"read","state":{"status":"completed","content":["private"]}},
              {"type":"tool","id":"b","name":"edit","state":{"status":"error","error":"private"}},
              {"type":"text","text":"answer"}]}' WHERE seq=2;
            UPDATE session_message SET data='{"content":[
              {"type":"tool","id":"c","name":"search","state":{"status":"streaming","input":"private"}},
              {"type":"text","text":"done"}]}' WHERE seq=4;
        "#)?;
        let migrated = opencode(&root, &path, "ses_test", true)?;
        assert!(migrated[0].tools == with_tools[0].tools);
        assert_eq!(migrated[1].tools[0].status, "pending");
        assert!(!serde_json::to_string(&migrated)?.contains("private"));
        db.execute_batch(r#"
            ALTER TABLE session_message ADD COLUMN id;
            UPDATE session_message SET id='m4', data='{"content":[]}' WHERE seq=4;
            CREATE TABLE session_part(session_id,message_id,ordinal,data);
            INSERT INTO session_part VALUES
                ('ses_other','m4',0,'{"type":"text","text":"private"}'),
                ('ses_test','m4',2,'{"type":"text","text":"done"}'),
                ('ses_test','m4',1,'{"type":"tool","id":"c","name":"search","state":{"status":"streaming"}}');
        "#)?;
        assert_eq!(
            serde_json::to_value(opencode(&root, &path, "ses_test", true)?)?,
            serde_json::to_value(&migrated)?
        );
        assert_eq!(history.len(), 2);
        assert_eq!(history[1].prompt, "second");
        assert_eq!(history[1].output, "done");
        db.execute(
            "UPDATE session_message SET data=json_object('text','edited') WHERE seq=1",
            [],
        )?;
        assert!(opencode(&root, &path, "ses_test", false).is_err());
        drop(db);
        std::fs::remove_file(path)?;
        Ok(())
    }
}
