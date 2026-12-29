use super::*;
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::PathBuf, time::Duration};
use tokio::process::Command;

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum View {
    WriteReview {
        workspace: String,
        id: String,
        lease: String,
        path: String,
        head: String,
        digest: String,
        decision: String,
    },
    WriteBaseline {
        workspace: String,
        path: String,
    },
    Quotas,
    QuotasWithoutKimi,
    PiModels,
    ClaudeModels,
    KimiModels,
    AgyModels,
    DshModels,
    CopilotModels {
        workspace: String,
    },
    GrokModels {
        workspace: String,
    },
    OpencodeModels {
        workspace: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        variants: bool,
    },
    Paths {
        paths: Vec<String>,
    },
    ForkSnapshot {
        workspace: String,
        native: String,
        turn: String,
    },
    LocalHistory {
        agent: Agent,
        workspace: String,
        ids: Option<Vec<String>>,
    },
    File {
        workspace: String,
        worktree: Option<String>,
        path: String,
        limit: usize,
    },
    Git {
        workspace: String,
        worktree: Option<String>,
        diff: Option<GitDiff>,
    },
    Status,
    Diff,
    Files,
    References {
        workspace: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        worktree: Option<String>,
    },
    Suggestions {
        workspace: String,
        agent: Agent,
        #[serde(skip_serializing_if = "Option::is_none")]
        worktree: Option<String>,
    },
    Show {
        path: String,
    },
    Search {
        query: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GitDiff {
    pub staged: bool,
    pub path: Option<String>,
}

pub(super) fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && !path.contains(['\0', '\n', '\r', '\\', ':'])
        && path.split('/').all(|p| !matches!(p, "" | "." | ".."))
}

pub(super) fn writable_path(path: &str) -> bool {
    valid_path(path)
        && !path.chars().any(char::is_control)
        && !path.split('/').any(|part| part.starts_with('.'))
        && matches!(
            path.rsplit_once('.').map(|(_, ext)| ext),
            Some(
                "rs" | "dart"
                    | "py"
                    | "ts"
                    | "js"
                    | "go"
                    | "java"
                    | "c"
                    | "cpp"
                    | "h"
                    | "md"
                    | "txt"
            )
        )
}

pub(super) fn digest(bytes: &[u8]) -> String {
    let hash = ring::digest::digest(&ring::digest::SHA256, bytes);
    hash.as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) async fn write_source(root: &std::path::Path, path: &str) -> Option<(Value, String)> {
    if !writable_path(path) || !root.join(".git").is_dir() || root.join(".git").is_symlink() {
        return None;
    }
    let command = async |args: &[&str]| {
        let mut cmd = git(root);
        cmd.args(args);
        let (ok, out) = funfleet_core::capture(cmd, "", 4096, Duration::from_secs(5))
            .await
            .ok()?;
        ok.then_some(out)
    };
    let head = command(&["rev-parse", "--verify", "HEAD"]).await?;
    let file = command(&[
        "--literal-pathspecs",
        "ls-files",
        "--stage",
        "-z",
        "--",
        path,
    ])
    .await?;
    if !file.starts_with("100")
        || !file.ends_with(&format!(" 0\t{path}\0"))
        || file.matches('\0').count() != 1
    {
        return None;
    }
    let dirty = !command(&[
        "--literal-pathspecs",
        "status",
        "--porcelain",
        "-z",
        "--",
        path,
    ])
    .await?
    .is_empty();
    let content = String::from_utf8(read_regular(root, path, 32768).ok()?).ok()?;
    if content.contains('\0') || content.contains("PRIVATE KEY-----") {
        return None;
    }
    let digest = digest(content.as_bytes());
    Some((
        json!({"head":head.trim(),"digest":digest,"dirty":dirty}),
        content,
    ))
}

impl View {
    pub fn valid(&self) -> bool {
        match self {
            View::Paths { paths } => {
                (1..=1000).contains(&paths.len())
                    && paths
                        .iter()
                        .all(|p| valid_path(p.strip_suffix('/').unwrap_or(p)))
            }
            View::LocalHistory {
                agent,
                workspace,
                ids,
            } => {
                matches!(
                    agent,
                    Agent::Opencode | Agent::Pi | Agent::Claude | Agent::Codex
                ) && !workspace.is_empty()
                    && workspace.len() <= 64
                    && ids.as_ref().is_none_or(|v| {
                        (1..=8).contains(&v.len())
                            && v.iter().all(|id| history::local_id(*agent, id))
                    })
            }
            View::Git {
                diff: Some(GitDiff {
                    path: Some(path), ..
                }),
                ..
            } if !valid_path(path) => false,
            View::File { path, limit, .. }
                if !valid_path(path) || !(1..=131072).contains(limit) =>
            {
                false
            }
            View::File {
                workspace,
                worktree,
                ..
            }
            | View::Git {
                workspace,
                worktree,
                ..
            }
            | View::References {
                workspace,
                worktree,
            }
            | View::Suggestions {
                workspace,
                worktree,
                ..
            } => {
                !workspace.is_empty()
                    && workspace.len() <= 64
                    && worktree.as_deref().is_none_or(worktree::valid)
            }
            View::Show { path } => valid_path(path),
            View::Search { query } => {
                !query.trim().is_empty()
                    && query.len() <= 256
                    && !query.contains(['\0', '\n', '\r'])
            }
            _ => true,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Request {
    pub id: String,
    pub view: View,
}

#[derive(Serialize, Deserialize)]
pub(super) enum Origin {
    ProjectCommand,
    ProjectSkill,
    UserCommand,
    PluginCommand,
    UserSkill,
}

#[derive(Serialize, Deserialize)]
pub(super) struct ResultData {
    pub id: String,
    pub success: bool,
    pub output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestions: Option<BTreeMap<String, Origin>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub descriptions: BTreeMap<String, String>,
}

pub(super) async fn read(
    roots: &std::collections::BTreeMap<String, PathBuf>,
    request: Request,
    agents: &[Agent],
) -> ResultData {
    let mut result = ResultData {
        id: request.id,
        success: false,
        suggestions: None,
        descriptions: BTreeMap::new(),
        output: "Project inspection disabled or invalid".into(),
    };
    if let View::Paths { paths } = &request.view {
        #[cfg(unix)]
        if request.view.valid()
            && std::env::var("FUNFLEET_PROJECT").as_deref() == Ok("1")
            && let Ok(Some(flags)) =
                tokio::time::timeout(Duration::from_secs(8), existing_paths(roots, paths)).await
        {
            result.output = serde_json::json!(flags).to_string();
            result.success = true;
        }
        return result;
    }
    if matches!(&request.view, View::WriteReview { .. }) {
        #[cfg(target_os = "linux")]
        if std::env::var("FUNFLEET_WRITES").as_deref() == Ok("1")
            && let Some(data) = write_runner::review(roots, &request.view).await
        {
            result.success = true;
            result.output = data;
        }
        return result;
    }
    if let View::WriteBaseline { workspace, path } = &request.view {
        if std::env::var("FUNFLEET_WRITES").as_deref() == Ok("1")
            && std::env::var("FUNFLEET_PROJECT").as_deref() == Ok("1")
            && let Some(root) = roots.get(workspace)
            && let Some((meta, _)) = write_source(root, path).await
        {
            result.success = true;
            result.output = meta.to_string();
        }
        return result;
    }
    let alias = match &request.view {
        View::CopilotModels { workspace }
        | View::GrokModels { workspace }
        | View::OpencodeModels { workspace, .. }
        | View::ForkSnapshot { workspace, .. }
        | View::LocalHistory { workspace, .. }
        | View::File { workspace, .. }
        | View::Git { workspace, .. }
        | View::References { workspace, .. }
        | View::Suggestions { workspace, .. } => workspace.as_str(),
        _ => "default",
    };
    let Some(root) = roots.get(alias) else {
        return result;
    };
    if let View::ForkSnapshot { native, turn, .. } = &request.view {
        if agents.contains(&Agent::Codex)
            && std::env::var("FUNFLEET_PROJECT").as_deref() == Ok("1")
            && std::env::var("FUNFLEET_CODEX_APP_SERVER").as_deref() == Ok("1")
            && uuid::Uuid::parse_str(native).is_ok()
            && let Ok(Ok(child)) = tokio::time::timeout(
                Duration::from_secs(8),
                codex::fork_snapshot(root, native, turn),
            )
            .await
        {
            result.success = true;
            result.output = child;
        }
        return result;
    }
    if let View::OpencodeModels { variants, .. } = request.view {
        if agents.contains(&Agent::Opencode)
            && std::env::var("FUNFLEET_PROJECT").as_deref() == Ok("1")
            && std::env::var("FUNFLEET_OPENCODE_MODELS").as_deref() == Ok("1")
        {
            let mut cmd = runner::agent_command(Agent::Opencode);
            cmd.current_dir(root)
                .arg("models")
                .env("OPENCODE_DISABLE_AUTOUPDATE", "1")
                .env("OPENCODE_DISABLE_MODELS_FETCH", "1")
                .env("NO_COLOR", "1");
            if variants {
                cmd.arg("--verbose");
            }
            let limit = if variants { 8388608 } else { 196608 };
            if let Ok((true, output)) =
                funfleet_core::capture(cmd, "", limit, Duration::from_secs(8)).await
            {
                result.output = if variants {
                    json!(opencode_variants(&output)).to_string()
                } else {
                    opencode_ids(&output).join("\n")
                };
                result.success = result.output.len() <= 196608;
                if !result.success {
                    result.output.clear();
                }
            }
        }
        return result;
    }
    let catalog_agent = match request.view {
        View::ClaudeModels => Some(Agent::Claude),
        View::PiModels => Some(Agent::Pi),
        View::CopilotModels { .. } => Some(Agent::Copilot),
        View::GrokModels { .. } => Some(Agent::Grok),
        View::AgyModels => Some(Agent::Antigravity),
        View::DshModels => Some(Agent::Dsh),
        View::KimiModels => Some(Agent::Kimi),
        _ => None,
    };
    if let Some(agent) = catalog_agent {
        if agents.contains(&agent)
            && std::env::var("FUNFLEET_PROJECT").as_deref() == Ok("1")
            && let Ok(Ok(data)) = tokio::time::timeout(Duration::from_secs(8), async {
                match agent {
                    Agent::Claude => runner::claude_models().await,
                    Agent::Kimi => kimi_models().await,
                    Agent::Antigravity => {
                        if std::env::var("FUNFLEET_AGY_MODELS").as_deref() != Ok("1") {
                            return Err(std::io::ErrorKind::PermissionDenied.into());
                        }
                        let mut cmd = runner::agent_command(agent);
                        cmd.current_dir(root)
                            .args(["--output-format=json", "models"]);
                        let (ok, raw) =
                            funfleet_core::capture(cmd, "", 196608, Duration::from_secs(8)).await?;
                        let rows = agy_models(&raw);
                        if !ok || rows.is_empty() {
                            return Err(std::io::ErrorKind::InvalidData.into());
                        }
                        Ok(json!(rows).to_string())
                    }
                    Agent::Dsh => acp::dsh_models(root).await,
                    Agent::Copilot => copilot_models(root).await,
                    Agent::Grok => {
                        let mut cmd = runner::agent_command(agent);
                        cmd.current_dir(root)
                            .arg("--cwd")
                            .arg(root)
                            .arg("models")
                            .env("NO_COLOR", "1");
                        let (ok, raw) =
                            funfleet_core::capture(cmd, "", 196608, Duration::from_secs(8)).await?;
                        if !ok {
                            return Err(std::io::ErrorKind::InvalidData.into());
                        }
                        Ok(json!(grok_models(&raw)).to_string())
                    }
                    _ => pi::models(root).await,
                }
            })
            .await
            && data.len() <= 196608
        {
            result.success = true;
            result.output = data;
        }
        return result;
    }
    if matches!(request.view, View::Quotas | View::QuotasWithoutKimi) {
        result.output.clear();
        if std::env::var("FUNFLEET_AGENT_QUOTAS").as_deref() == Ok("1") {
            let mut enabled = agents.to_vec();
            if matches!(request.view, View::QuotasWithoutKimi) {
                enabled.retain(|a| *a != Agent::Kimi);
            }
            result.output = runner::quotas(&enabled, root).await.to_string();
            result.success = true;
        }
        return result;
    }
    if let View::LocalHistory {
        agent,
        workspace,
        ids,
    } = &request.view
    {
        if std::env::var("FUNFLEET_PROJECT").as_deref() == Ok("1")
            && request.view.valid()
            && agents.contains(agent)
            && let Ok(data) = history::local_history(*agent, root, workspace, ids.as_deref()).await
        {
            result.success = true;
            result.output = data;
        }
        return result;
    }
    if !root.join(".git").exists()
        || std::env::var("FUNFLEET_PROJECT").as_deref() != Ok("1")
        || !request.view.valid()
    {
        return result;
    }
    let checkout;
    let root = match &request.view {
        View::File {
            worktree: Some(name),
            ..
        }
        | View::Git {
            worktree: Some(name),
            ..
        }
        | View::References {
            worktree: Some(name),
            ..
        }
        | View::Suggestions {
            worktree: Some(name),
            ..
        } => {
            let Ok(path) = worktree::prepare(root, name, true).await else {
                return result;
            };
            checkout = path;
            &checkout
        }
        _ => root,
    };
    let mut cmd = git(root);
    match &request.view {
        View::WriteReview { .. }
        | View::WriteBaseline { .. }
        | View::Paths { .. }
        | View::ForkSnapshot { .. }
        | View::OpencodeModels { .. }
        | View::CopilotModels { .. }
        | View::GrokModels { .. }
        | View::AgyModels
        | View::DshModels
        | View::KimiModels
        | View::ClaudeModels
        | View::PiModels
        | View::QuotasWithoutKimi
        | View::Quotas
        | View::LocalHistory { .. } => unreachable!(),
        View::File { path, limit, .. } => {
            result.output = if std::env::var("FUNFLEET_PROJECT_FILES").as_deref() != Ok("1") {
                "access-denied".into()
            } else {
                match read_file(root, path, *limit).await {
                    Ok(bytes) => {
                        use base64::Engine;
                        result.success = true;
                        base64::engine::general_purpose::STANDARD.encode(bytes)
                    }
                    Err(reason) => reason.into(),
                }
            };
            return result;
        }
        View::Git { diff: None, .. } => cmd.args([
            "status",
            "--porcelain=v2",
            "--branch",
            "--untracked-files=all",
            "--ignore-submodules=all",
        ]),
        View::Git {
            diff: Some(diff), ..
        } => {
            cmd.args([
                "--literal-pathspecs",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all",
            ]);
            if diff.staged {
                cmd.arg("--cached");
            }
            if let Some(path) = &diff.path {
                cmd.args(["--", path])
            } else {
                cmd.arg("--numstat")
            }
        }
        View::Status => cmd.args(["status", "--short", "--branch", "--ignore-submodules=all"]),
        View::Diff => cmd.args([
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=all",
            "HEAD",
            "--",
        ]),
        View::Suggestions { .. } => cmd.args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            ".agents/skills",
            ".agent/skills",
            "_agent/skills",
            "_agents/skills",
            ".grok/skills",
            ".grok/commands",
            ".github/skills",
            ".copilot/skills",
            ".dsh/skills",
            ".claude/skills",
            ".claude/commands",
            ".codex/skills",
            ".github/prompts",
            ".opencode/command",
        ]),
        View::References { .. } => cmd.args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ]),
        View::Files => cmd.args(["ls-tree", "-r", "--name-only", "HEAD"]),
        View::Show { path } => cmd.args(["cat-file", "blob", &format!("HEAD:{path}")]),
        View::Search { query } => cmd.args([
            "grep",
            "--no-textconv",
            "-n",
            "-I",
            "-F",
            "-e",
            query,
            "HEAD",
            "--",
        ]),
    };
    match funfleet_core::capture(cmd, "", 65536, Duration::from_secs(4)).await {
        Ok((ok, output)) => {
            result.success =
                ok || (matches!(request.view, View::Search { .. }) && output.is_empty());
            result.output = match request.view {
                View::Suggestions { agent, .. } if ok => {
                    let choices = suggestions(root, &output, agent);
                    let names = choices.keys().cloned().collect::<Vec<_>>().join("\0");
                    if std::env::var("FUNFLEET_SUGGESTION_DESCRIPTIONS").as_deref() == Ok("1") {
                        for (name, (_, path)) in choices.iter().take(256) {
                            if let Some(text) = description(path) {
                                result.descriptions.insert(name.clone(), text);
                            }
                        }
                    }
                    result.suggestions = Some(
                        choices
                            .into_iter()
                            .map(|(key, (origin, _))| (key, origin))
                            .collect(),
                    );
                    names
                }
                _ => output,
            };
        }
        Err(e) => result.output = e.to_string(),
    }
    result
}

type Choices = BTreeMap<String, (Origin, PathBuf)>;

fn description(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    if path.is_symlink() || !path.is_file() {
        return None;
    }
    std::fs::File::open(path)
        .ok()?
        .take(8192)
        .read_to_end(&mut bytes)
        .ok()?;
    let mut lines = bytes
        .split(|b| *b == b'\n')
        .map(|s| s.strip_suffix(b"\r").unwrap_or(s));
    if lines.next()? != b"---" {
        return None;
    }
    let mut desc = None;
    for line in lines {
        if line == b"---" {
            return desc;
        }
        if let Some(value) = line.strip_prefix(b"description:") {
            let value = std::str::from_utf8(value).ok()?.trim();
            // shortcut: accept single-line frontmatter only until multiline YAML is needed.
            let text = match value.chars().next()? {
                '"' => serde_json::from_str::<String>(value).ok()?,
                '\'' => value
                    .strip_prefix('\'')?
                    .strip_suffix('\'')?
                    .replace("''", "'"),
                '|' | '>' | '[' | '{' | '&' | '*' | '!' | '#' => return None,
                _ => value.split(" #").next()?.trim().to_owned(),
            };
            if desc.is_some()
                || text.is_empty()
                || text.len() > 512
                || text.chars().any(char::is_control)
            {
                return None;
            }
            desc = Some(text);
        }
    }
    None
}

pub(super) fn git(root: &std::path::Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "--no-pager",
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.quotePath=false",
        ]);
    cmd
}

async fn read_file(
    root: &std::path::Path,
    path: &str,
    limit: usize,
) -> Result<Vec<u8>, &'static str> {
    if !valid_path(path) {
        return Err("outside-workspace");
    }
    let mut cmd = git(root);
    cmd.args([
        "--literal-pathspecs",
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
        "--",
        path,
    ]);
    let (true, paths) = funfleet_core::capture(cmd, "", 4096, Duration::from_secs(4))
        .await
        .map_err(|_| "read-failed")?
    else {
        return Err("read-failed");
    };
    if paths != format!("{path}\0") {
        return Err("not-found");
    }
    read_regular(root, path, limit)
}

#[cfg(unix)]
async fn existing_paths(
    roots: &BTreeMap<String, PathBuf>,
    paths: &[String],
) -> Option<Vec<Option<bool>>> {
    let mut flags = vec![None; paths.len()];
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (index, path) in paths.iter().enumerate() {
        let path = path.strip_suffix('/').unwrap_or(path);
        let (alias, relative) = path.split_once('/').unwrap_or((path, ""));
        if let Some(root) = roots.get(alias) {
            if relative.is_empty() {
                flags[index] = Some(root.is_dir());
            } else {
                groups.entry(root).or_default().push((index, relative));
            }
        }
    }
    for (root, items) in groups {
        if !root.join(".git").exists() {
            return None;
        }
        let mut cmd = git(root);
        cmd.args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ]);
        let (true, output) = funfleet_core::capture(cmd, "", 65536, Duration::from_secs(4))
            .await
            .ok()?
        else {
            return None;
        };
        let mut visible = std::collections::HashSet::new();
        for file in output.split_terminator('\0') {
            visible.insert(file);
            for (i, _) in file.match_indices('/') {
                visible.insert(&file[..i]);
            }
        }
        for (index, path) in items {
            flags[index] = Some(
                visible.contains(path)
                    && open_project_path(root, path)
                        .and_then(|file| file.metadata().map_err(|_| "read-failed"))
                        .is_ok_and(|m| m.is_dir() || (m.is_file() && !paths[index].ends_with('/'))),
            );
        }
    }
    Some(flags)
}

#[cfg(unix)]
fn open_project_path(root: &std::path::Path, path: &str) -> Result<std::fs::File, &'static str> {
    use std::{
        fs::File,
        os::fd::{AsRawFd, FromRawFd},
    };
    let mut file = File::open(root).map_err(|_| "access-denied")?;
    let mut parts = path.split('/').peekable();
    while let Some(part) = parts.next() {
        let name = std::ffi::CString::new(part).map_err(|_| "outside-workspace")?;
        let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        if parts.peek().is_some() {
            flags |= libc::O_DIRECTORY;
        }
        // Resolve each component relative to the held directory, even if renamed concurrently.
        let fd = unsafe { libc::openat(file.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err("access-denied");
        }
        // openat returned a new owned descriptor.
        file = unsafe { File::from_raw_fd(fd) };
    }
    Ok(file)
}

#[cfg(unix)]
pub(super) fn read_regular(
    root: &std::path::Path,
    path: &str,
    limit: usize,
) -> Result<Vec<u8>, &'static str> {
    use std::{io::Read, os::unix::fs::MetadataExt};
    let file = open_project_path(root, path)?;
    let meta = file.metadata().map_err(|_| "read-failed")?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err("not-regular-file");
    }
    if meta.len() > limit as u64 {
        return Err("too-large");
    }
    let mut bytes = Vec::new();
    (&file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read-failed")?;
    if bytes.len() as u64 != meta.len()
        || file.metadata().and_then(|m| m.modified()).ok() != meta.modified().ok()
    {
        return Err("file-changed");
    }
    Ok(bytes)
}
#[cfg(not(unix))]
fn read_regular(_: &std::path::Path, _: &str, _: usize) -> Result<Vec<u8>, &'static str> {
    Err("access-denied")
}

pub(super) async fn claude_command(root: &std::path::Path, prompt: &str) -> Option<String> {
    if !prompt.starts_with('/')
        || std::env::var("FUNFLEET_CLAUDE_COMMANDS").as_deref() != Ok("1")
        || std::env::var("FUNFLEET_PROJECT").as_deref() != Ok("1")
        || !root.join(".git").exists()
    {
        return None;
    }
    let (command, args) = prompt
        .split_once(char::is_whitespace)
        .unwrap_or((prompt, ""));
    let name = command.strip_prefix('/')?;
    if name.len() > 256
        || !name
            .split(':')
            .all(|part| hub::valid_model(part) && !part.starts_with('.'))
    {
        return None;
    }
    let relative = format!(".claude/commands/{}.md", name.replace(':', "/"));
    let raw = String::from_utf8(read_file(root, &relative, 32768).await.ok()?).ok()?;
    if raw.contains('\0') {
        return None;
    }
    expand(&raw.replace("\r\n", "\n"), args.trim_start())
}

// Only plain templates. Never evaluate shell substitutions or change tool permissions.
fn expand(raw: &str, args: &str) -> Option<String> {
    let body = if let Some(rest) = raw.strip_prefix("---\n") {
        let (header, body) = rest.split_once("\n---\n")?;
        if !header
            .lines()
            .all(|line| line.starts_with("description:") || line.starts_with("argument-hint:"))
        {
            return None;
        }
        body
    } else {
        raw
    }
    .trim();
    if body.is_empty() || body.contains("!`") || body.contains("$ARGUMENTS[") {
        return None;
    }
    let expanded = match body.matches("$ARGUMENTS").count() {
        0 => format!("{body}\n{args}"),
        1 => body.replacen("$ARGUMENTS", args, 1),
        _ => return None,
    };
    Some(format!("Project command instructions:\n{expanded}"))
}

fn suggestions(root: &std::path::Path, paths: &str, agent: Agent) -> Choices {
    let mut choices = BTreeMap::new();
    for path in paths.split_terminator('\0') {
        let parts = path.split('/').collect::<Vec<_>>();
        let mut entry = root.to_path_buf();
        if parts.iter().any(|part| {
            if part.contains([':', '\\']) || matches!(*part, "" | "." | "..") {
                return true;
            }
            entry.push(part);
            entry.is_symlink()
        }) || !entry.is_file()
        {
            continue;
        }
        let (prefix, name) = match parts.as_slice() {
            [config, "skills", name, "SKILL.md"]
                if *config == ".agents"
                    || matches!(
                        (agent, *config),
                        (Agent::Codex, ".codex")
                            | (Agent::Claude, ".claude")
                            | (Agent::Dsh, ".dsh")
                            | (Agent::Grok, ".grok")
                            | (Agent::Copilot, ".github" | ".copilot")
                            | (Agent::Antigravity, ".agent" | "_agent" | "_agents")
                    ) =>
            {
                (if agent == Agent::Claude { "/" } else { "$" }, Some(*name))
            }
            [config, commands, folders @ .., file]
                if matches!(
                    (agent, *config, *commands),
                    (Agent::Claude, ".claude", "commands")
                        | (Agent::Grok, ".grok", "commands")
                        | (Agent::Opencode, ".opencode", "command")
                ) =>
            {
                if let Some(name) = file.strip_suffix(".md") {
                    let segments = folders.iter().copied().chain(std::iter::once(name));
                    if segments
                        .clone()
                        .all(|s| hub::valid_model(s) && !s.starts_with('.'))
                    {
                        choices.insert(
                            format!("/{}", segments.collect::<Vec<_>>().join(":")),
                            (Origin::ProjectCommand, entry),
                        );
                    }
                }
                continue;
            }
            [".github", "prompts", file] if agent == Agent::Copilot => {
                ("/", file.strip_suffix(".prompt.md"))
            }
            _ => continue,
        };
        if let Some(name) = name.filter(|name| hub::valid_model(name) && !name.starts_with('.')) {
            choices.insert(
                format!("{prefix}{name}"),
                (
                    if agent == Agent::Copilot && prefix == "/" {
                        Origin::ProjectCommand
                    } else {
                        Origin::ProjectSkill
                    },
                    entry,
                ),
            );
        }
    }
    if std::env::var("FUNFLEET_USER_SUGGESTIONS").as_deref() == Ok("1")
        && let Some(home) = std::env::home_dir()
    {
        let prefix = if agent == Agent::Claude { "/" } else { "$" };
        let mut remaining = 512;
        let shared = home.join(".agents");
        if !shared.is_symlink() {
            scan_user(
                &shared.join("skills"),
                prefix,
                true,
                &mut choices,
                &mut remaining,
            );
            if agent == Agent::Grok {
                scan_user(
                    &shared.join("commands"),
                    "/",
                    false,
                    &mut choices,
                    &mut remaining,
                );
            }
        }
        let configured = |key: &str, default: &str| {
            std::env::var_os(key)
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(default))
        };
        let config = match agent {
            Agent::Codex => configured("CODEX_HOME", ".codex"),
            Agent::Claude => configured("CLAUDE_CONFIG_DIR", ".claude"),
            Agent::Grok => configured("GROK_HOME", ".grok"),
            Agent::Dsh => configured("DSH_HOME", ".dsh"),
            Agent::Copilot => home.join(".copilot"),
            Agent::Antigravity => {
                let base = home.join(".gemini");
                if base.is_symlink() {
                    return choices;
                }
                let cli = base.join("antigravity-cli");
                if !cli.is_symlink() {
                    scan_user(
                        &cli.join("skills"),
                        prefix,
                        true,
                        &mut choices,
                        &mut remaining,
                    );
                }
                base.join("config")
            }
            Agent::Opencode => {
                let base = configured("XDG_CONFIG_HOME", ".config");
                let dir = base.join("opencode");
                if base.is_absolute() && !base.is_symlink() && !dir.is_symlink() {
                    scan_user(
                        &dir.join("command"),
                        "/",
                        false,
                        &mut choices,
                        &mut remaining,
                    );
                }
                return choices;
            }
            _ => return choices,
        };
        if config.is_absolute() && !config.is_symlink() {
            scan_user(
                &config.join("skills"),
                prefix,
                true,
                &mut choices,
                &mut remaining,
            );
            if agent == Agent::Claude {
                scan_user(
                    &config.join("commands"),
                    "/",
                    false,
                    &mut choices,
                    &mut remaining,
                );
            }
            if matches!(agent, Agent::Claude | Agent::Codex) {
                scan_plugins(&config, agent, &mut choices, &mut remaining);
            }
        }
    }
    choices
}

pub(super) fn valid_plugin(name: &str) -> bool {
    let valid = |s: &str| hub::valid_model(s) && !s.contains(':') && !s.starts_with('.');
    match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, plugin)| valid(scope) && valid(plugin)),
        None => valid(name),
    }
}

fn scan_plugins(
    config: &std::path::Path,
    agent: Agent,
    choices: &mut Choices,
    remaining: &mut usize,
) {
    use std::io::Read;
    let plugins = config.join("plugins");
    let cache = plugins.join("cache");
    let index = plugins.join("installed_plugins.json");
    if plugins.is_symlink() || cache.is_symlink() || index.is_symlink() || !index.is_file() {
        return;
    }
    let Ok(file) = std::fs::File::open(index) else {
        return;
    };
    let mut data = Vec::new();
    if file.take(1048577).read_to_end(&mut data).is_err() || data.len() > 1048576 {
        return;
    }
    let Ok(index) = serde_json::from_slice::<serde_json::Value>(&data) else {
        return;
    };
    let Some(entries) = index["plugins"].as_object() else {
        return;
    };
    for (key, versions) in entries {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        let name = key
            .rsplit_once('@')
            .filter(|(name, _)| !name.is_empty())
            .map_or(key.as_str(), |(name, _)| name);
        if !valid_plugin(name) {
            continue;
        }
        let latest = versions.as_array().into_iter().flatten().max_by_key(|v| {
            v["lastUpdated"]
                .as_str()
                .or_else(|| v["installedAt"].as_str())
                .and_then(|s| {
                    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                        .ok()
                })
        });
        let Some(dir) = latest
            .and_then(|v| v["installPath"].as_str())
            .map(std::path::Path::new)
        else {
            continue;
        };
        let Ok(relative) = dir.strip_prefix(&cache) else {
            continue;
        };
        let mut base = cache.clone();
        if relative.as_os_str().is_empty()
            || relative.components().any(|part| {
                if !matches!(part, std::path::Component::Normal(_)) {
                    return true;
                }
                base.push(part);
                base.is_symlink()
            })
        {
            continue;
        }
        let mut found = BTreeMap::new();
        scan_user(
            &base.join("skills"),
            if agent == Agent::Claude { "/" } else { "$" },
            true,
            &mut found,
            remaining,
        );
        if agent == Agent::Claude {
            scan_user(
                &base.join("commands"),
                &format!("/{name}:"),
                false,
                &mut found,
                remaining,
            );
        }
        for (label, (origin, path)) in found {
            choices.entry(label).or_insert((
                match origin {
                    Origin::UserCommand => Origin::PluginCommand,
                    _ => origin,
                },
                path,
            ));
        }
    }
}

fn scan_user(
    dir: &std::path::Path,
    prefix: &str,
    skills: bool,
    choices: &mut Choices,
    remaining: &mut usize,
) {
    if dir.is_symlink() || prefix.len() > 100 || *remaining == 0 {
        return;
    }
    let Ok(entries) = dir.read_dir() else { return };
    for entry in entries.flatten() {
        if *remaining == 0 {
            break;
        }
        *remaining -= 1;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') || name.contains(':') || !hub::valid_model(&name) {
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if skills && kind.is_dir() {
            let file = entry.path().join("SKILL.md");
            if !file.is_symlink() && file.is_file() {
                choices
                    .entry(format!("{prefix}{name}"))
                    .or_insert((Origin::UserSkill, file));
            }
        } else if !skills && kind.is_dir() {
            scan_user(
                &entry.path(),
                &format!("{prefix}{name}:"),
                false,
                choices,
                remaining,
            );
        } else if !skills
            && kind.is_file()
            && let Some(command) = name.strip_suffix(".md")
        {
            choices
                .entry(format!("{prefix}{command}"))
                .or_insert((Origin::UserCommand, entry.path()));
        }
    }
}

#[cfg(test)]
#[test]
fn static_command_templates() {
    assert!(expand("---\nallowed-tools: Bash\n---\nrun", "").is_none());
    assert!(expand("!`date`", "").is_none());
    assert!(expand("---\ndescription: incomplete", "").is_none());
    assert!(
        expand("check $ARGUMENTS", "$USER")
            .unwrap()
            .ends_with("check $USER")
    );
}

pub(super) fn opencode_ids(raw: &str) -> Vec<&str> {
    raw.lines()
        .filter(|id| id.contains('/') && hub::valid_agent_model(Agent::Opencode, id))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .take(512)
        .collect()
}

#[test]
fn opencode_models_only_include_provider_ids() {
    assert_eq!(
        opencode_ids(
            "provider/model\nprovider/model\nwarning: x/y\n../bad\nhttps://example.com\nother"
        ),
        ["provider/model"]
    );
}

async fn kimi_models() -> std::io::Result<String> {
    let mut cmd = runner::agent_command(Agent::Kimi);
    cmd.current_dir(std::env::home_dir().ok_or(std::io::ErrorKind::NotFound)?)
        .args(["provider", "list", "--json"]);
    let (ok, raw) = funfleet_core::capture(cmd, "", 196608, Duration::from_secs(8)).await?;
    if !ok {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let data: Value = serde_json::from_str(&raw)?;
    let mut entries = Vec::new();
    if let Some(rows) = data.as_array() {
        return Ok(json!(model_aliases(Agent::Kimi, rows)).to_string());
    }
    if let Some(models) = data["models"].as_object() {
        for (alias, entry) in models {
            if entry.is_object() {
                entries.push(json!({"modelId":alias}));
            }
        }
    }
    Ok(json!(model_aliases(Agent::Kimi, &entries)).to_string())
}

pub(super) fn model_aliases(agent: Agent, rows: &[Value]) -> Vec<Value> {
    rows.iter()
        .filter_map(|item| {
            ["modelId", "alias", "id"]
                .into_iter()
                .find_map(|k| item[k].as_str())
        })
        .filter(|id| hub::valid_agent_model(agent, id))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .take(512)
        .map(|id| json!({"modelId":id}))
        .collect()
}

#[test]
fn kimi_only_returns_model_aliases() {
    assert_eq!(
        model_aliases(
            Agent::Kimi,
            &[
                json!({"alias":"demo","apiKey":"hidden","baseURL":"private"}),
                json!({"id":"demo"}),
                json!({"id":"../private"})
            ]
        ),
        [json!({"modelId":"demo"})]
    );
}

fn grok_models(output: &str) -> Vec<Value> {
    let mut listing = false;
    let mut rows = Vec::new();
    for line in output.lines().map(str::trim) {
        if line == "Available models:" {
            listing = true;
        } else if let Some(id) = line.strip_prefix("Default model:") {
            rows.push(json!({"modelId":id.trim()}));
        } else if listing && let Some(id) = line.strip_prefix('*') {
            rows.push(json!({"modelId":id.trim_end_matches(" (default)").trim()}));
        }
    }
    model_aliases(Agent::Grok, &rows)
}

#[test]
fn grok_model_list_ignores_unrelated_text() {
    assert_eq!(
        grok_models(
            "* hidden\nDefault model: test\nAvailable models:\n * test (default)\n * other\n * ../invalid"
        ),
        [json!({"modelId":"other"}), json!({"modelId":"test"})]
    );
}

async fn copilot_models(root: &std::path::Path) -> std::io::Result<String> {
    if std::env::var("FUNFLEET_COPILOT_MODELS").as_deref() != Ok("1") {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    if let Some(path) = std::env::var_os("COPILOT_PROVIDERS_CONFIG") {
        let path = PathBuf::from(path);
        let invalid = std::io::ErrorKind::InvalidData;
        let parent = path.parent().filter(|p| p.is_absolute()).ok_or(invalid)?;
        let file = path.file_name().and_then(|n| n.to_str()).ok_or(invalid)?;
        let data = read_regular(parent, file, 1048576).map_err(|_| invalid)?;
        let config: Value = serde_json::from_slice(&data)?;
        let models = configured_copilot_models(&config);
        if models.is_empty() {
            return Err(invalid.into());
        }
        return Ok(json!(models).to_string());
    }
    let mut cmd = runner::agent_command(Agent::Copilot);
    cmd.current_dir(root)
        .args(["--headless", "--stdio", "--no-auto-update"]);
    let mut pipe = funfleet_core::Lines::spawn(cmd, 1048576)?;
    pipe.send_frame(br#"{"jsonrpc":"2.0","id":1,"method":"models.list","params":{}}"#)
        .await?;
    for _ in 0..32 {
        let reply: Value = serde_json::from_slice(&pipe.receive_frame().await?)?;
        if reply.get("id").is_none() {
            continue;
        }
        if reply["id"] != 1 || reply.get("method").is_some() || reply.get("error").is_some() {
            break;
        }
        let result = &reply["result"];
        let rows = result
            .as_array()
            .or_else(|| result.get("models")?.as_array())
            .ok_or(std::io::ErrorKind::InvalidData)?;
        return Ok(json!(model_aliases(Agent::Copilot, rows)).to_string());
    }
    Err(std::io::ErrorKind::InvalidData.into())
}

fn agy_models(output: &str) -> Vec<Value> {
    for line in output.lines() {
        if let Ok(value) = serde_json::from_str::<Value>(line)
            && let Some(Value::Array(rows)) = value.pointer("/command/data/models")
        {
            let ids: Vec<_> = rows
                .iter()
                .filter_map(|row| row["id"].as_str())
                .map(|id| json!({"id":id}))
                .collect();
            return model_aliases(Agent::Antigravity, &ids);
        }
    }
    vec![]
}

#[test]
fn agy_only_reads_structured_model_ids() {
    assert_eq!(
        agy_models(
            r#"Please sign in
{"command":{"data":{"models":[{"id":"gemini-3.5","label":"hidden"},{"id":"gemini-3.5"},{"id":"bad id"},{"alias":"private"}]}}}"#
        ),
        vec![json!({"modelId":"gemini-3.5"})]
    );
    assert!(agy_models("Authentication required").is_empty());
}

fn configured_copilot_models(config: &Value) -> Vec<Value> {
    let rows: Vec<_> = config["models"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|model| {
            let provider = model["provider"].as_str()?;
            let id = model["id"].as_str()?;
            if provider.contains('/') || id.contains('/') {
                return None;
            }
            Some(json!({"modelId":format!("{provider}/{id}")}))
        })
        .collect();
    model_aliases(Agent::Copilot, &rows)
}

#[test]
fn copilot_config_only_returns_qualified_ids() {
    let config = json!({"providers":[{"apiKey":"hidden"}],"models":[{"provider":"custom","id":"demo","apiKey":"hidden"},{"provider":"../bad","id":"demo"},{"id":"orphan"}]});
    assert_eq!(
        configured_copilot_models(&config),
        vec![json!({"modelId":"custom/demo"})]
    );
}

pub(super) fn filter_variants(map: &Value) -> Value {
    let mut result = json!({});
    if let Some(models) = map.as_object() {
        for (model, variants) in models.iter().take(512) {
            if !model.contains('/') || !hub::valid_agent_model(Agent::Opencode, model) {
                continue;
            }
            let mut ids = Vec::new();
            for variant in variants
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if hub::valid_model(variant) && !ids.contains(&variant) {
                    ids.push(variant);
                }
                if ids.len() == 32 {
                    break;
                }
            }
            if !ids.is_empty() {
                result[model] = json!(ids);
            }
        }
    }
    result
}

// OpenCode prints each provider/model on its own line followed by a pretty-printed object.
fn opencode_variants(raw: &str) -> Value {
    let mut map = json!({});
    let mut lines = raw.lines();
    while let Some(id) = lines.next() {
        if !id.contains('/') || !hub::valid_agent_model(Agent::Opencode, id) {
            continue;
        }
        let mut object = String::new();
        for line in lines.by_ref() {
            object.push_str(line);
            object.push('\n');
            if line == "}" {
                break;
            }
        }
        if let Ok(model) = serde_json::from_str::<Value>(&object) {
            map[id] = match &model["variants"] {
                Value::Object(entries) => json!(entries.keys().collect::<Vec<_>>()),
                Value::Array(entries) => json!(
                    entries
                        .iter()
                        .filter_map(|v| v["id"].as_str())
                        .collect::<Vec<_>>()
                ),
                _ => continue,
            };
        }
    }
    filter_variants(&map)
}

#[test]
fn opencode_variants_only_returns_valid_ids() {
    let raw = r#"demo/model
{
  "variants": {"high":{"token":"secret"},"bad id":{}}
}
demo/next
{
  "variants": [{"id":"medium"},{"id":"medium"}]
}"#;
    assert_eq!(
        opencode_variants(raw),
        json!({"demo/model":["high"],"demo/next":["medium"]})
    );
}
