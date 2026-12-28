use super::*;
use std::{path::PathBuf, time::Duration};
use tokio::process::Command;

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum View {
    Status,
    Diff,
    Files,
    References { workspace: String },
    Show { path: String },
    Search { query: String },
}

impl View {
    pub fn valid(&self) -> bool {
        match self {
            View::References { workspace } => !workspace.is_empty() && workspace.len() <= 64,
            View::Show { path } => {
                !path.is_empty()
                    && path.len() <= 1024
                    && !path.contains(['\0', '\n', '\r', '\\', ':'])
                    && path.split('/').all(|p| !matches!(p, "" | "." | ".."))
            }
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
pub(super) struct ResultData {
    pub id: String,
    pub success: bool,
    pub output: String,
}

pub(super) async fn read(
    roots: &std::collections::BTreeMap<String, PathBuf>,
    request: Request,
) -> ResultData {
    let mut result = ResultData {
        id: request.id,
        success: false,
        output: "Project inspection disabled or invalid".into(),
    };
    let alias = match &request.view {
        View::References { workspace } => workspace.as_str(),
        _ => "default",
    };
    let Some(root) = roots.get(alias) else {
        return result;
    };
    if !root.join(".git").exists()
        || std::env::var("FUNFLEET_PROJECT").as_deref() != Ok("1")
        || !request.view.valid()
    {
        return result;
    }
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
    match &request.view {
        View::Status => cmd.args(["status", "--short", "--branch", "--ignore-submodules=all"]),
        View::Diff => cmd.args([
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=all",
            "HEAD",
            "--",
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
            result.output = output;
        }
        Err(e) => result.output = e.to_string(),
    }
    result
}
