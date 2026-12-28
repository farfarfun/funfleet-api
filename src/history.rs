use super::*;
use serde_json::Value;
use std::{env, io::Read, path::Path};

#[derive(Serialize, Deserialize, PartialEq)]
pub(super) struct Turn {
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
    import_at(agent, root, path, None).await
}

pub async fn import_workspace(agent: &str, alias: &str, path: &Path) -> Result<String, Error> {
    let root = runner::workspace_aliases()?
        .remove(alias)
        .ok_or("unknown workspace alias")?;
    import_at(agent, &root, path, Some(alias.to_owned())).await
}

async fn import_at(
    agent: &str,
    root: &Path,
    path: &Path,
    workspace: Option<String>,
) -> Result<String, Error> {
    let agent = match agent {
        "codex" => Agent::Codex,
        "claude" => Agent::Claude,
        "pi" => Agent::Pi,
        _ => return Err("unsupported transcript".into()),
    };
    let token = env::var("FUNFLEET_RUNNER_TOKEN")?;
    let root = root.canonicalize()?;
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() || !root.is_dir() {
        return Err("expected workspace directory and transcript file".into());
    }
    let mut input = String::new();
    file.take(16777217).read_to_string(&mut input)?;
    if input.len() > 16777216 {
        return Err("transcript exceeds 16 MiB".into());
    }
    let mut native = None;
    let mut previous = Value::Null;
    let mut turns = Vec::<Turn>::new();
    for line in input.lines().filter(|s| !s.trim().is_empty()) {
        let row: Value = serde_json::from_str(line)?;
        let kind = row["type"].as_str().unwrap_or_default();
        if agent == Agent::Pi && kind != "session" {
            if native.is_none() || !row["id"].is_string() || row["parentId"] != previous {
                return Err("non-linear Pi history requires explicit branch selection".into());
            }
            previous = row["id"].clone();
        }
        let payload = &row["payload"];
        let meta = match (agent, kind) {
            (Agent::Pi, "session") => {
                if native.is_some() || !row["parentSession"].is_null() {
                    return Err("unsupported Pi fork".into());
                }
                Some((&row["id"], &row["cwd"]))
            }
            (Agent::Codex, "session_meta") => {
                if !payload["forked_from_id"].is_null() {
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
        let text = content(body);
        if text.trim().is_empty() {
            continue;
        }
        match role {
            Some("user") => turns.push(Turn {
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
    if !body.valid() {
        return Err("empty, incomplete or oversized transcript".into());
    }
    let (client, base) = runner::connection()?;
    let result: Value = client
        .post(base.join(if body.workspace.is_some() {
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
        matches!(self.agent, Agent::Codex | Agent::Claude | Agent::Pi)
            && uuid::Uuid::parse_str(&self.native).is_ok_and(|id| id.to_string() == self.native)
            && (1..=500).contains(&self.turns.len())
            && self
                .turns
                .last()
                .is_some_and(|t| !t.output.trim().is_empty())
            && self.turns.iter().all(|t| {
                !t.prompt.trim().is_empty() && t.prompt.len() <= 16384 && t.output.len() <= 196608
            })
    }
}
