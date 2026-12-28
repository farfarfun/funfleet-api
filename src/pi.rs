use super::*;
use serde_json::{Value, json};
use std::{io, time::Duration};
use tokio::{process::Command, sync::watch};

async fn run(
    cmd: Command,
    task: &Task,
    progress: &watch::Sender<String>,
    usage: &mut Option<Usage>,
) -> io::Result<String> {
    let mut io = funfleet_core::Lines::spawn(cmd, 1048576)?;
    io.send(br#"{"type":"get_state","id":"state"}"#).await?;
    let session = loop {
        let event: Value = serde_json::from_slice(&io.receive().await?)?;
        if event["type"] == "response" && event["id"] == "state" {
            let id = event["data"]["sessionId"]
                .as_str()
                .filter(|s| uuid::Uuid::parse_str(s).is_ok())
                .ok_or_else(|| io::Error::other("missing Pi session ID"))?;
            if task
                .resume
                .as_deref()
                .is_some_and(|expected| expected != id)
            {
                return Err(io::Error::other("Pi session mismatch"));
            }
            break id.to_string();
        }
    };
    let mut clock = tools::GenerationClock::start();
    io.send(&serde_json::to_vec(
        &json!({"type":"prompt","id":"prompt","message":task.prompt,"images":task.files.iter().map(attachments::File::image).collect::<Vec<_>>()}),
    )?)
    .await?;
    loop {
        let event: Value = serde_json::from_slice(&io.receive().await?)?;
        match event["type"].as_str() {
            Some("response") if event["success"] == false => {
                return Err(io::Error::other(
                    event["error"]
                        .as_str()
                        .unwrap_or("Pi rejected prompt")
                        .to_owned(),
                ));
            }
            Some("message_start") if event["message"]["role"] == "assistant" => {
                clock = tools::GenerationClock::start();
            }
            Some("message_update") => {
                let update = &event["assistantMessageEvent"];
                if update["type"] == "text_delta"
                    && let Some(text) = update["delta"].as_str()
                {
                    if progress.borrow().len() + text.len() > 196608 {
                        return Err(io::Error::other("output limit exceeded"));
                    }
                    progress.send_modify(|s| s.push_str(text));
                }
            }
            Some("message_end") if event["message"]["stopReason"] == "error" => {
                return Err(io::Error::other(
                    event["message"]["errorMessage"]
                        .as_str()
                        .unwrap_or("Pi error")
                        .to_owned(),
                ));
            }
            Some("message_end") if event["message"]["role"] == "assistant" => {
                *usage = Usage::parse(&event["message"]["usage"], Agent::Pi);
                if let Some(u) = usage.as_mut() {
                    u.generation_ms = clock.millis();
                }
            }
            Some("agent_settled") => {
                if event["aborted"] == true || progress.borrow().is_empty() {
                    return Err(io::Error::other("Pi stopped without a complete response"));
                }
                return Ok(session);
            }
            _ => {}
        }
    }
}

pub(super) async fn execute(
    mut cmd: Command,
    task: Task,
    progress: watch::Sender<String>,
) -> Report {
    cmd.args(["--mode", "rpc", "--no-tools", "--no-extensions", "--no-mcp"]);
    if let Some(id) = &task.resume {
        cmd.args(["--session", id]);
    }
    if let Some(model) = &task.model {
        cmd.args(["--model", model]);
    }
    if let Some(effort) = &task.effort {
        cmd.args(["--thinking", effort]);
    }
    let mut usage = None;
    let result = tokio::time::timeout(
        Duration::from_secs(300),
        run(cmd, &task, &progress, &mut usage),
    )
    .await
    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
    let (success, output, resume) = match result {
        Ok(id) => (true, progress.borrow().clone(), Some(id)),
        Err(e) => (false, e.to_string().chars().take(4096).collect(), None),
    };
    Report {
        codex_turn: None,
        resolved_questions: vec![],
        questions: Vec::new(),
        usage,
        id: task.id,
        success,
        output,
        resume,
    }
}

pub(super) async fn models(root: &std::path::Path) -> io::Result<String> {
    let mut cmd = runner::agent_command(Agent::Pi);
    cmd.current_dir(root).args([
        "--mode",
        "rpc",
        "--no-session",
        "--no-tools",
        "--no-extensions",
        "--no-mcp",
        "--no-skills",
        "--no-prompt-templates",
    ]);
    let mut io = funfleet_core::Lines::spawn(cmd, 4 * 1024 * 1024)?;
    io.send(br#"{"type":"get_available_models","id":"models"}"#)
        .await?;
    loop {
        let event: Value = serde_json::from_slice(&io.receive().await?)?;
        if event["type"] != "response" || event["id"] != "models" {
            continue;
        }
        if event["command"] != "get_available_models" || event["success"] != true {
            return Err(io::Error::other("Pi model request failed"));
        }
        let models = event["data"]["models"]
            .as_array()
            .ok_or_else(|| io::Error::other("Invalid Pi catalog"))?;
        return Ok(serde_json::to_string(&catalog(models))?);
    }
}

const LEVELS: [&str; 7] = ["off", "minimal", "low", "medium", "high", "xhigh", "max"];

pub(super) fn levels(model: &Value) -> Vec<&'static str> {
    LEVELS
        .into_iter()
        .filter(|level| match model["thinkingLevelMap"].get(*level) {
            Some(v) => v.is_string(),
            None => !matches!(*level, "xhigh" | "max"),
        })
        .collect()
}

// Pi model records can include provider endpoints and headers. Forward only picker fields.
pub(super) fn catalog(models: &[Value]) -> Vec<Value> {
    models
        .iter()
        .filter_map(|model| {
            let provider = model["provider"].as_str()?;
            let id = model["modelId"].as_str().or_else(|| model["id"].as_str())?;
            if !hub::valid_agent_model(Agent::Pi, &format!("{provider}/{id}"))
                || provider.contains('/')
            {
                return None;
            }
            let mut row = json!({"provider":provider,"modelId":id});
            if let Some(reasoning) = model["reasoning"].as_bool() {
                row["reasoning"] = json!(reasoning);
            }
            if let Some(size) = model["contextWindow"]
                .as_u64()
                .filter(|v| (1..=1_000_000_000).contains(v))
            {
                row["contextWindow"] = json!(size);
            }
            for level in LEVELS {
                if let Some(mapping) = model["thinkingLevelMap"].get(level)
                    && (mapping.is_null() || mapping.as_str().is_some_and(hub::valid_model))
                {
                    row["thinkingLevelMap"][level] = mapping.clone();
                }
            }
            Some(row)
        })
        .take(512)
        .collect()
}

#[test]
fn catalog_drops_provider_configuration() {
    let raw = [
        json!({"id":"sonnet","provider":"anthropic","baseUrl":"private","headers":{"authorization":"private"},"reasoning":true,"contextWindow":123}),
        json!({"id":"../private","provider":"anthropic"}),
        json!({"id":"sonnet","provider":"-flag"}),
    ];
    let safe = catalog(&raw);
    assert_eq!(
        safe,
        vec![
            json!({"modelId":"sonnet","provider":"anthropic","reasoning":true,"contextWindow":123})
        ]
    );
    assert_eq!(catalog(&safe), safe);
}

#[test]
fn thinking_levels_require_explicit_opt_in() {
    let record = json!({"id":"demo","provider":"local","thinkingLevelMap":{"low":null,"max":"max","custom":"private"}});
    let safe = catalog(&[record]);
    assert_eq!(
        levels(&safe[0]),
        ["off", "minimal", "medium", "high", "max"]
    );
    assert!(!safe[0].to_string().contains("private"));
    assert_eq!(
        levels(&Value::Null),
        ["off", "minimal", "low", "medium", "high"]
    );
}
