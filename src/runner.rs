use super::*;
use reqwest::{Client, Url};
use serde_json::Value;
use std::{env, path::PathBuf, time::Duration};
use tokio::{process::Command, sync::watch, time::sleep};

#[derive(Default)]
struct Transcript {
    clock: Option<tools::GenerationClock>,
    usage: Option<Usage>,
    expected_codex_thread: Option<String>,
    resume: Option<String>,
    output: String,
    failed: bool,
    streamed: bool,
}

impl Transcript {
    fn accept(&mut self, line: &[u8], tools: &tools::Updates) {
        let Ok(event) = serde_json::from_slice::<Value>(line) else {
            return;
        };
        // A missing rollout can make exec start a new thread. Never stream it into the old one.
        if let Some(expected) = self.expected_codex_thread.as_deref() {
            if event["type"] == "thread.started" {
                if self.failed || event["thread_id"].as_str() != Some(expected) {
                    self.failed = true;
                    self.resume = None;
                    return;
                }
            } else if self.resume.is_none() {
                return;
            }
        }
        let text = match event["type"].as_str() {
            Some("turn.started") => {
                self.clock = Some(tools::GenerationClock::start());
                None
            }
            Some("thread.started") => {
                self.resume = event["thread_id"].as_str().map(String::from);
                None
            }
            Some("item.completed") if event["item"]["type"] == "agent_message" => {
                event["item"]["text"].as_str()
            }
            Some("item.started" | "item.completed")
                if matches!(
                    event["item"]["type"].as_str(),
                    Some("command_execution" | "mcp_tool_call" | "file_change" | "web_search")
                ) =>
            {
                let item = &event["item"];
                if let Some(clock) = self.clock.as_mut() {
                    clock.tool(&item["id"], event["type"] == "item.started");
                }
                let status =
                    item["status"]
                        .as_str()
                        .unwrap_or(if event["type"] == "item.completed" {
                            "completed"
                        } else {
                            "in_progress"
                        });
                tools::record(
                    tools,
                    &item["id"],
                    item["tool"].as_str().or_else(|| item["type"].as_str()),
                    status,
                    item,
                    None,
                );
                None
            }
            Some("stream_event") => {
                let nested = &event["event"];
                if nested["type"] == "message_start" {
                    self.streamed = false;
                }
                if nested["type"] == "content_block_delta"
                    && nested["delta"]["type"] == "text_delta"
                    && let Some(text) = nested["delta"]["text"].as_str()
                {
                    self.streamed = true;
                    self.output.push_str(text);
                }
                None
            }
            Some("assistant" | "user") => {
                if let Some(blocks) = event["message"]["content"].as_array() {
                    for block in blocks {
                        if block["type"] == "tool_use" {
                            tools::record(
                                tools,
                                &block["id"],
                                block["name"].as_str(),
                                "in_progress",
                                block,
                                event["parent_tool_use_id"].as_str(),
                            );
                        } else if block["type"] == "tool_result" {
                            tools::record(
                                tools,
                                &block["tool_use_id"],
                                None,
                                if block["is_error"] == true {
                                    "failed"
                                } else {
                                    "completed"
                                },
                                block,
                                event["parent_tool_use_id"].as_str(),
                            );
                        }
                        if event["type"] == "assistant"
                            && !self.streamed
                            && let Some(text) = block["text"].as_str()
                        {
                            self.output.push_str(text);
                        }
                    }
                }
                None
            }
            Some("turn.completed") => {
                self.usage = Usage::parse(&event["usage"], Agent::Codex);
                if let Some(u) = self.usage.as_mut() {
                    u.generation_ms = self.clock.take().and_then(|c| c.millis());
                }
                None
            }
            Some("result") => {
                self.usage = Usage::parse(&event["usage"], Agent::Claude);
                if let Some(u) = self.usage.as_mut() {
                    u.generation_ms = event["duration_api_ms"]
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok());
                    u.turns = event["num_turns"]
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok());
                }
                self.resume = event["session_id"].as_str().map(String::from);
                self.failed = event["is_error"] == true;
                self.output.clear();
                event["result"].as_str()
            }
            Some("turn.failed") => {
                self.failed = true;
                event["error"]["message"].as_str()
            }
            _ => None,
        };
        if let Some(text) = text {
            if !self.output.is_empty() {
                self.output.push('\n');
            }
            self.output.push_str(text);
        }
    }
}

#[test]
fn codex_resume_requires_matching_thread_before_output() {
    let (tools, _) = watch::channel(Vec::new());
    let mut transcript = Transcript {
        expected_codex_thread: Some("original".into()),
        ..Default::default()
    };
    let message = br#"{"type":"item.completed","item":{"type":"agent_message","text":"foreign"}}"#;
    transcript.accept(message, &tools);
    assert!(transcript.output.is_empty());
    transcript.accept(br#"{"type":"thread.started","thread_id":"other"}"#, &tools);
    transcript.accept(message, &tools);
    assert!(transcript.failed);
    assert!(transcript.resume.is_none() && transcript.output.is_empty());
}

async fn execute(
    root: PathBuf,
    mut task: Task,
    progress: watch::Sender<String>,
    approval: acp::Approval,
) -> Report {
    let root = if let Some(name) = &task.worktree {
        match worktree::prepare(&root, name, task.resume.is_some() || task.reuse_worktree).await {
            Ok(path) => path,
            Err(error) => {
                return Report {
                    codex_turn: None,
                    resolved_questions: vec![],
                    questions: Vec::new(),
                    id: task.id,
                    success: false,
                    output: error.to_string(),
                    usage: None,
                    resume: None,
                };
            }
        }
    } else {
        root
    };
    if task.agent == Agent::Claude
        && let Some(expanded) = project::claude_command(&root, &task.prompt).await
    {
        task.prompt = expanded;
    }
    let images = match attachments::prepare(&mut task) {
        Ok(images) => images,
        Err(err) => {
            return Report {
                codex_turn: None,
                resolved_questions: vec![],
                questions: Vec::new(),
                usage: None,
                id: task.id,
                success: false,
                output: err.to_string(),
                resume: None,
            };
        }
    };
    let mut cmd = agent_command(task.agent);
    cmd.current_dir(&root);
    if let Some(token) = task.peer_token.take()
        && env::var("FUNFLEET_PEERS").as_deref() == Ok("1")
    {
        cmd.env("FUNFLEET_PEER_TOKEN", &token);
        if task.agent == Agent::Claude
            && env::var("FUNFLEET_CLAUDE_MCP").as_deref() == Ok("1")
            && let Ok(exe) = env::current_exe()
            && let Some(path) = exe.to_str()
        {
            // Claude expands the environment reference after launch. Keep the token off argv.
            let config = serde_json::json!({"mcpServers":{"funfleet":{"type":"stdio","command":path,"args":["mcp"],
                "env":{"FUNFLEET_PEER_TOKEN":"${FUNFLEET_PEER_TOKEN}","FUNFLEET_URL":"${FUNFLEET_URL}"}}}});
            cmd.env(
                "FUNFLEET_URL",
                env::var("FUNFLEET_URL").unwrap_or_else(|_| "http://127.0.0.1:7310".into()),
            )
            .env("ENABLE_TOOL_SEARCH", "false")
            .args([
                "--strict-mcp-config",
                "--mcp-config",
                &config.to_string(),
                "--allowedTools",
                "mcp__funfleet__list_peers,mcp__funfleet__search_peers,mcp__funfleet__inspect_peer",
            ]);
        }
        if task.agent == Agent::Codex
            && let Ok(exe) = env::current_exe()
            && let Some(path) = exe.to_str()
        {
            // Only task-scoped delegation permits these two Hub-validated writes.
            let tools = if token.starts_with("delegate/") {
                r#",tools={ping_peer={approval_mode="approve"},spawn_peer={approval_mode="approve"}}"#
            } else {
                ""
            };
            if let Some(ca) = env::var_os("FUNFLEET_CA_CERT")
                && let Ok(public_cert) = std::fs::canonicalize(ca)
            {
                cmd.env("FUNFLEET_CA_CERT", public_cert);
            }
            // Keep credentials out of arguments, including the MCP server config.
            cmd.arg("-c").arg(format!(r#"mcp_servers.funfleet={{command={},args=["mcp"],env_vars=["FUNFLEET_PEER_TOKEN","FUNFLEET_URL","FUNFLEET_CA_CERT"]{tools}}}"#,serde_json::json!(path)));
        }
    }
    if (task.fast || task.plan)
        && (task.agent != Agent::Codex
            || env::var("FUNFLEET_CODEX_APP_SERVER").as_deref() != Ok("1"))
    {
        return Report {
            codex_turn: None,
            resolved_questions: vec![],
            questions: Vec::new(),
            id: task.id,
            success: false,
            resume: None,
            usage: None,
            output: if task.plan {
                "Plan mode unavailable"
            } else {
                "Fast mode unavailable"
            }
            .into(),
        };
    }
    if let Some(args) = task.agent.acp() {
        if task.agent == Agent::Cursor
            && let Some(model) = task.model.take()
        {
            cmd.arg("--model").arg(model);
        }
        cmd.args(args);
        if task.agent == Agent::Copilot && task.copilot_plan == Some(true) {
            cmd.args(["--mode", "plan"]);
        }
        return acp::execute(cmd, root, task, progress, approval).await;
    }
    if task.summary_contract && matches!(task.agent, Agent::Claude | Agent::Pi) {
        let example = serde_json::json!({"version":1,"agent":task.agent.name(),"status":"done","summary":"one short sentence"});
        cmd.arg("--append-system-prompt").arg(format!("When a brief status would help, end your final reply with one extra line in this format. Use the user's language. Do not include secrets. Choose one status from done, blocked, needs_review, needs_decision, failed or stalled.\nAGENT_NOTIFY_SUMMARY {example}"));
    }
    match task.agent {
        Agent::Pi => return pi::execute(cmd, task, progress).await,
        Agent::Codex => {
            if env::var("FUNFLEET_CODEX_APP_SERVER").as_deref() == Ok("1") {
                return codex::execute(cmd, root, task, &images, progress, approval).await;
            }
            cmd.args(["exec", "--json", "--sandbox", "read-only"]);
            if let Some(model) = &task.model {
                cmd.args(["--model", model]);
            }
            if let Some(effort) = &task.effort {
                cmd.args(["-c", &format!("model_reasoning_effort={effort:?}")]);
            }
            if let Some(id) = &task.resume {
                cmd.args(["resume", id]);
            }
            for image in &images {
                cmd.arg("--image").arg(&image.0);
            }
            cmd.arg("-");
        }
        Agent::Claude => {
            if let Some(mode) = &task.claude_mode {
                cmd.args([
                    "--permission-mode",
                    match mode {
                        ClaudeMode::Default => "default",
                        ClaudeMode::Plan => "plan",
                    },
                ]);
            }
            let control = env::var("FUNFLEET_CLAUDE_CONTROL").as_deref() == Ok("1");
            if control || !task.files.is_empty() {
                cmd.args(["--input-format", "stream-json"]);
                let mut content = vec![serde_json::json!({"type":"text","text":task.prompt})];
                for file in &task.files {
                    content.push(serde_json::json!({"type":"image","source":{"type":"base64","media_type":file.mime,"data":file.data}}));
                }
                task.prompt =
                    serde_json::json!({"type":"user","message":{"role":"user","content":content}})
                        .to_string()
                        + "\n";
            }
            cmd.args([
                "-p",
                "--tools",
                if control { "AskUserQuestion" } else { "" },
                "--output-format",
                "stream-json",
                "--verbose",
                "--include-partial-messages",
            ]);
            if let Some(model) = &task.model {
                cmd.args(["--model", model]);
            }
            if let Some(effort) = &task.effort {
                cmd.args(["--effort", effort]);
            }
            if let Some(id) = &task.resume {
                cmd.args(["--resume", id]);
            }
            if control {
                cmd.args(["--permission-prompt-tool", "stdio"]);
                return claude_control(cmd, task, progress, approval).await;
            }
        }
        _ => unreachable!(),
    }
    let mut pending = Vec::new();
    let mut transcript = Transcript::default();
    if task.agent == Agent::Codex {
        transcript.expected_codex_thread = task.resume.take();
    }
    let result = funfleet_core::capture_stream(
        cmd,
        &task.prompt,
        1048576,
        Duration::from_secs(300),
        |chunk| {
            pending.extend_from_slice(chunk);
            if let Some(end) = pending.iter().rposition(|&b| b == b'\n') {
                for line in pending[..end].split(|&b| b == b'\n') {
                    transcript.accept(line, &approval.tools);
                }
                pending.drain(..=end);
                if transcript.output.len() <= 196608 {
                    progress.send_if_modified(|prev| {
                        if prev == &transcript.output {
                            return false;
                        }
                        prev.clone_from(&transcript.output);
                        true
                    });
                }
            }
        },
    )
    .await;
    transcript.accept(&pending, &approval.tools);
    let resume = transcript
        .resume
        .filter(|id| uuid::Uuid::parse_str(id).is_ok());
    let (success, output) = match result {
        Err(e) => (false, e.to_string()),
        Ok((false, e)) if transcript.output.is_empty() && !e.is_empty() && e.len() <= 196608 => {
            (false, e)
        }
        _ if transcript.expected_codex_thread.is_some() && resume.is_none() => {
            (false, "Codex did not resume the requested thread".into())
        }
        _ if transcript.output.len() > 196608 => (false, "output limit exceeded".into()),
        _ if transcript.output.is_empty() => (false, "No agent response".into()),
        Ok((ok, _)) => (ok && !transcript.failed, transcript.output),
    };
    Report {
        codex_turn: None,
        resolved_questions: vec![],
        questions: Vec::new(),
        usage: transcript.usage,
        id: task.id,
        success,
        output,
        resume,
    }
}
pub(super) fn connection() -> Result<(Client, Url), Error> {
    let base =
        Url::parse(&env::var("FUNFLEET_URL").unwrap_or_else(|_| "http://127.0.0.1:7310".into()))?;
    if base.scheme() != "https"
        && !(base.scheme() == "http" && base.host_str() == Some("127.0.0.1"))
    {
        return Err("remote runners require HTTPS".into());
    }
    let mut builder = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6));
    if let Some(path) = env::var_os("FUNFLEET_CA_CERT") {
        builder =
            builder.add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(path)?)?);
    }
    let client = builder.build()?;
    Ok((client, base))
}
pub async fn runner(root: PathBuf) -> Result<(), Error> {
    runner_with_roots(root, None, None).await
}
pub async fn managed_runner(root: PathBuf, ready: PathBuf) -> Result<(), Error> {
    runner_with_roots(root, None, Some(ready)).await
}
pub(super) fn workspace_aliases() -> Result<std::collections::BTreeMap<String, PathBuf>, Error> {
    let mut roots: std::collections::BTreeMap<String, PathBuf> =
        serde_json::from_str(&env::var("FUNFLEET_WORKSPACES").unwrap_or_else(|_| "{}".into()))?;
    for (alias, path) in &mut roots {
        if alias.len() > 64
            || alias.trim().is_empty()
            || alias.chars().any(char::is_control)
            || !path.is_absolute()
            || !path.is_dir()
        {
            return Err("invalid workspace alias or directory".into());
        }
        *path = path.canonicalize()?;
    }
    if roots.contains_key("default") || roots.len() >= 64 {
        return Err("reserved or excessive workspace aliases".into());
    }
    Ok(roots)
}
/// Explicit additional roots replace environment aliases, including when empty.
pub async fn runner_with_roots(
    root: PathBuf,
    extra: Option<Vec<PathBuf>>,
    ready: Option<PathBuf>,
) -> Result<(), Error> {
    let token = env::var("FUNFLEET_RUNNER_TOKEN")?;
    let (client, base) = connection()?;
    let endpoint = base.join("/api/v1/poll")?;
    let agents = discover(codex_only()).await?;
    if agents.is_empty() {
        return Err("no supported agents found on PATH".into());
    }
    let mut roots = match extra {
        None => workspace_aliases()?,
        Some(paths) if paths.len() < 64 => {
            let mut roots = std::collections::BTreeMap::new();
            for (index, path) in paths.into_iter().enumerate() {
                if !path.is_absolute() || !path.is_dir() {
                    return Err("invalid workspace directory".into());
                }
                roots.insert(format!("root-{}", index + 2), path.canonicalize()?);
            }
            roots
        }
        Some(_) => return Err("too many workspace roots".into()),
    };
    roots.insert("default".into(), root);
    let parallel = env::var("FUNFLEET_PARALLEL")
        .unwrap_or_else(|_| "1".into())
        .parse::<u8>()?;
    if !(1..=4).contains(&parallel) {
        return Err("FUNFLEET_PARALLEL must be 1 to 4".into());
    }
    let models = if agents.contains(&Agent::Codex)
        && env::var("FUNFLEET_CODEX_APP_SERVER").as_deref() == Ok("1")
    {
        let mut cmd = agent_command(Agent::Codex);
        cmd.current_dir(&roots["default"]);
        Some(
            tokio::time::timeout(Duration::from_secs(8), codex::models(cmd))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default(),
        )
    } else {
        None
    };
    if let Some(path) = &ready {
        std::fs::File::create_new(path)?;
        eprintln!("runner ready (pid {})", std::process::id());
    }
    #[cfg(target_os = "linux")]
    let config = if isolation::probe(&agents, parallel).await {
        write_runner::Config::load(&roots)
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let write_isolation = config.is_some();
    #[cfg(not(target_os = "linux"))]
    let write_isolation = false;
    let slots = futures_util::future::try_join_all((0..parallel).map(|_| {
        run_slot(
            &roots,
            &client,
            &endpoint,
            &token,
            agents.clone(),
            parallel,
            models.clone(),
            ready.as_deref(),
            write_isolation,
        )
    }));
    #[cfg(target_os = "linux")]
    if let Some(config) = config {
        return tokio::select! {
            result=slots=>result.map(|_|()),
            _=write_runner::work(config,&roots,&client,&endpoint,&token,ready.as_deref())=>Err("write runner stopped".into())
        };
    }
    slots.await?;
    Ok(())
}

async fn run_slot(
    roots: &std::collections::BTreeMap<String, PathBuf>,
    client: &Client,
    endpoint: &Url,
    token: &str,
    agents: Vec<Agent>,
    parallel: u8,
    catalog: Option<Vec<codex::Model>>,
    ready: Option<&std::path::Path>,
    write_isolation: bool,
) -> Result<(), Error> {
    let mut pending = Poll {
        write_isolation,
        supervised_instance: (ready.is_none()
            && parallel == 1
            && env::var("FUNFLEET_RUNNER_SUPERVISED").as_deref() == Ok("1"))
        .then(|| uuid::Uuid::new_v4().to_string()),
        platform: Some(std::env::consts::OS.to_owned()),
        version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        kimi_quota: agents.contains(&Agent::Kimi)
            && kimi_enabled()
            && env::var("FUNFLEET_AGENT_QUOTAS").as_deref() == Ok("1"),
        quotas: agents
            .iter()
            .any(|a| a.supports_quotas() && (*a != Agent::Kimi || kimi_enabled()))
            && env::var("FUNFLEET_AGENT_QUOTAS").as_deref() == Ok("1"),
        opencode_modes: agents.contains(&Agent::Opencode),
        claude_modes: agents.contains(&Agent::Claude),
        copilot_modes: agents.contains(&Agent::Copilot),
        codex_fork: catalog.is_some(),
        pinned_fork: catalog.is_some(),
        codex_plan: catalog.is_some(),
        codex_tiers: catalog.is_some(),
        project_paths: cfg!(unix),
        pi_models: true,
        claude_models: true,
        copilot_models: agents.contains(&Agent::Copilot)
            && env::var("FUNFLEET_COPILOT_MODELS").as_deref() == Ok("1"),
        grok_models: agents.contains(&Agent::Grok),
        agy_models: agents.contains(&Agent::Antigravity)
            && env::var("FUNFLEET_AGY_MODELS").as_deref() == Ok("1"),
        dsh_models: agents.contains(&Agent::Dsh)
            && env::var("FUNFLEET_DSH_MODELS").as_deref() == Ok("1"),
        kimi_models: agents.contains(&Agent::Kimi),
        opencode_models: agents.contains(&Agent::Opencode)
            && env::var("FUNFLEET_OPENCODE_MODELS").as_deref() == Ok("1"),
        peers: env::var("FUNFLEET_PEERS").as_deref() == Ok("1"),
        worktrees: worktree::pool().is_some(),
        codex_models: catalog
            .as_ref()
            .map(|models| models.iter().map(|m| m.id.clone()).collect()),
        catalog,
        steer_ack: None,
        tools: vec![],
        workspaces: Some(roots.keys().cloned().collect()),
        parallel: Some(parallel),
        project: env::var("FUNFLEET_PROJECT").as_deref() == Ok("1")
            && roots.values().any(|root| root.join(".git").exists()),
        result: None,
        agents,
        busy: false,
        report: None,
        progress: None,
    };
    if codex_only() {
        pending.restrict_to_codex();
    }
    let mut worker: Option<tokio::task::JoinHandle<Report>> = None;
    let mut updates = watch::channel(String::new()).1;
    let mut efforts = watch::channel(None::<acp::EffortOptions>).1;
    let (tools, tool_changes) = watch::channel(Vec::new());
    let (asks, requests) = watch::channel(None);
    let (steer, steers) = watch::channel(None::<Steer>);
    let (ack, acks) = watch::channel(None::<SteerAck>);
    let (decide, decisions) = watch::channel(None);
    loop {
        if ready.is_some_and(|path| !path.exists()) {
            if worker.is_none() && pending.report.is_none() && pending.result.is_none() {
                return Ok(());
            }
            pending.project = false;
            pending.quotas = false;
            pending.busy = true;
        }
        if worker.as_ref().is_some_and(|w| w.is_finished()) {
            pending.report = Some(worker.take().unwrap().await?);
            pending.busy = false;
            pending.progress = None;
        } else if let Some(progress) = &mut pending.progress {
            progress.ask = requests.borrow().clone();
            progress.effort_options = efforts.borrow().clone();
            progress.output.clone_from(&updates.borrow());
        }
        if pending.report.is_some() || pending.progress.is_some() {
            pending.tools.clone_from(&tool_changes.borrow());
        } else {
            pending.tools.clear();
        }
        pending.steer_ack = acks.borrow().clone();
        let response = client
            .post(endpoint.clone())
            .bearer_auth(token)
            .json(&pending)
            .send()
            .await;
        match response {
            Ok(r) if r.status().is_success() => {
                if let Ok(next) = r.json::<Value>().await {
                    if let Some(instance) = &pending.supervised_instance
                        && next["restart"].as_str() == Some(instance.as_str())
                        && next.get("project").is_none()
                        && next.get("id").is_none()
                        && worker.is_none()
                        && pending.report.is_none()
                        && pending.progress.is_none()
                        && pending.result.is_none()
                    {
                        eprintln!("Restart requested, returning control to supervisor");
                        return Ok(());
                    }
                    if next["stop"]
                        .as_str()
                        .is_some_and(|id| pending.progress.as_ref().is_some_and(|p| p.id == id))
                    {
                        if let Some(handle) = worker.take() {
                            handle.abort();
                            let _ = handle.await;
                        }
                        pending.progress = None;
                        pending.busy = false;
                    }
                    if let (Some(key), Some(allow)) =
                        (next["key"].as_str(), next["allow"].as_bool())
                    {
                        decide.send_replace(Some((
                            key.to_string(),
                            allow,
                            next["answer"].as_str().map(String::from),
                        )));
                    }
                    if let Ok(input) = serde_json::from_value::<Steer>(next["steer"].clone())
                        && pending.progress.is_some()
                    {
                        steer.send_if_modified(|prev| {
                            if prev.as_ref().is_some_and(|p| p.id == input.id) {
                                return false;
                            }
                            *prev = Some(input);
                            true
                        });
                    }
                    pending.report = None;
                    pending.result = None;
                    if (pending.project || pending.quotas)
                        && let Ok(job) =
                            serde_json::from_value::<project::Request>(next["project"].clone())
                    {
                        pending.result = Some(project::read(roots, job, &pending.agents).await);
                    }
                    if let Ok(task) = serde_json::from_value::<Task>(next)
                        && worker.is_none()
                    {
                        tools.send_replace(vec![]);
                        steer.send_replace(None);
                        ack.send_replace(None);
                        let Some(root) = roots
                            .get(&task.workspace)
                            .filter(|_| pending.agents.contains(&task.agent))
                        else {
                            pending.report = Some(Report {
                                codex_turn: None,
                                resolved_questions: vec![],
                                questions: Vec::new(),
                                usage: None,
                                id: task.id,
                                success: false,
                                output: "workspace or agent unavailable".into(),
                                resume: None,
                            });
                            continue;
                        };
                        pending.busy = true;
                        pending.progress = Some(Progress {
                            effort_options: None,
                            steerable: task.agent == Agent::Codex
                                && env::var("FUNFLEET_CODEX_APP_SERVER").as_deref() == Ok("1"),
                            ask: None,
                            id: task.id.clone(),
                            output: String::new(),
                        });
                        let (tx, rx) = watch::channel(String::new());
                        updates = rx;
                        asks.send_replace(None);
                        decide.send_replace(None);
                        let (effort_options, changes) = watch::channel(None);
                        efforts = changes;
                        let approval = acp::Approval {
                            effort_options,
                            steers: steers.clone(),
                            ack: ack.clone(),
                            tools: tools.clone(),
                            asks: asks.clone(),
                            decisions: decisions.clone(),
                        };
                        worker = Some(tokio::spawn(execute(root.to_owned(), task, tx, approval)));
                    }
                }
            }
            Ok(r) if r.status() == 401 => return Err("runner unauthorized".into()),
            _ => eprintln!("Hub unavailable, retrying"),
        }
        if pending.result.is_none() {
            sleep(Duration::from_secs(2)).await;
        }
    }
}

impl Usage {
    pub(super) fn parse(value: &Value, agent: Agent) -> Option<Self> {
        let (input, output, read, write) = match agent {
            Agent::Codex => (
                "input_tokens",
                "output_tokens",
                "cached_input_tokens",
                "cache_creation_input_tokens",
            ),
            Agent::Claude => (
                "input_tokens",
                "output_tokens",
                "cache_read_input_tokens",
                "cache_creation_input_tokens",
            ),
            Agent::Pi => ("input", "output", "cacheRead", "cacheWrite"),
            _ => return None,
        };
        let count = |key: &str| u32::try_from(value[key].as_u64()?).ok();
        let cache_read_tokens = count(read).unwrap_or_default();
        let cache_creation_tokens = count(write).unwrap_or_default();
        let cached = cache_read_tokens.checked_add(cache_creation_tokens)?;
        let mut input_tokens = count(input)?;
        if agent != Agent::Codex {
            input_tokens = input_tokens.checked_add(cached)?;
        }
        let output_tokens = count(output)?;
        (input_tokens >= cached && (input_tokens > 0 || output_tokens > 0)).then_some(Self {
            generation_ms: None,
            turns: None,
            context_used: None,
            context_window: None,
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_creation_tokens,
        })
    }
}

pub async fn runner_control(stop: Option<&str>, list: bool) -> Result<String, Error> {
    let (client, base) = connection()?;
    let request = if let Some(id) = stop {
        uuid::Uuid::parse_str(id)?;
        client.post(base.join(&format!("/api/v1/runner/sessions/{id}/stop"))?)
    } else {
        client.get(base.join("/api/v1/runner")?)
    };
    let result: Value = request
        .bearer_auth(env::var("FUNFLEET_RUNNER_TOKEN")?)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok(if list {
        result["tasks"].to_string()
    } else {
        result.to_string()
    })
}

pub fn auth_status() -> Result<String, Error> {
    let (_, url) = connection()?;
    let configured = |key: &str| {
        if env::var(key).is_ok_and(|v| !v.trim().is_empty()) {
            "set (environment)"
        } else {
            "missing"
        }
    };
    let token = configured("FUNFLEET_TOKEN");
    #[cfg(any(unix, windows))]
    let token = if env::var_os("FUNFLEET_TOKEN").is_none()
        && env::var_os("FUNFLEET_NO_SAVED_AUTH").is_none()
        && super::local_auth::saved(&url.origin().ascii_serialization())?.is_some()
    {
        "set (saved)"
    } else {
        token
    };
    Ok(format!(
        "Direct Connect Status\nFUNFLEET_URL: {}\nFUNFLEET_TOKEN: {}\nFUNFLEET_RUNNER_TOKEN: {}\nFUNFLEET_PEER_TOKEN: {}",
        url.origin().ascii_serialization(),
        token,
        configured("FUNFLEET_RUNNER_TOKEN"),
        configured("FUNFLEET_PEER_TOKEN")
    ))
}

pub async fn doctor() -> Result<String, Error> {
    let (client, base) = connection()?;
    let healthy = client
        .get(base.join("/health")?)
        .send()
        .await
        .is_ok_and(|r| r.status().is_success());
    let configured = env::var("FUNFLEET_RUNNER_TOKEN").is_ok();
    let status = if configured && healthy {
        runner_control(None, false)
            .await
            .ok()
            .and_then(|value| serde_json::from_str::<Value>(&value).ok())
    } else {
        None
    };
    Ok(serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"os":env::consts::OS,"arch":env::consts::ARCH,
        "agents":discover(false).await?,"hubHealthy":healthy,"runnerTokenConfigured":configured,
        "runnerAuthenticated":status.is_some(),"runner":status.map(|r|r["status"].clone())}).to_string())
}

async fn discover(only_codex: bool) -> Result<Vec<Agent>, Error> {
    let mut agents = vec![];
    let mut enabled = vec![Agent::Codex, Agent::Claude, Agent::Pi];
    if let Ok(config) = env::var("FUNFLEET_ACP") {
        for agent in serde_json::from_str::<Vec<Agent>>(&config)? {
            if agent.acp().is_none() || enabled.contains(&agent) {
                return Err("invalid or duplicate ACP agent".into());
            }
            enabled.push(agent);
        }
    }
    for agent in enabled {
        if only_codex && agent != Agent::Codex {
            continue;
        }
        let mut check = agent_command(agent);
        check.arg("--version");
        if matches!(
            funfleet_core::capture(check, "", 4096, Duration::from_secs(5)).await,
            Ok((true, output)) if !output.contains("kimi-cli is no longer maintained")
        ) {
            agents.push(agent)
        }
    }
    Ok(agents)
}

pub(super) fn agent_command(agent: Agent) -> Command {
    let mut cmd = Command::new(agent.binary());
    clear_hub_credentials(&mut cmd);
    cmd
}

pub(super) fn clear_hub_credentials(cmd: &mut Command) {
    cmd.env("FUNFLEET_NO_SAVED_AUTH", "1");
    for (name, _) in env::vars_os() {
        if ["FUNFLEET_TEAM_", "FUNFLEET_OIDC_", "FUNFLEET_CHANNEL"]
            .iter()
            .any(|prefix| name.to_string_lossy().starts_with(prefix))
        {
            cmd.env_remove(name);
        }
    }
    for key in [
        "FUNFLEET_PEER_TOKEN",
        "FUNFLEET_CA_CERT",
        "FUNFLEET_WRITE_MODEL_KEY",
        "FUNFLEET_WRITE_MODEL_URL",
        "FUNFLEET_WRITE_ROOT",
        "FUNFLEET_GITHUB_KEY",
        "FUNFLEET_KIMI_QUOTA_KEY",
        "FUNFLEET_TRANSCRIPTION_KEY",
        "FUNFLEET_OPENAI_TRANSCRIPTION_KEY",
        "FUNFLEET_GROQ_TRANSCRIPTION_KEY",
        "FUNFLEET_ELEVENLABS_TRANSCRIPTION_KEY",
        "FUNFLEET_DEEPGRAM_TRANSCRIPTION_KEY",
        "FUNFLEET_TRANSLATION_KEY",
        "FUNFLEET_TITLE_KEY",
        "TELEGRAM_BOT_TOKEN",
        "FUNFLEET_TELEGRAM_WEBHOOK_SECRET",
        "FUNFLEET_TOKEN",
        "FUNFLEET_RUNNERS",
        "FUNFLEET_NAMESPACES",
        "FUNFLEET_RUNNER_TOKEN",
    ] {
        cmd.env_remove(key);
    }
}

fn quota_reset(reset: &Value) -> Option<u64> {
    reset.as_u64().or_else(|| {
        time::OffsetDateTime::parse(
            reset.as_str()?,
            &time::format_description::well_known::Rfc3339,
        )
        .ok()?
        .unix_timestamp()
        .try_into()
        .ok()
    })
}

async fn agy_quotas(mut cmd: Command) -> std::io::Result<Value> {
    use serde_json::json;
    cmd.args(["usage", "--json"]);
    let (ok, output) = funfleet_core::capture(cmd, "", 1024 * 1024, Duration::from_secs(6)).await?;
    if !ok {
        return Ok(json!({}));
    }
    for line in output.lines() {
        let Ok(event) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let command = &event["command"];
        if command["name"] != "usage" {
            continue;
        }
        let mut groups = json!({});
        for (index, group) in command["data"]["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .take(32)
            .enumerate()
        {
            let mut entry =
                json!({"name":group["name"].as_str().filter(|s|s.len()<=80).unwrap_or("Models")});
            for bucket in group["buckets"].as_array().into_iter().flatten() {
                let (key, minutes) = match bucket["window"].as_str() {
                    Some("5h") => ("primary", 300),
                    Some("weekly") => ("secondary", 10080),
                    _ => continue,
                };
                if let Some(left) = bucket["remaining_fraction"]
                    .as_f64()
                    .filter(|n| (0.0..=1.0).contains(n))
                {
                    entry[key] = json!({"minutes":minutes, "used":100.0-left*100.0, "reset":quota_reset(&bucket["reset_time"])});
                }
            }
            groups[format!("agy-{index}")] = entry;
        }
        return Ok(json!({"groups":groups}));
    }
    Ok(json!({}))
}

fn claude_probe(mut cmd: Command) -> std::io::Result<funfleet_core::Lines> {
    cmd.args([
        "--print",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
        "--setting-sources",
        "user",
        "--strict-mcp-config",
        "--settings",
        r#"{"disableAllHooks":true}"#,
    ]);
    funfleet_core::Lines::spawn(cmd, 1024 * 1024)
}

pub(super) fn claude_catalog(rows: &[Value]) -> Vec<Value> {
    use serde_json::json;
    let reports = rows.iter().any(|r| r.get("supportsEffort").is_some());
    let mut seen = std::collections::HashSet::new();
    rows.iter()
        .take(512)
        .filter_map(|row| {
            let id = row["value"].as_str()?;
            if !hub::valid_agent_model(Agent::Claude, id) || !seen.insert(id) {
                return None;
            }
            let mut model = json!({"value":id});
            if let Some(label) = row["displayName"].as_str().filter(|s| {
                !s.trim().is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
            }) {
                model["displayName"] = json!(label);
            }
            if reports && row["supportsEffort"] != true {
                model["effortLevels"] = json!([]);
            } else if let Some(levels) = row["supportedEffortLevels"]
                .as_array()
                .or_else(|| row["effortLevels"].as_array())
            {
                model["effortLevels"] = json!(
                    ["low", "medium", "high", "xhigh", "max"]
                        .into_iter()
                        .filter(|v| levels.iter().any(|l| l.as_str() == Some(*v)))
                        .collect::<Vec<_>>()
                );
            }
            Some(model)
        })
        .collect()
}

pub(super) async fn claude_models() -> std::io::Result<String> {
    let mut cmd = agent_command(Agent::Claude);
    cmd.current_dir(env::home_dir().ok_or(std::io::ErrorKind::NotFound)?);
    let mut io = claude_probe(cmd)?;
    io.send(
        br#"{"type":"control_request","request_id":"models","request":{"subtype":"initialize"}}"#,
    )
    .await?;
    loop {
        let msg: Value = serde_json::from_slice(&io.receive().await?)?;
        if msg["type"] == "control_response" && msg["response"]["request_id"] == "models" {
            let rows = msg["response"]["response"]["models"]
                .as_array()
                .ok_or(std::io::ErrorKind::InvalidData)?;
            let filtered = claude_catalog(rows);
            return Ok(serde_json::to_string(&filtered)?);
        }
    }
}

async fn claude_quotas(cmd: Command) -> std::io::Result<Value> {
    use serde_json::json;
    let mut io = claude_probe(cmd)?;
    for (id, body) in [
        ("init", json!({"subtype":"initialize"})),
        ("status", json!({"subtype":"get_status"})),
        (
            "quota",
            json!({"subtype":"get_usage","skip_behaviors":true}),
        ),
    ] {
        io.send(&serde_json::to_vec(
            &json!({"type":"control_request","request_id":id,"request":body}),
        )?)
        .await?;
    }
    let mut status_seen = false;
    let mut usage_seen = false;
    let mut custom = false;
    let mut out = json!({});
    while !status_seen || !usage_seen {
        let line = if usage_seen {
            match tokio::time::timeout(Duration::from_millis(300), io.receive()).await {
                Ok(Ok(line)) => line,
                _ => break,
            }
        } else {
            io.receive().await?
        };
        let msg: Value = serde_json::from_slice(&line)?;
        if msg["type"] != "control_response" {
            continue;
        }
        let response = &msg["response"]["response"];
        match msg["response"]["request_id"].as_str() {
            Some("status") => {
                status_seen = true;
                for row in response["sections"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|s| s["rows"].as_array().into_iter().flatten())
                {
                    let Some(value) = row["value"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    match row["label"].as_str() {
                        Some("Login") if value.to_ascii_lowercase().starts_with("expired") => {
                            return Ok(json!({"signedOut":true}));
                        }
                        Some(
                            "Anthropic base URL" | "Gateway URL" | "Bedrock base URL"
                            | "Vertex base URL",
                        ) => custom = true,
                        Some("API provider") if value != "firstParty" => custom = true,
                        _ => (),
                    }
                }
                continue;
            }
            Some("quota") => usage_seen = true,
            _ => continue,
        }
        let limits = &response["rate_limits"];
        for (name, key, minutes) in [
            ("five_hour", "primary", 300),
            ("seven_day", "secondary", 10080),
        ] {
            if let Some(used) = limits[name]["utilization"].as_f64() {
                let reset = &limits[name]["resets_at"];
                let stamp = quota_reset(reset);
                out[key] = json!({"used":used,"minutes":minutes,"reset":stamp});
            }
        }
    }
    if custom {
        out["customProvider"] = json!(true);
    }
    Ok(out)
}

pub(super) async fn quotas(agents: &[Agent], root: &std::path::Path) -> Value {
    let read = |agent: Agent| async move {
        if !agents.contains(&agent) || (agent == Agent::Kimi && !kimi_enabled()) {
            return None;
        }
        let mut cmd = agent_command(agent);
        cmd.current_dir(env::home_dir().unwrap_or_else(|| root.to_owned()));
        let result = tokio::time::timeout(Duration::from_secs(6), async {
            if agent == Agent::Codex {
                codex::quotas(cmd).await
            } else if agent == Agent::Antigravity {
                agy_quotas(cmd).await
            } else if agent == Agent::Kimi {
                kimi_quotas()
                    .await
                    .ok_or_else(|| std::io::Error::other("Kimi quota unavailable"))
            } else {
                claude_quotas(cmd).await
            }
        })
        .await;
        Some(
            result
                .ok()
                .and_then(Result::ok)
                .unwrap_or_else(|| serde_json::json!({"readFailed":true})),
        )
    };
    let (codex, claude, agy, kimi) = tokio::join!(
        read(Agent::Codex),
        read(Agent::Claude),
        read(Agent::Antigravity),
        read(Agent::Kimi)
    );
    serde_json::json!({"codex":codex,"claude":claude,"agy":agy,"kimi":kimi})
}

async fn claude_decision(request: &Value, approval: &mut acp::Approval) -> Value {
    use serde_json::json;
    let denied = json!({"behavior":"deny","message":"Tool request declined"});
    if request["subtype"] != "can_use_tool" || request["tool_name"] != "AskUserQuestion" {
        return denied;
    }
    let Some(questions) = request["input"]["questions"]
        .as_array()
        .filter(|q| (1..=4).contains(&q.len()))
    else {
        return denied;
    };
    let mut answers = json!({});
    for q in questions {
        let Some(label) = q["question"].as_str().filter(|s| !s.trim().is_empty()) else {
            return denied;
        };
        if q["isSecret"] == true || answers.get(label).is_some() {
            return denied;
        }
        let Some(text) = approval.ask(q.to_string(), true).await else {
            return denied;
        };
        answers[label] = json!(text);
    }
    json!({"behavior":"allow","updatedInput":{"questions":questions,"answers":answers}})
}

async fn claude_control(
    cmd: Command,
    task: Task,
    progress: watch::Sender<String>,
    mut approval: acp::Approval,
) -> Report {
    use serde_json::json;
    use std::io;
    let mut transcript = Transcript::default();
    let run = async {
        let mut io = funfleet_core::Lines::spawn(cmd, 4 * 1024 * 1024)?;
        let request = json!({"type":"control_request","request_id":"init","request":{"subtype":"initialize"}});
        io.send(&serde_json::to_vec(&request)?).await?;
        let mut initialized = false;
        loop {
            let line = io.receive().await?;
            let event: Value = serde_json::from_slice(&line)?;
            match event["type"].as_str() {
                Some("control_request") => {
                    let req = &event["request"];
                    let answer = if initialized && req["subtype"] == "can_use_tool" {
                        let decision = claude_decision(req, &mut approval).await;
                        json!({"type":"control_response","response":{"subtype":"success","request_id":event["request_id"],"response":decision}})
                    } else {
                        json!({"type":"control_response","response":{"subtype":"error","request_id":event["request_id"],"error":"Unsupported request"}})
                    };
                    io.send(&serde_json::to_vec(&answer)?).await?;
                }
                Some("control_response")
                    if event["response"]["request_id"] == "init" && !initialized =>
                {
                    if event["response"]["subtype"] != "success" {
                        return Err(io::Error::other("Claude initialization refused"));
                    }
                    initialized = true;
                    io.send(task.prompt.trim_end().as_bytes()).await?;
                }
                _ if initialized => {
                    transcript.accept(&line, &approval.tools);
                    if transcript.output.len() > 196608 {
                        return Err(io::Error::other("output limit exceeded"));
                    }
                    if *progress.borrow() != transcript.output {
                        progress.send_replace(transcript.output.clone());
                    }
                    if event["type"] == "result" {
                        break;
                    }
                }
                _ => {}
            }
        }
        // A failed optional context query must not discard the completed response.
        if let Some(usage) = transcript.usage.as_mut() {
            let query = async {
                io.send(br#"{"type":"control_request","request_id":"context","request":{"subtype":"get_context_usage"}}"#).await?;
                loop {
                    let v: Value = serde_json::from_slice(&io.receive().await?)?;
                    if v["type"] == "control_response" && v["response"]["request_id"] == "context" {
                        let context = &v["response"]["response"];
                        usage.context_window = context["maxTokens"].as_u64();
                        usage.context_used = context["totalTokens"].as_u64();
                        return Ok::<_, io::Error>(());
                    }
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(3), query).await;
        }
        Ok(())
    };
    let result = tokio::time::timeout(Duration::from_secs(300), run)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
    let resume = transcript.resume.filter(|id| {
        uuid::Uuid::parse_str(id).is_ok()
            && task.resume.as_ref().is_none_or(|original| original == id)
    });
    let success =
        result.is_ok() && !transcript.failed && resume.is_some() && !transcript.output.is_empty();
    Report {
        codex_turn: None,
        resolved_questions: vec![],
        questions: Vec::new(),
        id: task.id,
        success,
        resume,
        usage: transcript.usage,
        output: match result {
            Ok(()) => transcript.output,
            Err(err) => err.to_string().chars().take(4096).collect(),
        },
    }
}

#[test]
fn claude_models_filter_and_roundtrip() {
    use serde_json::json;
    let models = claude_catalog(&[
        json!({"value":"opus[1m]","displayName":"Opus","secret":"private","supportsEffort":true,"supportedEffortLevels":["max","max","unknown"]}),
        json!({"value":"opus[1m]"}),
        json!({"value":"--bad"}),
        json!({"value":"haiku","displayName":"bad\nlabel"}),
    ]);
    assert_eq!(
        json!(models),
        json!([{"value":"opus[1m]","displayName":"Opus","effortLevels":["max"]},{"value":"haiku","effortLevels":[]}])
    );
    assert_eq!(claude_catalog(&models), models);
    assert_eq!(
        claude_catalog(&[json!({"value":"sonnet"})]),
        vec![json!({"value":"sonnet"})]
    );
}

fn kimi_enabled() -> bool {
    env::var("FUNFLEET_KIMI_QUOTA_KEY").is_ok_and(|s| !s.trim().is_empty())
}

fn kimi_window(data: &Value, minutes: u32) -> Option<Value> {
    let number = |v: &Value| {
        v.as_f64()
            .or_else(|| v.as_str()?.parse::<f64>().ok())
            .filter(|n| n.is_finite())
    };
    let limit = number(&data["limit"])?;
    let remaining = number(&data["remaining"])?;
    if limit <= 0.0 || !(0.0..=limit).contains(&remaining) {
        return None;
    }
    Some(
        serde_json::json!({"used":(limit-remaining)/limit*100.0,"minutes":minutes,"reset":quota_reset(&data["resetTime"])}),
    )
}

async fn kimi_quotas() -> Option<Value> {
    let key = env::var("FUNFLEET_KIMI_QUOTA_KEY").ok()?;
    if key.trim().is_empty() {
        return None;
    }
    let origin = match env::var("FUNFLEET_KIMI_QUOTA_LOCAL_PORT") {
        Ok(port) => format!("http://127.0.0.1:{}", port.parse::<u16>().ok()?),
        Err(env::VarError::NotPresent) => "https://api.kimi.com".into(),
        Err(_) => return None,
    };
    let mut response = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?
        .get(format!("{origin}/coding/v1/usages"))
        .bearer_auth(key)
        .header("Accept", "application/json")
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > 65536 {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let body: Value = serde_json::from_slice(&bytes).ok()?;
    Some(
        serde_json::json!({"primary":kimi_window(&body["limits"][0]["detail"],300),"secondary":kimi_window(&body["usage"],10080)}),
    )
}

#[test]
fn kimi_window_rejects_invalid_limits() {
    use serde_json::json;
    assert!(kimi_window(&json!({"limit":0,"remaining":0}), 300).is_none());
    assert!(kimi_window(&json!({"limit":1,"remaining":2}), 300).is_none());
    assert_eq!(
        kimi_window(&json!({"limit":"20","remaining":5,"secret":"private"}), 300),
        Some(json!({"used":75.0,"minutes":300,"reset":null}))
    );
}
