use super::*;
use funfleet_core::Lines;
use serde_json::{Value, json};
use std::{io, path::PathBuf, time::Duration};
use tokio::{process::Command, sync::watch};

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct EffortOptions {
    pub values: Vec<String>,
    pub current: Option<String>,
    pub model: Option<String>,
}

impl EffortOptions {
    pub fn valid(&self) -> bool {
        !self.values.is_empty()
            && self.values.len() <= 32
            && self.values.iter().all(|s| hub::valid_model(s))
            && self
                .current
                .as_ref()
                .is_none_or(|s| self.values.contains(s))
            && self
                .model
                .as_ref()
                .is_none_or(|s| hub::valid_agent_model(Agent::Opencode, s))
    }

    fn read(config: &Value) -> Option<Self> {
        let options = config["configOptions"].as_array()?;
        let select = |category: &str| {
            options
                .iter()
                .find(|o| o["category"] == category && o["type"] == "select")
        };
        let effort = select("thought_level")?;
        let mut values = Vec::new();
        for option in effort["options"].as_array()? {
            let choices = option["options"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_else(|| std::slice::from_ref(option));
            for choice in choices {
                if let Some(value) = choice["value"].as_str().filter(|v| hub::valid_model(v))
                    && !values.iter().any(|s| s == value)
                {
                    values.push(value.to_owned());
                    if values.len() > 32 {
                        return None;
                    }
                }
            }
        }
        let current = effort["currentValue"]
            .as_str()
            .filter(|v| values.iter().any(|s| s == *v))
            .map(str::to_owned);
        let model = select("model")
            .and_then(|o| o["currentValue"].as_str())
            .filter(|s| hub::valid_agent_model(Agent::Opencode, s))
            .map(str::to_owned);
        let result = Self {
            values,
            current,
            model,
        };
        result.valid().then_some(result)
    }
}

pub(super) struct Approval {
    pub effort_options: watch::Sender<Option<EffortOptions>>,
    pub steers: watch::Receiver<Option<Steer>>,
    pub ack: watch::Sender<Option<SteerAck>>,
    pub tools: tools::Updates,
    pub asks: watch::Sender<Option<Ask>>,
    pub decisions: watch::Receiver<Option<(String, bool, Option<String>)>>,
}

struct ChoiceForm<'a> {
    field: String,
    free_text: Option<String>,
    details: String,
    values: std::collections::HashMap<&'a str, &'a str>,
}

fn choice_form(params: &Value) -> Option<Vec<ChoiceForm<'_>>> {
    let schema = &params["requestedSchema"];
    let props = schema["properties"].as_object()?;
    if params.get("mode").is_some_and(|mode| mode != "form")
        || schema["type"] != "object"
        || props.is_empty()
        || props.len() > 16
        || props
            .values()
            .any(|v| v["isSecret"] == true || v.get("format").is_some() || v["type"] != "string")
        || schema["isSecret"] == true
        || params["isSecret"] == true
    {
        return None;
    }
    let (start, suffix) = if props.contains_key("q0") {
        (0, "_custom")
    } else {
        (1, "_other")
    };
    let mut forms = Vec::new();
    let mut count = 0;
    for index in start..start + 8 {
        let field = format!("q{index}");
        let Some(question) = props.get(&field) else {
            break;
        };
        let title = question["title"].as_str()?.trim();
        let choices = question["oneOf"].as_array()?;
        if title.is_empty() || !(1..=32).contains(&choices.len()) {
            return None;
        }
        let mut values = std::collections::HashMap::new();
        let mut options = Vec::new();
        for row in choices {
            let label = row["title"].as_str()?.trim();
            let value = row["const"].as_str()?;
            if label.is_empty()
                || label.len() > 4096
                || value.is_empty()
                || value.len() > 256
                || values.values().any(|v| *v == value)
                || values.insert(label, value).is_some()
            {
                return None;
            }
            options.push(json!({"label":label,"description":row["description"].as_str()}));
        }
        let detail = question["description"]
            .as_str()
            .filter(|s| !s.trim().is_empty());
        let other = format!("{field}{suffix}");
        let free_text = props.contains_key(&other).then_some(other);
        let details=json!({"question":detail.unwrap_or(title),"header":detail.map(|_|title),
            "options":options,"allowFreeText":free_text.is_some(),
            "formIndex":forms.len()+1,"formCount":props.keys().filter(|key|!key.ends_with(suffix)).count()}).to_string();
        if details.len() > 16384 {
            return None;
        }
        count += 1 + usize::from(free_text.is_some());
        forms.push(ChoiceForm {
            field,
            free_text,
            details,
            values,
        });
    }
    (count == props.len()).then_some(forms)
}

impl Approval {
    async fn form(&mut self, params: &Value) -> Value {
        let cancel = json!({"action":"cancel"});
        let Some(forms) = choice_form(params) else {
            return cancel;
        };
        let mut content = json!({});
        for form in forms {
            let Some(answer) = self.ask(form.details, true).await else {
                return cancel;
            };
            if let Some(value) = form.values.get(answer.as_str()) {
                content[form.field] = json!(value);
            } else if let Some(other) = form.free_text {
                content[other] = json!(answer);
            } else {
                return cancel;
            }
        }
        json!({"action":"accept","content":content})
    }

    async fn request(&mut self, params: &Value) -> Value {
        let denied = json!({"outcome":"cancelled"});
        let Some(options) = params["options"].as_array() else {
            return denied;
        };
        let mut grants = options.iter().filter(|o| o["kind"] == "allow_once");
        let Some(option) = grants
            .next()
            .and_then(|o| o["optionId"].as_str())
            .filter(|s| !s.trim().is_empty() && s.len() <= 256)
        else {
            return denied;
        };
        if grants.next().is_some()
            || options.iter().filter(|o| o["optionId"] == option).count() != 1
        {
            return denied;
        }
        let mut call = params["toolCall"].clone();
        if !call.is_object() {
            return denied;
        }
        // OpenCode can request a read without identifying the file.
        let path = |v: &Value| v.as_str().is_some_and(|s| !s.trim().is_empty());
        if call["kind"] == "read"
            && !call["locations"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|r| path(&r["path"])))
            && !["filePath", "filepath", "path"]
                .iter()
                .any(|field| path(&call["rawInput"][*field]))
        {
            call["targetUnspecified"] = json!(true);
        }
        let details = call.to_string();
        if self.ask(details, false).await.is_some() {
            json!({"outcome":"selected","optionId":option})
        } else {
            denied
        }
    }

    pub(super) async fn ask(&mut self, details: String, question: bool) -> Option<String> {
        if details.len() > 16384 {
            return None;
        }
        let key = uuid::Uuid::new_v4().to_string();
        self.asks.send_replace(Some(Ask {
            question,
            key: key.clone(),
            details,
        }));
        while self.decisions.changed().await.is_ok() {
            if let Some((id, allow, text)) = &*self.decisions.borrow_and_update()
                && id == &key
            {
                self.asks.send_replace(None);
                return match (*allow, question) {
                    (false, _) => None,
                    (true, false) => Some(String::new()),
                    (true, true) => text.clone(),
                };
            }
        }
        None
    }
}

fn add_call(mut usage: Usage, call: &Value) -> Option<Usage> {
    let count = |key: &str| u32::try_from(call[key].as_u64()?).ok();
    let input = count("inputTokens")?;
    let output = count("outputTokens")?;
    let read = count("cachedReadTokens").unwrap_or_default();
    let write = count("cachedWriteTokens").unwrap_or_default();
    if input.checked_add(output)? != count("totalTokens")? || read.checked_add(write)? > input {
        return None;
    }
    usage.input_tokens = usage.input_tokens.checked_add(input)?;
    usage.output_tokens = usage.output_tokens.checked_add(output)?;
    usage.cache_read_tokens = usage.cache_read_tokens.checked_add(read)?;
    usage.cache_creation_tokens = usage.cache_creation_tokens.checked_add(write)?;
    usage.turns = Some(usage.turns.unwrap_or_default().checked_add(1)?);
    Some(usage)
}

fn opencode_usage(value: &Value) -> Option<Usage> {
    let count = |key: &str| u32::try_from(value[key].as_u64()?).ok();
    let optional = |key: &str| {
        if value.get(key).is_none() {
            Some(0)
        } else {
            count(key)
        }
    };
    let read = optional("cachedReadTokens")?;
    let write = optional("cachedWriteTokens")?;
    let input = count("inputTokens")?
        .checked_add(read)?
        .checked_add(write)?;
    let output = count("outputTokens")?.checked_add(optional("thoughtTokens")?)?;
    if input.checked_add(output)? != count("totalTokens")? {
        return None;
    }
    Some(Usage {
        input_tokens: input,
        output_tokens: output,
        cache_read_tokens: read,
        cache_creation_tokens: write,
        ..Usage::default()
    })
}

struct Session {
    forms: bool,
    clock: tools::GenerationClock,
    usage: Option<Usage>,
    context: Option<(u64, u64)>,
    io: Lines,
    progress: watch::Sender<String>,
    approval: Approval,
}

impl Session {
    async fn call(&mut self, id: u32, method: &str, params: Value) -> io::Result<Value> {
        self.io
            .send(&serde_json::to_vec(
                &json!({"jsonrpc":"2.0","method":method,"id":id,"params":params}),
            )?)
            .await?;
        let mut banners = 0;
        loop {
            let line = self.io.receive().await?;
            // Some ACP launchers print startup notices before the first JSON-RPC response.
            if method == "initialize"
                && banners < 16
                && line.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
            {
                banners += 1;
                continue;
            }
            let event: Value = serde_json::from_slice(&line)?;
            if event.get("method").is_none() && event["id"] == id {
                if let Some(error) = event.get("error") {
                    return Err(io::Error::other(
                        error["message"].as_str().unwrap_or("ACP error").to_owned(),
                    ));
                }
                return event
                    .get("result")
                    .cloned()
                    .ok_or_else(|| io::Error::other("invalid ACP response"));
            }
            if let Some(key) = event.get("id") {
                let response = if method == "session/prompt"
                    && event["method"] == "session/request_permission"
                    && event["params"]["sessionId"] == params["sessionId"]
                {
                    let started = std::time::Instant::now();
                    let outcome = self.approval.request(&event["params"]).await;
                    self.clock.waited(started.elapsed());
                    json!({"jsonrpc":"2.0","id":key,"result":{"outcome":outcome}})
                } else if self.forms
                    && method == "session/prompt"
                    && event["method"] == "elicitation/create"
                    && event["params"]["sessionId"] == params["sessionId"]
                {
                    let started = std::time::Instant::now();
                    let result = self.approval.form(&event["params"]).await;
                    self.clock.waited(started.elapsed());
                    json!({"jsonrpc":"2.0","id":key,"result":result})
                } else {
                    json!({"jsonrpc":"2.0","id":key,"error":{"code":-32601,"message":"Unsupported request"}})
                };
                self.io.send(&serde_json::to_vec(&response)?).await?;
            } else if method == "session/prompt"
                && event["method"] == "session/update"
                && event["params"]["sessionId"] == params["sessionId"]
            {
                let update = &event["params"]["update"];
                if update["sessionUpdate"] == "config_option_update" {
                    self.approval
                        .effort_options
                        .send_replace(EffortOptions::read(update));
                }
                if update["sessionUpdate"] == "token_usage" {
                    self.usage = self
                        .usage
                        .take()
                        .and_then(|u| add_call(u, &update["usage"]));
                } else if update["sessionUpdate"] == "usage_update" {
                    self.context = update["used"]
                        .as_u64()
                        .zip(update["size"].as_u64())
                        .filter(|(_, size)| *size > 0);
                }
                if matches!(
                    update["sessionUpdate"].as_str(),
                    Some("tool_call" | "tool_call_update")
                ) {
                    if update["sessionUpdate"] == "tool_call" || update["status"].is_string() {
                        self.clock.tool(
                            &update["toolCallId"],
                            !matches!(
                                update["status"].as_str(),
                                Some("completed" | "failed" | "cancelled")
                            ),
                        );
                    }
                    tools::record(
                        &self.approval.tools,
                        &update["toolCallId"],
                        update["title"].as_str(),
                        update["status"].as_str().unwrap_or("in_progress"),
                        update,
                        None,
                    );
                }
                if update["sessionUpdate"] == "agent_message_chunk" {
                    let content = &update["content"];
                    let image = if content["type"] == "image" {
                        Some(
                            if content["mimeType"] == "image/png" {
                                content["data"].as_str().and_then(attachments::inline_png)
                            } else {
                                None
                            }
                            .unwrap_or_else(|| "[图片格式或尺寸不支持]".to_owned()),
                        )
                    } else {
                        None
                    };
                    let Some(text) = image.as_deref().or_else(|| content["text"].as_str()) else {
                        continue;
                    };
                    if self.progress.borrow().len() + text.len() > 196608 {
                        return Err(io::Error::other("output limit exceeded"));
                    }
                    self.progress.send_modify(|s| s.push_str(text));
                }
            }
        }
    }

    async fn configure(
        &mut self,
        session: &str,
        config: &mut Value,
        category: &str,
        value: &str,
        id: u32,
    ) -> io::Result<()> {
        let option = config["configOptions"]
            .as_array()
            .and_then(|options| options.iter().find(|entry| entry["category"] == category));
        let Some(option) = option else {
            if category == "model" {
                self.call(
                    id,
                    "session/set_model",
                    json!({"sessionId":session,"modelId":value}),
                )
                .await?;
                return Ok(());
            }
            return Err(io::Error::other("agent did not advertise reasoning effort"));
        };
        let available = option["options"].as_array().is_some_and(|items| {
            items.iter().any(|item| {
                item["value"] == value
                    || item["options"]
                        .as_array()
                        .is_some_and(|group| group.iter().any(|member| member["value"] == value))
            })
        });
        if option["type"] != "select" || !available {
            return Err(io::Error::other("unsupported ACP configuration choice"));
        }
        if option["currentValue"] == value {
            return Ok(());
        }
        let key = option["id"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .ok_or_else(|| io::Error::other("invalid ACP config ID"))?;
        let updated = self
            .call(
                id,
                "session/set_config_option",
                json!({"sessionId":session,"configId":key,"value":value}),
            )
            .await?;
        if !updated["configOptions"].as_array().is_some_and(|items| {
            items
                .iter()
                .any(|i| i["id"] == key && i["category"] == category && i["currentValue"] == value)
        }) {
            return Err(io::Error::other("agent did not confirm configuration"));
        }
        *config = updated;
        Ok(())
    }

    async fn run(&mut self, root: PathBuf, task: &Task) -> io::Result<Option<String>> {
        let mut capabilities = json!({"session":{"tokenUsage":{}}});
        if self.forms {
            capabilities["elicitation"] = json!({"form":{}});
        }
        let init = self
            .call(
                1,
                "initialize",
                json!({"protocolVersion":1,"clientCapabilities":capabilities}),
            )
            .await?;
        if init["protocolVersion"] != 1 {
            return Err(io::Error::other("unsupported ACP version"));
        }
        let capabilities = &init["agentCapabilities"];
        if !task.files.is_empty() && capabilities["promptCapabilities"]["image"] != true {
            return Err(io::Error::other(
                "ACP agent does not advertise image prompts",
            ));
        }
        // Avoid replaying the full transcript into the bounded process output.
        let restore = if capabilities["sessionCapabilities"]["resume"].is_object() {
            Some("session/resume")
        } else if capabilities["loadSession"] == true {
            Some("session/load")
        } else {
            None
        };
        let mut options = json!({"cwd":root,"mcpServers":[]});
        let (session, mut config) = if let Some(id) = &task.resume {
            let method =
                restore.ok_or_else(|| io::Error::other("agent cannot restore sessions"))?;
            options["sessionId"] = json!(id);
            (id.clone(), self.call(2, method, options).await?)
        } else {
            let created = self.call(2, "session/new", options).await?;
            let id = created["sessionId"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 512)
                .ok_or_else(|| io::Error::other("missing ACP session ID"))?
                .to_owned();
            (id, created)
        };
        // A restored Copilot session can override the CLI startup mode.
        let copilot_mode = if task.copilot_plan == Some(true) {
            "plan"
        } else {
            "interactive"
        };
        if task.agent == Agent::Copilot
            && task.copilot_plan.is_some()
            && config["modes"]["availableModes"]
                .as_array()
                .is_some_and(|modes| modes.iter().any(|m| m["id"] == copilot_mode))
            && config["modes"]["currentModeId"] != copilot_mode
        {
            self.call(
                8,
                "session/set_mode",
                json!({"sessionId":session,"modeId":copilot_mode}),
            )
            .await?;
        }
        if let Some(mode) = task.opencode_mode.as_deref() {
            let target = match (task.agent, mode) {
                (Agent::Opencode, "plan") => "plan",
                (Agent::Opencode, "default") => "build",
                _ => return Err(io::Error::other("invalid OpenCode session mode")),
            };
            if config["configOptions"]
                .as_array()
                .is_some_and(|opts| opts.iter().any(|o| o["category"] == "mode"))
            {
                self.configure(&session, &mut config, "mode", target, 8)
                    .await?;
            } else if config["modes"]["availableModes"]
                .as_array()
                .is_some_and(|modes| modes.iter().any(|m| m["id"] == target))
            {
                self.call(
                    8,
                    "session/set_mode",
                    json!({"sessionId":session,"modeId":target}),
                )
                .await?;
            } else {
                return Err(io::Error::other(
                    "OpenCode did not advertise requested mode",
                ));
            }
        }
        if let Some(model) = &task.model {
            self.configure(&session, &mut config, "model", model, 3)
                .await?;
        }
        if let Some(effort) = &task.effort {
            self.configure(&session, &mut config, "thought_level", effort, 5)
                .await?;
        }
        self.approval
            .effort_options
            .send_replace(EffortOptions::read(&config));
        self.clock = tools::GenerationClock::start();
        let mut prompt = Vec::new();
        if task.agent == Agent::Copilot && task.copilot_plan == Some(true) {
            // Some ACP versions accept --mode without passing the policy to the model.
            prompt.push(json!({"type":"text","text":"Plan mode for this turn only. Inspect the request and propose a plan. Do not edit files, execute changes or delegate work. Wait for the user to switch to interactive mode before implementing."}));
        }
        prompt.push(json!({"type":"text","text":task.prompt}));
        prompt.extend(task.files.iter().map(attachments::File::image));
        let result = self
            .call(
                4,
                "session/prompt",
                json!({"sessionId":session,"prompt":prompt}),
            )
            .await?;
        if result["stopReason"] != "end_turn" {
            return Err(io::Error::other(format!(
                "ACP stopped: {}",
                result["stopReason"]
            )));
        }
        // OpenCode returns the final call on prompt completion. Prefer streamed call totals when supplied.
        if task.agent == Agent::Opencode && self.usage.as_ref().is_some_and(|u| u.turns.is_none()) {
            self.usage = opencode_usage(&result["usage"]);
        }
        // Let persistent servers flush the turn before the per-task process exits.
        if capabilities["sessionCapabilities"]["close"].is_object() {
            self.call(6, "session/close", json!({"sessionId":session}))
                .await?;
        }
        Ok(restore.map(|_| session))
    }
}

pub(super) async fn dsh_models(root: &std::path::Path) -> io::Result<String> {
    if std::env::var("FUNFLEET_DSH_MODELS").as_deref() != Ok("1") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut cmd = runner::agent_command(Agent::Dsh);
    cmd.current_dir(root).args(Agent::Dsh.acp().unwrap());
    let mut probe = Session {
        forms: false,
        clock: tools::GenerationClock::start(),
        usage: None,
        context: None,
        io: Lines::spawn(cmd, 1048576)?,
        progress: watch::channel(String::new()).0,
        approval: Approval {
            effort_options: watch::channel(None).0,
            steers: watch::channel(None).1,
            ack: watch::channel(None).0,
            tools: watch::channel(Vec::new()).0,
            asks: watch::channel(None).0,
            decisions: watch::channel(None).1,
        },
    };
    let init = probe
        .call(
            1,
            "initialize",
            json!({"protocolVersion":1,"clientCapabilities":{}}),
        )
        .await?;
    if init["protocolVersion"] != 1
        || !init["agentCapabilities"]["sessionCapabilities"]["close"].is_object()
    {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let created = probe
        .call(2, "session/new", json!({"cwd":root,"mcpServers":[]}))
        .await?;
    let id = created["sessionId"]
        .as_str()
        .filter(|id| !id.is_empty() && id.len() <= 512)
        .ok_or(io::ErrorKind::InvalidData)?;
    // Close this probe's own session before processing its catalog. Never touch history files.
    probe
        .call(3, "session/close", json!({"sessionId":id}))
        .await?;
    let options = created["configOptions"]
        .as_array()
        .and_then(|opts| {
            opts.iter()
                .find(|o| o["category"] == "model" && o["type"] == "select")
        })
        .and_then(|o| o["options"].as_array())
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut rows = Vec::new();
    for group in options {
        for item in group["options"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_else(|| std::slice::from_ref(group))
        {
            if let Some(id) = item["value"]
                .as_str()
                .filter(|s| hub::valid_agent_model(Agent::Dsh, s))
            {
                rows.push(json!({"modelId":id}));
            }
        }
    }
    let catalog = project::model_aliases(Agent::Dsh, &rows);
    if catalog.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(json!(catalog).to_string())
}

pub(super) async fn execute(
    cmd: Command,
    root: PathBuf,
    task: Task,
    progress: watch::Sender<String>,
    approval: Approval,
) -> Report {
    let result = tokio::time::timeout(Duration::from_secs(300), async {
        let mut session = Session {
            forms: matches!(task.agent, Agent::Antigravity | Agent::Opencode),
            io: Lines::spawn(cmd, 1048576)?,
            clock: tools::GenerationClock::start(),
            usage: Some(Usage::default()),
            context: None,
            progress: progress.clone(),
            approval,
        };
        let id = session.run(root, &task).await?;
        let mut usage = session
            .usage
            .filter(|u| u.turns.is_some() || u.input_tokens > 0 || u.output_tokens > 0);
        if let Some(u) = usage.as_mut() {
            u.generation_ms = session.clock.millis();
            if let Some((used, size)) = session.context {
                u.context_used = Some(used);
                u.context_window = Some(size);
            }
        }
        Ok::<_, io::Error>((id, usage))
    })
    .await
    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
    let (success, output, resume, usage) = match result {
        Ok((id, usage)) => (true, progress.borrow().clone(), id, usage),
        Err(e) => (
            false,
            e.to_string().chars().take(4096).collect(),
            None,
            None,
        ),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn custom_form_answers_and_skip_are_atomic() {
        let q = json!({"title":"Color","type":"string","oneOf":[{"const":"2","title":"Blue"}]});
        let request = json!({"mode":"form","requestedSchema":{"type":"object","properties":{"q1":q,"q2":q,"q2_other":{"type":"string"}}}});
        for accept in [true, false] {
            let (asks, mut pending) = watch::channel(None);
            let (sender, decisions) = watch::channel(None);
            let mut approval = Approval {
                effort_options: watch::channel(None).0,
                asks,
                decisions,
                tools: watch::channel(Vec::new()).0,
                steers: watch::channel(None).1,
                ack: watch::channel(None).0,
            };
            let respond = async {
                for (step, answer) in [(1, "Blue"), (2, "Green")] {
                    let ask = pending
                        .wait_for(Option::is_some)
                        .await
                        .unwrap()
                        .clone()
                        .unwrap();
                    let details: Value = serde_json::from_str(&ask.details).unwrap();
                    assert_eq!(details["formIndex"], step);
                    assert_eq!(details["formCount"], 2);
                    assert_eq!(details["allowFreeText"], step == 2);
                    sender.send_replace(Some((
                        ask.key,
                        step == 1 || accept,
                        Some(answer.to_owned()),
                    )));
                    if step == 1 {
                        pending.changed().await.unwrap();
                    }
                }
            };
            let (result, ()) = tokio::join!(approval.form(&request), respond);
            assert_eq!(
                result,
                if accept {
                    json!({"action":"accept","content":{"q1":"2","q2_other":"Green"}})
                } else {
                    json!({"action":"cancel"})
                }
            );
        }
    }

    #[test]
    fn consecutive_questions_are_validated_before_prompting() {
        let q = json!({"title":"Color","type":"string","oneOf":[{"const":"2","title":"Blue"}]});
        let mut request = json!({"requestedSchema":{"type":"object","properties":{"q0":q,"q1":q,"q1_custom":{"type":"string"}}}});
        let forms = choice_form(&request).unwrap();
        assert_eq!(forms.len(), 2);
        assert_eq!(forms[1].values["Blue"], "2");
        assert_eq!(forms[1].free_text.as_deref(), Some("q1_custom"));
        request["requestedSchema"]["properties"]["q3"] = q;
        assert!(choice_form(&request).is_none());
    }

    #[test]
    fn rejects_ambiguous_and_secret_choices() {
        let mut request = json!({"mode":"form","requestedSchema":{"type":"object","properties":{"q1":{"title":"Color","type":"string","oneOf":[{"const":"1","title":"Blue"}]}}}});
        assert!(choice_form(&request).is_some());
        let field = &mut request["requestedSchema"]["properties"]["q1"];
        field["isSecret"] = json!(true);
        assert!(choice_form(&request).is_none());
        let field = &mut request["requestedSchema"]["properties"]["q1"];
        field["isSecret"] = json!(false);
        field["oneOf"]
            .as_array_mut()
            .unwrap()
            .push(json!({"const":"2","title":"Blue "}));
        assert!(choice_form(&request).is_none());
    }

    #[test]
    fn opencode_final_usage_includes_separate_cache_and_reasoning_counts() {
        let mut value = json!({"inputTokens":10,"cachedReadTokens":2,"cachedWriteTokens":3,"outputTokens":5,"thoughtTokens":1,"totalTokens":21});
        let usage = opencode_usage(&value).unwrap();
        assert_eq!((usage.input_tokens, usage.output_tokens), (15, 6));
        assert_eq!(
            (usage.cache_read_tokens, usage.cache_creation_tokens),
            (2, 3)
        );
        value["totalTokens"] = json!(20);
        assert!(opencode_usage(&value).is_none());
        value["inputTokens"] = json!(u32::MAX);
        assert!(opencode_usage(&value).is_none());
    }
}
