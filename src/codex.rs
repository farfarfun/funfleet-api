use super::*;
use funfleet_core::Lines;
use serde_json::{Value, json};
use std::{io, path::PathBuf, time::Duration};
use tokio::{process::Command, sync::watch};

async fn send(io: &mut Lines, body: Value) -> io::Result<()> {
    io.send(&serde_json::to_vec(&body)?).await
}

async fn decode(io: &mut Lines, line: &[u8]) -> io::Result<Option<Value>> {
    let event: Value = serde_json::from_slice(line)?;
    if event["method"] == "item/tool/requestUserInput" && event.get("id").is_some() {
        return Ok(Some(event));
    }
    if event.get("method").is_some() && event.get("id").is_some() {
        // A read-only run never upgrades permissions on a server request.
        let answer = match event["method"].as_str() {
            Some("item/commandExecution/requestApproval" | "item/fileChange/requestApproval") => {
                json!({"id":event["id"],"result":{"decision":"decline"}})
            }
            _ => {
                json!({"id":event["id"],"error":{"code":-32601,"message":"Unsupported request"}})
            }
        };
        send(io, answer).await?;
        return Ok(None);
    }
    if let Some(message) = event["error"]["message"].as_str() {
        return Err(io::Error::other(
            message.chars().take(512).collect::<String>(),
        ));
    }
    Ok(Some(event))
}

async fn call(io: &mut Lines, id: u32, method: &str, params: Value) -> io::Result<Value> {
    send(io, json!({"id":id,"method":method,"params":params})).await?;
    loop {
        let line = io.receive().await?;
        let Some(event) = decode(io, &line).await? else {
            continue;
        };
        if event.get("method").is_some() && event.get("id").is_some() {
            send(
                io,
                json!({"id":event["id"],"error":{"code":-32601,"message":"No active turn"}}),
            )
            .await?;
            continue;
        }
        if event["id"] == id {
            return Ok(event["result"].clone());
        }
    }
}

#[derive(Default)]
struct Questions {
    resolved: std::collections::HashSet<String>,
    seen: std::collections::HashSet<String>,
    pending: std::collections::VecDeque<Ask>,
    replies: std::collections::HashSet<String>,
}

impl Questions {
    // Native replies can arrive before their question on thread replay.
    // Only the identity is sent back to Hub, never the answer text.
    fn observe_reply(&mut self, item: &Value) {
        if item["type"] != "userMessage" {
            return;
        }
        for part in item["content"].as_array().into_iter().flatten() {
            if part["type"] != "text" {
                continue;
            }
            let Some(body) = part["text"]
                .as_str()
                .map(str::trim)
                .and_then(|text| text.strip_prefix("<send_user_message_question_reply>"))
                .and_then(|text| text.strip_suffix("</send_user_message_question_reply>"))
            else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(body) else {
                continue;
            };
            for row in value
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_else(|| std::slice::from_ref(&value))
            {
                if self.resolved.len() >= 128 {
                    break;
                }
                if let Some(id) = row["questionItemId"]
                    .as_str()
                    .filter(|id| !id.is_empty() && id.len() <= 2048)
                    && row["answer"].is_string()
                {
                    self.resolved.insert(id.to_owned());
                }
            }
        }
        self.pending.retain(|ask| {
            serde_json::from_str::<Value>(&ask.details)
                .ok()
                .is_none_or(|v| {
                    v["id"]
                        .as_str()
                        .is_none_or(|id| !self.resolved.contains(id))
                })
        });
    }

    fn observe(&mut self, item: &Value) {
        if item["delivery"] != "async" {
            return;
        }
        let Some(id) = item["id"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 256)
        else {
            return;
        };
        let Some(rows) = item["questions"].as_array() else {
            return;
        };
        for (index, row) in rows.iter().take(8).enumerate() {
            if self.seen.len() >= 32 {
                break;
            }
            let Some(title) = row["title"].as_str().filter(|v| !v.trim().is_empty()) else {
                continue;
            };
            let native = json!(["request_user_input_async", id, index]).to_string();
            if row["isSecret"] == true
                || self.resolved.contains(&native)
                || !self.seen.insert(native.clone())
            {
                continue;
            }
            let options: Vec<_> = row["options"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .take(32)
                .map(|label| json!({"label":label}))
                .collect();
            let mut info =
                json!({"id":native,"isBlocking":false,"question":title,"options":options});
            for field in ["header", "placeholder", "prefill"] {
                if let Some(value) = row[field].as_str().filter(|v| v.len() <= 4096) {
                    info[field] = json!(value);
                }
            }
            let details = info.to_string();
            if details.len() <= 16384 {
                self.pending.push_back(Ask {
                    key: uuid::Uuid::new_v4().to_string(),
                    details,
                    question: true,
                });
            }
        }
    }
}

pub(super) async fn execute(
    cmd: Command,
    root: PathBuf,
    task: Task,
    images: &[attachments::ImagePath],
    progress: watch::Sender<String>,
    mut approval: acp::Approval,
) -> Report {
    let mut questions = Questions::default();
    let mut codex_turn = None;
    let mut usage = None;
    let mut resume = None;
    let run = async {
        let mut io = initialize(cmd, task.plan).await?;
        let mut settings =
            json!({"cwd":root,"sandbox":"read-only","approvalPolicy":"never","model":task.model});
        if task.fast {
            settings["serviceTier"] = json!("fast");
        } else if task.standard_tier {
            // Explicit null clears a tier inherited from the native thread.
            settings["serviceTier"] = Value::Null;
        }
        let method = if let Some(id) = &task.resume {
            settings["threadId"] = json!(id);
            if task.codex_fork {
                "thread/fork"
            } else {
                "thread/resume"
            }
        } else {
            "thread/start"
        };
        let ready = call(&mut io, 2, method, settings).await?;
        let thread = ready["thread"]["id"]
            .as_str()
            .filter(|id| {
                uuid::Uuid::parse_str(id).is_ok()
                    && task
                        .resume
                        .as_deref()
                        .is_none_or(|old| (old == *id) != task.codex_fork)
            })
            .ok_or_else(|| io::Error::other("invalid Codex thread"))?;
        resume = Some(thread.to_owned());
        if task.resume.is_some() {
            for turn in ready["thread"]["turns"]
                .as_array()
                .into_iter()
                .flatten()
                .rev()
            {
                for item in turn["items"].as_array().into_iter().flatten().rev() {
                    questions.observe_reply(item);
                }
                if questions.resolved.len() >= 128 {
                    break;
                }
            }
        }
        let mut input = vec![json!({"type":"text","text":task.prompt})];
        input.extend(
            images
                .iter()
                .map(|path| json!({"type":"localImage","path":path.0})),
        );
        let mut clock = tools::GenerationClock::start();
        let mut turn_params = json!({"threadId":thread,"input":input,"effort":task.effort});
        if task.plan {
            let model = ready["model"]
                .as_str()
                .or(task.model.as_deref())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| io::Error::other("Plan mode requires a resolved model"))?;
            turn_params["collaborationMode"] = json!({"mode":"plan","settings":{"model":model,"reasoning_effort":task.effort,"developer_instructions":null}});
        }
        let response = call(&mut io, 3, "turn/start", turn_params).await?;
        let turn = response["turn"]["id"]
            .as_str()
            .ok_or_else(|| io::Error::other("missing Codex turn"))?;
        codex_turn = Some(turn.to_owned());
        let mut finished = String::new();
        let mut inflight = None::<String>;

        loop {
            let available = approval.asks.borrow().is_none();
            if let Some(ask) = questions.pending.front()
                && available
            {
                approval.asks.send_replace(Some(ask.clone()));
            }
            let line = tokio::select! {
                data=io.receive()=>data?,
                changed=approval.decisions.changed(),if !questions.pending.is_empty()=>{
                    changed.map_err(|_|io::Error::other("Runner closed"))?;
                    let Some((key,allow,text))=approval.decisions.borrow_and_update().clone() else{continue};
                    if !questions.pending.front().is_some_and(|q|q.key==key){continue;}
                    let ask=questions.pending.pop_front().unwrap();
                    approval.asks.send_replace(None);
                    if allow && let Some(answer)=text{
                        let data:Value=serde_json::from_str(&ask.details)?;
                        let payload=json!([{"questionItemId":data["id"],"question":data["question"],"answer":answer}]);
                        let text=format!("<send_user_message_question_reply>\n{payload}\n</send_user_message_question_reply>");
                        questions.replies.insert(key.clone());
                        send(&mut io,json!({"id":key,"method":"turn/steer","params":{
                            "threadId":thread,"expectedTurnId":turn,"input":[{"type":"text","text":text}]
                        }})).await?;
                    }
                    continue;
                }
                changed=approval.steers.changed(),if inflight.is_none()=>{
                    changed.map_err(|_|io::Error::other("Runner closed"))?;
                    let Some(input)=approval.steers.borrow_and_update().clone()else{continue};
                    send(&mut io,json!({"id":input.id,"method":"turn/steer","params":{
                        "threadId":thread,"expectedTurnId":turn,"input":[{"type":"text","text":input.text}]
                    }})).await?;
                    inflight=Some(input.id);
                    continue;
                }
            };
            if !questions.replies.is_empty() {
                let event: Value = serde_json::from_slice(&line)?;
                if event.get("method").is_none()
                    && event["id"]
                        .as_str()
                        .is_some_and(|id| questions.replies.remove(id))
                {
                    if event["result"]["turnId"] != turn {
                        eprintln!("Codex did not acknowledge optional answer");
                    }
                    continue;
                }
            }
            if let Some(id) = &inflight {
                let event: Value = serde_json::from_slice(&line)?;
                if event.get("method").is_none() && event["id"] == id.as_str() {
                    approval.ack.send_replace(Some(SteerAck {
                        id: id.clone(),
                        accepted: event["result"]["turnId"] == turn,
                    }));
                    inflight = None;
                    continue;
                }
            }
            let Some(event) = decode(&mut io, &line).await? else {
                continue;
            };
            let p = &event["params"];
            if event["method"] == "item/tool/requestUserInput" && event.get("id").is_some() {
                let waiting = std::time::Instant::now();
                let mut answers = json!({});
                if p["threadId"] == thread
                    && p["turnId"] == turn
                    && let Some(questions) = p["questions"].as_array().filter(|q| q.len() <= 8)
                {
                    for q in questions {
                        let Some(id) = q["id"].as_str().filter(|s| !s.is_empty() && s.len() <= 256)
                        else {
                            continue;
                        };
                        if q["isSecret"] == true || !q["question"].is_string() {
                            continue;
                        }
                        if let Some(text) = approval.ask(q.to_string(), true).await {
                            answers[id] = json!({"answers":[text]});
                        }
                    }
                }
                send(
                    &mut io,
                    json!({"id":event["id"],"result":{"answers":answers}}),
                )
                .await?;
                clock.waited(waiting.elapsed());
                continue;
            }
            if p["threadId"] != thread || (p["turnId"].is_string() && p["turnId"] != turn) {
                continue;
            }
            let item = &p["item"];
            match event["method"].as_str() {
                Some("item/completed") if item["type"] == "userMessage" => {
                    let before = questions.pending.front().map(|a| a.key.clone());
                    questions.observe_reply(item);
                    if before.is_some()
                        && before.as_ref() != questions.pending.front().map(|a| &a.key)
                    {
                        approval.asks.send_replace(None);
                    }
                }
                Some("item/agentMessage/delta" | "item/plan/delta") => {
                    if let Some(delta) = p["delta"].as_str() {
                        if progress.borrow().len() + delta.len() > 196608 {
                            return Err(io::Error::other("output limit exceeded"));
                        }
                        progress.send_modify(|text| text.push_str(delta));
                    }
                }
                Some("item/commandExecution/outputDelta") if p["turnId"] == turn => {
                    tools::command_delta(&approval.tools, p);
                }
                Some("item/completed") if item["type"] == "imageGeneration" => {
                    let image = item["result"]
                        .as_str()
                        .and_then(attachments::inline_png)
                        .unwrap_or_else(|| "[图片格式或尺寸不支持]".into());
                    if finished.len() + image.len() > 196608 {
                        return Err(io::Error::other("output limit exceeded"));
                    }
                    finished.push_str(&image);
                    progress.send_replace(finished.clone());
                }
                Some("item/completed")
                    if item["type"] == "agentMessage" || item["type"] == "plan" =>
                {
                    if item["type"] == "agentMessage" {
                        questions.observe(item);
                    }
                    if let Some(text) = item["text"].as_str() {
                        if !finished.is_empty() {
                            finished.push('\n');
                        }
                        finished.push_str(text);
                        if finished.len() > 196608 {
                            return Err(io::Error::other("output limit exceeded"));
                        }
                        progress.send_replace(finished.clone());
                    }
                }
                Some("item/started" | "item/completed")
                    if matches!(
                        item["type"].as_str(),
                        Some("commandExecution" | "mcpToolCall" | "fileChange" | "webSearch")
                    ) =>
                {
                    clock.tool(&item["id"], event["method"] == "item/started");
                    tools::record(
                        &approval.tools,
                        &item["id"],
                        item["tool"].as_str().or_else(|| item["type"].as_str()),
                        item["status"]
                            .as_str()
                            .unwrap_or(if event["method"] == "item/completed" {
                                "completed"
                            } else {
                                "in_progress"
                            }),
                        item,
                        None,
                    );
                }
                Some("thread/tokenUsage/updated") => {
                    let total = &p["tokenUsage"]["total"];
                    usage = Usage::parse(
                        &json!({"input_tokens":total["inputTokens"],"output_tokens":total["outputTokens"],"cached_input_tokens":total["cachedInputTokens"]}),
                        Agent::Codex,
                    );
                    if let Some(u) = usage.as_mut() {
                        u.context_window = p["tokenUsage"]["modelContextWindow"].as_u64();
                        u.context_used = p["tokenUsage"]["last"]["totalTokens"].as_u64();
                    }
                }
                Some("turn/completed") if p["turn"]["id"] == turn => {
                    if p["turn"]["status"] != "completed" || progress.borrow().is_empty() {
                        return Err(io::Error::other(
                            p["turn"]["error"]["message"]
                                .as_str()
                                .unwrap_or("Codex turn incomplete")
                                .to_owned(),
                        ));
                    }
                    if let Some(u) = usage.as_mut() {
                        u.generation_ms = clock.millis();
                    }
                    return Ok(progress.borrow().clone());
                }
                _ => {}
            }
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(300), run)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
    Report {
        codex_turn,
        resolved_questions: questions.resolved.into_iter().collect(),
        questions: questions.pending.into(),
        id: task.id,
        success: result.is_ok(),
        output: result.unwrap_or_else(|e| e.to_string().chars().take(4096).collect()),
        usage,
        resume,
    }
}

async fn initialize(mut cmd: Command, experimental: bool) -> io::Result<Lines> {
    cmd.arg("app-server");
    let mut io = Lines::spawn(cmd, 8 * 1024 * 1024)?;
    let mut params = json!({"clientInfo":{"name":"funfleet","version":env!("CARGO_PKG_VERSION")}});
    if experimental {
        params["capabilities"] = json!({"experimentalApi":true});
    }
    call(&mut io, 1, "initialize", params).await?;
    send(&mut io, json!({"method":"initialized","params":{}})).await?;
    Ok(io)
}

pub(super) async fn fork_snapshot(
    root: &std::path::Path,
    native: &str,
    turn: &str,
) -> io::Result<String> {
    let mut cmd = runner::agent_command(Agent::Codex);
    cmd.current_dir(root);
    let mut io = initialize(cmd, true).await?;
    let prior = call(
        &mut io,
        2,
        "thread/read",
        json!({"threadId":native,"includeTurns":false}),
    )
    .await?;
    if prior["thread"]["id"] != native
        || prior["thread"]["cwd"].as_str().map(std::path::Path::new) != Some(root)
    {
        return Err(io::Error::other("source workspace mismatch"));
    }
    let result = call(
        &mut io,
        3,
        "thread/fork",
        json!({"threadId":native,"cwd":root,"lastTurnId":turn,"deferGoalContinuation":true,"excludeTurns":true,"sandbox":"read-only","approvalPolicy":"never"}),
    )
    .await?;
    result["thread"]["id"]
        .as_str()
        .filter(|id| *id != native && uuid::Uuid::parse_str(id).is_ok())
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("invalid fork id"))
}

pub(super) fn quota_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

pub(super) fn plan_label(value: &str) -> Option<&'static str> {
    [
        "Free",
        "Plus",
        "Pro",
        "Team",
        "Business",
        "Enterprise",
        "Edu",
        "Go",
        "Max",
    ]
    .into_iter()
    .find(|label| label.eq_ignore_ascii_case(value))
}

pub(super) async fn quotas(cmd: Command) -> io::Result<Value> {
    let mut io = initialize(cmd, false).await?;
    let limits = call(&mut io, 2, "account/rateLimits/read", json!({})).await;
    let account = tokio::time::timeout(
        Duration::from_secs(1),
        call(&mut io, 3, "account/read", json!({"refreshToken":false})),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or_default();
    if account["account"].is_null() && account["requiresOpenaiAuth"] == true {
        return Ok(json!({"signedOut":true}));
    }
    if limits.is_err() && account["account"]["type"] == "apiKey" {
        return Ok(json!({"apiKeyAuth":true}));
    }
    let reply = limits?;
    let windows = |entry: &Value| {
        let mut out = json!({});
        for key in ["primary", "secondary"] {
            let window = &entry[key];
            let number = |camel: &str, snake: &str| {
                window[camel].as_u64().or_else(|| window[snake].as_u64())
            };
            if let Some(used) = window["usedPercent"]
                .as_f64()
                .or_else(|| window["used_percent"].as_f64())
            {
                out[key] = json!({"used":used,"minutes":number("windowDurationMins","window_duration_mins"),"reset":number("resetsAt","resets_at")});
            }
        }
        out
    };
    let mut out = windows(&reply["rateLimits"]);
    if account["account"]["type"] == "apiKey" {
        out["apiKeyAuth"] = json!(true);
    }
    let plan = account["account"]["planType"]
        .as_str()
        .or_else(|| reply["rateLimits"]["planType"].as_str());
    if let Some(plan) = plan.and_then(plan_label) {
        out["plan"] = json!(plan);
    }
    if reply["rateLimits"]["spendControlReached"] == true {
        out["spendControlReached"] = json!(true);
    }
    let credits = &reply["rateLimits"]["credits"];
    if credits["unlimited"] == true {
        out["unlimited"] = json!(true);
    } else if credits["hasCredits"] == true {
        let balance = &credits["balance"];
        if let Some(value) = balance.as_f64().or_else(|| balance.as_str()?.parse().ok())
            && value.is_finite()
        {
            out["balance"] = json!(value);
        }
    }
    if let Some(count) = reply["rateLimitResetCredits"]["availableCount"].as_u64() {
        out["freeResets"] = json!(count);
    }
    if let Some(groups) = reply["rateLimitsByLimitId"].as_object() {
        for (id, entry) in groups.iter().take(32) {
            if !quota_id(id) {
                continue;
            }
            let mut group = windows(entry);
            group["name"] = json!(entry["limitName"].as_str().filter(|name| !name.is_empty()
                && name.len() <= 80
                && !name.chars().any(char::is_control)));
            out["groups"][id] = group;
        }
    }
    Ok(out)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Model {
    pub id: String,
    display_name: String,
    is_default: bool,
    default_reasoning_effort: Option<String>,
    default_service_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    supported_reasoning_efforts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    service_tiers: Vec<String>,
}

impl Model {
    pub fn valid(&self) -> bool {
        hub::valid_model(&self.id)
            && self.display_name.len() <= 256
            && !self.display_name.chars().any(char::is_control)
            && self.service_tiers.len() <= 32
            && self.supported_reasoning_efforts.len() <= 32
            && self
                .supported_reasoning_efforts
                .iter()
                .chain(&self.service_tiers)
                .chain(&self.default_reasoning_effort)
                .chain(&self.default_service_tier)
                .all(|v| hub::valid_model(v))
    }
    fn parse(entry: &Value) -> Option<Self> {
        let id = entry["model"].as_str().or_else(|| entry["id"].as_str())?;
        let mut tiers = std::collections::BTreeSet::new();
        for item in entry["serviceTiers"].as_array().into_iter().flatten() {
            for field in ["id", "name"] {
                if let Some(token) = item[field].as_str().filter(|v| hub::valid_model(v)) {
                    tiers.insert(token.to_ascii_lowercase());
                }
            }
        }
        let model = Self {
            id: id.into(),
            display_name: entry["displayName"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(id)
                .into(),
            is_default: entry["isDefault"] == true,
            default_reasoning_effort: entry["defaultReasoningEffort"].as_str().map(String::from),
            default_service_tier: entry["defaultServiceTier"].as_str().map(String::from),
            supported_reasoning_efforts: entry["supportedReasoningEfforts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["reasoningEffort"].as_str().map(String::from))
                .collect(),
            service_tiers: tiers.into_iter().collect(),
        };
        model.valid().then_some(model)
    }
}

pub(super) async fn models(cmd: Command) -> io::Result<Vec<Model>> {
    let mut io = initialize(cmd, false).await?;
    let result = call(&mut io, 2, "model/list", json!({"limit":100})).await?;
    Ok(result["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m["hidden"] != true)
        .filter_map(Model::parse)
        .take(100)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_answers_retire_only_matching_questions_in_either_order() {
        let mut q = Questions::default();
        let ask = json!({"id":"a","delivery":"async","questions":[{"title":"First?"},{"title":"Second?"}]});
        let reply = |index| {
            let data = json!([{"answer":"yes","questionItemId":json!(["request_user_input_async","a",index]).to_string()}]);
            json!({"type":"userMessage","content":[{"type":"text","text":format!("<send_user_message_question_reply>\n{data}\n</send_user_message_question_reply>")}]})
        };
        q.observe_reply(&reply(1));
        q.observe(&ask);
        assert_eq!(q.pending.len(), 1);
        q.observe_reply(&reply(0));
        assert!(q.pending.is_empty());
    }
}
