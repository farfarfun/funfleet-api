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
    seen: std::collections::HashSet<String>,
    pending: std::collections::VecDeque<Ask>,
    replies: std::collections::HashSet<String>,
}

impl Questions {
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
            if row["isSecret"] == true || !self.seen.insert(native.clone()) {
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
            let details =
                json!({"id":native,"isBlocking":false,"question":title,"options":options})
                    .to_string();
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
    let mut usage = None;
    let mut resume = None;
    let run = async {
        let mut io = initialize(cmd).await?;
        let mut settings =
            json!({"cwd":root,"sandbox":"read-only","approvalPolicy":"never","model":task.model});
        if task.fast {
            settings["serviceTier"] = json!("fast");
        }
        let method = if let Some(id) = &task.resume {
            settings["threadId"] = json!(id);
            "thread/resume"
        } else {
            "thread/start"
        };
        let ready = call(&mut io, 2, method, settings).await?;
        let thread = ready["thread"]["id"]
            .as_str()
            .filter(|id| {
                uuid::Uuid::parse_str(id).is_ok()
                    && task.resume.as_deref().is_none_or(|old| old == *id)
            })
            .ok_or_else(|| io::Error::other("invalid Codex thread"))?;
        resume = Some(thread.to_owned());
        let mut input = vec![json!({"type":"text","text":task.prompt})];
        input.extend(
            images
                .iter()
                .map(|path| json!({"type":"localImage","path":path.0})),
        );
        let started = std::time::Instant::now();
        let mut paused = Duration::ZERO;
        let mut tools_running = std::collections::HashSet::new();
        let mut paused_at = started;
        let response = call(
            &mut io,
            3,
            "turn/start",
            json!({"threadId":thread,"input":input,"effort":task.effort}),
        )
        .await?;
        let turn = response["turn"]["id"]
            .as_str()
            .ok_or_else(|| io::Error::other("missing Codex turn"))?;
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
                if tools_running.is_empty() {
                    paused += waiting.elapsed();
                }
                continue;
            }
            if p["threadId"] != thread || (p["turnId"].is_string() && p["turnId"] != turn) {
                continue;
            }
            let item = &p["item"];
            match event["method"].as_str() {
                Some("item/agentMessage/delta") => {
                    if let Some(delta) = p["delta"].as_str() {
                        if progress.borrow().len() + delta.len() > 196608 {
                            return Err(io::Error::other("output limit exceeded"));
                        }
                        progress.send_modify(|text| text.push_str(delta));
                    }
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
                Some("item/completed") if item["type"] == "agentMessage" => {
                    questions.observe(item);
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
                    // Count overlapping tool calls as a single pause.
                    if let Some(id) = item["id"].as_str() {
                        if event["method"] == "item/started" {
                            if tools_running.is_empty() {
                                paused_at = std::time::Instant::now();
                            }
                            tools_running.insert(id.to_owned());
                        } else if tools_running.remove(id) && tools_running.is_empty() {
                            paused += paused_at.elapsed();
                        }
                    }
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
                    if let Some(u) = usage.as_mut()
                        && tools_running.is_empty()
                    {
                        u.generation_ms =
                            u32::try_from(started.elapsed().saturating_sub(paused).as_millis())
                                .ok();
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
        questions: questions.pending.into(),
        id: task.id,
        success: result.is_ok(),
        output: result.unwrap_or_else(|e| e.to_string().chars().take(4096).collect()),
        usage,
        resume,
    }
}

async fn initialize(mut cmd: Command) -> io::Result<Lines> {
    cmd.arg("app-server");
    let mut io = Lines::spawn(cmd, 8 * 1024 * 1024)?;
    call(
        &mut io,
        1,
        "initialize",
        json!({"clientInfo":{"name":"funfleet","version":env!("CARGO_PKG_VERSION")}}),
    )
    .await?;
    send(&mut io, json!({"method":"initialized","params":{}})).await?;
    Ok(io)
}

pub(super) async fn models(cmd: Command) -> io::Result<Vec<String>> {
    let mut io = initialize(cmd).await?;
    let result = call(&mut io, 2, "model/list", json!({"limit":100})).await?;
    Ok(result["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m["hidden"] != true)
        .filter_map(|m| m["model"].as_str().or_else(|| m["id"].as_str()))
        .filter(|s| hub::valid_model(s))
        .take(100)
        .map(String::from)
        .collect())
}
