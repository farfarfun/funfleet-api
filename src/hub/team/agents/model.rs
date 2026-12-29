use super::*;

pub(super) struct Answer {
    pub(super) text: String,
    pub(super) used: i64,
}

type Outcome<T> = Result<T, &'static str>;

pub(super) fn available(agent: &Value) -> bool {
    agent["engine"] == "codex"
        || (agent["engine"] == "chat" && model_policy::chat_endpoint().is_some())
}

fn completed(response: &Value) -> Outcome<Answer> {
    if response["status"] != "completed" || response.get("error").is_some_and(|v| !v.is_null()) {
        return Err("INCOMPLETE");
    }
    let mut text = String::new();
    for item in response["output"].as_array().ok_or("INCOMPLETE")? {
        match item["type"].as_str() {
            Some("reasoning") => continue,
            Some("message") if item["role"] == "assistant" => {
                if item
                    .get("status")
                    .is_some_and(|status| status != "completed")
                {
                    return Err("INCOMPLETE");
                }
                for part in item["content"].as_array().ok_or("INCOMPLETE")? {
                    if part["type"] != "output_text" {
                        return Err("UNSAFE_OUTPUT");
                    }
                    text.push_str(part["text"].as_str().ok_or("INCOMPLETE")?);
                }
            }
            _ => return Err("UNSAFE_OUTPUT"),
        }
    }
    metered(response, text)
}

fn chat_completed(response: &Value) -> Outcome<Answer> {
    let [choice] = response["choices"]
        .as_array()
        .ok_or("INCOMPLETE")?
        .as_slice()
    else {
        return Err("INCOMPLETE");
    };
    let msg = &choice["message"];
    if !response["error"].is_null()
        || choice["finish_reason"] != "stop"
        || msg["role"] != "assistant"
    {
        return Err("INCOMPLETE");
    }
    if ["tool_calls", "function_call", "refusal", "audio"]
        .iter()
        .any(|k| !msg[*k].is_null())
    {
        return Err("UNSAFE_OUTPUT");
    }
    metered(
        response,
        msg["content"].as_str().ok_or("INCOMPLETE")?.to_owned(),
    )
}

fn metered(response: &Value, text: String) -> Outcome<Answer> {
    let used = response["usage"]["total_tokens"]
        .as_i64()
        .filter(|v| (1..=i64::from(i32::MAX)).contains(v))
        .ok_or("METERING_UNAVAILABLE")?;
    if text.trim().is_empty() || text.len() > 16_384 || text.contains('\0') {
        return Err("INCOMPLETE");
    }
    Ok(Answer { text, used })
}

// The destination is supplied by the operator, never by a room or an agent.
// Production requires a dedicated HTTPS endpoint and a separate credential.
pub(super) async fn request(
    testing: bool,
    payload: &Value,
    mut preview: impl FnMut(&str) -> Outcome<()>,
) -> Outcome<Answer> {
    if !model_policy::models()
        .iter()
        .any(|name| payload["model"].as_str() == Some(name.as_str()))
    {
        return Err("MODEL_NOT_ALLOWED");
    }
    let chat = payload.get("messages").is_some();
    let url = if chat {
        model_policy::chat_endpoint()
    } else {
        model_policy::endpoint()
    }
    .ok_or("MODEL_DISABLED")?;
    if testing != (url.scheme() == "http") {
        return Err("MODEL_DISABLED");
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|_| "MODEL_DISABLED")?;
    let mut request = client.post(url).json(payload);
    if !testing {
        let key = std::env::var("FUNFLEET_TEAM_MODEL_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty())
            .ok_or("MODEL_DISABLED")?;
        request = request.bearer_auth(key);
    }
    let mut response = request.send().await.map_err(|_| "MODEL_UNAVAILABLE")?;
    if !response.status().is_success() {
        return Err("MODEL_UNAVAILABLE");
    }
    let streaming = response
        .headers()
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h.starts_with("text/event-stream"));
    if chat && streaming {
        return Err("INCOMPLETE");
    }
    let mut buf = Vec::new();
    let mut size = 0;
    let mut text = String::new();
    while let Some(bytes) = response.chunk().await.map_err(|_| "INCOMPLETE")? {
        size += bytes.len();
        if size > 512 * 1024 {
            return Err("OUTPUT_TOO_LARGE");
        }
        buf.extend_from_slice(&bytes);
        if !streaming {
            continue;
        }
        while let Some(end) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=end).collect();
            let line = std::str::from_utf8(&line).map_err(|_| "INCOMPLETE")?.trim();
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let obj: Value = serde_json::from_str(data).map_err(|_| "INCOMPLETE")?;
            match obj["type"].as_str() {
                Some("response.output_item.added" | "response.output_item.done") => {
                    let item = &obj["item"];
                    if item["type"] != "reasoning"
                        && !(item["type"] == "message" && item["role"] == "assistant")
                    {
                        return Err("UNSAFE_OUTPUT");
                    }
                }
                Some(
                    "response.function_call_arguments.delta"
                    | "response.function_call_arguments.done",
                ) => {
                    return Err("UNSAFE_OUTPUT");
                }
                Some("response.output_text.delta") => {
                    text.push_str(obj["delta"].as_str().ok_or("INCOMPLETE")?);
                    if text.contains('\0') {
                        return Err("UNSAFE_OUTPUT");
                    }
                    if text.len() > 16_384 {
                        return Err("OUTPUT_TOO_LARGE");
                    }
                    preview(&text)?;
                }
                Some("response.completed") => return completed(&obj["response"]),
                Some("response.failed" | "response.incomplete" | "error") => {
                    return Err("INCOMPLETE");
                }
                _ => {}
            }
        }
    }
    if streaming {
        return Err("INCOMPLETE");
    }
    let data = serde_json::from_slice(&buf).map_err(|_| "INCOMPLETE")?;
    if chat {
        chat_completed(&data)
    } else {
        completed(&data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response() -> Value {
        json!({"status":"completed","usage":{"total_tokens":103},"output":[
            {"type":"reasoning","summary":"never shown"},
            {"type":"message","role":"assistant","content":[
                {"type":"output_text","text":"第"},
                {"type":"output_text","text":"一轮"}
            ]}
        ]})
    }

    #[test]
    fn accepts_only_a_metered_text_response() {
        let mut value = response();
        let answer = completed(&value).unwrap();
        assert_eq!(answer.used, 103);
        assert_eq!(answer.text, "第一轮");
        for count in [
            json!(-1),
            json!(0),
            json!(i64::MAX),
            Value::Null,
            json!("2"),
        ] {
            value["usage"]["total_tokens"] = count;
            assert!(matches!(completed(&value), Err("METERING_UNAVAILABLE")));
        }
    }

    #[test]
    fn mixed_tool_and_non_text_output_never_commits_partial_text() {
        let mut value = response();
        value["output"][1]["content"][1]["type"] = json!("refusal");
        assert!(matches!(completed(&value), Err("UNSAFE_OUTPUT")));
        let mut value = response();
        value["output"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"function_call"}));
        assert!(matches!(completed(&value), Err("UNSAFE_OUTPUT")));
        let mut value = response();
        value["output"][1]["status"] = json!("in_progress");
        assert!(matches!(completed(&value), Err("INCOMPLETE")));
        let mut value = response();
        value["status"] = json!("incomplete");
        assert!(matches!(completed(&value), Err("INCOMPLETE")));
    }
}
