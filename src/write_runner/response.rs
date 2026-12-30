//! A provider may return tool events even after tools have been disabled.
//! Never give the team CLI the original stream. Wait for one completed answer,
//! validate the schema and emit only the minimum text events it needs.
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    content: String,
}

fn message(item: &Value) -> Option<&str> {
    if item["type"] != "message"
        || item["role"] != "assistant"
        || item.get("status").is_some_and(|s| s != "completed")
    {
        return None;
    }
    let [part] = item["content"].as_array()?.as_slice() else {
        return None;
    };
    if part["type"] != "output_text" {
        return None;
    }
    part["text"].as_str()
}

fn answer(response: &Value) -> Option<String> {
    if response["status"] != "completed"
        || !response["error"].is_null()
        || !response["incomplete_details"].is_null()
    {
        return None;
    }
    let mut items = response["output"]
        .as_array()?
        .iter()
        .filter(|item| item["type"] != "reasoning");
    let text = message(items.next()?)?;
    if items.next().is_some() {
        return None;
    }
    let candidate: Candidate = serde_json::from_str(text).ok()?;
    if candidate.content.len() > 32768 || candidate.content.contains('\0') {
        return None;
    }
    Some(json!({"content":candidate.content}).to_string())
}

pub(super) fn team_stream(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut completed = None;
    let mut usage = Value::Null;
    for line in std::str::from_utf8(bytes).ok()?.lines() {
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        if data.trim() == "[DONE]" && completed.is_some() {
            continue;
        }
        let event: Value = serde_json::from_str(data).ok()?;
        // Some Responses gateways attach metadata before or after the final
        // frame. It is never a result, tool invocation or source of usage.
        if event["type"] == "response.metadata" {
            continue;
        }
        if completed.is_some() {
            return None;
        }
        match event["type"].as_str()? {
            "response.created"
            | "response.queued"
            | "response.in_progress"
            | "response.output_text.delta"
            | "response.output_text.done"
            | "response.reasoning_text.delta"
            | "response.reasoning_text.done"
            | "response.reasoning_summary_part.added"
            | "response.reasoning_summary_part.done"
            | "response.reasoning_summary_text.delta"
            | "response.reasoning_summary_text.done" => (),
            "response.output_item.added" | "response.output_item.done" => {
                let item = &event["item"];
                if item["type"] != "reasoning"
                    && !(item["type"] == "message" && item["role"] == "assistant")
                {
                    return None;
                }
            }
            "response.content_part.added" | "response.content_part.done" => {
                if !matches!(
                    event["part"]["type"].as_str()?,
                    "output_text" | "reasoning_text"
                ) {
                    return None;
                }
            }
            "response.completed" => {
                let response = &event["response"];
                completed = Some(answer(response)?);
                if !response["usage"].is_null() {
                    let input = response["usage"]["input_tokens"].as_u64()?;
                    let output = response["usage"]["output_tokens"].as_u64()?;
                    let total = response["usage"]["total_tokens"].as_u64()?;
                    if output > 8192 || input.checked_add(output)? != total {
                        return None;
                    }
                    usage =
                        json!({"input_tokens":input,"output_tokens":output,"total_tokens":total});
                }
            }
            _ => return None,
        }
    }
    let item = json!({"id":"msg_isolated","type":"message","role":"assistant",
        "status":"completed","content":[{"type":"output_text","text":completed?,"annotations":[]}]});
    let mut data = Vec::new();
    for event in [
        json!({"type":"response.created","response":{"id":"resp_isolated",
            "object":"response","status":"in_progress"}}),
        json!({"type":"response.output_item.done","output_index":0,"item":item}),
        json!({"type":"response.completed","response":{"id":"resp_isolated",
            "object":"response","status":"completed","output":[item],"usage":usage}}),
    ] {
        data.extend_from_slice(
            format!("event: {}\ndata: {event}\n\n", event["type"].as_str()?).as_bytes(),
        );
    }
    Some(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(event: Value) -> String {
        format!("data: {event}\r\n\r\n")
    }

    fn completed() -> Value {
        json!({"type":"response.completed","response":{"status":"completed","output":[
            {"type":"reasoning","summary":"private"},
            {"type":"message","role":"assistant","content":[{"type":"output_text",
            "text":json!({"content":"评审\n下一行"}).to_string()}]}
        ]}})
    }

    #[test]
    fn exposes_only_the_validated_candidate() {
        let source = frame(json!({"type":"response.output_text.delta","delta":"private"}))
            + &frame(completed())
            + "data: [DONE]\n\n";
        let output = String::from_utf8(team_stream(source.as_bytes()).unwrap()).unwrap();
        assert!(output.contains("评审"));
        assert!(!output.contains("private"));
        assert_eq!(output.matches("data: ").count(), 3);
    }

    #[test]
    fn strips_gateway_metadata_without_changing_the_completion_contract() {
        let metadata = frame(json!({"type":"response.metadata","extra":"private"}));
        let done = frame(completed());
        let expected = team_stream(done.as_bytes()).unwrap();
        let source = format!("{metadata}{done}{metadata}data: [DONE]\n\n");
        assert_eq!(team_stream(source.as_bytes()).unwrap(), expected);
        assert!(team_stream(metadata.as_bytes()).is_none());
        assert!(team_stream(format!("{done}{metadata}{done}").as_bytes()).is_none());
        let tool =
            frame(json!({"type":"response.output_item.added","item":{"type":"function_call"}}));
        assert!(team_stream(format!("{metadata}{tool}{done}").as_bytes()).is_none());
        assert!(team_stream(format!("{done}{metadata}{tool}").as_bytes()).is_none());
    }

    #[test]
    fn rejects_incomplete_mixed_or_malformed_results() {
        let done = frame(completed());
        assert!(team_stream(b"data: [DONE]\n\n").is_none());
        assert!(team_stream((done.clone() + &done).as_bytes()).is_none());
        for event in [
            json!({"type":"response.output_item.added","item":{"type":"function_call"}}),
            json!({"type":"response.output_item.done","item":{"type":"local_shell_call"}}),
            json!({"type":"response.function_call_arguments.delta"}),
            json!({"type":"response.failed"}),
        ] {
            assert!(team_stream((frame(event) + &done).as_bytes()).is_none());
        }
        let mut event = completed();
        event["response"]["output"][0]["type"] = json!("function_call");
        assert!(team_stream(frame(event).as_bytes()).is_none());
        for text in [
            "plain text".to_string(),
            json!({"content":"answer","action":"edit"}).to_string(),
            json!({"content":"x".repeat(32769)}).to_string(),
        ] {
            let mut event = completed();
            event["response"]["output"][1]["content"][0]["text"] = json!(text);
            assert!(team_stream(frame(event).as_bytes()).is_none());
        }
    }
}
