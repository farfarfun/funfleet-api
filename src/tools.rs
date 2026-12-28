use super::*;
use serde_json::Value;
use tokio::sync::watch;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Tool {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_id: Option<String>,
    title: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<String>,
}

pub(super) type Updates = watch::Sender<Vec<Tool>>;

fn excerpt(text: &str) -> String {
    if text.len() <= 2048 {
        return text.to_owned();
    }
    let mut cap = 2045;
    while !text.is_char_boundary(cap) {
        cap -= 1;
    }
    format!("{}…", &text[..cap])
}

pub(super) fn command_delta(updates: &Updates, params: &Value) {
    if std::env::var("FUNFLEET_TOOL_DETAILS").as_deref() != Ok("1") {
        return;
    }
    let (Some(id), Some(delta)) = (params["itemId"].as_str(), params["delta"].as_str()) else {
        return;
    };
    if delta.is_empty() {
        return;
    }
    updates.send_if_modified(|items| {
        let Some(item) = items
            .iter_mut()
            .find(|t| t.id == id && t.command.is_some() && t.status == "in_progress")
        else {
            return false;
        };
        let output = item.output.get_or_insert_with(String::new);
        if output.len() >= 2048 || output.len() >= 2045 && output.ends_with('…') {
            return false;
        }
        let preview = excerpt(&format!("{}{}", output, excerpt(delta)));
        if *output == preview {
            return false;
        }
        *output = preview;
        true
    });
}

pub(super) fn record(
    updates: &Updates,
    id: &Value,
    title: Option<&str>,
    status: &str,
    event: &Value,
    parent: Option<&str>,
) {
    let Some(id) = id.as_str().filter(|s| !s.is_empty() && s.len() <= 256) else {
        return;
    };
    let status = match status {
        "completed" => "completed",
        "failed" | "cancelled" => "failed",
        "pending" => "pending",
        _ => "in_progress",
    };
    updates.send_modify(|items| {
        let item = if let Some(index) = items.iter().position(|item| item.id == id) {
            &mut items[index]
        } else {
            if items.len() >= 32 {
                return;
            }
            items.push(Tool {
                id: id.to_string(),
                parent_id: None,
                title: "tool".into(),
                status: String::new(),
                exit_code: None,
                duration_ms: None,
                command: None,
                output: None,
            });
            items.last_mut().unwrap()
        };
        if item.parent_id.is_none()
            && let Some(parent) = parent.filter(|p| !p.is_empty() && p.len() <= 256 && *p != id)
        {
            item.parent_id = Some(parent.to_owned());
        }
        // ACP may send content or title alone, even after the terminal update.
        let partial = event["sessionUpdate"] == "tool_call_update" && !event["status"].is_string();
        if item.status.is_empty()
            || (!partial && !matches!(item.status.as_str(), "completed" | "failed"))
        {
            item.status = status.to_owned();
        }
        if let Some(title) = title {
            item.title = title.chars().take(256).collect();
        }
        if let Some(ms) = event["durationMs"]
            .as_u64()
            .or_else(|| event["duration_ms"].as_u64())
            .and_then(|v| v.try_into().ok())
        {
            item.duration_ms = Some(ms);
        }
        if matches!(
            event["type"].as_str(),
            Some("commandExecution" | "command_execution")
        ) {
            if let Some(code) = event["exitCode"]
                .as_i64()
                .or_else(|| event["exit_code"].as_i64())
                .and_then(|v| v.try_into().ok())
            {
                item.exit_code = Some(code);
            }
            if std::env::var("FUNFLEET_TOOL_DETAILS").as_deref() == Ok("1") {
                if let Some(command) = event["command"].as_str() {
                    item.command = Some(excerpt(command));
                }
                if let Some(output) = event["aggregatedOutput"]
                    .as_str()
                    .or_else(|| event["aggregated_output"].as_str())
                {
                    item.output = Some(excerpt(output));
                }
            }
        }
    });
}

pub(super) fn encode(mut items: Vec<Tool>) -> Result<String, axum::http::StatusCode> {
    if items.len() > 32
        || items.iter().any(|t| {
            t.id.is_empty()
                || t.id.len() > 256
                || t.parent_id
                    .as_ref()
                    .is_some_and(|p| p.is_empty() || p.len() > 256 || p == &t.id)
                || t.title.len() > 1024
                || t.command.as_ref().is_some_and(|v| v.len() > 2048)
                || t.output.as_ref().is_some_and(|v| v.len() > 2048)
                || !matches!(
                    t.status.as_str(),
                    "pending" | "in_progress" | "completed" | "failed"
                )
        })
    {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }
    if std::env::var("FUNFLEET_TOOL_DETAILS").as_deref() != Ok("1") {
        for item in &mut items {
            item.command = None;
            item.output = None;
        }
    }
    serde_json::to_string(&items).map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn excerpts_keep_utf8_boundaries_and_hub_rejects_oversize() {
        let text = "你好".repeat(400);
        let preview = excerpt(&text);
        assert!(preview.len() <= 2048 && preview.ends_with('…'));
        let tools: Vec<Tool> = serde_json::from_value(
            serde_json::json!([{"id":"cmd","title":"read","status":"completed","output":text}]),
        )
        .unwrap();
        assert!(encode(tools).is_err());
    }
}

// Concurrent tools block generation for the union of their running intervals.
pub(super) struct GenerationClock {
    started: std::time::Instant,
    paused: std::time::Duration,
    paused_at: std::time::Instant,
    running: std::collections::HashSet<String>,
}
impl GenerationClock {
    pub fn start() -> Self {
        let started = std::time::Instant::now();
        Self {
            started,
            paused_at: started,
            paused: std::time::Duration::ZERO,
            running: Default::default(),
        }
    }
    pub fn tool(&mut self, id: &Value, starting: bool) {
        let Some(id) = id.as_str() else {
            return;
        };
        if starting {
            if self.running.is_empty() {
                self.paused_at = std::time::Instant::now();
            }
            self.running.insert(id.to_owned());
        } else if self.running.remove(id) && self.running.is_empty() {
            self.paused += self.paused_at.elapsed();
        }
    }
    pub fn waited(&mut self, duration: std::time::Duration) {
        if self.running.is_empty() {
            self.paused += duration;
        }
    }
    pub fn millis(&self) -> Option<u32> {
        if !self.running.is_empty() {
            return None;
        }
        self.started
            .elapsed()
            .saturating_sub(self.paused)
            .as_millis()
            .try_into()
            .ok()
    }
}
