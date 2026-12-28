use super::*;
use serde_json::Value;
use tokio::sync::watch;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Tool {
    id: String,
    title: String,
    status: String,
}

pub(super) type Updates = watch::Sender<Vec<Tool>>;

pub(super) fn record(updates: &Updates, id: &Value, title: Option<&str>, status: &str) {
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
        if let Some(item) = items.iter_mut().find(|item| item.id == id) {
            item.status = status.to_owned();
            if let Some(title) = title {
                item.title = title.chars().take(256).collect();
            }
        } else if items.len() < 32 {
            items.push(Tool {
                id: id.to_string(),
                title: title.unwrap_or("tool").chars().take(256).collect(),
                status: status.to_owned(),
            });
        }
    });
}

pub(super) fn encode(items: &[Tool]) -> Result<String, axum::http::StatusCode> {
    if items.len() > 32
        || items.iter().any(|t| {
            t.id.is_empty()
                || t.id.len() > 256
                || t.title.len() > 1024
                || !matches!(
                    t.status.as_str(),
                    "pending" | "in_progress" | "completed" | "failed"
                )
        })
    {
        return Err(axum::http::StatusCode::BAD_REQUEST);
    }
    serde_json::to_string(items).map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)
}
