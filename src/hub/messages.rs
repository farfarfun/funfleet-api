use super::*;
use axum::extract::State;
use ring::digest::{SHA256, digest};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Message {
    #[serde(default)]
    text: String,
    local_id: Option<String>,
    scheduled_at: Option<i64>,
    delivery_mode: Option<String>,
    #[serde(default)]
    attachments: Vec<Value>,
}

pub(super) async fn send(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    h: HeaderMap,
    Path(thread): Path<String>,
    Json(msg): Json<Message>,
) -> Reply {
    hub.authorize(&h)?;
    let bad = StatusCode::BAD_REQUEST;
    let mode = msg.delivery_mode.as_deref().unwrap_or("queue");
    if !matches!(mode, "queue" | "default" | "steer")
        || msg.text.trim().is_empty()
        || msg.text.len() > 16384
        || !msg.attachments.is_empty()
        || msg
            .local_id
            .as_ref()
            .is_some_and(|s| s.trim().is_empty() || s.len() > 256)
        || msg.scheduled_at.is_some() && (msg.local_id.is_none() || mode == "steer")
    {
        return Err(bad);
    }
    let prefer_steer = match mode {
        "default" if msg.scheduled_at.is_none() => {
            let owner = registry.values().find(|item| item.owner).ok_or(INTERNAL)?;
            let db = owner.lock()?;
            settings::follow_up(&db)? == "steer"
        }
        "steer" => true,
        _ => false,
    };
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    let (machine, agent, workspace): (String, String, String) = tx
        .query_row(
            "SELECT machine,agent,workspace FROM sessions WHERE id=?1 AND thread=id AND archived=0",
            [&thread],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let ok = || Ok(Json(json!({"ok":true})));
    let id = uuid::Uuid::new_v4().to_string();
    if let Some(local) = &msg.local_id {
        let hash = digest(&SHA256, &serde_json::to_vec(&msg).map_err(|_| bad)?);
        let changed = tx
            .execute(
                "INSERT OR IGNORE INTO message_keys VALUES(?1,?2,?3,?4)",
                params![thread, local, id, hash.as_ref()],
            )
            .map_err(|_| INTERNAL)?;
        if changed == 0 {
            let same: bool = tx
                .query_row(
                    "SELECT hash=?3 FROM message_keys WHERE thread=?1 AND local=?2",
                    params![thread, local, hash.as_ref()],
                    |r| r.get(0),
                )
                .map_err(|_| INTERNAL)?;
            return if same {
                ok()
            } else {
                Err(StatusCode::CONFLICT)
            };
        }
    }
    control::check(&tx, &thread, None)?;
    if prefer_steer && msg.text.len() <= 4096 {
        let task:Option<String>=tx.query_row("SELECT id FROM sessions WHERE thread=?1 AND state='running' AND steerable=1 AND NOT EXISTS(SELECT 1 FROM approvals WHERE task=sessions.id AND allow IS NULL)",[&thread],|r|r.get(0)).optional().map_err(|_|INTERNAL)?;
        if let Some(task) = task {
            match steer::insert(&tx, &task, &id, &msg.text) {
                Ok(()) => {
                    tx.commit().map_err(|_| INTERNAL)?;
                    hub.notify();
                    return ok();
                }
                Err(StatusCode::CONFLICT) if mode == "default" => {}
                Err(e) => return Err(e),
            }
        }
    }
    if mode == "steer" {
        return Err(StatusCode::CONFLICT);
    }
    let scheduled = if let Some(ms) = msg.scheduled_at {
        let now = (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;
        if ms <= now || ms > now + 604800000 {
            return Err(bad);
        }
        Some((ms + 999) / 1000)
    } else {
        None
    };
    let input=serde_json::from_value(json!({"id":id,"thread":thread,"machine":machine,"workspace":workspace,"agent":agent,"prompt":msg.text,"scheduled":scheduled})).map_err(|_|bad)?;
    let _ = enqueue(&hub, &tx, input)?;
    tx.commit().map_err(|_| INTERNAL)?;
    ok()
}
