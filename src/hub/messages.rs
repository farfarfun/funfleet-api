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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct StateRequest {
    local_ids: Vec<String>,
}

pub(super) async fn queued_state(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(thread): Path<String>,
    Json(input): Json<StateRequest>,
) -> Reply {
    hub.authorize(&h)?;
    if input.local_ids.len() > 1000
        || input
            .local_ids
            .iter()
            .any(|v| v.trim().is_empty() || v.len() > 256)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    if !db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id AND archived=0)",
            [&thread],
            |r| r.get::<_, bool>(0),
        )
        .map_err(|_| INTERNAL)?
    {
        return Err(StatusCode::NOT_FOUND);
    }
    let rows=query(&db,"WITH wanted AS (SELECT value,min(key) n FROM json_each(?2) GROUP BY value)
        SELECT json_object('localId',m.local,'state',s.state,'steer',t.state,'invokedAt',coalesce(s.started*1000,t.accepted_at))
        FROM wanted w JOIN message_keys m ON m.thread=?1 AND m.local=w.value
        LEFT JOIN sessions s ON s.id=m.delivery AND s.thread=m.thread
        LEFT JOIN steering t ON t.id=m.delivery ORDER BY w.n",params![thread,json!(input.local_ids).to_string()])?;
    let mut queued = vec![];
    let mut uncertain = vec![];
    let mut invoked = vec![];
    for row in &rows {
        let local = &row["localId"];
        if !row["invokedAt"].is_null() {
            invoked.push(json!({"localId":local,"invokedAt":row["invokedAt"]}));
        } else if row["state"] == "queued" {
            queued.push(local);
        } else if row["steer"] == "pending" || row["steer"] == "accepted" {
            uncertain.push(local);
        }
    }
    Ok(Json(
        json!({"queuedLocalIds":queued,"indeterminateLocalIds":uncertain,"invokedLocalMessages":invoked}),
    ))
}

pub(super) async fn cancel(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let message=query(&db,"SELECT json_object('id',s.id,'localId',m.local,'seq',s.rowid,'createdAt',s.created*1000,'invokedAt',s.started*1000,
        'scheduledAt',s.scheduled*1000,'content',json_object('role','user','content',json_object('type','text','text',s.prompt)))
        FROM sessions s LEFT JOIN message_keys m ON m.thread=s.thread AND m.delivery=s.id
        WHERE s.thread=?1 AND s.id=?2 AND s.thread!=s.id
        AND EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id AND archived=0)",params![thread,id])?.pop().ok_or(StatusCode::NOT_FOUND)?;
    if !message["invokedAt"].is_null() {
        return Ok(Json(json!({"status":"invoked","message":message})));
    }
    if db.execute("UPDATE sessions SET state='cancelled' WHERE id=?1 AND thread=?2 AND state IN ('queued','cancelled') AND started IS NULL",params![id,thread]).map_err(|_|INTERNAL)?==0{
        return Err(StatusCode::CONFLICT);
    }
    hub.notify();
    Ok(Json(
        json!({"status":"cancelled","localId":message["localId"]}),
    ))
}
