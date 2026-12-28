use super::*;
use std::time::Duration;
use uuid::Uuid;

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    // The journal rolls back with the originating transaction. It contains IDs only.
    db.execute_batch("
        CREATE TEMP TABLE broadcast(seq INTEGER PRIMARY KEY,kind TEXT NOT NULL,target TEXT NOT NULL);
        CREATE TEMP TRIGGER trim_broadcast AFTER INSERT ON broadcast BEGIN
          DELETE FROM broadcast WHERE seq<=NEW.seq-256;
        END;
        CREATE TEMP TRIGGER session_created AFTER INSERT ON sessions WHEN NEW.thread IS NOT NULL BEGIN
          INSERT INTO broadcast(kind,target) VALUES(iif(NEW.id=NEW.thread,'session-added','messages-invalidated'),NEW.thread);
        END;
        CREATE TEMP TRIGGER session_changed AFTER UPDATE OF state,output,prompt,tools,title,pinned,archived,manual_summary,title_locked,translate_input ON sessions WHEN NEW.thread IS NOT NULL BEGIN
          INSERT INTO broadcast(kind,target) VALUES('session-updated',NEW.thread);
        END;
        CREATE TEMP TRIGGER session_deleted AFTER DELETE ON sessions WHEN OLD.id=OLD.thread BEGIN
          INSERT INTO broadcast(kind,target) VALUES('session-removed',OLD.id);
        END;
        CREATE TEMP TRIGGER machine_label_insert AFTER INSERT ON machine_labels BEGIN
          INSERT INTO broadcast(kind,target) VALUES('machine-updated',NEW.machine);
        END;
        CREATE TEMP TRIGGER machine_label_update AFTER UPDATE ON machine_labels BEGIN
          INSERT INTO broadcast(kind,target) VALUES('machine-updated',NEW.machine);
        END;")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Filter {
    all: Option<String>,
    session_id: Option<String>,
    machine_id: Option<String>,
    last_event_id: Option<String>,
    visibility: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Visibility {
    subscription_id: String,
    visibility: String,
}

pub(super) async fn visibility(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Json(body): Json<Visibility>,
) -> Reply {
    hub.authorize(&h)?;
    if !matches!(body.visibility.as_str(), "visible" | "hidden") {
        return Err(StatusCode::BAD_REQUEST);
    }
    *hub.subscriptions
        .lock()
        .map_err(|_| INTERNAL)?
        .get_mut(&body.subscription_id)
        .ok_or(StatusCode::NOT_FOUND)? = body.visibility == "visible";
    Ok(Json(json!({"ok":true})))
}

struct Subscription {
    hub: Arc<Hub>,
    id: String,
    filter: Filter,
    cursor: i64,
    epoch: String,
    tag: String,
    changes: tokio::sync::watch::Receiver<u64>,
    heartbeat: tokio::time::Interval,
    handshake: Option<Event>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if let Ok(mut entries) = self.hub.subscriptions.lock() {
            entries.remove(&self.id);
        }
    }
}

impl Subscription {
    fn next(&mut self) -> rusqlite::Result<Option<Event>> {
        let db = self
            .hub
            .db
            .lock()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        let mut stmt =
            db.prepare("SELECT seq,kind,target FROM broadcast WHERE seq>?1 ORDER BY seq")?;
        let mut rows = stmt.query([self.cursor])?;
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            if seq != self.cursor + 1 {
                return Err(rusqlite::Error::InvalidQuery);
            }
            self.cursor = seq;
            let kind: String = row.get(1)?;
            let target: String = row.get(2)?;
            let machine = kind == "machine-updated";
            let chosen = if machine {
                &self.filter.machine_id
            } else {
                &self.filter.session_id
            };
            if !matches!(self.filter.all.as_deref(), Some("true" | "1"))
                && chosen.as_ref() != Some(&target)
            {
                continue;
            }
            let key = if machine { "machineId" } else { "sessionId" };
            return Ok(Some(
                Event::default()
                    .id(format!("{}:{seq}:{}", self.epoch, self.tag))
                    .data(json!({"type":kind,(key):target}).to_string()),
            ));
        }
        Ok(None)
    }
}

pub(super) async fn events(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Query(filter): Query<Filter>,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    hub.authorize(&h)?;
    let changes = hub.changes.subscribe();
    let head: i64 = {
        let db = hub.lock()?;
        for (target, sql) in [
            (
                &filter.session_id,
                "SELECT 1 FROM sessions WHERE id=?1 AND id=thread",
            ),
            (&filter.machine_id, "SELECT 1 FROM machines WHERE name=?1"),
        ] {
            if let Some(id) = target
                && !db
                    .prepare(sql)
                    .and_then(|mut stmt| stmt.exists([id]))
                    .map_err(|_| INTERNAL)?
            {
                return Err(StatusCode::NOT_FOUND);
            }
        }
        db.query_row("SELECT coalesce(max(seq),0) FROM broadcast", [], |r| {
            r.get(0)
        })
        .map_err(|_| INTERNAL)?
    };
    let epoch = hub.generation.to_string()[..8].to_owned();
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        format!("{epoch}|{}", hub.namespace).as_bytes(),
    );
    let tag = digest.as_ref()[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let resume = h
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .or(filter.last_event_id.as_deref())
        .and_then(|v| {
            v.strip_prefix(&format!("{epoch}:"))?
                .strip_suffix(&format!(":{tag}"))?
                .parse::<i64>()
                .ok()
        })
        .filter(|n| *n >= 0 && *n <= head && head - *n <= 256);
    let id = Uuid::new_v4().to_string();
    {
        let mut entries = hub.subscriptions.lock().map_err(|_| INTERNAL)?;
        if entries.len() >= 256 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        entries.insert(id.clone(), filter.visibility.as_deref() == Some("visible"));
    }
    let handshake=Some(Event::default().data(json!({"type":"connection-changed","data":{"status":"connected","subscriptionId":id,"resume":if resume.is_some(){"ok"}else{"gap"}}}).to_string()));
    let period = Duration::from_secs(30);
    let heartbeat = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    let sub = Subscription {
        hub,
        id,
        filter,
        cursor: resume.unwrap_or(head),
        epoch,
        tag,
        changes,
        heartbeat,
        handshake,
    };
    let stream = futures_util::stream::unfold(sub, |mut s| async move {
        let event = loop {
            if let Some(event) = s.handshake.take() {
                break event;
            }
            if let Some(event) = s.next().ok()? {
                break event;
            }
            tokio::select! {
                changed=s.changes.changed()=>changed.ok()?,
                _=s.heartbeat.tick()=>break Event::default().data(json!({"type":"heartbeat","data":{"timestamp":time::OffsetDateTime::now_utc().unix_timestamp_nanos()/1_000_000}}).to_string()),
            }
        };
        Some((Ok::<_, std::convert::Infallible>(event), s))
    });
    Ok(Sse::new(stream))
}
