use super::*;
use std::time::Duration;
use uuid::Uuid;

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    // The journal rolls back with the originating transaction.
    db.execute_batch("
        CREATE TEMP TABLE broadcast(seq INTEGER PRIMARY KEY,kind TEXT NOT NULL,target TEXT NOT NULL,
          payload TEXT,
          body TEXT AS (coalesce(payload,json_object('type',kind,iif(kind='machine-updated','machineId','sessionId'),target))),
          bytes INTEGER AS (length(cast(body AS BLOB))) STORED);
        CREATE TEMP TRIGGER trim_broadcast AFTER INSERT ON broadcast BEGIN
          DELETE FROM broadcast WHERE seq<=NEW.seq-256;
          DELETE FROM broadcast WHERE seq<NEW.seq AND seq<=(
            SELECT max(seq) FROM (
              SELECT seq,sum(bytes) OVER (ORDER BY seq DESC) total FROM broadcast
            ) WHERE total>2097152
          );
        END;
        CREATE TEMP TRIGGER session_created AFTER INSERT ON sessions WHEN NEW.thread IS NOT NULL BEGIN
          INSERT INTO broadcast(kind,target) VALUES(iif(NEW.id=NEW.thread,'session-added','messages-invalidated'),NEW.thread);
        END;
        CREATE TEMP TRIGGER session_changed AFTER UPDATE OF state,output,prompt,tools,title,pinned,archived,manual_summary,title_locked,translate_input ON sessions
        WHEN NEW.thread IS NOT NULL AND (NEW.state,NEW.output,NEW.prompt,NEW.tools,NEW.title,NEW.pinned,NEW.archived,NEW.manual_summary,NEW.title_locked,NEW.translate_input)
          IS NOT (OLD.state,OLD.output,OLD.prompt,OLD.tools,OLD.title,OLD.pinned,OLD.archived,OLD.manual_summary,OLD.title_locked,OLD.translate_input) BEGIN
          INSERT INTO broadcast(kind,target) VALUES('session-updated',NEW.thread);
        END;
        CREATE TEMP TRIGGER queue_edited AFTER UPDATE OF prompt ON sessions
        WHEN OLD.prompt IS NOT NEW.prompt AND NEW.state='queued' BEGIN
          INSERT INTO broadcast(kind,target) VALUES('messages-invalidated',NEW.thread);
        END;
        CREATE TEMP TRIGGER queue_cancelled AFTER UPDATE OF state ON sessions
        WHEN OLD.state='queued' AND NEW.state='cancelled' AND NEW.started IS NULL BEGIN
          INSERT INTO broadcast(kind,target,payload)
          SELECT 'message-cancelled',NEW.thread,json_patch(json_object('type','message-cancelled','sessionId',NEW.thread,'messageId',NEW.id),
              json_object('localId',(SELECT local FROM message_keys WHERE delivery=NEW.id AND thread=NEW.thread)));
        END;
        CREATE TEMP TRIGGER queue_consumed AFTER UPDATE OF started ON sessions
        WHEN OLD.started IS NULL AND NEW.started IS NOT NULL BEGIN
          INSERT INTO broadcast(kind,target) SELECT 'scheduled-matured',NEW.thread WHERE NEW.scheduled IS NOT NULL;
          INSERT INTO broadcast(kind,target,payload)
          SELECT 'messages-consumed',thread,json_object('type','messages-consumed','sessionId',thread,'localIds',json_array(local),'invokedAt',NEW.started*1000)
          FROM message_keys WHERE delivery=NEW.id AND thread=NEW.thread;
        END;
        CREATE TEMP TRIGGER steer_consumed AFTER UPDATE OF accepted_at ON steering
        WHEN OLD.accepted_at IS NULL AND NEW.accepted_at IS NOT NULL BEGIN
          INSERT INTO broadcast(kind,target,payload)
          SELECT 'messages-consumed',thread,json_object('type','messages-consumed','sessionId',thread,'localIds',json_array(local),'invokedAt',NEW.accepted_at)
          FROM message_keys WHERE delivery=NEW.id;
        END;
        CREATE TEMP TRIGGER session_ended AFTER UPDATE OF state ON sessions
        WHEN OLD.state='running' AND NEW.state!='running' BEGIN
          INSERT INTO broadcast(kind,target,payload) SELECT 'session-ended',NEW.thread,
            json_object('type','session-ended','sessionId',NEW.thread,'reason','terminated') WHERE NEW.state NOT IN ('done','failed');
          INSERT INTO broadcast(kind,target,payload)
          SELECT 'messages-indeterminate',k.thread,json_object('type','messages-indeterminate','sessionId',k.thread,'localIds',json_array(k.local))
          FROM message_keys k JOIN steering t ON t.id=k.delivery WHERE t.task=NEW.id AND t.state='pending' AND k.thread=NEW.thread;
        END;
        CREATE TEMP TRIGGER steer_rejected AFTER UPDATE OF state ON steering
        WHEN OLD.state='pending' AND NEW.state='rejected' BEGIN
          INSERT INTO broadcast(kind,target,payload)
          SELECT 'messages-indeterminate',thread,json_object('type','messages-indeterminate','sessionId',thread,'localIds',json_array(local))
          FROM message_keys WHERE delivery=NEW.id;
        END;
        CREATE TEMP TRIGGER session_deleted AFTER DELETE ON sessions WHEN OLD.id=OLD.thread BEGIN
          UPDATE broadcast SET kind='messages-invalidated',payload=NULL WHERE target=OLD.id AND payload IS NOT NULL;
          INSERT INTO broadcast(kind,target) VALUES('session-removed',OLD.id);
        END;
        CREATE TEMP TRIGGER refs_insert AFTER INSERT ON external_refs BEGIN
          INSERT INTO broadcast(kind,target) VALUES('session-updated',NEW.thread);
        END;
        CREATE TEMP TRIGGER refs_update AFTER UPDATE ON external_refs WHEN NEW.body!=OLD.body BEGIN
          INSERT INTO broadcast(kind,target) VALUES('session-updated',NEW.thread);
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
            db.prepare("SELECT seq,kind,target,body FROM broadcast WHERE seq>?1 ORDER BY seq")?;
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
            return Ok(Some(
                Event::default()
                    .id(format!("{}:{seq}:{}", self.epoch, self.tag))
                    .data(row.get::<_, String>(3)?),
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
    let expiry = auth::stream_expiry(&hub, &h)?;
    let changes = hub.changes.subscribe();
    let (floor, head): (i64, i64) = {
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
        db.query_row(
            "SELECT coalesce(min(seq)-1,0),coalesce(max(seq),0) FROM broadcast",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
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
        .filter(|n| *n >= floor && *n <= head);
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
    Ok(Sse::new(stream.take_until(expiry)))
}

#[test]
fn replay_limits_rollback_and_redaction() -> rusqlite::Result<()> {
    let db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE external_refs(thread,body); CREATE TABLE sessions(id,thread); CREATE TABLE steering(id); CREATE TABLE machine_labels(machine);")?;
    init(&db)?;
    let bounds = || {
        db.query_row("SELECT min(seq),max(seq) FROM broadcast", [], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })
    };
    db.execute_batch(
        "BEGIN; INSERT INTO sessions VALUES('rolled','rolled'); ROLLBACK;
        WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<257)
        INSERT INTO machine_labels SELECT x FROM n;",
    )?;
    assert_eq!(bounds()?, (2, 257));
    db.execute_batch("INSERT INTO sessions VALUES('s','s');")?;
    let insert = "INSERT INTO broadcast(kind,target,payload) VALUES('message-received','s',?1)";
    let payload = "中".repeat(350000);
    db.execute(insert, [&payload])?;
    assert_eq!(bounds()?, (4, 259));
    db.execute(insert, [&payload])?;
    assert_eq!(bounds()?, (260, 260));
    db.execute(insert, [payload.repeat(2)])?;
    assert_eq!(bounds()?, (261, 261));
    db.execute_batch("DELETE FROM sessions;")?;
    assert_eq!(bounds()?, (261, 262));
    let event: String =
        db.query_row("SELECT body FROM broadcast WHERE seq=261", [], |r| r.get(0))?;
    assert_eq!(event, r#"{"type":"messages-invalidated","sessionId":"s"}"#);
    Ok(())
}
