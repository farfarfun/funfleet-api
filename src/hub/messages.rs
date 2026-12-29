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
        || msg.text.trim().is_empty() && msg.attachments.is_empty()
        || msg.text.len() > 16384
        || msg.attachments.len() > 8
        || !msg.attachments.is_empty() && (msg.scheduled_at.is_some() || mode == "steer")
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
    let translated = if !prefer_steer && msg.attachments.is_empty() && translation::available() {
        let seen = {
            let db = hub.lock()?;
            control::check(&db, &thread, None)?;
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM message_keys WHERE thread=?1 AND local=?2)",
                params![thread, msg.local_id],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
        };
        if seen {
            None
        } else {
            translation::prepare(&hub, &registry, Some(&thread), &msg.text).await
        }
    } else {
        None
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
    {
        let local = msg
            .local_id
            .clone()
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let hash = digest(&SHA256, &serde_json::to_vec(&msg).map_err(|_| bad)?);
        let changed = tx
            .execute(
                "INSERT OR IGNORE INTO message_keys(thread,local,delivery,hash,received) VALUES(?1,?2,?3,?4,unixepoch()*1000)",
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
    if prefer_steer && msg.attachments.is_empty() && msg.text.len() <= 4096 {
        let task = active(&tx, &thread)?;
        if let Some(task) = task {
            match steer::insert(&tx, &task, &id, &msg.text) {
                Ok(()) => {
                    received(&tx, &thread, &id)?;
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
    let (files, metadata) = uploads::take(&tx, &thread, &msg.attachments)?;
    let mut input:Create=serde_json::from_value(json!({"files":files,"id":id,"thread":thread,"machine":machine,"workspace":workspace,"agent":agent,"prompt":msg.text,"scheduled":scheduled})).map_err(|_|bad)?;
    input.translated = translated;
    let _ = enqueue(&hub, &tx, input)?;
    if !metadata.is_empty() {
        tx.execute(
            "INSERT INTO message_files VALUES(?1,?2)",
            params![id, json!(metadata).to_string()],
        )
        .map_err(|_| INTERNAL)?;
    }
    received(&tx, &thread, &id)?;
    tx.commit().map_err(|_| INTERNAL)?;
    ok()
}

pub(super) fn received(db: &Connection, thread: &str, id: &str) -> Result<(), StatusCode> {
    let position = db
        .query_row(
            "SELECT stamp,seq FROM timeline WHERE thread=?1 AND mid=?2 AND reply IN (0,1,4)",
            params![thread, id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| INTERNAL)?;
    let message = envelopes(db, thread, &[position], false)?
        .pop()
        .ok_or(INTERNAL)?;
    let event = json!({"type":"message-received","sessionId":thread,"message":message});
    publish(db, thread, event)
}

pub(super) fn publish(db: &Connection, thread: &str, event: Value) -> Result<(), StatusCode> {
    db.execute(
        "INSERT INTO broadcast(kind,target,payload) VALUES(json_extract(?2,'$.type'),?1,?2)",
        params![thread, event.to_string()],
    )
    .map_err(|_| INTERNAL)?;
    Ok(())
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
        SELECT json_object('localId',m.local,'state',s.state,'steer',t.state,'active',a.state,'invokedAt',coalesce(s.started*1000,t.accepted_at))
        FROM wanted w JOIN message_keys m ON m.thread=?1 AND m.local=w.value
        LEFT JOIN sessions s ON s.id=m.delivery AND s.thread=m.thread
        LEFT JOIN steering t ON t.id=m.delivery AND s.id IS NULL
        LEFT JOIN sessions a ON a.id=t.task AND a.thread=m.thread
        WHERE s.id IS NOT NULL OR a.id IS NOT NULL ORDER BY w.n",params![thread,json!(input.local_ids).to_string()])?;
    let mut queued = vec![];
    let mut uncertain = vec![];
    let mut dispatching = vec![];
    let mut invoked = vec![];
    for row in &rows {
        let local = &row["localId"];
        if !row["invokedAt"].is_null() {
            invoked.push(json!({"localId":local,"invokedAt":row["invokedAt"]}));
        } else if row["state"] == "queued" {
            queued.push(local);
        } else if !row["steer"].is_null() {
            if row["steer"] == "pending" && row["active"] == "running" {
                dispatching.push(local);
            }
            uncertain.push(local);
        }
    }
    let mut response = json!({"queuedLocalIds":queued,"indeterminateLocalIds":uncertain,"invokedLocalMessages":invoked});
    if !dispatching.is_empty() {
        response["dispatchingLocalIds"] = json!(dispatching);
    }
    Ok(Json(response))
}

fn active(tx: &Connection, thread: &str) -> Result<Option<String>, StatusCode> {
    tx.query_row("SELECT id FROM sessions WHERE thread=?1 AND state='running' AND steerable=1 AND NOT EXISTS(SELECT 1 FROM approvals WHERE task=sessions.id AND allow IS NULL)",[&thread],|r|r.get(0)).optional().map_err(|_|INTERNAL)
}
#[derive(PartialEq)]
enum Action {
    Cancel,
    Retry,
    Steer,
}

pub(super) async fn cancel(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
) -> Reply {
    hub.authorize(&h)?;
    modify(&hub, &thread, &id, Action::Cancel)
}

pub(super) async fn retry(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
) -> Reply {
    hub.authorize(&h)?;
    modify(&hub, &thread, &id, Action::Retry)
}

pub(super) async fn redirect(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
) -> Reply {
    hub.authorize(&h)?;
    let mut rx = hub.changes.subscribe();
    let result = modify(&hub, &thread, &id, Action::Steer)?;
    if result.0["status"] != "pending" {
        return Ok(result);
    }
    let local = &result.0["localId"];
    let wait = async {
        loop {
            let state: Option<String> = hub
                .lock()?
                .query_row(
                    "SELECT state FROM rest_steers WHERE thread=?1 AND id=?2",
                    params![thread, id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| INTERNAL)?;
            match state.as_deref() {
                Some("invoked") => return Ok(Json(json!({"status":"steered","localId":local}))),
                Some("dispatching") => rx.changed().await.map_err(|_| INTERNAL)?,
                _ => {
                    return Ok(Json(
                        json!({"status":"failed","error":"Delivery not confirmed","localId":local}),
                    ));
                }
            }
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), wait)
        .await
        .unwrap_or_else(|_| {
            Ok(Json(
                json!({"status":"failed","error":"Delivery still pending","localId":local}),
            ))
        })
}

fn modify(hub: &Hub, thread: &str, id: &str, action: Action) -> Reply {
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    metadata(&tx, thread)?;
    let target: Option<(Position, String)> = tx
        .query_row(
            "SELECT stamp,seq,state FROM timeline WHERE thread=?1 AND mid=?2 AND reply IN (0,4)",
            params![thread, id],
            |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?;
    let Some((position, state)) = target else {
        if action == Action::Retry {
            return Ok(Json(json!({"status":"not-found"})));
        }
        if action==Action::Cancel && let Some(local)=tx.query_row("SELECT k.local FROM sessions s LEFT JOIN message_keys k ON k.delivery=s.id AND k.thread=s.thread WHERE s.thread=?1 AND s.id=?2 AND s.id!=s.thread AND s.state='cancelled' AND s.started IS NULL",params![thread,id],|r|r.get::<_,Option<String>>(0)).optional().map_err(|_|INTERNAL)? {
            return Ok(Json(json!({"status":"cancelled","localId":local})))
        }
        return Err(StatusCode::NOT_FOUND);
    };
    let message = envelopes(&tx, thread, &[position], false)?
        .pop()
        .ok_or(INTERNAL)?;
    if !message["invokedAt"].is_null() {
        return Ok(Json(json!({"status":"invoked","message":message})));
    }
    let local = &message["localId"];
    let status = |name: &str| Ok(Json(json!({"status":name,"localId":local})));
    let text = message["content"]["content"]["text"]
        .as_str()
        .ok_or(INTERNAL)?;
    control::check(&tx, thread, None)?;
    let outcome = match action {
        Action::Cancel => {
            if state == "dispatching" {
                return status("busy");
            }
            if state=="indeterminate" {
                tx.execute("DELETE FROM steering WHERE id=?1",[id]).map_err(|_|INTERNAL)?;
            }else if tx.execute("UPDATE sessions SET state='cancelled' WHERE id=?1 AND thread=?2 AND thread!=id AND state='queued' AND started IS NULL",params![id,thread]).map_err(|_|INTERNAL)?==0{return Err(StatusCode::CONFLICT)}
            "cancelled"
        }
        Action::Retry => {
            if state == "queued" {
                return status("already-queued");
            }
            if state != "indeterminate" {
                return status("retry-unavailable");
            }
            let (machine, agent, workspace): (String, String, String) = tx
                .query_row(
                    "SELECT machine,agent,workspace FROM sessions WHERE id=?1",
                    [thread],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(|_| INTERNAL)?;
            let input=serde_json::from_value(json!({"id":id,"thread":thread,"machine":machine,"workspace":workspace,"agent":agent,"prompt":text})).map_err(|_|INTERNAL)?;
            tx.execute("DELETE FROM steering WHERE id=?1", [id])
                .map_err(|_| INTERNAL)?;
            match enqueue(hub, &tx, input) {
                Ok(_) => (),
                Err(StatusCode::CONFLICT) => return status("retry-unavailable"),
                Err(e) => return Err(e),
            }
            "retried"
        }
        Action::Steer => {
            let failed = || {
                Ok(Json(
                    json!({"status":"failed","error":"Message cannot be steered","localId":local}),
                ))
            };
            if state != "queued"
                || local.is_null()
                || text.len() > 4096
                || !message["scheduledAt"].is_null()
            {
                return failed();
            }
            let Some(task) = active(&tx, thread)? else {
                return failed();
            };
            if tx.execute("DELETE FROM sessions WHERE id=?1 AND thread=?2 AND thread!=id AND state='queued' AND files='[]'",params![id,thread]).map_err(|_|INTERNAL)?!=1{return failed()}
            match steer::insert(&tx, &task, id, text) {
                Ok(()) => (),
                Err(StatusCode::CONFLICT) => return failed(),
                Err(e) => return Err(e),
            }
            "pending"
        }
    };
    match action {
        Action::Cancel if state != "indeterminate" => (),
        Action::Cancel => publish(
            &tx,
            thread,
            json!({"type":"message-cancelled","sessionId":thread,"messageId":id,"localId":local}),
        )?,
        Action::Retry => publish(
            &tx,
            thread,
            json!({"type":"messages-requeued","sessionId":thread,"localIds":[local]}),
        )?,
        Action::Steer => received(&tx, thread, id)?,
    }
    tx.commit().map_err(|_| INTERNAL)?;
    hub.notify();
    status(outcome)
}

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS branch_metadata(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,body TEXT NOT NULL);
        CREATE TEMP VIEW branch_info AS SELECT b.thread,json_set(b.body,'$.createdAt',s.created*1000,'$.state',
          CASE WHEN s.started IS NOT NULL THEN 'started' WHEN s.state='queued' THEN 'launching' ELSE 'uncertain' END) body
        FROM branch_metadata b JOIN sessions s ON s.id=b.thread;")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS message_epochs(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,epoch INTEGER NOT NULL);")?;
    if matches!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))?,
        20 | 21
    ) {
        db.execute_batch(
            "BEGIN IMMEDIATE;
          ALTER TABLE message_keys ADD COLUMN received INTEGER;
          INSERT INTO message_epochs SELECT id,1 FROM sessions WHERE id=thread
            ON CONFLICT(thread) DO UPDATE SET epoch=epoch+1;
          PRAGMA user_version=22; COMMIT;",
        )?;
    }
    // A turn reserves two positions per tool (at most 32) plus 16 steers and one final reply.
    db.execute_batch("
        CREATE TRIGGER IF NOT EXISTS message_changed AFTER UPDATE OF state,output,prompt ON sessions
        WHEN (OLD.state='queued' AND NEW.state!='queued') OR NEW.output!=OLD.output OR NEW.prompt!=OLD.prompt
        BEGIN
          INSERT INTO message_epochs VALUES(NEW.thread,1) ON CONFLICT(thread) DO UPDATE SET epoch=epoch+1;
        END;
        CREATE TRIGGER IF NOT EXISTS message_removed AFTER DELETE ON sessions WHEN OLD.thread!=OLD.id
        BEGIN
          INSERT INTO message_epochs SELECT OLD.thread,1 WHERE EXISTS(SELECT 1 FROM sessions WHERE id=OLD.thread)
          ON CONFLICT(thread) DO UPDATE SET epoch=epoch+1;
        END;
        CREATE TRIGGER IF NOT EXISTS message_backfilled AFTER INSERT ON sessions
        WHEN NEW.id!=NEW.thread AND EXISTS(SELECT 1 FROM sessions s WHERE s.thread=NEW.thread AND s.created>NEW.created)
        BEGIN
          INSERT INTO message_epochs VALUES(NEW.thread,1) ON CONFLICT(thread) DO UPDATE SET epoch=epoch+1;
        END;
        CREATE TRIGGER IF NOT EXISTS message_tools_changed AFTER UPDATE OF tools ON sessions
        WHEN NEW.tools!=OLD.tools BEGIN
          INSERT INTO message_epochs VALUES(NEW.thread,1) ON CONFLICT(thread) DO UPDATE SET epoch=epoch+1;
        END;
        CREATE TRIGGER IF NOT EXISTS steer_finished AFTER UPDATE OF state ON sessions
        WHEN OLD.state='running' AND NEW.state!='running'
          AND EXISTS(SELECT 1 FROM steering WHERE task=NEW.id AND state='pending')
        BEGIN
          INSERT INTO message_epochs VALUES(NEW.thread,1) ON CONFLICT(thread) DO UPDATE SET epoch=epoch+1;
        END;
        CREATE TEMP VIEW rest_steers AS
          SELECT s.thread, s.rowid*128+64+row_number() OVER (PARTITION BY t.task ORDER BY t.rowid) seq,
            coalesce(t.accepted_at,k.received,s.started*1000) stamp,t.task,t.id,t.body,t.accepted_at,
            CASE WHEN t.accepted_at IS NOT NULL THEN 'invoked'
                 WHEN t.state='pending' AND s.state='running' THEN 'dispatching'
                 ELSE 'indeterminate' END state
          FROM steering t JOIN sessions s ON s.id=t.task
          JOIN message_keys k ON k.thread=s.thread AND k.delivery=t.id
          WHERE NOT EXISTS(SELECT 1 FROM sessions other WHERE other.id=t.id);
        CREATE TEMP VIEW timeline AS
        SELECT s.thread,s.rowid*128 seq,coalesce(s.started*1000,k.received,s.created*1000) stamp,s.id task,0 reply,s.state,s.id mid,NULL tool
        FROM sessions s LEFT JOIN message_keys k ON k.delivery=s.id AND k.thread=s.thread
        WHERE state NOT IN ('cancelled','waiting','anchor') OR started IS NOT NULL
        UNION ALL SELECT thread,rowid*128+127,coalesce(ended,started,created)*1000,id,1,state,'reply:'||id,NULL FROM sessions WHERE output!=''
        UNION ALL SELECT s.thread,s.rowid*128+1+2*j.key+result,coalesce(s.started,s.created)*1000,s.id,2+result,s.state,
          iif(result,'result:','tool:')||s.id||':'||j.key,j.value
          FROM sessions s JOIN json_each(s.tools) j CROSS JOIN (SELECT 0 result UNION ALL SELECT 1)
          WHERE result=0 OR j.value->>'status' IN ('completed','failed')
        UNION ALL SELECT thread,seq,stamp,task,4,state,id,NULL FROM rest_steers;")?;
    for (event, row) in [("INSERT", "NEW"), ("UPDATE", "NEW"), ("DELETE", "OLD")] {
        db.execute_batch(&format!(
            "CREATE TRIGGER IF NOT EXISTS steer_{event} AFTER {event} ON steering
          BEGIN
            INSERT INTO message_epochs SELECT thread,1 FROM message_keys WHERE delivery={row}.id
              AND EXISTS(SELECT 1 FROM sessions WHERE id=message_keys.thread)
              ON CONFLICT(thread) DO UPDATE SET epoch=epoch+1;
          END;"
        ))?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Page {
    limit: Option<usize>,
    before_seq: Option<i64>,
    before_at: Option<i64>,
    after_seq: Option<i64>,
    after_at: Option<i64>,
    until_seq: Option<i64>,
    until_at: Option<i64>,
    epoch: Option<i64>,
}
type Position = (i64, i64);
fn pair(at: Option<i64>, seq: Option<i64>) -> Result<Option<Position>, StatusCode> {
    match (at, seq) {
        (None, None) => Ok(None),
        (Some(at), Some(seq)) if at >= 0 && seq > 0 => Ok(Some((at, seq))),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

pub(super) async fn history(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(thread): Path<String>,
    Query(q): Query<Page>,
) -> Reply {
    hub.authorize(&h)?;
    let limit = q.limit.unwrap_or(50);
    let before = pair(q.before_at, q.before_seq)?;
    let mut after = pair(q.after_at, q.after_seq)?;
    let until = pair(q.until_at, q.until_seq)?;
    if !(1..=200).contains(&limit)
        || before.is_some() && after.is_some()
        || after.is_none() && (until.is_some() || q.epoch.is_some())
        || q.epoch.is_some_and(|v| v < 0)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    let (epoch, revision, head) = metadata(&db, &thread)?;
    let reset = q.epoch.is_some_and(|v| v != epoch);
    if reset {
        after = None;
    }
    let snapshot = match (after, until) {
        (Some(_), Some(end)) => Some(head.map_or(end, |p| p.min(end))),
        _ => head,
    };
    let direction = if after.is_some() {
        "after"
    } else if before.is_some() {
        "before"
    } else {
        "latest"
    };
    let from = after.or(before).unwrap_or((i64::MAX, i64::MAX));
    let (positions, older) = positions(
        &db,
        &thread,
        from,
        snapshot.unwrap_or((0, 0)),
        after.is_some(),
        limit,
    )?;
    let (oldest, newest, more) = if let Some(start) = after {
        let end = snapshot.unwrap_or(start);
        let last = positions.last().copied();
        (
            None,
            Some(last.unwrap_or(start.max(end))),
            last.is_some_and(|p| p < end),
        )
    } else {
        (positions.first().copied(), None, older)
    };
    let rows = envelopes(&db, &thread, &positions, direction == "latest")?;
    let total: i64 = db
        .query_row(
            "SELECT count(*) FROM timeline WHERE thread=?1",
            [&thread],
            |r| r.get(0),
        )
        .map_err(|_| INTERNAL)?;
    let mut page = json!({"direction":direction,"epoch":epoch,"reset":reset,"limit":limit,"hasMore":more,"totalCount":total,
        "nextBeforeSeq":oldest.map(|p|p.1),"nextBeforeAt":oldest.map(|p|p.0),
        "nextAfterSeq":newest.map(|p|p.1),"nextAfterAt":newest.map(|p|p.0),
        "snapshotHeadSeq":snapshot.map(|p|p.1),"snapshotHeadAt":snapshot.map(|p|p.0)});
    if direction == "latest"
        || (direction == "after" && !more && (head.is_none() || snapshot == head))
    {
        page["readThroughRevision"] = json!(revision);
    }
    Ok(Json(json!({"messages":rows,"page":page})))
}

pub(super) fn fork_boundary(
    db: &Connection,
    thread: &str,
    turn: &str,
    local: Option<(&str, &str)>,
    rewind: bool,
) -> Result<Value, StatusCode> {
    let (epoch, _, _) = metadata(db, thread)?;
    let seq: i64 = db
        .query_row(
            "SELECT coalesce(max(seq),0) FROM timeline WHERE thread=?1",
            [thread],
            |r| r.get(0),
        )
        .map_err(|_| INTERNAL)?;
    let mut boundary = json!({"v":1,"mode":"latestCompleted","epoch":epoch,"tailSeq":seq,"nativeTurnId":turn,"sourceActive":false});
    if let Some((field, local)) = local {
        boundary["mode"] = json!(if rewind { "rewind" } else { "message" });
        boundary[field] = json!(local);
    }
    Ok(boundary)
}

pub(super) fn fork_preview(
    db: &Connection,
    thread: &str,
    turn: &str,
    cut: i64,
    local: Option<(&str, &str)>,
    rewind: bool,
) -> Reply {
    let boundary = fork_boundary(db, thread, turn, local, rewind)?;
    let seq = cut.saturating_mul(128);
    let (kept, total): (i64, i64) = db
        .query_row(
            "SELECT count(*) FILTER(WHERE seq<?2),count(*) FROM timeline WHERE thread=?1",
            params![thread, seq],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| INTERNAL)?;
    let tail:Vec<_>=db.prepare("SELECT stamp,seq FROM timeline WHERE thread=?1 AND seq<?2 ORDER BY stamp DESC,seq DESC LIMIT 12").map_err(|_|INTERNAL)?
        .query_map(params![thread,seq],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|INTERNAL)?.collect::<rusqlite::Result<_>>().map_err(|_|INTERNAL)?;
    let rows = envelopes(db, thread, &tail, false)?;
    let excluded = if rewind {
        let first:Vec<_>=db.prepare("SELECT stamp,seq FROM timeline WHERE thread=?1 AND seq>=?2 ORDER BY stamp,seq LIMIT 12").map_err(|_|INTERNAL)?
        .query_map(params![thread,seq],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|INTERNAL)?.collect::<rusqlite::Result<_>>().map_err(|_|INTERNAL)?;
        envelopes(db, thread, &first, false)?
    } else if local.is_some() {
        envelopes(db, thread, &[(0, seq)], false)?
    } else {
        vec![]
    };
    Ok(Json(
        json!({"mode":boundary["mode"],"boundary":boundary,"keptTail":rows,"excluded":excluded,"counts":{"kept":kept,"excluded":total-kept}}),
    ))
}

fn metadata(db: &Connection, thread: &str) -> Result<(i64, i64, Option<Position>), StatusCode> {
    let (epoch,revision):(i64,i64)=db.query_row(
        "SELECT coalesce(e.epoch,0),r.head FROM sessions r LEFT JOIN message_epochs e ON e.thread=r.id
         WHERE r.id=?1 AND r.thread=r.id AND r.archived=0",[&thread],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::NOT_FOUND)?;
    let head: Option<Position> = db
        .query_row(
            "SELECT stamp,seq FROM timeline WHERE thread=?1 ORDER BY stamp DESC,seq DESC LIMIT 1",
            [&thread],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?;
    Ok((epoch, revision, head))
}

fn positions(
    db: &Connection,
    thread: &str,
    from: Position,
    end: Position,
    forward: bool,
    limit: usize,
) -> Result<(Vec<Position>, bool), StatusCode> {
    let (order, condition) = if forward {
        ("ASC", "(stamp,seq)>(?2,?3) AND (stamp,seq)<=(?4,?5)")
    } else {
        ("DESC", "(stamp,seq)<(?2,?3)")
    };
    let sql = format!(
        "SELECT stamp,seq FROM timeline WHERE thread=?1 AND {condition} ORDER BY stamp {order},seq {order} LIMIT ?6"
    );
    let mut positions = db
        .prepare(&sql)
        .map_err(|_| INTERNAL)?
        .query_map(
            params![thread, from.0, from.1, end.0, end.1, limit as i64 + 1],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .map_err(|_| INTERNAL)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| INTERNAL)?;
    let more = positions.len() > limit;
    positions.truncate(limit);
    if !forward {
        positions.reverse();
    }
    Ok((positions, more))
}

#[derive(Deserialize)]
pub(super) struct List {
    limit: Option<String>,
    order: Option<String>,
    active: Option<String>,
}

pub(super) async fn list(Tenant(hub): Tenant, h: HeaderMap, Query(q): Query<List>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let limit = q
        .limit
        .as_deref()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite())
        .map_or(-1, |n| n.clamp(1., 500.) as i64);
    let updated = q.order.as_deref() == Some("updatedAt");
    let active = q.active.as_deref() == Some("true");
    let now = (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;
    let sessions = summaries(&db, active, updated, limit, None)?;
    Ok(Json(json!({"serverTime":now,"sessions":sessions})))
}

fn summaries(
    db: &Connection,
    active: bool,
    updated: bool,
    limit: i64,
    scope: Option<String>,
) -> Result<Vec<Value>, StatusCode> {
    let now = (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;
    query(db,"WITH scope AS (SELECT key id,value score FROM json_each(?5)),stats AS (
        SELECT thread,max(created)*1000 last_input,max(coalesce(ended,started,created))*1000 updated,
          max(state IN ('queued','running')) active,max(state='running') thinking,
          count(*) FILTER (WHERE state='queued' AND scheduled*1000>?1) future,
          min(scheduled*1000) FILTER (WHERE state='queued' AND scheduled*1000>?1) next
        FROM sessions WHERE ?5 IS NULL OR thread IN (SELECT id FROM scope) GROUP BY thread),
      requests AS (
        SELECT s.thread,a.key,a.question,coalesce(s.started,s.created)*1000 since,0 optional
          FROM approvals a JOIN sessions s ON s.id=a.task WHERE a.allow IS NULL
        UNION ALL SELECT s.thread,q.key,1,coalesce(s.ended,s.created)*1000,1
          FROM optional_questions q JOIN sessions s ON s.id=q.task JOIN sessions r ON r.id=s.thread
          JOIN stats t ON t.thread=s.thread WHERE r.native IS NOT NULL AND NOT t.thinking),
      pending AS (
        SELECT thread,count(*) total,json_group_array(json_object('id',key,'kind',iif(question,'input','permission'),
          'tool',iif(question,'request_user_input','tool'),'since',since,'nonBlocking',json(iif(optional,'true','false')))) FILTER (WHERE n<=5) items,
          json_group_array(DISTINCT iif(question,'input','permission')) kinds
        FROM (SELECT *,row_number() OVER(PARTITION BY thread ORDER BY since,key) n FROM requests) GROUP BY thread)
      SELECT json_patch(json_object('id',r.id,'active',json(iif(t.active,'true','false')),'thinking',json(iif(t.thinking,'true','false')),
        'createdAt',r.created*1000,'lastUserMessageAt',t.last_input,'updatedAt',t.updated,'activeAt',t.updated,
        'metadata',json_patch(json_object('externalRefs',json(coalesce((SELECT body FROM external_refs WHERE thread=r.id),'[]')),'name',coalesce(r.title,r.manual_summary,nullif(substr(r.prompt,1,100),''),r.workspace),'path',r.workspace,
          'machineId',r.machine,'flavor',r.agent,'titleLocked',json(iif(r.title_locked,'true','false'))),
          json_object('summary',json(iif(r.manual_summary IS NULL,NULL,json_object('text',r.manual_summary,'updatedAt',coalesce(r.summary_updated,0)))),
            'titleLockSource',CASE r.title_locked WHEN 1 THEN 'user' WHEN 2 THEN 'name_once' END,
            'forkedFrom',r.branch->>'source',
            'conversationBranch',json((SELECT body FROM branch_info WHERE thread=r.id)))),
        'pinned',json(iif(r.pinned=1,'true','false')),'globalPinned',json(iif(r.pinned=2,'true','false')),'metadataVersion',r.head,'contentRevision',r.head,
        'agentStateVersion',0,'todoProgress',NULL,'todosUpdatedAt',0,
        'readState',json_object('readRevision',r.read_rev,'manualUnread',json(iif(r.manual,'true','false')),'version',r.read_version),
        'pendingRequestsCount',coalesce(p.total,0),'pendingRequests',json(coalesce(p.items,'[]')),
        'pendingRequestKinds',json(coalesce(p.kinds,'[]')),
        'backgroundTaskCount',(SELECT count(*) FROM session_jobs WHERE thread=r.id AND body->>'status'='running'),
        'attachedJob',json((SELECT body FROM session_jobs WHERE thread=r.id ORDER BY (body->>'status'='running') DESC,rowid DESC LIMIT 1)),
        'futureScheduledMessageCount',t.future,'nextScheduledAt',t.next),json_object('serviceTier',(SELECT tier FROM codex_tiers WHERE thread=r.id),'notifyUpdatedAt',n.updated,'blockedAck',json(n.ack),
        'lastNotify',json(iif(n.stamp IS NULL,NULL,json_object('at',n.stamp,'status',n.status,'note',n.note))),
        'copilotAgentMode',(SELECT mode FROM opencode_modes WHERE thread=r.id AND r.agent='copilot'),
        'permissionMode',(SELECT mode FROM opencode_modes WHERE thread=r.id AND r.agent!='copilot'),'collaborationMode',(SELECT 'plan' FROM codex_plans WHERE thread=r.id)))
      FROM stats t JOIN sessions r ON r.id=t.thread AND r.thread=r.id LEFT JOIN pending p ON p.thread=r.id LEFT JOIN session_notify n ON n.thread=r.id LEFT JOIN scope ON scope.id=r.id
      WHERE r.archived=0 AND t.active>=?2
      ORDER BY scope.score DESC,iif(?3,0,r.pinned) DESC,iif(?3,t.updated,t.last_input) DESC,r.created DESC,r.id LIMIT ?4",
      params![now,active,updated,limit,scope])
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct Search {
    #[serde(default)]
    query: String,
    limit: Option<f64>,
    session_ids: Option<Vec<String>>,
}

impl Search {
    fn parse(uri: axum::http::Uri) -> Result<Self, StatusCode> {
        let mut input = Self::default();
        let url = reqwest::Url::parse(&format!(
            "http://localhost/?{}",
            uri.query().unwrap_or_default()
        ))
        .map_err(|_| StatusCode::BAD_REQUEST)?;
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "query" => input.query = value.into_owned(),
                "limit" => input.limit = value.parse().ok(),
                "sessionId" => input
                    .session_ids
                    .get_or_insert_default()
                    .push(value.into_owned()),
                _ => {}
            }
        }
        Ok(input)
    }
}

pub(super) async fn search_get(Tenant(hub): Tenant, h: HeaderMap, uri: axum::http::Uri) -> Reply {
    hub.authorize(&h)?;
    search(&hub, Search::parse(uri)?, None)
}

pub(super) async fn search_post(Tenant(hub): Tenant, h: HeaderMap, Json(q): Json<Search>) -> Reply {
    hub.authorize(&h)?;
    search(&hub, q, None)
}

pub(super) async fn search_thread(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(thread): Path<String>,
    uri: axum::http::Uri,
) -> Reply {
    hub.authorize(&h)?;
    search(&hub, Search::parse(uri)?, Some(thread))
}

fn search(hub: &Hub, q: Search, thread: Option<String>) -> Reply {
    let db = hub.lock()?;
    let needle = q.query.trim();
    let single = thread.is_some();
    let ids = if let Some(id) = thread {
        metadata(&db, &id)?;
        Some(vec![id])
    } else {
        q.session_ids.map(|items| {
            items
                .into_iter()
                .map(|id| id.trim().to_owned())
                .filter(|v| !v.is_empty())
                .collect()
        })
    };
    if needle.chars().count() > 200 || needle.contains('\0') {
        return Err(StatusCode::BAD_REQUEST);
    }
    let scope = ids.map(|v| json!(v).to_string());
    if scope.as_ref().is_some_and(|s| s.len() > 256 * 1024) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let max = if single { 1000. } else { 100. };
    let limit = q
        .limit
        .filter(|n| n.is_finite())
        .unwrap_or(max / 2.)
        .clamp(1., max) as i64;
    let mut rows = if needle.is_empty() {
        Vec::new()
    } else {
        query(&db,"WITH texts AS (
          SELECT t.thread,t.mid,t.seq,t.stamp,t.reply,
            CASE t.reply WHEN 0 THEN s.prompt WHEN 1 THEN s.output ELSE a.body END body
          FROM timeline t JOIN sessions s ON s.id=t.task JOIN sessions r ON r.id=t.thread
          LEFT JOIN steering a ON a.task=t.task AND a.id=t.mid AND t.reply=4
          WHERE t.reply IN (0,1,4) AND r.archived=0 AND t.mid NOT GLOB 'hapi-receipt:*' AND t.mid NOT GLOB 'job-wake:*'
            AND (?1 IS NULL OR t.thread IN (SELECT value FROM json_each(?1)))),
        hits AS (SELECT thread,mid,seq,stamp,reply,substr(body,max(1,instr(lower(body),lower(?2))-60),320) snippet,
          count(*) OVER() total,row_number() OVER(PARTITION BY thread ORDER BY seq DESC) n
          FROM texts WHERE instr(lower(body),lower(?2))>0)
        SELECT json_object('messageId',mid,'seq',seq,'createdAt',stamp,'role',iif(reply=1,'assistant','user'),
          'snippet',snippet,'truncated',json('false'),'thread',thread,'total',total)
        FROM hits WHERE ?3 OR n=1 ORDER BY iif(?3,seq,stamp) DESC,seq DESC LIMIT ?4",params![scope,needle,single,limit])?
    };
    let total = rows.first().and_then(|r| r["total"].as_i64()).unwrap_or(0);
    for row in &mut rows {
        let map = row.as_object_mut().ok_or(INTERNAL)?;
        map.remove("total");
        if single {
            map.remove("thread");
        }
    }
    if single {
        return Ok(Json(
            json!({"matches":rows,"total":total,"hasPotentiallyIncompleteResults":false}),
        ));
    }
    if !rows.is_empty() {
        let keys: HashMap<_, _> = rows
            .iter()
            .map(|row| row["thread"].as_str().map(|id| (id, 0)).ok_or(INTERNAL))
            .collect::<Result<_, _>>()?;
        let mut summaries = summaries(&db, false, false, -1, Some(json!(keys).to_string()))?;
        for row in &mut rows {
            let index = summaries
                .iter()
                .position(|s| s["id"] == row["thread"])
                .ok_or(INTERNAL)?;
            row.as_object_mut().ok_or(INTERNAL)?.remove("thread");
            *row = json!({"session":summaries.swap_remove(index),"match":row});
        }
    }
    Ok(Json(
        json!({"results":rows,"hasPotentiallyIncompleteResults":false}),
    ))
}

pub(super) async fn inventory(Tenant(hub): Tenant, h: HeaderMap, Json(body): Json<Value>) -> Reply {
    hub.authorize(&h)?;
    let bad = StatusCode::BAD_REQUEST;
    let fold = |s: &str| s.trim().to_lowercase().replace('ς', "σ");
    let compact = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let q = fold(body["q"].as_str().ok_or(bad)?);
    if q.is_empty() {
        return Err(bad);
    }
    let title_query = compact(&q);
    let limit = match &body["limit"] {
        Value::Null => None,
        Value::String(n) => n.trim().parse::<f64>().ok(),
        Value::Number(n) => n.as_f64(),
        _ => return Err(bad),
    }
    .filter(|n| n.is_finite())
    .unwrap_or(30.)
    .clamp(1., 500.) as i64;
    let db = hub.lock()?;
    let mut ranked = HashMap::new();
    let mut stmt=db.prepare("SELECT r.id,coalesce(r.title,r.manual_summary,nullif(substr(r.prompt,1,100),''),r.workspace),r.workspace,coalesce(r.native,''),
      coalesce(r.manual_summary,'') || ' ' || coalesce((SELECT body->>'summary' FROM work_events WHERE body->>'relatedSessionId'=r.id AND body->>'provenance'='AGENT_NOTIFY_SUMMARY' ORDER BY body->>'ts' DESC,rowid DESC LIMIT 1),'')
      FROM sessions r WHERE r.thread=r.id AND r.archived=0").map_err(|_|INTERNAL)?;
    let rows = stmt
        .query_map([], |r| {
            let id: String = r.get(0)?;
            let field = |i: usize| r.get::<_, String>(i).map(|v| fold(&v));
            let key = fold(&id);
            let score = if key == q {
                5
            } else if compact(&field(1)?).contains(&title_query)
                || compact(&field(4)?).contains(&title_query)
            {
                4
            } else if field(2)?.contains(&q) {
                3
            } else if field(3)?.contains(&q) {
                2
            } else if key.contains(&q) {
                1
            } else {
                0
            };
            Ok((id, score))
        })
        .map_err(|_| INTERNAL)?;
    for row in rows {
        let (id, score) = row.map_err(|_| INTERNAL)?;
        if score > 0 {
            ranked.insert(id, score);
        }
    }
    let sessions = summaries(&db, false, true, limit, Some(json!(ranked).to_string()))?;
    Ok(Json(json!({"sessions":sessions,"q":q})))
}

pub(super) async fn scratch_status(Tenant(hub): Tenant, h: HeaderMap) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let ids = query(
        &db,
        "SELECT json_quote(r.id) FROM sessions r WHERE r.id=r.thread AND r.archived=0 AND EXISTS(SELECT 1 FROM scratch WHERE thread=r.id) ORDER BY r.id",
        [],
    )?;
    Ok(Json(json!({"sessionIds":ids})))
}

fn session(db: &Connection, thread: &str, namespace: &str) -> Result<Value, StatusCode> {
    query(db, "WITH stats AS (
      SELECT max(rowid) last,max(coalesce(ended,started,created))*1000 updated,
        max(state IN ('queued','running')) active,max(state='running') thinking
      FROM sessions WHERE thread=?1)
      SELECT json_patch(json_object('id',r.id,'namespace',?2,'seq',coalesce((SELECT max(seq) FROM timeline WHERE thread=?1),0),
        'createdAt',r.created*1000,'updatedAt',stats.updated,'activeAt',stats.updated,
        'active',json(iif(stats.active,'true','false')),'thinking',json(iif(stats.thinking,'true','false')),
        'thinkingAt',stats.updated,'pinned',json(iif(r.pinned=1,'true','false')),'globalPinned',json(iif(r.pinned=2,'true','false')),
        'metadata',json_patch(json_object('externalRefs',json(coalesce((SELECT body FROM external_refs WHERE thread=r.id),'[]')),'path',r.workspace,'host',r.machine,'machineId',r.machine,
          'flavor',r.agent,'titleLocked',json(iif(r.title_locked,'true','false')),'name',coalesce(r.title,r.manual_summary,nullif(substr(r.prompt,1,100),''),r.workspace)),
          json_object('summary',json(iif(r.manual_summary IS NULL,NULL,json_object('text',r.manual_summary,'updatedAt',coalesce(r.summary_updated,0)))),
            'titleLockSource',CASE r.title_locked WHEN 1 THEN 'user' WHEN 2 THEN 'name_once' END,
            'forkedFrom',r.branch->>'source',
            'conversationBranch',json((SELECT body FROM branch_info WHERE thread=r.id)))),
        'metadataVersion',r.head,'contentRevision',r.head,'agentState',NULL,'agentStateVersion',0,
        'model',iif(c.thread IS NULL,s.model,c.model),'modelReasoningEffort',iif(r.agent IN ('codex','opencode','dsh'),iif(c.thread IS NULL,s.effort,c.effort),NULL),
        'effort',iif(r.agent IN ('claude','pi','kimi','copilot','grok','antigravity'),iif(c.thread IS NULL,s.effort,c.effort),NULL)),json_object('serviceTier',(SELECT tier FROM codex_tiers WHERE thread=r.id),'notifyUpdatedAt',n.updated,'blockedAck',json(n.ack),
        'lastNotify',json(iif(n.stamp IS NULL,NULL,json_object('at',n.stamp,'status',n.status,'note',n.note))),
        'copilotAgentMode',(SELECT mode FROM opencode_modes WHERE thread=r.id AND r.agent='copilot'),
        'permissionMode',(SELECT mode FROM opencode_modes WHERE thread=r.id AND r.agent!='copilot'),'collaborationMode',(SELECT 'plan' FROM codex_plans WHERE thread=r.id)))
      FROM sessions r JOIN stats JOIN sessions s ON s.rowid=stats.last LEFT JOIN session_config c ON c.thread=r.id LEFT JOIN session_notify n ON n.thread=r.id
      WHERE r.id=?1 AND r.thread=r.id AND r.archived=0", params![thread,namespace])?
        .pop().ok_or(StatusCode::NOT_FOUND)
}

pub(super) async fn detail(Tenant(hub): Tenant, h: HeaderMap, Path(thread): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    Ok(Json(
        json!({"session":session(&db,&thread,&hub.namespace)?}),
    ))
}

#[derive(Deserialize)]
pub(super) struct Export {
    force: Option<String>,
}

pub(super) async fn export(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(thread): Path<String>,
    Query(q): Query<Export>,
) -> Result<axum::response::Response, StatusCode> {
    use axum::response::IntoResponse;
    const LIMIT: i64 = 20_000;
    const MAX: usize = 100 * 1024 * 1024;
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let session = session(&db, &thread, &hub.namespace)?;
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM timeline WHERE thread=?1",
            [&thread],
            |r| r.get(0),
        )
        .map_err(|_| INTERNAL)?;
    let now = (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;
    let mut bytes = serde_json::to_vec(
        &json!({"schemaVersion":2,"exportedAt":now,"session":session,
        "scratchlist":scratch::entries(&db,&thread)?}),
    )
    .map_err(|_| INTERNAL)?;
    // Append SQLite JSON directly so a long transcript needs no second object tree.
    bytes.pop();
    bytes.extend_from_slice(b",\"messages\":[");
    let warn = count > LIMIT && q.force.as_deref() != Some("true");
    let mut size = bytes.len() + 2;
    let mut stmt = db.prepare(ENVELOPES).map_err(|_| INTERNAL)?;
    let rows = stmt
        .query_map(params![thread, Option::<String>::None, false], |r| {
            r.get::<_, String>(0)
        })
        .map_err(|_| INTERNAL)?;
    for (index, row) in rows.enumerate() {
        let row = row.map_err(|_| INTERNAL)?;
        size += row.len() + usize::from(index > 0);
        if size > MAX || warn {
            continue;
        }
        if index > 0 {
            bytes.push(b',');
        }
        bytes.extend_from_slice(row.as_bytes());
    }
    if size > MAX {
        return Ok((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(
                json!({"type":"too-large","error":"Session export exceeds the resource limit",
            "code":"session_export_too_large","count":count,"estimatedBytes":size,"maxBytes":MAX}),
            ),
        )
            .into_response());
    }
    if warn {
        return Ok(Json(
            json!({"type":"warning","count":count,"limit":LIMIT,"estimatedBytes":size}),
        )
        .into_response());
    }
    bytes.extend_from_slice(b"]}");
    Ok((
        [
            ("content-type", "application/json"),
            ("cache-control", "no-store"),
        ],
        bytes,
    )
        .into_response())
}

const ENVELOPES: &str = "SELECT CASE WHEN t.reply=4 THEN
        json_patch(json_object('id',t.mid,'seq',t.seq,'localId',k.local,'createdAt',coalesce(k.received,s.started*1000),'receivedAt',k.received,
            'invokedAt',a.accepted_at,'scheduledAt',NULL,'contentRevision',0,
            'content',json_object('role','user','meta',json_object('sentFrom','webapp','deliveryMode','steer'),'content',json_object('type','text','text',a.body))),
          CASE t.state WHEN 'dispatching' THEN json_object('deliveryPending',json('true'))
          WHEN 'indeterminate' THEN json_object('deliveryState','indeterminate') ELSE '{}' END)
        ELSE json_object('id',t.mid,'seq',t.seq,
        'localId',iif(t.reply,NULL,iif(s.id GLOB 'hapi-receipt:*',s.id,k.local)),'createdAt',iif(t.reply,t.stamp,coalesce(k.received,s.created*1000)),'receivedAt',k.received,
        'invokedAt',iif(t.reply,NULL,s.started*1000),'scheduledAt',iif(t.reply,NULL,s.scheduled*1000),
        'contentRevision',iif(t.reply=1,s.revision,0),'content',json(iif(t.reply,
          json_object('role','agent','content',json_object('type','codex','data',json(CASE t.reply
            WHEN 1 THEN json_object('type','message','message',s.output)
            WHEN 2 THEN json_object('type','tool-call','callId',t.tool->>'id','name',t.tool->>'title',
              'input',json(iif(t.tool->>'command' IS NULL,'{}',json_object('command',t.tool->>'command'))))
            ELSE json_object('type','tool-call-result','callId',t.tool->>'id','output',coalesce(t.tool->>'output',''),
              'is_error',json(iif(t.tool->>'status'='failed','true','false'))) END))),
          json_patch(json_object('role','user','content',json_patch(json_object('type','text','text',s.prompt),
            iif(f.metadata IS NULL,'{}',json_object('attachments',json(f.metadata))))),
            CASE WHEN s.id GLOB 'hapi-receipt:*' THEN json_object('meta',json_object('sentFrom','hapi-system')) WHEN k.local IS NULL THEN '{}' ELSE json_object('meta',json_object('sentFrom','webapp','deliveryMode','queue')) END)))) END
        FROM timeline t JOIN sessions s ON s.id=t.task LEFT JOIN message_keys k ON k.delivery=t.mid AND k.thread=t.thread
        LEFT JOIN message_files f ON f.delivery=t.mid AND t.reply=0
        LEFT JOIN steering a ON t.reply=4 AND a.task=t.task AND a.id=t.mid
        WHERE t.thread=?1 AND (?2 IS NULL OR t.seq IN (SELECT value FROM json_each(?2)) OR (?3 AND t.state IN ('queued','dispatching','indeterminate') AND k.local IS NOT NULL))
        ORDER BY t.stamp,t.seq";

fn envelopes(
    db: &Connection,
    thread: &str,
    positions: &[Position],
    include_pending: bool,
) -> Result<Vec<Value>, StatusCode> {
    let ids: Vec<_> = positions.iter().map(|p| p.1).collect();
    query(
        db,
        ENVELOPES,
        params![thread, json!(ids).to_string(), include_pending],
    )
}

pub(super) async fn context(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let (epoch, _, head) = metadata(&db, &thread)?;
    let tool = id.strip_prefix("tool-call:").map(str::trim);
    let target:Option<(Position,String)>=db.query_row(
        "SELECT stamp,seq,mid FROM timeline WHERE thread=?1 AND (mid=?2 OR (reply=2 AND tool->>'id'=?3))
         ORDER BY mid=?2 DESC,stamp DESC,seq DESC LIMIT 1",
        params![thread,id,tool],|r|Ok(((r.get(0)?,r.get(1)?),r.get(2)?))).optional().map_err(|_|INTERNAL)?;
    let Some((target, id)) = target else {
        return Ok(Json(Value::Null));
    };
    let end = head.ok_or(INTERNAL)?;
    let (mut window, more) = positions(&db, &thread, target, end, false, 20)?;
    window.push(target);
    let oldest = window[0];
    window.extend(positions(&db, &thread, target, end, true, 20)?.0);
    let rows = envelopes(&db, &thread, &window, true)?;
    Ok(Json(
        json!({"messages":rows,"targetMessageId":id,"page":{"epoch":epoch,
        "nextBeforeSeq":oldest.1,"nextBeforeAt":oldest.0,"snapshotHeadSeq":end.1,"snapshotHeadAt":end.0,"hasMore":more}}),
    ))
}
