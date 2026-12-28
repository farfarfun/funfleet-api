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
    let message=query(&db,"SELECT json_object('id',s.id,'localId',m.local,'seq',s.rowid*128,'createdAt',s.created*1000,'invokedAt',s.started*1000,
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

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS message_epochs(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,epoch INTEGER NOT NULL);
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
        CREATE TEMP VIEW timeline AS
        SELECT thread,rowid*128 seq,coalesce(started,created)*1000 stamp,id task,0 reply,state,id mid,NULL tool FROM sessions
        WHERE state!='cancelled' OR started IS NOT NULL
        UNION ALL SELECT thread,rowid*128+127,coalesce(ended,started,created)*1000,id,1,state,'reply:'||id,NULL FROM sessions WHERE output!=''
        UNION ALL SELECT s.thread,s.rowid*128+1+2*j.key+result,coalesce(s.started,s.created)*1000,s.id,2+result,s.state,
          iif(result,'result:','tool:')||s.id||':'||j.key,j.value
          FROM sessions s JOIN json_each(s.tools) j CROSS JOIN (SELECT 0 result UNION ALL SELECT 1)
          WHERE result=0 OR j.value->>'status' IN ('completed','failed');")?;
    // A turn reserves two positions per tool (at most 32) and one final reply.
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 20 {
        db.execute_batch(
            "BEGIN IMMEDIATE;
          INSERT INTO message_epochs SELECT id,1 FROM sessions WHERE id=thread
            ON CONFLICT(thread) DO UPDATE SET epoch=epoch+1;
          PRAGMA user_version=21; COMMIT;",
        )?;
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
    if at.is_some() != seq.is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(at.zip(seq))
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
    let snapshot = head.map(|p| {
        if after.is_some() {
            p.min(until.unwrap_or(p))
        } else {
            p
        }
    });
    let direction = if after.is_some() {
        "after"
    } else if before.is_some() {
        "before"
    } else {
        "latest"
    };
    let from = after.or(before).unwrap_or((i64::MAX, i64::MAX));
    let (positions, more) = positions(
        &db,
        &thread,
        from,
        snapshot.unwrap_or((0, 0)),
        after.is_some(),
        limit,
    )?;
    let oldest = positions.first().copied();
    let newest = positions.last().copied().or(after);
    let rows = envelopes(&db, &thread, &positions, direction == "latest")?;
    let mut page = json!({"direction":direction,"epoch":epoch,"reset":reset,"limit":limit,"hasMore":more,
        "nextBeforeSeq":oldest.map(|p|p.1),"nextBeforeAt":oldest.map(|p|p.0),
        "nextAfterSeq":newest.map(|p|p.1),"nextAfterAt":newest.map(|p|p.0),
        "snapshotHeadSeq":snapshot.map(|p|p.1),"snapshotHeadAt":snapshot.map(|p|p.0)});
    let has_revision = revision == 0 || rows.iter().any(|m| m["contentRevision"] == revision);
    if (direction == "latest" && has_revision)
        || (direction == "after" && !more && snapshot == head && newest == head)
    {
        page["readThroughRevision"] = json!(revision);
    }
    Ok(Json(json!({"messages":rows,"page":page})))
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

fn envelopes(
    db: &Connection,
    thread: &str,
    positions: &[Position],
    include_pending: bool,
) -> Result<Vec<Value>, StatusCode> {
    let ids: Vec<_> = positions.iter().map(|p| p.1).collect();
    let rows=query(db,"SELECT json_object('id',t.mid,'seq',t.seq,
        'localId',iif(t.reply,NULL,k.local),'createdAt',iif(t.reply,t.stamp,s.created*1000),
        'invokedAt',iif(t.reply,NULL,s.started*1000),'scheduledAt',iif(t.reply,NULL,s.scheduled*1000),
        'contentRevision',iif(t.reply=1,s.revision,0),'content',json(iif(t.reply,
          json_object('role','agent','content',json_object('type','codex','data',json(CASE t.reply
            WHEN 1 THEN json_object('type','message','message',s.output)
            WHEN 2 THEN json_object('type','tool-call','callId',t.tool->>'id','name',t.tool->>'title',
              'input',json(iif(t.tool->>'command' IS NULL,'{}',json_object('command',t.tool->>'command'))))
            ELSE json_object('type','tool-call-result','callId',t.tool->>'id','output',coalesce(t.tool->>'output',''),
              'is_error',json(iif(t.tool->>'status'='failed','true','false'))) END))),
          json_object('role','user','content',json_object('type','text','text',s.prompt)))))
        FROM timeline t JOIN sessions s ON s.id=t.task LEFT JOIN message_keys k ON k.delivery=s.id
        WHERE t.thread=?1 AND (t.seq IN (SELECT value FROM json_each(?2)) OR (?3 AND t.state='queued' AND k.local IS NOT NULL AND t.reply=0))
        ORDER BY t.stamp,t.seq",params![thread,json!(ids).to_string(),include_pending])?;
    Ok(rows)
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
