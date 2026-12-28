use super::*;
use axum::extract::DefaultBodyLimit;

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const MISSING: StatusCode = StatusCode::NOT_FOUND;

pub(super) fn routes() -> Router<Registry> {
    Router::new()
        .route("/events", get(list).post(create))
        .route("/open-loops", get(open_loops))
        .route("/events/{id}", get(event))
        .route("/events/{id}/links", get(links))
        .route("/event-links", post(link))
        .layer(DefaultBodyLimit::max(65536))
        .layer(axum::middleware::map_response(
            |mut r: axum::response::Response| async move {
                r.headers_mut().insert(
                    "cache-control",
                    axum::http::HeaderValue::from_static("no-store"),
                );
                r
            },
        ))
}

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS session_notify(
        thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
        status TEXT NOT NULL, note TEXT, stamp INTEGER NOT NULL, updated INTEGER NOT NULL, ack TEXT);
        CREATE TABLE IF NOT EXISTS work_events(id TEXT PRIMARY KEY,body TEXT NOT NULL);
        CREATE UNIQUE INDEX IF NOT EXISTS work_retry ON work_events(json_extract(body,'$.idempotencyKey'));
        CREATE INDEX IF NOT EXISTS work_session ON work_events(json_extract(body,'$.relatedSessionId'));
        CREATE TABLE IF NOT EXISTS work_links(id TEXT PRIMARY KEY,src TEXT REFERENCES work_events(id),dst TEXT REFERENCES work_events(id),body TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS work_src ON work_links(src);
        CREATE INDEX IF NOT EXISTS work_dst ON work_links(dst);")
}

fn text(v: &Value, min: usize, max: usize) -> bool {
    v.as_str()
        .is_some_and(|s| (min..=max).contains(&s.encode_utf16().count()))
}

fn artifact(a: &Value) -> bool {
    text(&a["kind"], 1, 128)
        && [("url", 8192), ("title", 512), ("source", 128)]
            .iter()
            .all(|(k, n)| a.get(*k).is_none_or(|v| text(v, 0, *n)))
        && (a["ref"].is_null() || text(&a["ref"], 0, 8192))
        && a.get("created_at").is_none_or(Value::is_number)
}

fn now() -> Result<u128, StatusCode> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .map_err(|_| INTERNAL)
}

async fn create(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    hub.authorize(&h)?;
    if v["provenance"] == "AGENT_NOTIFY_SUMMARY"
        || v["idempotency_key"]
            .as_str()
            .is_some_and(|k| k.starts_with("session:") && k.ends_with(":notify"))
    {
        return Err(BAD);
    }
    let db = hub.lock()?;
    insert(&hub, &db, v)
}

fn insert(hub: &Hub, db: &Connection, v: Value) -> Result<(StatusCode, Json<Value>), StatusCode> {
    let p = &v["principal"];
    let owner = match p["kind"].as_str() {
        Some("human") => &p["id"],
        Some("service" | "agent") => &p["on_behalf_of"],
        _ => return Err(BAD),
    };
    if !text(&p["id"], 1, 256) || !text(owner, 1, 256) {
        return Err(BAD);
    }
    if owner != "1" {
        return Err(StatusCode::FORBIDDEN);
    }
    let id = uuid::Uuid::new_v4().to_string();
    let mut row = json!({"id":id,"ts":now()?,"namespace":hub.namespace,"principal":p,
        "payloadJson":v["payload_json"],"tags":[],"artifactRefs":[]});
    for (key, field, min, max, required) in [
        ("source_kind", "sourceKind", 1, 128, true),
        ("source_ref", "sourceRef", 1, 8192, true),
        ("event_type", "eventType", 1, 128, true),
        ("sink_kind", "sinkKind", 1, 128, false),
        ("sink_ref", "sinkRef", 1, 8192, false),
        ("summary", "summary", 0, 2048, false),
        ("related_session_id", "relatedSessionId", 1, 256, false),
        ("related_event_id", "relatedEventId", 1, 256, false),
        ("provenance", "provenance", 0, 512, false),
        ("idempotency_key", "idempotencyKey", 1, 512, false),
        ("dedupe_key", "dedupeKey", 1, 512, false),
        ("severity", "severity", 0, 64, false),
    ] {
        if (required || v.get(key).is_some()) && !text(&v[key], min, max) {
            return Err(BAD);
        }
        row[field] = v[key].clone();
    }
    for (key, field) in [("confidence", "confidence"), ("expires_at", "expiresAt")] {
        if v.get(key).is_some_and(|n| !n.is_number()) {
            return Err(BAD);
        }
        row[field] = v[key].clone();
    }
    for (key, field) in [("tags", "tags"), ("artifact_refs", "artifactRefs")] {
        if let Some(items) = v.get(key) {
            let arr = items.as_array().ok_or(BAD)?;
            if arr.len() > 32
                || arr.iter().any(|a| {
                    if key == "tags" {
                        !text(a, 0, 256)
                    } else {
                        !artifact(a)
                    }
                })
            {
                return Err(BAD);
            }
            row[field] = items.clone();
        }
    }
    if v["payload_json"].to_string().len() > 32768 {
        return Err(BAD);
    }
    if let Some(key) = v["idempotency_key"].as_str()
        && let Some(prior) = query(
            db,
            "SELECT body FROM work_events WHERE json_extract(body,'$.idempotencyKey')=?1",
            [key],
        )?
        .pop()
    {
        return Ok((
            StatusCode::OK,
            Json(json!({"inserted":false,"event":prior})),
        ));
    }
    db.execute(
        "INSERT INTO work_events VALUES(?1,?2)",
        params![id, row.to_string()],
    )
    .map_err(|_| INTERNAL)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"inserted":true,"event":row})),
    ))
}

#[derive(Deserialize)]
struct Filter {
    related_session_id: String,
    limit: Option<u32>,
}
async fn list(Tenant(hub): Tenant, h: HeaderMap, Query(f): Query<Filter>) -> Reply {
    hub.authorize(&h)?;
    if f.related_session_id.is_empty() || f.limit == Some(0) {
        return Err(BAD);
    }
    let db = hub.lock()?;
    let rows = query(
        &db,
        "SELECT body FROM work_events WHERE json_extract(body,'$.relatedSessionId')=?1 ORDER BY body->>'ts' DESC,rowid DESC LIMIT ?2",
        params![f.related_session_id, f.limit.unwrap_or(100).min(500)],
    )?;
    Ok(Json(json!({"events":rows})))
}

fn lookup(db: &Connection, id: &str) -> Result<Value, StatusCode> {
    query(db, "SELECT body FROM work_events WHERE id=?1", [id])?
        .pop()
        .ok_or(MISSING)
}
async fn event(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    Ok(Json(json!({"event":lookup(&db,&id)?})))
}
async fn links(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    lookup(&db, &id)?;
    let rows = query(
        &db,
        "SELECT body FROM work_links WHERE src=?1 OR dst=?1 ORDER BY rowid DESC",
        [id],
    )?;
    Ok(Json(json!({"links":rows})))
}
async fn link(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    hub.authorize(&h)?;
    let src = v["from_event_id"].as_str().ok_or(BAD)?;
    let dst = v["to_event_id"].as_str().ok_or(BAD)?;
    if !text(&v["from_event_id"], 1, 256)
        || !text(&v["to_event_id"], 1, 256)
        || !text(&v["relation_type"], 1, 128)
        || v["metadata_json"].to_string().len() > 32768
    {
        return Err(BAD);
    }
    let db = hub.lock()?;
    lookup(&db, src)?;
    lookup(&db, dst)?;
    let id = uuid::Uuid::new_v4().to_string();
    let row = json!({"id":id,"namespace":hub.namespace,"createdAt":now()?,"fromEventId":src,"toEventId":dst,"relationType":v["relation_type"],"metadataJson":v["metadata_json"]});
    db.execute(
        "INSERT INTO work_links VALUES(?1,?2,?3,?4)",
        params![id, src, dst, row.to_string()],
    )
    .map_err(|_| INTERNAL)?;
    Ok((StatusCode::CREATED, Json(json!({"link":row}))))
}

fn summary_note(output: &str) -> Option<Value> {
    let raw = output
        .trim_end()
        .lines()
        .next_back()?
        .trim()
        .strip_prefix("AGENT_NOTIFY_SUMMARY ")?;
    let note: Value = serde_json::from_str(raw).ok()?;
    (note.is_object() && note.get("version").is_none_or(|v| v == 1)).then_some(note)
}

pub(super) fn chat(message: &mut Value, show: bool) {
    let Some(output) = message["output"].as_str() else {
        return;
    };
    let Some(note) = summary_note(output) else {
        return;
    };
    let text = output
        .trim_end()
        .rsplit_once('\n')
        .map_or("", |(s, _)| s.trim_end());
    message["chatOutput"] = json!(text);
    if show
        && let Some(summary) = ["summary", "action"]
            .into_iter()
            .filter_map(|k| note[k].as_str())
            .map(str::trim)
            .find(|s| !s.is_empty())
    {
        message["chatSummary"] = json!(summary.chars().take(1024).collect::<String>());
    }
}

fn placeholder(action: &str) -> bool {
    matches!(
        action
            .trim_end_matches(['.', '-', '!', ' ', '–', '—'])
            .to_ascii_lowercase()
            .as_str(),
        "" | "none"
            | "n/a"
            | "na"
            | "nil"
            | "nothing"
            | "no action"
            | "no further action"
            | "no followup"
            | "no follow-up"
            | "no follow up"
            | "no-op"
            | "noop"
            | "complete"
            | "completed"
            | "done"
            | "finished"
            | "optional"
            | "tbd"
    )
}

pub(super) fn ingest(
    hub: &Hub,
    db: &Connection,
    task: &str,
    output: &str,
) -> Result<(), StatusCode> {
    let Some(note) = summary_note(output) else {
        return Ok(());
    };
    let field = |k: &str| {
        note[k]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(1024).collect::<String>())
    };
    let status = match note["status"].as_str() {
        Some(s @ ("done" | "failed" | "in_progress")) => s,
        Some("blocked" | "stalled") => "blocked",
        Some("needs_decision" | "needs_review") => "needs_decision",
        _ => "unknown",
    };
    let action = field("action");
    let summary = field("summary")
        .or_else(|| action.clone())
        .unwrap_or_else(|| format!("Agent status: {status}"));
    let thread: String = db
        .query_row("SELECT thread FROM sessions WHERE id=?1", [task], |r| {
            r.get(0)
        })
        .map_err(|_| INTERNAL)?;
    if let Some(raw) = field("status") {
        let brief = action
            .clone()
            .filter(|s| !placeholder(s))
            .or_else(|| field("summary"))
            .map(|v| {
                if v.encode_utf16().count() <= 160 {
                    return v;
                }
                let mut short = String::new();
                let mut size = 0;
                for c in v.chars() {
                    size += c.len_utf16();
                    if size >= 160 {
                        break;
                    }
                    short.push(c);
                }
                short.push('…');
                short
            });
        db.execute(
            "INSERT INTO session_notify(thread,status,note,stamp,updated) VALUES(?1,?2,?3,?4,?4)
          ON CONFLICT(thread) DO UPDATE SET status=excluded.status,note=excluded.note,
          stamp=max(updated+1,excluded.stamp),updated=max(updated+1,excluded.stamp),ack=NULL",
            params![thread, raw.to_lowercase(), brief, now()? as i64],
        )
        .map_err(|_| INTERNAL)?;
    }
    let _ = insert(
        hub,
        db,
        json!({"source_kind":"session","source_ref":thread,"related_session_id":thread,
       "event_type":"work_ad","summary":summary,"provenance":"AGENT_NOTIFY_SUMMARY",
       "principal":{"kind":"agent","id":format!("session:{thread}"),"on_behalf_of":"1"},
       "payload_json":{"status":status,"action":action,"project":field("project"),"agent":field("agent"),"messageId":task},
       "idempotency_key":format!("session:{thread}:message:{task}:notify"),"expires_at":now()?+86400000}),
    )?;
    Ok(())
}

pub(super) fn blocking(status: Option<&str>) -> bool {
    matches!(
        status,
        Some(
            "blocked"
                | "stalled"
                | "needs_decision"
                | "needs_review"
                | "awaiting_review"
                | "failed"
                | "error"
                | "pending"
                | "waiting"
                | "needs_input"
                | "blocked_on_operator"
        )
    )
}

// Only dismiss a displayed footer. An approval still requires its own decision.
pub(super) async fn acknowledge(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(thread): Path<String>,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let reason = body["reason"]
        .as_str()
        .map(str::trim)
        .filter(|s| (1..=500).contains(&s.encode_utf16().count()))
        .ok_or(BAD)?;
    let key = body["observedKey"]
        .as_str()
        .filter(|s| s.len() <= 256)
        .ok_or(BAD)?;
    let mut guard = hub.lock()?;
    let db = guard.transaction().map_err(|_| INTERNAL)?;
    let (stamp,status):(Option<i64>,Option<String>)=db.query_row(
        "SELECT n.stamp,n.status FROM sessions s LEFT JOIN session_notify n ON n.thread=s.id WHERE s.id=?1 AND s.id=s.thread AND s.archived=0",
        [&thread],|r| Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|INTERNAL)?.ok_or(MISSING)?;
    let conflict = StatusCode::CONFLICT;
    let stamp = stamp.ok_or(conflict)?;
    if key != format!("notify:{stamp}")
        || body
            .get("observedAt")
            .is_some_and(|at| at.as_i64() != Some(stamp))
        || !blocking(status.as_deref())
    {
        return Err(conflict);
    }
    let ack = json!({"at":stamp,"reason":reason,"keys":[key]});
    db.execute(
        "UPDATE session_notify SET ack=?2,updated=max(updated+1,?3) WHERE thread=?1",
        params![thread, ack.to_string(), now()? as i64],
    )
    .map_err(|_| INTERNAL)?;
    db.execute(
        "INSERT INTO broadcast(kind,target) VALUES('session-updated',?1)",
        [thread],
    )
    .map_err(|_| INTERNAL)?;
    db.commit().map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(json!({"ok":true,"blockedAck":ack})))
}

#[derive(Deserialize)]
struct Loops {
    min_age_ms: Option<u64>,
    limit: Option<u32>,
    bucket: Option<String>,
    project: Option<String>,
}

async fn open_loops(Tenant(hub): Tenant, h: HeaderMap, Query(f): Query<Loops>) -> Reply {
    hub.authorize(&h)?;
    let limit = f.limit.unwrap_or(50);
    if !(1..=100).contains(&limit)
        || !matches!(
            f.bucket.as_deref(),
            None | Some("waiting_on_you" | "half_finished")
        )
    {
        return Err(BAD);
    }
    let db = hub.lock()?;
    let mut rows=query(&db,"WITH latest AS (
        SELECT s.id, e.id eid, e.body->>'ts' ts, e.body->>'summary' summary,e.body->'payloadJson' p
        FROM sessions s JOIN work_events e ON e.rowid=(
            SELECT rowid FROM work_events WHERE json_extract(body,'$.relatedSessionId')=s.id
            AND body->>'provenance'='AGENT_NOTIFY_SUMMARY' AND body->>'eventType'='work_ad'
            ORDER BY body->>'ts' DESC,rowid DESC LIMIT 1) WHERE s.thread=s.id
        ), pending AS (SELECT *, max(0,?1-ts) age, CASE WHEN p->>'status'='needs_decision' THEN 'waiting_on_you' ELSE 'half_finished' END bucket
            FROM latest WHERE p->>'status'!='done' AND (?2 IS NULL OR p->>'project'=?2))
        SELECT json_object('sessionId',id,'eventId',eid,'lastTs',ts,'summary',summary,'status',p->>'status',
            'action',p->>'action','project',p->>'project','ageMs',age,'ageDays',round(age/86400000.0,1),'bucket',bucket)
        FROM pending WHERE age>=?3 AND (?4 IS NULL OR bucket=?4)
        ORDER BY bucket DESC,age DESC,id",params![now()? as i64,f.project.filter(|s|!s.is_empty()),f.min_age_ms.unwrap_or(0).min(i64::MAX as u64) as i64,f.bucket])?;
    let total = rows.len();
    let waiting = rows
        .iter()
        .filter(|r| r["bucket"] == "waiting_on_you")
        .count();
    rows.truncate(limit as usize);
    for row in &mut rows {
        if let Some(action) = row["action"].as_str()
            && placeholder(action)
        {
            row["action"] = Value::Null;
        }
    }
    Ok(Json(
        json!({"openLoops":rows,"counts":{"total":total,"waitingOnYou":waiting,"halfFinished":total-waiting}}),
    ))
}
