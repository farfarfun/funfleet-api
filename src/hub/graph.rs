use super::*;
use axum::extract::DefaultBodyLimit;

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const MISSING: StatusCode = StatusCode::NOT_FOUND;

pub(super) fn routes() -> Router<Registry> {
    Router::new()
        .route("/events", get(list).post(create))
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
    db.execute_batch("CREATE TABLE IF NOT EXISTS work_events(id TEXT PRIMARY KEY,body TEXT NOT NULL);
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
    if v["provenance"] == "AGENT_NOTIFY_SUMMARY" || v["payload_json"].to_string().len() > 32768 {
        return Err(BAD);
    }
    let db = hub.lock()?;
    if let Some(key) = v["idempotency_key"].as_str()
        && let Some(prior) = query(
            &db,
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
