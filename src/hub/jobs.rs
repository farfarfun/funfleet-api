use super::*;
const STALE: i64 = 900000;
fn now() -> Result<i64, StatusCode> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| INTERNAL)?
        .as_millis() as i64)
}
fn check(db: &Connection, id: &str) -> Result<(), StatusCode> {
    if !db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE thread=id AND id=?1)",
            [id],
            |r| r.get::<_, bool>(0),
        )
        .map_err(|_| INTERNAL)?
    {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(())
}

pub(super) async fn list(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    read_jobs(&db, &id)
}

fn read_jobs(db: &Connection, id: &str) -> Reply {
    check(db, id)?;
    let mut jobs = query(
        &db,
        "SELECT body FROM session_jobs WHERE thread=?1 ORDER BY body->>'heartbeatAt' DESC",
        [id],
    )?;
    let now = now()?;
    for job in &mut jobs {
        job["stale"] = json!(
            job["status"] == "running"
                && now - job["heartbeatAt"].as_i64().ok_or(INTERNAL)? > STALE
        );
    }
    Ok(Json(json!({"jobs":jobs,"staleMs":STALE})))
}

fn valid(value: &Value, limit: usize) -> bool {
    value
        .as_str()
        .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= limit)
}

pub(super) async fn write(
    Tenant(hub): Tenant,
    h: HeaderMap,
    method: axum::http::Method,
    Path((id, key)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let mut db = hub.lock()?;
    modify(
        &hub,
        &mut db,
        &id,
        &key,
        method == axum::http::Method::PATCH,
        body,
    )
}

fn modify(
    hub: &Hub,
    db: &mut Connection,
    id: &str,
    key: &str,
    patch: bool,
    mut body: Value,
) -> Reply {
    let bad = StatusCode::BAD_REQUEST;
    if matches!(key, "." | "..")
        || !valid(&json!(key), 128)
        || key.contains(['/', '\\'])
        || !body.is_object()
    {
        return Err(bad);
    }
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    check(&tx, &id)?;
    let existing = query(
        &tx,
        "SELECT body FROM session_jobs WHERE thread=?1 AND name=?2",
        params![id, key],
    )?
    .pop();
    let now = now()?;
    let was_running = existing
        .as_ref()
        .is_some_and(|old| old["status"] == "running");
    let mut job = if patch {
        let prior = existing.ok_or(StatusCode::NOT_FOUND)?;
        if let Some(run) = body.as_object_mut().unwrap().remove("expectedRunId")
            && run != prior["runId"]
        {
            return Err(StatusCode::CONFLICT);
        }
        if prior["status"] != "running" && body["status"] != prior["status"] {
            return Err(StatusCode::CONFLICT);
        }
        prior
    } else {
        let fields = body.as_object_mut().unwrap();
        if let Some(expected) = fields.remove("replaceFromRunId") {
            if !expected.is_null() && !valid(&expected, 64) {
                return Err(bad);
            }
            if existing
                .as_ref()
                .map(|j| &j["runId"])
                .unwrap_or(&Value::Null)
                != &expected
            {
                return Err(StatusCode::CONFLICT);
            }
        }
        let run = fields
            .remove("runId")
            .unwrap_or_else(|| json!(uuid::Uuid::new_v4().to_string()));
        if !valid(&run, 64) {
            return Err(bad);
        }
        let mut started = now;
        if let Some(old) = existing {
            if old["runId"] == run {
                started = old["startedAt"].as_i64().ok_or(INTERNAL)?;
                if old["status"] != "running" {
                    return Err(StatusCode::CONFLICT);
                }
            } else if old["status"] == "running"
                && now - old["heartbeatAt"].as_i64().ok_or(INTERNAL)? <= STALE
            {
                return Err(StatusCode::CONFLICT);
            }
        }
        if let Some(value) = fields.remove("startedAt") {
            started = value
                .as_i64()
                .filter(|n| (0..=now).contains(n))
                .ok_or(bad)?;
        }
        json!({"key":key,"runId":run,"startedAt":started,"status":"running"})
    };
    for (field, v) in body.as_object().unwrap() {
        if patch
            && v.is_null()
            && matches!(
                field.as_str(),
                "done" | "total" | "remaining" | "unit" | "detail"
            )
        {
            job.as_object_mut().unwrap().remove(field);
            continue;
        }
        let ok = match field.as_str() {
            "wakeOnTerminal" if !patch => v.is_boolean(),
            "wakePrompt" if !patch => valid(v, 2048),
            "label" => valid(v, 200),
            "unit" => valid(v, 64),
            "detail" => v.as_str().is_some_and(|s| s.chars().count() <= 500),
            "status" => matches!(v.as_str(), Some("running" | "completed" | "failed")),
            "done" | "remaining" => v.as_f64().is_some_and(|n| n >= 0.0),
            "total" => v.as_f64().is_some_and(|n| n > 0.0),
            _ => false,
        };
        if !ok {
            return Err(bad);
        }
        job[field] = v.clone();
    }
    if !valid(&job["label"], 200)
        || job.get("wakePrompt").is_some() && job["wakeOnTerminal"] != true
    {
        return Err(bad);
    }
    job["heartbeatAt"] = json!(now);
    job["updatedAt"] = json!(now);
    tx.execute("INSERT INTO session_jobs(thread,name,body) VALUES(?1,?2,?3) ON CONFLICT(thread,name) DO UPDATE SET body=excluded.body",params![id,key,job.to_string()]).map_err(|_|INTERNAL)?;
    if patch && was_running && job["status"] != "running" && job["wakeOnTerminal"] == true {
        let mut prompt = format!(
            "Background job {} {}.",
            json!(key),
            job["status"].as_str().ok_or(bad)?
        );
        if let Some(detail) = job["detail"].as_str() {
            prompt.push_str(&format!("\nJob detail (data): {}", json!(detail)));
        }
        if let Some(next) = job["wakePrompt"].as_str() {
            prompt.push_str(&format!("\n{next}"));
        }
        tx.execute(
            "INSERT OR IGNORE INTO job_wakes(thread,name,run,prompt,settled)
          SELECT ?1,?2,?3,?4,EXISTS(SELECT 1 FROM sessions WHERE thread=?1 AND state='running')",
            params![id, key, job["runId"].as_str().ok_or(INTERNAL)?, prompt],
        )
        .map_err(|_| INTERNAL)?;
    }
    tx.commit().map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(json!({"job":job})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Fence {
    expected_run_id: Option<String>,
}

pub(super) async fn clear(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((id, key)): Path<(String, String)>,
    Query(f): Query<Fence>,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    erase(&hub, &db, &id, &key, f.expected_run_id.as_deref())
}

fn erase(hub: &Hub, db: &Connection, id: &str, key: &str, run: Option<&str>) -> Reply {
    check(db, id)?;
    if db.execute("DELETE FROM session_jobs WHERE thread=?1 AND name=?2 AND (?3 IS NULL OR body->>'runId'=?3)",params![id,key,run]).map_err(|_|INTERNAL)?==0{return Err(StatusCode::CONFLICT);}
    hub.notify();
    Ok(Json(json!({"ok":true})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Observed {
    started_at: i64,
    heartbeat_at: i64,
    run_id: String,
}

pub(super) async fn clear_stale(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((id, key)): Path<(String, String)>,
    Json(seen): Json<Observed>,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    check(&db, &id)?;
    if db.execute("DELETE FROM session_jobs WHERE thread=?1 AND name=?2 AND body->>'runId'=?3
        AND body->>'startedAt'=?4 AND body->>'heartbeatAt'=?5 AND body->>'status'='running' AND ?5<?6",
        params![id,key,seen.run_id,seen.started_at,seen.heartbeat_at,now()?-STALE]).map_err(|_|INTERNAL)?==0{
        return Err(StatusCode::CONFLICT);
    }
    hub.notify();
    Ok(Json(json!({"ok":true})))
}

pub(super) fn wake(db: &mut Connection, machine: &str) -> Result<bool, StatusCode> {
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    let row:Option<i64>=tx.query_row("SELECT w.rowid FROM job_wakes w JOIN sessions s ON s.id=w.thread
        JOIN machines m ON m.name=s.machine
        WHERE w.settled=0 AND s.machine=?1 AND s.archived=0 AND s.native IS NOT NULL
        AND s.agent IN (SELECT value FROM json_each(m.agents)) AND s.workspace IN (SELECT value FROM json_each(m.workspaces))
        AND NOT EXISTS(SELECT 1 FROM terminal_control WHERE thread=s.id AND expires>unixepoch())
        AND NOT EXISTS(SELECT 1 FROM sessions WHERE thread=s.id AND state IN ('running','queued'))
        ORDER BY w.rowid LIMIT 1",[machine],|r|r.get(0)).optional().map_err(|_|INTERNAL)?;
    let Some(row) = row else { return Ok(false) };
    tx.execute("INSERT INTO sessions(id,thread,machine,workspace,agent,prompt)
        SELECT ?1,s.id,s.machine,s.workspace,s.agent,w.prompt FROM job_wakes w JOIN sessions s ON w.thread=s.id WHERE w.rowid=?2",
        params![format!("job-wake:{}",uuid::Uuid::new_v4()),row]).map_err(|_|INTERNAL)?;
    tx.execute(
        "UPDATE job_wakes SET settled=1,prompt='' WHERE rowid=?1",
        [row],
    )
    .map_err(|_| INTERNAL)?;
    tx.commit().map_err(|_| INTERNAL)?;
    Ok(true)
}

pub(super) fn tool(hub: &Hub, db: &mut Connection, thread: &str, args: &Value) -> Reply {
    let bad = StatusCode::BAD_REQUEST;
    let mut fields = args.as_object().ok_or(bad)?.clone();
    let action = fields.remove("action").ok_or(bad)?;
    if action == "list" && fields.is_empty() {
        return read_jobs(db, thread);
    }
    let key = fields.remove("jobKey").ok_or(bad)?;
    let key = key.as_str().ok_or(bad)?;
    if fields
        .get("expectedRunId")
        .is_some_and(|run| !valid(run, 64))
    {
        return Err(bad);
    }
    match action.as_str() {
        Some("update")
            if fields.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "expectedRunId" | "done" | "remaining" | "total" | "unit" | "detail" | "status"
                )
            }) && fields.values().all(|v| !v.is_null()) =>
        {
            modify(hub, db, thread, key, true, Value::Object(fields))
        }
        Some("clear") => {
            let fence: Fence = serde_json::from_value(Value::Object(fields)).map_err(|_| bad)?;
            erase(hub, db, thread, key, fence.expected_run_id.as_deref())
        }
        _ => Err(bad),
    }
}
