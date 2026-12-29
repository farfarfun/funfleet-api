use super::*;

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS write_tasks(
            generation INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT NOT NULL UNIQUE,
            scope TEXT NOT NULL CHECK(json_valid(scope)),
            expires INTEGER NOT NULL DEFAULT(unixepoch()+900),
            state TEXT NOT NULL DEFAULT 'requested'
        );
        CREATE TABLE IF NOT EXISTS write_runs(id TEXT PRIMARY KEY REFERENCES write_tasks(id),lease TEXT NOT NULL,dirty INTEGER);
        CREATE TABLE IF NOT EXISTS write_decisions(id TEXT PRIMARY KEY REFERENCES write_tasks(id),action TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS write_watch(id TEXT PRIMARY KEY REFERENCES write_tasks(id),seen INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS write_thread ON write_tasks((scope->>'thread'),generation);
        CREATE TEMP VIEW write_targets AS
            SELECT s.id AS thread, s.machine, s.workspace FROM sessions s JOIN machines m ON s.machine=m.name
            WHERE s.thread=s.id AND s.agent='codex' AND s.archived=0 AND s.worktree IS NULL
              AND m.seen>=unixepoch()-15 AND m.project AND m.write_isolation
              AND 'codex' IN (SELECT value FROM json_each(m.agents))
              AND s.workspace IN (SELECT value FROM json_each(m.workspaces))
              AND NOT EXISTS(SELECT 1 FROM desktop_views WHERE thread=s.id)
              AND NOT EXISTS(SELECT 1 FROM terminal_control WHERE thread=s.id AND expires>unixepoch());
        CREATE TRIGGER IF NOT EXISTS write_scope_fixed
        BEFORE UPDATE OF id,scope,generation,expires ON write_tasks
        BEGIN SELECT raise(ABORT,'immutable write scope'); END;
        CREATE TRIGGER IF NOT EXISTS write_transition
        BEFORE UPDATE OF state ON write_tasks WHEN NOT (
            OLD.state='requested' AND NEW.state IN ('approved','expired','cancelled') OR
            OLD.state='approved' AND NEW.state IN ('claimed','expired','cancelled') OR
            OLD.state='claimed' AND NEW.state IN ('running','stopping','unknown','failed') OR
            OLD.state='running' AND NEW.state IN ('stopping','unknown','review','failed') OR
            OLD.state='stopping' AND NEW.state IN ('unknown','review','failed') OR
            OLD.state='unknown' AND NEW.state IN ('review','failed') OR
            OLD.state='review' AND NEW.state IN ('kept','discarded'))
        BEGIN SELECT raise(ABORT,'invalid write transition'); END;",
    )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    pub(crate) thread: String,
    pub(crate) machine: String,
    pub(crate) workspace: String,
    pub(crate) path: String,
    pub(crate) head: String,
    pub(crate) digest: String,
    pub(crate) prompt: String,
    pub(crate) model: Option<String>,
}

fn hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Scope {
    fn validate_options(&self) -> Result<(), StatusCode> {
        if !project::writable_path(&self.path)
            || self.prompt.trim().is_empty()
            || self.prompt.len() > 16384
            || self.model.as_deref().is_some_and(|m| !valid_model(m))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(())
    }

    pub(crate) fn validate(&self) -> Result<(), StatusCode> {
        self.validate_options()?;
        if !matches!(self.head.len(), 40 | 64)
            || !hex(&self.head)
            || self.digest.len() != 64
            || !hex(&self.digest)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(())
    }

    fn check_target(&self, db: &Connection) -> Result<(), StatusCode> {
        let ok: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM write_targets WHERE thread=?1 AND machine=?2 AND workspace=?3)",
            params![self.thread,self.machine,self.workspace],|r|r.get(0)).map_err(|_|INTERNAL)?;
        if !ok {
            return Err(StatusCode::CONFLICT);
        }
        Ok(())
    }
}

pub(super) fn ensure_settled(db: &Connection, thread: &str) -> Result<(), StatusCode> {
    let pending: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM write_tasks WHERE scope->>'thread'=?1 AND
         (state IN ('claimed','running','stopping','unknown','review') OR
          (state IN ('requested','approved') AND expires>unixepoch())))",
            [thread],
            |r| r.get(0),
        )
        .map_err(|_| INTERNAL)?;
    if pending {
        return Err(StatusCode::CONFLICT);
    }
    Ok(())
}

fn owner(hub: &Hub, h: &HeaderMap) -> Result<(), StatusCode> {
    hub.authorize(h)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

pub(super) fn enabled() -> Result<(), StatusCode> {
    if env::var("FUNFLEET_WRITES").as_deref() != Ok("1") {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

fn read(db: &Connection, id: &str) -> Result<Value, StatusCode> {
    expire_runs(db)?;
    db.execute(
        "UPDATE write_tasks SET state='expired' WHERE id=?1 AND expires<=unixepoch()
        AND state IN ('requested','approved')",
        [id],
    )
    .map_err(|_| INTERNAL)?;
    query(
        db,
        "SELECT json_object('id',id,'generation',generation,'scope',json(scope),
        'expires',expires,'state',state,'dirty',dirty,'decision',action)
        FROM write_tasks LEFT JOIN write_runs USING(id) LEFT JOIN write_decisions USING(id) WHERE id=?1",
        [id],
    )?
    .pop()
    .ok_or(StatusCode::NOT_FOUND)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    id: String,
    scope: Scope,
}

pub(super) async fn request(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Json(input): Json<Request>,
) -> Reply {
    owner(&hub, &h)?;
    enabled()?;
    if !history::local_id(Agent::Codex, &input.id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    input.scope.validate()?;
    let db = hub.lock()?;
    let scope = json!(input.scope);
    match read(&db, &input.id) {
        Ok(task) if task["scope"] == scope => return Ok(Json(task)),
        Ok(_) => return Err(StatusCode::CONFLICT),
        Err(StatusCode::NOT_FOUND) => {}
        Err(status) => return Err(status),
    }
    input.scope.check_target(&db)?;
    db.execute(
        "INSERT INTO write_tasks(id,scope) VALUES(?1,?2)",
        params![input.id, scope.to_string()],
    )
    .map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(read(&db, &input.id)?))
}

pub(super) async fn get_task(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    owner(&hub, &h)?;
    let db = hub.lock()?;
    Ok(Json(read(&db, &id)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Approval {
    generation: i64,
    scope: Scope,
}

pub(super) async fn approve(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Approval>,
) -> Reply {
    owner(&hub, &h)?;
    enabled()?;
    let db = hub.lock()?;
    let task = read(&db, &id)?;
    if task["generation"] != input.generation
        || task["scope"] != json!(input.scope)
        || matches!(task["state"].as_str(), Some("expired" | "cancelled"))
    {
        return Err(StatusCode::CONFLICT);
    }
    if task["state"] != "requested" {
        return Ok(Json(task));
    }
    input.scope.check_target(&db)?;
    if db
        .execute(
            "UPDATE write_tasks SET state='approved' WHERE id=?1 AND generation=?2
        AND state='requested' AND expires>unixepoch()",
            params![id, input.generation],
        )
        .map_err(|_| INTERNAL)?
        != 1
    {
        return Err(StatusCode::CONFLICT);
    }
    hub.notify();
    Ok(Json(read(&db, &id)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepare {
    thread: String,
    path: String,
    prompt: String,
    model: String,
}

pub(super) async fn prepare(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Json(input): Json<Prepare>,
) -> Reply {
    owner(&hub, &h)?;
    enabled()?;
    let mut scope = {
        let db = hub.lock()?;
        let (machine, workspace) = db
            .query_row(
                "SELECT machine,workspace FROM sessions WHERE id=thread AND id=?1",
                [&input.thread],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| INTERNAL)?
            .ok_or(StatusCode::NOT_FOUND)?;
        let scope = Scope {
            thread: input.thread,
            machine,
            workspace,
            path: input.path,
            model: Some(input.model),
            prompt: input.prompt,
            head: String::new(),
            digest: String::new(),
        };
        scope.validate_options()?;
        scope.check_target(&db)?;
        scope
    };
    let Json(data) = request_inspection(
        &hub,
        scope.machine.clone(),
        project::View::WriteBaseline {
            workspace: scope.workspace.clone(),
            path: scope.path.clone(),
        },
    )
    .await?;
    if !data.success {
        return Err(StatusCode::CONFLICT);
    }
    let value: Value = serde_json::from_str(&data.output).map_err(|_| INTERNAL)?;
    scope.head = value["head"].as_str().ok_or(INTERNAL)?.to_owned();
    scope.digest = value["digest"].as_str().ok_or(INTERNAL)?.to_owned();
    scope.validate()?;
    Ok(Json(
        json!({"scope":scope,"dirty":value["dirty"].as_bool().ok_or(INTERNAL)?}),
    ))
}

fn runner<'a>(hub: &'a Hub, h: &HeaderMap) -> Result<&'a str, StatusCode> {
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    hub.runners
        .get(credential(h)?)
        .map(String::as_str)
        .ok_or(StatusCode::UNAUTHORIZED)
}

pub(super) async fn claim(Tenant(hub): Tenant, h: HeaderMap) -> Reply {
    let machine = runner(&hub, &h)?;
    enabled()?;
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    let id: Option<String> = tx
        .query_row(
            "SELECT id FROM write_tasks JOIN write_targets t ON t.thread=scope->>'thread'
        AND t.workspace=scope->>'workspace' AND t.machine=scope->>'machine'
        WHERE state='approved' AND expires>unixepoch() AND t.machine=?1
        AND NOT EXISTS(SELECT 1 FROM write_tasks WHERE scope->>'machine'=?1
            AND state IN ('claimed','running','stopping','unknown')) ORDER BY generation LIMIT 1",
            [machine],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| INTERNAL)?;
    let Some(id) = id else {
        return Ok(Json(Value::Null));
    };
    let mut task = read(&tx, &id)?;
    if tx.execute("UPDATE write_tasks SET state='claimed' WHERE id=?1 AND state='approved' AND expires>unixepoch()",[&id]).map_err(|_|INTERNAL)?!=1{
        return Err(StatusCode::CONFLICT);
    }
    let lease = uuid::Uuid::new_v4().to_string();
    tx.execute(
        "INSERT INTO write_runs(id,lease) VALUES(?1,?2)",
        params![id, lease],
    )
    .map_err(|_| INTERNAL)?;
    tx.execute("INSERT INTO write_watch VALUES(?1,unixepoch())", [&id])
        .map_err(|_| INTERNAL)?;
    tx.commit().map_err(|_| INTERNAL)?;
    task["lease"] = json!(lease);
    task["state"] = json!("claimed");
    hub.notify();
    Ok(Json(task))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Report {
    generation: i64,
    lease: String,
    state: String,
    dirty: Option<bool>,
}

pub(super) async fn report(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Report>,
) -> Reply {
    let machine = runner(&hub, &h)?;
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    expire_runs(&tx)?;
    let current: String = tx
        .query_row(
            "SELECT t.state FROM write_tasks t JOIN write_runs r USING(id)
        WHERE t.id=?1 AND t.generation=?2 AND t.scope->>'machine'=?3 AND r.lease=?4",
            params![id, input.generation, machine, input.lease],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| INTERNAL)?
        .ok_or(StatusCode::CONFLICT)?;
    if input.state == "heartbeat" {
        if current != "running" || enabled().is_err() {
            return Ok(Json(json!({"stop":true})));
        }
        tx.execute("UPDATE write_watch SET seen=unixepoch() WHERE id=?1", [&id])
            .map_err(|_| INTERNAL)?;
        tx.commit().map_err(|_| INTERNAL)?;
        return Ok(Json(json!({"stop":false})));
    }
    if current == input.state {
        return Ok(Json(json!({"ok":true})));
    }
    let state = match (current.as_str(), input.state.as_str()) {
        ("claimed", "running") if input.dirty.is_some() => {
            enabled()?;
            tx.execute(
                "UPDATE write_runs SET dirty=?2 WHERE id=?1",
                params![id, input.dirty],
            )
            .map_err(|_| INTERNAL)?;
            "running"
        }
        ("claimed" | "running" | "stopping", "failed" | "unknown") | ("running", "review") => {
            input.state.as_str()
        }
        ("stopping" | "unknown", "recovered") => "review",
        ("unknown", "absent") => "failed",
        _ => return Err(StatusCode::CONFLICT),
    };
    tx.execute(
        "UPDATE write_tasks SET state=?2 WHERE id=?1",
        params![id, state],
    )
    .map_err(|_| INTERNAL)?;
    tx.commit().map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(json!({"ok":true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Generation {
    generation: i64,
}

fn expire_runs(db: &Connection) -> Result<(), StatusCode> {
    db.execute(
        "UPDATE write_tasks SET state='unknown'
        WHERE state IN ('claimed','running','stopping') AND NOT EXISTS(
            SELECT 1 FROM write_watch WHERE write_watch.id=write_tasks.id AND seen>unixepoch()-20)",
        [],
    )
    .map_err(|_| INTERNAL)?;
    Ok(())
}

pub(super) async fn stop(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Generation>,
) -> Reply {
    owner(&hub, &h)?;
    let db = hub.lock()?;
    let task = read(&db, &id)?;
    if task["generation"] != input.generation {
        return Err(StatusCode::CONFLICT);
    }
    let next = match task["state"].as_str() {
        Some("requested" | "approved") => "cancelled",
        Some("claimed" | "running") => "stopping",
        Some("stopping" | "unknown" | "cancelled") => return Ok(Json(task)),
        _ => return Err(StatusCode::CONFLICT),
    };
    db.execute(
        "UPDATE write_tasks SET state=?2 WHERE id=?1",
        params![id, next],
    )
    .map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(read(&db, &id)?))
}

pub(super) async fn reconcile(Tenant(hub): Tenant, h: HeaderMap) -> Reply {
    let machine = runner(&hub, &h)?;
    let db = hub.lock()?;
    expire_runs(&db)?;
    let pending=query(&db,"SELECT json_object('id',id,'generation',generation,'scope',json(scope),'lease',lease)
        FROM write_tasks JOIN write_runs USING(id) WHERE state='unknown' AND scope->>'machine'=?1 LIMIT 1",[machine])?;
    Ok(Json(pending.into_iter().next().unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
pub(super) struct Thread {
    thread: String,
}

pub(super) async fn list(Tenant(hub): Tenant, h: HeaderMap, Query(thread): Query<Thread>) -> Reply {
    owner(&hub, &h)?;
    let db = hub.lock()?;
    expire_runs(&db)?;
    db.execute("UPDATE write_tasks SET state='expired' WHERE expires<=unixepoch() AND state IN ('requested','approved')",[]).map_err(|_|INTERNAL)?;
    let tasks=query(&db,
        "SELECT json_object('id',id,'generation',generation,'scope',json(scope),
        'expires',expires,'state',state,'dirty',dirty,'decision',action)
        FROM write_tasks LEFT JOIN write_runs USING(id) LEFT JOIN write_decisions USING(id)
        WHERE scope->>'thread'=?1 AND (
            state NOT IN ('cancelled','expired','failed','kept','discarded') OR
            generation IN (SELECT generation FROM write_tasks WHERE scope->>'thread'=?1 ORDER BY generation DESC LIMIT 100)
        ) ORDER BY generation DESC",[thread.thread])?;
    Ok(Json(json!({"tasks":tasks})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Resolution {
    generation: i64,
    action: String,
}

pub(super) async fn diff(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    owner(&hub, &h)?;
    review(&hub, &id, None).await
}

pub(super) async fn resolve(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Resolution>,
) -> Reply {
    owner(&hub, &h)?;
    if !matches!(input.action.as_str(), "keep" | "discard") {
        return Err(StatusCode::BAD_REQUEST);
    }
    review(&hub, &id, Some(input)).await
}

async fn review(hub: &Hub, id: &str, resolution: Option<Resolution>) -> Reply {
    let action = resolution.as_ref().map_or("diff", |r| r.action.as_str());
    let final_state = if action == "keep" {
        "kept"
    } else {
        "discarded"
    };
    let (scope, lease) = {
        let db = hub.lock()?;
        let task = read(&db, id)?;
        if let Some(r) = &resolution {
            if task["generation"] != r.generation {
                return Err(StatusCode::CONFLICT);
            }
            if task["state"] == final_state {
                return Ok(Json(task));
            }
        }
        if task["state"] != "review" && !(action == "diff" && task["state"] == "kept") {
            return Err(StatusCode::CONFLICT);
        }
        let scope: Scope = serde_json::from_value(task["scope"].clone()).map_err(|_| INTERNAL)?;
        let lease: String = db
            .query_row(
                "SELECT lease FROM write_runs r JOIN machines m ON m.name=?2
            WHERE r.id=?1 AND m.write_isolation AND m.project AND m.seen>=unixepoch()-15
            AND ?3 IN (SELECT value FROM json_each(m.workspaces))",
                params![id, scope.machine, scope.workspace],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| INTERNAL)?
            .ok_or(StatusCode::CONFLICT)?;
        if resolution.is_some() {
            // Pin the first decision before the RPC. Lost replies can only retry that decision.
            db.execute(
                "INSERT OR IGNORE INTO write_decisions VALUES(?1,?2)",
                params![id, action],
            )
            .map_err(|_| INTERNAL)?;
            if !db
                .query_row(
                    "SELECT action=?2 FROM write_decisions WHERE id=?1",
                    params![id, action],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(|_| INTERNAL)?
            {
                return Err(StatusCode::CONFLICT);
            }
        }
        (scope, lease)
    };
    let Json(result) = request_inspection(
        hub,
        scope.machine,
        project::View::WriteReview {
            workspace: scope.workspace,
            path: scope.path.clone(),
            head: scope.head,
            digest: scope.digest,
            id: id.to_owned(),
            lease,
            decision: action.into(),
        },
    )
    .await?;
    if !result.success {
        return Err(StatusCode::CONFLICT);
    }
    let reply: Value = serde_json::from_str(&result.output).map_err(|_| INTERNAL)?;
    if reply["copyId"] != id || reply["path"] != scope.path || reply["action"] != action {
        return Err(StatusCode::CONFLICT);
    }
    if resolution.is_none() {
        return Ok(Json(reply));
    }
    let db = hub.lock()?;
    db.execute(
        "UPDATE write_tasks SET state=?2 WHERE id=?1 AND state='review'",
        params![id, final_state],
    )
    .map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(read(&db, id)?))
}
