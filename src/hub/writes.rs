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
pub(super) struct Scope {
    thread: String,
    machine: String,
    workspace: String,
    path: String,
    head: String,
    digest: String,
    prompt: String,
    model: Option<String>,
}

fn hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Scope {
    fn validate(&self) -> Result<(), StatusCode> {
        if !project::valid_path(&self.path)
            || self.path.split('/').any(|part| part.starts_with('.'))
            || self.path.chars().any(char::is_control)
            || self.prompt.trim().is_empty()
            || self.prompt.len() > 16384
            || self.model.as_deref().is_some_and(|m| !valid_model(m))
            || !matches!(self.head.len(), 40 | 64)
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
            "SELECT EXISTS(SELECT 1 FROM sessions s JOIN machines m ON s.machine=m.name
             WHERE s.id=?1 AND s.thread=s.id AND s.agent='codex' AND s.archived=0
               AND s.machine=?2 AND s.workspace=?3 AND s.worktree IS NULL
               AND m.seen>=unixepoch()-15 AND m.project AND m.write_isolation AND 'codex' IN (SELECT value FROM json_each(m.agents))
               AND s.workspace IN (SELECT value FROM json_each(m.workspaces))
               AND NOT EXISTS(SELECT 1 FROM desktop_views WHERE thread=s.id)
               AND NOT EXISTS(SELECT 1 FROM terminal_control WHERE thread=s.id AND expires>unixepoch()))",
            params![self.thread,self.machine,self.workspace],|r|r.get(0)).map_err(|_|INTERNAL)?;
        if !ok {
            return Err(StatusCode::CONFLICT);
        }
        Ok(())
    }
}

fn owner(hub: &Hub, h: &HeaderMap) -> Result<(), StatusCode> {
    hub.authorize(h)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

fn enabled() -> Result<(), StatusCode> {
    if env::var("FUNFLEET_WRITES").as_deref() != Ok("1") {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

fn read(db: &Connection, id: &str) -> Result<Value, StatusCode> {
    db.execute(
        "UPDATE write_tasks SET state='expired' WHERE id=?1 AND expires<=unixepoch()
        AND state IN ('requested','approved')",
        [id],
    )
    .map_err(|_| INTERNAL)?;
    query(
        db,
        "SELECT json_object('id',id,'generation',generation,'scope',json(scope),
        'expires',expires,'state',state) FROM write_tasks WHERE id=?1",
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
