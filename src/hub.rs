use super::*;
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    env,
    sync::{Arc, Mutex},
};
use tower_http::services::ServeDir;

struct Hub {
    db: Mutex<Connection>,
    token: String,
    runners: HashMap<String, String>,
}
type Shared = Arc<Hub>;
type Reply = Result<Json<Value>, StatusCode>;
const INTERNAL: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;

fn credential(headers: &HeaderMap) -> Result<&str, StatusCode> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)
}
impl Hub {
    fn authorize(&self, h: &HeaderMap) -> Result<(), StatusCode> {
        if credential(h)? == self.token {
            Ok(())
        } else {
            Err(StatusCode::UNAUTHORIZED)
        }
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StatusCode> {
        let db = self.db.lock().map_err(|_| INTERNAL)?;
        db.execute("UPDATE sessions SET state='interrupted' WHERE (state='running' AND started<unixepoch()-330) OR (state='queued' AND created<unixepoch()-600)",[]).map_err(|_|INTERNAL)?;
        Ok(db)
    }
}
fn query(db: &Connection, sql: &str) -> Result<Vec<Value>, StatusCode> {
    let mut stmt = db.prepare(sql).map_err(|_| INTERNAL)?;
    stmt.query_map([], |r| r.get::<_, String>(0))
        .map_err(|_| INTERNAL)?
        .map(|s| serde_json::from_str(&s.map_err(|_| INTERNAL)?).map_err(|_| INTERNAL))
        .collect()
}
async fn snapshot(State(hub): State<Shared>, h: HeaderMap) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let machines = query(
        &db,
        "SELECT json_object('name',name,'agents',json(agents),'online',seen>=unixepoch()-15) FROM machines ORDER BY name",
    )?;
    let sessions = query(
        &db,
        "SELECT json_object('id',id,'machine',machine,'agent',agent,'prompt',prompt,'state',state,'output',output,'created',created) FROM sessions ORDER BY rowid DESC LIMIT 40",
    )?;
    Ok(Json(json!({"machines":machines,"sessions":sessions})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    id: String,
    machine: String,
    agent: Agent,
    prompt: String,
}

async fn create(State(hub): State<Shared>, h: HeaderMap, Json(req): Json<Create>) -> Reply {
    hub.authorize(&h)?;
    if uuid::Uuid::parse_str(&req.id).is_err()
        || req.prompt.trim().is_empty()
        || req.prompt.len() > 16384
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    let args = params![req.id, req.machine, req.agent.name(), req.prompt];
    let inserted = db
        .execute(
            "INSERT OR IGNORE INTO sessions(id,machine,agent,prompt)
        SELECT ?1,?2,?3,?4 WHERE EXISTS(SELECT 1 FROM machines,json_each(agents)
        WHERE name=?2 AND seen>=unixepoch()-15 AND value=?3)",
            args,
        )
        .map_err(|_| INTERNAL)?;
    if inserted==0 && !db.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND machine=?2 AND agent=?3 AND prompt=?4)",args,|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)?{
        return Err(StatusCode::CONFLICT)
    }
    Ok(Json(json!({"id":req.id})))
}

async fn poll(State(hub): State<Shared>, h: HeaderMap, Json(request): Json<Poll>) -> Reply {
    let token = credential(&h)?;
    let name = hub.runners.get(token).ok_or(StatusCode::UNAUTHORIZED)?;
    let db = hub.lock()?;
    let agents = serde_json::to_string(&request.agents).map_err(|_| INTERNAL)?;
    db.execute(
        "INSERT OR REPLACE INTO machines VALUES(?1,?2,unixepoch())",
        params![name, agents],
    )
    .map_err(|_| INTERNAL)?;
    if let Some(report) = request.report {
        if report.output.len() > 196608 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        db.execute(
            "UPDATE sessions SET state=?1,output=?2 WHERE id=?3 AND machine=?4 AND state='running'",
            params![
                if report.success { "done" } else { "failed" },
                report.output,
                report.id,
                name
            ],
        )
        .map_err(|_| INTERNAL)?;
        return Ok(Json(Value::Null));
    }
    if request.busy {
        return Ok(Json(Value::Null));
    }
    let task=db.query_row("UPDATE sessions SET state='running',started=unixepoch() WHERE rowid=(
        SELECT rowid FROM sessions WHERE machine=?1 AND state='queued' AND agent IN (SELECT value FROM json_each(?2))
        AND NOT EXISTS(SELECT 1 FROM sessions WHERE machine=?1 AND state='running') ORDER BY rowid LIMIT 1)
        RETURNING id,agent,prompt",params![name,agents],|r|Ok(json!({"id":r.get::<_,String>(0)?,"agent":r.get::<_,String>(1)?,"prompt":r.get::<_,String>(2)?}))).optional().map_err(|_|INTERNAL)?;
    Ok(Json(task.unwrap_or(Value::Null)))
}

pub async fn hub() -> Result<(), Error> {
    let token = env::var("FUNFLEET_TOKEN")?;
    let config: HashMap<String, String> = serde_json::from_str(&env::var("FUNFLEET_RUNNERS")?)?;
    let mut runners = HashMap::new();
    if token.len() < 32 || config.is_empty() {
        return Err("provide console and runner tokens of at least 32 characters".into());
    }
    for (name, key) in config {
        if key.len() < 32
            || key == token
            || name.trim().is_empty()
            || runners.insert(key, name).is_some()
        {
            return Err("invalid or duplicate runner credential".into());
        }
    }
    let db = Connection::open("funfleet.sqlite")?;
    db.execute_batch("CREATE TEMP TABLE machines(name TEXT PRIMARY KEY, agents TEXT, seen INTEGER);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,machine TEXT,agent TEXT,prompt TEXT,
        state TEXT DEFAULT 'queued', created INTEGER DEFAULT(unixepoch()), started INTEGER,output TEXT DEFAULT '');")?;
    let app = Router::new()
        .route("/api/v1/fleet", get(snapshot))
        .route("/api/v1/sessions", post(create))
        .route("/api/v1/poll", post(poll))
        .with_state(Arc::new(Hub {
            db: Mutex::new(db),
            token,
            runners,
        }))
        .fallback_service(ServeDir::new("web"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:7310").await?;
    println!("FunFleet http://127.0.0.1:7310");
    axum::serve(listener, app).await?;
    Ok(())
}
