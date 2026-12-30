//! Workspace membership and resource permissions are independent of the login provider.
use super::*;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::time::Duration;

mod agents;
mod channels;
mod im;
mod legacy;
mod model_policy;
#[path = "identity/oidc.rs"]
mod oidc;
mod operations;
mod projects;
mod refresh;
mod tasks;

type Res<T> = Result<T, StatusCode>;
const INVALID: StatusCode = StatusCode::UNAUTHORIZED;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;
const MISSING: StatusCode = StatusCode::NOT_FOUND;
const CONFLICT: StatusCode = StatusCode::CONFLICT;
const BAD: StatusCode = StatusCode::BAD_REQUEST;

fn sql(e: rusqlite::Error) -> StatusCode {
    match e.sqlite_error_code() {
        Some(rusqlite::ErrorCode::ConstraintViolation) => CONFLICT,
        Some(
            rusqlite::ErrorCode::DatabaseBusy
            | rusqlite::ErrorCode::DatabaseLocked
            | rusqlite::ErrorCode::DiskFull
            | rusqlite::ErrorCode::ReadOnly,
        ) => UNAVAILABLE,
        _ => {
            eprintln!("team database failure: {:?}", e.sqlite_error_code());
            INTERNAL
        }
    }
}
fn id() -> String {
    uuid::Uuid::new_v4().to_string()
}
fn secret() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}
fn digest(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, s.as_bytes()))
}
fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}
fn valid_name(s: &str, limit: usize) -> bool {
    !s.trim().is_empty() && s.len() <= limit && !s.chars().any(char::is_control)
}

pub(super) struct Store {
    pub(super) db: Mutex<Connection>,
    file: std::fs::File,
}
impl std::ops::Deref for Team {
    type Target = Store;
    fn deref(&self) -> &Store {
        &self.store
    }
}
struct Team {
    store: Arc<Store>,
    console: Option<Arc<Hub>>,
    monitor: operations::Monitor,
    origin: String,
    testing: bool,
    client: reqwest::Client,
    oidc: oidc::Config,
    legacy: Vec<legacy::Grant>,
    changes: refresh::Changes,
    generation: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Actor {
    user: String,
    space: String,
    role: String,
    session: String,
}

fn cookie<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = h
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|s| s.trim().split_once('='))
        .filter(|(key, _)| *key == name)
        .map(|(_, v)| v);
    let val = values.next()?;
    if values.next().is_some() {
        None
    } else {
        Some(val)
    }
}

impl FromRequestParts<Arc<Team>> for Actor {
    type Rejection = StatusCode;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        team: &Arc<Team>,
    ) -> Res<Self> {
        let h = &parts.headers;
        let browser = !h.contains_key("authorization");
        let route = parts
            .extensions
            .get::<axum::extract::MatchedPath>()
            .ok_or(FORBIDDEN)?
            .as_str();
        let token = if browser {
            if !matches!(
                parts.method,
                axum::http::Method::GET | axum::http::Method::HEAD
            ) {
                team.same_origin(h)?;
            }
            cookie(h, team.cookie_name()).ok_or(INVALID)?
        } else {
            credential(h)?
        };
        if token.len() != 64 {
            return Err(INVALID);
        }
        let key = digest(token);
        let space = h
            .get("x-funfleet-space")
            .map(|v| v.to_str().map_err(|_| BAD))
            .transpose()?;
        let actor = {
            let db = team.lock()?;
            let expected = h
                .get("x-funfleet-session")
                .map(|v| v.to_str().map_err(|_| INVALID))
                .transpose()?;
            let (user,bound):(String,Option<String>)=db.query_row("SELECT user,space FROM login_sessions WHERE session=?1 AND revoked IS NULL AND expires>unixepoch()
                AND (?2 IS NULL OR id=?2)",params![key,expected],
                |r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?.ok_or(INVALID)?;
            if browser != bound.is_none() {
                return Err(INVALID);
            }
            // A browser must reauthenticate after a restart clears the in-memory
            // upstream session. Never reuse a session with a changed binding.
            if browser
                && team.console.is_some()
                && !db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM upstream_tokens t JOIN oidc_subjects b
                 ON b.subject=t.subject WHERE t.session=?1 AND b.user=?2 AND b.issuer=?3)",
                        params![key, user, team.oidc.issuer],
                        |r| r.get::<_, bool>(0),
                    )
                    .map_err(sql)?
            {
                return Err(INVALID);
            }
            let selected = if let Some(selected) = space.or(bound.as_deref()) {
                selected.to_owned()
            } else {
                db.query_row("SELECT space FROM space_members WHERE user=?1 ORDER BY space='default' DESC,space LIMIT 1",
                    [&user],|r|r.get(0)).optional().map_err(sql)?.ok_or(INVALID)?
            };
            if route == "/api/v2/auth/logout" {
                verified_session(&db, &selected, &user, &key)?.0
            } else {
                active_device(&db, &selected, &user, &key)?
            }
        };
        if !browser && !channels::device_route(&parts.method, route) {
            return Err(FORBIDDEN);
        }
        if browser
            && (parts.method != axum::http::Method::GET
                || route.starts_with("/api/v2/audit")
                || (team.console.is_some() && route == "/api/v2/me"))
            && route != "/api/v2/auth/logout"
        {
            team.check_upstream(&actor, route).await?;
        }
        Ok(actor)
    }
}
fn current(db: &Connection, space: &str, user: &str) -> Res<Actor> {
    let role = db
        .query_row(
            "SELECT role FROM space_members s JOIN users u ON s.user=u.id
        WHERE s.space=?1 AND s.user=?2 AND u.enabled",
            params![space, user],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?
        .ok_or(INVALID)?;
    Ok(Actor {
        user: user.into(),
        space: space.into(),
        role,
        session: String::new(),
    })
}
// Logout authenticates the session even when its channel has been suspended.
// Every other request also requires an active, currently authorized device.
fn verified_session(db: &Connection, space: &str, user: &str, session: &str) -> Res<(Actor, bool)> {
    let mut a = current(db, space, user)?;
    let delegated = db.query_row(
        "SELECT space IS NOT NULL FROM login_sessions WHERE session=?1 AND user=?2 AND (space IS NULL OR space=?3)
        AND revoked IS NULL AND expires>unixepoch()",
        params![session, user, space],
        |row| row.get(0),
    )
    .optional()
    .map_err(sql)?
    .ok_or(INVALID)?;
    a.session = session.into();
    Ok((a, delegated))
}
fn active_device(db: &Connection, space: &str, user: &str, session: &str) -> Res<Actor> {
    let (a, delegated) = verified_session(db, space, user, session)?;
    if delegated {
        channels::check_device(db, space, user, session)?;
    }
    Ok(a)
}
fn require_recent(db: &Connection, a: &Actor) -> Res<()> {
    db.query_row(
        "SELECT 1 FROM login_sessions WHERE session=?1 AND user=?2 AND revoked IS NULL
        AND expires>unixepoch() AND space IS NULL AND auth_time>=unixepoch()-300",
        params![a.session, a.user],
        |_| Ok(()),
    )
    .optional()
    .map_err(sql)?
    .ok_or(FORBIDDEN)
}
fn issue_device(db: &Connection, a: &Actor, device: &str) -> Res<String> {
    require_recent(db, a)?;
    let token = secret();
    db.execute(
        "INSERT INTO login_sessions(session,id,user,device,sid,space,expires,auth_time)
        SELECT ?1,?2,user,?3,sid,?4,expires,auth_time FROM login_sessions WHERE session=?5",
        params![digest(&token), id(), device, a.space, a.session],
    )
    .map_err(sql)?;
    Ok(token)
}
fn revoke_device(db: &Connection, user: &str, session: &str) -> Res<()> {
    db.execute("UPDATE login_sessions SET revoked=unixepoch() WHERE user=?1 AND session=?2 AND revoked IS NULL",
        params![user,session]).map_err(sql)?;
    db.execute("DELETE FROM upstream_tokens WHERE session=?1", [session])
        .map_err(sql)?;
    Ok(())
}
fn project_role(db: &Connection, a: &Actor, project: &str) -> Res<String> {
    if a.role == "guest" {
        return Err(MISSING);
    }
    db.query_row(
        "SELECT m.role FROM project_members m JOIN projects p ON p.id=m.project
        WHERE p.space=?1 AND m.user=?2 AND m.project=?3",
        params![a.space, a.user, project],
        |r| r.get(0),
    )
    .optional()
    .map_err(sql)?
    .ok_or(MISSING)
}
fn audit(db: &Connection, a: &Actor, action: &str, target: &str) -> Res<()> {
    db.execute(
        "INSERT INTO audit_log(space,user,action,target) VALUES(?1,?2,?3,?4)",
        params![a.space, a.user, action, target],
    )
    .map_err(sql)?;
    Ok(())
}
impl Team {
    fn same_origin(&self, h: &HeaderMap) -> Res<()> {
        if h.get("origin").and_then(|v| v.to_str().ok()) != Some(self.origin.as_str()) {
            return Err(FORBIDDEN);
        }
        Ok(())
    }
    fn cookie_name(&self) -> &'static str {
        if self.testing {
            "ff_team"
        } else {
            "__Host-ff_team"
        }
    }
    fn system<T>(&self, f: impl FnOnce(&Connection) -> Res<T>) -> Res<T> {
        self.transaction(None, f)
    }
    fn lock(&self) -> Res<std::sync::MutexGuard<'_, Connection>> {
        let start = std::time::Instant::now();
        let db = self.db.lock().map_err(|_| INTERNAL)?;
        self.monitor.lock_acquired(start);
        Ok(db)
    }
    fn transaction<T>(&self, space: Option<&str>, f: impl FnOnce(&Connection) -> Res<T>) -> Res<T> {
        let mut db = self.lock()?;
        agents::expire(self, &db)?;
        let before = db.total_changes();
        let start = std::time::Instant::now();
        let result: Res<T> = (|| {
            let tx = db.transaction().map_err(sql)?;
            let v = f(&tx)?;
            tx.commit().map_err(sql)?;
            Ok(v)
        })();
        if result.is_ok() && db.total_changes() != before {
            self.monitor.write(start, false);
            self.changes.notify(space);
        } else if result
            .as_ref()
            .is_err_and(|status| status.is_server_error())
        {
            self.monitor.write(start, true);
        }
        result
    }
    fn tx<T>(&self, a: &Actor, f: impl FnOnce(&Connection) -> Res<T>) -> Res<T> {
        self.authorized_tx(a, None, f)
    }
    fn authorized_tx<T>(
        &self,
        a: &Actor,
        space: Option<&str>,
        f: impl FnOnce(&Connection) -> Res<T>,
    ) -> Res<T> {
        self.transaction(space, |db| {
            if &active_device(db, &a.space, &a.user, &a.session)? != a {
                return Err(INVALID);
            }
            f(db)
        })
    }
    fn read<T>(&self, a: &Actor, f: impl FnOnce(&Connection) -> Res<T>) -> Res<T> {
        let db = self.lock()?;
        agents::expire(self, &db)?;
        if &active_device(&db, &a.space, &a.user, &a.session)? != a {
            return Err(INVALID);
        }
        f(&db)
    }
}
async fn events(State(team): State<Arc<Team>>, a: Actor) -> Res<impl IntoResponse> {
    let mut rx = team.changes.subscribe(&a.space);
    rx.mark_changed();
    let s = futures_util::stream::unfold((team, a, rx), |(team, a, mut rx)| async move {
        loop {
            let changed = tokio::time::timeout(Duration::from_secs(2), rx.changed()).await;
            team.read(&a, |_| Ok(())).ok()?;
            if let Ok(result) = changed {
                result.ok()?;
                let rev = *rx.borrow_and_update();
                let e = Event::default()
                    .id(format!("{}:{rev}", team.generation))
                    .data("refresh");
                return Some((Ok::<_, std::convert::Infallible>(e), (team, a, rx)));
            }
        }
    });
    Ok(Sse::new(s).keep_alive(KeepAlive::default()))
}
async fn private(mut response: Response) -> Response {
    let status = response.status();
    if (status.is_client_error() || status.is_server_error())
        && !response.headers().contains_key("content-type")
    {
        let code = match status {
            BAD => "BAD_REQUEST",
            INVALID => "AUTH_REQUIRED",
            FORBIDDEN => "FORBIDDEN",
            MISSING => "NOT_FOUND",
            CONFLICT => "CONFLICT",
            StatusCode::GONE => "EXPIRED",
            StatusCode::TOO_MANY_REQUESTS => "RATE_LIMITED",
            UNAVAILABLE => "UNAVAILABLE",
            _ => "REQUEST_FAILED",
        };
        response = (status, Json(json!({"error":code}))).into_response();
    }
    let h = response.headers_mut();
    h.insert("cache-control", "private, no-store".parse().unwrap());
    h.insert("referrer-policy", "no-referrer".parse().unwrap());
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
    h.insert("x-request-id", id().parse().unwrap());
    if status == StatusCode::TOO_MANY_REQUESTS {
        h.insert("retry-after", "60".parse().unwrap());
    }
    response
}
async fn capabilities(State(team): State<Arc<Team>>) -> Reply {
    let mut result = json!({"team":true,"origin":team.origin,"channels":env::var_os("FUNFLEET_CHANNELS").is_some(),
        "discussion":model_policy::endpoint().is_some() && !model_policy::models().is_empty(),
        "engines":if model_policy::chat_endpoint().is_some() {vec!["codex","chat"]} else {vec!["codex"]}});
    if let Some(hub) = &team.console {
        result["login"] = json!("casdoor");
        result["bindingRequired"] = json!(oidc::needs_binding(&team, hub)?);
    }
    Ok(Json(result))
}

pub(super) fn database() -> Result<Arc<Store>, Error> {
    let path = "funfleet.team.sqlite";
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err("expected a regular team database".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        if metadata.mode() & 0o077 != 0 || metadata.nlink() != 1 {
            return Err("team database must be private (0600) and unlinked".into());
        }
        // Darwin's flock conflicts with SQLite's POSIX byte-range locks, even
        // for two descriptors in this process. Let SQLite own the lock there.
        #[cfg(not(target_os = "macos"))]
        file.try_lock()
            .map_err(|_| "team database already in use")?;
    }
    let mut db = Connection::open(path)?;
    #[cfg(target_os = "macos")]
    {
        // This Hub uses a single connection. Retain its exclusive lock across
        // commits so neither a second Hub nor offline recovery can enter.
        db.busy_timeout(Duration::ZERO)?;
        let mode: String = db.query_row("PRAGMA locking_mode=EXCLUSIVE", [], |row| row.get(0))?;
        if mode != "exclusive" {
            return Err("exclusive team database lock unavailable".into());
        }
        match db.execute_batch("BEGIN EXCLUSIVE; COMMIT;") {
            Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => {
                return Err("team database already in use".into());
            }
            result => result?,
        }
    }
    db.execute_batch("PRAGMA foreign_keys=ON;PRAGMA temp_store=MEMORY;PRAGMA secure_delete=ON;")?;
    let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if !(0..=4).contains(&version) {
        return Err("unsupported team database version".into());
    }
    let tx = db.transaction()?;
    if version >= 2 && tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM team_assets WHERE scope_since IS NULL OR scope_since NOT BETWEEN 1 AND head)",
        [],
        |row| row.get::<_,bool>(0),
    )? {
        return Err("invalid team Agent history boundary".into());
    }
    if version >= 3 && !tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='team_project_agents')
         AND EXISTS(SELECT 1 FROM pragma_table_info('im_invites') WHERE name='invitation_id')",[],
        |row|row.get::<_,bool>(0),
    )? {
        return Err("incomplete team authorization schema".into());
    }
    if version >= 4 {
        // A missing policy table must never turn restrictions into default access.
        tx.prepare("SELECT project,policy FROM team_model_policies")?;
    }
    tx.execute_batch(include_str!("identity/schema.sql"))?;
    tx.execute_batch(include_str!("team/schema.sql"))?;
    im::init(&tx)?;
    agents::init(&tx)?;
    channels::init(&tx)?;
    tasks::init(&tx)?;
    // Older Hubs cannot enforce project-specific model authorizations.
    tx.execute_batch("PRAGMA user_version=4;")?;
    tx.commit()?;
    Ok(Arc::new(Store {
        db: Mutex::new(db),
        file,
    }))
}
pub(super) fn mount(
    app: Router,
    registry: &Registry,
    port: u16,
    owner: &Arc<Hub>,
    exclusive: bool,
) -> Result<Router, Error> {
    let Some(origin) = env::var_os("FUNFLEET_TEAM_ORIGIN") else {
        if exclusive {
            return Err("Casdoor requires FUNFLEET_TEAM_ORIGIN".into());
        }
        return Ok(app);
    };
    let origin = origin.into_string().map_err(|_| "invalid team origin")?;
    let testing = cfg!(debug_assertions)
        && env::var("FUNFLEET_TEAM_TEST").as_deref() == Ok("1")
        && origin == format!("http://127.0.0.1:{port}");
    let url = reqwest::Url::parse(&origin)?;
    if url.origin().ascii_serialization() != origin || (!testing && url.scheme() != "https") {
        return Err("FUNFLEET_TEAM_ORIGIN must be an exact HTTPS origin".into());
    }
    let oidc = oidc::Config::load(testing, registry)?;
    model_policy::validate_key(registry)?;
    let legacy = legacy::load(registry, &oidc.issuer)?;
    let store = match &owner.account.store {
        Some(store) => store.clone(),
        None => database()?,
    };
    let team = Arc::new(Team {
        store,
        console: exclusive.then(|| owner.clone()),
        monitor: operations::Monitor::new(),
        origin,
        testing,
        oidc,
        legacy,
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(12))
            .build()?,
        changes: refresh::Changes::default(),
        generation: id(),
    });
    let app = if exclusive {
        oidc::protect(app, &team)?
    } else {
        app
    };
    agents::start(team.clone());
    channels::start(team.clone());
    tasks::start(team.clone());
    Ok(app.merge(
        Router::new()
            .route("/api/v2/capabilities", get(capabilities))
            .route("/api/v2/events", get(events))
            .route("/api/v2/audit/health", get(operations::health))
            .merge(oidc::routes())
            .merge(legacy::routes())
            .merge(projects::routes())
            .merge(im::routes())
            .merge(agents::routes())
            .merge(channels::routes())
            .merge(tasks::routes())
            .layer(axum::middleware::map_response(private))
            .with_state(team),
    ))
}
