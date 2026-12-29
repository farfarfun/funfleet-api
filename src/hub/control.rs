use super::*;

pub(super) fn lease(h: &HeaderMap) -> Result<Option<&str>, StatusCode> {
    h.get("x-funfleet-control")
        .map(|v| v.to_str().map_err(|_| StatusCode::BAD_REQUEST))
        .transpose()
}

pub(super) fn check(db: &Connection, id: &str, presented: Option<&str>) -> Result<(), StatusCode> {
    let current: Option<String> = db
        .query_row(
            "SELECT ticket FROM terminal_control WHERE thread=?1 AND expires>unixepoch()",
            [id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| INTERNAL)?;
    if current.as_deref() != presented {
        return Err(StatusCode::CONFLICT);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CodexResume {
    native: Option<String>,
    #[serde(default)]
    last: bool,
    #[serde(default)]
    all: bool,
}

pub(super) async fn codex_resume(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Query(q): Query<CodexResume>,
) -> Reply {
    hub.authorize(&h)?;
    let runner = machine(&hub, &h)?;
    if q.last == q.native.is_some()
        || q.all && !q.last
        || q.native
            .as_deref()
            .is_some_and(|id| !history::local_id(Agent::Codex, id))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    let mut rows = query(&db, "SELECT json_object('sessionId',r.id,
        'busy',EXISTS(SELECT 1 FROM sessions WHERE thread=r.id AND state IN ('queued','running')) OR
          EXISTS(SELECT 1 FROM terminal_control WHERE thread=r.id AND expires>unixepoch()),
        'available',EXISTS(SELECT 1 FROM machines m WHERE m.name=r.machine AND m.seen>=unixepoch()-15
          AND r.workspace IN (SELECT value FROM json_each(m.workspaces)) AND 'codex' IN (SELECT value FROM json_each(m.agents))))
        FROM sessions r LEFT JOIN codex_continuations c ON c.thread=r.id
        WHERE r.id=r.thread AND r.archived=0 AND r.machine=?1 AND r.agent='codex' AND r.native IS NOT NULL
          AND NOT EXISTS(SELECT 1 FROM desktop_views WHERE thread=r.id)
          AND iif(?2 IS NULL, ?3 OR r.workspace='default', r.native=?2 OR c.native=?2)
        ORDER BY (SELECT max(rowid) FROM sessions WHERE thread=r.id) DESC LIMIT ?4",
        params![runner,q.native,q.all,if q.last {1} else {2}])?;
    if rows.len() > 1 {
        return Err(StatusCode::CONFLICT);
    }
    let row = rows.pop().ok_or(StatusCode::NOT_FOUND)?;
    if row["busy"] != 0 || row["available"] != 1 {
        return Err(StatusCode::CONFLICT);
    }
    Ok(Json(json!({"sessionId":row["sessionId"]})))
}

pub(super) async fn claim(Tenant(hub): Tenant, h: HeaderMap, Path(thread): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let runner = machine(&hub, &h)?;
    let db = hub.lock()?;
    let existing = lease(&h)?;
    check(&db, &thread, existing)?;
    let id = existing
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    if db.execute("INSERT OR REPLACE INTO terminal_control(thread,ticket,expires)
       SELECT id,?1,unixepoch()+30 FROM sessions WHERE thread=id AND id=?2 AND archived=0 AND machine=?3
       AND NOT EXISTS(SELECT 1 FROM desktop_views WHERE thread=?2)
       AND (native IS NOT NULL OR state='running' OR (agent='codex' AND state='waiting'))",
        params![id,thread,runner]).map_err(|_|INTERNAL)?==0{return Err(StatusCode::CONFLICT);}
    if existing.is_none() {
        let mut frames = hub.screens.lock().map_err(|_| INTERNAL)?;
        frames.retain(|key, frame| key.id != thread || frame.challenge.is_none());
        hub.notify();
    }
    Ok(Json(json!({"control":id})))
}

pub(super) async fn release(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(thread): Path<String>,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    if let Some(ticket) = lease(&h)? {
        check(&db, &thread, Some(ticket))?;
    }
    if db
        .execute("DELETE FROM terminal_control WHERE thread=?1", [thread])
        .map_err(|_| INTERNAL)?
        == 0
    {
        return Err(StatusCode::CONFLICT);
    }
    hub.notify();
    Ok(Json(json!({"ok":true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Frame {
    share: String,
    #[serde(default)]
    interactive: bool,
    text: Option<String>,
    runs: Option<Vec<screen::Run>>,
}

#[derive(Deserialize, Hash, PartialEq, Eq)]
pub(super) struct ScreenKey {
    pub(super) id: String,
    #[serde(default = "first_slot")]
    slot: u8,
}

fn first_slot() -> u8 {
    1
}

impl ScreenKey {
    fn thread(&self) -> Result<&str, StatusCode> {
        if !(1..=4).contains(&self.slot) {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(&self.id)
    }
}

pub(super) async fn publish(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(key): Path<ScreenKey>,
    Json(frame): Json<Frame>,
) -> Reply {
    let wait = frame.interactive
        && frame.text.is_some()
        && h.get("x-funfleet-wait-input").is_some_and(|v| v == "1");
    if !wait {
        return publish_frame(&hub, h, key, frame, None);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let mut reply = publish_frame(&hub, h, key, frame, Some(sender))?;
    if reply.0.get("input").is_none()
        && let Ok(Ok(input)) =
            tokio::time::timeout(std::time::Duration::from_millis(900), receiver).await
    {
        reply.0["input"] = json!(input);
    }
    Ok(reply)
}

fn publish_frame(
    hub: &Hub,
    h: HeaderMap,
    key: ScreenKey,
    frame: Frame,
    waiter: Option<tokio::sync::oneshot::Sender<screen::Input>>,
) -> Reply {
    hub.authorize(&h)?;
    let thread = key.thread()?;
    let runner = machine(hub, &h)?;
    if uuid::Uuid::parse_str(&frame.share).is_err()
        || frame.runs.as_ref().is_some_and(|runs| {
            runs.len() > 1024
                || runs.iter().any(|r| !r.valid())
                || !frame
                    .text
                    .as_ref()
                    .is_some_and(|text| runs.iter().flat_map(|r| r.text.bytes()).eq(text.bytes()))
        })
        || frame.text.as_ref().is_some_and(|s| s.len() > 65536)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    let allowed:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id AND machine=?2 AND archived=0)",params![thread,runner],|r|r.get(0)).map_err(|_|INTERNAL)?;
    if !allowed {
        return Err(StatusCode::FORBIDDEN);
    }
    if frame.interactive && frame.text.is_some() {
        check(&db, thread, None)?;
    }
    let size = if let Some(raw) = h.get("x-funfleet-size") {
        let (cols, rows) = raw
            .to_str()
            .ok()
            .and_then(|s| s.split_once('x'))
            .ok_or(StatusCode::BAD_REQUEST)?;
        let dimension = |v: &str| {
            v.parse::<u16>()
                .ok()
                .filter(|n| (1..=10000).contains(n))
                .ok_or(StatusCode::BAD_REQUEST)
        };
        Some([dimension(cols)?, dimension(rows)?])
    } else {
        None
    };
    let mut frames = hub.screens.lock().map_err(|_| INTERNAL)?;
    frames.retain(|_, s| s.updated.elapsed().as_secs() < 6);
    if frames.get(&key).is_some_and(|s| s.share != frame.share) {
        return Err(StatusCode::CONFLICT);
    }
    let mut reply = json!({"ok":true});
    if let Some(text) = frame.text {
        if frames.len() >= 32 && !frames.contains_key(&key) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let mut challenge = None;
        if frame.interactive {
            challenge = frames.get_mut(&key).and_then(|previous| {
                if let Some(input) = previous.pending.take() {
                    reply["input"] = json!(input);
                    None
                } else {
                    previous.challenge.take()
                }
            });
            challenge.get_or_insert_with(|| uuid::Uuid::new_v4().to_string());
        }
        frames.insert(
            key,
            Screen {
                challenge,
                pending: None,
                waiter,
                share: frame.share,
                runs: frame.runs,
                text,
                size,
                updated: std::time::Instant::now(),
            },
        );
    } else {
        frames.remove(&key);
    }
    Ok(Json(reply))
}

pub(super) struct Screen {
    challenge: Option<String>,
    pending: Option<screen::Input>,
    waiter: Option<tokio::sync::oneshot::Sender<screen::Input>>,
    share: String,
    text: String,
    runs: Option<Vec<screen::Run>>,
    size: Option<[u16; 2]>,
    updated: std::time::Instant,
}

pub(super) async fn view(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(key): Path<ScreenKey>,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    hub.authorize(&h)?;
    let thread = key.thread()?;
    let db = hub.lock()?;
    let active: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id AND archived=0)",
            [thread],
            |r| r.get(0),
        )
        .map_err(|_| INTERNAL)?;
    if !active {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut frames = hub.screens.lock().map_err(|_| INTERNAL)?;
    frames.retain(|_, s| s.updated.elapsed().as_secs() < 6);
    let screen = frames.get(&key).ok_or(StatusCode::NOT_FOUND)?;
    let mut body = json!({"text":screen.text,"readOnly":screen.challenge.is_none()});
    if let Some(challenge) = &screen.challenge {
        body["challenge"] = json!(challenge);
    }
    if let Some(runs) = &screen.runs {
        body["runs"] = json!(runs);
    }
    if let Some([cols, rows]) = screen.size {
        body["cols"] = json!(cols);
        body["rows"] = json!(rows);
    }
    Ok(([("cache-control", "no-store")], Json(body)))
}

pub(super) fn machine<'a>(hub: &'a Hub, h: &HeaderMap) -> Result<&'a String, StatusCode> {
    h.get("x-funfleet-runner")
        .and_then(|v| v.to_str().ok())
        .and_then(|t| hub.runners.get(t))
        .ok_or(StatusCode::FORBIDDEN)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InputRequest {
    code: String,
    challenge: String,
    input: screen::Input,
}

pub(super) async fn input(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(key): Path<ScreenKey>,
    Json(req): Json<InputRequest>,
) -> Reply {
    hub.authorize(&h)?;
    let thread = key.thread()?;
    if !req.input.valid() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    control::check(&db, thread, None)?;
    if !db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id AND archived=0)",
            [thread],
            |r| r.get::<_, bool>(0),
        )
        .map_err(|_| INTERNAL)?
    {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut frames = hub.screens.lock().map_err(|_| INTERNAL)?;
    let frame = frames
        .get_mut(&key)
        .filter(|f| f.updated.elapsed().as_secs() < 6)
        .ok_or(StatusCode::NOT_FOUND)?;
    if frame.challenge.is_none() || req.code != frame.share {
        return Err(StatusCode::FORBIDDEN);
    }
    if frame.challenge.as_ref() != Some(&req.challenge) || frame.pending.is_some() {
        return Err(StatusCode::CONFLICT);
    }
    // Deliver under the same locks as the lease and challenge checks.
    if let Some(sender) = frame.waiter.take() {
        match sender.send(req.input) {
            Ok(()) => frame.challenge = Some(uuid::Uuid::new_v4().to_string()),
            Err(input) => frame.pending = Some(input),
        }
    } else {
        frame.pending = Some(req.input);
    }
    Ok(Json(json!({"queued":true})))
}
