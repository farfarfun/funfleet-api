use super::*;
use axum::extract::State;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Patch {
    github_pr_awareness: Option<bool>,
    session_summary_in_chat: Option<bool>,
    session_summary_contract: Option<bool>,
    pi_summary_contract: Option<bool>,
    translate_input_by_default: Option<bool>,
    peer_spawn_defaults: Option<Defaults>,
    agent_title_policy: Option<String>,
    follow_up_default: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Defaults {
    #[serde(rename = "permissionMode")]
    permission_mode: Option<String>,
    agent: Option<Agent>,
    #[serde(default)]
    models: HashMap<String, String>,
}

pub(super) fn policy(db: &Connection) -> Result<String, StatusCode> {
    db.query_row("SELECT policy FROM title_settings WHERE id=1", [], |r| {
        r.get(0)
    })
    .map_err(|_| INTERNAL)
}

pub(super) fn follow_up(db: &Connection) -> Result<String, StatusCode> {
    db.query_row("SELECT mode FROM follow_up WHERE id=1", [], |r| r.get(0))
        .map_err(|_| INTERNAL)
}
pub(super) fn show_summary(db: &Connection) -> Result<bool, StatusCode> {
    db.query_row("SELECT enabled FROM chat_summary WHERE id=1", [], |r| {
        r.get(0)
    })
    .map_err(|_| INTERNAL)
}
pub(super) fn contract(db: &Connection, id: i64) -> Result<bool, StatusCode> {
    db.query_row(
        "SELECT enabled FROM summary_contract WHERE id=?1",
        [id],
        |r| r.get(0),
    )
    .map_err(|_| INTERNAL)
}
fn saved_defaults(db: &Connection) -> Result<Value, StatusCode> {
    let raw: String = db
        .query_row("SELECT defaults FROM hub_settings WHERE id=1", [], |r| {
            r.get(0)
        })
        .map_err(|_| INTERNAL)?;
    serde_json::from_str(&raw).map_err(|_| INTERNAL)
}

pub(super) fn spawn_defaults(db: &Connection) -> Result<Value, StatusCode> {
    let mut defaults = saved_defaults(db)?;
    if codex_only() {
        defaults["agent"] = json!("codex");
        defaults["permissionMode"] = json!("default");
        defaults["models"]
            .as_object_mut()
            .ok_or(INTERNAL)?
            .retain(|agent, _| agent == "codex");
    }
    Ok(defaults)
}

fn settings(db: &Connection, owner: bool) -> Result<Value, StatusCode> {
    let defaults = spawn_defaults(db)?;
    let multi = !codex_only();
    Ok(
        json!({"githubPrAwareness":refs::enabled(db)?,"sessionSummaryContract":multi.then(||contract(db,1)).transpose()?,"piSummaryContract":multi.then(||contract(db,2)).transpose()?,"sessionSummaryInChat":show_summary(db)?,
        "autoBridgeTransientModelErrors":false,"translateInputByDefault":translation::default_enabled(db)?,"translationAvailable":translation::available(),
        "followUpDefault":follow_up(db)?,"agentTitlePolicy":policy(db)?,
        "peerSpawnDefaults":defaults,"canEdit":owner}),
    )
}

pub(super) async fn get(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    h: HeaderMap,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    hub.authorize(&h)?;
    let owner = registry.values().find(|item| item.owner).ok_or(INTERNAL)?;
    let db = owner.lock()?;
    Ok((
        [("cache-control", "no-store")],
        Json(settings(&db, hub.owner)?),
    ))
}

// Existing and explicitly requested locks are 1. Only 2 is owned by name_once.
pub(super) fn clear_auto_locks(db: &Connection) -> rusqlite::Result<usize> {
    db.execute(
        "UPDATE sessions SET title_locked=0 WHERE title_locked=2",
        [],
    )
}

pub(super) async fn put(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    h: HeaderMap,
    Json(patch): Json<Patch>,
) -> Reply {
    hub.authorize(&h)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    if codex_only()
        && (patch.session_summary_contract.is_some()
            || patch.pi_summary_contract.is_some()
            || patch.peer_spawn_defaults.as_ref().is_some_and(|d| {
                d.agent.is_some_and(|a| a != Agent::Codex)
                    || d.permission_mode.as_deref().is_some_and(|m| m != "default")
                    || d.models.keys().any(|a| a != "codex")
            }))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if patch.translate_input_by_default == Some(true) && !translation::available() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if patch
        .agent_title_policy
        .as_deref()
        .is_some_and(|p| !matches!(p, "allow_rename" | "name_once"))
        || patch
            .follow_up_default
            .as_deref()
            .is_some_and(|m| !matches!(m, "queue" | "steer"))
        || (patch.agent_title_policy.is_none()
            && patch.follow_up_default.is_none()
            && patch.github_pr_awareness.is_none()
            && patch.session_summary_in_chat.is_none()
            && patch.session_summary_contract.is_none()
            && patch.pi_summary_contract.is_none()
            && patch.translate_input_by_default.is_none()
            && patch.peer_spawn_defaults.as_ref().is_none_or(|d| {
                d.agent.is_none() && d.permission_mode.is_none() && d.models.is_empty()
            }))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    if let Some(policy) = &patch.agent_title_policy {
        tx.execute("UPDATE title_settings SET policy=?1 WHERE id=1", [policy])
            .map_err(|_| INTERNAL)?;
    }
    if let Some(mode) = patch.follow_up_default {
        tx.execute("UPDATE follow_up SET mode=?1 WHERE id=1", [mode])
            .map_err(|_| INTERNAL)?;
    }
    if let Some(enabled) = patch.github_pr_awareness {
        tx.execute("UPDATE pr_awareness SET enabled=?1 WHERE id=1", [enabled])
            .map_err(|_| INTERNAL)?;
    }
    if let Some(enabled) = patch.session_summary_in_chat {
        tx.execute("UPDATE chat_summary SET enabled=?1 WHERE id=1", [enabled])
            .map_err(|_| INTERNAL)?;
    }
    for (id, setting) in [
        (1, patch.session_summary_contract),
        (2, patch.pi_summary_contract),
    ] {
        if let Some(enabled) = setting {
            tx.execute(
                "UPDATE summary_contract SET enabled=?1 WHERE id=?2",
                params![enabled, id],
            )
            .map_err(|_| INTERNAL)?;
        }
    }
    if let Some(enabled) = patch.translate_input_by_default {
        tx.execute(
            "UPDATE translation_default SET enabled=?1 WHERE id=1",
            [enabled],
        )
        .map_err(|_| INTERNAL)?;
    }
    if let Some(patch) = patch.peer_spawn_defaults {
        // A temporary Codex-only policy must not overwrite other agents' saved defaults.
        let mut defaults = saved_defaults(&tx)?;
        if !codex_only()
            && let Some(agent) = patch.agent
        {
            defaults["agent"] = json!(agent);
        }
        if !codex_only()
            && let Some(mode) = patch.permission_mode
        {
            if !matches!(mode.as_str(), "plan" | "default") {
                return Err(StatusCode::BAD_REQUEST);
            }
            defaults["permissionMode"] = json!(mode);
        }
        if defaults["permissionMode"] == "plan"
            && !matches!(defaults["agent"].as_str(), Some("claude" | "opencode"))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        for (key, model) in patch.models {
            let agent =
                serde_json::from_value::<Agent>(json!(key)).map_err(|_| StatusCode::BAD_REQUEST)?;
            let model = model.trim();
            if model.is_empty() {
                defaults["models"]
                    .as_object_mut()
                    .ok_or(INTERNAL)?
                    .remove(&key);
            } else if valid_agent_model(agent, model) {
                defaults["models"][key] = json!(model);
            } else {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        tx.execute(
            "UPDATE hub_settings SET defaults=?1 WHERE id=1",
            [defaults.to_string()],
        )
        .map_err(|_| INTERNAL)?;
    }
    let result = settings(&tx, true)?;
    let unlock = patch.agent_title_policy.as_deref() == Some("allow_rename");
    if unlock {
        clear_auto_locks(&tx).map_err(|_| INTERNAL)?;
    }
    tx.commit().map_err(|_| INTERNAL)?;
    if unlock {
        hub.notify();
        for (key, other) in registry.iter() {
            if !other.owner && key == &other.token {
                let other_db = other.lock()?;
                if clear_auto_locks(&other_db).map_err(|_| INTERNAL)? > 0 {
                    other.notify();
                }
            }
        }
    }
    Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Mode {
    mode: String,
}

pub(super) async fn set_mode(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    route: axum::extract::MatchedPath,
    Json(input): Json<Mode>,
) -> Reply {
    hub.authorize(&h)?;
    let mut guard = hub.lock()?;
    let db = guard.transaction().map_err(|_| INTERNAL)?;
    apply_mode(&db, &id, route.as_str(), &input.mode)?;
    db.commit().map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(json!({"ok":true})))
}

pub(super) fn apply_mode(
    db: &Connection,
    id: &str,
    route: &str,
    mode: &str,
) -> Result<(), StatusCode> {
    let (agent,busy):(String,bool)=db.query_row("SELECT agent,EXISTS(SELECT 1 FROM sessions WHERE thread=?1 AND state='running') FROM sessions WHERE id=?1 AND id=thread AND archived=0",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::NOT_FOUND)?;
    let codex = route.ends_with("/collaboration-mode");
    let mode = match (route.rsplit('/').next(), agent.as_str(), mode) {
        (Some("copilot-agent-mode"), "copilot", "fleet" | "interactive") => "interactive",
        (Some("copilot-agent-mode"), "copilot", "plan") => "plan",
        (Some("collaboration-mode"), "codex", "plan" | "default")
        | (Some("permission-mode"), "opencode" | "claude", "plan" | "default") => mode,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    control::check(db, id, None)?;
    if busy || !db.query_row("SELECT EXISTS(SELECT 1 FROM machines m JOIN sessions s ON s.machine=m.name WHERE s.id=?1 AND m.seen>=unixepoch()-15
        AND CASE WHEN ?2 THEN m.codex_plan AND s.native IS NOT NULL AND NOT EXISTS(SELECT 1 FROM desktop_views WHERE thread=?1)
          AND NOT EXISTS(SELECT 1 FROM sessions WHERE thread=?1 AND state='queued')
        WHEN s.agent='copilot' THEN m.copilot_modes AND s.native IS NOT NULL AND NOT EXISTS(SELECT 1 FROM sessions WHERE thread=?1 AND state='queued')
        WHEN s.agent='claude' THEN m.claude_modes AND NOT EXISTS(SELECT 1 FROM sessions WHERE thread=?1 AND state='queued')
        ELSE m.opencode_modes END)",params![id,codex],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)? {
        return Err(StatusCode::CONFLICT);
    }
    if codex {
        if mode == "plan" {
            db.execute("INSERT OR IGNORE INTO codex_plans VALUES(?1)", [id])
                .map_err(|_| INTERNAL)?;
        } else {
            db.execute("DELETE FROM codex_plans WHERE thread=?1", [id])
                .map_err(|_| INTERNAL)?;
        }
    } else {
        db.execute("INSERT INTO opencode_modes VALUES(?1,?2) ON CONFLICT(thread) DO UPDATE SET mode=excluded.mode",params![id,mode]).map_err(|_|INTERNAL)?;
    }
    db.execute(
        "INSERT INTO broadcast(kind,target) VALUES('session-updated',?1)",
        [id],
    )
    .map_err(|_| INTERNAL)?;
    Ok(())
}

pub(super) async fn set_model(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    route: axum::extract::MatchedPath,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let bad = StatusCode::BAD_REQUEST;
    let field = match route.as_str().rsplit('/').next() {
        Some("service-tier") => "serviceTier",
        Some("model") => "model",
        Some("model-reasoning-effort") => "modelReasoningEffort",
        Some("effort") => "effort",
        _ => return Err(bad),
    };
    let patch = body.as_object().ok_or(bad)?;
    if !patch.contains_key(field)
        || patch
            .keys()
            .any(|k| k != field && !(field == "model" && k == "effort"))
    {
        return Err(bad);
    }
    let mut guard = hub.lock()?;
    let db = guard.transaction().map_err(|_| INTERNAL)?;
    let (agent, mut model, mut effort, idle, machine): (
        String,
        Option<String>,
        Option<String>,
        bool,
        String,
    ) = db
        .query_row(
            "SELECT s.agent,c.model,c.effort,s.native IS NOT NULL
           AND NOT EXISTS(SELECT 1 FROM sessions WHERE thread=?1 AND state IN ('running','queued'))
           AND NOT EXISTS(SELECT 1 FROM desktop_views WHERE thread=?1),s.machine
         FROM sessions s LEFT JOIN session_config c ON c.thread=s.id
         WHERE s.id=?1 AND s.id=s.thread AND s.archived=0",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?
        .ok_or(StatusCode::NOT_FOUND)?;
    if !idle {
        return Err(StatusCode::CONFLICT);
    }
    control::check(&db, &id, None)?;
    let kind = serde_json::from_value::<Agent>(json!(agent)).map_err(|_| bad)?;
    let reasoning_field = matches!(kind, Agent::Codex | Agent::Opencode | Agent::Dsh);
    if kind == Agent::Cursor
        || field == "effort" && reasoning_field
        || field == "modelReasoningEffort" && !reasoning_field
        || field == "model"
            && patch.contains_key("effort")
            && !matches!(kind, Agent::Claude | Agent::Antigravity)
    {
        return Err(bad);
    }
    if field == "serviceTier" {
        let tier = body[field]
            .as_str()
            .filter(|t| agent == "codex" && matches!(*t, "fast" | "standard"))
            .ok_or(bad)?;
        if !db.query_row("SELECT EXISTS(SELECT 1 FROM machines m JOIN sessions s ON s.machine=m.name WHERE s.id=?1 AND m.codex_tiers AND m.seen>=unixepoch()-15)",[&id],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)? {return Err(StatusCode::CONFLICT);}
        db.execute(
            "INSERT OR REPLACE INTO codex_tiers VALUES(?1,?2)",
            params![id, tier],
        )
        .map_err(|_| INTERNAL)?;
    } else {
        for (key, value) in patch {
            let setting = if value.is_null() {
                None
            } else {
                let qualified;
                let s = if agent == "pi" && key == "model" && value.is_object() {
                    let provider = value["provider"].as_str().ok_or(bad)?.trim();
                    let id = value["modelId"].as_str().ok_or(bad)?.trim();
                    if provider.contains('/') || value.as_object().unwrap().len() != 2 {
                        return Err(bad);
                    }
                    qualified = format!("{provider}/{id}");
                    qualified.as_str()
                } else {
                    value.as_str().ok_or(bad)?.trim()
                };
                if key == "model" {
                    if !valid_agent_model(kind, s) {
                        return Err(bad);
                    }
                } else if !matches!(kind, Agent::Claude | Agent::Pi)
                    && !matches!(s, "low" | "medium" | "high")
                    && !(agent == "codex" && s == "xhigh")
                {
                    return Err(bad);
                }
                Some(s.to_owned())
            };
            if key == "model" {
                model = setting;
            } else {
                effort = setting;
            }
        }
        if agent == "pi"
            && let Some(level) = effort.as_deref()
        {
            check_pi_effort(&db, &machine, model.as_deref(), level)?;
        }
        if agent == "claude"
            && let Some(level) = effort.as_deref()
        {
            check_claude_effort(&db, &machine, model.as_deref(), level)?;
        }
        db.execute(
            "INSERT OR REPLACE INTO session_config VALUES(?1,?2,?3)",
            params![id, model, effort],
        )
        .map_err(|_| INTERNAL)?;
    }
    db.execute(
        "INSERT INTO broadcast(kind,target) VALUES('session-updated',?1)",
        [id],
    )
    .map_err(|_| INTERNAL)?;
    db.commit().map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(json!({"ok":true})))
}

pub(super) async fn effort_options(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    uri: axum::http::Uri,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let (agent, active, model, options): (String, bool, Option<String>, Option<String>) = db
        .query_row(
            "SELECT r.agent,s.id IS NOT NULL,s.model,o.body FROM sessions r
        LEFT JOIN sessions s ON s.thread=r.id AND s.state='running'
        LEFT JOIN live_efforts o ON o.task=s.id
        WHERE r.id=?1 AND r.thread=r.id",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?
        .ok_or(StatusCode::NOT_FOUND)?;
    if !active {
        return Ok((
            StatusCode::CONFLICT,
            Json(json!({"error":"Session is inactive","code":"session_inactive"})),
        ));
    }
    if !uri
        .path()
        .ends_with(&format!("/{agent}-reasoning-effort-options"))
    {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(json!({"success":false,"error":"Agent does not match session"})),
        ));
    }
    let Some(options) = options else {
        return Ok((
            StatusCode::OK,
            Json(json!({"success":false,"error":"Agent has not advertised effort options"})),
        ));
    };
    let options: acp::EffortOptions = serde_json::from_str(&options).map_err(|_| INTERNAL)?;
    let mut data = json!({"success":true,"currentValue":options.current,"options":options.values.iter().map(|v|json!({"value":v})).collect::<Vec<_>>()});
    if agent == "opencode" {
        data["currentModelId"] = json!(options.model);
        data["targetModelId"] = json!(model.or(options.model));
    }
    Ok((StatusCode::OK, Json(data)))
}
