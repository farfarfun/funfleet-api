mod activity;
mod identity;
use identity as auth;
mod branch;
mod cloudflare;
mod control;
mod devices;
mod github;
mod graph;
mod groups;
mod import;
mod jobs;
mod machine;
mod messages;
mod passkeys;
mod peer;
mod quotas;
mod read;
mod receipts;
mod refs;
pub use refs::github_pr;
mod scratch;
mod settings;
mod steer;
mod sync;
mod team;
mod telegram;
mod title;
mod translation;
mod uploads;
mod voice;
mod web_push;
pub(crate) mod writes;
use super::*;
use axum::{
    Json, Router,
    extract::{FromRequestParts, Path, Query},
    http::{HeaderMap, StatusCode},
    response::sse::{Event, KeepAlive, Sse},
    routing::{get, post},
};
use futures_util::StreamExt;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    env,
    sync::{Arc, Mutex},
};
use tower_http::services::ServeDir;

struct Inspection {
    dispatched: bool,
    job: project::Request,
    reply: tokio::sync::oneshot::Sender<project::ResultData>,
}

struct Hub {
    account: identity::Account,
    read_scope: String,
    namespace: String,
    signer: ring::hmac::Key,
    owner: bool,
    inspections: Mutex<HashMap<String, Inspection>>,
    screens: Mutex<HashMap<control::ScreenKey, control::Screen>>,
    subscriptions: Mutex<HashMap<String, bool>>,
    db: Mutex<Connection>,
    generation: uuid::Uuid,
    changes: tokio::sync::watch::Sender<u64>,
    token: String,
    runners: HashMap<String, String>,
}
type Registry = Arc<HashMap<String, Arc<Hub>>>;
struct Tenant(Arc<Hub>);
impl FromRequestParts<Registry> for Tenant {
    type Rejection = StatusCode;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &Registry,
    ) -> Result<Self, StatusCode> {
        let token = credential(&parts.headers)?;
        state
            .get(token)
            .or_else(|| auth::resolve(state, token))
            .cloned()
            .map(Tenant)
            .ok_or(StatusCode::UNAUTHORIZED)
    }
}
type Reply = Result<Json<Value>, StatusCode>;
const INTERNAL: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;

fn credential(headers: &HeaderMap) -> Result<&str, StatusCode> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cursor {
    last_event_id: Option<String>,
}

async fn events(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Query(query): Query<Cursor>,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    let expiry = auth::stream_expiry(&hub, &h)?;
    let generation = hub.generation;
    let mut rx = hub.changes.subscribe();
    let current = *rx.borrow_and_update();
    let cursor = h
        .get("last-event-id")
        .and_then(|x| x.to_str().ok())
        .or(query.last_event_id.as_deref())
        .and_then(|id| id.split_once(':'))
        .filter(|(prefix, _)| uuid::Uuid::parse_str(prefix).ok() == Some(generation))
        .and_then(|(_, n)| n.parse::<u64>().ok())
        .filter(|n| *n <= current);
    // Every event invalidates the same snapshot, so only revision numbers are needed for replay.
    let stream = futures_util::stream::unfold((rx, cursor), move |(mut rx, previous)| async move {
        let mut current = *rx.borrow_and_update();
        if previous == Some(current) {
            rx.changed().await.ok()?;
            current = *rx.borrow_and_update();
        }
        let revision = match previous {
            Some(n) if n < current && current - n <= 256 => n + 1,
            _ => current,
        };
        let event = Event::default()
            .id(format!("{generation}:{revision}"))
            .data("refresh");
        Some((
            Ok::<_, std::convert::Infallible>(event),
            (rx, Some(revision)),
        ))
    });
    Ok(Sse::new(stream.take_until(expiry)).keep_alive(KeepAlive::default()))
}

impl Hub {
    fn notify(&self) {
        self.changes.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn authorize(&self, h: &HeaderMap) -> Result<(), StatusCode> {
        let token = credential(h)?;
        if self.account.enabled && (token == self.token || auth::verify(self, token)) {
            Ok(())
        } else {
            Err(StatusCode::UNAUTHORIZED)
        }
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StatusCode> {
        let db = self.db.lock().map_err(|_| INTERNAL)?;
        db.execute("UPDATE sessions SET state='interrupted' WHERE (state='running' AND started<unixepoch()-330) OR (state='queued' AND max(created,coalesce(scheduled,0))<unixepoch()-600)",[]).map_err(|_|INTERNAL)?;
        db.execute("UPDATE sessions SET state='interrupted' WHERE state='queued' AND thread!=id AND thread IN
        (SELECT id FROM sessions WHERE id=thread AND native IS NULL AND state NOT IN ('queued','running','waiting'))",[]).map_err(|_|INTERNAL)?;
        db.execute("DELETE FROM approvals WHERE task NOT IN(SELECT id FROM sessions WHERE state='running')",[]).map_err(|_|INTERNAL)?;
        Ok(db)
    }
}
fn query(
    db: &Connection,
    sql: &str,
    args: impl rusqlite::Params,
) -> Result<Vec<Value>, StatusCode> {
    let mut stmt = db.prepare(sql).map_err(|_| INTERNAL)?;
    stmt.query_map(args, |r| r.get::<_, String>(0))
        .map_err(|_| INTERNAL)?
        .map(|s| serde_json::from_str(&s.map_err(|_| INTERNAL)?).map_err(|_| INTERNAL))
        .collect()
}
#[derive(Deserialize, Default)]
struct Filter {
    q: Option<String>,
    compact: Option<bool>,
    progress: Option<String>,
    notes: Option<bool>,
    thread: Option<String>,
    offset: Option<u32>,
    limit: Option<u32>,
    unread: Option<bool>,
    active: Option<bool>,
    exact: Option<String>,
    next_after: Option<String>,
    before: Option<i64>,
    archived: Option<bool>,
}

// Rank all visible sessions before pagination. Unread follows the sidebar order,
// while the fallback ring uses the ten most recent threads regardless of pins.
fn next_session(
    db: &Connection,
    current: &str,
    archived: bool,
    progress: i32,
) -> Result<Option<String>, StatusCode> {
    db.query_row("WITH latest AS (SELECT thread,max(rowid) AS last,max(state IN ('running','queued')) AS active FROM sessions GROUP BY thread),
        ordered AS (
          SELECT r.id,(r.manual OR r.head>r.read_rev) unread,
            row_number() OVER (ORDER BY (r.pinned=2) DESC,(r.archived=0 AND ?3>0 AND ((?3=2 AND latest.active) OR EXISTS(
                SELECT 1 FROM session_jobs WHERE thread=r.id AND body->>'status'='running'))) DESC,
                r.pinned DESC,latest.last DESC) position,
            row_number() OVER (ORDER BY latest.last DESC) recent
          FROM latest JOIN sessions r ON r.id=latest.thread WHERE r.archived=?2
        ), cursor AS (SELECT coalesce(max(position),0) pos,coalesce(max(recent),0) age FROM ordered WHERE id=?1)
        SELECT id FROM ordered,cursor WHERE id!=?1 AND (unread OR recent<=10)
        ORDER BY unread DESC, CASE WHEN unread THEN position<=pos ELSE recent<=age END,
            CASE WHEN unread THEN position ELSE recent END LIMIT 1",
        params![current,archived,progress],|r|r.get(0)).optional().map_err(|_|INTERNAL)
}

async fn snapshot(
    Tenant(hub): Tenant,
    axum::extract::State(registry): axum::extract::State<Registry>,
    h: HeaderMap,
    Query(mut f): Query<Filter>,
) -> Reply {
    hub.authorize(&h)?;
    let available = translation::available();
    let (show_summary, translate_default) = if f.thread.is_some() || available {
        let owner = registry.values().find(|item| item.owner).ok_or(INTERNAL)?;
        let db = owner.db.lock().map_err(|_| INTERNAL)?;
        (
            settings::show_summary(&db)?,
            available && translation::default_enabled(&db)?,
        )
    } else {
        (false, false)
    };
    let db = hub.lock()?;
    let limit = f.limit.unwrap_or(40);
    if !(1..=100).contains(&limit) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let progress = match f.progress.as_deref() {
        None | Some("off") => 0,
        Some("jobs") => 1,
        Some("all") => 2,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    if let Some(current) = f.next_after.as_deref() {
        if f.exact.is_some()
            || f.offset.is_some()
            || f.q.is_some()
            || f.unread.is_some()
            || f.active.is_some()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        f.exact = Some(
            next_session(&db, current, f.archived.unwrap_or(false), progress)?.unwrap_or_default(),
        );
    }
    let (desktop,worktree): (bool,Option<String>) = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM desktop_views WHERE thread=?1), (SELECT worktree FROM sessions WHERE id=thread AND id=?1)",
            [&f.thread],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| INTERNAL)?;
    let controlled: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM terminal_control WHERE thread=?1 AND expires>unixepoch())",
            [&f.thread],
            |r| r.get(0),
        )
        .map_err(|_| INTERNAL)?;
    let mut machines = query(
        &db,
        "SELECT json_object('name',name,'writeIsolation',write_isolation,'displayName',(SELECT label FROM machine_labels WHERE machine=machines.name),'worktrees',worktrees,'codexPlan',json(iif(codex_plan,'true','false')),'codexModels',json(codex_models),'codexCatalog',json(catalog),'opencodeModels',opencode_models,'antigravityModels',agy_models,'dshModels',dsh_models,'kimiModels',kimi_models,'kimiQuota',kimi_quota,'copilotModels',copilot_models,'grokModels',grok_models,'supervisedRestart',json(iif(supervised_instance IS NULL,'false','true')),'workspaces',json(workspaces),'project',project,'agents',json(agents),'online',seen>=unixepoch()-15) FROM machines ORDER BY name",
        [],
    )?;
    for machine in &mut machines {
        let agents: Vec<Agent> =
            serde_json::from_value(machine["agents"].clone()).map_err(|_| INTERNAL)?;
        machine["toolApprovalAgents"] = json!(
            agents
                .into_iter()
                .filter(|agent| agent.acp().is_some())
                .collect::<Vec<_>>()
        );
    }
    let mut sessions = query(&db,
        "WITH latest AS (SELECT thread,max(rowid) AS last,
        max(state IN ('running','queued')) AS active FROM sessions GROUP BY thread)
        SELECT json_object('id',s.id,'thread',r.id,'worktree',r.worktree,'attachedJob',json((SELECT json_set(body,'$.stale',unixepoch()*1000-(body->>'heartbeatAt')>900000) FROM session_jobs WHERE thread=r.id AND body->>'status'='running' ORDER BY body->>'heartbeatAt' DESC LIMIT 1)),'metadata',json_object('externalRefs',json(coalesce((SELECT body FROM external_refs WHERE thread=r.id),'[]')),'translateInput',json(CASE r.translate_input WHEN 0 THEN 'false' WHEN 1 THEN 'true' END),'summary',json(iif(r.manual_summary IS NULL,NULL,json_object('text',r.manual_summary,'updatedAt',coalesce(r.summary_updated,0)))),'desktopView',json(iif(EXISTS(SELECT 1 FROM desktop_views WHERE thread=r.id),'true','false')),'titleLocked',json(iif(r.title_locked,'true','false')),'titleLockSource',CASE r.title_locked WHEN 1 THEN 'user' WHEN 2 THEN 'name_once' END,'groupLeaderId',r.leader,'forkedFrom',r.branch->>'source','conversationBranch',r.branch->'options'),'members',(SELECT count(*) FROM sessions WHERE leader=r.id),'title',coalesce(r.title,r.manual_summary,nullif(substr(r.prompt,1,100),''),r.workspace),
        'blocker',json(iif(n.stamp IS NULL,NULL,json_object('at',n.stamp,'note',n.note,'status',n.status))),
        'unread',(r.manual OR r.head>r.read_rev),'contentRevision',r.head,
        'readState',json_object('readRevision',r.read_rev,'manualUnread',json(iif(r.manual,'true','false')),'version',r.read_version),'active',latest.active,'agentState',json_object('controlledByUser',json(iif(EXISTS(SELECT 1 FROM terminal_control WHERE thread=r.id AND expires>unixepoch()),'true','false'))),'pinned',r.pinned=1,'globalPinned',r.pinned=2,'archived',r.archived,'machine',s.machine,'workspace',s.workspace,'agent',s.agent,
        'sessionDefaults',CASE WHEN r.agent IN ('claude','codex','opencode','pi','grok','kimi','dsh','copilot','antigravity') AND r.native IS NOT NULL AND NOT latest.active AND NOT r.archived
          AND NOT EXISTS(SELECT 1 FROM desktop_views WHERE thread=r.id)
          THEN json_object('model',(SELECT model FROM session_config WHERE thread=r.id),'effort',(SELECT effort FROM session_config WHERE thread=r.id)) END,
        'copilotAgentMode',CASE WHEN r.agent='copilot' AND r.native IS NOT NULL AND EXISTS(SELECT 1 FROM machines WHERE name=r.machine AND copilot_modes AND seen>=unixepoch()-15) THEN coalesce((SELECT mode FROM opencode_modes WHERE thread=r.id),'interactive') END,
        'collaborationMode',CASE WHEN r.agent='codex' AND r.native IS NOT NULL AND NOT EXISTS(SELECT 1 FROM desktop_views WHERE thread=r.id) AND EXISTS(SELECT 1 FROM machines WHERE name=r.machine AND codex_plan AND seen>=unixepoch()-15) THEN iif(EXISTS(SELECT 1 FROM codex_plans WHERE thread=r.id),'plan','default') END,
        'permissionMode',CASE WHEN r.agent IN ('opencode','claude') AND EXISTS(SELECT 1 FROM machines WHERE name=r.machine AND iif(r.agent='claude',claude_modes,opencode_modes) AND seen>=unixepoch()-15) THEN coalesce((SELECT mode FROM opencode_modes WHERE thread=r.id),'default') END,
        'prompt',iif(?6,'',s.prompt),'state',s.state,'output',iif(?6,'',s.output),'created',s.created,'resumable',r.native IS NOT NULL)
        FROM latest JOIN sessions s ON s.rowid=latest.last JOIN sessions r ON r.id=latest.thread LEFT JOIN session_notify n ON n.thread=r.id AND n.ack IS NULL AND r.archived=0
        WHERE ((?7 IS NULL AND r.archived=?1) OR r.id=?7) AND (r.manual OR r.head>r.read_rev)>=?4 AND latest.active>=?5 AND (?2='' OR instr(lower(r.id),lower(?2)) OR instr(lower(r.machine),lower(?2)) OR instr(lower(r.title),lower(?2))
          OR instr(lower(r.manual_summary),lower(?2)) OR instr(lower(r.native),lower(?2)) OR instr(lower(r.workspace),lower(?2))
          OR instr(lower((SELECT body->>'summary' FROM work_events WHERE body->>'relatedSessionId'=r.id AND body->>'provenance'='AGENT_NOTIFY_SUMMARY' ORDER BY body->>'ts' DESC,rowid DESC LIMIT 1)),lower(?2)) OR EXISTS(
          SELECT 1 FROM sessions t WHERE t.thread=r.id AND (instr(lower(t.prompt),lower(?2)) OR instr(lower(t.output),lower(?2)))))
        ORDER BY (r.pinned=2) DESC,(r.archived=0 AND ?8>0 AND ((?8=2 AND latest.active) OR EXISTS(
          SELECT 1 FROM session_jobs WHERE thread=r.id AND body->>'status'='running'))) DESC,
          r.pinned DESC,latest.last DESC LIMIT ?9 OFFSET ?3",
        params![f.archived.unwrap_or(false), f.q.unwrap_or_default(), f.offset.unwrap_or(0),f.unread.unwrap_or(false),f.active.unwrap_or(false),f.compact.unwrap_or(false),f.exact,progress,limit])?;
    for row in &mut sessions {
        if !graph::blocking(row["blocker"]["status"].as_str())
            && let Some(fields) = row.as_object_mut()
        {
            fields.remove("blocker");
        }
    }
    let notes = if f.notes == Some(true)
        && let Some(id) = &f.thread
    {
        scratch::entries(&db, id)?
    } else {
        vec![]
    };
    let mut messages = query(&db,
        "SELECT json_object('id',id,'displayLinks',json(coalesce((SELECT body FROM display_links WHERE task=sessions.id),'[]')),'localId',iif(id GLOB 'hapi-receipt:*',id,(SELECT local FROM message_keys WHERE delivery=sessions.id)),'sentFrom',iif(id GLOB 'job-wake:*' OR id GLOB 'hapi-receipt:*','hapi-system',NULL),'seq',rowid,'contentRevision',revision,'files',(SELECT json_group_array(json_extract(value,'$.name')) FROM json_each(files)),'priority',priority,'planMode',json(iif(plan,'true','false')),'fast',fast,'model',model,'effort',effort,'unread',revision>(SELECT read_rev FROM sessions WHERE id=?1),'prompt',prompt,'translatedPrompt',translated,'output',output,'steerable',steerable,'denyToolRequests',json(iif(deny_tools,'true','false')),'steering',(SELECT json_group_array(json_object('id',s.id,'text',s.body,'state',s.state)) FROM steering s WHERE s.task=sessions.id),'tools',json(tools),'usage',json(usage),'elapsedSeconds',ended-started,'state',state,'created',created,'scheduled',scheduled)
        FROM sessions WHERE thread=?1 AND state NOT IN ('waiting','anchor') AND rowid<?2 ORDER BY rowid DESC LIMIT 40",
        params![f.thread,f.before.unwrap_or(i64::MAX)])?;
    if let Some(source) = &f.thread
        && let Some(latest) = messages.first_mut()
        && branch::fork_source(&db, source, None).is_ok()
    {
        if f.before.is_none() {
            latest["canForkLatest"] = json!(true);
        }
        let rewind = branch::check_rewind(&db, source).is_ok();
        let previous = query(
            &db,
            "SELECT json_quote(id) FROM (SELECT id,lead(id) OVER(ORDER BY rowid DESC) prior FROM sessions WHERE thread=?1 AND rowid<?2 ORDER BY rowid DESC LIMIT 40) JOIN codex_turns ON task=prior",
            params![source, f.before.unwrap_or(i64::MAX)],
        )?;
        for row in &mut messages {
            if previous.contains(&row["id"]) {
                row["canForkBefore"] = json!(true);
                row["canRewind"] = json!(rewind);
            }
        }
    }
    for message in &mut messages {
        graph::chat(message, show_summary);
    }
    let receipt = if f.before.is_none()
        && let Some(id) = &f.thread
    {
        query(&db,"SELECT json_object('readThroughRevision',head,'readRevision',read_rev,'manualUnread',json(iif(manual,'true','false')),'version',read_version)
          FROM sessions WHERE id=?1 AND thread=id AND (head=0 OR head IN (SELECT revision FROM sessions WHERE thread=?1 ORDER BY rowid DESC LIMIT 40))",[id])?.pop()
    } else {
        None
    };
    let service_tier: Option<String> = db
        .query_row(
            "SELECT tier FROM codex_tiers WHERE thread=?1",
            [&f.thread],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| INTERNAL)?;
    let approvals=query(&db,"SELECT json_object('task',task,'key',key,'question',question,'details',details,'machine',machine,'agent',agent,'thread',thread)
        FROM approvals JOIN sessions ON task=id WHERE allow IS NULL
        UNION ALL SELECT json_object('task',q.task,'key',q.key,'question',1,'details',q.details,'machine',s.machine,'agent',s.agent,'thread',s.thread,'afterTurn',1)
        FROM optional_questions q JOIN sessions s ON q.task=s.id JOIN sessions r ON s.thread=r.id
        WHERE r.archived=0 AND r.native IS NOT NULL
        AND NOT EXISTS(SELECT 1 FROM sessions active WHERE active.thread=r.id AND active.state='running') LIMIT 64",[])?;
    Ok(Json(
        json!({"writesEnabled":hub.owner && writes::enabled().is_ok(),"titleSuggestionAvailable":model_endpoint("FUNFLEET_TITLE").is_some(),"serviceTier":service_tier,"transcriptionProviders":voice::configured(hub.owner),"translationAvailable":available,"translateInputByDefault":translate_default,"worktree":worktree,"desktopView":desktop,"maxInlineBytes":uploads::inline_bytes(),"maxUploadBytes":uploads::max_bytes(),"draftUploads":true,"terminalControlled":controlled,"owner":hub.owner,"readScope":hub.read_scope,"page":receipt,"notes":notes,"machines":machines,"sessions":sessions,"messages":messages,"approvals":approvals}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    #[serde(skip)]
    waiting: bool,
    #[serde(default, rename = "launchPlan")]
    launch_plan: bool,
    #[serde(skip)]
    translated: Option<String>,
    #[serde(default, rename = "planMode")]
    plan: bool,
    #[serde(default, rename = "denyToolRequests")]
    deny_tools: bool,
    #[serde(default, rename = "allowPeerWrites")]
    peer_writes: bool,
    #[serde(rename = "worktreeName")]
    worktree: Option<String>,
    fast: Option<bool>,
    #[serde(rename = "parentSessionId")]
    parent: Option<String>,
    #[serde(default)]
    files: Vec<attachments::File>,
    #[serde(default)]
    uploads: Vec<Value>,
    id: String,
    thread: Option<String>,
    title: Option<String>,
    machine: String,
    workspace: Option<String>,
    agent: Agent,
    prompt: String,
    scheduled: Option<i64>,
    model: Option<String>,
    effort: Option<String>,
}

pub(super) fn valid_model(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 100
        && !model.starts_with('-')
        && model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b))
}

pub(super) fn valid_agent_model(agent: Agent, model: &str) -> bool {
    if agent == Agent::Dsh && model.starts_with('[') {
        return model.len() <= 100
            && serde_json::from_str::<[String; 2]>(model).is_ok_and(|parts| {
                parts
                    .iter()
                    .all(|part| valid_model(part) && !part.starts_with('.'))
                    && json!(parts).to_string() == model
            });
    }
    if agent == Agent::Claude
        && let Some(base) = model.strip_suffix("[1m]")
    {
        return model.len() <= 100 && valid_model(base);
    }
    if (agent == Agent::Pi || agent.acp().is_some()) && model.contains('/') {
        model.len() <= 100
            && model
                .split('/')
                .all(|part| valid_model(part) && !part.starts_with('.'))
    } else {
        valid_model(model)
    }
}

fn check_pi_effort(
    db: &Connection,
    machine: &str,
    model: Option<&str>,
    effort: &str,
) -> Result<(), StatusCode> {
    let supported:Option<bool>=db.query_row("SELECT EXISTS(SELECT 1 FROM json_each(model.value,'$.supportedReasoningEfforts') WHERE value=?3)
            FROM agent_catalog,json_each(models) model WHERE machine=?1 AND agent='pi' AND (model.value->>'provider') || '/' || (model.value->>'modelId')=?2",
            params![machine,model,effort],|r|r.get(0)).optional().map_err(|_|INTERNAL)?;
    if !supported.unwrap_or_else(|| pi::levels(&Value::Null).contains(&effort)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

fn check_claude_effort(
    db: &Connection,
    machine: &str,
    model: Option<&str>,
    effort: &str,
) -> Result<(), StatusCode> {
    let supported:Option<bool>=db.query_row("SELECT EXISTS(SELECT 1 FROM json_each(model.value,'$.effortLevels') WHERE value=?3)
            FROM agent_catalog,json_each(models) model WHERE machine=?1 AND agent='claude' AND model.value->>'value'=?2 AND json_type(model.value,'$.effortLevels')='array'",
            params![machine,model,effort],|r|r.get(0)).optional().map_err(|_|INTERNAL)?;
    if !supported.unwrap_or(matches!(effort, "low" | "medium" | "high")) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

async fn create(
    Tenant(hub): Tenant,
    axum::extract::State(registry): axum::extract::State<Registry>,
    h: HeaderMap,
    Json(mut req): Json<Create>,
) -> Reply {
    hub.authorize(&h)?;
    if req
        .files
        .iter()
        .map(|f| f.data.trim_end_matches('=').len() * 3 / 4)
        .sum::<usize>()
        > uploads::inline_bytes()
    {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    if req.parent.is_none()
        && req.files.is_empty()
        && req.uploads.is_empty()
        && translation::available()
    {
        let unseen = {
            let db = hub.lock()?;
            control::check(
                &db,
                req.thread.as_deref().unwrap_or(&req.id),
                control::lease(&h)?,
            )?;
            db.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM sessions WHERE id=?1)",
                [&req.id],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
        };
        if unseen {
            req.translated =
                translation::prepare(&hub, &registry, req.thread.as_deref(), &req.prompt).await;
        }
    }
    let mut db = hub.lock()?;
    control::check(
        &db,
        req.thread.as_deref().unwrap_or(&req.id),
        control::lease(&h)?,
    )?;
    if req.uploads.is_empty() {
        if req.launch_plan {
            let tx = db.transaction().map_err(|_| INTERNAL)?;
            let result = enqueue(&hub, &tx, req)?;
            tx.commit().map_err(|_| INTERNAL)?;
            return Ok(result);
        }
        return enqueue(&hub, &db, req);
    }
    let bad = StatusCode::BAD_REQUEST;
    let scope = match &req.thread {
        Some(id) if id != &req.id && !id.starts_with("draft-") => id.clone(),
        Some(_) => return Err(bad),
        None => format!("draft-{}", req.id),
    };
    if !req.files.is_empty() || req.uploads.len() > 8 || req.scheduled.is_some() {
        return Err(bad);
    }
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    let (files, metadata) = uploads::take(&tx, &scope, &req.uploads)?;
    req.files = files;
    let id = req.id.clone();
    let result = enqueue(&hub, &tx, req)?;
    tx.execute(
        "INSERT INTO message_files VALUES(?1,?2) ON CONFLICT(delivery) DO NOTHING",
        params![id, json!(metadata).to_string()],
    )
    .map_err(|_| INTERNAL)?;
    tx.commit().map_err(|_| INTERNAL)?;
    Ok(result)
}

fn enqueue(hub: &Hub, db: &Connection, mut req: Create) -> Reply {
    if req.launch_plan
        && (req.thread.is_some()
            || req.peer_writes
            || !matches!(req.agent, Agent::Claude | Agent::Opencode))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if req.agent == Agent::Codex
        && let Some(thread) = &req.thread
    {
        if req.fast.is_none() {
            req.fast = Some(
                db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM codex_tiers WHERE thread=?1 AND tier='fast')",
                    [thread],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(|_| INTERNAL)?,
            );
        }
        req.plan |= db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM codex_plans WHERE thread=?1)",
                [thread],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?;
    }
    if matches!(req.agent, Agent::Claude | Agent::Copilot)
        && req.peer_writes
        && let Some(thread) = &req.thread
        && db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM opencode_modes WHERE thread=?1 AND mode='plan')",
                [thread],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if let Some(parent) = &req.parent {
        let link = format!("/sessions/{parent}");
        if req.prompt.trim().is_empty()
            || parent == &req.id
            || uuid::Uuid::parse_str(parent).is_err()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        if !db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id AND archived=0)",
                [parent],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
        {
            return Err(StatusCode::CONFLICT);
        }
        if !req.prompt.starts_with("## Parent\n")
            || !req.prompt.lines().nth(1).is_some_and(|s| s.contains(&link))
        {
            req.prompt = format!("## Parent\n[Parent]({link})\n\n{}", req.prompt);
        }
    }
    if let Some(thread) = &req.thread
        && let Some((model, effort)) = db
            .query_row(
                "SELECT model,effort FROM session_config WHERE thread=?1",
                [thread],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| INTERNAL)?
    {
        req.model = req.model.or(model);
        req.effort = req.effort.or(effort);
    }
    if req.agent == Agent::Pi
        && let Some(effort) = req.effort.as_deref()
    {
        check_pi_effort(db, &req.machine, req.model.as_deref(), effort)?;
    } else if req.agent == Agent::Claude
        && let Some(effort) = req.effort.as_deref()
    {
        check_claude_effort(db, &req.machine, req.model.as_deref(), effort)?;
    } else if let Some(effort) = req.effort.as_deref()
        && !matches!(effort, "low" | "medium" | "high")
        && !(req.agent == Agent::Codex && effort == "xhigh")
    {
        if req.agent!=Agent::Codex || !valid_model(effort) || !db.query_row(
          "SELECT EXISTS(SELECT 1 FROM machines m,json_each(m.catalog) model,json_each(model.value,'$.supportedReasoningEfforts') level
            WHERE m.name=?1 AND m.seen>=unixepoch()-15 AND level.value=?3
            AND iif(?2 IS NULL,model.value->>'isDefault',model.value->>'id'=?2))",
            params![req.machine,req.model,effort],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)? {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    if req
        .worktree
        .as_ref()
        .is_some_and(|name| req.thread.is_some() || name.len() > 48 || !worktree::valid(name))
        || (req.deny_tools && (req.agent.acp().is_none() || req.peer_writes))
        || (req.fast == Some(true) && req.agent != Agent::Codex)
        || req.plan && (req.agent != Agent::Codex || req.peer_writes)
        || req.parent.is_some() && req.thread.is_some()
        || uuid::Uuid::parse_str(&req.id).is_err()
        || req
            .model
            .as_deref()
            .is_some_and(|model| !valid_agent_model(req.agent, model))
        || req
            .title
            .as_ref()
            .is_some_and(|s| req.thread.is_some() || s.len() > 512 || s.trim().is_empty())
        || (!req.waiting && req.prompt.trim().is_empty() && req.files.is_empty())
        || (!req.files.is_empty() && req.scheduled.is_some())
        || !attachments::valid_with_limit(&req.files, uploads::max_bytes())
        || req.prompt.len() > 16384
        || req
            .scheduled
            .is_some_and(|t| !(0..=253402300799).contains(&t))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let encoded = serde_json::to_string(&req.files).map_err(|_| INTERNAL)?;
    let thread = req.thread.as_ref().unwrap_or(&req.id);
    let args = params![
        req.id,
        req.machine,
        req.agent.name(),
        req.prompt,
        thread,
        req.scheduled,
        req.model,
        req.effort,
        req.title,
        encoded,
        req.workspace.as_deref().unwrap_or("default"),
        req.parent,
        req.fast.unwrap_or(false),
        req.worktree.as_ref().map(|name| format!(
            "{name}-{}",
            uuid::Uuid::parse_str(&req.id).unwrap().simple()
        )),
        req.peer_writes,
        req.deny_tools,
        req.plan,
        req.launch_plan,
        req.translated
    ];
    let inserted = db
        .execute(
            "INSERT OR IGNORE INTO sessions(id,machine,agent,prompt,thread,scheduled,model,effort,title,files,workspace,leader,fast,worktree,peer_writes,deny_tools,plan,launch_plan,translated)
        SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,(SELECT coalesce(leader,id) FROM sessions WHERE id=?12 AND thread=id AND archived=0),?13,?14,?15,?16,?17,?18,?19
        WHERE NOT EXISTS(SELECT 1 FROM steering WHERE id=?1) AND EXISTS(SELECT 1 FROM machines,json_each(agents)
        WHERE name=?2 AND (?18=0 OR iif(?3='claude',claude_modes,opencode_modes)) AND (?17=0 OR codex_plan=1) AND (?14 IS NULL OR worktrees=1) AND (?13=0 OR codex_models IS NOT NULL) AND seen>=unixepoch()-15 AND value=?3 AND ?11 IN (SELECT value FROM json_each(workspaces)))
        AND (?5=?1 OR EXISTS(SELECT 1 FROM sessions WHERE id=?5 AND thread=id AND machine=?2
        AND agent=?3 AND workspace=?11 AND archived=0 AND (native IS NOT NULL OR state IN ('queued','running','waiting'))))",
            args,
        )
        .map_err(|_| INTERNAL)?;
    if req.launch_plan && inserted == 1 {
        db.execute("INSERT INTO opencode_modes VALUES(?1,'plan')", [&req.id])
            .map_err(|_| INTERNAL)?;
    }
    if inserted==0 && !db.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND machine=?2 AND agent=?3 AND prompt=?4 AND thread=?5 AND scheduled IS ?6 AND model IS ?7 AND effort IS ?8 AND (?9 IS NULL OR title=?9) AND files=?10 AND workspace=?11 AND fast=?13 AND worktree IS ?14 AND peer_writes=?15 AND deny_tools=?16 AND plan=?17 AND launch_plan=?18 AND leader IS (SELECT coalesce(leader,id) FROM sessions WHERE id=?12 AND thread=id AND archived=0 AND id!=?1))",&args[..18],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)?{
        return Err(StatusCode::CONFLICT)
    }
    hub.notify();
    Ok(Json(json!({"id":req.id,"thread":thread})))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    #[serde(rename = "translateInput")]
    translate_input: Option<bool>,
    #[serde(rename = "titleLocked")]
    title_locked: Option<bool>,
    title: Option<String>,
    pinned: Option<bool>,
    unread: Option<bool>,
    archived: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Rename {
    translate_input: Option<bool>,
    name: Option<String>,
    title_locked: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SummaryPatch {
    text: String,
    title_locked: Option<bool>,
}

async fn pin_session(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let mode = match body["mode"].as_str() {
        Some("none") => 0,
        Some("project") => 1,
        Some("global") => 2,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    if hub
        .lock()?
        .execute(
            "UPDATE sessions SET pinned=?2 WHERE id=?1 AND thread=id",
            params![id, mode],
        )
        .map_err(|_| INTERNAL)?
        == 0
    {
        return Err(StatusCode::NOT_FOUND);
    }
    hub.notify();
    Ok(Json(json!({"ok":true})))
}

async fn patch_summary(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let patch: SummaryPatch = serde_json::from_value(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let text = patch.text.trim();
    if text.is_empty() || text.chars().count() > 255 || text.contains('\0') {
        return Err(StatusCode::BAD_REQUEST);
    }
    if hub.lock()?.execute("UPDATE sessions SET manual_summary=?2,summary_updated=cast(unixepoch('subsec')*1000 AS INTEGER),title_locked=coalesce(?3,title_locked) WHERE id=?1 AND id=thread",
        params![id,text,patch.title_locked]).map_err(|_|INTERNAL)?==0{return Err(StatusCode::NOT_FOUND);}
    hub.notify();
    Ok(Json(json!({"ok":true})))
}

async fn patch_title(
    tenant: Tenant,
    h: HeaderMap,
    path: Path<String>,
    Json(value): Json<Value>,
) -> Reply {
    let bad = StatusCode::BAD_REQUEST;
    let patch: Rename = serde_json::from_value(value).map_err(|_| bad)?;
    if patch.name.is_none() && patch.title_locked.is_none() && patch.translate_input.is_none()
        || patch.name.as_ref().is_some_and(|s| s.chars().count() > 255)
    {
        return Err(bad);
    }
    let _ = edit(
        tenant,
        h,
        path,
        Json(Edit {
            title: patch.name,
            translate_input: patch.translate_input,
            title_locked: patch.title_locked,
            pinned: None,
            unread: None,
            archived: None,
        }),
    )
    .await?;
    Ok(Json(json!({"ok":true})))
}

async fn archive(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let archived: bool = db
        .query_row(
            "SELECT archived FROM sessions WHERE thread=id AND id=?1",
            [&id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| INTERNAL)?
        .ok_or(StatusCode::NOT_FOUND)?;
    if archived {
        return Ok(Json(json!({"ok":true,"alreadyArchived":true})));
    }
    update_session(
        &hub,
        &db,
        &id,
        Edit {
            archived: Some(true),
            ..Default::default()
        },
    )?;
    hub.notify();
    Ok(Json(json!({"ok":true})))
}

async fn reopen(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    route: axum::extract::MatchedPath,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    hub.authorize(&h)?;
    let resume = route.as_str().ends_with("/resume");
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Resume {
        #[serde(default)]
        permission_mode: Option<String>,
    }
    let mode = if resume && !body.is_empty() {
        serde_json::from_slice::<Resume>(&body)
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .permission_mode
    } else {
        None
    };
    if mode
        .as_deref()
        .is_some_and(|value| !matches!(value, "default" | "plan"))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut guard = hub.lock()?;
    let db = guard.transaction().map_err(|_| INTERNAL)?;
    control::check(&db, &id, None)?;
    let (archived,active,restorable,online,compatible):(bool,bool,bool,bool,bool)=db.query_row(
        "SELECT s.archived,
         EXISTS(SELECT 1 FROM sessions WHERE thread=s.id AND state IN ('queued','running')),
         (s.native IS NOT NULL OR s.state='waiting') AND NOT EXISTS(SELECT 1 FROM desktop_views WHERE thread=s.id),
         coalesce(m.seen>=unixepoch()-15,0),
         coalesce(s.agent IN (SELECT value FROM json_each(m.agents))
           AND s.workspace IN (SELECT value FROM json_each(m.workspaces))
           AND (s.worktree IS NULL OR m.worktrees)
           AND (m.codex_plan OR NOT EXISTS(SELECT 1 FROM codex_plans WHERE thread=s.id))
           AND (m.codex_tiers OR NOT EXISTS(SELECT 1 FROM codex_tiers WHERE thread=s.id))
           AND (CASE s.agent WHEN 'claude' THEN m.claude_modes WHEN 'copilot' THEN m.copilot_modes ELSE m.opencode_modes END OR NOT EXISTS(SELECT 1 FROM opencode_modes WHERE thread=s.id))
           AND (m.codex_fork OR NOT EXISTS(SELECT 1 FROM codex_continuations WHERE thread=s.id AND native IS NULL)),0)
         FROM sessions s LEFT JOIN machines m ON m.name=s.machine WHERE s.id=?1 AND s.thread=s.id",
        [&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))
    ).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::NOT_FOUND)?;
    if !active {
        if !restorable || online && !compatible {
            return Ok((
                StatusCode::CONFLICT,
                Json(
                    json!({"error":"Session cannot be resumed on this machine","code":"resume_unavailable"}),
                ),
            ));
        }
        if !online {
            return Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error":"Machine is offline","code":"no_machine_online"})),
            ));
        }
        // Workers start on the next real message. Never enqueue a placeholder turn.
        if archived {
            db.execute("UPDATE sessions SET archived=0 WHERE id=?1", [&id])
                .map_err(|_| INTERNAL)?;
        }
    }
    if let Some(mode) = mode.as_deref() {
        if active {
            return Err(StatusCode::CONFLICT);
        }
        settings::apply_mode(&db, &id, "permission-mode", mode)?;
    }
    db.commit().map_err(|_| INTERNAL)?;
    if archived && !active || mode.is_some() {
        hub.notify();
    }
    let result = if resume {
        json!({"type":"success","sessionId":id})
    } else {
        json!({"ok":true,"sessionId":id,"resumed":archived && !active})
    };
    Ok((StatusCode::OK, Json(result)))
}

async fn edit(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(edit): Json<Edit>,
) -> Reply {
    hub.authorize(&h)?;
    if edit.translate_input == Some(true) && !translation::available() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if edit
        .title
        .as_ref()
        .is_some_and(|s| s.trim().is_empty() || s.chars().count() > 512)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    update_session(&hub, &db, &id, edit)?;
    hub.notify();
    Ok(Json(json!({"id":id})))
}

fn update_session(hub: &Hub, db: &Connection, id: &str, edit: Edit) -> Result<(), StatusCode> {
    if edit.archived.is_some() {
        control::check(db, id, None)?;
    }
    if edit.archived == Some(true) {
        writes::ensure_settled(db, id)?;
    }
    if db.execute("UPDATE sessions SET title=coalesce(?2,title),pinned=coalesce(?3,pinned),archived=coalesce(?4,archived),title_locked=coalesce(?5,title_locked),translate_input=coalesce(?6,translate_input)
        WHERE id=?1 AND thread=id AND (coalesce(?4,0)=0 OR NOT EXISTS(SELECT 1 FROM sessions WHERE thread=?1 AND state IN ('queued','running')))",
        params![id,edit.title,edit.pinned,edit.archived,edit.title_locked,edit.translate_input]).map_err(|_| INTERNAL)?==0 {return Err(StatusCode::CONFLICT)}
    if edit.archived == Some(true) {
        hub.screens
            .lock()
            .map_err(|_| INTERNAL)?
            .retain(|key, _| key.id != id);
    }
    if let Some(unread) = edit.unread {
        db.execute(
            "UPDATE sessions SET manual=?2,read_rev=iif(?2,read_rev,head),read_version=read_version+1 WHERE id=?1",
            params![id, unread],
        )
        .map_err(|_| INTERNAL)?;
    }
    Ok(())
}

fn model_endpoint(prefix: &str) -> Option<(reqwest::Url, String, String)> {
    let url = reqwest::Url::parse(&std::env::var(format!("{prefix}_URL")).ok()?).ok()?;
    let model = std::env::var(format!("{prefix}_MODEL")).ok()?;
    let key = std::env::var(format!("{prefix}_KEY")).ok()?;
    if !(url.scheme() == "https" || url.scheme() == "http" && url.host_str() == Some("127.0.0.1"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
        || model.trim().is_empty()
        || key.trim().is_empty()
    {
        return None;
    }
    Some((url, model, key))
}

async fn abort_turn(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    if !db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id AND archived=0)",
            [&id],
            |r| r.get::<_, bool>(0),
        )
        .map_err(|_| INTERNAL)?
    {
        return Err(StatusCode::NOT_FOUND);
    }
    control::check(&db, &id, None)?;
    if db
        .execute(
            "UPDATE sessions SET state='cancelled' WHERE thread=?1 AND state='running'",
            [&id],
        )
        .map_err(|_| INTERNAL)?
        == 0
    {
        return Err(StatusCode::CONFLICT);
    }
    hub.notify();
    Ok(Json(json!({"ok":true})))
}

async fn remove(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    route: axum::extract::MatchedPath,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let legacy = route.as_str().starts_with("/api/v1/");
    if !legacy
        && !db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id)",
                [&id],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
    {
        return Err(StatusCode::NOT_FOUND);
    }
    writes::ensure_settled(&db, &id)?;
    if db.execute("DELETE FROM sessions WHERE thread=?1 AND EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id AND archived=1) AND NOT EXISTS(SELECT 1 FROM session_jobs WHERE thread=?1 AND body->>'status'='running')
        AND NOT EXISTS(SELECT 1 FROM sessions WHERE thread=?1 AND state IN ('queued','running'))",[&id]).map_err(|_| INTERNAL)?==0 {
        return Err(StatusCode::CONFLICT);
    }
    hub.notify();
    Ok(Json(if legacy {
        json!({"id":id})
    } else {
        json!({"ok":true})
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueueEdit {
    prompt: Option<String>,
    first: Option<bool>,
}

async fn queue_edit(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(edit): Json<QueueEdit>,
) -> Reply {
    hub.authorize(&h)?;
    if edit
        .prompt
        .as_ref()
        .is_some_and(|s| s.trim().is_empty() || s.len() > 16384)
        || (edit.first.is_none() && edit.prompt.is_none())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    if db.execute("UPDATE sessions SET translated=iif(?2 IS NULL,translated,NULL), prompt=coalesce(?2,prompt), priority=CASE WHEN ?3 IS NULL THEN priority
        WHEN ?3 THEN (SELECT coalesce(max(priority),0)+1 FROM sessions WHERE state='queued') ELSE 0 END
        WHERE id=?1 AND state='queued'",params![id,edit.prompt,edit.first]).map_err(|_|INTERNAL)?!=1{return Err(StatusCode::CONFLICT)}
    hub.notify();
    Ok(Json(json!({"id":id})))
}

async fn cancel(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    if db.execute("UPDATE sessions SET state='cancelled' WHERE id=?1 AND state IN ('queued','running','cancelled')",[&id]).map_err(|_| INTERNAL)?==0 {return Err(StatusCode::CONFLICT)}
    hub.notify();
    Ok(Json(json!({"id":id})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    answer: Option<String>,
    key: String,
    allow: bool,
}

fn resolve_approval(db: &Connection, id: &str, req: &Decision) -> Result<bool, StatusCode> {
    if db
        .execute(
            "UPDATE approvals SET allow=?3,answer=?4 WHERE task=?1 AND key=?2 AND allow IS NULL AND (?3=0 OR question=(?4 IS NOT NULL))",
            params![id, req.key, req.allow,req.answer],
        )
        .map_err(|_| INTERNAL)?
        != 1
    {
        return Ok(false);
    }
    db.execute(
        "UPDATE waits SET finish=unixepoch()*1000 WHERE task=?1 AND key=?2",
        params![id, req.key],
    )
    .map_err(|_| INTERNAL)?;
    Ok(true)
}

async fn decide(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<Decision>,
) -> Reply {
    hub.authorize(&h)?;
    if req
        .answer
        .as_ref()
        .is_some_and(|s| !req.allow || s.trim().is_empty() || s.len() > 4096)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut db = hub.lock()?;
    if let Some(ticket) = control::lease(&h)? {
        let thread: String = db
            .query_row(
                "SELECT thread FROM sessions WHERE id=?1 AND state='running'",
                [&id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| INTERNAL)?
            .ok_or(StatusCode::CONFLICT)?;
        control::check(&db, &thread, Some(ticket))?;
    }
    if !resolve_approval(&db, &id, &req)? {
        let tx = db.transaction().map_err(|_| INTERNAL)?;
        let details:String=tx.query_row(
            "DELETE FROM optional_questions WHERE task=?1 AND key=?2
            AND NOT EXISTS(SELECT 1 FROM sessions old JOIN sessions active ON active.thread=old.thread
                WHERE old.id=?1 AND active.state='running') RETURNING details",
            params![id,req.key],|r|r.get(0)
        ).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::CONFLICT)?;
        if req.allow {
            let answer = req.answer.ok_or(StatusCode::BAD_REQUEST)?;
            let item: Value = serde_json::from_str(&details).map_err(|_| INTERNAL)?;
            let body =
                json!([{"questionItemId":item["id"],"question":item["question"],"answer":answer}]);
            let prompt = format!(
                "<send_user_message_question_reply>\n{body}\n</send_user_message_question_reply>"
            );
            if prompt.len() > 16384 {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            let inserted=tx.execute("INSERT INTO sessions(id,thread,machine,workspace,agent,prompt)
                SELECT ?2,r.id,r.machine,r.workspace,r.agent,?3 FROM sessions t JOIN sessions r ON r.id=t.thread
                WHERE t.id=?1 AND r.agent='codex' AND r.archived=0 AND r.native IS NOT NULL
                AND NOT EXISTS(SELECT 1 FROM terminal_control WHERE thread=r.id AND expires>unixepoch())",
                params![id,uuid::Uuid::new_v4().to_string(),prompt]).map_err(|_|INTERNAL)?;
            if inserted != 1 {
                return Err(StatusCode::CONFLICT);
            }
        }
        tx.commit().map_err(|_| INTERNAL)?;
        hub.notify();
        return Ok(Json(json!({"id":id})));
    }
    hub.notify();
    Ok(Json(json!({"id":id})))
}

fn session_checkout(
    hub: &Hub,
    h: &HeaderMap,
    id: &str,
) -> Result<(String, String, Option<String>), StatusCode> {
    hub.authorize(h)?;
    hub.lock()?.query_row(
        "SELECT machine,workspace,worktree FROM sessions WHERE thread=id AND id=?1 AND archived=0",
        [id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
    ).optional().map_err(|_| INTERNAL)?.ok_or(StatusCode::NOT_FOUND)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReadFile {
    path: String,
    max_bytes: Option<usize>,
}

async fn session_file(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<ReadFile>,
) -> Reply {
    let (machine, workspace, worktree) = session_checkout(&hub, &h, &id)?;
    let limit = query.max_bytes.unwrap_or(131072);
    if !(1..=10485760).contains(&limit) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let Json(data) = inspect(
        Tenant(hub),
        h,
        Path(machine),
        Json(project::View::File {
            workspace,
            worktree,
            path: query.path,
            limit: limit.min(131072),
        }),
    )
    .await?;
    if !data.success {
        let reason = match data.output.as_str() {
            "access-denied" | "file-changed" | "too-large" | "not-regular-file" | "not-found"
            | "outside-workspace" => data.output.as_str(),
            _ => "read-failed",
        };
        return Ok(Json(
            json!({"success":false,"error":reason,"reason":reason}),
        ));
    }
    use base64::Engine;
    let size = base64::engine::general_purpose::STANDARD
        .decode(&data.output)
        .map_err(|_| INTERNAL)?
        .len();
    if size > limit.min(131072) {
        return Err(INTERNAL);
    }
    Ok(Json(
        json!({"success":true,"content":data.output,"size":size}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSearch {
    #[serde(default)]
    query: String,
    limit: Option<usize>,
}

async fn session_references(
    hub: Arc<Hub>,
    h: HeaderMap,
    id: &str,
) -> Result<project::ResultData, StatusCode> {
    let (machine, workspace, worktree) = session_checkout(&hub, &h, id)?;
    let Json(data) = inspect(
        Tenant(hub),
        h,
        Path(machine),
        Json(project::View::References {
            workspace,
            worktree,
        }),
    )
    .await?;
    Ok(data)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    #[serde(default)]
    path: String,
}

async fn session_directory(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<Directory>,
) -> Reply {
    let prefix = match query.path.as_str() {
        "" | "." | "./" => String::new(),
        path => {
            let path = path.strip_suffix('/').unwrap_or(path);
            if !project::valid_path(path) {
                return Err(StatusCode::BAD_REQUEST);
            }
            format!("{path}/")
        }
    };
    let data = session_references(hub, h, &id).await?;
    directory_entries(data, &prefix, true)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MachineDirectory {
    path: String,
    #[serde(default)]
    include_hidden: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MachinePaths {
    paths: Vec<String>,
}

async fn machine_paths(
    tenant: Tenant,
    h: HeaderMap,
    name: Path<String>,
    Json(MachinePaths { paths }): Json<MachinePaths>,
) -> Reply {
    tenant.0.authorize(&h)?;
    if paths.len() > 1000 || paths.iter().any(String::is_empty) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let paths: Vec<_> = paths
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect();
    if paths.is_empty() {
        if !tenant
            .0
            .lock()?
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM machines WHERE name=?1)",
                [&name.0],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
        {
            return Err(StatusCode::NOT_FOUND);
        }
        return Ok(Json(json!({"exists":{}})));
    }
    let Json(data) = inspect(
        tenant,
        h,
        name,
        Json(project::View::Paths {
            paths: paths.clone(),
        }),
    )
    .await?;
    if !data.success {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let flags: Vec<Option<bool>> =
        serde_json::from_str(&data.output).map_err(|_| StatusCode::BAD_GATEWAY)?;
    if flags.len() != paths.len() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let mut exists = serde_json::Map::new();
    let mut outside = Vec::new();
    for (path, flag) in paths.into_iter().zip(flags) {
        if flag.is_none() {
            outside.push(path.clone());
        }
        exists.insert(path, Value::Bool(flag.unwrap_or(false)));
    }
    Ok(Json(
        json!({"exists":exists,"outsideWorkspaceRoots":outside}),
    ))
}

async fn machine_directory(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(query): Json<MachineDirectory>,
) -> Reply {
    hub.authorize(&h)?;
    let path = query.path.strip_suffix('/').unwrap_or(&query.path);
    if !project::valid_path(path) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let (workspace, path) = path.split_once('/').unwrap_or((path, ""));
    let Json(data) = inspect(
        Tenant(hub),
        h,
        Path(name),
        Json(project::View::References {
            workspace: workspace.to_owned(),
            worktree: None,
        }),
    )
    .await?;
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    };
    directory_entries(data, &prefix, query.include_hidden)
}

fn directory_entries(data: project::ResultData, prefix: &str, hidden: bool) -> Reply {
    if !data.success {
        return Ok(Json(json!({"success":false,"error":data.output})));
    }
    let mut entries = std::collections::BTreeMap::new();
    for path in data
        .output
        .split_terminator('\0')
        .filter_map(|s| s.strip_prefix(prefix))
    {
        if let Some((name, _)) = path.split_once('/') {
            entries.insert(name, "directory");
        } else {
            entries.entry(path).or_insert("file");
        }
    }
    if entries.is_empty() && !prefix.is_empty() {
        return Ok(Json(json!({"success":false,"error":"Directory not found"})));
    }
    let entries = entries
        .into_iter()
        .filter(|(name, _)| hidden || !name.starts_with('.'))
        .map(|(name, kind)| json!({"name":name,"type":kind}))
        .collect::<Vec<_>>();
    Ok(Json(json!({"success":true,"entries":entries})))
}

async fn session_files(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Query(search): Query<FileSearch>,
) -> Reply {
    let limit = search.limit.unwrap_or(200);
    let query = search.query.trim();
    if !(1..=500).contains(&limit) || query.len() > 1024 || query.chars().any(char::is_control) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let data = session_references(hub, h, &id).await?;
    if !data.success {
        return Ok(Json(json!({"success":false,"error":data.output})));
    }
    let path_search = query.contains('/');
    let relative = query.strip_prefix("./").unwrap_or(query);
    let needle = query.to_lowercase();
    let mut matches = Vec::new();
    for path in data.output.split_terminator('\0') {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let rank = if path_search {
            if path != relative
                && query != "./"
                && !(relative.ends_with('/') && path.starts_with(relative))
            {
                continue;
            }
            0
        } else {
            let lower = name.to_lowercase();
            if lower == needle {
                0
            } else if lower.starts_with(&needle) {
                1
            } else if lower.contains(&needle) {
                2
            } else {
                let mut chars = lower.chars();
                if !needle.chars().all(|c| chars.any(|x| x == c)) {
                    continue;
                }
                3
            }
        };
        matches.push((rank, path, dir, name));
    }
    matches.sort_unstable();
    let files=matches.into_iter().take(limit).map(|(_,path,dir,name)|json!({"fileName":name,"filePath":dir,"fullPath":path,"fileType":"file"})).collect::<Vec<_>>();
    let mut result = json!({"success":true,"files":files});
    if path_search {
        result["pathSearch"] = json!(true);
    }
    Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitQuery {
    #[serde(default)]
    staged: bool,
    path: Option<String>,
}

async fn session_git(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    uri: axum::http::Uri,
    Query(query): Query<GitQuery>,
) -> Reply {
    let (machine, workspace, worktree) = session_checkout(&hub, &h, &id)?;
    if uri.path().ends_with("/git-diff-file") != query.path.is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let diff = (!uri.path().ends_with("/git-status")).then_some(project::GitDiff {
        staged: query.staged,
        path: query.path,
    });
    let Json(data) = inspect(
        Tenant(hub),
        h,
        Path(machine),
        Json(project::View::Git {
            workspace,
            worktree,
            diff,
        }),
    )
    .await?;
    Ok(Json(if data.success {
        json!({"success":true,"stdout":data.output,"exitCode":0})
    } else {
        json!({"success":false,"error":data.output})
    }))
}

async fn catalog(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    uri: axum::http::Uri,
) -> Reply {
    use project::Origin::*;
    hub.authorize(&h)?;
    let (machine, workspace, agent, worktree): (String, String, String, Option<String>) = hub
        .lock()?
        .query_row(
            "SELECT machine,workspace,agent,worktree FROM sessions WHERE thread=id AND id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let skills = uri.path().ends_with("/skills");
    if !skills && agent == "codex" {
        let commands = [
            ("help", "列出可用命令"),
            ("status", "查看当前会话设置"),
            ("permissions", "查看 Codex 沙箱或关闭本轮协作写入"),
            ("permission", "查看 Codex 沙箱或关闭本轮协作写入"),
            ("model", "查看或选择模型"),
            ("effort", "查看或设置推理强度"),
            ("reasoning", "查看或设置推理强度"),
            ("fast", "切换本轮快速模式"),
            ("plan", "切换本轮计划模式"),
            ("default", "退出计划模式"),
            ("execute", "退出计划模式"),
        ]
        .map(
            |(name, description)| json!({"name":name,"description":description,"source":"builtin"}),
        );
        return Ok(Json(json!({"success":true,"commands":commands})));
    }
    let agent = serde_json::from_value(json!(agent)).map_err(|_| INTERNAL)?;
    let Json(data) = inspect(
        Tenant(hub),
        h,
        Path(machine),
        Json(project::View::Suggestions {
            workspace,
            agent,
            worktree,
        }),
    )
    .await?;
    let Some(choices) = data.suggestions.filter(|_| data.success) else {
        return Ok(Json(
            json!({"success":false,"error":"Suggestions unavailable"}),
        ));
    };
    let mut items = Vec::new();
    for (label, origin) in choices {
        let Some(name) = label.strip_prefix(['/', '$']) else {
            continue;
        };
        let command_path = if matches!(origin, PluginCommand) {
            let Some((plugin, path)) = name.split_once(':') else {
                continue;
            };
            if !project::valid_plugin(plugin) {
                continue;
            }
            path
        } else {
            name
        };
        if name.len() > 1024
            || !command_path
                .split(':')
                .all(|s| valid_model(s) && !s.starts_with('.'))
        {
            continue;
        }
        let mut command = json!({"name":name});
        if let Some(text) = data
            .descriptions
            .get(&label)
            .filter(|s| s.len() <= 512 && !s.chars().any(char::is_control))
        {
            command["description"] = json!(text);
        }
        if skills && matches!(origin, ProjectSkill | UserSkill) {
            items.push(command);
        } else if !skills && label.starts_with('/') {
            let source = match origin {
                ProjectCommand | ProjectSkill => "project",
                UserCommand | UserSkill => "user",
                PluginCommand => "plugin",
            };
            command["source"] = json!(source);
            if matches!(origin, PluginCommand) {
                command["pluginName"] = json!(name.split(':').next());
            }
            items.push(command);
        }
    }
    Ok(Json(if skills {
        json!({"success":true,"skills":items})
    } else {
        json!({"success":true,"commands":items})
    }))
}

async fn inspect(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(view): Json<project::View>,
) -> Result<Json<project::ResultData>, StatusCode> {
    hub.authorize(&h)?;
    if matches!(
        view,
        project::View::ForkSnapshot { .. }
            | project::View::WriteBaseline { .. }
            | project::View::WriteReview { .. }
            | project::View::QuotasWithoutKimi
            | project::View::PiModels
            | project::View::ClaudeModels
            | project::View::CopilotModels { .. }
            | project::View::GrokModels { .. }
            | project::View::AgyModels
            | project::View::DshModels
            | project::View::KimiModels
            | project::View::OpencodeModels { .. }
    ) {
        return Err(StatusCode::FORBIDDEN);
    }
    if matches!(view, project::View::Quotas) && !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    if !view.valid() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !hub.lock()?.query_row("SELECT EXISTS(SELECT 1 FROM machines WHERE name=?1 AND (CASE WHEN ?2 THEN quotas WHEN ?3 THEN project AND project_paths ELSE project END) AND seen>=unixepoch()-15)",params![name,matches!(view,project::View::Quotas),matches!(view,project::View::Paths{..})],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)?{return Err(StatusCode::CONFLICT)}
    if let project::View::LocalHistory{workspace,..}=&view && !hub.lock()?.query_row("SELECT EXISTS(SELECT 1 FROM machines,json_each(workspaces) WHERE name=?1 AND value=?2)",params![name,workspace],|row|row.get::<_,bool>(0)).map_err(|_|INTERNAL)?{
        return Err(StatusCode::BAD_REQUEST);
    }
    if let project::View::File{workspace,worktree,..}|project::View::Git{workspace,worktree,..}|project::View::References{workspace,worktree}|project::View::Suggestions{workspace,worktree,..}=&view && !hub.lock()?.query_row("SELECT EXISTS(SELECT 1 FROM machines,json_each(workspaces) WHERE name=?1 AND value=?2 AND (?3 IS NULL OR EXISTS(SELECT 1 FROM sessions WHERE id=thread AND machine=?1 AND workspace=?2 AND worktree=?3)))",params![name,workspace,worktree],|row|row.get::<_,bool>(0)).map_err(|_|INTERNAL)?{
        return Err(StatusCode::BAD_REQUEST);
    }
    request_inspection(&hub, name, view).await
}

async fn request_inspection(
    hub: &Hub,
    name: String,
    view: project::View,
) -> Result<Json<project::ResultData>, StatusCode> {
    if codex_only()
        && matches!(&view, project::View::LocalHistory { agent, .. } | project::View::Suggestions { agent, .. } if *agent != Agent::Codex)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let (reply, rx) = tokio::sync::oneshot::channel();
    {
        let mut queue = hub.inspections.lock().map_err(|_| INTERNAL)?;
        if queue.get(&name).is_some_and(|item| !item.reply.is_closed()) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let job = project::Request {
            id: uuid::Uuid::new_v4().to_string(),
            view,
        };
        queue.insert(
            name,
            Inspection {
                job,
                reply,
                dispatched: false,
            },
        );
    }
    let data = tokio::time::timeout(std::time::Duration::from_secs(12), rx)
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| INTERNAL)?;
    Ok(Json(data))
}

async fn poll(
    axum::Extension(relay): axum::Extension<Option<devices::Relay>>,
    axum::Extension(web): axum::Extension<Option<Arc<web_push::Push>>>,
    axum::Extension(bot): axum::Extension<Option<telegram::Sender>>,
    Tenant(hub): Tenant,
    axum::extract::State(registry): axum::extract::State<Registry>,
    h: HeaderMap,
    Json(mut request): Json<Poll>,
) -> Reply {
    let name = hub
        .runners
        .get(credential(&h)?)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if codex_only() {
        request.restrict_to_codex();
    }
    let contract = if !request.busy && request.progress.is_none() {
        let owner = registry.values().find(|item| item.owner).ok_or(INTERNAL)?;
        let db = owner.db.lock().map_err(|_| INTERNAL)?;
        (settings::contract(&db, 1)?, settings::contract(&db, 2)?)
    } else {
        (false, false)
    };
    let job = if request.project || request.quotas {
        let mut queue = hub.inspections.lock().map_err(|_| INTERNAL)?;
        if let Some(result) = request.result.take()
            && result.output.len() <= 196608
            && queue.get(name).is_some_and(|item| item.job.id == result.id)
            && let Some(item) = queue.remove(name)
        {
            let _ = item.reply.send(result);
        }
        queue
            .get_mut(name)
            .filter(|item| !item.dispatched && !item.reply.is_closed())
            .filter(|item| {
                if matches!(item.job.view, project::View::Quotas) {
                    request.quotas
                } else if matches!(item.job.view, project::View::ForkSnapshot { .. }) {
                    request.project && request.pinned_fork
                } else if matches!(item.job.view, project::View::CopilotModels { .. }) {
                    request.project && request.copilot_models
                } else if matches!(item.job.view, project::View::GrokModels { .. }) {
                    request.project && request.grok_models
                } else if matches!(item.job.view, project::View::AgyModels) {
                    request.project && request.agy_models
                } else if matches!(item.job.view, project::View::DshModels) {
                    request.project && request.dsh_models
                } else if matches!(item.job.view, project::View::KimiModels) {
                    request.project && request.kimi_models
                } else if matches!(item.job.view, project::View::OpencodeModels { .. }) {
                    request.project && request.opencode_models
                } else if matches!(item.job.view, project::View::ClaudeModels) {
                    request.project && request.claude_models
                } else if matches!(item.job.view, project::View::PiModels) {
                    request.project && request.pi_models
                } else if matches!(item.job.view, project::View::Paths { .. }) {
                    request.project && request.project_paths
                } else {
                    request.project
                }
            })
            .map(|item| {
                item.dispatched = true;
                item.job.clone()
            })
    } else {
        None
    };
    let kimi_quota = request.kimi_quota;
    let Json(mut response) = dispatch(&hub, name, request, relay, bot, web)?;
    if (contract.0 && response["agent"] == "claude") || (contract.1 && response["agent"] == "pi") {
        response["summary_contract"] = json!(true);
    }
    if let Some(mut job) = job {
        if matches!(job.view, project::View::Quotas)
            && kimi_quota
            && hub
                .lock()?
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM disabled_kimi_quota WHERE machine=?1)",
                    [name],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(|_| INTERNAL)?
        {
            job.view = project::View::QuotasWithoutKimi;
        }
        response["project"] = json!(job);
    }
    Ok(Json(response))
}

fn dispatch(
    hub: &Arc<Hub>,
    name: &str,
    request: Poll,
    relay: Option<devices::Relay>,
    bot: Option<telegram::Sender>,
    web: Option<Arc<web_push::Push>>,
) -> Reply {
    if let Some(id) = &request.supervised_instance
        && (request.parallel != Some(1) || uuid::Uuid::parse_str(id).is_err())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let tools = tools::encode(request.tools)?;
    let mut db = hub.lock()?;
    let roots = request
        .workspaces
        .unwrap_or_else(|| vec!["default".to_string()]);
    if roots.is_empty()
        || roots.len() > 64
        || roots
            .iter()
            .any(|key| key.len() > 64 || key.trim().is_empty() || key.chars().any(char::is_control))
        || roots.iter().collect::<std::collections::HashSet<_>>().len() != roots.len()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if request
        .codex_models
        .as_ref()
        .is_some_and(|m| m.len() > 100 || m.iter().any(|s| !valid_model(s)))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if [request.platform.as_deref(), request.version.as_deref()]
        .into_iter()
        .flatten()
        .any(|s| !valid_model(s))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let plan = request.codex_plan
        && request.codex_models.is_some()
        && request.agents.contains(&Agent::Codex);
    if let Some(entries) = &request.catalog {
        let ids = request
            .codex_models
            .as_ref()
            .ok_or(StatusCode::BAD_REQUEST)?;
        if !request.agents.contains(&Agent::Codex)
            || entries.len() != ids.len()
            || entries
                .iter()
                .zip(ids)
                .any(|(m, id)| !m.valid() || &m.id != id)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let catalog = request.catalog.map(|v| json!(v).to_string());
    let models = request.codex_models.map(|m| json!(m).to_string());
    let workspaces = serde_json::to_string(&roots).map_err(|_| INTERNAL)?;
    let agents = serde_json::to_string(&request.agents).map_err(|_| INTERNAL)?;
    let quotas = request.quotas && request.agents.iter().any(Agent::supports_quotas);
    if !db.query_row("SELECT EXISTS(SELECT 1 FROM machines WHERE name=?1 AND agents=?2 AND workspaces=?3 AND codex_models IS ?4 AND worktrees=?5 AND codex_plan=?6 AND quotas=?7 AND opencode_modes=?8 AND fork_snapshot=?9 AND claude_modes=?10 AND codex_tiers=?11 AND opencode_models=?12 AND project=?13 AND kimi_models=?14 AND grok_models=?15 AND supervised_instance IS ?16 AND copilot_modes=?17 AND dsh_models=?18 AND copilot_models=?19 AND agy_models=?20 AND kimi_quota=?21 AND write_isolation=?22 AND seen>=unixepoch()-15)",params![name,agents,workspaces,models,request.worktrees,plan,quotas,request.opencode_modes,request.pinned_fork,request.claude_modes,request.codex_tiers,request.opencode_models,request.project,request.kimi_models,request.grok_models,request.supervised_instance,request.copilot_modes,request.dsh_models,request.copilot_models,request.agy_models,request.kimi_quota,request.write_isolation],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)?{
        db.execute("DELETE FROM agent_catalog WHERE machine=?1",[name]).map_err(|_|INTERNAL)?;
        db.execute("DELETE FROM quota_cache WHERE machine=?1",[name]).map_err(|_|INTERNAL)?;
        db.execute("INSERT INTO broadcast(kind,target) VALUES('machine-updated',?1)",[name]).map_err(|_|INTERNAL)?;
        hub.notify();
    }
    db.execute(
        "INSERT OR REPLACE INTO machines VALUES(?1,?2,unixepoch(),?3,?4,?5,?6,?7,?8,?9,?10,coalesce((SELECT first_seen FROM machines WHERE name=?1),unixepoch()),?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29)",
        params![
            name,
            agents,
            request.project,
            workspaces,
            models,
            request.worktrees,
            plan,
            quotas,request.platform,request.version,catalog,request.opencode_modes,request.pinned_fork,request.claude_modes,request.codex_tiers,request.project_paths,request.codex_fork,request.pi_models,request.claude_models,request.opencode_models,request.kimi_models,request.grok_models,request.supervised_instance,request.copilot_modes,request.dsh_models,request.copilot_models,request.agy_models,request.kimi_quota,request.write_isolation
        ],
    )
    .map_err(|_| INTERNAL)?;
    if let Some(report) = request.report {
        if report.output.len() > 196608 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let tx = db.transaction().map_err(|_| INTERNAL)?;
        let usage = report.usage.filter(|u| {
            u.cache_read_tokens
                .checked_add(u.cache_creation_tokens)
                .is_some_and(|n| n <= u.input_tokens)
        });
        if request.steer_ack.is_some() && tx.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND machine=?2 AND state='running')",params![report.id,name],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)? {
            steer::settle(&tx, &report.id, request.steer_ack.as_ref())?;
        }
        let updated = tx.execute(
            "UPDATE sessions SET state=?1,output=?2,unread=1,usage=?5,tools=?6 WHERE id=?3 AND machine=?4 AND state='running'",
            params![
                if report.success { "done" } else { "failed" },
                report.output,
                report.id,
                name,
                usage.as_ref().map(|u|json!(u).to_string()),tools
            ],
        )
        .map_err(|_| INTERNAL)?;
        if updated == 1 && report.success {
            if let Some(turn) = report.codex_turn.as_deref().filter(|turn| {
                !turn.is_empty() && turn.len() <= 256 && !turn.chars().any(char::is_control)
            }) {
                tx.execute("INSERT INTO codex_turns(task,turn,total) SELECT id,?2,usage FROM sessions WHERE id=?1 AND agent='codex'",params![report.id,turn]).map_err(|_|INTERNAL)?;
            }
            if !report.resolved_questions.is_empty()
                && report.resolved_questions.len() <= 128
                && let Some(native) = report.resume.as_deref()
            {
                tx.execute(
                    "DELETE FROM optional_questions WHERE task IN (
                    SELECT old.id FROM sessions old JOIN sessions active ON active.thread=old.thread
                    JOIN sessions root ON root.id=old.thread
                    WHERE active.id=?1 AND root.agent='codex' AND root.native=?2)
                    AND details->>'id' IN (SELECT value FROM json_each(?3))",
                    params![
                        report.id,
                        native,
                        json!(report.resolved_questions).to_string()
                    ],
                )
                .map_err(|_| INTERNAL)?;
            }
            for ask in report.questions.iter().take(32) {
                if !ask.question
                    || ask.details.len() > 16384
                    || uuid::Uuid::parse_str(&ask.key).is_err()
                {
                    continue;
                }
                let Ok(item) = serde_json::from_str::<Value>(&ask.details) else {
                    continue;
                };
                if item["isBlocking"] != false
                    || !item["id"].is_string()
                    || !item["question"].is_string()
                    || item["isSecret"] == true
                {
                    continue;
                }
                // A stale running-turn dialog must never authorize starting a new turn.
                tx.execute(
                    "INSERT OR IGNORE INTO optional_questions(task,key,details)
                    SELECT id,?4,?3 FROM sessions WHERE id=?1 AND agent='codex'
                    AND NOT EXISTS(SELECT 1 FROM approvals WHERE task=?1 AND key=?2 AND allow=0)",
                    params![
                        report.id,
                        ask.key,
                        ask.details,
                        uuid::Uuid::new_v4().to_string()
                    ],
                )
                .map_err(|_| INTERNAL)?;
            }
        }
        if updated == 1 {
            let thread: String = tx
                .query_row(
                    "SELECT thread FROM sessions WHERE id=?1",
                    [&report.id],
                    |r| r.get(0),
                )
                .map_err(|_| INTERNAL)?;
            if !report.output.is_empty() {
                messages::received(&tx, &thread, &format!("reply:{}", report.id))?;
            }
            messages::publish(
                &tx,
                &thread,
                json!({"type":"session-ended","sessionId":thread,"reason":if report.success {"completed"}else{"error"}}),
            )?;
            graph::ingest(hub, &tx, &report.id, &report.output)?;
        }
        if updated == 1
            && let Some(usage) = usage
        {
            activity::codex_delta(&tx, &report.id, &usage).map_err(|_| INTERNAL)?;
        }
        if updated == 1
            && let Some(id) = report.resume.filter(|id| !id.is_empty() && id.len() <= 512)
        {
            if report.success && history::local_id(Agent::Claude, &id) {
                import::rotate_claude(&tx, name, &report.id, &id)?;
                tx.execute("UPDATE codex_continuations SET native=?1
                    WHERE thread=(SELECT thread FROM sessions WHERE id=?2 AND agent='codex')
                    AND machine=?3 AND native IS NULL
                    AND NOT EXISTS(SELECT 1 FROM sessions WHERE machine=?3 AND agent='codex' AND native=?1)
                    AND NOT EXISTS(SELECT 1 FROM codex_continuations WHERE machine=?3 AND native=?1)",
                    params![id,report.id,name]).map_err(|_|INTERNAL)?;
            }
            tx.execute("UPDATE sessions SET native=?1 WHERE id=(SELECT thread FROM sessions WHERE id=?2) AND native IS NULL AND (agent NOT IN ('codex','claude','pi') OR ?3)",
                params![id,report.id,uuid::Uuid::parse_str(&id).is_ok()]).map_err(|_|INTERNAL)?;
        }
        tx.commit().map_err(|_| INTERNAL)?;
        hub.notify();
        if updated == 1 && report.success {
            if let Some(relay) = relay {
                relay.notify(hub, &db, &report.id, None);
            }
            if let Some(web) = web {
                web.notify(hub, &db);
            }
            if let Some(bot) = bot {
                bot.notify(hub, &db, &report.id, None);
            }
        }
        return Ok(Json(Value::Null));
    }
    if let Some(progress) = request.progress {
        if progress.output.len() > 196608 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if db
            .execute(
                "UPDATE sessions SET output=?1,tools=?4,steerable=?5 WHERE id=?2 AND machine=?3 AND state='running'",
                params![progress.output, progress.id, name,tools,progress.steerable],
            )
            .map_err(|_| INTERNAL)?
            == 0
        {
            return Ok(Json(json!({"stop":progress.id})));
        }
        if let Some(options) = progress.effort_options.filter(acp::EffortOptions::valid) {
            db.execute(
                "INSERT OR REPLACE INTO live_efforts VALUES(?1,?2)",
                params![
                    progress.id,
                    serde_json::to_string(&options).map_err(|_| INTERNAL)?
                ],
            )
            .map_err(|_| INTERNAL)?;
        } else {
            db.execute("DELETE FROM live_efforts WHERE task=?1", [&progress.id])
                .map_err(|_| INTERNAL)?;
        }
        hub.notify();
        steer::settle(&db, &progress.id, request.steer_ack.as_ref())?;
        if let Some(ask) = progress.ask {
            if ask.details.len() > 16384 || uuid::Uuid::parse_str(&ask.key).is_err() {
                return Err(StatusCode::BAD_REQUEST);
            }
            if !ask.question
                && db
                    .query_row(
                        "SELECT deny_tools FROM sessions WHERE id=?1",
                        [&progress.id],
                        |r| r.get::<_, bool>(0),
                    )
                    .map_err(|_| INTERNAL)?
            {
                return Ok(Json(json!({"key":ask.key,"allow":false,"answer":null})));
            }
            let changed = db.execute(
                "INSERT INTO approvals(task,key,details,question) VALUES(?1,?2,?3,?4)
                ON CONFLICT(task) DO UPDATE SET key=?2,details=?3,question=?4,allow=NULL,answer=NULL WHERE key!=?2",
                params![progress.id, ask.key, ask.details,ask.question],
            )
            .map_err(|_| INTERNAL)?;
            db.execute("INSERT OR IGNORE INTO waits(task,key,start,tool)
                VALUES(?1,?2,unixepoch()*1000,CASE WHEN json_valid(?3) THEN substr(json_extract(?3,'$.title'),1,200) END)",
                params![progress.id,ask.key,ask.details]).map_err(|_|INTERNAL)?;
            let (allow,answer):(Option<bool>,Option<String>) = db
                .query_row(
                    "SELECT allow,answer FROM approvals WHERE task=?1 AND key=?2 AND details=?3 AND question=?4",
                    params![progress.id, ask.key, ask.details,ask.question],
                    |r| Ok((r.get(0)?,r.get(1)?)),
                )
                .map_err(|_| StatusCode::CONFLICT)?;
            if changed == 1 {
                if let Some(relay) = relay {
                    relay.notify(hub, &db, &progress.id, Some(&ask));
                }
                if let Some(web) = web {
                    web.notify(hub, &db);
                }
                if let Some(bot) = bot {
                    bot.notify(hub, &db, &progress.id, Some(&ask));
                }
            }
            return Ok(Json(json!({"key":ask.key,"allow":allow,"answer":answer})));
        }
        db.execute("DELETE FROM approvals WHERE task=?1", [&progress.id])
            .map_err(|_| INTERNAL)?;
        if progress.steerable {
            let next=query(&db,"SELECT json_object('id',id,'text',body) FROM steering WHERE task=?1 AND state='pending'",[&progress.id])?.pop();
            if let Some(next) = next {
                return Ok(Json(json!({"steer":next})));
            }
        }
        return Ok(Json(Value::Null));
    }
    if request.busy {
        return Ok(Json(Value::Null));
    }
    if let Some(instance)=request.supervised_instance && db.query_row(
        "SELECT EXISTS(SELECT 1 FROM runner_restarts WHERE machine=?1 AND instance=?2 AND expires>unixepoch())",
        params![name,instance],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)? {
        return Ok(Json(json!({"restart":instance})));
    }
    if jobs::wake(&mut db, name)? {
        hub.notify();
    }
    if receipts::deliver(&mut db, name, request.parallel.unwrap_or(1).clamp(1, 4))? {
        hub.notify();
    }
    let nonce = request.peers.then(|| uuid::Uuid::new_v4().to_string());
    let mut task=db.query_row("UPDATE sessions SET state='running',started=unixepoch(),peer_nonce=?5 WHERE rowid=(
        SELECT s.rowid FROM sessions s JOIN sessions r ON r.id=s.thread
        WHERE s.machine=?1 AND s.state='queued' AND (s.plan=0 OR ?6) AND coalesce(s.scheduled,0)<=unixepoch()
        AND s.workspace IN (SELECT value FROM json_each(?4)) AND (s.thread=s.id OR r.native IS NOT NULL OR r.state='waiting') AND s.agent IN (SELECT value FROM json_each(?2))
        AND (?10 OR NOT EXISTS(SELECT 1 FROM codex_tiers WHERE thread=s.thread))
        AND (CASE s.agent WHEN 'claude' THEN ?9 WHEN 'copilot' THEN ?11 ELSE ?8 END OR NOT EXISTS(SELECT 1 FROM opencode_modes WHERE thread=s.thread))
        AND (?7 OR NOT EXISTS(SELECT 1 FROM codex_continuations WHERE thread=s.thread AND native IS NULL))
        AND (SELECT count(*) FROM sessions WHERE machine=?1 AND state='running')<?3
        AND NOT EXISTS(SELECT 1 FROM sessions busy JOIN sessions owner ON owner.id=busy.thread
          WHERE busy.state='running' AND (busy.thread=s.thread OR
          (r.worktree IS NOT NULL AND owner.machine=r.machine AND owner.worktree=r.worktree)))
        ORDER BY s.priority DESC,s.rowid LIMIT 1)
        RETURNING id,agent,coalesce(translated,prompt),coalesce((SELECT native FROM codex_continuations WHERE thread=sessions.thread),(SELECT native FROM sessions root WHERE root.id=sessions.thread)),model,effort,files,workspace,fast,(SELECT worktree FROM sessions root WHERE root.id=sessions.thread),plan,
        worktree IS NOT NULL AND branch IS NOT NULL AND coalesce(branch->>'$.options.workspace','current')='current'",params![name,agents,request.parallel.unwrap_or(1).clamp(1,4),workspaces,nonce,plan,request.codex_fork,request.opencode_modes,request.claude_modes,request.codex_tiers,request.copilot_modes],|r|Ok(json!({"reuse_worktree":r.get::<_,bool>(11)?,"plan":r.get::<_,bool>(10)?,"worktree":r.get::<_,Option<String>>(9)?,"fast":r.get::<_,bool>(8)?,"workspace":r.get::<_,String>(7)?,"id":r.get::<_,String>(0)?,"agent":r.get::<_,String>(1)?,"prompt":r.get::<_,String>(2)?,"resume":r.get::<_,Option<String>>(3)?,"model":r.get::<_,Option<String>>(4)?,"effort":r.get::<_,Option<String>>(5)?,"files":r.get::<_,String>(6).and_then(|s|serde_json::from_str::<Value>(&s).map_err(|_|rusqlite::Error::InvalidQuery))?}))).optional().map_err(|_|INTERNAL)?;
    if let Some(task) = &mut task {
        if matches!(
            task["agent"].as_str(),
            Some("opencode" | "claude" | "copilot")
        ) {
            let mode:Option<String>=db.query_row("SELECT mode FROM opencode_modes m JOIN sessions s ON m.thread=s.thread WHERE s.id=?1",[task["id"].as_str().ok_or(INTERNAL)?],|r|r.get(0)).optional().map_err(|_|INTERNAL)?;
            if let Some(mode) = mode {
                if task["agent"] == "copilot" {
                    task["copilot_plan"] = json!(mode == "plan");
                } else {
                    let key = if task["agent"] == "claude" {
                        "claude_mode"
                    } else {
                        "opencode_mode"
                    };
                    task[key] = json!(mode);
                }
            }
        }
        if request.codex_tiers && task["agent"] == "codex" && task["fast"] == false {
            let standard:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM codex_tiers t JOIN sessions s ON t.thread=s.thread WHERE s.id=?1)",[task["id"].as_str().ok_or(INTERNAL)?],|r|r.get(0)).map_err(|_|INTERNAL)?;
            if standard {
                task["standard_tier"] = json!(true);
            }
        }
        if request.codex_fork && task["agent"] == "codex" && task["resume"].is_string() {
            // Preserve the imported native ID for discovery. Only the private fork receives new turns.
            let id = task["id"].as_str().ok_or(INTERNAL)?;
            db.execute("INSERT OR IGNORE INTO codex_continuations(thread,machine)
                SELECT i.thread,s.machine FROM sessions s JOIN imported i ON i.thread=s.thread WHERE s.id=?1",[id]).map_err(|_|INTERNAL)?;
            let fork:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM codex_continuations c JOIN sessions s ON s.thread=c.thread WHERE s.id=?1 AND c.native IS NULL)",[id],|r|r.get(0)).map_err(|_|INTERNAL)?;
            if fork {
                task["codex_fork"] = json!(true);
            }
        }
        if let Some(nonce) = nonce {
            let id = task["id"].as_str().ok_or(INTERNAL)?;
            let writes = db
                .query_row("SELECT peer_writes FROM sessions WHERE id=?1", [id], |r| {
                    r.get::<_, bool>(0)
                })
                .map_err(|_| INTERNAL)?;
            task["peer_token"] = json!(peer::issue(hub, id, &nonce, writes));
        }
        hub.notify();
    }
    Ok(Json(task.unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Namespace {
    token: String,
    runners: HashMap<String, String>,
}

fn open(path: &str, name: &str, namespace: Namespace) -> Result<Arc<Hub>, Error> {
    let Namespace {
        token,
        runners: config,
    } = namespace;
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // New databases may hold private chat and device registration secrets.
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path)?;
    }
    let db = Connection::open(path)?;
    db.execute_batch("CREATE TEMP TABLE terminal_control(thread TEXT PRIMARY KEY,ticket TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TEMP TABLE telegram_reviews(chat INTEGER PRIMARY KEY,nonce TEXT NOT NULL,task TEXT NOT NULL,key TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TEMP TABLE approvals(task TEXT PRIMARY KEY,key TEXT NOT NULL,details TEXT NOT NULL,allow INTEGER,question INTEGER NOT NULL,answer TEXT);
        CREATE TEMP TRIGGER revoke_terminal_reviews AFTER INSERT ON terminal_control BEGIN
            DELETE FROM telegram_reviews WHERE task IN (SELECT id FROM sessions WHERE thread=NEW.thread);
        END;
        CREATE TEMP TRIGGER clear_review AFTER DELETE ON approvals BEGIN DELETE FROM telegram_reviews WHERE task=OLD.task; END;
        CREATE TEMP TRIGGER replace_review AFTER UPDATE ON approvals BEGIN DELETE FROM telegram_reviews WHERE task=OLD.task; END;
        CREATE TEMP TABLE agent_catalog(machine TEXT,agent TEXT,models TEXT NOT NULL,fetched INTEGER NOT NULL,PRIMARY KEY(machine,agent));
        CREATE TEMP TABLE quota_cache(machine TEXT PRIMARY KEY,data TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TEMP TABLE machines(name TEXT PRIMARY KEY, agents TEXT, seen INTEGER,project INTEGER,workspaces TEXT,codex_models TEXT,worktrees INTEGER,codex_plan INTEGER,quotas INTEGER,platform TEXT,version TEXT,first_seen INTEGER,catalog TEXT,opencode_modes INTEGER,fork_snapshot INTEGER,claude_modes INTEGER,codex_tiers INTEGER,project_paths INTEGER,codex_fork INTEGER,pi_models INTEGER,claude_models INTEGER,opencode_models INTEGER,kimi_models INTEGER,grok_models INTEGER,supervised_instance TEXT,copilot_modes INTEGER,dsh_models INTEGER,copilot_models INTEGER,agy_models INTEGER,kimi_quota INTEGER,write_isolation INTEGER);
        CREATE TEMP TABLE live_efforts(task TEXT PRIMARY KEY,body TEXT NOT NULL);
        CREATE TEMP TABLE title_requests(thread TEXT,started INTEGER,active INTEGER);
        CREATE TEMP TABLE runner_restarts(machine TEXT PRIMARY KEY,instance TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS disabled_kimi_quota(machine TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS machine_labels(machine TEXT PRIMARY KEY,label TEXT,version INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,machine TEXT,agent TEXT,prompt TEXT,
        state TEXT DEFAULT 'queued', created INTEGER DEFAULT(unixepoch()), started INTEGER,output TEXT DEFAULT '');")?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 0 {
        db.execute_batch(
            "BEGIN IMMEDIATE;
          ALTER TABLE sessions ADD COLUMN thread TEXT;
          ALTER TABLE sessions ADD COLUMN native TEXT;
          ALTER TABLE sessions ADD COLUMN title TEXT;
          ALTER TABLE sessions ADD COLUMN archived INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN scheduled INTEGER;
          UPDATE sessions SET thread=id;
          CREATE INDEX sessions_thread ON sessions(thread);
          CREATE INDEX sessions_state ON sessions(state,machine);
          PRAGMA user_version=1;
          COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 1 {
        db.execute_batch(
            "BEGIN IMMEDIATE;
          ALTER TABLE sessions ADD COLUMN unread INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN model TEXT;
          ALTER TABLE sessions ADD COLUMN effort TEXT;
          PRAGMA user_version=2;
          COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 2 {
        db.execute_batch("BEGIN IMMEDIATE;
        ALTER TABLE sessions ADD COLUMN ended INTEGER;
        CREATE TABLE waits(task TEXT,key TEXT,start INTEGER,finish INTEGER,tool TEXT,PRIMARY KEY(task,key));
        CREATE TRIGGER task_ended AFTER UPDATE OF state ON sessions
        WHEN OLD.state='running' AND NEW.state!='running' BEGIN
            UPDATE sessions SET ended=unixepoch() WHERE id=NEW.id;
            UPDATE waits SET finish=unixepoch()*1000 WHERE task=NEW.id AND finish IS NULL;
        END;
        CREATE TRIGGER task_removed AFTER DELETE ON sessions BEGIN
            DELETE FROM waits WHERE task=OLD.id;
        END;
        PRAGMA user_version=3;
        COMMIT;")?;
    }
    db.execute_batch("UPDATE waits SET finish=unixepoch()*1000 WHERE finish IS NULL;")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS scratch(thread TEXT REFERENCES sessions(id) ON DELETE CASCADE,id TEXT,body TEXT,created INTEGER,updated INTEGER,PRIMARY KEY(thread,id));
        PRAGMA foreign_keys=ON;")?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 3 {
        db.execute_batch(
            "BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN priority INTEGER NOT NULL DEFAULT 0;
          PRAGMA user_version=4; COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 4 {
        db.execute_batch(
            "BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN files TEXT NOT NULL DEFAULT '[]';
          PRAGMA user_version=5; COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 5 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN workspace TEXT NOT NULL DEFAULT 'default';
          PRAGMA user_version=6; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 6 {
        db.execute_batch(
            "BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN usage TEXT;
          PRAGMA user_version=7; COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 7 {
        db.execute_batch("BEGIN IMMEDIATE;
          ALTER TABLE sessions ADD COLUMN head INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN revision INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN read_rev INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN read_version INTEGER NOT NULL DEFAULT 0;
          ALTER TABLE sessions ADD COLUMN manual INTEGER NOT NULL DEFAULT 0;
          -- Pre-revision history is a read baseline. Existing approvals are independent.
          CREATE TRIGGER readable AFTER UPDATE OF output,state ON sessions
          WHEN (NEW.state='running' AND NEW.output!='' AND OLD.revision=0)
             OR (OLD.state='running' AND NEW.state IN ('done','failed','interrupted') AND NEW.output!='')
          BEGIN
            UPDATE sessions SET head=head+1 WHERE id=NEW.thread;
            UPDATE sessions SET revision=(SELECT head FROM sessions WHERE id=NEW.thread) WHERE id=NEW.id;
          END;
          PRAGMA user_version=8; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 8 {
        let tx = db.unchecked_transaction()?;
        tx.execute_batch("ALTER TABLE sessions ADD COLUMN codex_total TEXT;")?;
        {
            let mut prior=tx.prepare("SELECT id,usage FROM sessions WHERE agent='codex' AND usage IS NOT NULL ORDER BY thread,ended,revision,rowid")?;
            let mut rows = prior.query([])?;
            while let Some(row) = rows.next()? {
                let usage = serde_json::from_str::<Usage>(&row.get::<_, String>(1)?)?;
                activity::codex_delta(&tx, &row.get::<_, String>(0)?, &usage)?;
            }
        }
        tx.execute_batch("PRAGMA user_version=9;")?;
        tx.commit()?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 9 {
        db.execute_batch(
            "BEGIN IMMEDIATE;
          ALTER TABLE sessions ADD COLUMN leader TEXT REFERENCES sessions(id) ON DELETE SET NULL;
          CREATE INDEX sessions_leader ON sessions(leader);
          PRAGMA user_version=10; COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 10 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN tools TEXT NOT NULL DEFAULT '[]'; PRAGMA user_version=11; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 11 {
        db.execute_batch("BEGIN IMMEDIATE;
        ALTER TABLE sessions ADD COLUMN steerable INTEGER NOT NULL DEFAULT 0;
        CREATE TABLE steering(id TEXT PRIMARY KEY,task TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,body TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'pending');
        CREATE INDEX steering_task ON steering(task); PRAGMA user_version=12; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 12 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN fast INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=13; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 13 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN worktree TEXT; PRAGMA user_version=14; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 14 {
        db.execute_batch(
            "BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN branch_key TEXT;
          ALTER TABLE sessions ADD COLUMN branch TEXT;
          CREATE UNIQUE INDEX session_branch_key ON sessions(branch_key);
          PRAGMA user_version=15; COMMIT;",
        )?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 15 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN peer_nonce TEXT; PRAGMA user_version=16; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 16 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN peer_writes INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE sessions ADD COLUMN peer_sent INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=17; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 17 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN title_locked INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=18; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 18 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN deny_tools INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=19; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 19 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE steering ADD COLUMN accepted_at INTEGER; PRAGMA user_version=20; COMMIT;")?;
    }
    db.execute_batch("CREATE TEMP TABLE pairing(id INTEGER PRIMARY KEY,digest BLOB NOT NULL,expires INTEGER NOT NULL);")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS message_keys(thread TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,local TEXT NOT NULL,delivery TEXT UNIQUE NOT NULL,hash BLOB NOT NULL,PRIMARY KEY(thread,local));")?;
    uploads::init(&db)?;
    messages::init(&db)?;
    scratch::init(&db)?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 23 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN plan INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=24; COMMIT;")?;
    }
    devices::init(&db)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS web_push(endpoint TEXT PRIMARY KEY,binding TEXT NOT NULL, revision TEXT UNIQUE NOT NULL)")?;
    graph::init(&db)?;
    receipts::init(&db)?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 25 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN manual_summary TEXT; PRAGMA user_version=26; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 26 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN translate_input INTEGER; ALTER TABLE sessions ADD COLUMN translated TEXT; PRAGMA user_version=27; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 27 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN summary_updated INTEGER; PRAGMA user_version=28; COMMIT;")?;
    }
    db.execute_batch("CREATE TABLE IF NOT EXISTS desktop_views(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,machine TEXT NOT NULL,native TEXT NOT NULL,UNIQUE(machine,native));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS claude_previous(machine TEXT NOT NULL,native TEXT NOT NULL,thread TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,PRIMARY KEY(machine,native));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS codex_turns(task TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,turn TEXT NOT NULL);")?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 28 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE codex_turns ADD COLUMN total TEXT;
            UPDATE codex_turns SET total=(SELECT r.codex_total FROM sessions t JOIN sessions r ON r.id=t.thread
                WHERE t.id=codex_turns.task AND NOT EXISTS(SELECT 1 FROM sessions WHERE thread=t.thread AND rowid>t.rowid));
            PRAGMA user_version=29; COMMIT;")?;
    }
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 29 {
        db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN launch_plan INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=30; COMMIT;")?;
    }
    writes::init(&db)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS codex_starts(machine TEXT NOT NULL,request TEXT NOT NULL,thread TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,options TEXT NOT NULL,PRIMARY KEY(machine,request));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS codex_continuations(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,machine TEXT NOT NULL,native TEXT,UNIQUE(machine,native));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS imported(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE);")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS optional_questions(task TEXT REFERENCES sessions(id) ON DELETE CASCADE,key TEXT,details TEXT NOT NULL,PRIMARY KEY(task,key));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS job_wakes(thread TEXT REFERENCES sessions(id) ON DELETE CASCADE,name TEXT,run TEXT,prompt TEXT,settled INTEGER,PRIMARY KEY(thread,name,run));")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS session_jobs(thread TEXT REFERENCES sessions(id) ON DELETE CASCADE,name TEXT,body TEXT NOT NULL,PRIMARY KEY(thread,name));")?;
    if path == "funfleet.sqlite" {
        db.execute_batch("CREATE TABLE IF NOT EXISTS translation_default(id INTEGER PRIMARY KEY,enabled INTEGER NOT NULL); INSERT OR IGNORE INTO translation_default VALUES(1,0);")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS summary_contract(id INTEGER PRIMARY KEY,enabled INTEGER NOT NULL); INSERT OR IGNORE INTO summary_contract VALUES(1,0),(2,0);")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS chat_summary(id INTEGER PRIMARY KEY,enabled INTEGER NOT NULL); INSERT OR IGNORE INTO chat_summary VALUES(1,0);")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS follow_up(id INTEGER PRIMARY KEY, mode TEXT NOT NULL); INSERT OR IGNORE INTO follow_up VALUES(1,'queue');")?;
        github::init(&db)?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS pr_awareness(id INTEGER PRIMARY KEY,enabled INTEGER NOT NULL); INSERT OR IGNORE INTO pr_awareness VALUES(1,0);")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS telegram_notices(chat INTEGER PRIMARY KEY,scope TEXT NOT NULL,bot TEXT NOT NULL); CREATE TABLE IF NOT EXISTS telegram_updates(id INTEGER PRIMARY KEY,received INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS telegram_bindings(telegram_id INTEGER PRIMARY KEY,namespace TEXT NOT NULL);")?;
        if !db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('telegram_notices') WHERE name='last_update')",[],|r|r.get::<_,bool>(0))? {
            db.execute_batch("BEGIN;
                ALTER TABLE telegram_notices ADD COLUMN issued INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE telegram_notices ADD COLUMN last_update INTEGER NOT NULL DEFAULT -1;
                COMMIT;")?;
        }
        if !db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('telegram_bindings') WHERE name='scope')",[],|r|r.get::<_,bool>(0))? {
            db.execute_batch("ALTER TABLE telegram_bindings ADD COLUMN scope TEXT;")?;
        }
        db.execute_batch("CREATE TABLE IF NOT EXISTS title_settings(id INTEGER PRIMARY KEY, policy TEXT NOT NULL);
            INSERT OR IGNORE INTO title_settings VALUES(1,'allow_rename');")?;
        db.execute_batch(r#"CREATE TABLE IF NOT EXISTS hub_settings(id INTEGER PRIMARY KEY,defaults TEXT NOT NULL);
            INSERT OR IGNORE INTO hub_settings VALUES(1,'{"agent":"claude","models":{},"permissionMode":"default"}');"#)?;
    }
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS read_scope(id INTEGER PRIMARY KEY, scope TEXT NOT NULL);",
    )?;
    db.execute(
        "INSERT OR IGNORE INTO read_scope VALUES(1,?1)",
        [uuid::Uuid::new_v4().to_string()],
    )?;
    let read_scope = db.query_row("SELECT scope FROM read_scope WHERE id=1", [], |r| r.get(0))?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS codex_plans(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE);
        CREATE TEMP TRIGGER forget_efforts AFTER UPDATE OF state ON sessions
        WHEN OLD.state='running' AND NEW.state!='running' BEGIN DELETE FROM live_efforts WHERE task=OLD.id; END;
        CREATE TEMP TRIGGER finish_first_turn AFTER UPDATE OF state ON sessions
        WHEN OLD.state='running' AND NEW.state!='running' AND NEW.thread!=NEW.id BEGIN
            UPDATE sessions SET state='anchor' WHERE id=NEW.thread AND state='waiting';
        END;
        CREATE TEMP TRIGGER plan_wakes AFTER INSERT ON sessions
        WHEN (NEW.id GLOB 'job-wake:*' OR NEW.id GLOB 'hapi-receipt:*') AND EXISTS(SELECT 1 FROM codex_plans WHERE thread=NEW.thread)
        BEGIN UPDATE sessions SET plan=1 WHERE id=NEW.id; END;")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS codex_tiers(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,tier TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS session_config(
        thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,model TEXT,effort TEXT);
        CREATE TEMP TRIGGER fast_wakes AFTER INSERT ON sessions
        WHEN (NEW.id GLOB 'job-wake:*' OR NEW.id GLOB 'hapi-receipt:*') AND EXISTS(SELECT 1 FROM codex_tiers WHERE thread=NEW.thread AND tier='fast')
        BEGIN UPDATE sessions SET fast=1 WHERE id=NEW.id; END;
        CREATE TEMP TRIGGER configure_wakes AFTER INSERT ON sessions
        WHEN (NEW.id GLOB 'job-wake:*' OR NEW.id GLOB 'hapi-receipt:*') AND EXISTS(SELECT 1 FROM session_config WHERE thread=NEW.thread)
        BEGIN UPDATE sessions SET (model,effort)=(SELECT model,effort FROM session_config WHERE thread=NEW.thread) WHERE id=NEW.id; END;")?;
    // Keep the original table name for existing databases. Both permission modes are per thread.
    db.execute_batch("CREATE TABLE IF NOT EXISTS opencode_modes(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,mode TEXT NOT NULL);")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS display_links(task TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,body TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS external_refs(thread TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,body TEXT NOT NULL);")?;
    sync::init(&db)?;
    Ok(Arc::new(Hub {
        account: identity::Account::load(
            &db,
            path == "funfleet.sqlite"
                && (identity::casdoor_only()? || env::var_os("FUNFLEET_TEAM_ORIGIN").is_none()),
        )?,
        read_scope,
        namespace: name.to_owned(),
        signer: ring::hmac::Key::generate(
            ring::hmac::HMAC_SHA256,
            &ring::rand::SystemRandom::new(),
        )
        .map_err(|_| "could not generate Hub signing key")?,
        owner: path == "funfleet.sqlite",
        inspections: Mutex::new(HashMap::new()),
        screens: Mutex::new(HashMap::new()),
        subscriptions: Mutex::new(HashMap::new()),
        db: Mutex::new(db),
        generation: uuid::Uuid::new_v4(),
        changes: tokio::sync::watch::channel(0).0,
        token,
        runners,
    }))
}

pub async fn hub() -> Result<(), Error> {
    hub_with_relay(false).await
}
pub async fn hub_with_relay(relay: bool) -> Result<(), Error> {
    let port = match env::var("FUNFLEET_PORT") {
        Err(env::VarError::NotPresent) => 7310,
        Ok(value) if value.bytes().all(|c| c.is_ascii_digit()) => value
            .parse::<std::num::NonZeroU16>()
            .map_err(|_| "FUNFLEET_PORT must be 1..65535")?
            .get(),
        _ => return Err("FUNFLEET_PORT must be 1..65535".into()),
    };
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    let default = Namespace {
        token: env::var("FUNFLEET_TOKEN")?,
        runners: serde_json::from_str(&env::var("FUNFLEET_RUNNERS")?)?,
    };
    let mut hubs = vec![open("funfleet.sqlite", "default", default)?];
    let hub_id = {
        let db = hubs[0].db.lock().map_err(|_| "hub locked")?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS hub_identity(id INTEGER PRIMARY KEY, public_id TEXT NOT NULL);")?;
        db.execute(
            "INSERT OR IGNORE INTO hub_identity VALUES(1,?1)",
            [uuid::Uuid::new_v4().to_string()],
        )?;
        let id: String =
            db.query_row("SELECT public_id FROM hub_identity WHERE id=1", [], |r| {
                r.get(0)
            })?;
        uuid::Uuid::parse_str(&id)?
    };
    if let Ok(config) = env::var("FUNFLEET_NAMESPACES") {
        let extra: HashMap<String, Namespace> = serde_json::from_str(&config)?;
        for (name, namespace) in extra {
            if name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            {
                return Err("invalid namespace name".into());
            }
            let ns = if name == "default" {
                "extra:default"
            } else {
                &name
            };
            hubs.push(open(&format!("funfleet-{name}.sqlite"), ns, namespace)?);
        }
    }
    let exclusive = identity::casdoor_only()?;
    let mut passkey_routes = Router::new();
    if !exclusive && let Ok(raw) = env::var("FUNFLEET_PASSKEY_ORIGIN") {
        let db = hubs[0].db.lock().map_err(|_| "hub locked")?;
        let service = passkeys::init(&db, &raw)?;
        passkey_routes = passkey_routes
            .route("/api/passkeys", get(passkeys::list))
            .route(
                "/api/passkeys/{id}",
                axum::routing::delete(passkeys::remove),
            )
            .route("/api/passkey/local/register/start", post(passkeys::enroll))
            .route("/api/passkey/local/register/finish", post(passkeys::save))
            .route("/api/passkey/local/login/start", post(passkeys::start))
            .route("/api/passkey/local/login/finish", post(passkeys::finish))
            .route("/api/passkey/local/logout", post(passkeys::logout))
            .route(
                "/api/passkey/browser/login/start",
                post(passkeys::browser::login),
            )
            .route(
                "/api/passkey/browser/register/start",
                post(passkeys::browser::enroll),
            )
            .route(
                "/api/passkey/browser/complete",
                post(passkeys::browser::complete),
            )
            .route(
                "/api/passkey/browser/exchange",
                post(passkeys::browser::exchange),
            )
            .route("/passkey/callback", get(passkeys::browser::page))
            .route("/passkey/prompt", get(passkeys::browser::page))
            .layer(axum::extract::DefaultBodyLimit::max(128 * 1024))
            .layer(axum::Extension(service));
    }
    let allow_rename = {
        let db = hubs[0].db.lock().map_err(|_| "hub locked")?;
        settings::policy(&db).map_err(|_| "missing title policy")? == "allow_rename"
    };
    if allow_rename {
        for hub in &hubs {
            let db = hub.db.lock().map_err(|_| "hub locked")?;
            settings::clear_auto_locks(&db)?;
        }
    }
    let owner_hub = hubs[0].clone();
    let mut registry = HashMap::new();
    for hub in hubs {
        for key in std::iter::once(&hub.token).chain(hub.runners.keys()) {
            if registry.insert(key.clone(), hub.clone()).is_some() {
                return Err("duplicate namespace credential".into());
            }
        }
    }
    let registry = Arc::new(registry);
    // Machine routes always use their own credentials, independent of the
    // configured user login provider.
    let machines = Router::new()
        .route(
            "/health",
            get(move || async move {
                Json(json!({"status":"ok","protocolVersion":1,"hubId":hub_id.to_string(),"capabilities":{}}))
            }),
        )
        .route("/api/v1/peer", post(peer::tool))
        .route("/api/v2/runner/writes/reconcile",post(writes::reconcile))
        .route("/api/v2/runner/writes/claim",post(writes::claim))
        .route("/api/v2/runner/writes/{id}/report",post(writes::report))
        .route("/api/v1/runner/import", post(import::ingest))
        .route("/api/v1/runner/import-desktop",post(import::ingest))
        .route("/api/v1/runner/import-tools",post(import::ingest))
        .route("/api/v1/runner/import-images",post(import::ingest))
        .route("/api/v1/runner/import-workspace", post(import::ingest))
        .route("/api/v1/runner", get(machine::status))
        .route("/api/v1/runner/sessions/{id}/stop", post(machine::stop))
        .route("/api/v1/poll", post(poll))
        .with_state(registry.clone());
    let login = passkey_routes
        .route("/api/auth", post(auth::exchange))
        .route("/api/pairing", post(auth::pairing))
        .route("/api/bind", post(telegram::bind))
        .route(
            "/api/telegram/webhook",
            post(telegram::webhook).layer(axum::extract::DefaultBodyLimit::max(65536)),
        )
        .route_layer(axum::middleware::map_response(auth::private_response));
    let app = Router::new()
        .route(
            "/api/settings/github-credential",
            get(github::get)
                .put(github::put)
                .delete(github::clear)
                .layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            "/api/settings/github-credential/recheck",
            post(github::recheck),
        )
        .route_layer(axum::middleware::map_response(auth::private_response))
        .merge(if exclusive { Router::new() } else { login })
        .nest("/api/work-graph", graph::routes())
        .route("/api/sessions/{id}/jobs", get(jobs::list))
        .route(
            "/api/sessions/{id}/jobs/{key}/clear-stale",
            post(jobs::clear_stale),
        )
        .route(
            "/api/sessions/{id}/jobs/{key}",
            axum::routing::put(jobs::write)
                .patch(jobs::write)
                .delete(jobs::clear),
        )
        .route("/api/sessions/{id}/skills", get(catalog))
        .route("/api/sessions/{id}/directory", get(session_directory))
        .route("/api/sessions/{id}/file", get(session_file))
        .route("/api/sessions/{id}/files", get(session_files))
        .route("/api/sessions/{id}/git-status", get(session_git))
        .route("/api/sessions/{id}/git-diff-numstat", get(session_git))
        .route("/api/sessions/{id}/git-diff-file", get(session_git))
        .route("/api/sessions/{id}/slash-commands", get(catalog))
        .route(
            "/api/sessions/{id}/external-refs",
            get(refs::get).put(refs::put),
        )
        .route(
            "/api/sessions/{id}/external-refs/primary/status",
            post(github::pr_status),
        )
        .route(
            "/api/sessions/{id}/external-refs/primary",
            axum::routing::put(refs::primary),
        )
        .route("/api/sessions/{id}/external-refs/upsert", post(refs::add))
        .route(
            "/api/sessions/{id}/external-refs/remove-primary",
            post(refs::remove),
        )
        .route(
            "/api/sessions/{id}/title-suggestion",
            post(title::suggest).layer(axum::middleware::map_response(auth::private_response)),
        )
        .route(
            "/api/sessions/{id}/opencode-reasoning-effort-options",
            get(settings::effort_options)
                .layer(axum::middleware::map_response(auth::private_response)),
        )
        .route(
            "/api/sessions/{id}/kimi-reasoning-effort-options",
            get(settings::effort_options)
                .layer(axum::middleware::map_response(auth::private_response)),
        )
        .route(
            "/api/sessions/{id}/grok-reasoning-effort-options",
            get(settings::effort_options)
                .layer(axum::middleware::map_response(auth::private_response)),
        )
        .route(
            "/api/sessions/{id}/copilot-reasoning-effort-options",
            get(settings::effort_options)
                .layer(axum::middleware::map_response(auth::private_response)),
        )
        .route(
            "/api/sessions/{id}/copilot-agent-mode",
            post(settings::set_mode),
        )
        .route(
            "/api/sessions/{id}/collaboration-mode",
            post(settings::set_mode),
        )
        .route(
            "/api/sessions/{id}/permission-mode",
            post(settings::set_mode),
        )
        .route("/api/sessions/{id}/fork-preview", post(branch::preview))
        .route("/api/sessions/{id}/fork", post(branch::fork))
        .route("/api/sessions/{id}/rewind", post(branch::rewind))
        .route("/api/sessions/{id}/branch", post(branch::create))
        .route("/api/sessions/{id}/receipts", post(receipts::register))
        .route(
            "/api/v1/sessions/{id}/screen",
            get(control::view)
                .put(control::publish)
                .layer(axum::middleware::map_response(auth::private_response)),
        )
        .route(
            "/api/v1/sessions/{id}/screens/{slot}",
            get(control::view)
                .put(control::publish)
                .layer(axum::middleware::map_response(auth::private_response)),
        )
        .route(
            "/api/v1/sessions/{id}/screen/input",
            post(control::input)
                .layer(axum::extract::DefaultBodyLimit::max(8192))
                .layer(axum::middleware::map_response(auth::private_response)),
        )
        .route(
            "/api/v1/sessions/{id}/screens/{slot}/input",
            post(control::input)
                .layer(axum::extract::DefaultBodyLimit::max(8192))
                .layer(axum::middleware::map_response(auth::private_response)),
        )
        .route("/api/sessions/{id}/switch", post(control::release))
        .route("/api/v1/sessions/{id}/terminal", post(control::claim))
        .route(
            "/api/devices/register",
            post(devices::register).delete(devices::unregister),
        )
        .route(
            "/api/push/vapid-public-key",
            get(web_push::public_key).layer(axum::middleware::map_response(auth::private_response)),
        )
        .route(
            "/api/push/subscribe",
            post(web_push::subscribe)
                .delete(web_push::unsubscribe)
                .layer(axum::extract::DefaultBodyLimit::max(8192)),
        )
        .route("/api/sessions/{id}/uploads", post(uploads::start))
        .route(
            "/api/sessions/{id}/uploads/{upload}/chunk",
            post(uploads::chunk).layer(axum::extract::DefaultBodyLimit::max(uploads::CHUNK_MAX)),
        )
        .route(
            "/api/sessions/{id}/uploads/{upload}/finalize",
            post(uploads::finalize),
        )
        .route(
            "/api/sessions/{id}/uploads/{upload}/abort",
            post(uploads::abort),
        )
        .route(
            "/api/sessions/{id}/upload",
            post(uploads::upload).layer(axum::extract::DefaultBodyLimit::max(
                4 * uploads::max_bytes().div_ceil(3) + 4096,
            )),
        )
        .route("/api/sessions/{id}/upload/delete", post(uploads::remove))
        .route(
            "/api/sessions/{id}/messages",
            get(messages::history).post(messages::send),
        )
        .route(
            "/api/sessions/{id}/messages/{message}/retry",
            post(messages::retry),
        )
        .route(
            "/api/sessions/{id}/messages/{message}/steer",
            post(messages::redirect),
        )
        .route(
            "/api/sessions/{id}/messages/{message}/context",
            get(messages::context),
        )
        .route(
            "/api/sessions/{id}/messages/queued-state",
            post(messages::queued_state),
        )
        .route(
            "/api/sessions/{id}/messages/{message}",
            axum::routing::delete(messages::cancel),
        )
        .route("/api/hub-settings", get(settings::get).put(settings::put))
        .route(
            "/api/sessions/{id}/scratchlist/limits",
            get(scratch::limits),
        )
        .route(
            "/api/sessions/{id}/scratchlist/upload",
            post(scratch::upload),
        )
        .route(
            "/api/sessions/{id}/scratchlist/attachments/{file}",
            get(scratch::download).delete(scratch::discard),
        )
        .route(
            "/api/sessions/{id}/scratchlist",
            get(scratch::list).post(scratch::create),
        )
        .route(
            "/api/sessions/{id}/scratchlist/{key}",
            axum::routing::put(scratch::edit).delete(scratch::remove),
        )
        .route(
            "/api/sessions/{id}/read-state",
            axum::routing::put(read::acknowledge),
        )
        .route("/api/sessions/{id}/service-tier", post(settings::set_model))
        .route("/api/sessions/{id}/model", post(settings::set_model))
        .route("/api/sessions/{id}/effort", post(settings::set_model))
        .route(
            "/api/sessions/{id}/model-reasoning-effort",
            post(settings::set_model),
        )
        .route(
            "/api/sessions/{id}/blocked-ack",
            axum::routing::put(graph::acknowledge),
        )
        .route("/api/activity", get(activity::activity))
        .route("/api/voice/transcription/providers", get(voice::providers))
        .route(
            "/api/voice/transcription",
            post(voice::transcribe).layer(axum::extract::DefaultBodyLimit::max(26 * 1024 * 1024)),
        )
        .route("/api/usage/quotas", get(quotas::all))
        .route("/api/machines", get(machine::list))
        .route("/api/machines/{id}/spawn", post(machine::spawn))
        .route("/api/machines/{id}/paths/exists", post(machine_paths))
        .route("/api/machines/{id}/list-directory", post(machine_directory))
        .route(
            "/api/machines/{id}/copilot-models",
            get(machine::agent_models),
        )
        .route(
            "/api/sessions/{id}/copilot-models",
            get(machine::agent_models),
        )
        .route("/api/machines/{id}/grok-models", get(machine::agent_models))
        .route("/api/sessions/{id}/grok-models", get(machine::agent_models))
        .route("/api/machines/{id}/agy-models", get(machine::agent_models))
        .route("/api/machines/{id}/dsh-models", get(machine::agent_models))
        .route("/api/sessions/{id}/dsh-models", get(machine::agent_models))
        .route("/api/machines/{id}/kimi-models", get(machine::agent_models))
        .route("/api/sessions/{id}/kimi-models", get(machine::agent_models))
        .route(
            "/api/machines/{id}/opencode-model-variants",
            get(machine::agent_models),
        )
        .route(
            "/api/machines/{id}/opencode-models",
            get(machine::agent_models),
        )
        .route(
            "/api/sessions/{id}/opencode-models",
            get(machine::agent_models),
        )
        .route(
            "/api/machines/{id}/claude-models",
            get(machine::agent_models),
        )
        .route("/api/machines/{id}/pi-models", get(machine::agent_models))
        .route("/api/sessions/{id}/pi-models", get(machine::agent_models))
        .route(
            "/api/machines/{id}/codex-models",
            get(machine::codex_models),
        )
        .route(
            "/api/sessions/{id}/codex-models",
            get(machine::codex_models),
        )
        .route("/api/machines/{id}", axum::routing::patch(machine::rename))
        .route("/api/machines/{id}/restart-runner", post(machine::restart))
        .route(
            "/api/machines/{id}/agent-availability",
            get(machine::availability),
        )
        .route(
            "/api/machines/{id}/usage-query/settings",
            get(quotas::settings).put(quotas::save_settings),
        )
        .route(
            "/api/machines/{id}/usage-query/test",
            post(quotas::test_settings),
        )
        .route(
            "/api/machines/{id}/usage-query/query",
            post(quotas::usage_query),
        )
        .route("/api/machines/{id}/agent-quotas", get(quotas::one))
        .route("/api/usage/summary", get(activity::usage))
        .route("/api/storage/sqlite", get(activity::storage))
        .route("/api/sessions", get(messages::list))
        .route(
            "/api/sessions/search",
            post(messages::inventory).layer(axum::extract::DefaultBodyLimit::max(8192)),
        )
        .route(
            "/api/sessions/content-search",
            get(messages::search_get)
                .post(messages::search_post)
                .layer(axum::extract::DefaultBodyLimit::max(260 * 1024)),
        )
        .route(
            "/api/sessions/{id}/content-search",
            get(messages::search_thread),
        )
        .route(
            "/api/sessions/scratchlist-status",
            get(messages::scratch_status),
        )
        .route("/api/sessions/{id}/pin", axum::routing::put(pin_session))
        .route(
            "/api/sessions/{id}/summary",
            axum::routing::patch(patch_summary),
        )
        .route("/api/sessions/{id}/archive", post(archive))
        .route(
            "/api/sessions/{id}/resume",
            post(reopen).layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route("/api/sessions/{id}/reopen", post(reopen))
        .route("/api/sessions/{id}/abort", post(abort_turn))
        .route(
            "/api/sessions/{id}",
            get(messages::detail).patch(patch_title).delete(remove),
        )
        .route("/api/sessions/{id}/export", get(messages::export))
        .route("/api/v1/sessions/{id}", post(edit).delete(remove))
        .route("/api/v1/sessions/{id}/decision", post(decide))
        .route(
            "/api/v1/sessions/{id}/dissolve",
            get(groups::preview).post(groups::dissolve),
        )
        .route("/api/v1/sessions/{id}/queue", post(queue_edit))
        .route("/api/v1/sessions/{id}/cancel", post(cancel))
        .route("/api/v1/events", get(events))
        .route("/api/events", get(sync::events))
        .route("/api/visibility", post(sync::visibility))
        .route(
            "/api/v2/writes/{id}/diff",
            get(writes::diff).layer(axum::middleware::map_response(auth::private_response)),
        )
        .route("/api/v2/writes/{id}/resolve", post(writes::resolve))
        .route("/api/v2/writes/{id}/stop", post(writes::stop))
        .route("/api/v2/writes/prepare", post(writes::prepare))
        .route(
            "/api/v2/writes",
            post(writes::request)
                .get(writes::list)
                .layer(axum::middleware::map_response(auth::private_response)),
        )
        .route(
            "/api/v2/writes/{id}",
            get(writes::get_task).layer(axum::middleware::map_response(auth::private_response)),
        )
        .route("/api/v2/writes/{id}/approve", post(writes::approve))
        .route("/api/v1/fleet", get(snapshot))
        .route(
            "/api/v1/sessions",
            post(create).layer(axum::extract::DefaultBodyLimit::max(
                (4 * uploads::inline_bytes().div_ceil(3) + 131072).max(2097152),
            )),
        )
        .route("/api/v1/machines/{name}/project", post(inspect))
        .route(
            "/api/opencode/sessions",
            get(import::list).layer(axum::Extension(Agent::Opencode)),
        )
        .route(
            "/api/opencode/import-sessions",
            post(import::selected).layer(axum::Extension(Agent::Opencode)),
        )
        .route(
            "/api/codex/sessions",
            get(import::list).layer(axum::Extension(Agent::Codex)),
        )
        .route(
            "/api/codex/sync-session",
            post(import::selected).layer(axum::Extension(Agent::Codex)),
        )
        .route(
            "/api/pi/sessions",
            get(import::list).layer(axum::Extension(Agent::Pi)),
        )
        .route(
            "/api/pi/import-sessions",
            post(import::selected).layer(axum::Extension(Agent::Pi)),
        )
        .route(
            "/api/claude/sessions",
            get(import::list).layer(axum::Extension(Agent::Claude)),
        )
        .route(
            "/api/claude/import-sessions",
            post(import::selected).layer(axum::Extension(Agent::Claude)),
        )
        .route("/api/v1/codex", post(machine::codex_start))
        .route("/api/v1/codex/resume", get(control::codex_resume))
        .route("/api/v1/sessions/{id}/steer", post(steer::submit))
        .with_state(registry.clone());
    let app = team::mount(app, &registry, port, &owner_hub, exclusive)?
        .merge(machines)
        .layer(axum::Extension(web_push::Push::configured(&owner_hub)?))
        .layer(axum::Extension(telegram::Sender::configured(
            owner_hub.clone(),
        )?))
        .layer(axum::Extension(devices::Relay::configured(hub_id)?))
        .layer(axum::Extension(hub_id))
        .fallback_service(ServeDir::new("web"));
    if env::var("FUNFLEET_GITHUB_RECHECK").as_deref() == Ok("1")
        && env::var_os("FUNFLEET_GITHUB_KEY").is_some()
    {
        tokio::spawn(github::periodic(owner_hub));
    }
    println!("FunFleet http://127.0.0.1:{port}");
    if relay {
        tokio::select! {
            result=crate::relay::run()=>return result,
            result=async{axum::serve(listener,app).await}=>result?,
        }
    } else {
        axum::serve(listener, app).await?;
    }
    Ok(())
}
