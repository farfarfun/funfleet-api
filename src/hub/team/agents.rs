//! Versioned discussion identities. Only the text-only Responses transport below
//! can receive an IM discussion. No Runner, native CLI session or tool is used.
use super::*;
use std::collections::HashSet;
use std::time::Duration;

mod assignments;
mod catalog;
mod context;
mod discussion;
mod import;
mod memory;
mod model;
mod sources;
pub(super) use discussion::supplement;
pub(super) use memory::expire;

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const HIDDEN: StatusCode = StatusCode::NOT_FOUND;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const STALE: StatusCode = StatusCode::CONFLICT;
const BUSY: StatusCode = StatusCode::TOO_MANY_REQUESTS;

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    let upgrade:bool = db.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='im_reply_inputs')",
        [],|row|row.get(0)
    )?;
    db.execute_batch(include_str!("agents/schema.sql"))?;
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('team_assets') WHERE name='scope_since')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        db.execute_batch(
            "ALTER TABLE team_assets ADD COLUMN scope_since INTEGER NOT NULL DEFAULT 1",
        )?;
    }
    if upgrade {
        sources::backfill(db)?;
    }
    Ok(())
}

pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .merge(assignments::routes())
        .merge(catalog::routes())
        .merge(context::routes())
        .merge(memory::routes())
        .merge(discussion::routes())
}

pub(super) fn start(team: Arc<Team>) {
    discussion::start(team)
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Limits {
    budget: Option<i64>,
    max_calls: Option<i64>,
    timeout: Option<i64>,
}

pub(super) fn mentioned(
    db: &Connection,
    a: &Actor,
    r: &str,
    mid: &str,
    agents: &[String],
    skills: &[String],
    limits: &Limits,
) -> Res<()> {
    discussion::mentioned(db, a, r, mid, agents, skills, limits)
}

pub(super) fn interrupt(db: &Connection, r: &str, reason: &str) -> Res<()> {
    db.execute("UPDATE im_discussions SET status=CASE WHEN status='running' THEN 'stopping' ELSE 'cancelled' END,
        generation=generation+1,reason=?2,preview=NULL WHERE room=?1 AND status IN('queued','running')",params![r,reason]).map_err(sql)?;
    Ok(())
}

pub(super) fn interrupt_user(db: &Connection, user: &str) -> Res<()> {
    // Only the initiator and explicit contributors delegate a turn. Sharing a
    // room with a suspended account must not stop other topics in that room.
    let mut stmt = db
        .prepare(
            "UPDATE im_discussions
             SET status=CASE WHEN status='running' THEN 'stopping' ELSE 'cancelled' END,
                 generation=generation+1,reason='AUTHORIZATION_CHANGED',preview=NULL
             WHERE status IN('queued','running') AND (initiator=?1 OR EXISTS(
                 SELECT 1 FROM im_discussion_inputs i JOIN im_messages m ON m.id=i.message
                 WHERE i.discussion=im_discussions.id AND i.generation=im_discussions.generation
                 AND m.author_kind='user' AND m.author=?1))
             RETURNING room",
        )
        .map_err(sql)?;
    let rooms = stmt
        .query_map([user], |row| row.get::<_, String>(0))
        .map_err(sql)?
        .collect::<rusqlite::Result<HashSet<_>>>()
        .map_err(sql)?;
    for room in rooms {
        im::event(db, &room, "discussion", None)?;
    }
    Ok(())
}

pub(super) fn invalidate_source(db: &Connection, a: &Actor, r: &str, mid: &str) -> Res<()> {
    sources::invalidate(db, a, "message", mid)?;
    interrupt(db, r, "SOURCE_CHANGED")
}

fn decode(raw: &str) -> Res<Value> {
    serde_json::from_str(raw).map_err(|_| INTERNAL)
}

fn can_see(
    db: &Connection,
    a: &Actor,
    scope: &str,
    owner: &str,
    project: Option<&str>,
) -> Res<bool> {
    match scope {
        "space" => Ok(a.role != "guest"),
        "personal" => Ok(owner == a.user),
        "project" => Ok(a.role != "guest"
            && db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM project_members p
            JOIN projects c ON c.id=p.project WHERE p.project=?1 AND p.user=?2 AND c.space=?3
            AND p.role IN ('owner','admin','developer'))",
                    params![project, a.user, a.space],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(sql)?),
        _ => Ok(false),
    }
}

fn published(
    db: &Connection,
    a: &Actor,
    key: &str,
    kind: &str,
    version: Option<i64>,
) -> Res<Value> {
    let row = db
        .query_row(
            "SELECT s.owner,s.scope,s.project,s.builtin,v.version,v.body FROM team_assets s
        JOIN team_asset_versions v ON v.asset=s.id AND v.version=coalesce(?4,s.published)
        WHERE s.id=?1 AND (s.space=?2 OR s.builtin) AND s.kind=?3 AND s.enabled AND NOT s.archived
        AND v.version>=s.scope_since AND v.reviewed_by IS NOT NULL",
            params![key, a.space, kind, version],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, bool>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()
        .map_err(sql)?
        .ok_or(HIDDEN)?;
    let (owner, scope, project, builtin, version, body) = row;
    if !builtin && !can_see(db, a, &scope, &owner, project.as_deref())? {
        return Err(HIDDEN);
    }
    let mut item = decode(&body)?;
    let map = item.as_object_mut().ok_or(INTERNAL)?;
    map.insert("id".into(), json!(key));
    map.insert("scope".into(), json!(scope));
    map.insert("owner_id".into(), json!(owner));
    map.insert("project_id".into(), json!(project));
    map.insert("version".into(), json!(version));
    map.insert("builtin".into(), json!(builtin));
    map.insert("enabled".into(), json!(true));
    map.insert("archived".into(), json!(false));
    map.insert("status".into(), json!("published"));
    Ok(item)
}

pub(super) fn assignable(db: &Connection, a: &Actor, agent: &str, room: &str) -> Res<()> {
    let entry = published(db, a, agent, "agent", None)?;
    let acc = im::access(db, a, room)?;
    if (entry["scope"] == "project" && entry["project_id"].as_str() != acc.project.as_deref())
        || (entry["scope"] == "personal" && !(acc.direct && acc.owner))
        || assignments::load(db, acc.project.as_deref(), agent)?
            .actions
            .is_empty()
    {
        return Err(DENIED);
    }
    Ok(())
}

pub(super) fn snapshot(db: &Connection, a: &Actor, r: &str, agent: &str) -> Res<Value> {
    let acc = im::access(db, a, r)?;
    let entry = published(db, a, agent, "agent", None)?;
    if entry["scope"] == "project" && entry["project_id"].as_str() != acc.project.as_deref() {
        return Err(DENIED);
    }
    let generation:i64=db.query_row("SELECT generation FROM im_members WHERE room=?1 AND kind='agent' AND member=?2 AND active",
        params![r,agent],|row|row.get(0)).optional().map_err(sql)?.ok_or(HIDDEN)?;
    Ok(
        json!({"id":agent,"name":entry["name"],"version":entry["version"],"engine":entry["engine"],
        "model":entry["model"],"generation":generation}),
    )
}

fn selected_model(entry: &Value) -> String {
    entry["model"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(model_policy::default_model)
}

/// Runtime-only payload for an explicitly approved project task. Never persist
/// it in a task card, channel queue, activity log or public preview.
pub(super) fn execution(
    db: &Connection,
    a: &Actor,
    r: &str,
    agent: &str,
    instruction: &str,
    selected: &[String],
    action: &str,
) -> Res<(Value, Vec<Value>)> {
    if !im::access(db, a, r)?.internal {
        return Err(DENIED);
    }
    let mut result = snapshot(db, a, r, agent)?;
    let entry = published(db, a, agent, "agent", None)?;
    let prepared = context::prepare(
        db,
        a,
        r,
        &entry,
        instruction,
        selected,
        context::Purpose::Execution(action),
    )?;
    result["assignment_version"] = json!(prepared.assignment_version);
    result["model"] = json!(selected_model(&entry));
    result["persona"] = entry["persona"].clone();
    result["rules"] = entry["rules"].clone();
    result["skills"] = Value::Array(prepared.documents);
    if result.to_string().len() > 32 * 1024 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok((result, prepared.skills))
}
