//! Native conversations are deliberately independent of v1 execution sessions.
//! All helpers below are called under the caller's transaction, including the
//! channel inbox and task publisher. Sequence numbers also cover invalidations.
use super::*;
use std::collections::HashSet;

mod attachments;
mod messages;
mod rooms;
pub(super) use messages::{Route, incoming, message, project_sources, publish};
pub(super) use rooms::{
    claim_invite, list, project_audience_changed, reset_model_access, revoke_project, room,
};

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const HIDDEN: StatusCode = StatusCode::NOT_FOUND;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const STALE: StatusCode = StatusCode::CONFLICT;
const BUSY: StatusCode = StatusCode::TOO_MANY_REQUESTS;

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    // A v2 code had neither a verified issuer nor a designated recipient.
    // Keep membership history; require a fresh invitation after the upgrade.
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='im_invites')
         AND NOT EXISTS(SELECT 1 FROM pragma_table_info('im_invites') WHERE name='invitation_id')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        db.execute_batch("DROP TABLE im_invites")?;
    }
    db.execute_batch(include_str!("im/schema.sql"))?;
    db.execute_batch(
        "CREATE INDEX IF NOT EXISTS im_invites_inbox ON im_invites(recipient,expires);
        CREATE INDEX IF NOT EXISTS im_invites_room ON im_invites(room,version);",
    )
}

pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .merge(rooms::routes())
        .merge(messages::routes())
        .merge(attachments::routes())
}

pub(super) struct Access {
    pub(super) project: Option<String>,
    pub(super) generation: i64,
    pub(super) visible_from: i64,
    pub(super) version: i64,
    pub(super) owner: bool,
    pub(super) direct: bool,
    pub(super) seq: i64,
    pub(super) internal: bool,
    pub(super) mode: String,
    pub(super) host: Option<String>,
    pub(super) allow_model: bool,
    last_read: i64,
}

pub(super) fn access(db: &Connection, a: &Actor, r: &str) -> Res<Access> {
    db.query_row("SELECT c.project,m.generation,m.visible_from,c.version,c.owner=?2,c.kind='direct',c.seq,
        NOT m.guest AND p.role IN ('owner','admin','developer'),c.mode,c.host,c.allow_model,m.last_read
        FROM im_rooms c JOIN im_members m ON m.room=c.id
        LEFT JOIN project_members p ON p.project=c.project AND p.user=?2
        WHERE c.id=?1 AND c.space=?3 AND c.closed=0 AND m.member=?2 AND m.kind='user' AND m.active
        AND (c.project IS NULL OR m.guest OR p.role IS NOT NULL)",params![r,a.user,a.space],
        |row|Ok(Access{project:row.get(0)?,generation:row.get(1)?,visible_from:row.get(2)?,
            version:row.get(3)?,owner:row.get(4)?,direct:row.get(5)?,seq:row.get(6)?,
            internal:row.get::<_,Option<bool>>(7)?.unwrap_or(false) && a.role!="guest",
            mode:row.get(8)?,host:row.get(9)?,allow_model:row.get(10)?,last_read:row.get(11)?}))
        .optional().map_err(sql)?.ok_or(HIDDEN)
}

// A room invitation can be independent of a later project membership.
// Preserve that boundary for all senders, including the project owner.
pub(super) fn has_guests(db: &Connection, r: &str) -> Res<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM im_members m JOIN im_rooms c ON c.id=m.room
         LEFT JOIN space_members s ON s.user=m.member AND s.space=c.space
         LEFT JOIN users u ON u.id=m.member
         WHERE m.room=?1 AND m.kind='user' AND m.active
         AND (m.guest OR s.role IS NULL OR s.role='guest' OR u.enabled IS NOT 1))",
        [r],
        |row| row.get(0),
    )
    .map_err(sql)
}

pub(super) fn event(db: &Connection, r: &str, kind: &str, message: Option<&str>) -> Res<i64> {
    let seq=db.query_row("UPDATE im_rooms SET seq=seq+1,updated=unixepoch() WHERE id=?1 AND closed=0 RETURNING seq",[r],|row|row.get::<_,i64>(0))
        .optional().map_err(sql)?.ok_or(HIDDEN)?;
    db.execute(
        "INSERT INTO im_events(room,seq,kind,message) VALUES(?1,?2,?3,?4)",
        params![r, seq, kind, message],
    )
    .map_err(sql)?;
    Ok(seq)
}

fn label(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Version {
    version: i64,
}

pub(super) fn agent_reply(
    db: &Connection,
    r: &str,
    agent: &str,
    key: &str,
    text: &str,
    topic: &str,
    trigger: &str,
    internal: bool,
) -> Res<Value> {
    messages::reply(db, r, agent, key, text, topic, trigger, internal)
}
