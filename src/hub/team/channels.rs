//! External identities are never inferred from the v1 namespace bindings.
//! Only a verified device and its original, recently authenticated browser can pair.
mod delivery;
mod inbox;
mod pairing;
mod platform;
mod preferences;

use super::*;
use axum::extract::DefaultBodyLimit;
use platform::{App, app};
use std::collections::BTreeMap;

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const MISSING: StatusCode = StatusCode::NOT_FOUND;
const CONFLICT: StatusCode = StatusCode::CONFLICT;
const STALE: StatusCode = StatusCode::GONE;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const INVALID: StatusCode = StatusCode::UNAUTHORIZED;
const LIMITED: StatusCode = StatusCode::TOO_MANY_REQUESTS;
const PLATFORM_WINDOW: i64 = 300;
const PLATFORM_SKEW: i64 = 5;

pub(super) use delivery::{enqueue, leave, start};
pub(super) use pairing::suspend_user;

// Delegation to a Mini App is for chat. Match the router's selected handler,
// not user-controlled path fragments. New routes are browser-only by default.
pub(super) fn device_route(method: &axum::http::Method, route: &str) -> bool {
    use axum::http::Method;
    match *method {
        Method::GET | Method::HEAD => matches!(
            route,
            "/api/v2/me"
                | "/api/v2/events"
                | "/api/v2/channels"
                | "/api/v2/channels/pending"
                | "/api/v2/conversations"
                | "/api/v2/conversations/{room}"
                | "/api/v2/conversations/{room}/messages"
                | "/api/v2/conversations/{room}/messages/{message}"
                | "/api/v2/conversations/{room}/events"
        ),
        Method::POST => matches!(
            route,
            "/api/v2/auth/logout"
                | "/api/v2/channels/preview"
                | "/api/v2/channels/confirm"
                | "/api/v2/channels/consent"
                | "/api/v2/channels/pending/preview"
                | "/api/v2/channels/pending/confirm"
                | "/api/v2/conversations/invites/preview"
                | "/api/v2/conversations/invites/accept"
                | "/api/v2/conversations/invites/respond"
                | "/api/v2/conversations/{room}/invites"
                | "/api/v2/conversations/{room}/messages"
        ),
        Method::PUT => route == "/api/v2/conversations/{room}/receipt",
        // The shared handlers enforce self-only withdrawal and departure.
        Method::DELETE => matches!(
            route,
            "/api/v2/conversations/{room}/messages/{message}"
                | "/api/v2/conversations/{room}/members/{kind}/{member}"
        ),
        _ => false,
    }
}

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(include_str!("channels/schema.sql"))?;
    // Existing topic grants have no trustworthy start time. Preserve each
    // preference and require confirmation for events from before migration.
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('channel_routes') WHERE name='granted_at')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        db.execute_batch(
            "ALTER TABLE channel_routes ADD COLUMN granted_at INTEGER NOT NULL DEFAULT 0;
             UPDATE channel_routes SET granted_at=unixepoch();",
        )?;
    }
    // The first development schema had no template identity. Never reuse a
    // grant whose approved template cannot be established after an upgrade.
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('channel_consents') WHERE name='template')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        db.execute_batch(
            "DELETE FROM channel_consents;
             ALTER TABLE channel_consents ADD COLUMN template TEXT NOT NULL DEFAULT '';",
        )?;
    }
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('channel_bots') WHERE name='message_id')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        db.execute_batch(
            "ALTER TABLE channel_bots ADD COLUMN message_id INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE channel_bots ADD COLUMN active INTEGER NOT NULL DEFAULT 1;",
        )?;
    }
    Ok(())
}

pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .route("/api/v2/channels", get(preferences::index))
        .route("/api/v2/channels/pair/start", post(pairing::begin))
        .route("/api/v2/channels/pair/preview", post(pairing::preview))
        .route("/api/v2/channels/pair/approve", post(pairing::approve))
        .route("/api/v2/channels/pair/check", post(pairing::check))
        .route("/api/v2/channels/pair/finish", post(pairing::finish))
        .route("/api/v2/channels/unlink", post(pairing::unlink))
        .route("/api/v2/channels/preview", post(preferences::preview))
        .route("/api/v2/channels/confirm", post(preferences::confirm))
        .route("/api/v2/channels/consent", post(preferences::consent))
        .route("/api/v2/channels/admin", post(preferences::admin))
        .route("/api/v2/channels/resolve", post(preferences::resolve))
        .route("/api/v2/channels/pending", get(inbox::pending))
        .route("/api/v2/channels/pending/preview", post(inbox::preview))
        .route("/api/v2/channels/pending/confirm", post(inbox::confirm))
        .route("/callbacks/{provider}/{app}", post(inbox::callback))
        .layer(DefaultBodyLimit::max(64 * 1024))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectionId {
    connection_id: String,
}

struct Link {
    id: String,
    app: String,
    scope: String,
    who: String,
    space: String,
    user: String,
    session: String,
    account: String,
}

// A channel Bearer is delegated to one external identity. It can collaborate in
// the same rooms, but cannot inspect or enroll another platform on the user's behalf.
pub(super) fn browser_session(db: &Connection, a: &Actor) -> Res<bool> {
    db.query_row(
        "SELECT space IS NULL FROM login_sessions WHERE session=?1 AND user=?2",
        params![a.session, a.user],
        |r| r.get(0),
    )
    .map_err(sql)
}

impl Link {
    fn load(db: &Connection, id: &str) -> Res<Self> {
        db.query_row(
            "SELECT id,app,scope,subject,space,user,session,account FROM channel_connections WHERE id=?1 AND active=1",
            [id],
            |r| Ok(Self{ id:r.get(0)?,app:r.get(1)?,scope:r.get(2)?,who:r.get(3)?,space:r.get(4)?,user:r.get(5)?,session:r.get(6)?,account:r.get(7)? }),
        ).optional().map_err(sql)?.ok_or(MISSING)
    }

    fn owned(db: &Connection, a: &Actor, id: &str) -> Res<Self> {
        let link = Self::load(db, id)?;
        if link.space != a.space
            || link.user != a.user
            || (link.session != a.session && !browser_session(db, a)?)
        {
            return Err(MISSING);
        }
        Ok(link)
    }

    fn valid(&self, db: &Connection, cfg: &App) -> Res<Actor> {
        if self.scope != cfg.scope() || self.app != cfg.app || self.space != cfg.space {
            return Err(MISSING);
        }
        available(db, cfg)?;
        active_device(db, &self.space, &self.user, &self.session)
    }
}

fn paused(db: &Connection, cfg: &App) -> Res<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM channel_control WHERE app=?1 AND scope=?2 AND paused=1)",
        params![cfg.app, cfg.scope()],
        |r| r.get(0),
    )
    .map_err(sql)
}

fn available(db: &Connection, cfg: &App) -> Res<()> {
    if !cfg.enabled || paused(db, cfg)? {
        return Err(UNAVAILABLE);
    }
    cfg.key()?;
    if cfg.provider == "telegram" {
        cfg.webhook()?;
    }
    Ok(())
}

fn subject_hash(scope: &str, subject: &str) -> String {
    digest(&json!([scope, subject]).to_string())
}

fn record_revocation(db: &Connection, scope: &str, subject: Option<&str>) -> Res<()> {
    let hash = subject
        .map(|who| subject_hash(scope, who))
        .unwrap_or_default();
    db.execute(
        "INSERT INTO channel_revocations(scope,subject_hash,revoked_at) VALUES(?1,?2,unixepoch())
         ON CONFLICT(scope,subject_hash) DO UPDATE SET revoked_at=max(revoked_at,excluded.revoked_at)",
        params![scope, hash],
    )
    .map_err(sql)?;
    Ok(())
}

// Compare the earliest possible creation second with both cutoffs. Commands
// can arrive without a binding and a new owner must not inherit old drafts.
fn revoked_since(db: &Connection, scope: &str, who: &str, earliest: i64) -> Res<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM channel_revocations
            WHERE scope=?1 AND subject_hash IN ('',?2) AND revoked_at>=?3)",
        params![scope, subject_hash(scope, who), earliest],
        |r| r.get(0),
    )
    .map_err(sql)
}

/// Called by active_device, including the transaction-time recheck. Do not
/// re-enter Link::valid here, since it also checks the active device.
pub(super) fn check_device(db: &Connection, space: &str, user: &str, session: &str) -> Res<()> {
    let (alias, scope): (String, String) = db
        .query_row(
            "SELECT app,scope FROM channel_connections WHERE active=1
             AND session=?1 AND space=?2 AND user=?3",
            params![session, space, user],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql)?
        .ok_or(INVALID)?;
    let cfg = app(&alias).map_err(|e| if e == MISSING { INVALID } else { e })?;
    if cfg.scope() != scope || cfg.space != space {
        return Err(INVALID);
    }
    available(db, &cfg)
}

// Rejections must not roll back the counter for unauthenticated guesses.
// A separate system transaction commits before identity validation/network I/O.
fn limit(team: &Team, kind: &str, bucket: &str, maximum: i64, interval: i64) -> Res<()> {
    let count = team.system(|db| {
        db.query_row(
            "INSERT INTO channel_limits(kind,bucket,until_at,count) VALUES(?1,?2,unixepoch()+?3,1)
             ON CONFLICT(kind,bucket) DO UPDATE SET
                count=CASE WHEN until_at<=unixepoch() THEN 1 ELSE count+1 END,
                until_at=CASE WHEN until_at<=unixepoch() THEN unixepoch()+?3 ELSE until_at END RETURNING count",
            params![kind,bucket,interval], |r| r.get::<_,i64>(0)
        ).map_err(sql)
    })?;
    if count > maximum {
        return Err(LIMITED);
    }
    Ok(())
}

fn rows<P: rusqlite::Params, T>(
    db: &Connection,
    query: &str,
    args: P,
    read: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Res<Vec<T>> {
    db.prepare(query)
        .map_err(sql)?
        .query_map(args, read)
        .map_err(sql)?
        .collect::<rusqlite::Result<_>>()
        .map_err(sql)
}

fn mask(subject: &str) -> String {
    let suffix: String = subject
        .chars()
        .skip(subject.chars().count().saturating_sub(4).max(1))
        .collect();
    format!("••••{suffix}")
}

fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-:.".contains(&c))
}
