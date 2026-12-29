//! Reverse references contain IDs only. Each edge represents text actually sent
//! to a turn that completed. Human messages, task cards and manual publications
//! are never targets of automatic withdrawal.
use super::*;

pub(super) fn index(db: &Connection, reply: &str, turn: &str) -> rusqlite::Result<()> {
    db.execute(
        "INSERT OR IGNORE INTO im_reply_inputs(kind,source,reply)
        SELECT 'message',s.value,?1 FROM im_turns t,json_each(t.sources) s WHERE t.id=?2
        UNION ALL
        SELECT 'memory',s.value->>'id',?1 FROM im_turns t,json_each(t.memories) s WHERE t.id=?2",
        params![reply, turn],
    )?;
    Ok(())
}

pub(super) fn backfill(db: &Connection) -> rusqlite::Result<()> {
    let mut stmt = db.prepare(
        "SELECT id,client_key FROM im_messages WHERE author_kind='agent' AND origin='discussion'",
    )?;
    let replies = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for reply in replies {
        let (id, turn) = reply?;
        index(db, &id, &turn)?;
    }
    Ok(())
}

// Run before withdrawing any dependent replies. This keeps the original
// quoting and speaker information available and invalidates all affected
// generations atomically with the source edit, withdrawal or expiry.
fn stop_affected(
    db: &Connection,
    actor: &Actor,
    changes: &[(String, String)],
    memory: Option<&str>,
) -> Res<()> {
    let active: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM im_discussions WHERE status IN ('running','queued'))",
            [],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if !active {
        return Ok(());
    }
    let reason = if memory.is_some() {
        "MEMORY_CHANGED"
    } else {
        "SOURCE_CHANGED"
    };
    let mut stmt = db
        .prepare_cached(include_str!("affected_turns.sql"))
        .map_err(sql)?;
    let rooms = stmt
        .query_map(
            params![json!(changes).to_string(), actor.space, memory, reason],
            |row| row.get::<_, String>(0),
        )
        .map_err(sql)?
        .collect::<rusqlite::Result<HashSet<_>>>()
        .map_err(sql)?;
    for room in rooms {
        im::event(db, &room, "discussion", None)?;
    }
    Ok(())
}

/// Follow both a prompt's direct sources and memories derived from those
/// sources. UNION visits each pair once, even when multiple turns share it.
/// Materialize the IDs before changing any row in the caller's transaction.
pub(super) fn invalidate(db: &Connection, actor: &Actor, kind: &str, id: &str) -> Res<()> {
    let mut stmt = db
        .prepare(
            "WITH RECURSIVE affected(kind,id) AS (
            VALUES(?1,?2)
            UNION SELECT 'memory',f.id FROM affected a JOIN team_memories f
                ON a.kind='message' AND f.source=a.id AND f.space=?3
            UNION SELECT 'message',i.reply FROM affected a JOIN im_reply_inputs i
                ON i.kind=a.kind AND i.source=a.id
        )
        SELECT kind,id FROM affected ORDER BY kind,id",
        )
        .map_err(sql)?;
    let affected = stmt
        .query_map(params![kind, id, actor.space], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    stop_affected(db, actor, &affected, (kind == "memory").then_some(id))?;
    for (entity, key) in affected {
        if entity == kind && key == id {
            continue;
        }
        if entity == "memory" {
            let count = db
                .execute(
                    "UPDATE team_memories SET status='forgotten',text='',version=version+1,
                updated=unixepoch() WHERE id=?1 AND space=?2 AND status!='forgotten'",
                    params![key, actor.space],
                )
                .map_err(sql)?;
            if count > 0 {
                audit(db, actor, "memory.invalidate", &key)?;
            }
            continue;
        }
        let row = db
            .query_row(
                "UPDATE im_messages SET withdrawn=1,text='',reply_to=NULL,version=version+1
            WHERE id=?1 AND author_kind='agent' AND origin='discussion' AND NOT withdrawn
            AND EXISTS(SELECT 1 FROM im_rooms c WHERE c.id=im_messages.room AND c.space=?2)
            RETURNING room,seq",
                params![key, actor.space],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(sql)?;
        if let Some((room, seq)) = row {
            let closed: bool = db
                .query_row("SELECT closed FROM im_rooms WHERE id=?1", [&room], |row| {
                    row.get(0)
                })
                .map_err(sql)?;
            if !closed {
                im::event(db, &room, "withdraw", Some(&key))?;
            }
            channels::enqueue(db, &room, seq)?;
            audit(db, actor, "reply.invalidate", &key)?;
        }
    }
    Ok(())
}
