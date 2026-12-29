use super::*;
use platform::Outcome;
use std::time::Duration;

/// IM calls this in its write transaction on first send, edit or withdrawal.
/// Never copy text, attachment names, file links or task identifiers into the outbox.
pub(in crate::hub::team) fn enqueue(db: &Connection, room: &str, seq: i64) -> Res<()> {
    let (mid, version, withdrawn): (String, i64, bool) = db
        .query_row(
            "SELECT id,version,withdrawn FROM im_messages WHERE room=?1 AND seq=?2",
            params![room, seq],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(sql)?;
    if version > 1 || withdrawn {
        db.execute(
            "UPDATE channel_deliveries SET redact=1,due=unixepoch(),
            state=CASE WHEN state='sent' AND receipt IS NOT NULL THEN 'recall'
                       WHEN state='sent' THEN 'copied'
                       WHEN state IN ('pending','retry','failed') THEN 'cancelled' ELSE state END,
            reason='superseded' WHERE message=?1 AND version<?2",
            params![mid, version],
        )
        .map_err(sql)?;
        db.execute(
            "DELETE FROM channel_external_messages WHERE message=?1",
            [&mid],
        )
        .map_err(sql)?;
    }
    if withdrawn {
        return Ok(());
    }
    db.execute(
        "INSERT OR IGNORE INTO channel_deliveries(id,connection,route,room,message,version,seq)
        SELECT lower(hex(randomblob(16))),c.id,r.id,m.room,m.id,m.version,m.seq
        FROM im_messages m JOIN channel_routes r ON r.room=m.room
        JOIN channel_connections c ON c.id=r.connection AND c.active=1
        JOIN im_rooms g ON g.id=r.room AND g.space=c.space AND g.closed=0
        JOIN im_members u ON u.room=m.room AND u.member=c.user AND u.kind='user' AND u.active=1
        WHERE m.id=?1 AND m.task IS NULL AND NOT(m.author_kind='user' AND m.author=c.user)
        AND u.generation=r.generation AND m.seq>=u.visible_from
        AND (g.external='full' OR (g.external='notice' AND r.mode='notice'))",
        [&mid],
    )
    .map_err(sql)?;
    Ok(())
}

pub(super) fn cancel(db: &Connection, cid: &str, reason: &str) -> Res<()> {
    db.execute("DELETE FROM channel_consents WHERE route IN (SELECT id FROM channel_routes WHERE connection=?1)",[cid]).map_err(sql)?;
    db.execute(
        "UPDATE channel_deliveries SET state='cancelled',reason=?2
        WHERE connection=?1 AND state IN ('pending','retry','failed')",
        params![cid, reason],
    )
    .map_err(sql)?;
    if reason == "reauthenticated" {
        // Keep opt-ins but retire their identifiers. An old unknown receipt
        // stays reviewable without blocking the new device or authorizing a
        // retry. A late HTTP response cannot restore the old reply mapping.
        db.execute(
            "DELETE FROM channel_external_messages WHERE connection=?1",
            [cid],
        )
        .map_err(sql)?;
        db.execute(
            "UPDATE channel_routes SET id=lower(hex(randomblob(16))),granted_at=unixepoch()
             WHERE connection=?1",
            [cid],
        )
        .map_err(sql)?;
        // Re-opening the Mini App renews the device before the user selects
        // a group. Retain this identity's short-lived drafts, never an approval.
        db.execute("UPDATE channel_drafts SET preview=NULL,session=NULL,room=NULL,version=NULL WHERE connection=?1", [cid]).map_err(sql)?;
    } else {
        db.execute("DELETE FROM channel_drafts WHERE connection=?1", [cid])
            .map_err(sql)?;
    }
    db.execute("DELETE FROM channel_previews WHERE connection=?1", [cid])
        .map_err(sql)?;
    Ok(())
}

pub(super) fn remove_route(db: &Connection, route: &str) -> Res<()> {
    db.execute(
        "UPDATE channel_deliveries SET state='cancelled',reason='route_revoked'
        WHERE route=?1 AND state IN ('pending','retry','failed')",
        [route],
    )
    .map_err(sql)?;
    db.execute(
        "DELETE FROM channel_external_messages WHERE route=?1",
        [route],
    )
    .map_err(sql)?;
    db.execute("DELETE FROM channel_routes WHERE id=?1", [route])
        .map_err(sql)?;
    Ok(())
}

pub(in crate::hub::team) fn leave(db: &Connection, room: &str, user: Option<&str>) -> Res<()> {
    let routes = rows(
        db,
        "SELECT r.id FROM channel_routes r JOIN channel_connections c ON c.id=r.connection
        WHERE r.room=?1 AND (?2 IS NULL OR c.user=?2)",
        params![room, user],
        |r| r.get::<_, String>(0),
    )?;
    for rid in routes {
        remove_route(db, &rid)?;
    }
    db.execute(
        "DELETE FROM channel_previews WHERE room=?1 AND connection IN
        (SELECT id FROM channel_connections WHERE ?2 IS NULL OR user=?2)",
        params![room, user],
    )
    .map_err(sql)?;
    db.execute(
        "DELETE FROM channel_drafts WHERE connection IN
        (SELECT id FROM channel_connections WHERE ?2 IS NULL OR user=?2)
        AND EXISTS (SELECT 1 FROM json_each(choices) WHERE key=?1)",
        params![room, user],
    )
    .map_err(sql)?;
    Ok(())
}

struct Delivery {
    id: String,
    connection: String,
    route: String,
    room: String,
    mid: String,
    version: i64,
    attempts: i64,
    recall: Option<String>,
}

pub(super) struct Dispatch {
    row: Delivery,
    session: String,
    pub(super) who: String,
    pub(super) thread: Option<String>,
    pub(super) text: String,
}

impl Dispatch {
    pub(super) fn recall(&self) -> Option<&str> {
        self.row.recall.as_deref()
    }

    // The OAuth token exchange can outlive a membership, edit or unlink.
    // Revalidate directly before handing the payload to the HTTP transport.
    pub(super) fn authorize(&self, team: &Team, cfg: &App) -> Result<(), Outcome> {
        let d = &self.row;
        team.system(|db|{
            let link=Link::load(db,&d.connection)?;
            available(db,cfg)?;
            if link.scope!=cfg.scope() || link.who!=self.who {return Err(STALE);}
            if d.recall.is_some(){return Ok(());}
            if link.session!=self.session{return Err(STALE);}
            let a=link.valid(db,cfg)?;
            let access=im::access(db,&a,&d.room)?;
            let permitted:bool=db.query_row(
                "SELECT EXISTS(SELECT 1 FROM channel_deliveries d JOIN channel_routes r ON r.id=d.route
                    JOIN im_messages m ON m.id=d.message AND m.version=d.version AND NOT m.withdrawn
                    JOIN im_rooms g ON g.id=r.room AND NOT g.closed
                    WHERE d.id=?1 AND d.state='sending' AND NOT d.redact AND r.generation=?2
                    AND m.seq>=?3 AND (g.external='full' OR (g.external='notice' AND r.mode='notice'))
                    AND (?4<>'wechat' OR EXISTS(SELECT 1 FROM channel_consents WHERE route=r.id AND claim=d.id AND template=?5)))",
                params![d.id,access.generation,access.visible_from,cfg.provider,cfg.template],|r|r.get(0)
            ).map_err(sql)?;
            if !permitted{return Err(STALE);}
            Ok(())
        }).map_err(|_|Outcome::Cancelled)
    }
}

fn render(room: &str, message: &Value) -> String {
    fn clean(value: &str) -> String {
        value
            .chars()
            .filter(|c| {
                !c.is_control() && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
            .take(80)
            .collect()
    }
    let author = clean(message["author_name"].as_str().unwrap_or_default());
    let kind = match message["author_kind"].as_str() {
        Some("agent") => "AI",
        Some("user") => "真人",
        Some("system") if message["kind"] == "summary" => "已审阅摘要",
        _ => "系统",
    };
    let topic = clean(message["topic"].as_str().unwrap_or_default());
    let heading = if topic.is_empty() {
        clean(room)
    } else {
        format!("{} · {topic}", clean(room))
    };
    let body = message["text"].as_str().unwrap_or_default();
    let mut out = format!("【{heading}】{kind} · {author}\n{body}");
    if out.len() > 3500 {
        let mut pos = 3450;
        while !out.is_char_boundary(pos) {
            pos -= 1;
        }
        out.truncate(pos);
        out.push_str("…（登录查看完整消息）");
    }
    out
}

fn claim(db: &Connection, cfg: &App) -> Res<Option<Dispatch>> {
    if paused(db, cfg)? {
        return Ok(None);
    }
    let row=db.query_row(
        "SELECT d.id,d.connection,d.route,d.room,d.message,d.version,d.attempts,
              CASE WHEN d.state='recall' THEN d.receipt END
         FROM channel_deliveries d JOIN channel_connections c ON c.id=d.connection
         WHERE c.app=?1 AND c.scope=?2 AND c.space=?3 AND d.due<=unixepoch()
         AND d.state IN ('pending','retry','recall')
         AND NOT EXISTS (SELECT 1 FROM channel_control WHERE app=?1 AND scope=?2 AND next_at>unixepoch())
         AND (d.state='recall' OR NOT EXISTS(
            SELECT 1 FROM channel_deliveries prev WHERE prev.route=d.route AND prev.rowid<d.rowid
                AND prev.state IN ('pending','retry','sending','unknown','failed','recall','recalling')))
         ORDER BY d.state='recall' DESC,d.rowid LIMIT 1",
        params![cfg.app,cfg.scope(),cfg.space], |r|Ok(Delivery{
            id:r.get(0)?,connection:r.get(1)?,route:r.get(2)?,room:r.get(3)?,mid:r.get(4)?,
            version:r.get(5)?,attempts:r.get::<_,i64>(6)?+1,recall:r.get(7)?
        })
    ).optional().map_err(sql)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let discard = |reason: &str| -> Res<Option<Dispatch>> {
        let state = if row.recall.is_some() {
            "copied"
        } else {
            "cancelled"
        };
        db.execute(
            "UPDATE channel_deliveries SET state=?2,reason=?3 WHERE id=?1",
            params![row.id, state, reason],
        )
        .map_err(sql)?;
        Ok(None)
    };
    let link = match Link::load(db, &row.connection) {
        Ok(link) => link,
        Err(MISSING) => return discard("unlinked"),
        Err(e) => return Err(e),
    };
    let mut thread = None;
    let mut text = String::new();
    let state = if row.recall.is_some() {
        if cfg.provider != "telegram" {
            return discard("no_recall");
        }
        "recalling"
    } else {
        if !cfg.push {
            return discard("not_permitted");
        }
        let a = match link.valid(db, cfg) {
            Ok(a) => a,
            Err(INTERNAL) => return Err(INTERNAL),
            Err(_) => return discard("reauthenticate"),
        };
        let route:Option<(i64,String,Option<String>)>=db.query_row(
            "SELECT generation,mode,thread FROM channel_routes WHERE id=?1 AND room=?2 AND connection=?3",
            params![row.route,row.room,link.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))
        ).optional().map_err(sql)?;
        let Some((generation, mode, topic)) = route else {
            return discard("route_revoked");
        };
        let room = match im::room(db, &a, &row.room) {
            Ok(room) => room,
            Err(MISSING | DENIED) => return discard("membership"),
            Err(e) => return Err(e),
        };
        if room["generation"] != generation
            || !preferences::allowed(room["external"].as_str().unwrap_or("off"), &mode)
            || (topic.is_some() && !cfg.topics)
        {
            return discard("policy");
        }
        let message = match im::message(db, &a, &row.room, &row.mid) {
            Ok(m) => m,
            Err(MISSING | DENIED) => return discard("unavailable"),
            Err(e) => return Err(e),
        };
        if message["withdrawn"] == true
            || message["version"] != row.version
            || !message["task_id"].is_null()
        {
            return discard("superseded");
        }
        if cfg.provider == "wechat"
            && db
                .execute(
                    "UPDATE channel_consents SET claim=?1 WHERE route=?2 AND template=?3 AND
                         (claim=?1 OR (claim IS NULL AND after_row<(SELECT rowid FROM channel_deliveries WHERE id=?1)))",
                    params![row.id,row.route,cfg.template],
                )
                .map_err(sql)?
                == 0
        {
            db.execute(
                "DELETE FROM channel_consents WHERE route=?1 AND template<>?2",
                params![row.route, cfg.template],
            )
            .map_err(sql)?;
            return discard("no_consent");
        }
        if cfg.provider == "telegram"
            && !db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM channel_bots WHERE scope=?1 AND subject=?2 AND active=1)",
                    params![link.scope, link.who],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(sql)?
        {
            return discard("bot_stopped");
        }
        thread = topic;
        text = if mode == "full"
            && cfg.provider != "wechat"
            && matches!(message["kind"].as_str(), Some("text" | "summary"))
        {
            render(room["name"].as_str().unwrap_or_default(), &message)
        } else {
            "群聊有新消息，请登录 FunFleet 查看。".to_owned()
        };
        "sending"
    };
    db.execute(
        "UPDATE channel_deliveries SET state=?2,attempts=?3 WHERE id=?1",
        params![row.id, state, row.attempts],
    )
    .map_err(sql)?;
    db.execute(
        "INSERT INTO channel_control(app,scope,next_at) VALUES(?1,?2,unixepoch()+1)
        ON CONFLICT(app,scope) DO UPDATE SET next_at=excluded.next_at",
        params![cfg.app, cfg.scope()],
    )
    .map_err(sql)?;
    Ok(Some(Dispatch {
        row,
        session: link.session,
        who: link.who,
        thread,
        text,
    }))
}

fn complete(db: &Connection, cfg: &App, job: &Dispatch, outcome: Outcome) -> Res<()> {
    let d = &job.row;
    let recall = d.recall.is_some();
    let (redact,active):(bool,bool)=db.query_row(
        "SELECT redact,EXISTS(SELECT 1 FROM channel_routes WHERE id=route) FROM channel_deliveries
         WHERE id=?1 AND state IN ('sending','recalling')", [&d.id], |r|Ok((r.get(0)?,r.get(1)?))
    ).map_err(sql)?;
    let mut receipt = None;
    let mut delay = 0;
    let (state, reason) = match outcome {
        Outcome::Sent(_) if recall => ("recalled", ""),
        Outcome::Sent(external) => {
            if !redact && active && cfg.provider == "telegram" {
                let inserted=db.execute("INSERT OR IGNORE INTO channel_external_messages
                    (connection,chat,external,direction,route,message,expires) VALUES(?1,?2,?3,'out',?4,?5,unixepoch()+604800)",
                    params![d.connection,job.who,external,d.route,d.mid]).map_err(sql)?;
                if inserted == 0 {
                    db.execute("UPDATE channel_deliveries SET state='unknown',reason='receipt_conflict' WHERE id=?1",[&d.id]).map_err(sql)?;
                    return Ok(());
                }
            }
            receipt = Some(external);
            if redact {
                ("recall", "superseded")
            } else {
                ("sent", "")
            }
        }
        Outcome::Unknown if recall => ("copied", "recall_unconfirmed"),
        Outcome::Unknown => ("unknown", "receipt_unknown"),
        Outcome::Retry(seconds) if d.attempts < 6 && (recall || (active && !redact)) => {
            delay = seconds
                .max((1i64 << d.attempts) + i64::from(uuid::Uuid::new_v4().as_bytes()[0] % 3));
            if seconds > 0 {
                db.execute("UPDATE channel_control SET next_at=max(next_at,unixepoch()+?3) WHERE app=?1 AND scope=?2",
                    params![cfg.app,cfg.scope(),seconds]).map_err(sql)?;
            }
            (if recall { "recall" } else { "retry" }, "backoff")
        }
        _ if recall => ("copied", "recall_failed"),
        _ if !active || redact => ("cancelled", "route_revoked"),
        Outcome::Cancelled => ("cancelled", "authorization_changed"),
        Outcome::Permanent(reason) => ("failed", reason),
        Outcome::Retry(_) => ("failed", "attempt_limit"),
    };
    if cfg.provider == "wechat" && state != "retry" {
        db.execute(
            "DELETE FROM channel_consents WHERE route=?1 AND claim=?2",
            params![d.route, d.id],
        )
        .map_err(sql)?;
    }
    db.execute("UPDATE channel_deliveries SET state=?2,reason=?3,due=unixepoch()+?4,receipt=coalesce(?5,receipt) WHERE id=?1",
        params![d.id,state,reason,delay,receipt]).map_err(sql)?;
    Ok(())
}

pub(in crate::hub::team) fn start(team: Arc<Team>) {
    let Ok(configs) = platform::apps() else {
        return;
    };
    for cfg in configs.into_iter().filter(|cfg| cfg.enabled) {
        let team = Arc::clone(&team);
        tokio::spawn(async move {
            // Each app owns independent bounded dispatch slots. A slow recipient
            // cannot hold the database lock or every other room's queue.
            let cfg = Arc::new(cfg);
            let slots = Arc::new(tokio::sync::Semaphore::new(4));
            let mut cleanup = 0;
            loop {
                tokio::time::sleep(Duration::from_millis(350)).await;
                if now() >= cleanup {
                    let _ = team.system(|db| {
                        db.execute("DELETE FROM channel_drafts WHERE expires<=unixepoch()", [])
                            .map_err(sql)?;
                        db.execute(
                            "DELETE FROM channel_revocations WHERE revoked_at<unixepoch()-?1",
                            [PLATFORM_WINDOW + PLATFORM_SKEW],
                        )
                        .map_err(sql)?;
                        db.execute(
                            "DELETE FROM channel_bots WHERE active=0 AND started<unixepoch()-300",
                            [],
                        )
                        .map_err(sql)?;
                        db.execute(
                            "DELETE FROM channel_external_messages WHERE expires<=unixepoch()",
                            [],
                        )
                        .map_err(sql)?;
                        db.execute(
                            "DELETE FROM channel_inbound WHERE created<unixepoch()-604800",
                            [],
                        )
                        .map_err(sql)?;
                        db.execute(
                            "DELETE FROM channel_pairings WHERE expires<=unixepoch()",
                            [],
                        )
                        .map_err(sql)?;
                        Ok(())
                    });
                    cleanup = now() + 300;
                }
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    continue;
                };
                let Ok(Some(job)) = team.system(|db| claim(db, &cfg)) else {
                    continue;
                };
                let (team, cfg) = (Arc::clone(&team), Arc::clone(&cfg));
                tokio::spawn(async move {
                    let _permit = permit;
                    let outcome = platform::notify(&team, &cfg, &job).await;
                    // If the receipt transaction fails, keep 'sending'. Recovery
                    // converts it to 'unknown' and never resubmits it blindly.
                    let _ = team.system(|db| complete(db, &cfg, &job, outcome));
                });
            }
        });
    }
}
