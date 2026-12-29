use super::*;

const TTL: i64 = 300;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    app: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Code {
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    proof: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Finish {
    proof: String,
    confirm: bool,
}

fn browser(db: &Connection, a: &Actor) -> Res<()> {
    require_recent(db, a)?;
    let delegated: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM channel_connections WHERE session=?1)",
            [&a.session],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if delegated {
        return Err(DENIED);
    }
    Ok(())
}

pub(super) async fn begin(State(team): State<Arc<Team>>, Json(input): Json<Start>) -> Reply {
    let cfg = app(&input.app)?;
    limit(&team, "pair_start", &cfg.app, 60, 60)?;
    let started = now();
    team.system(|db| available(db, &cfg))?;
    let (subject, replay, issued) = platform::exchange(&team, &cfg, &input.code).await?;
    let earliest = issued.map_or(started, |time| started.min(time - PLATFORM_SKEW));
    // Short code for manual entry. The independent secret stays in memory
    // on the original device and is never placed in a link or QR code.
    let code = uuid::Uuid::new_v4().simple().to_string()[..16].to_uppercase();
    let proof = secret();
    let expires = now() + TTL;
    team.system(|db|{
        available(db,&cfg)?;
        if revoked_since(db,&cfg.scope(),&subject,earliest)? {return Err(STALE);}
        db.execute("DELETE FROM channel_pairings WHERE expires<=unixepoch()",[]).map_err(sql)?;
        db.execute("DELETE FROM channel_proofs WHERE expires<=unixepoch()",[]).map_err(sql)?;
        if db.execute("INSERT OR IGNORE INTO channel_proofs(scope,proof,expires) VALUES(?1,?2,unixepoch()+900)",params![cfg.scope(),replay]).map_err(sql)?==0 {return Err(CONFLICT);}
        db.execute("INSERT INTO channel_pairings(id,app,scope,space,subject,code,proof,expires)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![id(),cfg.app,cfg.scope(),cfg.space,subject,digest(&code),digest(&proof),expires]).map_err(sql)?;
        Ok(())
    })?;
    Ok(Json(
        json!({"code":code,"proof":proof,"expires_at":expires,"account":mask(&subject)}),
    ))
}

pub(super) async fn preview(
    State(team): State<Arc<Team>>,
    a: Actor,
    Json(input): Json<Code>,
) -> Reply {
    limit(&team, "pair_preview", &a.user, 10, 60)?;
    let code = input.code.trim().to_ascii_uppercase();
    if code.len() != 16 || !code.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(BAD);
    }
    let result=team.tx(&a,|db|{
        browser(db,&a)?;
        let (challenge,alias,scope,subject,expires):(String,String,String,String,i64)=db.query_row(
            "UPDATE channel_pairings SET user=?1,session=?2 WHERE code=?3 AND space=?4 AND user IS NULL AND expires>unixepoch()
             RETURNING id,app,scope,subject,expires",
            params![a.user,a.session,digest(&code),a.space],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))
        ).optional().map_err(sql)?.ok_or(STALE)?;
        let cfg=app(&alias)?;
        available(db,&cfg)?;
        if cfg.scope()!=scope || cfg.space!=a.space {return Err(STALE);}
        let occupied:bool=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM external_identities WHERE scope=?1 AND subject=?2 AND user<>?3)",
            params![scope,subject,a.user],|r|r.get(0)
        ).map_err(sql)?;
        if occupied {return Err(CONFLICT);}
        Ok(json!({"id":challenge,"provider":cfg.provider,"app":alias,"account":mask(&subject),"expires_at":expires}))
    })?;
    Ok(Json(result))
}

pub(super) async fn approve(
    State(team): State<Arc<Team>>,
    a: Actor,
    Json(input): Json<Id>,
) -> Reply {
    team.tx(&a,|db|{
        browser(db,&a)?;
        if db.execute(
            "UPDATE channel_pairings SET approved=1 WHERE id=?1 AND space=?2 AND user=?3 AND session=?4 AND expires>unixepoch() AND approved=0",
            params![input.id,a.space,a.user,a.session]
        ).map_err(sql)?!=1 { return Err(STALE); }
        audit(db,&a,"channel.pair.approve",&input.id)
    })?;
    Ok(Json(json!({"approved":true})))
}

fn owner(db: &Connection, proof: &str) -> Res<Option<(App, Actor, String)>> {
    let (alias,scope,space,who,user,session,approved):(String,String,String,String,Option<String>,Option<String>,bool)=db.query_row(
        "SELECT app,scope,space,subject,user,session,approved FROM channel_pairings WHERE proof=?1 AND expires>unixepoch()",
        [digest(proof)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))
    ).optional().map_err(sql)?.ok_or(STALE)?;
    let cfg = app(&alias)?;
    available(db, &cfg)?;
    if cfg.scope() != scope || cfg.space != space {
        return Err(STALE);
    }
    if !approved {
        return Ok(None);
    }
    let a = active_device(db, &space, &user.ok_or(STALE)?, &session.ok_or(STALE)?)?;
    browser(db, &a)?;
    Ok(Some((cfg, a, who)))
}

pub(super) async fn check(State(team): State<Arc<Team>>, Json(input): Json<Proof>) -> Reply {
    let result = team.system(|db| {
        let Some((_, a, who)) = owner(db, &input.proof)? else {
            return Ok(json!({"state":"pending"}));
        };
        let name: String = db
            .query_row("SELECT name FROM users WHERE id=?1", [&a.user], |r| {
                r.get(0)
            })
            .map_err(sql)?;
        Ok(json!({"state":"ready","name":name,"user_id":a.user,"account":mask(&who)}))
    })?;
    Ok(Json(result))
}

pub(super) async fn finish(State(team): State<Arc<Team>>, Json(input): Json<Finish>) -> Reply {
    let result = team.system(|db| {
        let Some((cfg, a, subject)) = owner(db, &input.proof)? else {
            return Err(CONFLICT);
        };
        db.execute(
            "DELETE FROM channel_pairings WHERE proof=?1",
            [digest(&input.proof)],
        )
        .map_err(sql)?;
        if !input.confirm {
            return Ok(json!({"cancelled":true}));
        }
        let scope = cfg.scope();
        let bound: String = db
            .query_row(
                "INSERT INTO external_identities(scope,subject,user) VALUES(?1,?2,?3)
             ON CONFLICT(scope,subject) DO UPDATE SET user=user RETURNING user",
                params![scope, subject, a.user],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if bound != a.user {
            return Err(CONFLICT);
        }
        let old: Option<String> = db
            .query_row(
                "SELECT id FROM channel_connections WHERE scope=?1 AND subject=?2 AND active=1",
                params![scope, subject],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        let connection = old.clone().unwrap_or_else(id);
        if let Some(old_id) = old {
            let old = Link::owned(db, &a, &old_id)?;
            if old.app != cfg.app {
                return Err(CONFLICT);
            }
            revoke(db, &old)?;
            // Explicit re-authentication of an existing identity preserves its
            // opt-ins, but a queued message cannot outlive the old device.
            delivery::cancel(db, &connection, "reauthenticated")?;
        }
        let token = issue_device(db, &a, &format!("{} · {}", cfg.provider, mask(&subject)))?;
        db.execute(
            "INSERT INTO channel_connections(id,app,scope,space,user,subject,account,session)
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(id) DO UPDATE SET session=excluded.session,created=excluded.created",
            params![
                connection,
                cfg.app,
                scope,
                a.space,
                a.user,
                subject,
                mask(&subject),
                digest(&token)
            ],
        )
        .map_err(sql)?;
        db.execute(
            "DELETE FROM channel_pairings WHERE scope=?1 AND subject=?2",
            params![scope, subject],
        )
        .map_err(sql)?;
        audit(db, &a, "channel.pair.finish", &connection)?;
        Ok(
            json!({"token":token,"connection_id":connection,"user_id":a.user,"space":a.space,
            "template":if cfg.provider=="wechat" && cfg.push {Some(&cfg.template)} else {None}}),
        )
    })?;
    Ok(Json(result))
}

fn revoke(db: &Connection, link: &Link) -> Res<()> {
    match revoke_device(db, &link.user, &link.session) {
        Err(code) if code == MISSING || code == STALE => Ok(()),
        other => other,
    }
}

fn clear_grants(db: &Connection, link: &Link, reason: &str) -> Res<()> {
    delivery::cancel(db, &link.id, reason)?;
    db.execute("DELETE FROM channel_routes WHERE connection=?1", [&link.id])
        .map_err(sql)?;
    db.execute(
        "DELETE FROM channel_external_messages WHERE connection=?1",
        [&link.id],
    )
    .map_err(sql)?;
    db.execute(
        "DELETE FROM channel_pairings WHERE scope=?1 AND subject=?2",
        params![link.scope, link.who],
    )
    .map_err(sql)?;
    Ok(())
}

pub(in crate::hub::team) fn suspend_user(db: &Connection, user: &str) -> Res<()> {
    // Keep the verified identity bound and visible for explicit unlinking.
    // The session has already been revoked. No platform configuration or
    // network access is needed to cancel a paused connection's permissions.
    db.execute("DELETE FROM channel_pairings WHERE user=?1", [user])
        .map_err(sql)?;
    let connections = rows(
        db,
        "SELECT id FROM channel_connections WHERE user=?1 AND active=1",
        [user],
        |row| row.get::<_, String>(0),
    )?;
    for id in connections {
        let link = Link::load(db, &id)?;
        record_revocation(db, &link.scope, Some(&link.who))?;
        clear_grants(db, &link, "account_suspended")?;
        db.execute(
            "UPDATE channel_bots SET active=0,started=max(started,unixepoch())
             WHERE scope=?1 AND subject=?2",
            params![link.scope, link.who],
        )
        .map_err(sql)?;
    }
    Ok(())
}

pub(super) fn revoke_app(db: &Connection, cfg: &App) -> Res<()> {
    // An administrator can withdraw the app's authority, but only the
    // verified user can release their platform identity for a new owner.
    let scope = cfg.scope();
    record_revocation(db, &scope, None)?;
    let connections = rows(
        db,
        "SELECT id FROM channel_connections WHERE scope=?1 AND space=?2 AND active=1",
        params![scope, cfg.space],
        |row| row.get::<_, String>(0),
    )?;
    for id in connections {
        let link = Link::load(db, &id)?;
        revoke(db, &link)?;
        clear_grants(db, &link, "app_revoked")?;
    }
    // Also stop users who started the bot but have not yet finished pairing.
    db.execute(
        "UPDATE channel_bots SET active=0,started=max(started,unixepoch()) WHERE scope=?1",
        [&scope],
    )
    .map_err(sql)?;
    db.execute("DELETE FROM channel_pairings WHERE scope=?1", [&scope])
        .map_err(sql)?;
    Ok(())
}

fn disconnect(db: &Connection, link: &Link) -> Res<()> {
    revoke(db, link)?;
    record_revocation(db, &link.scope, Some(&link.who))?;
    clear_grants(db, link, "unlinked")?;
    db.execute(
        "DELETE FROM channel_bots WHERE scope=?1 AND subject=?2",
        params![link.scope, link.who],
    )
    .map_err(sql)?;
    db.execute(
        "DELETE FROM external_identities WHERE scope=?1 AND subject=?2 AND user=?3",
        params![link.scope, link.who, link.user],
    )
    .map_err(sql)?;
    db.execute(
        "UPDATE channel_connections SET active=0,subject='',account='' WHERE id=?1",
        [&link.id],
    )
    .map_err(sql)?;
    Ok(())
}

pub(super) async fn unlink(
    State(team): State<Arc<Team>>,
    a: Actor,
    Json(input): Json<ConnectionId>,
) -> Reply {
    team.tx(&a, |db| {
        browser(db, &a)?;
        let link = Link::owned(db, &a, &input.connection_id)?;
        disconnect(db, &link)?;
        audit(db, &a, "channel.unlink", &link.id)
    })?;
    Ok(Json(json!({"ok":true})))
}
