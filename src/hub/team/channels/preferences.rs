use super::*;

fn manager(a: &Actor) -> bool {
    matches!(a.role.as_str(), "admin" | "owner")
}

pub(super) async fn index(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a,|db|{
        let mut apps=Vec::new();
        for cfg in platform::apps()?.iter().filter(|c|c.space==a.space) {
            let ready=cfg.enabled && cfg.key().is_ok() && (cfg.provider!="telegram" || cfg.webhook().is_ok());
            apps.push(json!({"app":cfg.app,"provider":cfg.provider,"enabled":ready,
                "paused":paused(db,cfg)?,"launch_url":if cfg.provider=="wechat" {None}else{Some(cfg.launch(&team))},
                "capabilities":{"push":cfg.push,"reply":cfg.provider=="telegram" || !cfg.robot_code.is_empty(),
                    "topics":cfg.topics,"mini_app":true,"login":ready,"files":false,"edit":false,
                    "recall":cfg.provider=="telegram","format":"text","max_bytes":3500,"per_second":1}}));
        }
        let browser = browser_session(db, &a)?;
        let manage = browser && manager(&a);
        let ids=rows(db,"SELECT id FROM channel_connections WHERE space=?1 AND user=?2 AND active=1
            AND (?3 OR session=?4) ORDER BY rowid",
            params![a.space,a.user,browser,a.session],|r|r.get::<_,String>(0))?;
        let mut connections=Vec::new();
        for cid in ids {
            let link=Link::owned(db,&a,&cid)?;
            let cfg=app(&link.app).ok().filter(|c|c.scope()==link.scope && c.space==a.space);
            let active=cfg.as_ref().is_some_and(|c|link.valid(db,c).is_ok());
            let subs=rows(db,"SELECT r.room,r.mode,r.thread FROM channel_routes r JOIN im_members m
                ON m.room=r.room AND m.kind='user' AND m.member=?2 AND m.active=1 AND m.generation=r.generation
                JOIN im_rooms g ON g.id=r.room AND g.space=?3 AND g.closed=0
                WHERE r.connection=?1 ORDER BY r.rowid",params![cid,a.user,a.space],|r|Ok(json!({
                    "room_id":r.get::<_,String>(0)?,"mode":r.get::<_,String>(1)?,"thread":r.get::<_,Option<String>>(2)?
                })))?;
            connections.push(json!({"id":cid,"app":link.app,"provider":cfg.map(|c|c.provider).unwrap_or_default(),
                "account":link.account,"active":active,"subscriptions":subs}));
        }
        let deliveries=rows(db,
            "SELECT d.id,d.state,d.reason,c.app,d.room,d.attempts FROM channel_deliveries d
             JOIN channel_connections c ON c.id=d.connection
             WHERE c.space=?1 AND ((c.user=?2 AND (?4 OR c.session=?5)) OR ?3)
             AND d.state IN ('unknown','failed','copied','retry')
             ORDER BY d.rowid DESC LIMIT 100",params![a.space,a.user,manage,browser,a.session],|r|Ok(json!({
                "id":r.get::<_,String>(0)?,"state":r.get::<_,String>(1)?,"reason":r.get::<_,String>(2)?,
                "app":r.get::<_,String>(3)?,"room_id":r.get::<_,String>(4)?,"attempts":r.get::<_,i64>(5)?
            })))?;
        Ok(Json(json!({"apps":apps,"connections":connections,"deliveries":deliveries,"manage":manage})))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Choice {
    connection_id: String,
    room_id: String,
    mode: String,
    thread: Option<String>,
}

pub(super) fn allowed(policy: &str, mode: &str) -> bool {
    mode == "off"
        || (mode == "notice" && matches!(policy, "notice" | "full"))
        || (policy == "full" && mode == "full")
}

struct Review {
    generation: i64,
    stamp: String,
    previous: Option<String>,
    name: String,
}

fn review(db: &Connection, a: &Actor, link: &Link, input: &Choice) -> Res<Review> {
    let room = im::room(db, a, &input.room_id)?;
    let policy = room["external"].as_str().ok_or(INTERNAL)?;
    if !allowed(policy, &input.mode) {
        return Err(DENIED);
    }
    let mut target = None;
    if input.mode != "off" {
        let cfg = app(&link.app)?;
        link.valid(db, &cfg)?;
        if !cfg.push || (cfg.provider == "wechat" && input.mode == "full") {
            return Err(DENIED);
        }
        if let Some(thread) = &input.thread {
            if !cfg.topics || !platform::decimal(thread) {
                return Err(BAD);
            }
            let duplicate:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM channel_routes WHERE connection=?1 AND thread=?2 AND room<>?3)",
                params![link.id,thread,input.room_id],|r|r.get(0)).map_err(sql)?;
            if duplicate {
                return Err(CONFLICT);
            }
        }
        if cfg.provider == "telegram" {
            let started: bool = db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM channel_bots WHERE scope=?1 AND subject=?2 AND active=1)",
                    params![link.scope, link.who],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            if !started {
                return Err(CONFLICT);
            }
        }
        target = Some((cfg.template, cfg.robot_code));
    }
    let previous = db
        .query_row(
            "SELECT id FROM channel_routes WHERE connection=?1 AND room=?2",
            params![link.id, input.room_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?;
    Ok(Review {
        generation: room["generation"].as_i64().ok_or(INTERNAL)?,
        stamp: digest(
            &json!([room["version"], room["name"], policy, link.session, target]).to_string(),
        ),
        previous,
        name: room["name"].as_str().ok_or(INTERNAL)?.to_owned(),
    })
}

pub(super) async fn preview(
    State(team): State<Arc<Team>>,
    a: Actor,
    Json(mut input): Json<Choice>,
) -> Reply {
    if input.mode == "off" {
        input.thread = None;
    }
    team.tx(&a,|db|{
        let link=Link::owned(db,&a,&input.connection_id)?;
        let r=review(db,&a,&link,&input)?;
        let sample=match input.mode.as_str() {
            "off"=>"停止该群的外部通知".to_owned(),
            "notice"=>"群聊有新消息".to_owned(),
            _=>format!("【{}】真人或 AI · 作者名\n消息正文（不含附件或私有链接）",r.name)
        };
        let preview=id();
        let expires=now()+180;
        db.execute("DELETE FROM channel_previews WHERE expires<=unixepoch() OR (connection=?1 AND session=?2 AND room=?3)",
            params![link.id,a.session,input.room_id]).map_err(sql)?;
        db.execute("INSERT INTO channel_previews(id,connection,session,room,generation,policy,mode,thread,previous,expires)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![preview,link.id,a.session,input.room_id,r.generation,r.stamp,input.mode,input.thread,r.previous,expires]).map_err(sql)?;
        Ok(Json(json!({"id":preview,"room_name":r.name,"account":link.account,"mode":input.mode,
            "sample":sample,"thread":input.thread,"expires_at":expires})))
    })
}

fn take_preview(db: &Connection, a: &Actor, key: &str) -> Res<(Choice, Review)> {
    let (choice, stamp, generation, previous): (Choice, String, i64, Option<String>) = db
        .query_row(
            "DELETE FROM channel_previews WHERE id=?1 AND session=?2 AND expires>unixepoch()
                RETURNING connection,room,mode,thread,policy,generation,previous",
            params![key, a.session],
            |r| {
                Ok((
                    Choice {
                        connection_id: r.get(0)?,
                        room_id: r.get(1)?,
                        mode: r.get(2)?,
                        thread: r.get(3)?,
                    },
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()
        .map_err(sql)?
        .ok_or(STALE)?;
    let link = Link::owned(db, a, &choice.connection_id)?;
    let r = review(db, a, &link, &choice)?;
    if (r.stamp.as_str(), r.generation, &r.previous) != (stamp.as_str(), generation, &previous) {
        return Err(CONFLICT);
    }
    Ok((choice, r))
}

fn subscribe(db: &Connection, a: &Actor, choice: &Choice, r: &Review) -> Res<Option<String>> {
    if let Some(old) = &r.previous {
        delivery::remove_route(db, old)?;
    }
    let route = (choice.mode != "off").then(id);
    if let Some(key) = &route {
        db.execute(
            "INSERT INTO channel_routes(id,connection,room,generation,mode,thread)
                VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                key,
                choice.connection_id,
                choice.room_id,
                r.generation,
                choice.mode,
                choice.thread
            ],
        )
        .map_err(sql)?;
    }
    audit(db, a, "channel.subscribe", &choice.room_id)?;
    Ok(route)
}

pub(super) async fn confirm(
    State(team): State<Arc<Team>>,
    a: Actor,
    Json(input): Json<Id>,
) -> Reply {
    team.tx(&a, |db| {
        let (choice, r) = take_preview(db, &a, &input.id)?;
        subscribe(db, &a, &choice, &r)?;
        Ok(())
    })?;
    Ok(Json(json!({"ok":true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Consent {
    preview_id: String,
    connection_id: String,
    room_id: String,
    template: String,
    accepted: bool,
}

pub(super) async fn consent(
    State(team): State<Arc<Team>>,
    a: Actor,
    Json(input): Json<Consent>,
) -> Reply {
    team.tx(&a, |db| {
        let link = Link::owned(db, &a, &input.connection_id)?;
        let cfg = app(&link.app)?;
        link.valid(db, &cfg)?;
        if link.session != a.session
            || cfg.provider != "wechat"
            || !cfg.push
            || cfg.template != input.template
        {
            return Err(DENIED);
        }
        // Consume exactly the preview displayed before the native prompt.
        // A delayed response cannot revive or revoke another route's grant.
        let (choice, r) = take_preview(db, &a, &input.preview_id)?;
        if choice.connection_id != link.id
            || choice.room_id != input.room_id
            || choice.mode != "notice"
        {
            return Err(CONFLICT);
        }
        if input.accepted {
            let route = subscribe(db, &a, &choice, &r)?.ok_or(INTERNAL)?;
            db.execute(
                "INSERT INTO channel_consents(route,after_row,template)
                 VALUES(?1,(SELECT coalesce(max(rowid),0) FROM channel_deliveries),?2)",
                params![route, cfg.template],
            )
            .map_err(sql)?;
        } else if let Some(route) = r.previous {
            db.execute("DELETE FROM channel_consents WHERE route=?1", [route])
                .map_err(sql)?;
        }
        audit(db, &a, "channel.consent", &input.room_id)
    })?;
    Ok(Json(json!({"ok":true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Admin {
    app: String,
    paused: bool,
    #[serde(default)]
    revoke: bool,
}

pub(super) async fn admin(
    State(team): State<Arc<Team>>,
    a: Actor,
    Json(input): Json<Admin>,
) -> Reply {
    if !manager(&a) {
        return Err(DENIED);
    }
    let cfg = app(&input.app)?;
    if cfg.space != a.space {
        return Err(MISSING);
    }
    if input.revoke && !input.paused {
        return Err(BAD);
    }
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        db.execute(
            "INSERT INTO channel_control(app,scope,paused) VALUES(?1,?2,?3)
            ON CONFLICT(app,scope) DO UPDATE SET paused=excluded.paused",
            params![cfg.app, cfg.scope(), input.paused],
        )
        .map_err(sql)?;
        if input.revoke {
            let ids = rows(
                db,
                "SELECT id FROM channel_connections WHERE scope=?1 AND space=?2 AND active=1",
                params![cfg.scope(), a.space],
                |r| r.get::<_, String>(0),
            )?;
            for cid in ids {
                pairing::disconnect(db, &Link::load(db, &cid)?)?;
            }
            db.execute("DELETE FROM channel_pairings WHERE scope=?1", [cfg.scope()])
                .map_err(sql)?;
        }
        audit(
            db,
            &a,
            if input.revoke {
                "channel.revoke"
            } else if input.paused {
                "channel.pause"
            } else {
                "channel.resume"
            },
            &cfg.app,
        )
    })?;
    Ok(Json(json!({"ok":true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Resolve {
    id: String,
    decision: String,
}

pub(super) async fn resolve(
    State(team): State<Arc<Team>>,
    a: Actor,
    Json(input): Json<Resolve>,
) -> Reply {
    if !manager(&a) {
        return Err(DENIED);
    }
    let state = match input.decision.as_str() {
        "sent" => "sent",
        "retry" => "pending",
        "cancel" => "cancelled",
        _ => return Err(BAD),
    };
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        let changed = db
            .execute(
                "UPDATE channel_deliveries SET state=?1,reason='manual',due=unixepoch(),attempts=0
                WHERE id=?2 AND state IN ('unknown','failed') AND connection IN
                    (SELECT id FROM channel_connections WHERE space=?3)
                AND (?1<>'pending' OR (redact=0 AND route IN (SELECT id FROM channel_routes)))",
                params![state, input.id, a.space],
            )
            .map_err(sql)?;
        if changed != 1 {
            return Err(CONFLICT);
        }
        audit(
            db,
            &a,
            &format!("channel.resolve.{}", input.decision),
            &input.id,
        )
    })?;
    Ok(Json(json!({"ok":true})))
}
