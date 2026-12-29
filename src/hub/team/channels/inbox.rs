use super::*;

struct Event {
    id: String,
    who: String,
    external: String,
    text: String,
    reply: Option<String>,
    thread: Option<String>,
    ambiguous: bool,
    date: i64,
}

fn positive(v: &Value) -> Res<String> {
    v.as_i64()
        .filter(|n| *n > 0)
        .map(|n| n.to_string())
        .ok_or(BAD)
}

fn parse(cfg: &App, v: &Value) -> Res<Option<Event>> {
    if cfg.provider == "telegram" {
        let m = &v["message"];
        if m.is_null() || m["from"]["is_bot"] == true || m["text"].is_null() {
            return Ok(None);
        }
        if m["chat"]["type"] != "private"
            || m["from"]["is_bot"] != false
            || m["chat"]["id"] != m["from"]["id"]
        {
            return Err(DENIED);
        }
        let who = positive(&m["from"]["id"])?;
        let reply = &m["reply_to_message"];
        let reference = (!reply.is_null())
            .then(|| positive(&reply["message_id"]))
            .transpose()?;
        let ambiguous = !m["forward_origin"].is_null()
            || !m["external_reply"].is_null()
            || (!reply.is_null()
                && (reply["chat"]["id"] != m["chat"]["id"]
                    || reply["from"]["is_bot"] != true
                    || positive(&reply["from"]["id"]).ok().as_deref() != Some(&cfg.app_id)));
        Ok(Some(Event {
            id: v["update_id"]
                .as_i64()
                .filter(|n| *n >= 0)
                .ok_or(BAD)?
                .to_string(),
            who,
            external: positive(&m["message_id"])?,
            text: m["text"].as_str().ok_or(BAD)?.to_owned(),
            reply: reference,
            thread: (!m["message_thread_id"].is_null())
                .then(|| positive(&m["message_thread_id"]))
                .transpose()?,
            ambiguous,
            date: m["date"].as_i64().ok_or(BAD)?,
        }))
    } else {
        if v["conversationType"] != "1"
            || v["senderCorpId"] != cfg.tenant
            || v["robotCode"] != cfg.robot_code
        {
            return Err(DENIED);
        }
        if v["msgtype"] != "text" || v["senderId"] == v["chatbotUserId"] && !v["senderId"].is_null()
        {
            return Ok(None);
        }
        let external = v["msgId"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or(BAD)?
            .to_owned();
        Ok(Some(Event {
            id: external.clone(),
            external,
            who: v["senderStaffId"]
                .as_str()
                .filter(|s| label(s))
                .ok_or(DENIED)?
                .to_owned(),
            text: v["text"]["content"].as_str().ok_or(BAD)?.to_owned(),
            reply: None,
            thread: None,
            ambiguous: true,
            date: v["createAt"].as_i64().ok_or(BAD)? / 1000,
        }))
    }
}

struct Target {
    room: String,
    generation: i64,
    route: String,
    message: Option<String>,
    topic: String,
}

fn target(
    db: &Connection,
    a: &Actor,
    link: &Link,
    cfg: &App,
    event: &Event,
) -> Res<Option<Target>> {
    if !cfg.push || event.ambiguous || (event.reply.is_none() && event.thread.is_none()) {
        return Ok(None);
    }
    // A dangling reply must not silently fall through to a thread, nor may an
    // unknown or contradictory thread override a positively resolved reply.
    let resolved: Option<(String, String)> = if let Some(ext) = &event.reply {
        let mapped=db.query_row(
            "SELECT route,message FROM channel_external_messages WHERE connection=?1 AND chat=?2
             AND external=?3 AND direction='out' AND expires>unixepoch()",
            params![link.id,event.who,ext],|r|Ok((r.get(0)?,r.get(1)?))
        ).optional().map_err(sql)?;
        if mapped.is_none() {
            return Ok(None);
        }
        mapped
    } else {
        None
    };
    let rid = resolved.as_ref().map(|(route, _)| route);
    // Telegram dates are whole seconds. A delayed thread-only message from
    // an old binding (including the second it was replaced) must not go to
    // the new room. A current outbound receipt identifies a specific route,
    // but any supplied thread still has to agree with that receipt.
    let Some((route, room, generation)) = db
        .query_row(
            "SELECT id,room,generation FROM channel_routes WHERE connection=?1 AND mode='full'
          AND (?2 IS NULL OR id=?2) AND (?3 IS NULL OR thread=?3) AND (?4 OR thread IS NULL)
          AND (?2 IS NOT NULL OR (granted_at>0 AND granted_at<?5))",
            params![link.id, rid, event.thread, cfg.topics, event.date],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()
        .map_err(sql)?
    else {
        return Ok(None);
    };
    let visible = match im::room(db, a, &room) {
        Ok(v) => v,
        Err(MISSING | DENIED) => return Ok(None),
        Err(e) => return Err(e),
    };
    if visible["external"] != "full" || visible["generation"] != generation {
        return Ok(None);
    }
    let message = resolved.map(|(_, mid)| mid);
    let topic = if let Some(mid) = &message {
        match im::message(db, a, &room, mid) {
            Ok(m) if m["withdrawn"] == false => m["topic"].as_str().unwrap_or_default().to_owned(),
            Ok(_) | Err(MISSING | DENIED) => return Ok(None),
            Err(e) => return Err(e),
        }
    } else {
        String::new()
    };
    Ok(Some(Target {
        room,
        generation,
        route,
        message,
        topic,
    }))
}

fn route(db: &Connection, cfg: &App, event: &Event) -> Res<&'static str> {
    let revoked = revoked_since(db, &cfg.scope(), &event.who, event.date - PLATFORM_SKEW)?;
    if cfg.provider == "telegram" && !event.ambiguous {
        let start = matches!(
            event.text.split_whitespace().next(),
            Some("/start" | "/app")
        );
        if start || event.text.trim() == "/stop" {
            if revoked {
                return Ok("ignored");
            }
            // Keep the last stop as a tombstone. A delayed command cannot turn
            // the bot back on or cancel a newer opt-in, even in the same second.
            let message_id = event.external.parse::<i64>().map_err(|_| BAD)?;
            let changed = db.execute(
                "INSERT INTO channel_bots(scope,subject,started,message_id,active) VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(scope,subject) DO UPDATE SET started=excluded.started,
                    message_id=excluded.message_id,active=excluded.active
                 WHERE (excluded.started,excluded.message_id) > (started,message_id)",
                params![cfg.scope(), event.who, event.date, message_id, start],
            ).map_err(sql)?;
            if changed == 0 {
                return Ok("ignored");
            }
            if start {
                return Ok("open");
            }
            db.execute(
                "DELETE FROM channel_previews WHERE connection IN (SELECT id FROM channel_connections
                 WHERE scope=?1 AND subject=?2 AND active=1)",
                params![cfg.scope(), event.who],
            )
            .map_err(sql)?;
            let ids = rows(
                db,
                "SELECT r.id FROM channel_routes r JOIN channel_connections c ON c.id=r.connection
                WHERE c.scope=?1 AND c.subject=?2 AND c.active=1",
                params![cfg.scope(), event.who],
                |r| r.get::<_, String>(0),
            )?;
            for rid in ids {
                delivery::remove_route(db, &rid)?;
            }
            return Ok("stopped");
        }
    }
    let cid: String = db
        .query_row(
            "SELECT id FROM channel_connections WHERE scope=?1 AND subject=?2 AND active=1",
            params![cfg.scope(), event.who],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?
        .ok_or(DENIED)?;
    let link = Link::load(db, &cid)?;
    let a = link.valid(db, cfg)?;
    if revoked
        || event.date
            < db.query_row(
                "SELECT created FROM channel_connections WHERE id=?1",
                [&cid],
                |r| r.get::<_, i64>(0),
            )
            .map_err(sql)?
    {
        return Err(STALE);
    }
    if let Some(t) = target(db, &a, &link, cfg, event)? {
        let origin = format!("channel:{}", link.id);
        let key = format!("{}:{}", link.id, digest(&event.id));
        let message = im::incoming(
            db,
            &a,
            &t.room,
            &key,
            &event.text,
            im::Route {
                generation: t.generation,
                origin: &origin,
                reply_to: t.message.as_deref(),
                topic: &t.topic,
                mentions: Vec::new(),
            },
        )?;
        db.execute("INSERT INTO channel_external_messages(connection,chat,external,direction,route,message,expires)
            VALUES(?1,?2,?3,'in',?4,?5,unixepoch()+604800)",
            params![link.id,event.who,event.external,t.route,message["id"].as_str().ok_or(INTERNAL)?]).map_err(sql)?;
        return Ok("accepted");
    }
    let mut options = BTreeMap::new();
    for room in im::list(db, &a)? {
        options.insert(
            room["id"].as_str().ok_or(INTERNAL)?.to_owned(),
            room["generation"].as_i64().ok_or(INTERNAL)?,
        );
    }
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM channel_drafts WHERE connection=?1 AND expires>unixepoch()",
            [&cid],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if count >= 20 {
        return Err(LIMITED);
    }
    if options.is_empty() {
        return Ok("no_target");
    }
    db.execute(
        "INSERT INTO channel_drafts(id,connection,event,body,choices,expires)
        VALUES(?1,?2,?3,?4,?5,unixepoch()+600)",
        params![id(), cid, event.id, event.text, json!(options).to_string()],
    )
    .map_err(sql)?;
    Ok("choose")
}

pub(super) async fn callback(
    State(team): State<Arc<Team>>,
    Path((provider, alias)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Reply {
    let cfg = app(&alias)?;
    if cfg.provider != provider || !cfg.enabled {
        return Err(MISSING);
    }
    platform::signed(&headers, &cfg)?;
    let Some(event) = parse(&cfg, &body)? else {
        return Ok(Json(json!({"state":"ignored"})));
    };
    if event.text.trim().is_empty() || event.text.len() > 16384 || event.text.contains('\0') {
        return Err(BAD);
    }
    if !(now() - PLATFORM_WINDOW..=now() + PLATFORM_SKEW).contains(&event.date) {
        return Err(STALE);
    }
    limit(&team, "callback", &cfg.app, 60, 1)?;
    let stamp = digest(
        &json!([
            event.who,
            event.external,
            event.text,
            event.reply,
            event.thread,
            event.ambiguous,
            event.date
        ])
        .to_string(),
    );
    let external = digest(&json!([event.who, event.external]).to_string());
    let (state,new)=team.system(|db|{
        available(db,&cfg)?;
        if let Some((state,old))=db.query_row(
            "SELECT state,stamp FROM channel_inbound WHERE scope=?1 AND (event=?2 OR external=?3)",
            params![cfg.scope(),event.id,external],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))
        ).optional().map_err(sql)? {
            if old!=stamp{return Err(CONFLICT);}
            return Ok((state,false));
        }
        let state=route(db,&cfg,&event)?;
        db.execute("INSERT INTO channel_inbound(scope,event,external,state,stamp) VALUES(?1,?2,?3,?4,?5)",
            params![cfg.scope(),event.id,external,state,stamp]).map_err(sql)?;
        Ok((state.to_owned(),true))
    })?;
    if new && matches!(state.as_str(), "open" | "choose" | "no_target") {
        if cfg.provider == "telegram" {
            let text = match state.as_str() {
                "open" => "打开 FunFleet，通过已登录的网页完成配对。",
                "choose" => "消息尚未发送，请打开 FunFleet 选择目标群并核对正文。",
                _ => "没有可用群，请先接受邀请。",
            };
            return Ok(Json(
                json!({"state":state,"method":"sendMessage","chat_id":event.who,"text":text,
                "reply_markup":{"inline_keyboard":[[{"text":"打开 FunFleet","web_app":{"url":cfg.launch(&team)}}]]}}),
            ));
        }
        if let (Some(url), Some(expires)) = (
            body["sessionWebhook"].as_str(),
            body["sessionWebhookExpiredTime"].as_i64(),
        ) {
            let url = url.to_owned();
            tokio::spawn(async move {
                platform::ding_reply(&team, &url, expires).await;
            });
        }
    }
    Ok(Json(json!({"state":state})))
}

pub(super) async fn pending(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a,|db|{
        let drafts=rows(db,"SELECT d.id,d.connection,d.body,d.choices,d.expires FROM channel_drafts d
            JOIN channel_connections c ON c.id=d.connection WHERE c.space=?1 AND c.user=?2 AND c.active=1
            AND (?3 OR c.session=?4) AND d.expires>unixepoch() ORDER BY d.rowid LIMIT 20",
            params![a.space,a.user,browser_session(db,&a)?,a.session],
            |r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?)))?;
        let mut pending=Vec::new();
        for (id,cid,text,choices,expires) in drafts {
            let link=Link::owned(db,&a,&cid)?;
            let Ok(cfg)=app(&link.app) else {continue;};
            if link.valid(db,&cfg).is_err(){continue;}
            let options:Value=serde_json::from_str(&choices).map_err(|_|INTERNAL)?;
            let rooms=im::list(db,&a)?.into_iter().filter(|room|
                room["id"].as_str().is_some_and(|id|options[id]==room["generation"])
            ).map(|room|json!({"id":room["id"],"name":room["name"]})).collect::<Vec<_>>();
            if !rooms.is_empty(){
                pending.push(json!({"id":id,"app":cfg.app,"text":text,"rooms":rooms,"expires_at":expires}));
            }
        }
        Ok(Json(json!({"pending":pending})))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    id: String,
    room_id: String,
}

fn draft(db: &Connection, a: &Actor, did: &str, rid: &str) -> Res<(Link, String, String, Value)> {
    let (cid,event,text,choices):(String,String,String,String)=db.query_row(
        "SELECT connection,event,body,choices FROM channel_drafts WHERE id=?1 AND expires>unixepoch()",
        [did],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))
    ).optional().map_err(sql)?.ok_or(STALE)?;
    let link = Link::owned(db, a, &cid)?;
    link.valid(db, &app(&link.app)?)?;
    let room = im::room(db, a, rid)?;
    let options: Value = serde_json::from_str(&choices).map_err(|_| INTERNAL)?;
    if options[rid] != room["generation"] {
        return Err(CONFLICT);
    }
    Ok((link, event, text, room))
}

pub(super) async fn preview(
    State(team): State<Arc<Team>>,
    a: Actor,
    Json(input): Json<Selection>,
) -> Reply {
    team.tx(&a, |db| {
        let (_, _, text, room) = draft(db, &a, &input.id, &input.room_id)?;
        let token = id();
        db.execute(
            "UPDATE channel_drafts SET preview=?2,session=?3,room=?4,version=?5 WHERE id=?1",
            params![
                input.id,
                token,
                a.session,
                input.room_id,
                room["version"].as_i64().ok_or(INTERNAL)?
            ],
        )
        .map_err(sql)?;
        Ok(Json(
            json!({"id":token,"room_id":input.room_id,"room_name":room["name"],"text":text}),
        ))
    })
}

pub(super) async fn confirm(
    State(team): State<Arc<Team>>,
    a: Actor,
    Json(input): Json<Id>,
) -> Reply {
    team.tx(&a, |db| {
        let (draft_id, rid, version): (String, String, i64) = db
            .query_row(
                "SELECT id,room,version FROM channel_drafts WHERE preview=?1 AND session=?2",
                params![input.id, a.session],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sql)?
            .ok_or(STALE)?;
        let (link, event, text, room) = draft(db, &a, &draft_id, &rid)?;
        if room["version"] != version {
            return Err(CONFLICT);
        }
        let origin = format!("channel:{}", link.id);
        let key = format!("{}:{}", link.id, digest(&event));
        let message = im::incoming(
            db,
            &a,
            &rid,
            &key,
            &text,
            im::Route {
                generation: room["generation"].as_i64().ok_or(INTERNAL)?,
                origin: &origin,
                reply_to: None,
                topic: "",
                mentions: Vec::new(),
            },
        )?;
        db.execute(
            "UPDATE channel_inbound SET state='accepted' WHERE scope=?1 AND event=?2",
            params![link.scope, event],
        )
        .map_err(sql)?;
        db.execute("DELETE FROM channel_drafts WHERE id=?1", [draft_id])
            .map_err(sql)?;
        audit(db, &a, "channel.route.confirm", &rid)?;
        Ok(Json(message))
    })
}
