use super::*;

pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .route("/api/v2/conversations", get(index).post(create))
        .route(
            "/api/v2/conversations/{room}",
            get(detail).patch(update).delete(close),
        )
        .route("/api/v2/conversations/{room}/members", post(add))
        .route(
            "/api/v2/conversations/{room}/members/{kind}/{member}",
            axum::routing::delete(remove),
        )
        .route("/api/v2/conversations/{room}/invites", post(invite))
        .route("/api/v2/conversations/invites/preview", post(preview))
        .route("/api/v2/conversations/invites/accept", post(accept))
        .route("/api/v2/conversations/{room}/pin", axum::routing::put(pin))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    kind: String,
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRoom {
    kind: String,
    name: String,
    project_id: Option<String>,
    #[serde(default)]
    members: Vec<Member>,
    mode: Option<String>,
    host_id: Option<String>,
    external: Option<String>,
    allow_model: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    version: i64,
    name: Option<String>,
    mode: Option<String>,
    host_id: Option<String>,
    external: Option<String>,
    allow_model: Option<bool>,
}

pub(in crate::hub::team) fn room(db: &Connection, a: &Actor, r: &str) -> Res<Value> {
    let acc = access(db, a, r)?;
    let mut result=db.query_row("SELECT c.name,c.kind,c.owner,c.external,m.pinned,c.updated,
        (SELECT count(*) FROM im_messages t WHERE t.room=c.id AND t.seq>m.last_read AND t.seq>=m.visible_from
        AND NOT t.withdrawn AND NOT (t.author_kind='user' AND t.author=m.member)
        AND (?3 OR t.id NOT IN im_restricted)) FROM im_rooms c JOIN im_members m ON m.room=c.id AND m.member=?2 WHERE c.id=?1",
        params![r,a.user,acc.internal],|row|Ok(json!({
            "id":r,"name":row.get::<_,String>(0)?,"kind":row.get::<_,String>(1)?,
            "owner_id":row.get::<_,String>(2)?,"external":row.get::<_,String>(3)?,
            "pinned":row.get::<_,bool>(4)?,"updated":row.get::<_,i64>(5)?,"unread":row.get::<_,i64>(6)?,
            "project_id":acc.project,"seq":acc.seq,"version":acc.version,
            "generation":acc.generation,"visible_from":acc.visible_from,"last_read_seq":acc.last_read,
            "mode":acc.mode,"host_id":acc.host,"allow_model":acc.allow_model,"internal":acc.internal
        }))).map_err(sql)?;
    let mut stmt = db
        .prepare(
            "SELECT m.member,m.kind,CASE m.kind WHEN 'user' THEN u.name ELSE g.name END,
        m.generation,m.visible_from,m.guest FROM im_members m
        LEFT JOIN users u ON m.kind='user' AND u.id=m.member
        LEFT JOIN team_agents g ON m.kind='agent' AND g.id=m.member
        WHERE m.room=?1 AND m.active AND (m.kind='user' OR g.builtin
        OR (g.scope='personal' AND g.owner=?2 AND ?3)
        OR (g.scope='space' AND ?4) OR (g.scope='project' AND ?5))
        ORDER BY m.rowid",
        )
        .map_err(sql)?;
    let members = stmt
        .query_map(
            params![r, a.user, acc.direct, a.role != "guest", acc.internal],
            |row| {
                Ok(json!({"id":row.get::<_,String>(0)?,
        "kind":row.get::<_,String>(1)?,"name":row.get::<_,Option<String>>(2)?,
        "generation":row.get::<_,i64>(3)?,"visible_from":row.get::<_,i64>(4)?,
        "guest":row.get::<_,bool>(5)?}))
            },
        )
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    if !members.iter().any(|m| m["id"] == result["host_id"]) {
        result["host_id"] = Value::Null;
    }
    result["members"] = json!(members);
    Ok(result)
}

pub(in crate::hub::team) fn list(db: &Connection, a: &Actor) -> Res<Vec<Value>> {
    let mut stmt=db.prepare("SELECT c.id FROM im_rooms c JOIN im_members m ON m.room=c.id
        WHERE c.space=?1 AND NOT c.closed AND m.active AND m.member=?2 AND m.kind='user'
        AND (c.project IS NULL OR m.guest OR EXISTS(SELECT 1 FROM project_members p WHERE p.user=?2 AND p.project=c.project))
        ORDER BY m.pinned DESC,c.updated DESC,c.rowid DESC").map_err(sql)?;
    let ids = stmt
        .query_map(params![a.space, a.user], |row| row.get::<_, String>(0))
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    ids.iter().map(|r| room(db, a, r)).collect()
}

async fn index(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a, |db| Ok(Json(json!({"conversations":list(db,&a)?}))))
}
async fn detail(State(team): State<Arc<Team>>, a: Actor, Path(r): Path<String>) -> Reply {
    team.read(&a, |db| room(db, &a, &r).map(Json))
}

fn manage(db: &Connection, a: &Actor, r: &str, version: i64) -> Res<Access> {
    let acc = access(db, a, r)?;
    if !acc.owner {
        return Err(DENIED);
    }
    if acc.version != version {
        return Err(STALE);
    }
    Ok(acc)
}

fn join(
    db: &Connection,
    a: &Actor,
    r: &str,
    m: &Member,
    project: Option<&str>,
    start: i64,
    invited: bool,
) -> Res<()> {
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM im_members WHERE room=?1 AND active",
            [r],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if count >= 100 {
        return Err(BUSY);
    }
    let guest = match m.kind.as_str() {
        "agent" => {
            agents::assignable(db, a, &m.id, r)?;
            false
        }
        "user" => {
            let role: String = db
                .query_row(
                    "SELECT s.role FROM users u JOIN space_members s ON s.user=u.id
                WHERE u.id=?1 AND s.space=?2 AND u.enabled",
                    params![m.id, a.space],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?
                .ok_or(HIDDEN)?;
            let outside = project.is_some()
                && !db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM project_members WHERE user=?1 AND project=?2)",
                        params![m.id, project],
                        |row| row.get::<_, bool>(0),
                    )
                    .map_err(sql)?;
            if (role == "guest" || outside) && !invited {
                return Err(DENIED);
            }
            outside || role == "guest"
        }
        _ => return Err(BAD),
    };
    if db.execute("INSERT INTO im_members(room,kind,member,visible_from,last_read,guest) VALUES(?1,?2,?3,?4,?4-1,?5)
        ON CONFLICT(room,member) DO UPDATE SET generation=generation+1,active=1,pinned=0,
        visible_from=excluded.visible_from,last_read=excluded.last_read,guest=excluded.guest
        WHERE im_members.active=0 AND im_members.kind=excluded.kind",params![r,m.kind,m.id,start,guest]).map_err(sql)?!=1{
        return Err(STALE)
    }
    Ok(())
}

fn policy(
    db: &Connection,
    r: &str,
    mode: Option<&str>,
    host: Option<&str>,
    external: Option<&str>,
    allow: Option<bool>,
) -> Res<()> {
    if mode.is_some_and(|v| !matches!(v, "mention" | "host" | "active"))
        || external.is_some_and(|v| !matches!(v, "off" | "notice" | "full"))
    {
        return Err(BAD);
    }
    db.execute("UPDATE im_rooms SET mode=coalesce(?2,mode),host=CASE WHEN coalesce(?2,mode)='host'
        THEN coalesce(?3,host) ELSE NULL END,external=coalesce(?4,external),allow_model=coalesce(?5,allow_model) WHERE id=?1",
        params![r,mode,host,external,allow]).map_err(sql)?;
    if db
        .query_row(
            "SELECT mode='host' AND NOT EXISTS(SELECT 1 FROM im_members WHERE room=c.id
        AND kind='agent' AND member=c.host AND active) FROM im_rooms c WHERE c.id=?1",
            [r],
            |row| row.get::<_, bool>(0),
        )
        .map_err(sql)?
    {
        return Err(BAD);
    }
    Ok(())
}

async fn create(State(team): State<Arc<Team>>, a: Actor, Json(input): Json<NewRoom>) -> Reply {
    team.tx(&a, |db| {
        if a.role == "guest" {
            return Err(DENIED);
        }
        if !label(&input.name, 200)
            || !matches!(input.kind.as_str(), "group" | "direct")
            || (input.kind == "direct" && (input.members.len() != 1 || input.project_id.is_some()))
        {
            return Err(BAD);
        }
        if let Some(project) = &input.project_id {
            if !matches!(project_role(db, &a, project)?.as_str(), "owner" | "admin") {
                return Err(DENIED);
            }
        }
        let r = id();
        db.execute(
            "INSERT INTO im_rooms(id,space,project,name,kind,owner) VALUES(?1,?2,?3,?4,?5,?6)",
            params![r, a.space, input.project_id, input.name, input.kind, a.user],
        )
        .map_err(sql)?;
        join(
            db,
            &a,
            &r,
            &Member {
                kind: "user".into(),
                id: a.user.clone(),
            },
            input.project_id.as_deref(),
            1,
            false,
        )?;
        for m in &input.members {
            join(db, &a, &r, m, input.project_id.as_deref(), 1, false)?
        }
        policy(
            db,
            &r,
            input.mode.as_deref(),
            input.host_id.as_deref(),
            input.external.as_deref(),
            input.allow_model,
        )?;
        audit(db, &a, "conversation.create", &r)?;
        room(db, &a, &r).map(Json)
    })
}

fn changed(db: &Connection, r: &str, kind: &str) -> Res<()> {
    db.execute("UPDATE im_rooms SET version=version+1 WHERE id=?1", [r])
        .map_err(sql)?;
    agents::interrupt(db, r, "AUDIENCE_CHANGED")?;
    event(db, r, kind, None)?;
    Ok(())
}

async fn update(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Json(p): Json<Settings>,
) -> Reply {
    team.tx(&a, |db| {
        let previous_access = manage(db, &a, &r, p.version)?;
        let mut widen = p.allow_model == Some(true) && !previous_access.allow_model;
        if let Some(name) = &p.name {
            if !label(name, 200) {
                return Err(BAD);
            }
            db.execute("UPDATE im_rooms SET name=?2 WHERE id=?1", params![r, name])
                .map_err(sql)?;
        }
        if let Some(next) = p.external.as_deref() {
            let previous: String = db
                .query_row("SELECT external FROM im_rooms WHERE id=?1", [&r], |row| {
                    row.get(0)
                })
                .map_err(sql)?;
            if matches!(
                (previous.as_str(), next),
                ("full", "notice" | "off") | ("notice", "off")
            ) {
                channels::leave(db, &r, None)?;
            } else if next != previous {
                widen = true;
            }
        }
        if widen {
            db.execute(
                "INSERT INTO im_model_floor(room,seq) VALUES(?1,?2)
                ON CONFLICT(room) DO UPDATE SET seq=excluded.seq",
                params![r, previous_access.seq + 1],
            )
            .map_err(sql)?;
        }
        policy(
            db,
            &r,
            p.mode.as_deref(),
            p.host_id.as_deref(),
            p.external.as_deref(),
            p.allow_model,
        )?;
        changed(db, &r, "settings")?;
        audit(db, &a, "conversation.update", &r)?;
        room(db, &a, &r).map(Json)
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Add {
    version: i64,
    kind: String,
    id: String,
}
async fn add(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Json(input): Json<Add>,
) -> Reply {
    team.tx(&a, |db| {
        let acc = manage(db, &a, &r, input.version)?;
        if acc.direct {
            return Err(DENIED);
        }
        let m = Member {
            kind: input.kind,
            id: input.id,
        };
        join(db, &a, &r, &m, acc.project.as_deref(), acc.seq + 1, false)?;
        changed(db, &r, "member")?;
        audit(db, &a, "conversation.add", &m.id)?;
        room(db, &a, &r).map(Json)
    })
}

fn dissolve(db: &Connection, r: &str) -> Res<()> {
    agents::interrupt(db, r, "CLOSED")?;
    channels::leave(db, r, None)?;
    db.execute(
        "UPDATE im_rooms SET closed=1,version=version+1 WHERE id=?1",
        [r],
    )
    .map_err(sql)?;
    db.execute("UPDATE im_members SET active=0 WHERE room=?1", [r])
        .map_err(sql)?;
    db.execute(
        "DELETE FROM im_attachments WHERE room=?1 AND message IS NULL",
        [r],
    )
    .map_err(sql)?;
    Ok(())
}

fn depart(db: &Connection, r: &str, kind: &str, member: &str) -> Res<()> {
    if db
        .execute(
            "UPDATE im_members SET active=0 WHERE room=?1 AND kind=?2 AND member=?3 AND active",
            params![r, kind, member],
        )
        .map_err(sql)?
        != 1
    {
        return Err(HIDDEN);
    }
    if kind == "user" {
        channels::leave(db, r, Some(member))?;
        db.execute(
            "DELETE FROM im_attachments WHERE room=?1 AND uploader=?2 AND message IS NULL",
            params![r, member],
        )
        .map_err(sql)?;
    } else {
        db.execute(
            "UPDATE im_rooms SET mode='mention',host=NULL WHERE id=?1 AND host=?2",
            params![r, member],
        )
        .map_err(sql)?;
    }
    changed(db, r, "member")
}

async fn remove(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path((r, kind, member)): Path<(String, String, String)>,
    Query(q): Query<Version>,
) -> Reply {
    team.tx(&a, |db| {
        let acc = access(db, &a, &r)?;
        if q.version != acc.version {
            return Err(STALE);
        }
        let me = kind == "user" && member == a.user;
        if acc.direct {
            if !me {
                return Err(DENIED);
            }
            dissolve(db, &r)?;
        } else {
            if me == acc.owner {
                return Err(DENIED);
            }
            depart(db, &r, &kind, &member)?;
        }
        audit(db, &a, "conversation.remove", &member)?;
        if me {
            Ok(Json(json!({"left":true})))
        } else {
            room(db, &a, &r).map(Json)
        }
    })
}

async fn close(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Query(q): Query<Version>,
) -> Reply {
    team.tx(&a, |db| {
        manage(db, &a, &r, q.version)?;
        dissolve(db, &r)?;
        audit(db, &a, "conversation.close", &r)?;
        Ok(Json(json!({"closed":true})))
    })
}

pub(in crate::hub::team) fn revoke_project(db: &Connection, project: &str, user: &str) -> Res<()> {
    let mut stmt=db.prepare("SELECT c.id,c.owner=?2 FROM im_rooms c JOIN im_members m ON m.room=c.id
        WHERE NOT c.closed AND c.project=?1 AND m.kind='user' AND m.member=?2 AND m.active AND NOT m.guest").map_err(sql)?;
    let rooms = stmt
        .query_map(params![project, user], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    for (r, owner) in rooms {
        if owner {
            dissolve(db, &r)?
        } else {
            depart(db, &r, "user", user)?
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    version: i64,
    ttl: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    token: String,
}

fn digest(token: &str) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, token.as_bytes())
        .as_ref()
        .to_vec()
}

async fn invite(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Json(p): Json<Invite>,
) -> Reply {
    team.tx(&a, |db| {
        if manage(db, &a, &r, p.version)?.direct {
            return Err(DENIED);
        }
        let ttl = p.ttl.unwrap_or(3600);
        if !(60..=86400).contains(&ttl) {
            return Err(BAD);
        }
        let token = format!("{}{}", id(), id());
        let expires = now() + ttl;
        db.execute(
            "INSERT INTO im_invites(digest,room,version,expires) VALUES(?1,?2,?3,?4)",
            params![digest(&token), r, p.version, expires],
        )
        .map_err(sql)?;
        audit(db, &a, "conversation.invite", &r)?;
        Ok(Json(json!({"token":token,"expires":expires})))
    })
}

fn invitation(db: &Connection, a: &Actor, token: &str) -> Res<Value> {
    db.query_row("SELECT c.id,c.name,c.seq+1,c.allow_model,c.external,c.project,i.expires
        FROM im_invites i JOIN im_rooms c ON i.room=c.id AND i.version=c.version
        WHERE i.digest=?1 AND c.space=?2 AND NOT c.closed AND i.used_by IS NULL AND i.expires>unixepoch()",
        params![digest(token),a.space],|row|Ok(json!({"id":row.get::<_,String>(0)?,
        "name":row.get::<_,String>(1)?,"visible_from":row.get::<_,i64>(2)?,"allow_model":row.get::<_,bool>(3)?,
        "external":row.get::<_,String>(4)?,"project_id":row.get::<_,Option<String>>(5)?,"expires":row.get::<_,i64>(6)?})))
        .optional().map_err(sql)?.ok_or(HIDDEN)
}

async fn preview(State(team): State<Arc<Team>>, a: Actor, Json(p): Json<Token>) -> Reply {
    team.read(&a, |db| invitation(db, &a, &p.token).map(Json))
}

async fn accept(State(team): State<Arc<Team>>, a: Actor, Json(p): Json<Token>) -> Reply {
    team.tx(&a, |db| {
        if let Some(r) = db
            .query_row(
                "SELECT i.room FROM im_invites i JOIN im_members m ON i.room=m.room
            AND i.used_by=m.member AND i.generation=m.generation AND m.active
            WHERE i.digest=?1 AND i.used_by=?2",
                params![digest(&p.token), a.user],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(sql)?
        {
            return room(db, &a, &r).map(Json);
        }
        let info = invitation(db, &a, &p.token)?;
        let r = info["id"].as_str().ok_or(INTERNAL)?;
        join(
            db,
            &a,
            r,
            &Member {
                kind: "user".into(),
                id: a.user.clone(),
            },
            info["project_id"].as_str(),
            info["visible_from"].as_i64().ok_or(INTERNAL)?,
            true,
        )?;
        changed(db, r, "member")?;
        let generation = access(db, &a, r)?.generation;
        db.execute(
            "UPDATE im_invites SET used_by=?2,generation=?3 WHERE digest=?1 AND used_by IS NULL",
            params![digest(&p.token), a.user, generation],
        )
        .map_err(sql)?;
        audit(db, &a, "conversation.accept", r)?;
        room(db, &a, r).map(Json)
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    pinned: bool,
}
async fn pin(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Json(p): Json<Pin>,
) -> Reply {
    team.tx(&a, |db| {
        access(db, &a, &r)?;
        db.execute(
            "UPDATE im_members SET pinned=?3 WHERE room=?1 AND member=?2",
            params![r, a.user, p.pinned],
        )
        .map_err(sql)?;
        room(db, &a, &r).map(Json)
    })
}
