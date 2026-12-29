use super::*;

mod invitations;
pub(in crate::hub::team) use invitations::claim_invite;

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
        .merge(invitations::routes())
        .route("/api/v2/conversations/{room}/transfer", post(transfer))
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
    #[serde(default)]
    invitees: Vec<String>,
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
    let (can_discuss, can_execute) = model_policy::room_permissions(db, &acc)?;
    let has_guests = has_guests(db, r)?;
    let project_name: Option<String> = db
        .query_row(
            "SELECT p.name FROM projects p JOIN project_members pm ON pm.project=p.id
        WHERE p.id=?1 AND p.space=?2 AND pm.user=?3 AND ?4!='guest'",
            params![acc.project, a.space, a.user, a.role],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)?;
    let mut result=db.query_row("SELECT c.name,c.kind,c.owner,c.external,m.pinned,c.updated,
        (SELECT count(*) FROM im_messages t WHERE t.room=c.id AND t.seq>m.last_read AND t.seq>=m.visible_from
        AND NOT t.withdrawn AND NOT (t.author_kind='user' AND t.author=m.member)
        AND (?3 OR t.id NOT IN im_restricted)) FROM im_rooms c JOIN im_members m ON m.room=c.id AND m.member=?2 WHERE c.id=?1",
        params![r,a.user,acc.internal],|row|Ok(json!({
            "id":r,"name":row.get::<_,String>(0)?,"kind":row.get::<_,String>(1)?,
            "owner_id":row.get::<_,String>(2)?,"external":row.get::<_,String>(3)?,
            "pinned":row.get::<_,bool>(4)?,"updated":row.get::<_,i64>(5)?,"unread":row.get::<_,i64>(6)?,
            "project_bound":acc.project.is_some(),"project_name":project_name,
            "project_id":acc.project.as_ref().filter(|_|project_name.is_some()),"seq":acc.seq,"version":acc.version,
            "generation":acc.generation,"visible_from":acc.visible_from,"last_read_seq":acc.last_read,
            "mode":acc.mode,"host_id":acc.host,"allow_model":acc.allow_model,"internal":acc.internal,
            "can_discuss":can_discuss,"can_execute":can_execute,"has_guests":has_guests
        }))).map_err(sql)?;
    let mut stmt = db
        .prepare(
            "SELECT m.member,m.kind,CASE m.kind WHEN 'user' THEN u.name ELSE g.name END,
        m.generation,m.visible_from,m.guest,
        (m.kind='user' AND NOT m.guest AND u.enabled AND m.member!=?2 AND
         (?6 IS NULL OR EXISTS(SELECT 1 FROM project_members p WHERE p.project=?6 AND p.user=m.member AND p.role IN ('owner','admin')))),
        EXISTS(SELECT 1 FROM team_guest_agents v WHERE v.room=m.room AND v.id=m.member) AS guest_ready
        FROM im_members m
        LEFT JOIN users u ON m.kind='user' AND u.id=m.member
        LEFT JOIN team_agents g ON m.kind='agent' AND g.id=m.member
        WHERE m.room=?1 AND m.active AND (m.kind='user' OR guest_ready
        OR (g.scope='personal' AND g.owner=?2 AND ?3)
        OR (g.scope='space' AND ?4) OR (g.scope='project' AND ?5))
        ORDER BY m.rowid",
        )
        .map_err(sql)?;
    let members = stmt
        .query_map(
            params![
                r,
                a.user,
                acc.direct,
                a.role != "guest",
                acc.internal,
                acc.project
            ],
            |row| {
                Ok(json!({"id":row.get::<_,String>(0)?,
        "kind":row.get::<_,String>(1)?,"name":row.get::<_,Option<String>>(2)?,
        "generation":row.get::<_,i64>(3)?,"visible_from":row.get::<_,i64>(4)?,
        "guest":row.get::<_,bool>(5)?, "eligible_owner":acc.owner && row.get::<_,bool>(6)?,
        "guest_ready":row.get::<_,bool>(7)?}))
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
    team.read(&a, |db| {
        Ok(Json(
            json!({"conversations":list(db,&a)?,"invitations":invitations::incoming(db,&a)?}),
        ))
    })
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
            || input.invitees.len() + input.members.len() >= 100
            || (input.kind == "direct"
                && (input.members.len() != 1
                    || input.project_id.is_some()
                    || !input.invitees.is_empty()))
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
            if input.kind == "group"
                && m.kind == "user"
                && input.project_id.is_none()
                && !matches!(a.role.as_str(), "owner" | "admin")
            {
                return Err(DENIED);
            }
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
        for user in &input.invitees {
            invitations::issue(db, &a, &r, 1, Some(user), 86400)?;
        }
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

fn reset_floor(db: &Connection, room: &str, seq: i64) -> Res<()> {
    db.execute(
        "INSERT INTO im_model_floor(room,seq) VALUES(?1,?2)
        ON CONFLICT(room) DO UPDATE SET seq=excluded.seq",
        params![room, seq + 1],
    )
    .map_err(sql)?;
    Ok(())
}

pub(in crate::hub::team) fn reset_model_access(db: &Connection, project: &str) -> Res<()> {
    let mut stmt = db
        .prepare("SELECT id,seq FROM im_rooms WHERE project=?1 AND NOT closed")
        .map_err(sql)?;
    let rooms = stmt
        .query_map([project], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    for (room, seq) in rooms {
        reset_floor(db, &room, seq)?;
        changed(db, &room, "settings")?;
    }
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
            reset_floor(db, &r, previous_access.seq)?;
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
        if m.kind == "user"
            && acc.project.is_none()
            && !matches!(a.role.as_str(), "owner" | "admin")
        {
            return Err(DENIED);
        }
        join(db, &a, &r, &m, acc.project.as_deref(), acc.seq + 1, false)?;
        if m.kind == "user" {
            invitations::admitted(db, &r, &m.id)?;
        } else {
            changed(db, &r, "member")?;
        }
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
        if (!me || acc.direct) && !channels::browser_session(db, &a)? {
            return Err(DENIED);
        }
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

fn project_rooms(db: &Connection, project: &str, user: &str) -> Res<Vec<(String, bool)>> {
    let mut stmt=db.prepare("SELECT c.id,c.owner=?2 FROM im_rooms c JOIN im_members m ON m.room=c.id
        WHERE NOT c.closed AND c.project=?1 AND m.kind='user' AND m.member=?2 AND m.active AND NOT m.guest").map_err(sql)?;
    stmt.query_map(params![project, user], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))
    })
    .map_err(sql)?
    .collect::<rusqlite::Result<Vec<_>>>()
    .map_err(sql)
}

// A viewer transition changes the authorized audience even when a different
// member started the turn. Invalidate that turn in the role transaction. Keep
// the room settings, pending invitations and membership generations intact.
pub(in crate::hub::team) fn project_audience_changed(
    db: &Connection,
    project: &str,
    user: &str,
) -> Res<()> {
    for (room, _) in project_rooms(db, project, user)? {
        agents::interrupt(db, &room, "AUDIENCE_CHANGED")?;
        event(db, &room, "member", None)?;
    }
    Ok(())
}

pub(in crate::hub::team) fn revoke_project(db: &Connection, project: &str, user: &str) -> Res<()> {
    for (r, owner) in project_rooms(db, project, user)? {
        if owner {
            return Err(STALE);
        } else {
            depart(db, &r, "user", user)?
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    version: i64,
    user: String,
}

async fn transfer(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Json(t): Json<Transfer>,
) -> Reply {
    team.tx(&a,|db|{
        let acc=manage(db,&a,&r,t.version)?;
        require_recent(db,&a)?;
        if acc.direct || t.user==a.user {return Err(DENIED);}
        let eligible:bool=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM im_members m JOIN users u ON u.id=m.member
             JOIN space_members s ON s.user=m.member AND s.space=?3
             WHERE m.room=?1 AND m.member=?2 AND m.active AND m.kind='user' AND NOT m.guest
               AND u.enabled AND s.role!='guest' AND (?4 IS NULL OR EXISTS(
                   SELECT 1 FROM project_members p WHERE p.project=?4 AND p.user=m.member AND p.role IN ('owner','admin'))))",
            params![r,t.user,a.space,acc.project],|row|row.get(0)).map_err(sql)?;
        if !eligible {return Err(DENIED);}
        db.execute("UPDATE im_rooms SET owner=?2 WHERE id=?1",params![r,t.user]).map_err(sql)?;
        db.execute("DELETE FROM im_invites WHERE room=?1 AND used_by IS NULL",[&r]).map_err(sql)?;
        changed(db,&r,"settings")?;
        audit(db,&a,"conversation.transfer",&format!("{r}/{}",t.user))?;
        room(db,&a,&r).map(Json)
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
