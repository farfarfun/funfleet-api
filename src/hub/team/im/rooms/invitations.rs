//! A directed invitation is an offer, never a membership. A share code can
//! enroll a new space guest, but joining still needs an independent decision.
use super::*;

pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .route("/api/v2/conversations/contacts", get(contacts))
        .route(
            "/api/v2/conversations/{room}/invites",
            get(outgoing).post(invite),
        )
        .route(
            "/api/v2/conversations/{room}/invites/{id}",
            axum::routing::delete(revoke),
        )
        .route("/api/v2/conversations/invites/preview", post(preview))
        .route("/api/v2/conversations/invites/accept", post(accept))
        .route("/api/v2/conversations/invites/respond", post(respond))
}

async fn contacts(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a, |db| {
        if a.role == "guest" || verified_session(db, &a.space, &a.user, &a.session)?.1 {
            return Err(DENIED);
        }
        // Never expose the whole directory to a regular user. Project ids
        // in the result must also be visible to the requesting user.
        let users = query(
            db,
            "WITH shared AS (
            SELECT p.id project,b.user FROM projects p
            JOIN project_members m ON m.project=p.id AND m.user=?1
            JOIN project_members b ON b.project=p.id WHERE p.space=?2)
            SELECT json_object('id',u.id,'name',u.name,'projects',
                (SELECT json_group_array(project) FROM shared WHERE user=u.id))
            FROM space_members s JOIN users u ON u.id=s.user
            WHERE s.space=?2 AND s.role!='guest' AND u.enabled AND u.id!=?1
            AND (?3 IN ('admin','owner') OR EXISTS(SELECT 1 FROM shared WHERE user=u.id)
             OR EXISTS(SELECT 1 FROM im_rooms c JOIN im_members a ON a.room=c.id AND a.member=?1
                JOIN im_members b ON b.room=c.id AND b.member=u.id
                WHERE c.space=?2 AND NOT c.closed AND a.active AND b.active
                  AND a.kind='user' AND b.kind='user'))
            ORDER BY u.name,u.id",
            params![a.user, a.space, a.role],
        )?;
        Ok(Json(json!({"users":users})))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    version: i64,
    ttl: Option<i64>,
    user: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    token: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    invitation_id: String,
    accept: bool,
}

fn proof(token: &str) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, token.as_bytes())
        .as_ref()
        .to_vec()
}

pub(super) fn issue(
    db: &Connection,
    a: &Actor,
    r: &str,
    version: i64,
    user: Option<&str>,
    ttl: i64,
) -> Res<Value> {
    if !(60..=86400).contains(&ttl) {
        return Err(BAD);
    }
    db.execute(
        "DELETE FROM im_invites WHERE expires<=unixepoch() AND used_by IS NULL",
        [],
    )
    .map_err(sql)?;
    if db
        .query_row(
            "SELECT count(*) FROM im_invites WHERE room=?1 AND version=?2 AND used_by IS NULL",
            params![r, version],
            |row| row.get::<_, i64>(0),
        )
        .map_err(sql)?
        >= 100
    {
        return Err(BUSY);
    }
    let mut project_member = false;
    if let Some(user) = user {
        // A user id may be supplied directly. Return the same response for
        // unknown, foreign and disabled identities.
        project_member=db.query_row(
            "SELECT EXISTS(SELECT 1 FROM im_rooms c JOIN project_members p ON p.project=c.project
                WHERE c.id=?3 AND p.user=?1)
             FROM users u JOIN space_members m ON u.id=m.user
             WHERE u.id=?1 AND m.space=?2 AND u.enabled",
            params![user,a.space,r], |row| row.get(0)).optional().map_err(sql)?.ok_or(HIDDEN)?;
        let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM im_members WHERE room=?1 AND member=?2 AND active)
          OR EXISTS(SELECT 1 FROM im_invites WHERE room=?1 AND version=?3 AND recipient=?2 AND used_by IS NULL)",
            params![r,user,version],|row|row.get(0)).map_err(sql)?;
        if exists {
            return Err(STALE);
        }
    }
    let token = secret();
    let key = id();
    let expires = now() + ttl;
    db.execute("INSERT INTO im_invites(digest,room,version,expires,invitation_id,recipient,issuer,project_member)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![proof(&token),r,version,expires,key,user,a.user,project_member]).map_err(sql)?;
    audit(db, a, "conversation.invite", &format!("{r}/{key}"))?;
    let mut result = json!({"invitation_id":key,"expires":expires});
    if user.is_none() {
        result["token"] = json!(token);
    }
    Ok(result)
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
        // The Mini App can issue a short share card. Directory lookups and
        // invitations addressed to specific accounts belong to the browser.
        let browser = channels::browser_session(db, &a)?;
        let ttl = p.ttl.unwrap_or(if browser { 3600 } else { 600 });
        if !browser && (p.user.is_some() || ttl > 600) {
            return Err(DENIED);
        }
        issue(db, &a, &r, p.version, p.user.as_deref(), ttl).map(Json)
    })
}

async fn outgoing(State(team): State<Arc<Team>>, a: Actor, Path(r): Path<String>) -> Reply {
    team.read(&a,|db|{
        let acc=access(db,&a,&r)?;
        if !acc.owner||acc.direct{return Err(DENIED);}
        let invitations=query(db,
          "SELECT json_object('invitation_id',i.invitation_id,'expires',i.expires,'user',i.recipient,'name',u.name)
           FROM im_invites i LEFT JOIN users u ON i.recipient=u.id
           WHERE i.room=?1 AND i.version=?2 AND i.used_by IS NULL AND i.expires>unixepoch() AND i.issuer=?3
           ORDER BY i.rowid DESC",params![r,acc.version,a.user])?;
        Ok(Json(json!({"invitations":invitations})))
    })
}
async fn revoke(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path((r, key)): Path<(String, String)>,
    Query(q): Query<Version>,
) -> Reply {
    team.tx(&a,|db|{
        let acc=manage(db,&a,&r,q.version)?;
        if acc.direct{return Err(DENIED);}
        if db.execute("DELETE FROM im_invites WHERE room=?1 AND invitation_id=?2 AND issuer=?3 AND used_by IS NULL",
            params![r,key,a.user]).map_err(sql)?!=1 {return Err(HIDDEN);}
        audit(db,&a,"conversation.revoke_invite",&format!("{r}/{key}"))?;
        Ok(Json(json!({"revoked":true})))
    })
}

// The user may only receive a room-scoped guest membership from a space
// administrator. Other room owners can invite existing space members.
pub(in crate::hub::team) fn claim_invite(db: &Connection, user: &str, hash: &str) -> Res<bool> {
    let hash = URL_SAFE_NO_PAD.decode(hash).map_err(|_| DENIED)?;
    let row: Option<(String,String,String,String)>=db.query_row(
        "SELECT c.space,c.id,i.invitation_id,c.owner FROM im_invites i JOIN im_rooms c ON c.id=i.room
         WHERE i.digest=?1 AND i.used_by IS NULL AND i.expires>unixepoch() AND i.version=c.version
           AND (i.recipient IS NULL OR i.recipient=?2) AND i.issuer=c.owner AND NOT c.closed",
        params![hash,user], |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).optional().map_err(sql)?;
    let Some((space, r, key, owner)) = row else {
        return Ok(false);
    };
    let inviter = current(db, &space, &owner)?;
    if matches!(inviter.role.as_str(), "owner" | "admin") {
        db.execute(
            "INSERT OR IGNORE INTO space_members(space,user,role) VALUES(?1,?2,'guest')",
            params![space, user],
        )
        .map_err(sql)?;
    }
    let actor = current(db, &space, user).map_err(|_| DENIED)?;
    if db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM im_members WHERE room=?1 AND member=?2 AND active)",
            params![r, user],
            |row| row.get::<_, bool>(0),
        )
        .map_err(sql)?
    {
        return Err(STALE);
    }
    db.execute("UPDATE im_invites SET recipient=?1,project_member=EXISTS(
            SELECT 1 FROM im_rooms c JOIN project_members p ON p.project=c.project WHERE c.id=?2 AND p.user=?1)
            WHERE invitation_id=?3 AND recipient IS NULL",
        params![user,r,key]).map_err(sql)?;
    audit(
        db,
        &actor,
        "conversation.claim_invite",
        &format!("{r}/{key}"),
    )?;
    Ok(true)
}

fn invitation(db: &Connection, a: &Actor, key: &str) -> Res<Value> {
    db.query_row(
        "SELECT c.id,c.name,c.seq+1,c.allow_model,c.external,p.project,i.expires,c.owner,u.name,c.project IS NOT NULL
         FROM im_invites i JOIN im_rooms c ON i.room=c.id AND i.version=c.version
         JOIN users u ON u.id=i.issuer AND u.id=c.owner AND u.enabled
         LEFT JOIN project_members p ON p.project=c.project AND p.user=?2 AND ?4!='guest'
         WHERE i.invitation_id=?1 AND c.space=?3 AND (i.recipient IS NULL OR i.recipient=?2)
           AND NOT c.closed AND i.used_by IS NULL AND i.expires>unixepoch()
           AND (NOT i.project_member OR p.project IS NOT NULL)",
        params![key,a.user,a.space,a.role],|row|Ok(json!({
            "invitation_id":key,"id":row.get::<_,String>(0)?,"name":row.get::<_,String>(1)?,
            "visible_from":row.get::<_,i64>(2)?,"allow_model":row.get::<_,bool>(3)?,
            "external":row.get::<_,String>(4)?,"project_id":row.get::<_,Option<String>>(5)?,
            "expires":row.get::<_,i64>(6)?,"inviter":{"id":row.get::<_,String>(7)?,"name":row.get::<_,String>(8)?},
            "project_bound":row.get::<_,bool>(9)?
        }))).optional().map_err(sql)?.ok_or(HIDDEN)
}

pub(super) fn incoming(db: &Connection, a: &Actor) -> Res<Vec<Value>> {
    let mut stmt=db.prepare(
        "SELECT i.invitation_id FROM im_invites i JOIN im_rooms c ON i.room=c.id AND i.version=c.version
        WHERE i.recipient=?1 AND c.space=?2 AND NOT c.closed AND i.used_by IS NULL AND i.expires>unixepoch()
        ORDER BY i.rowid DESC").map_err(sql)?;
    let ids = stmt
        .query_map(params![a.user, a.space], |row| row.get::<_, String>(0))
        .map_err(sql)?;
    let mut result = Vec::new();
    for key in ids {
        match invitation(db, a, &key.map_err(sql)?) {
            Ok(info) => result.push(info),
            Err(HIDDEN) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(result)
}

// A second person accepting an outstanding invitation must not have to ask
// for a new one. All policy, agent and ownership changes still invalidate it.
pub(super) fn admitted(db: &Connection, r: &str, user: &str) -> Res<()> {
    changed(db, r, "member")?;
    db.execute(
        "DELETE FROM im_invites WHERE room=?1 AND recipient=?2 AND used_by IS NULL",
        params![r, user],
    )
    .map_err(sql)?;
    db.execute(
        "UPDATE im_invites SET version=version+1 WHERE room=?1 AND used_by IS NULL
        AND version=(SELECT version-1 FROM im_rooms WHERE id=?1)",
        [r],
    )
    .map_err(sql)?;
    Ok(())
}

fn redeem(db: &Connection, a: &Actor, key: &str) -> Res<Value> {
    if let Some(r) = db
        .query_row(
            "SELECT i.room FROM im_invites i JOIN im_members m ON i.room=m.room
         AND i.used_by=m.member AND i.generation=m.generation AND m.active
         WHERE i.invitation_id=?1 AND i.used_by=?2",
            params![key, a.user],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(sql)?
    {
        return room(db, a, &r);
    }
    let info = invitation(db, a, key)?;
    let r = info["id"].as_str().ok_or(INTERNAL)?;
    // Never infer the actual project from a response redacted for a guest.
    let project: Option<String> = db
        .query_row(
            "SELECT project FROM im_rooms WHERE id=?1 AND space=?2",
            params![r, a.space],
            |row| row.get(0),
        )
        .map_err(sql)?;
    join(
        db,
        a,
        r,
        &Member {
            kind: "user".into(),
            id: a.user.clone(),
        },
        project.as_deref(),
        info["visible_from"].as_i64().ok_or(INTERNAL)?,
        true,
    )?;
    let generation = access(db, a, r)?.generation;
    if db.execute("UPDATE im_invites SET used_by=?2,generation=?3 WHERE invitation_id=?1 AND used_by IS NULL",
        params![key,a.user,generation]).map_err(sql)?!=1{return Err(STALE);}
    admitted(db, r, &a.user)?;
    audit(db, a, "conversation.accept", &format!("{r}/{key}"))?;
    room(db, a, r)
}

fn by_code(db: &Connection, token: &str) -> Res<String> {
    db.query_row(
        "SELECT invitation_id FROM im_invites WHERE digest=?1",
        [proof(token)],
        |row| row.get(0),
    )
    .optional()
    .map_err(sql)?
    .ok_or(HIDDEN)
}

async fn preview(State(team): State<Arc<Team>>, a: Actor, Json(p): Json<Token>) -> Reply {
    team.read(&a, |db| {
        invitation(db, &a, &by_code(db, &p.token)?).map(Json)
    })
}
async fn accept(State(team): State<Arc<Team>>, a: Actor, Json(p): Json<Token>) -> Reply {
    team.tx(&a, |db| redeem(db, &a, &by_code(db, &p.token)?).map(Json))
}
async fn respond(State(team): State<Arc<Team>>, a: Actor, Json(p): Json<Decision>) -> Reply {
    team.tx(&a, |db| {
        let key = &p.invitation_id;
        // Possession of a management id is not proof of the invite code.
        let r: String = db
            .query_row(
                "SELECT i.room FROM im_invites i JOIN im_rooms c ON c.id=i.room
            WHERE i.invitation_id=?1 AND i.recipient=?2 AND c.space=?3",
                params![key, a.user, a.space],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)?
            .ok_or(HIDDEN)?;
        if p.accept {
            return redeem(db, &a, key).map(Json);
        }
        if db
            .execute(
                "DELETE FROM im_invites WHERE invitation_id=?1 AND used_by IS NULL",
                [key],
            )
            .map_err(sql)?
            != 1
        {
            return Err(STALE);
        }
        audit(db, &a, "conversation.decline", &format!("{r}/{key}"))?;
        Ok(Json(json!({"declined":true})))
    })
}
