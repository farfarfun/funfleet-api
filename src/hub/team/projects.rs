use super::*;
pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .route("/api/v2/spaces", post(space))
        .route("/api/v2/members", get(members))
        .route("/api/v2/members/{user}/status", post(status))
        .route("/api/v2/invitations", get(invitations).post(invite))
        .route("/api/v2/invitations/accept", post(join))
        .route("/api/v2/invitations/{invite}/revoke", post(revoke))
        .route("/api/v2/projects", get(list).post(create))
        .route("/api/v2/projects/{project}", get(detail))
        .route(
            "/api/v2/projects/{project}/model-policy",
            get(model_policy::detail).post(model_policy::update),
        )
        .route("/api/v2/projects/{project}/members", post(member))
        .route("/api/v2/projects/{project}/transfer", post(transfer))
        .route("/api/v2/projects/{project}/leave", post(leave))
        .route("/api/v2/projects/{project}/archive", post(archive))
        .route("/api/v2/projects/{project}/resources", post(register))
        .route(
            "/api/v2/projects/{project}/resources/{resource}/revoke",
            post(disable),
        )
        .route("/api/v2/audit", get(history))
        .layer(axum::extract::DefaultBodyLimit::max(16384))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Name {
    name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    project: Option<String>,
    role: String,
    ttl: Option<i64>,
    uses: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Join {
    invite: String,
}

fn manager(role: &str) -> Res<()> {
    if !matches!(role, "owner" | "admin") {
        return Err(FORBIDDEN);
    }
    Ok(())
}
pub(super) fn revise(db: &Connection, project: &str, expected: Option<i64>) -> Res<i64> {
    let version = db
        .query_row(
            "UPDATE projects SET version=version+1
             WHERE id=?1 AND (?2 IS NULL OR version=?2) RETURNING version",
            params![project, expected],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?
        .ok_or(CONFLICT)?;
    // The project revision already participates in every execution fingerprint.
    // Revoke its pending approvals in the same transaction, before the next poll.
    tasks::invalidate_project(db, project)?;
    Ok(version)
}
async fn space(State(team): State<Arc<Team>>, a: Actor, Json(n): Json<Name>) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        if a.role != "owner" || a.space != "default" {
            return Err(FORBIDDEN);
        }
        if !valid_name(&n.name, 128) {
            return Err(BAD);
        }
        let s = id();
        db.execute(
            "INSERT INTO spaces VALUES(?1,?2)",
            params![s, n.name.trim()],
        )
        .map_err(sql)?;
        db.execute(
            "INSERT INTO space_members VALUES(?1,?2,'owner')",
            params![s, a.user],
        )
        .map_err(sql)?;
        audit(db, &a, "space.create", &s)?;
        Ok(Json(json!({"id":s})))
    })
}
async fn history(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a,|db|{
        manager(&a.role)?;
        require_recent(db,&a)?;
        let rows=query(db,"SELECT json_object('seq',seq,'user',user,'action',action,'target',target,'created',created)
            FROM audit_log WHERE space=?1 ORDER BY seq DESC LIMIT 200",[&a.space])?;
        Ok(Json(json!({"events":rows})))
    })
}
fn may_change_status(db: &Connection, a: &Actor, user: &str, role: &str) -> Res<bool> {
    if role == "owner" || a.user == user || (role == "admin" && a.role != "owner") {
        return Ok(false);
    }
    if a.space == "default" && a.role == "owner" {
        return Ok(true);
    }
    db.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM space_members WHERE user=?1 AND space!=?2)",
        params![user, a.space],
        |r| r.get(0),
    )
    .map_err(sql)
}
async fn members(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a,|db|{
        manager(&a.role)?;
        let mut members=query(db,"SELECT json_object('id',u.id,'name',u.name,'role',m.role,'enabled',json(iif(u.enabled,'true','false')))
            FROM space_members m JOIN users u ON m.user=u.id WHERE m.space=?1 ORDER BY u.name,u.id",[&a.space])?;
        for member in &mut members{
            let allowed=may_change_status(db,&a,member["id"].as_str().ok_or(INTERNAL)?,member["role"].as_str().ok_or(INTERNAL)?)?;
            member["can_change_status"]=json!(allowed);
        }
        Ok(Json(json!({"members":members})))
    })
}
async fn status(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(user): Path<String>,
    Json(s): Json<Status>,
) -> Reply {
    team.tx(&a, |db| {
        manager(&a.role)?;
        require_recent(db, &a)?;
        // Only the installation owner can disable an account spanning multiple spaces.
        let role: String = db
            .query_row(
                "SELECT role FROM space_members WHERE space=?1 AND user=?2",
                params![a.space, user],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?
            .ok_or(MISSING)?;
        if !may_change_status(db, &a, &user, &role)? {
            return Err(FORBIDDEN);
        }
        db.execute(
            "UPDATE users SET enabled=?1 WHERE id=?2",
            params![s.enabled, user],
        )
        .map_err(sql)?;
        if !s.enabled {
            revoke_grants(db, &user)?;
        }
        audit(
            db,
            &a,
            if s.enabled {
                "user.enable"
            } else {
                "user.disable"
            },
            &user,
        )?;
        Ok(Json(json!({"enabled":s.enabled})))
    })
}

// Account-wide suspension, not sign-out of an individual device. The caller
// decides account status and records the cause in the same transaction.
pub(super) fn revoke_grants(db: &Connection, user: &str) -> Res<()> {
    db.execute(
        "UPDATE login_sessions SET revoked=unixepoch() WHERE user=?1 AND revoked IS NULL",
        [user],
    )
    .map_err(sql)?;
    db.execute(
        "DELETE FROM upstream_tokens WHERE session IN(SELECT session FROM login_sessions WHERE user=?1)",
        [user],
    )
    .map_err(sql)?;
    db.execute("UPDATE invitations SET revoked=1 WHERE issuer=?1", [user])
        .map_err(sql)?;
    // Revoke both invitations issued by this user and invitations addressed
    // to them. Preserve prior acceptances and all published attachments.
    db.execute(
        "DELETE FROM im_invites WHERE used_by IS NULL AND (issuer=?1 OR recipient=?1)",
        [user],
    )
    .map_err(sql)?;
    db.execute(
        "DELETE FROM im_attachments WHERE uploader=?1 AND message IS NULL",
        [user],
    )
    .map_err(sql)?;
    channels::suspend_user(db, user)?;
    agents::interrupt_user(db, user)?;
    tasks::invalidate_user(db, user)
}

fn may_invite(db: &Connection, a: &Actor, project: Option<&str>, role: &str) -> Res<()> {
    let grant = if let Some(p) = project {
        if !matches!(role, "viewer" | "developer" | "admin") {
            return Err(BAD);
        }
        project_role(db, a, p)?
    } else {
        if !matches!(role, "guest" | "member" | "admin") {
            return Err(BAD);
        }
        a.role.clone()
    };
    manager(&grant)?;
    if role == "admin" && grant != "owner" {
        return Err(FORBIDDEN);
    }
    Ok(())
}
async fn invite(State(team): State<Arc<Team>>, a: Actor, Json(p): Json<Invite>) -> Reply {
    team.tx(&a,|db|{
        require_recent(db,&a)?;
        may_invite(db,&a,p.project.as_deref(),&p.role)?;
        let (ttl,uses)=(p.ttl.unwrap_or(3600),p.uses.unwrap_or(1));
        if !(60..=86400).contains(&ttl)||!(1..=20).contains(&uses){return Err(BAD);}
        let count:i64=db.query_row("SELECT count(*) FROM invitations WHERE issuer=?1 AND expires>unixepoch() AND NOT revoked AND remaining>0",[&a.user],|r|r.get(0)).map_err(sql)?;
        if count>=100{return Err(StatusCode::TOO_MANY_REQUESTS);}
        let (key,token,expires)=(id(),secret(),now()+ttl);
        db.execute("INSERT INTO invitations(id,proof,space,project,role,issuer,expires,remaining)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![key,digest(&token),a.space,p.project,p.role,a.user,expires,uses]).map_err(sql)?;
        audit(db,&a,"invite.create",&key)?;
        Ok(Json(json!({"id":key,"invite":token,"expires":expires})))
    })
}
async fn invitations(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a,|db|{
        let rows=query(db,"SELECT json_object('id',i.id,'project',i.project,'role',i.role,'expires',i.expires,
            'remaining',i.remaining,'revoked',json(iif(i.revoked,'true','false'))) FROM invitations i
            WHERE i.space=?1 AND ((i.project IS NULL AND ?2 IN ('owner','admin')) OR EXISTS(
            SELECT 1 FROM project_members WHERE project=i.project AND user=?3 AND role IN ('owner','admin'))) ORDER BY i.rowid DESC LIMIT 200",
            params![a.space,a.role,a.user])?;
        Ok(Json(json!({"invitations":rows})))
    })
}
async fn revoke(State(team): State<Arc<Team>>, a: Actor, Path(key): Path<String>) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        let (project, role): (Option<String>, String) = db
            .query_row(
                "SELECT project,role FROM invitations WHERE space=?1 AND id=?2",
                params![a.space, key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sql)?
            .ok_or(MISSING)?;
        may_invite(db, &a, project.as_deref(), &role)?;
        db.execute("UPDATE invitations SET revoked=1 WHERE id=?1", [&key])
            .map_err(sql)?;
        audit(db, &a, "invite.revoke", &key)?;
        Ok(Json(json!({"revoked":true})))
    })
}
pub(super) fn accept(db: &Connection, user: &str, proof: &str) -> Res<String> {
    let (key,space,project,role,issuer):(String,String,Option<String>,String,String)=db.query_row(
        "UPDATE invitations SET remaining=remaining-1 WHERE proof=?1 AND NOT revoked AND expires>unixepoch() AND remaining>0
        RETURNING id,space,project,role,issuer",[proof],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))
        .optional().map_err(sql)?.ok_or(FORBIDDEN)?;
    let inviter = current(db, &space, &issuer)?;
    may_invite(db, &inviter, project.as_deref(), &role)?;
    if project.is_some() && !matches!(inviter.role.as_str(), "owner" | "admin") {
        // A project administrator cannot admit a new space member or upgrade
        // a space guest. Both capabilities are checked at redemption time.
        let member: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM space_members
                 WHERE space=?1 AND user=?2 AND role!='guest')",
                params![space, user],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if !member {
            return Err(FORBIDDEN);
        }
    }
    db.execute(
        "INSERT INTO invitation_uses VALUES(?1,?2)",
        params![key, user],
    )
    .map_err(sql)?;
    let grant = if project.is_some() { "member" } else { &role };
    db.execute("INSERT INTO space_members VALUES(?1,?2,?3) ON CONFLICT(space,user) DO UPDATE SET role=excluded.role
        WHERE space_members.role='guest' OR (space_members.role='member' AND excluded.role='admin')",params![space,user,grant]).map_err(sql)?;
    if let Some(p) = project {
        db.execute(
            "INSERT INTO project_members VALUES(?1,?2,?3)",
            params![p, user, role],
        )
        .map_err(sql)?;
        revise(db, &p, None)?;
    }
    audit(db, &current(db, &space, user)?, "invite.accept", &key)?;
    Ok(space)
}
async fn join(State(team): State<Arc<Team>>, a: Actor, Json(p): Json<Join>) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        let space = accept(db, &a.user, &digest(&p.invite))?;
        Ok(Json(json!({"space":space})))
    })
}

async fn list(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a,|db|{
        let projects=query(db,"SELECT json_object('id',p.id,'name',p.name,'role',m.role,'version',p.version)
            FROM projects p JOIN project_members m ON m.project=p.id WHERE p.space=?1 AND m.user=?2 AND ?3!='guest' ORDER BY p.name,p.id",
            params![a.space,a.user,a.role])?;
        Ok(Json(json!({"projects":projects})))
    })
}
async fn create(State(team): State<Arc<Team>>, a: Actor, Json(n): Json<Name>) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        if a.role == "guest" {
            return Err(FORBIDDEN);
        }
        if !valid_name(&n.name, 128) {
            return Err(BAD);
        }
        let p = id();
        db.execute(
            "INSERT INTO projects(id,space,name) VALUES(?1,?2,?3)",
            params![p, a.space, n.name.trim()],
        )
        .map_err(sql)?;
        db.execute(
            "INSERT INTO project_members VALUES(?1,?2,'owner')",
            params![p, a.user],
        )
        .map_err(sql)?;
        audit(db, &a, "project.create", &p)?;
        Ok(Json(json!({"id":p,"version":1})))
    })
}
async fn detail(State(team): State<Arc<Team>>, a: Actor, Path(p): Path<String>) -> Reply {
    team.read(&a,|db|{
        let role=project_role(db,&a,&p)?;
        let (name,version):(String,i64)=db.query_row("SELECT name,version FROM projects WHERE id=?1",[&p],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
        let members=query(db,"SELECT json_object('id',u.id,'name',u.name,'role',m.role,'enabled',json(iif(u.enabled,'true','false')))
            FROM project_members m JOIN users u ON m.user=u.id WHERE m.project=?1 ORDER BY m.role='owner' DESC,u.name",[&p])?;
        let resources=if role=="viewer"{vec![]}else{query(db,"SELECT json_object('id',id,'machine',machine,'root',root,'actions',json(actions),
                'enabled',json(iif(enabled,'true','false'))) FROM project_resources WHERE project=?1 ORDER BY rowid",[&p])?};
        let blockers = if role == "owner" { archive_blockers(db, &p)? } else { Vec::new() };
        Ok(Json(json!({"id":p,"name":name,"role":role,"version":version,"members":members,"resources":resources,"model_policy":role!="viewer",
            "can_archive":role=="owner" && blockers.is_empty(),"archive_blockers":blockers})))
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    user: String,
    role: String,
    version: Option<i64>,
}

fn require_handover(db: &Connection, project: &str, user: &str) -> Res<()> {
    if db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM im_rooms WHERE project=?1 AND owner=?2 AND NOT closed)",
            params![project, user],
            |r| r.get::<_, bool>(0),
        )
        .map_err(sql)?
    {
        return Err(CONFLICT);
    }
    Ok(())
}

fn remove_member(db: &Connection, project: &str, user: &str) -> Res<()> {
    require_handover(db, project, user)?;
    db.execute(
        "DELETE FROM im_invites WHERE used_by IS NULL AND recipient=?1 AND project_member=1
         AND room IN(SELECT id FROM im_rooms WHERE project=?2)",
        params![user, project],
    )
    .map_err(sql)?;
    im::revoke_project(db, project, user)?;
    if db
        .execute(
            "DELETE FROM project_members WHERE project=?1 AND user=?2 AND role!='owner'",
            params![project, user],
        )
        .map_err(sql)?
        != 1
    {
        return Err(MISSING);
    }
    revoke_invitations(db, project, user)
}

fn revoke_invitations(db: &Connection, project: &str, issuer: &str) -> Res<()> {
    db.execute(
        "UPDATE invitations SET revoked=1 WHERE project=?1 AND issuer=?2",
        params![project, issuer],
    )
    .map_err(sql)?;
    Ok(())
}

async fn member(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(p): Path<String>,
    Json(m): Json<Member>,
) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        let role = project_role(db, &a, &p)?;
        manager(&role)?;
        if !matches!(m.role.as_str(), "admin" | "developer" | "viewer" | "remove") {
            return Err(BAD);
        }
        let existing: Option<String> = db
            .query_row(
                "SELECT role FROM project_members WHERE user=?1 AND project=?2",
                params![m.user, p],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        if a.user == m.user
            || existing.as_deref() == Some("owner")
            || (role != "owner" && (m.role == "admin" || existing.as_deref() == Some("admin")))
        {
            return Err(FORBIDDEN);
        }
        if m.role == "remove" {
            if existing.is_none() {
                return Err(MISSING);
            }
            remove_member(db, &p, &m.user)?;
        } else {
            let target = current(db, &a.space, &m.user)
                .map_err(|e| if e == INVALID { MISSING } else { e })?;
            if target.role == "guest" {
                return Err(FORBIDDEN);
            }
            if m.role != "admin" && existing.is_some() {
                require_handover(db, &p, &m.user)?;
                revoke_invitations(db, &p, &m.user)?;
            }
            db.execute(
                "INSERT INTO project_members VALUES(?1,?2,?3)
                 ON CONFLICT(project,user) DO UPDATE SET role=excluded.role",
                params![p, m.user, m.role],
            )
            .map_err(sql)?;
            if existing
                .as_deref()
                .is_some_and(|previous| (previous == "viewer") != (m.role == "viewer"))
            {
                im::project_audience_changed(db, &p, &m.user)?;
            }
        }
        let version = revise(db, &p, m.version)?;
        audit(
            db,
            &a,
            &format!("project.{}", m.role),
            &format!("{p}/{}", m.user),
        )?;
        Ok(Json(json!({"version":version})))
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    user: String,
    version: i64,
}
async fn transfer(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(p): Path<String>,
    Json(t): Json<Transfer>,
) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        if project_role(db, &a, &p)? != "owner" || a.user == t.user {
            return Err(FORBIDDEN);
        }
        let target = current(db, &a.space, &t.user).map_err(|_| MISSING)?;
        let previous = project_role(db, &target, &p)?;
        let version = revise(db, &p, Some(t.version))?;
        db.execute(
            "UPDATE project_members SET role='admin' WHERE project=?1 AND user=?2",
            params![p, a.user],
        )
        .map_err(sql)?;
        db.execute(
            "UPDATE project_members SET role='owner' WHERE project=?1 AND user=?2",
            params![p, t.user],
        )
        .map_err(sql)?;
        if previous == "viewer" {
            im::project_audience_changed(db, &p, &t.user)?;
        }
        db.execute(
            "UPDATE invitations SET revoked=1 WHERE project=?1 AND role='admin'",
            [&p],
        )
        .map_err(sql)?;
        audit(db, &a, "project.transfer", &format!("{p}/{}", t.user))?;
        Ok(Json(json!({"version":version})))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    version: i64,
}

async fn leave(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(p): Path<String>,
    Json(input): Json<Revision>,
) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        if project_role(db, &a, &p)? == "owner" {
            return Err(FORBIDDEN);
        }
        let version = revise(db, &p, Some(input.version))?;
        remove_member(db, &p, &a.user)?;
        audit(db, &a, "project.leave", &p)?;
        Ok(Json(json!({"left":true,"version":version})))
    })
}

fn archive_blockers(db: &Connection, project: &str) -> Res<Vec<&'static str>> {
    // A project owner cannot close another person's rooms or release a
    // Runner whose side effects are still being checked.
    let (rooms, tasks): (bool, bool) = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM im_rooms WHERE project=?1 AND NOT closed),
                    EXISTS(SELECT 1 FROM team_tasks WHERE project=?1
                        AND state IN ('running','waiting','stopping','unknown'))",
            [project],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sql)?;
    let mut blockers = Vec::new();
    if rooms {
        blockers.push("rooms");
    }
    if tasks {
        blockers.push("tasks");
    }
    Ok(blockers)
}

async fn archive(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(p): Path<String>,
    Json(input): Json<Revision>,
) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        if project_role(db, &a, &p)? != "owner" {
            return Err(FORBIDDEN);
        }
        if !archive_blockers(db, &p)?.is_empty() {
            return Err(CONFLICT);
        }
        let version = revise(db, &p, Some(input.version))?;
        db.execute("UPDATE invitations SET revoked=1 WHERE project=?1", [&p])
            .map_err(sql)?;
        db.execute(
            "UPDATE project_resources SET enabled=0,token=lower(hex(randomblob(32))) WHERE project=?1",
            [&p],
        )
        .map_err(sql)?;
        db.execute(
            "UPDATE team_project_agents SET version=version+1,actions='[]',skills='[]' WHERE project=?1",
            [&p],
        )
        .map_err(sql)?;
        // Keep the project and its history. No access path, including a
        // reviewed backup restore, grants access without project membership.
        db.execute("DELETE FROM project_members WHERE project=?1", [&p])
            .map_err(sql)?;
        audit(db, &a, "project.archive", &p)?;
        Ok(Json(json!({"archived":true,"version":version})))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resource {
    machine: String,
    root: String,
    actions: Vec<String>,
}
async fn register(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(p): Path<String>,
    Json(r): Json<Resource>,
) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        manager(&project_role(db, &a, &p)?)?;
        if !valid_name(&r.machine, 96)
            || !r.machine.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || !valid_name(&r.root, 2048)
            || !r.root.starts_with('/')
            || r.root[1..].split('/').any(|s| matches!(s, "" | "." | ".." | ".git"))
            || r.actions.is_empty()
            || r.actions.len() > 2
            || r.actions.iter().any(|s| !matches!(s.as_str(), "read" | "write"))
            || r.actions.len() == 2 && r.actions[0] == r.actions[1] {
            return Err(BAD);
        }
        let occupied: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM project_resources r JOIN team_tasks t ON t.resource=r.id
             WHERE r.machine=?1 AND t.state IN ('running','waiting','stopping','unknown'))",
            [&r.machine], |row| row.get(0),
        ).map_err(sql)?;
        if occupied {
            return Err(CONFLICT);
        }
        let key = id();
        let token = secret();
        db.execute(
            "INSERT INTO project_resources(id,project,machine,root,actions,token) VALUES(?1,?2,?3,?4,?5,?6)",
            params![key, p, r.machine, r.root, json!(r.actions).to_string(), digest(&token)],
        ).map_err(sql)?;
        let version = revise(db, &p, None)?;
        audit(db, &a, "resource.create", &key)?;
        Ok(Json(json!({"id":key,"token":token,"version":version})))
    })
}
async fn disable(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path((p, key)): Path<(String, String)>,
) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        manager(&project_role(db, &a, &p)?)?;
        if db
            .execute(
                "UPDATE project_resources SET enabled=0 WHERE project=?1 AND id=?2 AND enabled",
                params![p, key],
            )
            .map_err(sql)?
            != 1
        {
            return Err(MISSING);
        }
        let version = revise(db, &p, None)?;
        audit(db, &a, "resource.revoke", &key)?;
        Ok(Json(json!({"version":version})))
    })
}
