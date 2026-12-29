//! A discussion cannot dispatch work. Proposal, confirmation, single-use model
//! approval and publication each have an independent authorization boundary.
use super::*;
mod dispatch;
mod publication;

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(include_str!("tasks/schema.sql"))?;
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('team_proposals') WHERE name='source_digest')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        // Older proposals cannot prove which source revision was reviewed.
        db.execute_batch("ALTER TABLE team_proposals ADD COLUMN source_digest TEXT;
            UPDATE team_proposals SET expires=0")?;
    }
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('team_proposals') WHERE name='agent_snapshot')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        db.execute_batch("ALTER TABLE team_proposals ADD COLUMN agent_snapshot TEXT")?;
    }
    Ok(())
}
pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .route("/api/v2/proposals", post(propose))
        .route("/api/v2/proposals/{id}/confirm", post(confirm))
        .route("/api/v2/tasks", get(list))
        .route("/api/v2/tasks/{id}", get(detail))
        .route("/api/v2/tasks/{id}/cancel", post(cancel))
        .route("/api/v2/tasks/{id}/resolve", post(resolve))
        .route("/api/v2/tasks/{id}/approve", post(dispatch::approve))
        .route("/api/v2/tasks/{id}/preview", post(publication::preview))
        .route("/api/v2/tasks/{id}/publish", post(publication::publish))
        .route("/api/v2/runner/team/claim", post(dispatch::claim))
        .route("/api/v2/runner/team/{id}/report", post(dispatch::report))
        .layer(axum::extract::DefaultBodyLimit::max(384 * 1024))
}
pub(super) fn start(team: Arc<Team>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let _ = team.system(dispatch::reconcile);
        }
    });
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    room: String,
    messages: Vec<String>,
    project: String,
    resource: String,
    agent: String,
    #[serde(default)]
    skills: Vec<String>,
    path: String,
    action: String,
    instruction: String,
    budget: i64,
    recipient: String,
}
struct Checked {
    preview: Value,
    runtime: Value,
    fingerprint: String,
}
fn sources(db: &Connection, a: &Actor, plan: &Plan) -> Res<Vec<Value>> {
    let rows = im::project_sources(db, a, &plan.room, &plan.project, &plan.messages)?;
    Ok(rows
        .iter()
        .map(|row| {
            json!({"id":row["id"],"version":row["version"],"seq":row["seq"],
        "author_id":row["author_id"],"author_kind":row["author_kind"],"text":row["text"]})
        })
        .collect())
}
fn allowed(db: &Connection, a: &Actor, p: &Plan) -> Res<Checked> {
    if a.role == "guest" {
        return Err(FORBIDDEN);
    }
    let role = project_role(db, a, &p.project)?;
    if role == "viewer" {
        return Err(FORBIDDEN);
    }
    let from = im::access(db, a, &p.room)?;
    let to = im::access(db, a, &p.recipient)?;
    if !from.internal
        || !from.allow_model
        || !to.internal
        || to.project.as_deref() != Some(&p.project)
        || to.direct
    {
        return Err(FORBIDDEN);
    }
    let sources = sources(db, a, p)?;
    // Explicitly selecting messages does not authorize retroactive uploads.
    // This limit applies to model dispatch, not human access to prior tasks.
    let model_floor: i64 = db
        .query_row(
            "SELECT coalesce((SELECT seq FROM im_model_floor WHERE room=?1),1)",
            [&p.room],
            |r| r.get(0),
        )
        .map_err(sql)?;
    if sources
        .iter()
        .any(|m| m["seq"].as_i64().is_none_or(|seq| seq < model_floor))
    {
        return Err(FORBIDDEN);
    }
    let (machine, root, revision): (String, String, i64) = db
        .query_row(
            "SELECT r.machine,r.root,p.version FROM project_resources r
        JOIN projects p ON p.id=r.project WHERE r.id=?1 AND r.project=?2 AND r.enabled
        AND EXISTS(SELECT 1 FROM json_each(r.actions) WHERE value=?3)",
            params![p.resource, p.project, p.action],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(sql)?
        .ok_or(MISSING)?;
    let (mut agent, bindings) = agents::execution(
        db,
        a,
        &p.room,
        &p.agent,
        &p.instruction,
        &p.skills,
        &p.action,
    )?;
    if agent["engine"] != "codex" {
        return Err(FORBIDDEN);
    }
    let default = env::var("FUNFLEET_TEAM_MODEL").unwrap_or_else(|_| "gpt-5.4".into());
    let model = agent["model"]
        .as_str()
        .filter(|m| !m.is_empty())
        .unwrap_or(&default)
        .to_owned();
    if !valid_model(&model)
        || !env::var("FUNFLEET_TEAM_MODELS")
            .unwrap_or(default)
            .split(',')
            .any(|v| v.trim() == model)
    {
        return Err(FORBIDDEN);
    }
    agent["model"] = json!(model);
    let runtime = json!({"agent":agent,"sources":sources,"instruction":p.instruction});
    if runtime.to_string().len() > 64 * 1024 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut public = agent;
    let map = public.as_object_mut().ok_or(INTERNAL)?;
    map.remove("persona");
    map.remove("rules");
    public["skills"] = Value::Array(bindings);
    let preview = json!({"room":p.room,"project":p.project,"sources":sources,"agent":public,
        "resource":{"id":p.resource,"machine":machine,"root":root},"action":p.action,"path":p.path,
        "instruction":p.instruction,"budget":p.budget,"recipient":p.recipient,"user":a.user});
    let fingerprint = digest(
        &json!([
            preview,
            runtime,
            role,
            revision,
            from.generation,
            from.version,
            to.generation,
            to.version
        ])
        .to_string(),
    );
    Ok(Checked {
        preview,
        runtime,
        fingerprint,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    version: i64,
    key: String,
}

async fn propose(State(team): State<Arc<Team>>, a: Actor, Json(plan): Json<Plan>) -> Reply {
    if !project::writable_path(&plan.path)
        || !matches!(plan.action.as_str(), "read" | "write")
        || !(1..=300).contains(&plan.budget)
        || plan.instruction.trim().is_empty()
        || plan.instruction.len() > 8192
        || plan.instruction.contains('\0')
        || plan.messages.len() > 32
        || plan.skills.len() > 16
    {
        return Err(BAD);
    }
    team.tx(&a,|db|{
        let mut scope=allowed(db,&a,&plan)?;
        let (key,expires)=(id(),now()+300);
        db.execute("DELETE FROM team_proposals WHERE expires<=unixepoch() AND NOT EXISTS(
            SELECT 1 FROM team_tasks WHERE proposal=team_proposals.id)",[]).map_err(sql)?;
        let count:i64=db.query_row("SELECT count(*) FROM team_proposals WHERE user=?1 AND expires>unixepoch()",[&a.user],|r|r.get(0)).map_err(sql)?;
        if count>=60{return Err(StatusCode::TOO_MANY_REQUESTS);}
        db.execute("INSERT INTO team_proposals(id,space,user,request,fingerprint,expires,source_digest,agent_snapshot)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![key,a.space,a.user,json!(plan).to_string(),scope.fingerprint,expires,
                digest(&scope.preview["sources"].to_string()),scope.preview["agent"].to_string()]).map_err(sql)?;
        audit(db,&a,"proposal.preview",&key)?;
        scope.preview["id"]=json!(key);
        scope.preview["version"]=json!(1);
        scope.preview["expires"]=json!(expires);
        Ok(Json(scope.preview))
    })
}

async fn confirm(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(pid): Path<String>,
    Json(input): Json<Confirmation>,
) -> Reply {
    if !valid_name(&input.key, 128) {
        return Err(BAD);
    }
    team.tx(&a,|db|{
        require_recent(db,&a)?;
        let (raw,fingerprint,version,expires):(String,String,i64,i64)=db.query_row("SELECT request,fingerprint,version,expires
            FROM team_proposals WHERE id=?1 AND user=?2 AND space=?3",params![pid,a.user,a.space],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?.ok_or(MISSING)?;
        if input.version!=version{return Err(CONFLICT);}
        let p:Plan=serde_json::from_str(&raw).map_err(|_|INTERNAL)?;
        if let Some((id,original))=db.query_row("SELECT id,proposal FROM team_tasks WHERE space=?1 AND user=?2
            AND (confirm_key=?3 OR proposal=?4) ORDER BY confirm_key=?3 DESC LIMIT 1",params![a.space,a.user,input.key,pid],
            |r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).optional().map_err(sql)?{
            if original!=pid{return Err(CONFLICT);}
            task(db,&id)?.visible(db,&a)?;
            return Ok(Json(json!({"task_id":id})));
        }
        if expires<=now(){return Err(StatusCode::GONE);}
        let scope=allowed(db,&a,&p)?;
        if scope.fingerprint!=fingerprint{return Err(CONFLICT);}
        let id=id();
        db.execute("INSERT INTO team_tasks(id,proposal,space,project,room,user,agent,recipient,resource,session,confirm_key,expires)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,unixepoch()+600)",
            params![id,pid,a.space,p.project,p.room,a.user,p.agent,p.recipient,p.resource,a.session,input.key]).map_err(sql)?;
        audit(db,&a,"task.confirm",&format!("{pid}/{id}"))?;
        let t=task(db,&id)?;
        t.card(db,&a,"queued")?;
        Ok(Json(json!({"task_id":id})))
    })
}

struct Task {
    id: String,
    generation: i64,
    space: String,
    user: String,
    session: String,
    state: String,
    expires: i64,
    plan: Plan,
    fingerprint: String,
    source_digest: Option<String>,
    progress: String,
    seen: Option<i64>,
}
fn task(db: &Connection, id: &str) -> Res<Task> {
    db.query_row("SELECT t.generation,t.space,t.user,t.session,t.state,t.expires,p.request,p.fingerprint,t.progress,t.seen,p.source_digest
        FROM team_tasks t JOIN team_proposals p ON p.id=t.proposal WHERE t.id=?1",[id],|r|{
            let raw:String=r.get(6)?;
            let plan=serde_json::from_str(&raw).map_err(|e|rusqlite::Error::FromSqlConversionFailure(6,rusqlite::types::Type::Text,Box::new(e)))?;
            Ok(Task{id:id.into(),generation:r.get(0)?,space:r.get(1)?,user:r.get(2)?,session:r.get(3)?,state:r.get(4)?,
                expires:r.get(5)?,plan,fingerprint:r.get(7)?,progress:r.get(8)?,seen:r.get(9)?,source_digest:r.get(10)?})
        }).optional().map_err(sql)?.ok_or(MISSING)
}

pub(super) fn visible(db: &Connection, a: &Actor, id: &str) -> Res<()> {
    let t = task(db, id)?;
    t.visible(db, a)?;
    t.bound_sources(db, a).map(|_| ())
}

// Disabling and immediately re-enabling a binding must never revive an
// earlier review or approval between successive Runner heartbeats.
pub(super) fn invalidate_agent(db: &Connection, room: &str, agent: &str) -> Res<()> {
    db.execute(
        "UPDATE team_proposals SET expires=0 WHERE expires>unixepoch()
        AND request->>'room'=?1 AND request->>'agent'=?2
        AND NOT EXISTS(SELECT 1 FROM team_tasks WHERE proposal=team_proposals.id)",
        params![room, agent],
    )
    .map_err(sql)?;
    stop_tasks(
        db,
        "SELECT id FROM team_tasks WHERE room=?1 AND agent=?2 AND state IN('queued','waiting','running')",
        params![room, agent],
        "CONFIGURATION_CHANGED",
    )
}

pub(super) fn invalidate_user(db: &Connection, user: &str) -> Res<()> {
    db.execute(
        "UPDATE team_proposals SET expires=0 WHERE user=?1 AND expires>unixepoch()
         AND NOT EXISTS(SELECT 1 FROM team_tasks WHERE proposal=team_proposals.id)",
        [user],
    )
    .map_err(sql)?;
    db.execute(
        "UPDATE task_publications SET expires=0 WHERE user=?1 AND message IS NULL",
        [user],
    )
    .map_err(sql)?;
    stop_tasks(
        db,
        "SELECT id FROM team_tasks WHERE user=?1 AND state IN('queued','waiting','running')",
        [user],
        "AUTHORIZATION_CHANGED",
    )
}

pub(super) fn invalidate_project(db: &Connection, project: &str) -> Res<()> {
    db.execute(
        "UPDATE team_proposals SET expires=0 WHERE expires>unixepoch() AND request->>'project'=?1
         AND NOT EXISTS(SELECT 1 FROM team_tasks WHERE proposal=team_proposals.id)",
        [project],
    )
    .map_err(sql)?;
    db.execute(
        "UPDATE task_publications SET expires=0 WHERE expires>unixepoch() AND message IS NULL AND task IN
         (SELECT id FROM team_tasks WHERE project=?1)",
        [project],
    )
    .map_err(sql)?;
    stop_tasks(
        db,
        "SELECT id FROM team_tasks WHERE project=?1 AND state IN('queued','waiting','running')",
        [project],
        "AUTHORIZATION_CHANGED",
    )
}

fn stop_tasks(
    db: &Connection,
    select: &str,
    filters: impl rusqlite::Params,
    reason: &str,
) -> Res<()> {
    let mut stmt = db.prepare(select).map_err(sql)?;
    let ids = stmt
        .query_map(filters, |row| row.get::<_, String>(0))
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    for id in ids {
        task(db, &id)?.stop(db, reason)?;
    }
    Ok(())
}

impl Task {
    fn bound_sources(&self, db: &Connection, a: &Actor) -> Res<Vec<Value>> {
        let rows = sources(db, a, &self.plan)?;
        if self.source_digest.as_deref() != Some(digest(&json!(rows).to_string()).as_str()) {
            return Err(CONFLICT);
        }
        Ok(rows)
    }
    fn visible(&self, db: &Connection, a: &Actor) -> Res<()> {
        if a.space != self.space
            || !im::access(db, a, &self.plan.room)?.internal
            || !im::access(db, a, &self.plan.recipient)?.internal
        {
            return Err(MISSING);
        }
        // A project membership never restores earlier room history.
        let card: i64 = db
            .query_row(
                "SELECT seq FROM im_messages WHERE task=?1 AND room=?2",
                params![self.id, self.plan.recipient],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?
            .ok_or(MISSING)?;
        if card < im::access(db, a, &self.plan.recipient)?.visible_from {
            return Err(MISSING);
        }
        Ok(())
    }
    fn owner(&self, db: &Connection, a: &Actor, generation: i64) -> Res<()> {
        self.visible(db, a)?;
        if self.user != a.user {
            return Err(FORBIDDEN);
        }
        if self.generation != generation {
            return Err(CONFLICT);
        }
        Ok(())
    }
    fn delegation(&self, db: &Connection) -> Res<(Actor, Checked)> {
        let a = active_device(db, &self.space, &self.user, &self.session)?;
        let scope = allowed(db, &a, &self.plan)?;
        if scope.fingerprint != self.fingerprint {
            return Err(CONFLICT);
        }
        Ok((a, scope))
    }
    fn card(&self, db: &Connection, a: &Actor, state: &str) -> Res<()> {
        im::publish(
            db,
            a,
            &self.plan.recipient,
            &format!("task/{}", self.id),
            &format!("任务 · {} · {state}", self.id),
            Some(&self.id),
        )?;
        Ok(())
    }
    fn state(&self, db: &Connection, state: &str, progress: &str) -> Res<()> {
        if db
            .execute(
                "UPDATE team_tasks SET state=?2,progress=?3 WHERE id=?1 AND state=?4",
                params![self.id, state, progress, self.state],
            )
            .map_err(sql)?
            != 1
        {
            return Err(CONFLICT);
        }
        if matches!(
            state,
            "stopping" | "cancelled" | "unknown" | "failed" | "completed"
        ) {
            db.execute("UPDATE task_approvals SET status='expired' WHERE task=?1 AND status IN ('pending','approved')",[&self.id]).map_err(sql)?;
        }
        if let Some(mid) = db
            .query_row(
                "SELECT m.id FROM im_messages m JOIN im_rooms c ON c.id=m.room
            WHERE m.task=?1 AND c.closed=0",
                [&self.id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(sql)?
        {
            db.execute(
                "UPDATE im_messages SET text=?2,version=version+1 WHERE id=?1",
                params![mid, format!("任务 · {} · {state}", self.id)],
            )
            .map_err(sql)?;
            im::event(db, &self.plan.recipient, "edit", Some(&mid))?;
        }
        db.execute(
            "INSERT INTO audit_log(space,user,action,target) VALUES(?1,?2,?3,?4)",
            params![
                self.space,
                self.user,
                format!("task.{progress}"),
                format!("{}/{}", self.id, self.generation)
            ],
        )
        .map_err(sql)?;
        Ok(())
    }
    fn stop(&self, db: &Connection, reason: &str) -> Res<&str> {
        let end = match self.state.as_str() {
            "queued" => "cancelled",
            "running" | "waiting" => "stopping",
            "stopping" | "cancelled" => return Ok(&self.state),
            _ => return Err(CONFLICT),
        };
        self.state(db, end, reason)?;
        Ok(end)
    }
    fn describe(&self, db: &Connection, a: &Actor, detail: bool) -> Res<Value> {
        let p = &self.plan;
        let can_reconcile = self.state == "unknown"
            && self.space == a.space
            && project_role(db, a, &p.project)? == "owner";
        let readable = self.visible(db, a);
        let rows = readable.and_then(|_| self.bound_sources(db, a));
        if can_reconcile && matches!(rows, Err(MISSING | CONFLICT | FORBIDDEN)) {
            return Ok(
                json!({"id":self.id,"generation":self.generation,"project":p.project,
                "state":self.state,"progress":self.progress,"resource_id":p.resource,
                "redacted":true,"reconcile_only":true,"can_resolve":true}),
            );
        }
        readable?;
        let mut out = json!({"id":self.id,"generation":self.generation,"user":self.user,"state":self.state,
            "project":p.project,"room":p.room,"agent":p.agent,"recipient":p.recipient,"progress":self.progress,
            "can_resolve":can_reconcile || (self.state=="unknown" && self.user==a.user),
            "budget":p.budget,"action":p.action,"expires":self.expires});
        match rows {
            Ok(rows) => {
                out["instruction"] = json!(p.instruction);
                if detail {
                    out["path"] = json!(p.path);
                    out["sources"] = json!(rows);
                    out["resource"]=db.query_row("SELECT id,machine,root FROM project_resources WHERE id=?1",[&p.resource],
                        |r|Ok(json!({"id":r.get::<_,String>(0)?,"machine":r.get::<_,String>(1)?,"root":r.get::<_,String>(2)?}))).map_err(sql)?;
                    let (result, snapshot): (Option<String>, Option<String>) = db
                        .query_row(
                            "SELECT t.result,p.agent_snapshot FROM team_tasks t
                             JOIN team_proposals p ON t.proposal=p.id WHERE t.id=?1",
                            [&self.id],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .map_err(sql)?;
                    out["result"] = json!(result);
                    if let Some(raw) = snapshot {
                        out["agent_snapshot"] = serde_json::from_str(&raw).map_err(|_| INTERNAL)?;
                    }
                    if self.user == a.user
                        && self.state == "waiting"
                        && self.expires > now()
                        && dispatch::leased(self)
                    {
                        let pending=query(db,"SELECT json_object('id',id,'digest',digest,'operation',json(operation),'expires',expires)
                            FROM task_approvals WHERE task=?1 AND status='pending' AND expires>unixepoch()",[&self.id])?;
                        out["approval"] = pending.into_iter().next().unwrap_or_default();
                    }
                }
            }
            Err(MISSING | CONFLICT | FORBIDDEN) if self.user == a.user => {
                out["redacted"] = json!(true);
                out["instruction"] = json!("");
            }
            Err(MISSING | CONFLICT | FORBIDDEN) => return Err(MISSING),
            Err(e) => return Err(e),
        }
        Ok(out)
    }
}
async fn list(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a,|db|{
        let mut stmt=db.prepare("SELECT t.id FROM team_tasks t JOIN project_members p ON p.project=t.project AND p.user=?2
            WHERE t.space=?1 AND p.role IN ('owner','admin','developer') AND (
              (t.state='unknown' AND p.role='owner') OR (
                EXISTS(SELECT 1 FROM im_members WHERE room=t.room AND member=?2 AND kind='user' AND active AND NOT guest)
                AND EXISTS(SELECT 1 FROM im_members WHERE room=t.recipient AND member=?2 AND kind='user' AND active AND NOT guest)))
            ORDER BY t.state='unknown' DESC, t.generation DESC LIMIT 200").map_err(sql)?;
        let ids=stmt.query_map(params![a.space,a.user],|r|r.get::<_,String>(0)).map_err(sql)?;
        let mut items=vec![];
        for row in ids {
            match task(db,&row.map_err(sql)?)?.describe(db,&a,false){
                Ok(item)=>items.push(item),
                Err(MISSING)=>(),
                Err(e)=>return Err(e)
            }
        }
        Ok(Json(json!({"tasks":items})))
    })
}
async fn detail(State(team): State<Arc<Team>>, a: Actor, Path(key): Path<String>) -> Reply {
    team.read(&a, |db| task(db, &key)?.describe(db, &a, true).map(Json))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Generation {
    generation: i64,
}
async fn cancel(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(key): Path<String>,
    Json(p): Json<Generation>,
) -> Reply {
    team.tx(&a, |db| {
        let t = task(db, &key)?;
        t.owner(db, &a, p.generation)?;
        let state = t.stop(db, "USER_CANCELLED")?;
        Ok(Json(json!({"state":state})))
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resolve {
    generation: i64,
    outcome: String,
}
async fn resolve(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(key): Path<String>,
    Json(p): Json<Resolve>,
) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        let t = task(db, &key)?;
        if project_role(db, &a, &t.plan.project)? != "owner" {
            t.owner(db, &a, p.generation)?;
        }
        if t.generation != p.generation || t.state != "unknown" {
            return Err(CONFLICT);
        }
        if !matches!(p.outcome.as_str(), "failed" | "cancelled") {
            return Err(BAD);
        }
        t.state(db, &p.outcome, "MANUALLY_CHECKED")?;
        audit(db, &a, "task.resolve", &format!("{}/{}", key, p.generation))?;
        Ok(Json(json!({"state":p.outcome})))
    })
}
