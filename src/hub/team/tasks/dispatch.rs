use super::*;

const LEASE_SECONDS: i64 = 30;

pub(super) fn leased(t: &Task) -> bool {
    t.seen.is_some_and(|seen| seen > now() - LEASE_SECONDS)
}

fn enforce(db: &Connection, t: &Task) -> Res<bool> {
    if matches!(
        t.state.as_str(),
        "queued" | "waiting" | "running" | "stopping"
    ) {
        if t.state != "queued" && !leased(t) {
            t.state(db, "unknown", "LEASE_LOST")?;
            return Ok(false);
        }
        if t.state == "stopping" {
            return Ok(false);
        }
        let expired: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM task_approvals
            WHERE task=?1 AND status IN('pending','approved') AND expires<=unixepoch())",
                [&t.id],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if expired || now() >= t.expires {
            t.stop(
                db,
                if expired {
                    "APPROVAL_EXPIRED"
                } else {
                    "TIMEOUT"
                },
            )?;
            return Ok(false);
        }
        match t.delegation(db) {
            Ok(_) => return Ok(true),
            Err(e) if e.is_server_error() => return Err(e),
            Err(_) => {
                t.stop(db, "AUTHORIZATION_CHANGED")?;
            }
        }
    }
    Ok(false)
}
pub(super) fn reconcile(db: &Connection) -> Res<()> {
    let mut stmt = db
        .prepare(
            "SELECT id FROM team_tasks WHERE state IN('running','waiting','stopping','queued')",
        )
        .map_err(sql)?;
    let ids = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    for key in ids {
        enforce(db, &task(db, &key)?)?;
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Approval {
    id: String,
    generation: i64,
    digest: String,
    allow: bool,
}
pub(super) async fn approve(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(key): Path<String>,
    Json(p): Json<Approval>,
) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        let t = task(db, &key)?;
        t.owner(db, &a, p.generation)?;
        if t.state != "waiting" || t.expires <= now() || !leased(&t) {
            return Err(CONFLICT);
        }
        t.delegation(db)?;
        let status = if p.allow { "approved" } else { "denied" };
        if db
            .execute(
                "UPDATE task_approvals SET status=?1,approved=unixepoch(),approver=?2
            WHERE id=?3 AND task=?4 AND digest=?5 AND status='pending' AND expires>unixepoch()",
                params![status, a.user, p.id, t.id, p.digest],
            )
            .map_err(sql)?
            != 1
        {
            return Err(CONFLICT);
        }
        if p.allow {
            t.state(db, "running", "APPROVED")?;
        } else {
            t.stop(db, "APPROVAL_DENIED")?;
        }
        audit(
            db,
            &a,
            &format!("task.{status}"),
            &format!("{key}/{}/{}", t.generation, p.id),
        )?;
        Ok(Json(json!({"allow":p.allow})))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Claim {
    machine: String,
    root: String,
}
pub(super) async fn claim(
    State(team): State<Arc<Team>>,
    h: HeaderMap,
    Json(c): Json<Claim>,
) -> Reply {
    let token = digest(credential(&h)?);
    team.system(|db|{
        let resource:String=db.query_row("SELECT id FROM project_resources WHERE token=?1 AND enabled AND machine=?2 AND root=?3",
            params![token,c.machine,c.root],|r|r.get(0)).optional().map_err(sql)?.ok_or(INVALID)?;
        team.monitor.heartbeat(&resource);
        let key=db.query_row("SELECT id FROM team_tasks WHERE resource=?1 AND state='queued'
            AND NOT EXISTS(SELECT 1 FROM team_tasks WHERE resource=?1 AND state IN ('running','waiting','stopping','unknown'))
            ORDER BY generation LIMIT 1",[&resource],|r|r.get::<_,String>(0)).optional().map_err(sql)?;
        let Some(key)=key else{return Ok(Json(Value::Null));};
        let t=task(db,&key)?;
        if !enforce(db,&t)?{return Ok(Json(Value::Null));}
        let (_,scope)=t.delegation(db)?;
        let lease=id();
        let expires=now()+t.plan.budget;
        db.execute("UPDATE team_tasks SET lease=?2,seen=unixepoch(),expires=?3 WHERE id=?1",
            params![key,digest(&lease),expires]).map_err(sql)?;
        t.state(db,"running","CLAIMED")?;
        // Contents and instructions stay on the Hub until an approved begin.
        Ok(Json(json!({"id":key,"generation":t.generation,"lease":lease,"path":t.plan.path,
            "action":t.plan.action,"model":scope.preview["agent"]["model"],"expires":expires})))
    })
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Update {
    Prepare {
        head: String,
        file_digest: String,
        dirty: bool,
        provider: String,
    },
    Heartbeat,
    Begin {
        approval: String,
        digest: String,
    },
    Completed {
        result: String,
    },
    Cancelled,
    Failed,
    Unknown,
}
#[derive(Deserialize)]
pub(super) struct Report {
    generation: i64,
    lease: String,
    #[serde(flatten)]
    update: Update,
}
fn valid_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn approval(db: &Connection, key: &str) -> Res<Value> {
    let pending = query(
        db,
        "SELECT json_object('id',id,'digest',digest,'operation',json(operation),'status',status) FROM task_approvals WHERE task=?1",
        [key],
    )?;
    Ok(pending.into_iter().next().unwrap_or_default())
}
pub(super) async fn report(
    State(team): State<Arc<Team>>,
    h: HeaderMap,
    Path(key): Path<String>,
    Json(p): Json<Report>,
) -> Reply {
    let token = digest(credential(&h)?);
    team.system(|db|{
        let enabled:bool=db.query_row("SELECT r.enabled FROM team_tasks t JOIN project_resources r ON r.id=t.resource
            WHERE t.id=?1 AND t.generation=?2 AND t.lease=?3 AND r.token=?4",
            params![key,p.generation,digest(&p.lease),token],|r|r.get(0)).optional().map_err(sql)?.ok_or(INVALID)?;
        let t=task(db,&key)?;
        if enabled {team.monitor.heartbeat(&t.plan.resource);}
        if matches!(t.state.as_str(),"unknown"|"completed"|"cancelled"|"failed"){return Err(CONFLICT);}
        if !enforce(db,&t)? || !enabled{
            let updated=task(db,&key)?;
            if updated.state=="stopping" {
                match p.update {
                    Update::Cancelled|Update::Failed=>updated.state(db,"cancelled","STOP_CONFIRMED")?,
                    Update::Unknown=>updated.state(db,"unknown","RUNNER_UNCERTAIN")?,
                    _=>(),
                }
            }
            return Ok(Json(json!({"stop":true})));
        }
        db.execute("UPDATE team_tasks SET seen=unixepoch() WHERE id=?1",[&key]).map_err(sql)?;
        let mut reply=json!({"stop":false});
        match p.update{
            Update::Prepare{head,file_digest,dirty,provider}=>{
                if t.state!="running"||t.progress!="CLAIMED"{return Err(CONFLICT);}
                if !(matches!(head.len(),40|64) && valid_hex(&head) && file_digest.len()==64 && valid_hex(&file_digest)
                    && model_policy::runner_origin(&provider,team.testing)){
                    return Err(BAD);
                }
                let (a,scope)=t.delegation(db)?;
                model_policy::check_execution(db, &t.plan.project, scope.preview["agent"]["model"].as_str().ok_or(INTERNAL)?, Some(&provider))?;
                let operation=json!({"head":head,"file_digest":file_digest,"dirty":dirty,"provider":provider,
                    "path":t.plan.path,"action":t.plan.action,"model":scope.preview["agent"]["model"],"calls":1});
                let signature=digest(&json!([t.id,t.generation,t.user,t.fingerprint,operation]).to_string());
                let challenge=id();
                let expires=t.expires.min(now()+120);
                db.execute("INSERT INTO task_approvals(id,task,digest,operation,expires) VALUES(?1,?2,?3,?4,?5)",
                    params![challenge,key,signature,operation.to_string(),expires]).map_err(sql)?;
                t.state(db,"waiting","APPROVAL_REQUIRED")?;
                audit(db,&a,"task.operation",&format!("{key}/{}/{challenge}/{signature}",t.generation))?;
                reply["approval"]=approval(db,&key)?;
            }
            Update::Heartbeat=>{
                reply["approval"]=approval(db,&key)?;
            }
            Update::Begin{approval,digest}=>{
                if t.state!="running"||t.progress!="APPROVED"{return Err(CONFLICT);}
                let (a,scope)=t.delegation(db)?;
                let provider:String = db.query_row("UPDATE task_approvals SET status='consumed',consumed=unixepoch()
                    WHERE id=?1 AND task=?2 AND digest=?3 AND status='approved' AND approver=?4 AND expires>unixepoch()
                    RETURNING operation->>'provider'", params![approval,key,digest,a.user], |r| r.get(0))
                    .optional().map_err(sql)?.ok_or(CONFLICT)?;
                model_policy::check_execution(db, &t.plan.project, scope.preview["agent"]["model"].as_str().ok_or(INTERNAL)?, Some(&provider))?;
                t.state(db,"running","EXECUTING")?;
                reply["context"]=scope.runtime;
            }
            Update::Completed{result}=>{
                if t.state!="running"||t.progress!="EXECUTING"{return Err(CONFLICT);}
                if result.trim().is_empty()||result.len()>160*1024||result.contains('\0'){return Err(BAD);}
                db.execute("UPDATE team_tasks SET result=?2 WHERE id=?1",params![key,result]).map_err(sql)?;
                t.state(db,"completed","COMPLETED")?;
            }
            Update::Cancelled=>t.state(db,"cancelled","RUNNER_CANCELLED")?,
            Update::Failed=>t.state(db,"failed","RUNNER_FAILED")?,
            Update::Unknown=>t.state(db,"unknown","RUNNER_UNCERTAIN")?,
        }
        Ok(Json(reply))
    })
}
