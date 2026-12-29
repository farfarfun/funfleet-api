//! A grant pins the final turn approved by the operator. Later turns in the
//! legacy thread are never included in the private history view.
use super::*;
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approved {
    issuer: String,
    subject: String,
    space: String,
    namespace: String,
    thread: String,
    last: String,
}
pub(super) struct Grant {
    record: Approved,
    hub: Arc<Hub>,
}

pub(super) fn load(
    registry: &HashMap<String, Arc<Hub>>,
    issuer: &str,
) -> Result<Vec<Grant>, Error> {
    let Ok(raw) = env::var("FUNFLEET_TEAM_LEGACY_GRANTS") else {
        return Ok(vec![]);
    };
    let approvals: Vec<Approved> = serde_json::from_str(&raw)?;
    if approvals.len() > 1000 {
        return Err("too many history grants".into());
    }
    let mut seen = HashSet::new();
    approvals
        .into_iter()
        .map(|record| {
            if record.issuer != issuer
                || !valid_name(&record.subject, 512)
                || !valid_name(&record.space, 64)
                || [&record.thread, &record.last]
                    .iter()
                    .any(|v| !valid_name(v, 128) || v.contains('/'))
                || !seen.insert((record.namespace.clone(), record.thread.clone()))
            {
                return Err("ambiguous or invalid history grant".into());
            }
            let hub = registry
                .values()
                .find(|h| h.namespace == record.namespace)
                .ok_or("unknown history namespace")?
                .clone();
            Ok(Grant { record, hub })
        })
        .collect()
}
pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .route("/api/v2/legacy", get(list))
        .route("/api/v2/legacy/claim", post(claim))
        .route("/api/v2/legacy/{namespace}/{thread}", get(read))
}
impl Grant {
    fn eligible(&self, db: &Connection, a: &Actor) -> Res<bool> {
        let g = &self.record;
        if g.space != a.space || a.role == "guest" {
            return Ok(false);
        }
        db.query_row("SELECT EXISTS(SELECT 1 FROM oidc_subjects WHERE user=?1 AND issuer=?2 AND subject=?3)
            AND NOT EXISTS(SELECT 1 FROM legacy_claims WHERE namespace=?4 AND thread=?5 AND (user!=?1 OR space!=?6))",
            params![a.user,g.issuer,g.subject,g.namespace,g.thread,g.space],|r|r.get(0)).map_err(sql)
    }
    fn claimed(&self, db: &Connection, a: &Actor) -> Res<bool> {
        db.query_row("SELECT EXISTS(SELECT 1 FROM legacy_claims WHERE namespace=?1 AND thread=?2 AND user=?3 AND space=?4)",
            params![self.record.namespace,self.record.thread,a.user,a.space],|r|r.get(0)).map_err(sql)
    }
    fn title(&self) -> Res<String> {
        let db = self.hub.db.lock().map_err(|_| INTERNAL)?;
        db.query_row("SELECT coalesce(title,'') FROM sessions WHERE id=?1 AND thread=id AND EXISTS(
            SELECT 1 FROM sessions WHERE id=?2 AND thread=?1 AND state NOT IN ('queued','running','waiting'))",
            params![self.record.thread,self.record.last],|r|r.get(0)).optional().map_err(sql)?.ok_or(MISSING)
    }
}
fn grant<'a>(team: &'a Team, db: &Connection, a: &Actor, ns: &str, thread: &str) -> Res<&'a Grant> {
    let g = team
        .legacy
        .iter()
        .find(|g| g.record.namespace == ns && g.record.thread == thread)
        .ok_or(MISSING)?;
    if !g.eligible(db, a)? {
        return Err(MISSING);
    }
    Ok(g)
}
async fn list(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a, |db| {
        let mut threads = vec![];
        for g in &team.legacy {
            if g.eligible(db, &a)? {
                match g.title() {
                    Err(MISSING) => continue,
                    Err(e) => return Err(e),
                    Ok(title) => threads.push(
                        json!({"namespace":g.record.namespace,"thread":g.record.thread,
                        "title":title,"claimed":g.claimed(db,&a)?}),
                    ),
                }
            }
        }
        Ok(Json(json!({"threads":threads})))
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    namespace: String,
    thread: String,
}
async fn claim(State(team): State<Arc<Team>>, a: Actor, Json(c): Json<Claim>) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        let g = grant(&team, db, &a, &c.namespace, &c.thread)?;
        g.title()?;
        if !g.claimed(db, &a)? {
            db.execute(
                "INSERT INTO legacy_claims(namespace,thread,user,space) VALUES(?1,?2,?3,?4)",
                params![c.namespace, c.thread, a.user, a.space],
            )
            .map_err(sql)?;
            audit(
                db,
                &a,
                "legacy.claim",
                &format!("{}/{}", c.namespace, c.thread),
            )?;
        }
        Ok(Json(json!({"claimed":true})))
    })
}
async fn read(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path((ns, thread)): Path<(String, String)>,
) -> Reply {
    team.read(&a,|db|{
        let g=grant(&team,db,&a,&ns,&thread)?;
        if !g.claimed(db,&a)?{return Err(MISSING);}
        let legacy=g.hub.db.lock().map_err(|_|INTERNAL)?;
        let (limit,total):(i64,i64)=legacy.query_row("SELECT count(*),coalesce(sum(length(cast(prompt AS BLOB))+length(cast(output AS BLOB))),0)
            FROM sessions WHERE thread=?1 AND rowid<=(SELECT rowid FROM sessions WHERE thread=?1 AND id=?2)",
            params![thread,g.record.last],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
        if limit==0{return Err(MISSING);}
        if limit>500 || total>2*1024*1024{return Err(StatusCode::PAYLOAD_TOO_LARGE);}
        let turns=query(&legacy,"SELECT json_object('id',id,'prompt',prompt,'output',output,'created',created,'state',state)
            FROM sessions WHERE thread=?1 AND rowid<=(SELECT rowid FROM sessions WHERE thread=?1 AND id=?2)
            AND state NOT IN ('queued','running','waiting') ORDER BY rowid",params![thread,g.record.last])?;
        Ok(Json(json!({"turns":turns})))
    })
}
