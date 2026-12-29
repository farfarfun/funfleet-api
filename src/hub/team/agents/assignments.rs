//! A local assignment narrows the room, Agent and resource permissions.
//! Never copy its project documents into the reusable Agent version.
use super::*;

const ACTIONS: [&str; 5] = ["mention", "host", "active", "read", "write"];

pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new().route("/api/v2/projects/{project}/agents", get(index).post(update))
}

pub(super) struct Policy {
    pub(super) version: i64,
    pub(super) actions: Vec<String>,
    pub(super) skills: Vec<Value>,
}

impl Policy {
    pub(super) fn permits(&self, action: &str) -> bool {
        ACTIONS.contains(&action) && self.actions.iter().any(|value| value == action)
    }

    fn describe(&self, agent: &Value) -> Value {
        let actions: Vec<_> = self
            .actions
            .iter()
            .filter(|v| agent["engine"] == "codex" || !matches!(v.as_str(), "read" | "write"))
            .collect();
        json!({
            "agent_id":agent["id"], "name":agent["name"], "scope":agent["scope"],"engine":agent["engine"],
            "agent_version":agent["version"], "version":self.version,
            "actions":actions, "skills":self.skills
        })
    }
}

// The project is always taken from an authorized room or project, never
// from a client-supplied skill. Absence preserves the original room policy.
pub(super) fn load(db: &Connection, project: Option<&str>, agent: &str) -> Res<Policy> {
    if let Some(project) = project {
        let row = db.query_row(
            "SELECT version,actions,skills FROM team_project_agents WHERE project=?1 AND agent=?2",
            params![project,agent],
            |r| Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)),
        ).optional().map_err(sql)?;
        if let Some((version, actions, skills)) = row {
            return Ok(Policy {
                version,
                actions: serde_json::from_str(&actions).map_err(|_| INTERNAL)?,
                skills: serde_json::from_str(&skills).map_err(|_| INTERNAL)?,
            });
        }
    }
    Ok(Policy {
        version: 0,
        actions: ACTIONS.into_iter().map(str::to_owned).collect(),
        skills: vec![],
    })
}

fn manage(db: &Connection, a: &Actor, project: &str) -> Res<bool> {
    match project_role(db, a, project)?.as_str() {
        "owner" | "admin" => Ok(true),
        "developer" => Ok(false),
        _ => Err(DENIED),
    }
}

async fn index(State(team): State<Arc<Team>>, a: Actor, Path(project): Path<String>) -> Reply {
    team.read(&a, |db| {
        let can_manage = manage(db, &a, &project)?;
        let mut stmt = db
            .prepare(
                "SELECT id,name,scope,published,body->>'engine' FROM team_agents
             WHERE (space=?1 OR builtin) AND enabled AND NOT archived
             AND (scope='space' OR (scope='project' AND project=?2))
             ORDER BY builtin DESC,name,id",
            )
            .map_err(sql)?;
        let rows = stmt
            .query_map(params![a.space, project], |row| {
                Ok(json!({
                    "id":row.get::<_,String>(0)?, "name":row.get::<_,String>(1)?,
                    "scope":row.get::<_,String>(2)?, "version":row.get::<_,i64>(3)?,"engine":row.get::<_,String>(4)?
                }))
            })
            .map_err(sql)?;
        let mut agents = Vec::new();
        for row in rows {
            let entry = row.map_err(sql)?;
            let policy = load(db, Some(&project), entry["id"].as_str().ok_or(INTERNAL)?)?;
            agents.push(policy.describe(&entry));
        }
        Ok(Json(json!({"can_manage":can_manage,"agents":agents})))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    agent_id: String,
    version: i64,
    actions: Vec<String>,
    skills: Vec<Value>,
}

async fn update(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(project): Path<String>,
    Json(input): Json<Update>,
) -> Reply {
    team.tx(&a, |db| {
        if !manage(db, &a, &project)? {
            return Err(DENIED);
        }
        require_recent(db, &a)?;
        let key = &input.agent_id;
        let entry = published(db, &a, key, "agent", None)?;
        if entry["scope"] != "space"
            && !(entry["scope"] == "project" && entry["project_id"] == project)
        {
            return Err(HIDDEN);
        }
        let current = load(db, Some(&project), key)?;
        if current.version != input.version {
            return Err(STALE);
        }
        if input.actions.len() > ACTIONS.len()
            || input
                .actions
                .iter()
                .any(|action| !ACTIONS.contains(&action.as_str()))
            || input.actions.iter().collect::<HashSet<_>>().len() != input.actions.len()
            || (input.actions.is_empty() && !input.skills.is_empty())
        {
            return Err(BAD);
        }
        if entry["engine"] != "codex"
            && input
                .actions
                .iter()
                .any(|v| matches!(v.as_str(), "read" | "write"))
        {
            return Err(DENIED);
        }
        let global = entry["skills"].as_array().ok_or(INTERNAL)?;
        check_combined(global, &input.skills)?;
        for pin in &input.skills {
            let skill = catalog::pinned_skill(db, &a, pin)?;
            if skill["scope"] != "project" || skill["project_id"] != project {
                return Err(DENIED);
            }
            import::check_engine(&skill, &entry)?;
        }
        let policy = Policy {
            version: current.version.checked_add(1).ok_or(STALE)?,
            actions: input.actions,
            skills: input.skills,
        };
        db.execute(
            "INSERT INTO team_project_agents(project,agent,version,actions,skills)
             VALUES(?1,?2,?3,?4,?5) ON CONFLICT(project,agent) DO UPDATE SET
             version=excluded.version,actions=excluded.actions,skills=excluded.skills",
            params![
                project,
                key,
                policy.version,
                json!(policy.actions).to_string(),
                json!(policy.skills).to_string()
            ],
        )
        .map_err(sql)?;
        invalidate(db, &project, key)?;
        audit(
            db,
            &a,
            "project.agent",
            &format!("{project}/{key}/{}", policy.version),
        )?;
        Ok(Json(policy.describe(&entry)))
    })
}

pub(super) fn check_combined(global: &[Value], local: &[Value]) -> Res<()> {
    if global.len() + local.len() > 16 {
        return Err(STALE);
    }
    let mut seen = HashSet::new();
    for pin in global.iter().chain(local) {
        if !seen.insert(pin["id"].as_str().ok_or(BAD)?) {
            return Err(STALE);
        }
    }
    Ok(())
}

// Invalidate previously issued work before committing a new policy. A rapid
// disable/enable sequence cannot restore a stale approval or a held response.
fn invalidate(db: &Connection, project: &str, agent: &str) -> Res<()> {
    let mut stmt = db
        .prepare(
            "SELECT c.id,m.active AND NOT c.closed FROM im_rooms c JOIN im_members m ON m.room=c.id
         WHERE c.project=?1 AND m.kind='agent' AND m.member=?2",
        )
        .map_err(sql)?;
    let rooms = stmt
        .query_map(params![project, agent], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?))
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    for (room, active) in rooms {
        if active {
            im::event(db, &room, "member", None)?;
        }
        interrupt_agent(db, &room, agent)?;
        tasks::invalidate_agent(db, &room, agent)?;
    }
    Ok(())
}

pub(super) fn interrupt_agent(db: &Connection, room: &str, agent: &str) -> Res<()> {
    let changed = db.execute(
        "UPDATE im_discussions SET status=CASE WHEN status='running' THEN 'stopping' ELSE 'cancelled' END,
         generation=generation+1,reason='CONFIGURATION_CHANGED',preview=NULL
         WHERE room=?1 AND status IN('queued','running') AND
         (EXISTS(SELECT 1 FROM json_each(plan) WHERE value->>'agent'=?2)
          OR (mode='host' AND status='running' AND calls=1))",
        params![room,agent],
    ).map_err(sql)?;
    if changed > 0 {
        im::event(db, room, "discussion", None)?;
    }
    Ok(())
}
