use super::*;

mod worker;

pub(super) fn start(team: Arc<Team>) {
    worker::start(team)
}

pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .route("/api/v2/discussions", post(create))
        .route("/api/v2/discussions/{id}", get(detail))
        .route("/api/v2/discussions/{id}/stop", post(stop))
        .route("/api/v2/conversations/{room}/discussions", get(index))
}

#[derive(Deserialize, Serialize, Clone)]
struct Step {
    agent: String,
    version: i64,
    role: String,
    mode: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Request {
    conversation_id: String,
    trigger_id: String,
    mode: String,
    host_id: Option<String>,
    budget: Option<i64>,
    max_calls: Option<i64>,
    timeout: Option<i64>,
    #[serde(default)]
    skills: Vec<String>,
}

fn selected_model(entry: &Value) -> String {
    entry["model"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(model_policy::default_model)
}

// Do not expose a candidate or its profile to a host if it could never
// participate. Database errors must abort selection, not become NO_MATCH.
fn candidate_model(db: &Connection, a: &Actor, room: &str, entry: &Value) -> Res<bool> {
    let model = selected_model(entry);
    if !model_policy::models().contains(&model) {
        return Ok(false);
    }
    match model_policy::check_discussion(db, a, room, &model) {
        Ok(()) => Ok(true),
        Err(DENIED) => Ok(false),
        Err(code) => Err(code),
    }
}

fn step(db: &Connection, a: &Actor, r: &str, agent: &str, role: &str, mode: &str) -> Res<Step> {
    let current = snapshot(db, a, r, agent)?;
    model_policy::check_discussion(db, a, r, &selected_model(&current))?;
    let room = im::access(db, a, r)?;
    if !assignments::load(db, room.project.as_deref(), agent)?.permits(mode) {
        return Err(DENIED);
    }
    Ok(Step {
        agent: agent.into(),
        version: current["version"].as_i64().ok_or(INTERNAL)?,
        role: role.into(),
        mode: mode.into(),
    })
}

fn participants(db: &Connection, a: &Actor, r: &str) -> Res<Vec<String>> {
    let mut stmt=db.prepare("SELECT member FROM im_members WHERE room=?1 AND kind='agent' AND active ORDER BY rowid").map_err(sql)?;
    let ids = stmt
        .query_map([r], |row| row.get::<_, String>(0))
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    let mut visible = Vec::new();
    for agent in ids {
        match snapshot(db, a, r, &agent) {
            Ok(_) => visible.push(agent),
            Err(HIDDEN | DENIED) => continue,
            Err(code) => return Err(code),
        }
    }
    Ok(visible)
}

fn choose(db: &Connection, a: &Actor, r: &str, topic: &str, text: &str) -> Res<Vec<Step>> {
    let mut choices = Vec::new();
    for agent in participants(db, a, r)? {
        let entry = published(db, a, &agent, "agent", None)?;
        if entry["proactive"] != true || !candidate_model(db, a, r, &entry)? {
            continue;
        }
        if db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM im_messages WHERE room=?1 AND topic=?2 AND author=?3
            AND author_kind='agent' AND created>unixepoch()-30)",
                params![r, topic, agent],
                |row| row.get::<_, bool>(0),
            )
            .map_err(sql)?
        {
            continue;
        }
        let prepared = match context::prepare(
            db,
            a,
            r,
            &entry,
            text,
            &[],
            context::Purpose::Discussion("active"),
        ) {
            Ok(value) => value,
            Err(code) if code.is_server_error() => return Err(code),
            Err(_) => continue,
        };
        let terms = [&entry["name"], &entry["persona"], &entry["rules"]];
        let relevant = terms
            .into_iter()
            .filter_map(|v| v.as_str())
            .filter(|term| context::relevant(term, text))
            .count()
            + prepared
                .skills
                .iter()
                .filter(|skill| {
                    skill["name"]
                        .as_str()
                        .is_some_and(|name| context::relevant(name, text))
                })
                .count();
        if relevant > 0 {
            choices.push((std::cmp::Reverse(relevant), agent))
        }
    }
    choices.sort();
    choices
        .iter()
        .take(3)
        .map(|(_, agent)| step(db, a, r, agent, "speak", "active"))
        .collect()
}

fn schedule(db: &Connection, a: &Actor, p: &Request, mentions: Option<&[String]>) -> Res<String> {
    let r = &p.conversation_id;
    let acc = im::access(db, a, r)?;
    let trigger = im::message(db, a, r, &p.trigger_id)?;
    if trigger["author_kind"] != "user"
        || trigger["author_id"] != a.user
        || trigger["withdrawn"] == true
    {
        return Err(DENIED);
    }
    model_policy::check_discussion(db, a, r, "")?;
    if !(p.mode == "mention" || p.mode == acc.mode) {
        return Err(DENIED);
    }
    let budget = p.budget.unwrap_or(12000);
    let calls = p.max_calls.unwrap_or(6);
    let timeout = p.timeout.unwrap_or(120);
    let skills = json!(p.skills).to_string();
    // The trigger is the idempotency key for this whole discussion, not
    // permission to silently reuse different limits or a different host.
    if let Some(existing) = db
        .query_row(
            "SELECT id,mode=?2 AND budget=?3 AND max_calls=?4 AND deadline-created=?5
                AND skills=?6 AND (?7 IS NULL OR (mode='host' AND host IS ?7))
            FROM im_discussions WHERE trigger_id=?1",
            params![
                p.trigger_id,
                p.mode,
                budget,
                calls,
                timeout,
                skills,
                p.host_id
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
        )
        .optional()
        .map_err(sql)?
    {
        return if existing.1 {
            Ok(existing.0)
        } else {
            Err(STALE)
        };
    }
    let topic = trigger["topic"].as_str().ok_or(INTERNAL)?;
    let active:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM im_discussions WHERE room=?1 AND topic=?2 AND status IN('running','queued','stopping'))",
        params![r,topic],|row|row.get(0)).map_err(sql)?;
    if active {
        return Err(STALE);
    }
    if !(1..=12000).contains(&budget)
        || !(1..=6).contains(&calls)
        || !(1..=120).contains(&timeout)
        || p.skills.len() > 16
        || (p.host_id.is_some() && p.mode != "host")
    {
        return Err(BAD);
    }
    let plan = match p.mode.as_str() {
        "mention" => {
            let mut targets = mentions.map(|m| m.to_vec()).unwrap_or_default();
            if mentions.is_none() {
                let allowed = participants(db, a, r)?;
                targets = trigger["mentions"]
                    .as_array()
                    .ok_or(INTERNAL)?
                    .iter()
                    .filter_map(|v| v.as_str())
                    .filter(|v| allowed.iter().any(|s| s == v))
                    .map(str::to_owned)
                    .collect();
            }
            if targets.is_empty() || targets.len() > 3 {
                return Err(BAD);
            }
            targets
                .iter()
                .map(|agent| step(db, a, r, agent, "speak", "mention"))
                .collect::<Res<Vec<_>>>()?
        }
        "host" => {
            let host = acc.host.as_deref().ok_or(BAD)?;
            if p.host_id.as_deref().is_some_and(|id| id != host) {
                return Err(DENIED);
            }
            vec![step(db, a, r, host, "invite", "host")?]
        }
        "active" => choose(db, a, r, topic, trigger["text"].as_str().ok_or(INTERNAL)?)?,
        _ => return Err(BAD),
    };
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM im_discussions WHERE initiator=?1 AND created>unixepoch()-60",
            [&a.user],
            |row| row.get(0),
        )
        .map_err(sql)?;
    if count >= 30 {
        return Err(BUSY);
    }
    let did = id();
    let (status, reason) = if plan.is_empty() {
        ("completed", Some("NO_MATCH"))
    } else {
        ("queued", None)
    };
    db.execute("INSERT INTO im_discussions(id,room,topic,trigger_id,initiator,session,room_version,mode,host,status,reason,
        budget,max_calls,deadline,plan,skills) VALUES(?1,?2,?3,?4,?5,nullif(?6,''),?7,?8,?9,?10,?11,?12,?13,unixepoch()+?14,?15,?16)",
        params![did,r,topic,p.trigger_id,a.user,a.session,acc.version,p.mode,acc.host,status,reason,
            budget,calls,timeout,json!(plan).to_string(),skills]).map_err(sql)?;
    im::event(db, r, "discussion", None)?;
    audit(db, a, "discussion.start", &did)?;
    Ok(did)
}

fn can_contribute(db: &Connection, a: &Actor, room: &str, acc: &im::Access) -> Res<bool> {
    if a.session.is_empty() || a.role == "guest" || (acc.project.is_some() && !acc.internal) {
        return Ok(false);
    }
    match model_policy::check_discussion(db, a, room, "") {
        Ok(()) => Ok(true),
        Err(DENIED) => Ok(false),
        Err(code) => Err(code),
    }
}

// Supplements are ordinary public messages plus an explicit request to use
// their text in the next step. They cannot modify a turn already in flight.
pub(in crate::hub::team) fn supplement(
    db: &Connection,
    a: &Actor,
    room: &str,
    message: &str,
    did: &str,
    generation: i64,
) -> Res<()> {
    let acc = im::access(db, a, room)?;
    if !can_contribute(db, a, room, &acc)? {
        return Err(DENIED);
    }
    let changed = db
        .execute(
            "INSERT INTO im_discussion_inputs(message,discussion,generation,session)
        SELECT m.id,d.id,d.generation,?1 FROM im_accepting_inputs d
        JOIN im_messages m ON m.room=d.room AND m.topic=d.topic AND m.id=?2
        WHERE d.trigger_seq>=?3 AND d.id=?4 AND d.generation=?5 AND d.room=?6",
            params![a.session, message, acc.visible_from, did, generation, room],
        )
        .map_err(sql)?;
    if changed != 1 {
        return Err(STALE);
    }
    audit(db, a, "discussion.supplement", message)
}

pub(super) fn mentioned(
    db: &Connection,
    a: &Actor,
    r: &str,
    mid: &str,
    agents: &[String],
    skills: &[String],
    limits: &Limits,
) -> Res<()> {
    let p = Request {
        conversation_id: r.into(),
        trigger_id: mid.into(),
        mode: "mention".into(),
        skills: skills.to_vec(),
        budget: limits.budget,
        max_calls: limits.max_calls,
        timeout: limits.timeout,
        ..Default::default()
    };
    schedule(db, a, &p, Some(agents)).map(|_| ())
}

fn show(db: &Connection, a: &Actor, did: &str) -> Res<Value> {
    let (r, trigger): (String, String) = db
        .query_row(
            "SELECT room,trigger_id FROM im_discussions WHERE id=?1",
            [did],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sql)?
        .ok_or(HIDDEN)?;
    let acc = im::access(db, a, &r)?;
    im::message(db, a, &r, &trigger)?;
    let mut result=db.query_row("SELECT topic,mode,status,reason,generation,calls,tokens,budget,deadline,
        CASE WHEN room_version=?2 AND status='running' THEN preview END,initiator,max_calls,
        ?3 AND EXISTS(SELECT 1 FROM im_accepting_inputs WHERE id=?1)
        FROM im_discussions WHERE id=?1",params![did,acc.version,can_contribute(db,a,&r,&acc)?],|row|Ok(json!({
            "id":did,"conversation_id":r,"trigger_id":trigger,"topic":row.get::<_,String>(0)?,
            "mode":row.get::<_,String>(1)?,"status":row.get::<_,String>(2)?,"reason":row.get::<_,Option<String>>(3)?,
            "generation":row.get::<_,i64>(4)?,"calls":row.get::<_,i64>(5)?,"tokens":row.get::<_,i64>(6)?,
            "budget":row.get::<_,i64>(7)?,"deadline":row.get::<_,i64>(8)?,"preview":row.get::<_,Option<String>>(9)?,
            "initiator":row.get::<_,String>(10)?,"max_calls":row.get::<_,i64>(11)?,
            "can_interject":row.get::<_,bool>(12)?
        }))).map_err(sql)?;
    // A downgrade can take effect independently of a conversation version
    // change. Never expose a prior internal turn or in-flight preview by ID.
    if a.role == "guest" || (acc.project.is_some() && !acc.internal) {
        result["preview"] = Value::Null;
        result["turns"] = json!([]);
        return Ok(result);
    }
    let mut stmt=db.prepare("SELECT agent,version,role,status,skills,used,reserved,model FROM im_turns WHERE discussion=?1 ORDER BY step").map_err(sql)?;
    let turns=stmt.query_map([did],|row|Ok(json!({"agent_id":row.get::<_,String>(0)?,"version":row.get::<_,i64>(1)?,
        "role":row.get::<_,String>(2)?,"status":row.get::<_,String>(3)?,
        "skills":serde_json::from_str::<Value>(&row.get::<_,String>(4)?).unwrap_or_default(),
        "used":row.get::<_,Option<i64>>(5)?,"reserved":row.get::<_,i64>(6)?,"model":row.get::<_,String>(7)?})))
        .map_err(sql)?.collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?;
    result["turns"] = json!(turns);
    Ok(result)
}

async fn create(State(team): State<Arc<Team>>, a: Actor, Json(p): Json<Request>) -> Reply {
    team.tx(&a, |db| {
        let did = schedule(db, &a, &p, None)?;
        show(db, &a, &did).map(Json)
    })
}

async fn detail(State(team): State<Arc<Team>>, a: Actor, Path(did): Path<String>) -> Reply {
    team.read(&a, |db| show(db, &a, &did).map(Json))
}

async fn index(State(team): State<Arc<Team>>, a: Actor, Path(r): Path<String>) -> Reply {
    team.read(&a, |db| {
        let acc = im::access(db, &a, &r)?;
        let mut stmt = db
            .prepare(
                "SELECT d.id FROM im_discussions d JOIN im_messages m ON m.id=d.trigger_id
            WHERE d.room=?1 AND m.seq>=?2 ORDER BY d.rowid DESC LIMIT 40",
            )
            .map_err(sql)?;
        let rows = stmt
            .query_map(params![r, acc.visible_from], |row| row.get::<_, String>(0))
            .map_err(sql)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(sql)?;
        let discussions = rows
            .iter()
            .map(|did| show(db, &a, did))
            .collect::<Res<Vec<_>>>()?;
        Ok(Json(json!({"discussions":discussions})))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stop {
    generation: i64,
}

async fn stop(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(did): Path<String>,
    Json(p): Json<Stop>,
) -> Reply {
    team.tx(&a,|db|{
        let original=show(db,&a,&did)?;
        if original["generation"]!=p.generation{return Err(STALE)}
        let r=original["conversation_id"].as_str().ok_or(INTERNAL)?;
        if original["initiator"]!=a.user && !im::access(db,&a,r)?.owner{return Err(DENIED)}
        if db.execute("UPDATE im_discussions SET status=CASE WHEN status='running' THEN 'stopping' ELSE 'cancelled' END,
            reason='STOPPED',generation=generation+1,preview=NULL WHERE id=?1 AND status IN('queued','running')",
            [&did]).map_err(sql)?==1{
            im::event(db,r,"discussion",None)?;
            audit(db,&a,"discussion.stop",&did)?;
        }
        show(db,&a,&did).map(Json)
    })
}
