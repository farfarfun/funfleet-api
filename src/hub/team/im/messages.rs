use super::*;

pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .route(
            "/api/v2/conversations/{room}/messages",
            get(history).post(send),
        )
        .route(
            "/api/v2/conversations/{room}/messages/{message}",
            get(one).patch(edit).delete(withdraw),
        )
        .route("/api/v2/conversations/{room}/events", get(events))
        .route("/api/v2/conversations/{room}/export", post(export))
        .route(
            "/api/v2/conversations/{room}/receipt",
            axum::routing::put(receipt),
        )
}

#[derive(Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
struct Message {
    client_msg_id: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    mentions: Vec<String>,
    reply_to: Option<String>,
    #[serde(default)]
    topic: String,
    #[serde(default)]
    attachments: Vec<String>,
    #[serde(default)]
    skills: Vec<String>,
    generation: Option<i64>,
    // A delivery precondition, not part of the message's idempotency hash.
    #[serde(skip_serializing)]
    room_version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limits: Option<agents::Limits>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discussion_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discussion_generation: Option<i64>,
}

fn read(
    db: &Connection,
    r: &str,
    mid: &str,
    start: i64,
    internal: bool,
    viewer: Option<&Actor>,
) -> Res<Option<Value>> {
    // The human text can remain visible after a downgrade. Apply the room's
    // Agent visibility rules to each mention independently of its message.
    db.query_row("SELECT m.seq,m.kind,m.author,m.author_kind,m.author_name,m.text,m.topic,
        (SELECT p.id FROM im_messages p WHERE p.id=m.reply_to AND p.room=m.room
            AND p.seq>=?3 AND (?4 OR p.id NOT IN im_restricted)),
        CASE WHEN m.mentions='[]' THEN m.mentions ELSE (
            SELECT json_group_array(j.value ORDER BY j.key) FROM json_each(m.mentions) j
            JOIN im_members t ON t.room=m.room AND t.member=j.value
            LEFT JOIN team_assets g ON t.kind='agent' AND g.id=t.member
            WHERE t.kind='user' OR ((g.builtin OR g.scope='space') AND ?5)
                OR EXISTS(SELECT 1 FROM team_guest_agents v WHERE v.room=m.room AND v.id=t.member)
                OR (g.scope='personal' AND c.kind='direct' AND g.owner=?6)
                OR (g.scope='project' AND ?4 AND g.project=c.project)
        ) END,m.version,m.withdrawn,m.created,m.task,
        (SELECT json_group_array(CASE WHEN EXISTS(
                SELECT 1 FROM login_sessions WHERE session=?7 AND space IS NOT NULL
            ) THEN json_object('private',json('true'))
            ELSE json_object('id',f.id,'mime',f.mime,'name',f.name,'size',length(f.data)) END)
            FROM im_attachments f WHERE f.message=m.id),
        (SELECT t.state FROM team_tasks t WHERE t.id=m.task),i.discussion,i.generation
        FROM im_messages m JOIN im_rooms c ON c.id=m.room
        LEFT JOIN im_discussion_inputs i ON i.message=m.id
        WHERE m.room=?1 AND m.id=?2 AND m.seq>=?3 AND (?4 OR m.id NOT IN im_restricted)",
        params![r,mid,start,internal,viewer.is_some_and(|a|a.role!="guest"),viewer.map(|a|&a.user),
            viewer.map(|a|&a.session)],|row|Ok(json!({
            "id":mid,"seq":row.get::<_,i64>(0)?,"kind":row.get::<_,String>(1)?,
            "author_id":row.get::<_,String>(2)?,"author_kind":row.get::<_,String>(3)?,
            "author_name":row.get::<_,String>(4)?,"text":row.get::<_,String>(5)?,
            "topic":row.get::<_,String>(6)?,"reply_to":row.get::<_,Option<String>>(7)?,
            "mentions":serde_json::from_str::<Value>(&row.get::<_,String>(8)?).unwrap_or_default(),
            "version":row.get::<_,i64>(9)?,"withdrawn":row.get::<_,bool>(10)?,
            "created":row.get::<_,i64>(11)?,"task_id":row.get::<_,Option<String>>(12)?,
            "task_state":row.get::<_,Option<String>>(14)?,
            "discussion_id":row.get::<_,Option<String>>(15)?,
            "discussion_generation":row.get::<_,Option<i64>>(16)?,
            "attachments":serde_json::from_str::<Value>(&row.get::<_,String>(13)?).unwrap_or_default()
        }))).optional().map_err(sql)
}

pub(in crate::hub::team) fn message(db: &Connection, a: &Actor, r: &str, mid: &str) -> Res<Value> {
    let acc = access(db, a, r)?;
    read(db, r, mid, acc.visible_from, acc.internal, Some(a))?.ok_or(HIDDEN)
}

pub(in crate::hub::team) fn project_sources(
    db: &Connection,
    a: &Actor,
    r: &str,
    project: &str,
    ids: &[String],
) -> Res<Vec<Value>> {
    let acc = access(db, a, r)?;
    if !acc.internal || acc.project.as_deref() != Some(project) {
        return Err(DENIED);
    }
    if ids.is_empty() || ids.len() > 32 || ids.iter().collect::<HashSet<_>>().len() != ids.len() {
        return Err(BAD);
    }
    ids.iter()
        .map(|mid| {
            let m = read(db, r, mid, acc.visible_from, true, Some(a))?.ok_or(HIDDEN)?;
            if m["withdrawn"] == true || m["kind"] == "task" {
                return Err(STALE);
            }
            Ok(m)
        })
        .collect()
}

struct Sender<'a> {
    id: &'a str,
    kind: &'a str,
    name: &'a str,
    generation: i64,
    origin: &'a str,
}

fn body_ok(text: &str, empty: bool) -> bool {
    (empty || !text.trim().is_empty()) && text.len() <= 16_384 && !text.contains('\0')
}

// Returns the stable message id and whether this transaction inserted it.
// A retry never runs the model scheduler or the outbox hook twice.
fn insert(
    db: &Connection,
    r: &str,
    sender: Sender<'_>,
    m: &Message,
    kind: &str,
    task: Option<&str>,
) -> Res<(String, bool)> {
    if !body_ok(&m.text, !m.attachments.is_empty())
        || !label(&m.client_msg_id, 256)
        || (!m.topic.is_empty() && !label(&m.topic, 160))
        || m.mentions.len() > 16
        || m.skills.len() > 16
        || m.attachments.len() > 4
    {
        return Err(BAD);
    }
    let bytes = serde_json::to_vec(&(sender.origin, kind, task, m)).map_err(|_| INTERNAL)?;
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    if let Some((existing, generation, hash)) = db
        .query_row(
            "SELECT id,generation,fingerprint FROM im_messages
        WHERE room=?1 AND author_kind=?2 AND author=?3 AND client_key=?4",
            params![r, sender.kind, sender.id, m.client_msg_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(sql)?
    {
        if hash != digest.as_ref() || generation != sender.generation {
            return Err(STALE);
        }
        return Ok((existing, false));
    }
    if db
        .query_row(
            "SELECT count(*)>=120 FROM im_messages WHERE author=?1 AND created>unixepoch()-60",
            [sender.id],
            |row| row.get::<_, bool>(0),
        )
        .map_err(sql)?
    {
        return Err(BUSY);
    }
    let mid = id();
    let seq = event(db, r, "message", Some(&mid))?;
    db.execute(
        "INSERT INTO im_messages(id,room,seq,kind,author,author_kind,author_name,generation,origin,
        client_key,fingerprint,text,topic,reply_to,mentions,task)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
        params![
            mid,
            r,
            seq,
            kind,
            sender.id,
            sender.kind,
            sender.name,
            sender.generation,
            sender.origin,
            m.client_msg_id,
            digest.as_ref(),
            m.text,
            m.topic,
            m.reply_to,
            json!(m.mentions).to_string(),
            task
        ],
    )
    .map_err(sql)?;
    Ok((mid, true))
}

fn enqueue(db: &Connection, r: &str, mid: &str) -> Res<()> {
    let seq = db
        .query_row("SELECT seq FROM im_messages WHERE id=?1", [mid], |row| {
            row.get(0)
        })
        .map_err(sql)?;
    channels::enqueue(db, r, seq)
}

fn post_human(db: &Connection, a: &Actor, r: &str, origin: &str, mut m: Message) -> Res<Value> {
    let acc = access(db, a, r)?;
    if m.generation.is_some_and(|v| v != acc.generation) {
        return Err(STALE);
    }
    let name: String = db
        .query_row("SELECT name FROM users WHERE id=?1", [&a.user], |row| {
            row.get(0)
        })
        .map_err(sql)?;
    let mut seen = HashSet::new();
    m.mentions.retain(|target| seen.insert(target.clone()));
    let sender = Sender {
        id: &a.user,
        kind: "user",
        name: &name,
        generation: acc.generation,
        origin,
    };
    // Validate the mutable references only for newly inserted messages.
    // A failed validation rolls back the sequence number as well.
    if let Some(parent) = &m.reply_to {
        let referenced =
            read(db, r, parent, acc.visible_from, acc.internal, Some(a))?.ok_or(HIDDEN)?;
        if referenced["kind"] == "task" {
            return Err(HIDDEN);
        }
    }
    let (mid, new) = insert(db, r, sender, &m, "text", None)?;
    if new {
        // An acknowledged send can be retried after a join. A new send
        // from the old audience must roll back before binding or enqueueing.
        if m.room_version.is_some_and(|v| v != acc.version) {
            return Err(STALE);
        }
        if m.discussion_id.is_some() || m.discussion_generation.is_some() {
            if m.text.len() > 2048
                || !m.mentions.is_empty()
                || !m.attachments.is_empty()
                || !m.skills.is_empty()
                || m.limits.is_some()
                || m.reply_to.is_some()
            {
                return Err(BAD);
            }
            agents::supplement(
                db,
                a,
                r,
                &mid,
                m.discussion_id.as_deref().ok_or(BAD)?,
                m.discussion_generation.ok_or(BAD)?,
            )?;
        }
        if let Some(parent) = &m.reply_to {
            if db
                .query_row(
                    "SELECT withdrawn FROM im_messages WHERE id=?1",
                    [parent],
                    |row| row.get::<_, bool>(0),
                )
                .map_err(sql)?
            {
                return Err(STALE);
            }
        }
        let mut agents = Vec::new();
        for target in &m.mentions {
            let kind: String = db
                .query_row(
                    "SELECT kind FROM im_members WHERE room=?1 AND member=?2 AND active",
                    params![r, target],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?
                .ok_or(HIDDEN)?;
            if kind == "agent" {
                agents.push(target.clone())
            }
        }
        attachments::bind(db, r, a, acc.generation, &mid, &m.attachments)?;
        enqueue(db, r, &mid)?;
        if !agents.is_empty() {
            agents::mentioned(
                db,
                a,
                r,
                &mid,
                &agents,
                &m.skills,
                &m.limits.unwrap_or_default(),
            )?;
        } else if !m.skills.is_empty() || m.limits.is_some() {
            return Err(BAD);
        }
    }
    message(db, a, r, &mid)
}

pub(in crate::hub::team) struct Route<'a> {
    pub(in crate::hub::team) generation: i64,
    pub(in crate::hub::team) origin: &'a str,
    pub(in crate::hub::team) reply_to: Option<&'a str>,
    pub(in crate::hub::team) topic: &'a str,
    pub(in crate::hub::team) mentions: Vec<String>,
}

pub(in crate::hub::team) fn incoming(
    db: &Connection,
    a: &Actor,
    r: &str,
    key: &str,
    text: &str,
    route: Route<'_>,
) -> Res<Value> {
    post_human(
        db,
        a,
        r,
        route.origin,
        Message {
            client_msg_id: key.into(),
            text: text.into(),
            generation: Some(route.generation),
            topic: route.topic.into(),
            mentions: route.mentions,
            reply_to: route.reply_to.map(str::to_owned),
            ..Message::default()
        },
    )
}

pub(in crate::hub::team) fn publish(
    db: &Connection,
    a: &Actor,
    r: &str,
    key: &str,
    text: &str,
    task: Option<&str>,
) -> Res<Value> {
    let acc = access(db, a, r)?;
    if task.is_some() && !acc.internal {
        return Err(DENIED);
    }
    let name: String = db
        .query_row("SELECT name FROM users WHERE id=?1", [&a.user], |row| {
            row.get(0)
        })
        .map_err(sql)?;
    let sender = Sender {
        id: &a.user,
        kind: "system",
        name: &name,
        generation: acc.generation,
        origin: "task",
    };
    let m = Message {
        client_msg_id: key.into(),
        text: text.into(),
        ..Message::default()
    };
    let (mid, new) = insert(
        db,
        r,
        sender,
        &m,
        if task.is_some() { "task" } else { "summary" },
        task,
    )?;
    // Internal task cards never leave the Hub.
    if new && task.is_none() {
        enqueue(db, r, &mid)?
    }
    message(db, a, r, &mid)
}

pub(super) fn reply(
    db: &Connection,
    r: &str,
    agent: &str,
    key: &str,
    text: &str,
    topic: &str,
    trigger: &str,
    internal: bool,
) -> Res<Value> {
    let (name,generation):(String,i64)=db.query_row("SELECT g.name,m.generation FROM im_members m JOIN team_agents g
        ON m.member=g.id AND g.enabled AND NOT g.archived WHERE m.active AND m.kind='agent' AND m.room=?1 AND g.id=?2",
        params![r,agent],|row|Ok((row.get(0)?,row.get(1)?))).optional().map_err(sql)?.ok_or(HIDDEN)?;
    let sender = Sender {
        id: agent,
        kind: "agent",
        name: &name,
        generation,
        origin: "discussion",
    };
    let m = Message {
        client_msg_id: key.into(),
        text: text.into(),
        topic: topic.into(),
        reply_to: Some(trigger.into()),
        ..Message::default()
    };
    let (mid, new) = insert(db, r, sender, &m, "text", None)?;
    if new && internal {
        db.execute("INSERT INTO im_private_replies(id) VALUES(?1)", [&mid])
            .map_err(sql)?;
    } else if new {
        enqueue(db, r, &mid)?
    }
    read(db, r, &mid, 1, internal, None)?.ok_or(INTERNAL)
}

async fn send(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Json(m): Json<Message>,
) -> Reply {
    team.authorized_tx(&a, Some(&a.space), |db| {
        // The message endpoint is shared with Web. Restrict the fields too,
        // including references to files the same user uploaded on Web.
        if (!m.attachments.is_empty()
            || !m.skills.is_empty()
            || m.limits.is_some()
            || m.discussion_id.is_some()
            || m.discussion_generation.is_some())
            && !channels::browser_session(db, &a)?
        {
            return Err(DENIED);
        }
        post_human(db, &a, &r, "web", m).map(Json)
    })
}
async fn one(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path((r, mid)): Path<(String, String)>,
) -> Reply {
    team.read(&a, |db| message(db, &a, &r, &mid).map(Json))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    version: i64,
    text: String,
}

fn modify(
    db: &Connection,
    a: &Actor,
    r: &str,
    mid: &str,
    version: i64,
    text: Option<&str>,
) -> Res<Value> {
    let acc = access(db, a, r)?;
    let original = message(db, a, r, mid)?;
    // Task transitions own the card text and version, even for room owners.
    if !original["task_id"].is_null() {
        return Err(DENIED);
    }
    let own = original["author_kind"] == "user" && original["author_id"] == a.user;
    if !own && !(acc.owner && text.is_none() && channels::browser_session(db, a)?) {
        return Err(DENIED);
    }
    if original["version"] != version || original["withdrawn"] == true {
        return Err(STALE);
    }
    if text.is_some_and(|s| !body_ok(s, false)) {
        return Err(BAD);
    }
    db.execute("UPDATE im_messages SET text=?2,version=version+1,withdrawn=?3,
        mentions=CASE WHEN ?3 THEN '[]' ELSE mentions END,reply_to=CASE WHEN ?3 THEN NULL ELSE reply_to END WHERE id=?1",
        params![mid,text.unwrap_or(""),text.is_none()]).map_err(sql)?;
    let kind = if text.is_none() {
        db.execute("DELETE FROM im_attachments WHERE message=?1", [mid])
            .map_err(sql)?;
        "withdraw"
    } else {
        "edit"
    };
    agents::invalidate_source(db, a, mid)?;
    event(db, r, kind, Some(mid))?;
    enqueue(db, r, mid)?;
    audit(db, a, kind, mid)?;
    message(db, a, r, mid)
}

async fn edit(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path((r, mid)): Path<(String, String)>,
    Json(input): Json<Edit>,
) -> Reply {
    team.tx(&a, |db| {
        modify(db, &a, &r, &mid, input.version, Some(&input.text)).map(Json)
    })
}
async fn withdraw(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path((r, mid)): Path<(String, String)>,
    Query(q): Query<Version>,
) -> Reply {
    team.tx(&a, |db| modify(db, &a, &r, &mid, q.version, None).map(Json))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    q: Option<String>,
    before: Option<i64>,
    limit: Option<i64>,
    topic: Option<String>,
}

fn limit(n: Option<i64>) -> Res<i64> {
    let size = n.unwrap_or(50);
    if !(1..=100).contains(&size) {
        return Err(BAD);
    }
    Ok(size)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    id: String,
    version: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    generation: i64,
    messages: Vec<Selection>,
}

async fn export(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Json(request): Json<Export>,
) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        let acc = access(db, &a, &r)?;
        if a.role == "guest" || (acc.project.is_some() && !acc.internal) {
            return Err(DENIED);
        }
        if acc.generation != request.generation {
            return Err(STALE);
        }
        if !(1..=32).contains(&request.messages.len()) {
            return Err(BAD);
        }
        let mut seen = HashSet::new();
        let mut messages = Vec::with_capacity(request.messages.len());
        for selected in &request.messages {
            if !seen.insert(&selected.id) {
                return Err(BAD);
            }
            let m = read(
                db,
                &r,
                &selected.id,
                acc.visible_from,
                acc.internal,
                Some(&a),
            )?
            .ok_or(HIDDEN)?;
            if m["withdrawn"] == true || m["version"] != selected.version {
                return Err(STALE);
            }
            if m["kind"] == "task" || m["text"].as_str().is_none_or(|s| s.trim().is_empty()) {
                return Err(DENIED);
            }
            // Only the approved text and attribution leave the room. Never follow a reply or file.
            messages.push(json!({
                "id":m["id"], "seq":m["seq"], "version":m["version"], "created":m["created"],
                "author_name":m["author_name"], "author_kind":m["author_kind"], "text":m["text"]
            }));
        }
        messages.sort_by_key(|m| m["seq"].as_i64());
        audit(db, &a, "conversation.export", &r)?;
        Ok(Json(
            json!({"schemaVersion":1,"room":r,"exportedAt":now(),"messages":messages}),
        ))
    })
}

async fn history(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Query(p): Query<History>,
) -> Reply {
    team.read(&a, |db| {
        let acc = access(db, &a, &r)?;
        let n = limit(p.limit)?;
        let q = p.q.as_deref().unwrap_or_default();
        if q.len() > 200 {
            return Err(BAD);
        }
        let mut statement = db
            .prepare(
                "SELECT id FROM im_messages WHERE room=?1 AND seq>=?2 AND seq<?3
            AND (?4 OR id NOT IN im_restricted) AND (?5='' OR NOT withdrawn AND instr(lower(text),lower(?5))>0)
            AND (?6 IS NULL OR topic=?6) ORDER BY seq DESC LIMIT ?7",
            )
            .map_err(sql)?;
        let mut ids = statement
            .query_map(
                params![
                    r,
                    acc.visible_from,
                    p.before.unwrap_or(i64::MAX),
                    acc.internal,
                    q,
                    p.topic,
                    n + 1
                ],
                |row| row.get::<_, String>(0),
            )
            .map_err(sql)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(sql)?;
        let more = ids.len() > n as usize;
        ids.truncate(n as usize);
        let messages = ids
            .into_iter()
            .rev()
            .map(|mid| read(db, &r, &mid, acc.visible_from, acc.internal, Some(&a))?.ok_or(INTERNAL))
            .collect::<Res<Vec<_>>>()?;
        Ok(Json(
            json!({"messages":messages,"more":more,"seq":acc.seq,"generation":acc.generation}),
        ))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    after: Option<i64>,
    limit: Option<i64>,
    generation: Option<i64>,
}

async fn events(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Query(p): Query<Cursor>,
) -> Reply {
    team.read(&a,|db|{
        let acc=access(db,&a,&r)?;
        let n=limit(p.limit)?;
        let after=p.after.unwrap_or(0);
        let reset=after>acc.seq || after<acc.visible_from-1 || acc.seq.saturating_sub(after)>4096 && after!=0 ||
            p.generation.is_some_and(|generation|generation!=acc.generation);
        // Keep a stable snapshot across pages even when the retained cursor
        // window was exceeded. Clients reload the visible tail on reset.
        let start=if reset{(acc.seq-n).max(acc.visible_from-1)}else{after};
        let mut statement=db.prepare("SELECT seq,kind,message FROM im_events WHERE room=?1 AND seq>?2 ORDER BY seq LIMIT ?3").map_err(sql)?;
        let rows=statement.query_map(params![r,start,n],|row|Ok((row.get::<_,i64>(0)?,row.get::<_,String>(1)?,row.get::<_,Option<String>>(2)?))).map_err(sql)?;
        let mut next=start;
        let mut records=Vec::new();
        for row in rows{
            let (seq,kind,mid)=row.map_err(sql)?;
            next=seq;
            let mut evt=json!({"seq":seq,"kind":kind});
            if let Some(mid)=mid{
                let Some(m)=read(db,&r,&mid,acc.visible_from,acc.internal,Some(&a))? else {continue};
                evt["message"]=m;
            }
            records.push(evt);
        }
        Ok(Json(json!({"events":records,"next":next,"more":next<acc.seq,"reset":reset,"generation":acc.generation})))
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    generation: i64,
    seq: i64,
}
async fn receipt(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Json(p): Json<Receipt>,
) -> Reply {
    team.authorized_tx(&a, Some(&a.space), |db| {
        let acc = access(db, &a, &r)?;
        if p.generation != acc.generation {
            return Err(STALE);
        }
        if p.seq < acc.visible_from - 1 || p.seq > acc.seq {
            return Err(BAD);
        }
        let last = acc.last_read.max(p.seq);
        db.execute(
            "UPDATE im_members SET last_read=?3 WHERE room=?1 AND member=?2 AND last_read<?3",
            params![r, a.user, last],
        )
        .map_err(sql)?;
        Ok(Json(
            json!({"last_read_seq":last,"generation":acc.generation}),
        ))
    })
}
