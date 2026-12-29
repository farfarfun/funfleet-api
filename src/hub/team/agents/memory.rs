//! Long-term facts are explicit records, never inferred from chat history.
//! Text matching happens after authorization; revoked sources are not indexed.
use super::*;

pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .route("/api/v2/memories", get(index).post(create))
        .route("/api/v2/memories/{id}", get(detail).patch(update))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    agent_id: String,
    scope: String,
    target_id: Option<String>,
    text: String,
    kind: Option<String>,
    source_id: Option<String>,
    source_version: Option<i64>,
    expires: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    version: i64,
    action: String,
    text: Option<String>,
    expires: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    agent_id: Option<String>,
    scope: Option<String>,
    q: Option<String>,
}

struct Fact {
    key: String,
    agent: String,
    author: String,
    scope: String,
    target: String,
    kind: String,
    status: String,
    source: Option<String>,
    source_version: Option<i64>,
    room: Option<String>,
    seq: Option<i64>,
    version: i64,
}

fn metadata(db: &Connection, a: &Actor, key: &str) -> Res<Fact> {
    db.query_row(
        "SELECT agent,author,scope,target,kind,status,source,source_version,room,seq,version
        FROM team_memories WHERE id=?1 AND space=?2 AND status IN ('pending','active','rejected')
        AND (expires IS NULL OR expires>unixepoch())",
        params![key, a.space],
        |row| {
            Ok(Fact {
                key: key.into(),
                agent: row.get(0)?,
                author: row.get(1)?,
                scope: row.get(2)?,
                target: row.get(3)?,
                kind: row.get(4)?,
                status: row.get(5)?,
                source: row.get(6)?,
                source_version: row.get(7)?,
                room: row.get(8)?,
                seq: row.get(9)?,
                version: row.get(10)?,
            })
        },
    )
    .optional()
    .map_err(sql)?
    .ok_or(HIDDEN)
}

fn project_access(db: &Connection, a: &Actor, project: &str) -> Res<bool> {
    match project_role(db, a, project)?.as_str() {
        "admin" | "owner" => Ok(true),
        "developer" => Ok(false),
        _ => Err(HIDDEN),
    }
}

fn owner(entry: &Value, a: &Actor) -> bool {
    entry["owner_id"] == a.user
        || (entry["builtin"] == true && matches!(a.role.as_str(), "admin" | "owner"))
}

// Return management permission as well as enforcing read permission.
fn authorize(db: &Connection, a: &Actor, fact: &Fact) -> Res<bool> {
    if a.role == "guest" {
        return Err(HIDDEN);
    }
    let entry = published(db, a, &fact.agent, "agent", None)?;
    let mut reviewer = match fact.scope.as_str() {
        "self" => owner(&entry, a),
        "user" if fact.target == a.user => true,
        "project" => {
            if entry["scope"] != "space"
                && !(entry["scope"] == "project" && entry["project_id"] == fact.target)
            {
                return Err(HIDDEN);
            }
            project_access(db, a, &fact.target)?
        }
        "group" | "session" => {
            let acc = im::access(db, a, &fact.target)?;
            if (acc.project.is_some() && !acc.internal)
                || (fact.scope == "session" && fact.author != a.user)
            {
                return Err(HIDDEN);
            }
            snapshot(db, a, &fact.target, &fact.agent)?;
            acc.owner || fact.scope == "session"
        }
        "task" => {
            let (project, user, agent): (String, String, String) = db
                .query_row(
                    "SELECT project,user,agent FROM team_tasks WHERE id=?1 AND space=?2",
                    params![fact.target, a.space],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(sql)?
                .ok_or(HIDDEN)?;
            let admin = project_access(db, a, &project)?;
            if fact.agent != agent || (!admin && user != a.user) {
                return Err(HIDDEN);
            }
            // A task note cannot outlive the right to read the task's sources
            // and the original result card, even for project administrators.
            tasks::visible(db, a, &fact.target)
                .map_err(|code| if code.is_server_error() { code } else { HIDDEN })?;
            true
        }
        _ => return Err(HIDDEN),
    };
    if fact.scope == "self" && !reviewer && !(fact.status == "pending" && fact.author == a.user) {
        return Err(HIDDEN);
    }
    if let Some(r) = &fact.room {
        let acc = im::access(db, a, r)?;
        if (acc.project.is_some() && !acc.internal)
            || fact.seq.is_none_or(|seq| seq < acc.visible_from)
        {
            return Err(HIDDEN);
        }
        if let Some(mid) = &fact.source {
            let original = im::message(db, a, r, mid)?;
            if original["withdrawn"] == true || original["version"].as_i64() != fact.source_version
            {
                return Err(HIDDEN);
            }
            if fact.scope == "project" && acc.project.as_deref() != Some(fact.target.as_str()) {
                return Err(HIDDEN);
            }
            if fact.scope == "self" || fact.kind == "experience" || fact.kind == "skill" {
                reviewer &= match &acc.project {
                    Some(project) => project_access(db, a, project)?,
                    None => acc.owner,
                };
            }
        }
    }
    if fact.status != "active" && !reviewer && fact.author != a.user {
        return Err(HIDDEN);
    }
    Ok(reviewer)
}

fn item(db: &Connection, a: &Actor, key: &str) -> Res<Value> {
    let f = metadata(db, a, key)?;
    let reviewer = authorize(db, a, &f)?;
    db.query_row("SELECT text,reviewer,expires,updated FROM team_memories WHERE id=?1",[key],|row|Ok(json!({
        "id":f.key,"agent_id":f.agent,"scope":f.scope,"target_id":f.target,"kind":f.kind,"status":f.status,
        "author_id":f.author,"version":f.version,"source_id":f.source,"source_version":f.source_version,
        "conversation_id":f.room,"text":row.get::<_,String>(0)?,"reviewer_id":row.get::<_,Option<String>>(1)?,
        "expires":row.get::<_,Option<i64>>(2)?,"updated":row.get::<_,i64>(3)?,"can_review":reviewer
    }))).map_err(sql)
}

fn valid_fact(text: &str, expires: Option<i64>) -> bool {
    !text.trim().is_empty()
        && text.len() <= 4096
        && !text.contains('\0')
        && expires.is_none_or(|time| time > now())
}

// Reviewers still need to inspect the proposed summary. Reject common pasted
// credential assignments even if quoting or whitespace obscures the field.
pub(super) fn sensitive(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let compact: String = lower
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(*c, '"' | '\''))
        .collect();
    if ["https://", "http://", "-----begin"]
        .iter()
        .any(|pattern| compact.contains(pattern))
        || lower.split_whitespace().any(|word| word == "bearer")
        || lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .any(|word| word.starts_with("sk-"))
    {
        return true;
    }
    [
        "password",
        "passwd",
        "api_key",
        "api-key",
        "apikey",
        "client_secret",
        "clientsecret",
        "token",
        "authorization",
        "private_key",
        "secret",
        "口令",
        "密码",
        "密钥",
        "令牌",
    ]
    .iter()
    .any(|field| {
        compact
            .match_indices(*field)
            .any(|(start, _)| compact[start + field.len()..].starts_with(['=', ':', '：']))
    })
}

async fn create(State(team): State<Arc<Team>>, a: Actor, Json(input): Json<Input>) -> Reply {
    team.tx(&a, |db| {
        if a.role == "guest" {
            return Err(DENIED);
        }
        published(db, &a, &input.agent_id,"agent",None)?;
        let kind = input.kind.as_deref().unwrap_or("fact");
        if !matches!(kind, "fact" | "relationship" | "experience" | "skill")
            || !valid_fact(&input.text, input.expires)
        {
            return Err(BAD);
        }
        let candidate = matches!(kind, "experience" | "skill");
        let target = match input.scope.as_str() {
            "self" => input.agent_id.clone(),
            "user" => input.target_id.unwrap_or_else(|| a.user.clone()),
            "project" | "group" | "session" | "task" => input.target_id.ok_or(BAD)?,
            _ => return Err(BAD),
        };
        let mut room = None;
        let mut seq = None;
        let mut source_version = None;
        if let Some(mid) = &input.source_id {
            let r: String = db
                .query_row(
                    "SELECT room FROM im_messages WHERE id=?1 AND NOT withdrawn AND id NOT IN im_restricted",
                    [mid],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sql)?
                .ok_or(HIDDEN)?;
            let original = im::message(db, &a, &r, mid)?;
            snapshot(db, &a, &r, &input.agent_id)?;
            if matches!(input.scope.as_str(), "group" | "session") && target != r {
                return Err(DENIED);
            }
            if input.scope == "self" && !candidate {
                return Err(DENIED);
            }
            if matches!(input.scope.as_str(), "task" | "user") {
                return Err(DENIED);
            }
            seq = original["seq"].as_i64();
            source_version = original["version"].as_i64();
            if input.source_version.is_some() && input.source_version!=source_version {
                return Err(STALE);
            }
            room = Some(r);
        } else if input.source_version.is_some() {
            return Err(BAD);
        } else if matches!(input.scope.as_str(), "group" | "session") {
            im::access(db, &a, &target)?;
            seq = Some(im::event(db, &target, "memory", None)?);
            room = Some(target.clone());
        }
        let key = id();
        db.execute(
            "INSERT INTO team_memories(id,space,agent,author,scope,target,kind,text,status,expires,
            source,source_version,room,seq) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![
                key,
                a.space,
                input.agent_id,
                a.user,
                input.scope,
                target,
                kind,
                input.text,
                if candidate { "pending" } else { "active" },
                input.expires,
                input.source_id,
                source_version,
                room,
                seq
            ],
        )
        .map_err(sql)?;
        let f = metadata(db, &a, &key)?;
        let reviewer = authorize(db, &a, &f)?;
        if !candidate && !reviewer && matches!(input.scope.as_str(), "self" | "group" | "project") {
            return Err(DENIED);
        }
        audit(db, &a, "memory.create", &key)?;
        item(db, &a, &key).map(Json)
    })
}

fn cancel(db: &Connection, key: &str) -> Res<()> {
    let mut stmt=db.prepare("SELECT DISTINCT d.room FROM im_turns t JOIN im_discussions d ON d.id=t.discussion
        WHERE d.status IN ('running','queued') AND EXISTS(SELECT 1 FROM json_each(t.memories) WHERE value->>'id'=?1)").map_err(sql)?;
    let rooms = stmt
        .query_map([key], |row| row.get::<_, String>(0))
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    for room in rooms {
        interrupt(db, &room, "MEMORY_CHANGED")?
    }
    Ok(())
}

// Run under the Team's existing connection lock, before its transaction or
// read. The partial index makes the usual case a read-only empty lookup.
// Commit expiry separately so a rejected request cannot undo withdrawals.
pub(in crate::hub::team) fn expire(team: &Team, db: &Connection) -> Res<()> {
    let due = {
        let mut stmt = db
            .prepare_cached(
                "SELECT id,space,status FROM team_memories
                WHERE expires IS NOT NULL AND status IN ('pending','active','rejected')
                AND expires<=unixepoch() ORDER BY expires",
            )
            .map_err(sql)?;
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?
    };
    if due.is_empty() {
        return Ok(());
    }
    let tx = db.unchecked_transaction().map_err(sql)?;
    for (key, space, previous) in due {
        // Earlier invalidation in this batch may already have retired a
        // dependent fact. Never restore, re-audit or touch quarantined rows.
        if tx.execute(
            "UPDATE team_memories SET status='forgotten',text='',version=version+1,updated=unixepoch()
             WHERE id=?1 AND status=?2 AND expires<=unixepoch()",
            params![key,previous],
        ).map_err(sql)? != 1 {
            continue;
        }
        let system = Actor {
            space,
            user: "system".into(),
            role: String::new(),
            session: String::new(),
        };
        if previous == "active" {
            cancel(&tx, &key)?;
            sources::invalidate(&tx, &system, "memory", &key)?;
        }
        audit(&tx, &system, "memory.expire", &key)?;
    }
    tx.commit().map_err(sql)?;
    team.changes.send_modify(|n| *n = n.wrapping_add(1));
    Ok(())
}

async fn update(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(key): Path<String>,
    Json(change): Json<Change>,
) -> Reply {
    team.tx(&a, |db| {
        let f = metadata(db, &a, &key)?;
        let reviewer = authorize(db, &a, &f)?;
        if f.version != change.version {
            return Err(STALE);
        }
        // A previous author may still maintain a pending suggestion, but
        // editing or deleting a shared fact requires today's review rights.
        if !reviewer && (f.author != a.user || f.status == "active") {
            return Err(DENIED);
        }
        let (status, text) = match change.action.as_str() {
            "forget" => ("forgotten", Some("")),
            "edit" if !matches!(f.status.as_str(), "rejected" | "forgotten") => {
                let text = change.text.as_deref().ok_or(BAD)?;
                if !valid_fact(text, change.expires) {
                    return Err(BAD);
                }
                (
                    if matches!(f.kind.as_str(), "experience" | "skill") {
                        "pending"
                    } else {
                        "active"
                    },
                    Some(text),
                )
            }
            "reject" if reviewer && f.status == "pending" => ("rejected", None),
            "approve" if reviewer && f.status == "pending" => {
                let checked = change.text.as_deref().ok_or(BAD)?;
                if !valid_fact(checked, change.expires) || sensitive(checked) {
                    return Err(BAD);
                }
                ("active", Some(checked))
            }
            _ => return Err(DENIED),
        };
        cancel(db, &key)?;
        sources::invalidate(db, &a, "memory", &key)?;
        db.execute(
            "UPDATE team_memories SET status=?2,text=coalesce(?3,text),version=version+1,
            reviewer=?4,expires=coalesce(?5,expires),updated=unixepoch() WHERE id=?1",
            params![
                key,
                status,
                text,
                matches!(change.action.as_str(), "approve" | "reject").then_some(&a.user),
                change.expires
            ],
        )
        .map_err(sql)?;
        audit(db, &a, &format!("memory.{}", change.action), &key)?;
        if status == "forgotten" {
            Ok(Json(
                json!({"id":key,"status":status,"version":f.version+1}),
            ))
        } else {
            item(db, &a, &key).map(Json)
        }
    })
}

fn normalize(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn visible(db: &Connection, a: &Actor, filter: &Filter) -> Res<Vec<Value>> {
    if a.role == "guest" {
        return Ok(vec![]);
    }
    let q = normalize(filter.q.as_deref().unwrap_or_default());
    if q.len() > 200 {
        return Err(BAD);
    }
    let mut stmt=db.prepare("SELECT id FROM team_memories WHERE space=?1 AND (?2 IS NULL OR agent=?2)
        AND (?3 IS NULL OR scope=?3) AND status IN ('pending','active','rejected') AND (expires IS NULL OR expires>unixepoch())
        ORDER BY updated DESC,rowid DESC").map_err(sql)?;
    let ids = stmt
        .query_map(params![a.space, filter.agent_id, filter.scope], |row| {
            row.get::<_, String>(0)
        })
        .map_err(sql)?;
    let mut list = Vec::new();
    for id in ids {
        let fact = match item(db, a, &id.map_err(sql)?) {
            Ok(fact) => fact,
            Err(HIDDEN | DENIED) => continue,
            Err(code) => return Err(code),
        };
        if q.is_empty()
            || fact["text"]
                .as_str()
                .is_some_and(|s| normalize(s).contains(&q))
        {
            list.push(fact)
        }
        if list.len() >= 200 {
            break;
        }
    }
    Ok(list)
}

async fn detail(State(team): State<Arc<Team>>, a: Actor, Path(key): Path<String>) -> Reply {
    team.read(&a, |db| item(db, &a, &key).map(Json))
}
async fn index(State(team): State<Arc<Team>>, a: Actor, Query(filter): Query<Filter>) -> Reply {
    team.read(&a, |db| {
        Ok(Json(json!({"memories":visible(db,&a,&filter)?})))
    })
}

pub(super) fn select(
    db: &Connection,
    a: &Actor,
    r: &str,
    agent: &str,
    text: &str,
    lower: i64,
    private: bool,
    internal: bool,
    frozen: Option<&[Value]>,
) -> Res<Vec<Value>> {
    if a.role == "guest" || frozen.is_some_and(|ids| ids.is_empty()) {
        return Ok(vec![]);
    }
    // After dispatch, revalidate only the references actually uploaded. A new
    // note cannot evict an authorized source from an already frozen turn.
    let pinned = frozen.map(|ids| json!(ids).to_string());
    let acc = im::access(db, a, r)?;
    let mut stmt=db.prepare("SELECT id FROM team_memories WHERE space=?1 AND agent=?2 AND status='active'
        AND kind!='skill' AND (expires IS NULL OR expires>unixepoch()) AND (room IS NULL OR (room=?3 AND seq>=?4))
        AND ((scope='user' AND target=?5 AND ?6) OR (scope='group' AND target=?3) OR
            (scope='session' AND target=?3 AND ?6) OR (scope='project' AND target=?7 AND ?8) OR scope='self')
        AND (?9 IS NULL OR id IN(SELECT value->>'id' FROM json_each(?9)))
        ORDER BY updated DESC,rowid DESC").map_err(sql)?;
    let ids = stmt
        .query_map(
            params![
                a.space,
                agent,
                r,
                lower,
                a.user,
                private,
                acc.project,
                internal,
                pinned
            ],
            |row| row.get::<_, String>(0),
        )
        .map_err(sql)?;
    let mut values: Vec<(u8, Value)> = Vec::new();
    let query = normalize(text);
    for key in ids {
        let key = key.map_err(sql)?;
        let fact = match item(db, a, &key) {
            Ok(fact) => fact,
            Err(HIDDEN | DENIED) => continue,
            Err(code) => return Err(code),
        };
        if fact["scope"] == "self"
            && !private
            && (!fact["source_id"].is_null() || fact["kind"] != "experience")
        {
            continue;
        }
        let content = fact["text"].as_str().ok_or(INTERNAL)?;
        let rank = if frozen.is_some() || query.is_empty() || normalize(content).contains(&query) {
            0
        } else if context::relevant(content, &query) {
            1
        } else {
            2
        };
        // Rows are already in newest-first order. Keep only the best eight
        // authorized matches, including exact hits older than recent notes.
        let pos = values.partition_point(|(existing, _)| *existing <= rank);
        if pos < 8 {
            values.insert(
                pos,
                (
                    rank,
                    json!({"id":key,"version":fact["version"],"text":content}),
                ),
            );
            values.truncate(8);
        }
        if values.len() == 8 && values[7].0 == 0 {
            break;
        }
    }
    Ok(values.into_iter().map(|(_, value)| value).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_fts5_trigram_misses_short_chinese_terms() {
        // This probe contains synthetic data only. We do not build a shared
        // persistent index of memory text before applying its access checks.
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE VIRTUAL TABLE sample USING fts5(body,tokenize='trigram');
             INSERT INTO sample(body) VALUES('请核对积分兑换与退款规则');",
        )
        .unwrap();
        for term in ["积", "积分", "积分兑", "积分兑换"] {
            let count: i64 = db
                .query_row(
                    "SELECT count(*) FROM sample WHERE sample MATCH ?1",
                    [format!("\"{term}\"")],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count == 1, term.chars().count() >= 3);
            assert!(normalize("请核对积分兑换与退款规则").contains(term));
        }
        assert_eq!(normalize(" API   Review\n审核 "), "api review 审核");
    }
}
