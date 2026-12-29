//! Authorization precedes matching. Never expose restricted skill names,
//! project facts or earlier history in a response to a broader audience.
use super::*;
const SKILL: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;

pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new().route(
        "/api/v2/conversations/{room}/agents/{agent}/preview",
        get(available).post(preview),
    )
}

struct Audience {
    lower: i64,
    private: bool,
    internal: bool,
    members_only: bool,
    shared_context: bool,
    project: Option<String>,
}

impl Audience {
    fn load(db: &Connection, a: &Actor, r: &str) -> Res<Self> {
        let acc = im::access(db, a, r)?;
        let (lower,people,outsiders,external,guests):(i64,i64,i64,String,i64)=db.query_row(
            "SELECT max(max(m.visible_from),coalesce((SELECT seq FROM im_model_floor WHERE room=?1),1)),sum(m.kind='user'),sum(m.kind='user' AND (m.guest OR p.role IS NULL
            OR p.role NOT IN('owner','admin','developer') OR s.role IS NULL OR s.role='guest' OR u.enabled=0)),c.external,
            sum(m.kind='user' AND (m.guest OR s.role IS NULL OR s.role='guest' OR u.enabled=0))
            FROM im_members m JOIN im_rooms c ON m.room=c.id LEFT JOIN project_members p ON p.user=m.member AND p.project=c.project
            LEFT JOIN space_members s ON s.user=m.member AND s.space=c.space LEFT JOIN users u ON u.id=m.member
            WHERE m.room=?1 AND m.active GROUP BY c.external",[r],
            |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))).map_err(sql)?;
        let internal = acc.internal && outsiders == 0 && external == "off";
        Ok(Self {
            lower,
            private: acc.direct && people == 1 && external == "off",
            internal,
            members_only: guests == 0,
            shared_context: internal || (acc.project.is_none() && guests == 0 && external == "off"),
            project: acc.project,
        })
    }

    fn accepts(&self, item: &Value) -> bool {
        match item["scope"].as_str() {
            Some("guest") => !self.members_only,
            Some("personal") => self.private,
            Some("project") => {
                self.internal && item["project_id"].as_str() == self.project.as_deref()
            }
            Some("space") => self.members_only || item["builtin"] == true,
            _ => false,
        }
    }
}

// Every participant, including the room owner, uses the same reduced profile
// while a guest is present. Neither hosts nor proactive matching see the original.
pub(super) fn room_agent(db: &Connection, a: &Actor, r: &str, id: &str) -> Res<Value> {
    if Audience::load(db, a, r)?.members_only {
        return member_agent(db, a, r, id);
    }
    db.query_row(
        "SELECT name,published,engine,model,proactive,persona,generation
         FROM team_guest_agents WHERE room=?1 AND id=?2",
        params![r, id],
        |row| {
            Ok(json!({
                "id":id,"scope":"guest","name":row.get::<_,String>(0)?,
                "version":row.get::<_,i64>(1)?,"engine":row.get::<_,String>(2)?,
                "model":row.get::<_,String>(3)?,"proactive":row.get::<_,bool>(4)?,
                "persona":row.get::<_,String>(5)?,"generation":row.get::<_,i64>(6)?,
                "rules":"","skills":[]
            }))
        },
    )
    .optional()
    .map_err(sql)?
    .ok_or(HIDDEN)
}

pub(super) fn relevant(description: &str, text: &str) -> bool {
    let query = text.to_lowercase();
    if query.trim().is_empty() {
        return false;
    }
    description
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| {
            if word.chars().count() < 2 {
                return false;
            }
            if query.contains(word) {
                return true;
            }
            if word.is_ascii() {
                return false;
            }
            let letters = word.chars().collect::<Vec<_>>();
            letters.windows(2).any(|pair| {
                pair.iter().all(|c| !c.is_ascii())
                    && query.contains(&pair.iter().collect::<String>())
            })
        })
}

fn match_field(skill: &Value, text: &str) -> Option<&'static str> {
    if text.trim().is_empty() {
        return None;
    }
    let query = text.to_lowercase();
    // Explicit phrases are literal. Only actual strings participate, never
    // JSON punctuation or synthetic "null" for a missing metadata field.
    if skill["triggers"].as_array().is_some_and(|list| {
        list.iter().filter_map(Value::as_str).any(|value| {
            let value = value.trim();
            !value.is_empty() && query.contains(&value.to_lowercase())
        })
    }) {
        return Some("trigger");
    }
    if skill["tags"].as_array().is_some_and(|list| {
        list.iter()
            .filter_map(Value::as_str)
            .any(|tag| relevant(tag, text))
    }) {
        return Some("tag");
    }
    ["name", "description"]
        .into_iter()
        .find(|field| skill[*field].as_str().is_some_and(|s| relevant(s, text)))
}

pub(super) struct Prepared {
    pub(super) skills: Vec<Value>,
    pub(super) matches: usize,
    pub(super) documents: Vec<Value>,
    pub(super) memories: Vec<Value>,
    pub(super) lower: i64,
    pub(super) internal: bool,
    pub(super) assignment_version: i64,
}

#[derive(Clone, Copy)]
pub(super) enum Purpose<'a> {
    Preview,
    Discussion(&'a str),
    Recheck(&'a str, &'a [Value]),
    Execution(&'a str),
    Candidate(&'a str),
}

pub(super) fn prepare(
    db: &Connection,
    a: &Actor,
    r: &str,
    entry: &Value,
    text: &str,
    requested: &[String],
    purpose: Purpose<'_>,
) -> Res<Prepared> {
    let audience = Audience::load(db, a, r)?;
    if !audience.accepts(entry) {
        return Err(DENIED);
    }
    let agent = entry["id"].as_str().ok_or(INTERNAL)?;
    let policy = assignments::load(db, audience.project.as_deref(), agent)?;
    let allowed = match purpose {
        Purpose::Preview => !policy.actions.is_empty(),
        Purpose::Discussion(mode) | Purpose::Recheck(mode, _) | Purpose::Candidate(mode) => {
            matches!(mode, "mention" | "host" | "active") && policy.permits(mode)
        }
        Purpose::Execution(action) => {
            entry["engine"] == "codex"
                && matches!(action, "read" | "write")
                && policy.permits(action)
        }
    };
    if !allowed {
        return Err(DENIED);
    }
    if let Some(role) = entry["role_id"].as_str() {
        let role =
            published(db, a, role, "role", entry["role_version"].as_i64()).map_err(|_| SKILL)?;
        if !audience.accepts(&role) {
            return Err(SKILL);
        }
    }
    let mut selected = requested.iter().map(String::as_str).collect::<HashSet<_>>();
    if selected.len() != requested.len() {
        return Err(STALE);
    }
    let mut skills = Vec::new();
    let mut matches = 0;
    let mut documents = Vec::new();
    let global = entry["skills"].as_array().ok_or(SKILL)?;
    // Filter before resolving IDs, matching text or producing metadata. An
    // off-limits pin cannot be requested manually or break a customer chat.
    let local = if audience.internal {
        policy.skills.as_slice()
    } else {
        &[]
    };
    assignments::check_combined(global, local)?;
    for (index, pin) in global.iter().chain(local).enumerate() {
        let id = pin["id"].as_str().ok_or(SKILL)?;
        let version = pin["version"].as_i64().ok_or(SKILL)?;
        let skill = catalog::pinned_skill(db, a, pin).map_err(|_| SKILL)?;
        if !audience.accepts(&skill) || (index >= global.len() && skill["scope"] != "project") {
            return Err(SKILL);
        }
        import::check_engine(&skill, entry)?;
        let references = import::references(&skill).map_err(|_| SKILL)?;
        if !audience.shared_context && !references.is_empty() {
            // The root document includes paths. Never send even a partial
            // copy to a broader audience or let it influence active matching.
            if pin["policy"] == "always" || selected.contains(id) {
                return Err(SKILL);
            }
            continue;
        }
        let manual = selected.remove(id);
        let matched = match_field(&skill, text);
        let reason = match pin["policy"].as_str() {
            Some("always") => Some("always"),
            Some("demand" | "manual") if manual => Some("manual"),
            Some("demand") => matched,
            Some("manual") => None,
            _ => return Err(SKILL),
        };
        let loaded = reason.is_some();
        if loaded && (manual || matched.is_some()) {
            matches += 1;
        }
        let mut metadata = json!({"id":id,"name":skill["name"],"version":version,"policy":pin["policy"],
            "source":skill["source"],"digest":skill["digest"],"loaded":loaded,
            "load_reason":reason,"reference_count":if loaded { references.len() } else { 0 }});
        if index >= global.len() {
            metadata["project_id"] = skill["project_id"].clone();
            metadata["assignment_version"] = json!(policy.version);
        }
        skills.push(metadata);
        if loaded && matches!(purpose, Purpose::Discussion(_) | Purpose::Execution(_)) {
            let mut document = json!({"id":id,"version":version,"text":skill["content"]});
            if !references.is_empty() {
                document["references"] = json!(references);
            }
            documents.push(document);
        }
    }
    if !selected.is_empty() {
        return Err(SKILL);
    }
    // A member's authority to read a note is not permission to repeat it to
    // a guest, a project viewer, or an external notification recipient.
    let memories = if audience.shared_context
        && (matches!(purpose, Purpose::Discussion(_) | Purpose::Recheck(_, _))
            || (matches!(purpose, Purpose::Preview)
                && ["mention", "host", "active"]
                    .iter()
                    .any(|m| policy.permits(m))))
    {
        memory::select(
            db,
            a,
            r,
            agent,
            text,
            audience.lower,
            audience.private,
            audience.internal,
            match purpose {
                Purpose::Recheck(_, ids) => Some(ids),
                _ => None,
            },
        )?
    } else {
        Vec::new()
    };
    Ok(Prepared {
        skills,
        matches,
        documents,
        memories,
        lower: audience.lower,
        internal: audience.internal,
        assignment_version: policy.version,
    })
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Preview {
    text: String,
    skills: Vec<String>,
    action: Option<String>,
}
fn show(team: &Team, a: &Actor, r: &str, agent: &str, input: &Preview) -> Reply {
    if input.text.len() > 16_384 || input.skills.len() > 16 {
        return Err(BAD);
    }
    team.read(a, |db| {
        let entry = room_agent(db, a, r, agent)?;
        let purpose = match input.action.as_deref() {
            Some(action @ ("read" | "write")) if im::access(db, a, r)?.internal => {
                Purpose::Execution(action)
            }
            Some("read" | "write") => return Err(DENIED),
            Some(mode @ ("mention" | "host" | "active")) => Purpose::Discussion(mode),
            Some(_) => return Err(BAD),
            None => Purpose::Preview,
        };
        let prep = prepare(db, a, r, &entry, &input.text, &input.skills, purpose)?;
        let memory_ids = prep.memories.iter().map(|m| &m["id"]).collect::<Vec<_>>();
        Ok(Json(
            json!({"agent_id":agent,"version":entry["version"],"skills":prep.skills,
            "memory_ids":memory_ids,"visible_from":prep.lower,"tools":[],"store":false}),
        ))
    })
}
async fn available(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path((r, agent)): Path<(String, String)>,
) -> Reply {
    show(&team, &a, &r, &agent, &Preview::default())
}
async fn preview(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path((r, agent)): Path<(String, String)>,
    Json(input): Json<Preview>,
) -> Reply {
    show(&team, &a, &r, &agent, &input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_relevance_explains_actual_text_matches_only() {
        let skill = json!({
            "name":"Architecture",
            "triggers":["备份演练", "Trace Database"],
            "description":"External migration",
            "tags":["审核"]
        });
        for (query, reason) in [
            ("Discuss architecture", Some("name")),
            ("migration", Some("description")),
            ("审核一下", Some("tag")),
            ("备份演练", Some("trigger")),
            ("please TRACE DATABASE today", Some("trigger")),
            ("备份", None),
            ("trace", None),
        ] {
            assert_eq!(match_field(&skill, query), reason);
        }
        assert_eq!(match_field(&json!({"name":"Design"}), "null"), None);
    }

    #[test]
    fn relevance_does_not_expand_the_audience() {
        assert!(relevant("数据库设计", "怎样设计索引"));
        assert!(relevant("Review Guide", "please REVIEW this"));
        assert!(!relevant("数据库设计", "数"));
        assert!(!relevant("Review", ""));
        let guest_group = Audience {
            lower: 1,
            private: false,
            internal: false,
            members_only: false,
            shared_context: false,
            project: Some("one".into()),
        };
        for scope in ["personal", "project", "space"] {
            assert!(!guest_group.accepts(&json!({"scope":scope,"project_id":"one"})));
        }
        assert!(guest_group.accepts(&json!({"scope":"space","builtin":true})));
    }
}
