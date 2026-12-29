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
        Ok(Self {
            lower,
            private: acc.direct && people == 1 && external == "off",
            internal: acc.internal && outsiders == 0 && external == "off",
            members_only: guests == 0,
            project: acc.project,
        })
    }

    fn accepts(&self, item: &Value) -> bool {
        match item["scope"].as_str() {
            Some("personal") => self.private,
            Some("project") => {
                self.internal && item["project_id"].as_str() == self.project.as_deref()
            }
            Some("space") => self.members_only || item["builtin"] == true,
            _ => false,
        }
    }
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

pub(super) struct Prepared {
    pub(super) skills: Vec<Value>,
    pub(super) documents: Vec<Value>,
    pub(super) memories: Vec<Value>,
    pub(super) lower: i64,
    pub(super) internal: bool,
}

pub(super) fn load(
    db: &Connection,
    a: &Actor,
    r: &str,
    entry: &Value,
    text: &str,
    requested: &[String],
) -> Res<Prepared> {
    prepare(db, a, r, entry, text, requested, true)
}

pub(super) fn execution_documents(
    db: &Connection,
    a: &Actor,
    r: &str,
    entry: &Value,
) -> Res<Vec<Value>> {
    Ok(prepare(db, a, r, entry, "", &[], false)?.documents)
}

fn prepare(
    db: &Connection,
    a: &Actor,
    r: &str,
    entry: &Value,
    text: &str,
    requested: &[String],
    include_facts: bool,
) -> Res<Prepared> {
    let audience = Audience::load(db, a, r)?;
    if !audience.accepts(entry) {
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
    let mut documents = Vec::new();
    for pin in entry["skills"].as_array().ok_or(SKILL)? {
        let id = pin["id"].as_str().ok_or(SKILL)?;
        let version = pin["version"].as_i64().ok_or(SKILL)?;
        let skill = published(db, a, id, "skill", Some(version)).map_err(|_| SKILL)?;
        if !audience.accepts(&skill) {
            return Err(SKILL);
        }
        let manual = selected.remove(id);
        let tags = format!(
            "{} {} {}",
            skill["name"], skill["description"], skill["tags"]
        );
        let loaded = match pin["policy"].as_str() {
            Some("always") => true,
            Some("demand") => manual || relevant(&tags, text),
            Some("manual") => manual,
            _ => return Err(SKILL),
        };
        skills.push(
            json!({"id":id,"name":skill["name"],"version":version,"policy":pin["policy"],
            "source":skill["source"],"digest":skill["digest"],"loaded":loaded}),
        );
        if loaded {
            documents.push(json!({"id":id,"version":version,"text":skill["content"]}));
        }
    }
    if !selected.is_empty() {
        return Err(SKILL);
    }
    let agent = entry["id"].as_str().ok_or(INTERNAL)?;
    let memories = if include_facts {
        memory::select(
            db,
            a,
            r,
            agent,
            text,
            audience.lower,
            audience.private,
            audience.internal,
        )?
    } else {
        Vec::new()
    };
    Ok(Prepared {
        skills,
        documents,
        memories,
        lower: audience.lower,
        internal: audience.internal,
    })
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Preview {
    text: String,
    skills: Vec<String>,
}
fn show(team: &Team, a: &Actor, r: &str, agent: &str, input: &Preview) -> Reply {
    if input.text.len() > 16_384 || input.skills.len() > 16 {
        return Err(BAD);
    }
    team.read(a, |db| {
        snapshot(db, a, r, agent)?;
        let entry = published(db, a, agent, "agent", None)?;
        let prep = load(db, a, r, &entry, &input.text, &input.skills)?;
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
            project: Some("one".into()),
        };
        for scope in ["personal", "project", "space"] {
            assert!(!guest_group.accepts(&json!({"scope":scope,"project_id":"one"})));
        }
        assert!(guest_group.accepts(&json!({"scope":"space","builtin":true})));
    }
}
