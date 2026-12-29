//! Immutable versions. Draft skills are visible to owners and eligible
//! reviewers only. A published version is loaded exclusively by its ID.
use super::*;
use axum::Extension;
use serde_json::Map;

#[derive(Clone, Copy)]
struct Kind(&'static str);
impl Kind {
    fn list(self) -> String {
        format!("{}s", self.0)
    }
}

pub(super) fn routes() -> Router<Arc<Team>> {
    let mut router = Router::new();
    for kind in [Kind("agent"), Kind("skill"), Kind("role")] {
        let path = format!("/api/v2/{}", kind.list());
        let api = Router::new()
            .route(&path, get(index).post(create))
            .route(&format!("{path}/{{id}}"), get(detail).patch(update))
            .route(&format!("{path}/{{id}}/versions"), get(versions))
            .route(&format!("{path}/{{id}}/action"), post(action))
            .route(&format!("{path}/{{id}}/export"), post(export))
            .layer(Extension(kind));
        router = router.merge(api);
    }
    router
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Filter {
    q: Option<String>,
    category: Option<String>,
    scope: Option<String>,
    project_id: Option<String>,
}

struct Asset {
    id: String,
    owner: String,
    scope: String,
    project: Option<String>,
    head: i64,
    released: Option<i64>,
    enabled: bool,
    archived: bool,
    builtin: bool,
    reviewer: bool,
}

impl Asset {
    fn get(db: &Connection, a: &Actor, key: &str, kind: Kind) -> Res<Self> {
        let mut item = db
            .query_row(
                "SELECT owner,scope,project,head,published,enabled,archived,builtin
            FROM team_assets WHERE id=?1 AND kind=?2 AND (space=?3 OR builtin)",
                params![key, kind.0, a.space],
                |row| {
                    Ok(Self {
                        id: key.into(),
                        owner: row.get(0)?,
                        scope: row.get(1)?,
                        project: row.get(2)?,
                        head: row.get(3)?,
                        released: row.get(4)?,
                        enabled: row.get(5)?,
                        archived: row.get(6)?,
                        builtin: row.get(7)?,
                        reviewer: false,
                    })
                },
            )
            .optional()
            .map_err(sql)?
            .ok_or(HIDDEN)?;
        if item.builtin {
            return Ok(item);
        }
        if !can_see(db, a, &item.scope, &item.owner, item.project.as_deref())? {
            return Err(HIDDEN);
        }
        item.reviewer = match item.scope.as_str() {
            "space" => matches!(a.role.as_str(), "admin" | "owner"),
            "personal" => item.owner == a.user,
            "project" => matches!(
                project_role(db, a, item.project.as_deref().ok_or(INTERNAL)?)?.as_str(),
                "owner" | "admin"
            ),
            _ => false,
        };
        if item.owner != a.user && !item.reviewer && (item.released.is_none() || item.archived) {
            return Err(HIDDEN);
        }
        Ok(item)
    }
    fn check(&self, a: &Actor, version: i64, review: bool) -> Res<()> {
        if self.builtin
            || !(if review {
                self.reviewer
            } else {
                self.owner == a.user
            })
        {
            return Err(DENIED);
        }
        if self.head != version || self.archived {
            return Err(STALE);
        }
        Ok(())
    }

    fn version(&self, a: &Actor) -> Res<i64> {
        if self.owner == a.user || self.reviewer {
            Ok(self.head)
        } else {
            self.released.ok_or(HIDDEN)
        }
    }

    fn body(&self, db: &Connection, a: &Actor, version: i64) -> Res<Value> {
        let (mut value, reviewed) = read_version(db, &self.id, version)?;
        if !reviewed && self.owner != a.user && !self.reviewer {
            return Err(HIDDEN);
        }
        for (k, v) in [
            ("id", json!(self.id)),
            ("owner_id", json!(self.owner)),
            ("scope", json!(self.scope)),
            ("project_id", json!(self.project)),
            ("version", json!(version)),
            ("published_version", json!(self.released)),
            (
                "status",
                json!(if reviewed { "published" } else { "draft" }),
            ),
            ("enabled", json!(self.enabled)),
            ("archived", json!(self.archived)),
            ("builtin", json!(self.builtin)),
            ("can_review", json!(self.reviewer)),
        ] {
            value[k] = v
        }
        Ok(value)
    }
}

fn read_version(db: &Connection, key: &str, version: i64) -> Res<(Value, bool)> {
    let (raw, reviewed): (String, bool) = db
        .query_row(
            "SELECT body,reviewed_by IS NOT NULL FROM team_asset_versions
        WHERE asset=?1 AND version=?2 AND version>=(SELECT scope_since FROM team_assets WHERE id=?1)",
            params![key, version],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(sql)?
        .ok_or(HIDDEN)?;
    Ok((decode(&raw)?, reviewed))
}

fn item(db: &Connection, a: &Actor, key: &str, kind: Kind) -> Res<Value> {
    let asset = Asset::get(db, a, key, kind)?;
    asset.body(db, a, asset.version(a)?)
}

async fn detail(
    State(team): State<Arc<Team>>,
    a: Actor,
    Extension(kind): Extension<Kind>,
    Path(key): Path<String>,
) -> Reply {
    team.read(&a, |db| item(db, &a, &key, kind).map(Json))
}

fn matches_query(entry: &Value, q: &str) -> bool {
    let contains = |value: &Value| value.as_str().is_some_and(|s| s.to_lowercase().contains(q));
    ["name", "description", "category", "persona", "content"]
        .iter()
        .any(|field| contains(&entry[*field]))
        || ["tags", "triggers"].iter().any(|field| {
            entry[*field]
                .as_array()
                .is_some_and(|items| items.iter().any(contains))
        })
}

async fn index(
    State(team): State<Arc<Team>>,
    a: Actor,
    Extension(kind): Extension<Kind>,
    Query(p): Query<Filter>,
) -> Reply {
    team.read(&a,|db|{
        let q=p.q.as_deref().unwrap_or_default().to_lowercase();
        if q.len()>200{return Err(BAD)}
        let mut stmt=db.prepare("SELECT id FROM team_assets WHERE (space=?1 OR builtin) AND kind=?2
            AND (?3 IS NULL OR scope=?3) AND (?4 IS NULL OR project=?4) ORDER BY builtin DESC,rowid DESC").map_err(sql)?;
        let ids=stmt.query_map(params![a.space,kind.0,p.scope,p.project_id],|row|row.get::<_,String>(0)).map_err(sql)?;
        let mut data=Vec::new();
        for key in ids{
            let mut entry=match item(db,&a,&key.map_err(sql)?,kind){
                Ok(value)=>value,Err(HIDDEN)=>continue,Err(code)=>return Err(code)
            };
            if p.category.as_deref().is_some_and(|v|!v.is_empty() && entry["category"]!=v){continue}
            if !q.is_empty() && !matches_query(&entry, &q){continue}
            if kind.0=="skill"{entry.as_object_mut().ok_or(INTERNAL)?.remove("files");}
            data.push(entry);
        }
        Ok(Json(json!({(kind.list()):data})))
    })
}

fn body_fields(kind: Kind, body: &Value) -> Res<()> {
    let fields = match kind.0 {
        "agent" => &[
            "name",
            "avatar",
            "persona",
            "guest_persona",
            "rules",
            "model",
            "engine",
            "role_id",
            "role_version",
            "skills",
            "proactive",
        ][..],
        "role" => &["name", "persona", "rules", "skills"][..],
        "skill" => &[
            "name",
            "description",
            "category",
            "tags",
            "triggers",
            "content",
            "source",
            "path",
            "repository",
            "commit",
            "files",
            "dependencies",
        ][..],
        _ => return Err(BAD),
    };
    if body
        .as_object()
        .is_none_or(|m| m.keys().any(|k| !fields.contains(&k.as_str())))
    {
        return Err(BAD);
    }
    Ok(())
}

fn validate_scope(db: &Connection, a: &Actor, scope: &str, project: Option<&str>) -> Res<()> {
    if a.role == "guest" {
        return Err(DENIED);
    }
    match (scope, project) {
        ("personal" | "space", None) => Ok(()),
        ("project", Some(key))
            if matches!(
                project_role(db, a, key)?.as_str(),
                "owner" | "admin" | "developer"
            ) =>
        {
            Ok(())
        }
        ("project", Some(_)) => Err(DENIED),
        _ => Err(BAD),
    }
}

fn binding(scope: &str, project: Option<&str>, dependency: &Value) -> Res<()> {
    let allowed = match dependency["scope"].as_str() {
        Some("space") => true,
        Some("personal") => scope == "personal",
        Some("project") => scope == "project" && project == dependency["project_id"].as_str(),
        _ => false,
    };
    if !allowed {
        return Err(DENIED);
    }
    Ok(())
}

fn text_field(body: &Value, field: &str, max: usize) -> Res<()> {
    if body
        .get(field)
        .is_some_and(|v| v.as_str().is_none_or(|s| s.len() > max || s.contains('\0')))
    {
        return Err(BAD);
    }
    Ok(())
}

fn validate(
    db: &Connection,
    a: &Actor,
    kind: Kind,
    scope: &str,
    project: Option<&str>,
    body: &mut Value,
) -> Res<()> {
    if body["name"]
        .as_str()
        .is_none_or(|v| v.trim().is_empty() || v.len() > 160 || v.chars().any(char::is_control))
    {
        return Err(BAD);
    }
    if kind.0 == "skill" {
        text_field(body, "description", 1200)?;
        text_field(body, "category", 96)?;
        for field in ["tags", "triggers"] {
            let Some(tags) = body.get(field) else {
                continue;
            };
            let tags = tags.as_array().ok_or(BAD)?;
            if tags.len() > 32
                || tags.iter().any(|v| {
                    v.as_str().is_none_or(|s| {
                        s.trim().is_empty() || s.len() > 96 || s.chars().any(char::is_control)
                    })
                })
            {
                return Err(BAD);
            }
        }
        return import::validate(body);
    }
    if kind.0 == "agent" {
        for (field, n) in [("avatar", 128), ("model", 120), ("engine", 24)] {
            text_field(body, field, n)?
        }
        if body
            .get("engine")
            .is_some_and(|v| v != "codex" && v != "chat")
            || body.get("proactive").is_some_and(|v| !v.is_boolean())
            || body["model"].as_str().is_some_and(|s| {
                s.starts_with('-')
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b))
            })
            || body["avatar"]
                .as_str()
                .is_some_and(|s| s.contains("://") || s.chars().any(char::is_control))
        {
            return Err(BAD);
        }
        text_field(body, "guest_persona", 4096)?;
        if let Some(profile) = body["guest_persona"].as_str().filter(|s| !s.is_empty())
            && (scope != "space" || profile.trim().is_empty() || memory::sensitive(profile))
        {
            return Err(BAD);
        }
        if body.get("engine").is_none() {
            body["engine"] = json!("codex");
        }
        if !model::available(body) {
            return Err(DENIED);
        }
        if !body["role_id"].is_null() {
            let key = body["role_id"].as_str().ok_or(BAD)?;
            let version = if body["role_version"].is_null() {
                None
            } else {
                Some(body["role_version"].as_i64().ok_or(BAD)?)
            };
            let role = published(db, a, key, "role", version)?;
            binding(scope, project, &role)?;
            body["role_version"] = role["version"].clone();
            for field in ["skills", "persona", "rules"] {
                if body.get(field).is_none() {
                    body[field] = role[field].clone()
                }
            }
        } else if !body["role_version"].is_null() {
            return Err(BAD);
        }
        for (field, default) in [
            ("avatar", json!("")),
            ("model", json!("")),
            ("proactive", json!(false)),
        ] {
            if body.get(field).is_none() {
                body[field] = default
            }
        }
    }
    for field in ["persona", "rules"] {
        text_field(body, field, 4096)?;
        if body.get(field).is_none() {
            body[field] = json!("")
        }
    }
    if body.get("skills").is_none() {
        body["skills"] = json!([])
    }
    let pins = body["skills"].as_array().ok_or(BAD)?;
    if pins.len() > 16 {
        return Err(BAD);
    }
    let mut seen = HashSet::new();
    for pin in pins {
        if !seen.insert(pin["id"].as_str().ok_or(BAD)?) {
            return Err(STALE);
        }
        let skill = pinned_skill(db, a, pin)?;
        binding(scope, project, &skill)?;
        if kind.0 == "agent" {
            import::check_engine(&skill, body)?;
        }
    }
    Ok(())
}

pub(super) fn pinned_skill(db: &Connection, a: &Actor, pin: &Value) -> Res<Value> {
    if pin.as_object().is_none_or(|m| m.len() != 3)
        || !matches!(pin["policy"].as_str(), Some("always" | "demand" | "manual"))
    {
        return Err(BAD);
    }
    let key = pin["id"].as_str().ok_or(BAD)?;
    let version = pin["version"].as_i64().ok_or(BAD)?;
    published(db, a, key, "skill", Some(version))
}

fn store(
    db: &Connection,
    a: &Actor,
    kind: Kind,
    key: &str,
    version: i64,
    body: &Value,
    publish: bool,
) -> Res<()> {
    db.execute(
        "INSERT INTO team_asset_versions(asset,version,body,reviewed_by) VALUES(?1,?2,?3,?4)",
        params![key, version, body.to_string(), publish.then_some(&a.user)],
    )
    .map_err(sql)?;
    db.execute("UPDATE team_assets SET head=?2,published=CASE WHEN ?3 THEN ?2 ELSE published END WHERE id=?1",
        params![key,version,publish]).map_err(sql)?;
    if kind.0 == "agent" && version > 1 {
        cancel(db, key)?
    }
    audit(db, a, "asset.version", key)
}

fn cancel(db: &Connection, key: &str) -> Res<()> {
    let mut stmt = db
        .prepare(
            "SELECT DISTINCT m.room,g.id FROM im_members m JOIN team_agents g ON g.id=m.member
        JOIN im_rooms c ON c.id=m.room
        WHERE m.kind='agent' AND m.active AND (g.id=?1 OR g.body->>'role_id'=?1 OR
        EXISTS(SELECT 1 FROM json_each(g.body,'$.skills') WHERE value->>'id'=?1) OR
        EXISTS(SELECT 1 FROM team_project_agents p,json_each(p.skills) s
            WHERE p.project=c.project AND p.agent=g.id AND s.value->>'id'=?1))",
        )
        .map_err(sql)?;
    let rooms = stmt
        .query_map([key], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sql)?;
    for (room, agent) in rooms {
        if agent == key {
            im::event(db, &room, "member", None)?;
        }
        assignments::interrupt_agent(db, &room, &agent)?;
        tasks::invalidate_agent(db, &room, &agent)?;
    }
    Ok(())
}

fn create_asset(
    db: &Connection,
    a: &Actor,
    kind: Kind,
    scope: &str,
    project: Option<&str>,
    mut body: Value,
) -> Res<Value> {
    validate_scope(db, a, scope, project)?;
    validate(db, a, kind, scope, project, &mut body)?;
    let key = id();
    db.execute(
        "INSERT INTO team_assets(id,space,owner,kind,scope,project) VALUES(?1,?2,?3,?4,?5,?6)",
        params![key, a.space, a.user, kind.0, scope, project],
    )
    .map_err(sql)?;
    store(db, a, kind, &key, 1, &body, kind.0 != "skill")?;
    item(db, a, &key, kind)
}

fn optional(fields: &mut Map<String, Value>, name: &str) -> Res<Option<String>> {
    fields
        .remove(name)
        .filter(|v| !v.is_null())
        .map(|v| v.as_str().map(str::to_owned).ok_or(BAD))
        .transpose()
}

async fn create(
    State(team): State<Arc<Team>>,
    a: Actor,
    Extension(kind): Extension<Kind>,
    Json(mut body): Json<Value>,
) -> Reply {
    let fields = body.as_object_mut().ok_or(BAD)?;
    let scope = optional(fields, "scope")?.unwrap_or_else(|| "personal".into());
    let project = optional(fields, "project_id")?;
    body_fields(kind, &body)?;
    if kind.0 == "skill" && body["source"] == "git" {
        team.read(&a, |db| validate_scope(db, &a, &scope, project.as_deref()))?;
        import::prepare(&mut body, team.testing).await?;
    }
    team.tx(&a, |db| {
        create_asset(db, &a, kind, &scope, project.as_deref(), body).map(Json)
    })
}

async fn update(
    State(team): State<Arc<Team>>,
    a: Actor,
    Extension(kind): Extension<Kind>,
    Path(key): Path<String>,
    Json(mut p): Json<Value>,
) -> Reply {
    let fields = p.as_object_mut().ok_or(BAD)?;
    let version = fields
        .remove("version")
        .and_then(|v| v.as_i64())
        .ok_or(BAD)?;
    let scope = optional(fields, "scope")?;
    let project = optional(fields, "project_id")?;
    body_fields(kind, &p)?;
    if kind.0 == "skill" && p["source"] == "git" {
        team.read(&a, |db| {
            Asset::get(db, &a, &key, kind)?.check(&a, version, false)
        })?;
        import::prepare(&mut p, team.testing).await?;
    }
    team.tx(&a, |db| {
        let asset = Asset::get(db, &a, &key, kind)?;
        asset.check(&a, version, false)?;
        validate_scope(db, &a, &asset.scope, asset.project.as_deref())?;
        let next_scope = scope.as_deref().unwrap_or(&asset.scope);
        let next_project = if next_scope == "project" {
            project.as_deref().or(asset.project.as_deref())
        } else {
            project.as_deref()
        };
        let moved = next_scope != asset.scope || next_project != asset.project.as_deref();
        if moved {
            if kind.0 != "agent" || scope.is_none() || (asset.scope == "project" && !asset.reviewer) {
                return Err(DENIED);
            }
            validate_scope(db, &a, next_scope, next_project)?;
            if db.query_row(
                "SELECT EXISTS(SELECT 1 FROM im_members WHERE kind='agent' AND member=?1 AND active)",
                [&key],
                |row| row.get::<_, bool>(0),
            ).map_err(sql)? {
                return Err(STALE);
            }
        }
        let (mut body, _) = read_version(db, &key, version)?;
        if kind.0 == "skill"
            && body["source"] == "git"
            && p["source"] != "git"
            && ["content", "files", "repository", "commit", "path", "source"]
                .iter()
                .any(|field| p.get(*field).is_some())
        {
            body["source"] = json!("manual");
            for field in ["repository", "commit", "path"] {
                body.as_object_mut().ok_or(INTERNAL)?.remove(field);
            }
        }
        body.as_object_mut()
            .ok_or(INTERNAL)?
            .extend(p.as_object().ok_or(BAD)?.clone());
        if moved {
            if p.get("guest_persona").is_some_and(|value| value != "") {
                return Err(BAD);
            }
            body.as_object_mut().ok_or(INTERNAL)?.remove("guest_persona");
        }
        validate(db, &a, kind, next_scope, next_project, &mut body)?;
        if moved {
            // Keep the identity, never publish earlier versions or memories to a new audience.
            db.execute(
                "UPDATE team_assets SET scope=?2,project=?3,scope_since=head+1 WHERE id=?1",
                params![key,next_scope,next_project],
            ).map_err(sql)?;
            db.execute(
                "UPDATE team_memories SET status='scope_closed',version=version+1,updated=unixepoch()
                 WHERE agent=?1 AND status IN ('active','pending','rejected')",
                [&key],
            ).map_err(sql)?;
            db.execute(
                "UPDATE team_project_agents SET actions='[]',skills='[]',version=version+1 WHERE agent=?1",
                [&key],
            ).map_err(sql)?;
            audit(db, &a, "asset.scope", &key)?;
        }
        store(db, &a, kind, &key, version + 1, &body, kind.0 != "skill")?;
        item(db, &a, &key, kind).map(Json)
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    version: i64,
    action: String,
    target_version: Option<i64>,
    owner_id: Option<String>,
}

async fn action(
    State(team): State<Arc<Team>>,
    a: Actor,
    Extension(kind): Extension<Kind>,
    Path(key): Path<String>,
    Json(p): Json<Action>,
) -> Reply {
    team.tx(&a, |db| {
        let asset = Asset::get(db, &a, &key, kind)?;
        if p.action == "copy" {
            if asset.version(&a)? != p.version || asset.archived || !asset.enabled {
                return Err(STALE);
            }
            let (mut body, published) = read_version(db, &key, p.version)?;
            body.as_object_mut()
                .ok_or(INTERNAL)?
                .remove("guest_persona");
            if !published && asset.owner != a.user {
                return Err(DENIED);
            }
            let scope = if asset.scope == "project" {
                "project"
            } else {
                "personal"
            };
            return create_asset(db, &a, kind, scope, asset.project.as_deref(), body).map(Json);
        }
        let review = p.action == "publish"
            || (asset.owner != a.user
                && matches!(
                    p.action.as_str(),
                    "archive" | "disable" | "enable" | "rollback"
                ));
        asset.check(&a, p.version, review)?;
        match p.action.as_str() {
            "enable" | "disable" | "archive" => {
                let enabled = p.action == "enable";
                db.execute(
                    "UPDATE team_assets SET enabled=?2,archived=?3 WHERE id=?1",
                    params![key, enabled, p.action == "archive"],
                )
                .map_err(sql)?;
                if !enabled || (kind.0 == "agent" && !asset.enabled) {
                    cancel(db, &key)?
                }
            }
            "publish" if kind.0 == "skill" => {
                if asset.released == Some(asset.head) {
                    return Err(STALE);
                }
                let (mut body, _) = read_version(db, &key, asset.head)?;
                validate(
                    db,
                    &a,
                    kind,
                    &asset.scope,
                    asset.project.as_deref(),
                    &mut body,
                )?;
                import::references(&body)?;
                db.execute(
                    "UPDATE team_asset_versions SET reviewed_by=?3 WHERE asset=?1 AND version=?2",
                    params![key, asset.head, a.user],
                )
                .map_err(sql)?;
                db.execute("UPDATE team_assets SET published=head WHERE id=?1", [&key])
                    .map_err(sql)?;
            }
            "rollback" => {
                let target = p.target_version.ok_or(BAD)?;
                if target >= asset.head {
                    return Err(BAD);
                }
                let (mut previous, published) = read_version(db, &key, target)?;
                // Reusing a prior version must not re-open a guest audience.
                previous
                    .as_object_mut()
                    .ok_or(INTERNAL)?
                    .remove("guest_persona");
                if !published {
                    return Err(DENIED);
                }
                validate(
                    db,
                    &a,
                    kind,
                    &asset.scope,
                    asset.project.as_deref(),
                    &mut previous,
                )?;
                if kind.0 == "skill" {
                    import::references(&previous)?;
                }
                store(db, &a, kind, &key, asset.head + 1, &previous, true)?;
            }
            "transfer" => {
                require_recent(db, &a)?;
                let receiver = p.owner_id.as_deref().ok_or(BAD)?;
                if receiver == a.user || asset.scope == "personal" {
                    return Err(DENIED);
                }
                let target = current(db, &a.space, receiver)
                    .map_err(|code| if code == INVALID { HIDDEN } else { code })?;
                validate_scope(db, &target, &asset.scope, asset.project.as_deref())?;
                db.execute(
                    "UPDATE team_assets SET owner=?2 WHERE id=?1",
                    params![key, receiver],
                )
                .map_err(sql)?;
                cancel(db, &key)?;
                audit(db, &a, "asset.transfer", &format!("{key}/{receiver}"))?;
                // The former owner may no longer be allowed to read the draft.
                return Ok(Json(
                    json!({"id":key,"version":asset.head,"owner_id":receiver}),
                ));
            }
            _ => return Err(BAD),
        }
        audit(db, &a, &format!("asset.{}", p.action), &key)?;
        item(db, &a, &key, kind).map(Json)
    })
}

fn references(db: &Connection, a: &Actor, key: &str) -> Res<Vec<Value>> {
    let mut stmt=db.prepare("SELECT s.id,s.kind,v.version,v.body->>'name' FROM team_assets s
        JOIN team_asset_versions v ON v.asset=s.id AND v.version=s.published
        WHERE s.space=?1 AND NOT s.archived AND
        (v.body->>'role_id'=?2 OR EXISTS(SELECT 1 FROM json_each(v.body,'$.skills') WHERE value->>'id'=?2))").map_err(sql)?;
    let rows = stmt
        .query_map(params![a.space, key], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(sql)?;
    let mut list = Vec::new();
    for row in rows {
        let (id, kind, version, name) = row.map_err(sql)?;
        let kind = if kind == "role" {
            Kind("role")
        } else {
            Kind("agent")
        };
        match Asset::get(db, a, &id, kind) {
            Ok(_) => list.push(json!({"id":id,"kind":kind.0,"version":version,"name":name})),
            Err(HIDDEN) => continue,
            Err(e) => return Err(e),
        }
    }
    // A local pin belongs to the project, not to the Agent's public version.
    // In particular, never enumerate unrelated users of the built-in Agent.
    let mut local = db
        .prepare(
            "SELECT g.id,g.name,g.published,p.project,p.version,s.value->>'version'
         FROM team_project_agents p JOIN team_agents g ON g.id=p.agent
         JOIN projects c ON c.id=p.project JOIN project_members m ON m.project=c.id
         JOIN json_each(p.skills) s
         WHERE c.space=?1 AND m.user=?2 AND m.role IN ('owner','admin','developer')
         AND (g.builtin OR g.space=c.space) AND NOT g.archived AND s.value->>'id'=?3",
        )
        .map_err(sql)?;
    let rows = local
        .query_map(params![a.space, a.user, key], |row| {
            Ok(json!({
                "kind":"agent","id":row.get::<_,String>(0)?,"name":row.get::<_,String>(1)?,
                "version":row.get::<_,i64>(2)?,"project_id":row.get::<_,String>(3)?,
                "assignment_version":row.get::<_,i64>(4)?,"skill_version":row.get::<_,i64>(5)?
            }))
        })
        .map_err(sql)?;
    for row in rows {
        list.push(row.map_err(sql)?);
    }
    Ok(list)
}

// The editor exchanges text files only. Never serialize the whole version:
// that would also export owners, related projects, engine and Skill bindings.
fn documents(kind: Kind, body: &Value) -> Res<Vec<(&str, &str)>> {
    if kind.0 == "skill" {
        let mut files = vec![("SKILL.md", body["content"].as_str().ok_or(INTERNAL)?)];
        if let Some(resources) = body["files"].as_array() {
            for file in resources {
                files.push((
                    file["path"].as_str().ok_or(INTERNAL)?,
                    file["content"].as_str().ok_or(INTERNAL)?,
                ));
            }
        }
        return Ok(files);
    }
    Ok(vec![
        ("IDENTITY.md", body["name"].as_str().ok_or(INTERNAL)?),
        ("SOUL.md", body["persona"].as_str().unwrap_or_default()),
        ("AGENTS.md", body["rules"].as_str().unwrap_or_default()),
    ])
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    version: i64,
}

async fn export(
    State(team): State<Arc<Team>>,
    a: Actor,
    Extension(kind): Extension<Kind>,
    Path(key): Path<String>,
    Json(input): Json<Export>,
) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        let asset = Asset::get(db, &a, &key, kind)?;
        if asset.builtin || asset.owner != a.user {
            return Err(DENIED);
        }
        let mut body = asset.body(db, &a, input.version)?;
        if kind.0 == "skill" {
            // Check the current resource and path restrictions even for old versions.
            import::validate(&mut body)?;
        }
        let mut files = Vec::new();
        for (path, text) in documents(kind, &body)? {
            if memory::sensitive(text) || memory::sensitive(path) {
                return Err(DENIED);
            }
            files.push(json!({"path":path,"content":text}));
        }
        audit(db, &a, "asset.export", &format!("{key}/{}", input.version))?;
        Ok(Json(
            json!({"id":key,"version":input.version,"files":files}),
        ))
    })
}

async fn versions(
    State(team): State<Arc<Team>>,
    a: Actor,
    Extension(kind): Extension<Kind>,
    Path(key): Path<String>,
) -> Reply {
    team.read(&a,|db|{
        let asset=Asset::get(db,&a,&key,kind)?;
        let mut stmt=db.prepare("SELECT version FROM team_asset_versions WHERE asset=?1
            AND version>=(SELECT scope_since FROM team_assets WHERE id=?1)
            AND (reviewed_by IS NOT NULL OR ?2) ORDER BY version DESC LIMIT 50").map_err(sql)?;
        let rows=stmt.query_map(params![key,asset.owner==a.user || asset.reviewer],|row|row.get::<_,i64>(0)).map_err(sql)?;
        let mut items=Vec::new();
        for version in rows{
            let mut body=asset.body(db,&a,version.map_err(sql)?)?;
            let mut manifest = Vec::new();
            for (path,text) in documents(kind,&body)? {
                let hash=ring::digest::digest(&ring::digest::SHA256,text.as_bytes()).as_ref().iter()
                    .map(|byte| format!("{byte:02x}")).collect::<String>();
                manifest.push(json!({"path":path,"bytes":text.len(),"sha256":hash}));
            }
            body["file_manifest"]=json!(manifest);
            if let Some(map)=body.as_object_mut(){map.remove("files");}
            items.push(body);
        }
        let refs=references(db,&a,&key)?;
        Ok(Json(json!({"versions":items,"references":refs,"diff":{"before":items.get(1),"after":items.first()}})))
    })
}
