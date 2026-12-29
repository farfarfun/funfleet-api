use super::*;
use axum::extract::State;

const BAD: StatusCode = StatusCode::BAD_REQUEST;

pub(super) fn enabled(db: &Connection) -> Result<bool, StatusCode> {
    db.query_row("SELECT enabled FROM pr_awareness WHERE id=1", [], |r| {
        r.get(0)
    })
    .map_err(|_| INTERNAL)
}

pub(super) fn check(registry: &Registry) -> Result<(), StatusCode> {
    let owner = registry.values().find(|hub| hub.owner).ok_or(INTERNAL)?;
    let db = owner.lock()?;
    if enabled(&db)? {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

pub fn github_pr(input: &str) -> Option<(String, u64)> {
    let input = input.trim();
    let (repo, number) = if let Some(path) = input.strip_prefix("https://github.com/") {
        let path = path.split(['?', '#']).next()?;
        path.strip_suffix('/')
            .unwrap_or(path)
            .split_once("/pull/")?
    } else {
        let (slug, n) = input.split_once('#')?;
        let n = n.trim();
        (
            slug.trim(),
            if n.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("PR")) {
                n[2..].trim()
            } else {
                n
            },
        )
    };
    let (owner, name) = repo.split_once('/')?;
    if repo.len() > 140
        || [owner, name].iter().any(|s| {
            matches!(*s, "" | "." | "..")
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
        || !number.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let n = number.parse::<u64>().ok()?;
    (1..=9007199254740991)
        .contains(&n)
        .then(|| (repo.to_owned(), n))
}

pub(super) fn read(db: &Connection, id: &str) -> Result<Vec<Value>, StatusCode> {
    let data:String=db.query_row("SELECT coalesce((SELECT body FROM external_refs WHERE thread=?1),'[]') FROM sessions WHERE id=?1 AND thread=id",[id],|r|r.get(0)).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::NOT_FOUND)?;
    serde_json::from_str(&data).map_err(|_| INTERNAL)
}

fn same(a: &Value, b: &Value) -> bool {
    a["number"] == b["number"]
        && a["repo"]
            .as_str()
            .is_some_and(|r| r.eq_ignore_ascii_case(b["repo"].as_str().unwrap_or_default()))
}

fn build(repo: String, number: u64, role: &str, source: &str) -> Value {
    json!({"kind":"github_pr","repo":repo,"number":number,"url":format!("https://github.com/{repo}/pull/{number}"),
        "role":role,"source":source,"linkedAt":time::OffsetDateTime::now_utc().unix_timestamp_nanos()/1000000})
}

fn save(hub: &Hub, db: &Connection, id: &str, refs: Vec<Value>) -> Reply {
    if refs.len() > 32 {
        return Err(BAD);
    }
    db.execute("INSERT INTO external_refs VALUES(?1,?2) ON CONFLICT(thread) DO UPDATE SET body=excluded.body",params![id,json!(refs).to_string()]).map_err(|_|INTERNAL)?;
    hub.notify();
    Ok(Json(json!({"ok":true,"externalRefs":refs})))
}

fn upsert(hub: &Hub, db: &Connection, id: &str, mut item: Value) -> Reply {
    let mut refs = read(db, id)?;
    if let Some(old) = refs.iter().find(|v| same(v, &item)) {
        item["repo"] = old["repo"].clone();
        item["url"] = old["url"].clone();
    }
    refs.retain(|v| !same(v, &item) && (v["role"] != "primary" || item["role"] != "primary"));
    refs.push(item);
    save(hub, db, id, refs)
}

pub(super) fn link(hub: &Hub, db: &Connection, id: &str, args: &Value) -> Reply {
    if args.as_object().is_none_or(|m| m.len() != 1) {
        return Err(BAD);
    }
    let (repo, n) = github_pr(args["input"].as_str().ok_or(BAD)?).ok_or(BAD)?;
    let _ = upsert(hub, db, id, build(repo, n, "primary", "agent"))?;
    Ok(Json(json!({"sessionId":id})))
}

pub(super) async fn get(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    Ok(Json(json!({"externalRefs":read(&db,&id)?})))
}

fn user_ref(item: &Value) -> Result<Value, StatusCode> {
    let (repo, n) = github_pr(
        item["url"]
            .as_str()
            .filter(|s| s.starts_with("https://github.com/"))
            .ok_or(BAD)?,
    )
    .ok_or(BAD)?;
    let role = item["role"]
        .as_str()
        .filter(|v| matches!(*v, "primary" | "secondary"))
        .ok_or(BAD)?;
    if item["kind"] != "github_pr" || item["number"] != n || item["repo"] != repo {
        return Err(BAD);
    }
    Ok(build(repo, n, role, "user"))
}

pub(super) async fn put(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    check(&registry)?;
    let mut refs = Vec::new();
    for raw in input["externalRefs"]
        .as_array()
        .filter(|a| a.len() <= 32)
        .ok_or(BAD)?
    {
        let item = user_ref(raw)?;
        if refs
            .iter()
            .any(|v| same(v, &item) || (item["role"] == "primary" && v["role"] == "primary"))
        {
            return Err(BAD);
        }
        refs.push(item);
    }
    let db = hub.lock()?;
    read(&db, &id)?;
    save(&hub, &db, &id, refs)
}

pub(super) async fn add(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    check(&registry)?;
    let item = user_ref(&input["ref"])?;
    let db = hub.lock()?;
    upsert(&hub, &db, &id, item)
}

pub(super) async fn remove(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Reply {
    hub.authorize(&h)?;
    check(&registry)?;
    let db = hub.lock()?;
    let mut refs = read(&db, &id)?;
    refs.retain(|v| v["role"] != "primary");
    save(&hub, &db, &id, refs)
}

pub(super) async fn primary(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    check(&registry)?;
    let expected = input.get("expected").ok_or(BAD)?;
    let change = input.get("input").ok_or(BAD)?;
    let db = hub.lock()?;
    let mut refs = read(&db, &id)?;
    let current = refs.iter().find(|v| v["role"] == "primary");
    if current.map(|v| &v["url"]).unwrap_or(&Value::Null) != expected {
        return Err(StatusCode::CONFLICT);
    }
    if change.is_null() {
        refs.retain(|v| v["role"] != "primary");
        return save(&hub, &db, &id, refs);
    }
    let (repo, n) = github_pr(change.as_str().ok_or(BAD)?).ok_or(BAD)?;
    upsert(&hub, &db, &id, build(repo, n, "primary", "user"))
}
