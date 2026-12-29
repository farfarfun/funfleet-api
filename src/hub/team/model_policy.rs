//! Group settings can narrow a project grant, never select a model endpoint.
use super::*;
use std::collections::HashSet;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    version: i64,
    models: Vec<String>,
    discussion_origin: Option<String>,
    allow_guests: bool,
    runner_origins: Vec<String>,
}

pub(super) fn default_model() -> String {
    env::var("FUNFLEET_TEAM_MODEL").unwrap_or_else(|_| "gpt-5.4".into())
}

pub(super) fn models() -> Vec<String> {
    let allowed = env::var("FUNFLEET_TEAM_MODELS").unwrap_or_else(|_| default_model());
    let mut seen = HashSet::new();
    allowed
        .split(',')
        .map(str::trim)
        .filter(|name| valid_model(name) && seen.insert(*name))
        .map(str::to_owned)
        .collect()
}

fn parse_endpoint(variable: &str, suffix: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(&env::var(variable).ok()?).ok()?;
    let local = cfg!(debug_assertions)
        && env::var("FUNFLEET_TEAM_TEST").as_deref() == Ok("1")
        && url.scheme() == "http"
        && url.host_str() == Some("127.0.0.1");
    if (!local && url.scheme() != "https")
        || url.port() == Some(0)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.path().ends_with(suffix)
    {
        return None;
    }
    Some(url)
}

pub(super) fn key() -> Option<String> {
    env::var("FUNFLEET_TEAM_MODEL_KEY")
        .ok()
        .filter(|key| !key.is_empty() && key.bytes().all(|b| b.is_ascii_graphic()))
}

pub(super) fn validate_key(registry: &HashMap<String, Arc<Hub>>) -> Result<(), Error> {
    let Some(key) = key() else {
        return Ok(());
    };
    if registry.contains_key(&key)
        || env::vars_os().any(|(name, value)| {
            value == key.as_str()
                && name.to_str().is_some_and(|name| {
                    name.starts_with("FUNFLEET_CHANNEL_")
                        || matches!(
                            name,
                            "FUNFLEET_OIDC_CLIENT_SECRET"
                                | "FUNFLEET_TEAM_BOOTSTRAP"
                                | "FUNFLEET_TEAM_RUNNER_TOKEN"
                                | "FUNFLEET_WRITE_MODEL_KEY"
                        )
                })
        })
    {
        return Err("reused team model credential".into());
    }
    Ok(())
}

pub(super) fn endpoint() -> Option<reqwest::Url> {
    let url = parse_endpoint("FUNFLEET_TEAM_MODEL_URL", "/responses")?;
    if url.scheme() == "https" {
        key()?;
    }
    Some(url)
}

// A second protocol must not add an implicit recipient for project data.
pub(super) fn chat_endpoint() -> Option<reqwest::Url> {
    let chat = parse_endpoint("FUNFLEET_TEAM_CHAT_URL", "/chat/completions")?;
    (chat.origin() == endpoint()?.origin()).then_some(chat)
}

fn gateway() -> Option<String> {
    endpoint().map(|url| url.origin().ascii_serialization())
}

pub(super) fn runner_origin(origin: &str, testing: bool) -> bool {
    reqwest::Url::parse(origin).is_ok_and(|url| {
        url.origin().ascii_serialization() == origin
            && url.port() != Some(0)
            && if testing {
                url.scheme() == "http" && url.host_str() == Some("127.0.0.1")
            } else {
                url.scheme() == "https"
            }
    })
}

fn load(db: &Connection, project: &str) -> Res<Option<Policy>> {
    let data = db
        .query_row(
            "SELECT policy FROM team_model_policies WHERE project=?1",
            [project],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(sql)?;
    data.map(|s| serde_json::from_str(&s).map_err(|_| INTERNAL))
        .transpose()
}

fn describe(db: &Connection, a: &Actor, project: &str) -> Reply {
    let role = project_role(db, a, project)?;
    if role == "viewer" {
        return Err(FORBIDDEN);
    }
    let available = models();
    let policy = load(db, project)?.unwrap_or_else(|| Policy {
        version: 0,
        models: available.clone(),
        discussion_origin: None,
        allow_guests: true,
        runner_origins: vec![],
    });
    let mut value = json!(policy);
    value["can_manage"] = json!(role == "owner");
    value["available_models"] = json!(available);
    value["gateway"] = json!(gateway());
    Ok(Json(value))
}

pub(super) async fn detail(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(project): Path<String>,
) -> Reply {
    team.read(&a, |db| describe(db, &a, &project))
}

pub(super) async fn update(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(project): Path<String>,
    Json(mut p): Json<Policy>,
) -> Reply {
    team.tx(&a, |db| {
        if project_role(db, &a, &project)? != "owner" {
            return Err(FORBIDDEN);
        }
        require_recent(db, &a)?;
        let version = load(db, &project)?.map_or(0, |p| p.version);
        if version != p.version {
            return Err(CONFLICT);
        }
        let allowed = models();
        if p.models.iter().any(|m| !allowed.contains(m))
            || p.models.iter().collect::<HashSet<_>>().len() != p.models.len()
            || (p.models.is_empty()
                && (p.discussion_origin.is_some() || !p.runner_origins.is_empty()))
            || (p.allow_guests && p.discussion_origin.is_none())
            || (p.discussion_origin.is_some() && p.discussion_origin != gateway())
            || p.runner_origins.len() > 16
            || p.runner_origins.iter().collect::<HashSet<_>>().len() != p.runner_origins.len()
            || p.runner_origins
                .iter()
                .any(|s| !runner_origin(s, team.testing))
        {
            return Err(BAD);
        }
        p.version = version.checked_add(1).ok_or(CONFLICT)?;
        db.execute(
            "INSERT INTO team_model_policies(project,policy) VALUES(?1,?2)
            ON CONFLICT(project) DO UPDATE SET policy=excluded.policy",
            params![project, json!(p).to_string()],
        )
        .map_err(sql)?;
        projects::revise(db, &project, None)?;
        im::reset_model_access(db, &project)?;
        audit(
            db,
            &a,
            "project.model_policy",
            &format!("{project}/{}", p.version),
        )?;
        describe(db, &a, &project)
    })
}

impl Policy {
    fn permits_discussion(&self, access: &im::Access) -> bool {
        self.discussion_origin.is_some()
            && self.discussion_origin == gateway()
            && (access.internal || self.allow_guests)
    }
}

// These two hints are scoped to the caller. The selected Agent, materials
// and execution resource still need their own checks when the user submits.
pub(super) fn room_permissions(db: &Connection, access: &im::Access) -> Res<(bool, bool)> {
    if !access.allow_model {
        return Ok((false, false));
    }
    let available = models();
    let discussion = gateway().is_some() && !available.is_empty();
    let execution = access.internal && !available.is_empty();
    if let Some(project) = &access.project
        && let Some(p) = load(db, project)?
    {
        let enabled = p.models.iter().any(|m| available.contains(m));
        return Ok((
            enabled && p.permits_discussion(access),
            enabled && execution && !p.runner_origins.is_empty(),
        ));
    }
    Ok((discussion, execution))
}

pub(super) fn check_discussion(db: &Connection, a: &Actor, room: &str, model: &str) -> Res<()> {
    let access = im::access(db, a, room)?;
    let available = models();
    if !access.allow_model || available.is_empty() || endpoint().is_none() {
        return Err(FORBIDDEN);
    }
    if let Some(project) = &access.project
        && let Some(p) = load(db, project)?
    {
        if !p.permits_discussion(&access)
            || !p
                .models
                .iter()
                .any(|m| (model.is_empty() || m == model) && available.contains(m))
        {
            return Err(FORBIDDEN);
        }
    }
    Ok(())
}

pub(super) fn check_execution(
    db: &Connection,
    project: &str,
    model: &str,
    provider: Option<&str>,
) -> Res<()> {
    if !models().iter().any(|m| m == model) {
        return Err(FORBIDDEN);
    }
    let Some(p) = load(db, project)? else {
        return Ok(());
    };
    if !p.models.iter().any(|m| m == model)
        || p.runner_origins.is_empty()
        || provider.is_some_and(|origin| !p.runner_origins.iter().any(|v| v == origin))
    {
        return Err(FORBIDDEN);
    }
    Ok(())
}
