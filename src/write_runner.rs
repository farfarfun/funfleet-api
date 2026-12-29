use super::*;
mod response;
mod team;
use axum::{Json, Router, http::StatusCode, routing::post};
use reqwest::{Client, Url};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    env, fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
pub use team::team_runner;

#[derive(Deserialize)]
struct Assignment {
    id: String,
    generation: i64,
    scope: hub::writes::Scope,
    lease: String,
    #[serde(skip)]
    team: Option<team::Gate>,
}

pub(super) struct Config {
    home: PathBuf,
    image: String,
    url: Url,
    key: String,
}

impl Config {
    pub(super) fn load(roots: &BTreeMap<String, PathBuf>) -> Option<Self> {
        let home = PathBuf::from(env::var_os("FUNFLEET_WRITE_ROOT")?);
        let meta = fs::symlink_metadata(&home).ok()?;
        let url = Url::parse(&env::var("FUNFLEET_WRITE_MODEL_URL").ok()?).ok()?;
        let key = env::var("FUNFLEET_WRITE_MODEL_KEY").ok()?;
        if !home.is_absolute()
            || home.canonicalize().ok()? != home
            || !meta.is_dir()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o077 != 0
            || roots
                .values()
                .any(|r| r.starts_with(&home) || home.starts_with(r))
            || home.to_str()?.contains([',', ':'])
            || home.as_os_str().len() > 57
            || !(url.scheme() == "https"
                || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1")))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.path().ends_with("/v1/responses")
            || key.trim().is_empty()
        {
            return None;
        }
        Some(Self {
            home,
            image: env::var("FUNFLEET_WRITE_IMAGE").ok()?,
            url,
            key,
        })
    }
}

// Only this broker holds the provider credential. A task can issue one bounded request.
async fn forward(
    config: Arc<Config>,
    model: String,
    used: Arc<AtomicBool>,
    gate: Option<team::Gate>,
    mut body: Value,
) -> Result<([(&'static str, &'static str); 1], Vec<u8>), StatusCode> {
    let bad = StatusCode::BAD_GATEWAY;
    if body["model"] != model || body["stream"] != true || used.swap(true, Ordering::SeqCst) {
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(gate) = &gate {
        if !body["previous_response_id"].is_null()
            || !body["conversation"].is_null()
            || body["background"] == true
            || !gate.authorized().await
        {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    body["tools"] = json!([]);
    body["tool_choice"] = json!("none");
    body["store"] = json!(false);
    body["max_output_tokens"] = json!(8192);
    let mut relay = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(120));
    if gate.is_some() {
        relay = relay.no_proxy();
    }
    let mut reply = relay
        .build()
        .map_err(|_| bad)?
        .post(config.url.clone())
        .bearer_auth(&config.key)
        .json(&body)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| bad)?;
    let mut bytes = vec![];
    while let Some(part) = reply.chunk().await.map_err(|_| bad)? {
        if bytes.len() + part.len() > 2 * 1024 * 1024 {
            return Err(bad);
        }
        bytes.extend_from_slice(&part);
    }
    if gate.is_some() {
        bytes = response::team_stream(&bytes).ok_or(bad)?;
    }
    Ok(([("content-type", "text/event-stream")], bytes))
}

fn run_name(lease: &str) -> String {
    let hash = ring::digest::digest(&ring::digest::SHA256, lease.as_bytes());
    let id: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("funfleet-{id}")
}

impl Assignment {
    async fn cleanup(&self) -> bool {
        let name = run_name(&self.lease);
        let label = format!("label=funfleet.run={name}");
        for attempt in 0..2 {
            let mut cmd = tokio::process::Command::new("/usr/bin/docker");
            cmd.env_clear()
                .args(["ps", "--all", "--no-trunc", "--quiet", "--filter", &label]);
            let Ok((true, ids)) =
                funfleet_core::capture(cmd, "", 4096, Duration::from_secs(10)).await
            else {
                return false;
            };
            let id = ids.trim();
            if id.is_empty() {
                return true;
            }
            if attempt != 0 || id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return false;
            }
            let mut remove = tokio::process::Command::new("/usr/bin/docker");
            remove.env_clear().args(["rm", "-f", id]);
            if !matches!(
                funfleet_core::capture(remove, "", 4096, Duration::from_secs(15)).await,
                Ok((true, _))
            ) {
                return false;
            }
        }
        false
    }

    async fn recover(&self, config: &Config) -> &'static str {
        if !history::local_id(Agent::Codex, &self.id) || !self.cleanup().await {
            return "unknown";
        }
        let dir = config.home.join(&self.id);
        if !dir.exists() {
            return "absent";
        }
        if dir.is_symlink()
            || fs::read_to_string(dir.join("run")).ok().as_deref() != Some(&run_name(&self.lease))
        {
            return "unknown";
        }
        let _ = fs::remove_file(dir.join("model.sock"));
        if dir.join("base").is_file() {
            "recovered"
        } else {
            "absent"
        }
    }

    async fn report(
        &self,
        client: &Client,
        endpoint: &Url,
        token: &str,
        state: &str,
        dirty: Option<bool>,
    ) -> Result<Value, Error> {
        if let Some(gate) = &self.team {
            if !gate.authorized().await {
                return Err("team authorization ended".into());
            }
            return Ok(json!({"stop":false}));
        }
        let url = endpoint.join(&format!("/api/v2/runner/writes/{}/report", self.id))?;
        let reply = client
            .post(url)
            .bearer_auth(token)
            .json(&json!({"generation":self.generation,
            "lease":self.lease,"state":state,"dirty":dirty}))
            .send()
            .await?
            .error_for_status()?;
        Ok(reply.json().await?)
    }

    async fn execute(
        &self,
        config: Arc<Config>,
        root: &Path,
        client: &Client,
        endpoint: &Url,
        token: &str,
    ) -> Result<&'static str, Error> {
        self.scope.validate().map_err(|_| "invalid scope")?;
        if !history::local_id(Agent::Codex, &self.id)
            || !history::local_id(Agent::Codex, &self.lease)
        {
            return Err("invalid task".into());
        }
        let (meta, content) = if self.team.is_some() {
            team::source(root, &self.scope.path).await
        } else {
            project::write_source(root, &self.scope.path).await
        }
        .ok_or("source unavailable")?;
        if meta["head"] != self.scope.head || meta["digest"] != self.scope.digest {
            return Err("baseline changed".into());
        }
        let dir = config.home.join(&self.id);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        fs::write(dir.join("run"), run_name(&self.lease))?;
        fs::write(dir.join("base"), &content)?;
        let socket = dir.join("model.sock");
        let listener = tokio::net::UnixListener::bind(&socket)?;
        // The parent directory is private. Only the socket is mounted inside the container.
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o666))?;
        let model = self.scope.model.clone().ok_or("missing model")?;
        let mut body = json!({"path":self.scope.path,"content":content,"instruction":self.scope.prompt,"model":model});
        if let Some(gate) = &self.team {
            body["instruction"] = gate.context.clone();
            body["review"] = json!(gate.read_only);
        }
        let used = Arc::new(AtomicBool::new(false));
        let auth = config.clone();
        let gate = self.team.clone();
        let app = Router::new()
            .route(
                "/v1/responses",
                post(move |Json(body): Json<Value>| forward(auth, model, used, gate, body)),
            )
            .layer(axum::extract::DefaultBodyLimit::max(524288));
        let name = run_name(&self.lease);
        let mut cmd = funfleet_core::offline_container(&config.image, &name, false)?;
        cmd.args([
            "--label",
            &format!("funfleet.run={name}"),
            "--mount",
            &format!(
                "type=bind,src={},dst=/model.sock,readonly",
                socket.display()
            ),
            "--entrypoint=/usr/local/bin/node",
            &config.image,
            "-e",
            include_str!("write_worker.cjs"),
        ]);
        let created = funfleet_core::capture(cmd, "", 4096, Duration::from_secs(20)).await;
        let Ok((true, id)) = created else {
            return Ok(if self.cleanup().await {
                "failed"
            } else {
                "unknown"
            });
        };
        let id = id.trim();
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok("unknown");
        }
        if self
            .report(client, endpoint, token, "running", meta["dirty"].as_bool())
            .await
            .is_err()
        {
            return Ok(if self.cleanup().await {
                "failed"
            } else {
                "unknown"
            });
        }
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut start = tokio::process::Command::new("/usr/bin/docker");
        start.env_clear().args(["start", "-ai", id]);
        let payload = body.to_string();
        let result = {
            let run = funfleet_core::capture(start, &payload, 262144, Duration::from_secs(150));
            tokio::pin!(run);
            loop {
                tokio::select! {
                    result=&mut run=>break Some(result),
                    _=tokio::time::sleep(Duration::from_secs(2))=>{
                        if !matches!(self.report(client,endpoint,token,"heartbeat",None).await,Ok(reply) if reply["stop"]==false) {
                            break None;
                        }
                    }
                }
            }
        };
        server.abort();
        let _ = fs::remove_file(socket);
        if !self.cleanup().await {
            return Ok("unknown");
        }
        let Some(result) = result else {
            return Ok("unknown");
        };
        let (ok, output) = result?;
        if !ok {
            return Err("container failed".into());
        }
        let answer: Value = serde_json::from_str(&output)?;
        let text = answer["content"].as_str().ok_or("no result")?;
        if text.len() > 32768 || text.contains('\0') || text == content {
            return Err("invalid or unchanged result".into());
        }
        fs::write(dir.join("candidate"), text)?;
        Ok("review")
    }
}

pub(super) async fn work(
    config: Config,
    roots: &BTreeMap<String, PathBuf>,
    client: &Client,
    endpoint: &Url,
    token: &str,
    ready: Option<&Path>,
) {
    let config = Arc::new(config);
    let url = endpoint.join("/api/v2/runner/writes/claim").unwrap();
    let reconcile = endpoint.join("/api/v2/runner/writes/reconcile").unwrap();
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if ready.is_some_and(|p| !p.exists()) {
            continue;
        }
        if let Ok(reply) = client
            .post(reconcile.clone())
            .bearer_auth(token)
            .send()
            .await
            && let Ok(Some(task)) = reply.json::<Option<Assignment>>().await
        {
            let state = task.recover(&config).await;
            if state != "unknown" {
                let _ = task.report(client, endpoint, token, state, None).await;
            }
            continue;
        }
        let Ok(reply) = client
            .post(url.clone())
            .bearer_auth(token)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
        else {
            continue;
        };
        let Ok(Some(task)) = reply.json::<Option<Assignment>>().await else {
            continue;
        };
        let state = if let Some(root) = roots.get(&task.scope.workspace) {
            task.execute(config.clone(), root, client, endpoint, token)
                .await
                .unwrap_or("failed")
        } else {
            "failed"
        };
        if task
            .report(client, endpoint, token, state, None)
            .await
            .is_err()
        {
            eprintln!("Write outcome not confirmed by Hub");
        }
    }
}

pub(super) async fn review(
    roots: &BTreeMap<String, PathBuf>,
    view: &project::View,
) -> Option<String> {
    let project::View::WriteReview {
        workspace,
        id,
        lease,
        path,
        head,
        digest,
        decision: action,
    } = view
    else {
        return None;
    };
    if !history::local_id(Agent::Codex, id)
        || !history::local_id(Agent::Codex, lease)
        || !project::writable_path(path)
    {
        return None;
    }
    let config = Config::load(roots)?;
    let dir = config.home.join(id);
    let mut reply = json!({"action":action,"copyId":id,"path":path});
    let run = run_name(lease);
    if dir.is_symlink() {
        return None;
    }
    if action == "discard" && !dir.try_exists().ok()? {
        return Some(reply.to_string());
    }
    if project::read_regular(&dir, "run", 100).ok()? != run.as_bytes() {
        return None;
    }
    match action.as_str() {
        "discard" => {
            // A failed cleanup must leave the ownership marker and any unexpected data intact.
            for entry in fs::read_dir(&dir).ok()? {
                let entry = entry.ok()?;
                if !matches!(
                    entry.file_name().to_str()?,
                    "candidate" | "base" | "model.sock" | "run"
                ) || entry.file_type().ok()?.is_dir()
                {
                    return None;
                }
            }
            for file in ["candidate", "base", "model.sock"] {
                let target = dir.join(file);
                match fs::remove_file(target) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return None,
                }
            }
            fs::remove_file(dir.join("run")).ok()?;
            fs::remove_dir(dir).ok()?;
        }
        "diff" | "keep" => {
            let base = project::read_regular(&dir, "base", 32768).ok()?;
            if project::digest(&base) != *digest {
                return None;
            }
            let candidate = dir.join("candidate");
            if candidate.is_symlink() {
                return None;
            }
            let mut diff = String::new();
            if candidate.try_exists().ok()? {
                project::read_regular(&dir, "candidate", 32768).ok()?;
                let mut git = project::git(&dir);
                git.kill_on_drop(true).args([
                    "diff",
                    "--no-index",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--",
                    "base",
                    "candidate",
                ]);
                let out = tokio::time::timeout(Duration::from_secs(5), git.output())
                    .await
                    .ok()?
                    .ok()?;
                if !matches!(out.status.code(), Some(0 | 1)) {
                    return None;
                }
                diff = String::from_utf8(out.stdout).ok()?;
            }
            let drift = project::write_source(roots.get(workspace)?, path)
                .await
                .is_none_or(|(meta, _)| meta["head"] != *head || meta["digest"] != *digest);
            reply["diff"] = json!(diff);
            reply["drift"] = json!(drift);
        }
        _ => return None,
    }
    Some(reply.to_string())
}
