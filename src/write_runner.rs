use super::*;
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

#[derive(Deserialize)]
struct Assignment {
    id: String,
    generation: i64,
    scope: hub::writes::Scope,
    lease: String,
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
    mut body: Value,
) -> Result<([(&'static str, &'static str); 1], Vec<u8>), StatusCode> {
    let bad = StatusCode::BAD_GATEWAY;
    if body["model"] != model || body["stream"] != true || used.swap(true, Ordering::SeqCst) {
        return Err(StatusCode::FORBIDDEN);
    }
    body["tools"] = json!([]);
    body["tool_choice"] = json!("none");
    body["store"] = json!(false);
    body["max_output_tokens"] = json!(8192);
    let mut reply = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(120))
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
    Ok(([("content-type", "text/event-stream")], bytes))
}

impl Assignment {
    fn name(&self) -> String {
        let hash = ring::digest::digest(&ring::digest::SHA256, self.lease.as_bytes());
        let id: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        format!("funfleet-{id}")
    }

    async fn cleanup(&self) -> bool {
        let name = self.name();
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
            || fs::read_to_string(dir.join("run")).ok().as_deref() != Some(&self.name())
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
        let (meta, content) = project::write_source(root, &self.scope.path)
            .await
            .ok_or("source unavailable")?;
        if meta["head"] != self.scope.head || meta["digest"] != self.scope.digest {
            return Err("baseline changed".into());
        }
        let dir = config.home.join(&self.id);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        fs::write(dir.join("run"), self.name())?;
        fs::write(dir.join("base"), &content)?;
        let socket = dir.join("model.sock");
        let listener = tokio::net::UnixListener::bind(&socket)?;
        // The parent directory is private. Only the socket is mounted inside the container.
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o666))?;
        let model = self.scope.model.clone().ok_or("missing model")?;
        let body = json!({"path":self.scope.path,"content":content,"instruction":self.scope.prompt,"model":model});
        let used = Arc::new(AtomicBool::new(false));
        let auth = config.clone();
        let app = Router::new()
            .route(
                "/v1/responses",
                post(move |Json(body): Json<Value>| forward(auth, model, used, body)),
            )
            .layer(axum::extract::DefaultBodyLimit::max(524288));
        let name = self.name();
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
