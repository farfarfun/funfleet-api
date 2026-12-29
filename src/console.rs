mod activity;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod watch;
mod writes;
use super::*;
use serde_json::{Value, json};

#[derive(Debug)]
pub struct InactivePeer;
impl std::fmt::Display for InactivePeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("inactive session, use --wake to resume")
    }
}
impl std::error::Error for InactivePeer {}

#[derive(Debug)]
struct ResumeFailed;
impl std::fmt::Display for ResumeFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("could not resume inactive session, no message queued")
    }
}
impl std::error::Error for ResumeFailed {}

#[derive(Default)]
pub struct SpawnOptions<'a> {
    pub agent: Option<&'a str>,
    pub parent: Option<&'a str>,
    pub workspace: Option<&'a str>,
    pub model: Option<&'a str>,
    pub effort: Option<&'a str>,
    pub worktree: bool,
    pub wait: Option<std::time::Duration>,
    pub permission_mode: Option<&'a str>,
}

pub struct Console {
    peer: bool,
    client: reqwest::Client,
    base: reqwest::Url,
    token: String,
}

fn session_prefix(raw: &str) -> Result<String, Error> {
    const HINT: &str = ". HAPI hub peer - call inspect_peer with that session id; do not Grep/Glob/Read /sessions/ as a local file.";
    let text = raw.strip_suffix(HINT).unwrap_or(raw);
    if !text.contains("/sessions/") {
        return Ok(text.to_owned());
    }
    // A copied title may itself mention a different session.
    let mut paths = text;
    if let Some(copy) = text.strip_prefix("See session ")
        && let Some(copy) = copy.strip_suffix(") for context")
        && let Some((title, path)) = copy.rsplit_once("\" (")
        && serde_json::from_str::<String>(&format!("{title}\"")).is_ok()
        && !path.contains(')')
    {
        paths = path;
    }
    let mut prefix = String::new();
    for (i, marker) in paths.match_indices("/sessions/") {
        let tail = &paths[i + marker.len()..];
        let segment = tail
            .split(|c: char| c.is_whitespace() || "/?#)]\"'".contains(c))
            .next()
            .unwrap_or("");
        let decoded = percent_encoding::percent_decode_str(segment).decode_utf8()?;
        let id = decoded.trim_end_matches(['.', ',', ';', ':', '!', '?']);
        if !(8..=200).contains(&id.len())
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("invalid session citation".into());
        }
        if !prefix.is_empty() && prefix != id {
            return Err("multiple session citations".into());
        }
        prefix = id.to_owned();
    }
    Ok(prefix)
}

impl Console {
    pub fn spawn_exit_code(error: &(dyn std::error::Error + 'static)) -> i32 {
        if error
            .downcast_ref::<reqwest::Error>()
            .and_then(|e| e.status())
            == Some(reqwest::StatusCode::CONFLICT)
        {
            return 3;
        }
        Self::peer_exit_code(error)
    }

    pub fn peer_exit_code(error: &(dyn std::error::Error + 'static)) -> i32 {
        if error.is::<ResumeFailed>() {
            return 3;
        }
        if error.is::<InactivePeer>() {
            return 5;
        }
        if let Some(http) = error.downcast_ref::<reqwest::Error>() {
            return match http.status().map(|s| s.as_u16()) {
                Some(400 | 401 | 403 | 404) => 2,
                _ => 4,
            };
        }
        if error.downcast_ref::<std::io::Error>().is_some_and(|e| {
            matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::InvalidData
                    | std::io::ErrorKind::Other
            )
        }) {
            return 4;
        }
        2
    }

    pub fn connect() -> Result<Self, Error> {
        let (client, base) = runner::connection()?;
        let peer = std::env::var_os("FUNFLEET_PEER_TOKEN").is_some();
        let token = if peer {
            std::env::var("FUNFLEET_PEER_TOKEN")?
        } else {
            match std::env::var("FUNFLEET_TOKEN") {
                Ok(value) => value,
                #[cfg(any(unix, windows))]
                Err(std::env::VarError::NotPresent)
                    if std::env::var_os("FUNFLEET_NO_SAVED_AUTH").is_none() =>
                {
                    super::local_auth::saved(&base.origin().ascii_serialization())?
                        .ok_or("set FUNFLEET_TOKEN or use funfleet auth login")?
                }
                Err(e) => return Err(e.into()),
            }
        };
        Ok(Self {
            peer,
            client,
            base,
            token,
        })
    }

    async fn peer_call(&self, name: &str, args: Value) -> Result<Value, Error> {
        if !self.peer {
            return Err("requires a task credential".into());
        }
        let response = self
            .client
            .post(self.base.join("/api/v1/peer")?)
            .bearer_auth(&self.token)
            .json(&json!({"name":name,"arguments":args}))
            .send()
            .await?;
        if name == "ping_peer"
            && args["wake"] == true
            && response.status() == reqwest::StatusCode::FAILED_DEPENDENCY
        {
            return Err(ResumeFailed.into());
        }
        if name == "ping_peer"
            && response.status() == reqwest::StatusCode::CONFLICT
            && args["wake"] != true
        {
            return Err(InactivePeer.into());
        }
        Ok(response.error_for_status()?.json().await?)
    }

    async fn resolve_session(&self, raw: &str) -> Result<String, Error> {
        let normalized = session_prefix(raw.trim())?;
        let prefix = normalized.as_str();
        if prefix.is_empty() || prefix.len() > 200 {
            return Err("invalid session prefix".into());
        }
        if uuid::Uuid::parse_str(prefix).is_ok_and(|id| id.to_string() == prefix) {
            return Ok(prefix.to_owned());
        }
        if self.peer {
            let data = self
                .peer_call("resolve_peer", json!({"prefix":prefix}))
                .await?;
            return Ok(data["id"].as_str().ok_or("missing peer id")?.to_owned());
        }
        let list: Value = self
            .client
            .get(self.base.join("/api/sessions")?)
            .bearer_auth(&self.token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let mut matches = list["sessions"]
            .as_array()
            .ok_or("missing session list")?
            .iter()
            .filter_map(|s| s["id"].as_str())
            .filter(|id| id.starts_with(prefix));
        let first = matches.next().ok_or("session not found")?;
        let mut ambiguous = false;
        for id in matches {
            if id == prefix {
                return Ok(id.to_owned());
            }
            ambiguous = true;
        }
        if first != prefix && ambiguous {
            return Err("ambiguous session prefix".into());
        }
        Ok(first.to_owned())
    }

    pub async fn set_mode(&self, prefix: &str, mode: &str) -> Result<String, Error> {
        if self.peer
            || prefix.is_empty()
            || prefix.starts_with('-')
            || !matches!(mode, "default" | "plan")
        {
            return Err(
                "requires console credentials and a Claude or OpenCode session with mode default or plan"
                    .into(),
            );
        }
        let id = self.resolve_session(prefix).await?;
        let mut url = self.base.join("/api/sessions")?;
        url.path_segments_mut()
            .map_err(|_| "invalid Hub URL")?
            .push(&id)
            .push("permission-mode");
        let response = self
            .client
            .post(url)
            .bearer_auth(&self.token)
            .json(&json!({"mode":mode}))
            .send()
            .await?;
        if response.status() == reqwest::StatusCode::CONFLICT {
            return Err(std::io::Error::other(
                "mode requires an idle session and an online runner with mode support",
            )
            .into());
        }
        let result: Value = response.error_for_status()?.json().await?;
        if result["ok"] != true {
            return Err(std::io::Error::other("mode change not confirmed").into());
        }
        Ok(id.to_owned())
    }

    pub async fn inline_media_status(&self) -> Result<u64, Error> {
        self.peer_call("display_links_status", json!({})).await?["remaining"]
            .as_u64()
            .ok_or_else(|| "invalid display-links status".into())
    }

    pub async fn display_link(&self, href: &str, title: Option<&str>) -> Result<(), Error> {
        self.peer_call("display_links", json!({"href":href,"title":title}))
            .await?;
        Ok(())
    }

    pub async fn link_pr(&self, input: &str) -> Result<String, Error> {
        let response = self.peer_call("link_pr", json!({"input":input})).await?;
        Ok(response["sessionId"]
            .as_str()
            .ok_or("missing session id")?
            .to_owned())
    }

    pub async fn spawn_member(&self, title: &str, prompt: &str) -> Result<String, Error> {
        self.spawn_with_receipt(title, prompt, false).await
    }

    pub async fn spawn_with_receipt(
        &self,
        title: &str,
        prompt: &str,
        receipt: bool,
    ) -> Result<String, Error> {
        self.spawn_receipt(title, prompt, receipt.then_some("hub"))
            .await
    }

    pub async fn spawn_receipt(
        &self,
        title: &str,
        prompt: &str,
        receipt: Option<&str>,
    ) -> Result<String, Error> {
        self.peer_message(
            "spawn_peer",
            json!({"name":title,"message":prompt}),
            receipt,
        )
        .await
    }

    async fn peer_message(
        &self,
        name: &str,
        mut args: Value,
        receipt: Option<&str>,
    ) -> Result<String, Error> {
        if let Some(via) = receipt {
            args["replyVia"] = json!(via);
        }
        let mut sent = self.peer_call(name, args).await?;
        if let Some(task) = sent.as_object_mut().and_then(|m| m.remove("watchTask")) {
            let end = tokio::time::Instant::now() + std::time::Duration::from_secs(21600);
            loop {
                let reply = self
                    .peer_call("collect_reply", json!({"task":task}))
                    .await?;
                if reply["waiting"] != true {
                    sent["receipt"] = reply["receipt"].clone();
                    sent["peerState"] = reply["peerState"].clone();
                    break;
                }
                if tokio::time::Instant::now() >= end {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "reply wait expired, inspect the peer before retrying",
                    )
                    .into());
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
        Ok(sent.to_string())
    }

    async fn fleet(&self, params: &[(&str, &str)]) -> Result<Value, Error> {
        Ok(self
            .client
            .get(self.base.join("/api/v1/fleet")?)
            .bearer_auth(&self.token)
            .query(&[("compact", "true")])
            .query(params)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    pub async fn list(&self, query: &str, active: bool) -> Result<String, Error> {
        self.list_limit(query, active, if self.peer { 30 } else { 40 })
            .await
    }
    pub async fn list_limit(
        &self,
        query: &str,
        active: bool,
        limit: usize,
    ) -> Result<String, Error> {
        if !(1..=100).contains(&limit) || query.len() > 200 {
            return Err("expected 1–100 results and at most 200 query bytes".into());
        }
        if self.peer {
            let data = if query.is_empty() {
                self.peer_call(
                    "list_peers",
                    json!({"includeInactive":!active,"limit":limit}),
                )
                .await?
            } else {
                self.peer_call("search_peers", json!({"query":query,"limit":limit}))
                    .await?
            };
            return Ok(data["sessions"].to_string());
        }
        let data = self
            .fleet(&[
                ("q", query),
                ("limit", &limit.to_string()),
                ("active", if active { "true" } else { "false" }),
            ])
            .await?;
        Ok(data["sessions"].to_string())
    }

    async fn lookup(&self, id: &str) -> Result<Value, Error> {
        self.view(id, false).await
    }
    async fn view(&self, id: &str, terminal: bool) -> Result<Value, Error> {
        let data = self.fleet(&[("thread", id), ("exact", id)]).await?;
        if data["sessions"][0]["thread"] != id {
            return Err("session not found".into());
        }
        let mut view = json!({"session":data["sessions"][0],"messages":data["messages"]});
        if terminal {
            view["approval"] = data["approvals"]
                .as_array()
                .and_then(|rows| {
                    rows.iter()
                        .find(|a| a["thread"] == id && a["afterTurn"] != 1)
                })
                .cloned()
                .unwrap_or(Value::Null);
        }
        Ok(view)
    }

    pub async fn inspect(&self, id: &str) -> Result<String, Error> {
        self.inspect_limit(id, 30).await
    }

    pub async fn inspect_limit(&self, id: &str, limit: usize) -> Result<String, Error> {
        if !(1..=100).contains(&limit) {
            return Err("limit must be between 1 and 100".into());
        }
        let resolved = self.resolve_session(id).await?;
        let id = resolved.as_str();
        if self.peer {
            return Ok(self
                .peer_call("inspect_peer", json!({"sessionId":id,"limit":limit}))
                .await?
                .to_string());
        }
        let mut result = self.lookup(id).await?;
        let messages = result["messages"].as_array_mut().ok_or("invalid history")?;
        while messages.len() < limit && !messages.is_empty() && messages.len() % 40 == 0 {
            let before = messages.last().unwrap()["seq"]
                .as_i64()
                .ok_or("invalid cursor")?;
            let page = self
                .fleet(&[
                    ("thread", id),
                    ("exact", id),
                    ("before", &before.to_string()),
                ])
                .await?;
            let rows = page["messages"].as_array().ok_or("invalid history")?;
            if rows.is_empty() {
                break;
            }
            messages.extend(rows.iter().cloned());
        }
        messages.truncate(limit);
        Ok(result.to_string())
    }

    async fn send(&self, mut body: Value) -> Result<String, Error> {
        body["id"] = json!(uuid::Uuid::new_v4().to_string());
        let result: Value = self
            .client
            .post(self.base.join("/api/v1/sessions")?)
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(result.to_string())
    }

    pub async fn ping(&self, id: &str, prompt: &str, wake: bool) -> Result<String, Error> {
        self.deliver(id, prompt, wake, "auto", false).await
    }

    pub async fn deliver(
        &self,
        id: &str,
        prompt: &str,
        wake: bool,
        mode: &str,
        receipt: bool,
    ) -> Result<String, Error> {
        self.deliver_receipt(id, prompt, wake, mode, receipt.then_some("hub"))
            .await
    }

    pub async fn deliver_receipt(
        &self,
        id: &str,
        prompt: &str,
        wake: bool,
        mode: &str,
        receipt: Option<&str>,
    ) -> Result<String, Error> {
        if !matches!(mode, "auto" | "steer" | "queue") {
            return Err("invalid delivery mode".into());
        }
        let resolved = self.resolve_session(id).await?;
        let id = resolved.as_str();
        if self.peer {
            let args = json!({"sessionId":id,"message":prompt,"wake":wake,"deliveryMode":mode});
            return self.peer_message("ping_peer", args, receipt).await;
        }
        if receipt.is_some() {
            return Err("receipt requires a task credential".into());
        }
        let info = self.lookup(id).await?;
        let target = &info["session"];
        if !wake && target["active"] != 1 {
            return Err(InactivePeer.into());
        }
        if mode != "queue"
            && prompt.len() <= 4096
            && let Some(turn) = info["messages"].as_array().and_then(|rows| {
                rows.iter()
                    .find(|r| r["state"] == "running" && r["steerable"] == 1)
            })
        {
            let task = uuid::Uuid::parse_str(turn["id"].as_str().ok_or("missing task")?)?;
            let key = uuid::Uuid::new_v4().to_string();
            let response = self
                .client
                .post(self.base.join(&format!("/api/v1/sessions/{task}/steer"))?)
                .bearer_auth(&self.token)
                .json(&json!({"id":key,"text":prompt}))
                .send()
                .await?;
            if response.status().is_success() {
                return Ok(
                    json!({"id":key,"sessionId":id,"deliveryMode":"steer","state":"pending"})
                        .to_string(),
                );
            }
            if response.status() != reqwest::StatusCode::CONFLICT {
                return Err(std::io::Error::other("steer not confirmed").into());
            }
        }
        if mode == "steer" {
            return Err("cannot steer this turn".into());
        }
        let result = self.send(json!({"thread":id,"machine":target["machine"],"workspace":target["workspace"],"agent":target["agent"],"prompt":prompt})).await;
        if wake
            && target["active"] == 0
            && let Err(error) = &result
            && error
                .downcast_ref::<reqwest::Error>()
                .and_then(|e| e.status())
                == Some(reqwest::StatusCode::CONFLICT)
        {
            return Err(ResumeFailed.into());
        }
        result
    }

    pub async fn spawn(
        &self,
        machine: &str,
        agent: Option<&str>,
        title: &str,
        parent: Option<&str>,
        prompt: &str,
    ) -> Result<String, Error> {
        self.spawn_with_options(
            machine,
            title,
            prompt,
            SpawnOptions {
                agent,
                parent,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn spawn_with_options(
        &self,
        machine: &str,
        title: &str,
        prompt: &str,
        options: SpawnOptions<'_>,
    ) -> Result<String, Error> {
        let settings: Value = self
            .client
            .get(self.base.join("/api/hub-settings")?)
            .bearer_auth(&self.token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let defaults = &settings["peerSpawnDefaults"];
        let agent = options
            .agent
            .or_else(|| defaults["agent"].as_str())
            .ok_or("no default agent")?;
        let model = options.model.or_else(|| defaults["models"][agent].as_str());
        let mut input = json!({"parentSessionId":options.parent,"model":model,"machine":machine,"agent":agent,
            "title":title,"prompt":prompt,"effort":options.effort,"workspace":options.workspace,
            "worktreeName":options.worktree.then_some("peer")});
        let mode = options
            .permission_mode
            .or_else(|| defaults["permissionMode"].as_str());
        match mode {
            Some("plan") if matches!(agent, "claude" | "opencode") => {
                input["launchPlan"] = json!(true)
            }
            Some("default") | None => (),
            Some("plan") if options.agent.is_some() && options.permission_mode.is_none() => (),
            _ => return Err("unsupported permission mode for this agent".into()),
        }
        let result = self.send(input).await?;
        let response: Value = serde_json::from_str(&result)?;
        let id = response["thread"]
            .as_str()
            .ok_or("missing spawned session id")?;
        let linked = options
            .parent
            .map(|parent| format!("## Parent\n[Parent](/sessions/{parent})\n\n{prompt}"));
        let verify = async {
            loop {
                if let Ok(view) = self.lookup(id).await
                    && view["messages"].as_array().is_some_and(|rows| {
                        rows.iter().any(|row| {
                            row["id"] == id
                                && row["prompt"].as_str().is_some_and(|body| {
                                    body == prompt || linked.as_deref() == Some(body)
                                })
                        })
                    })
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        };
        tokio::time::timeout(
            options.wait.unwrap_or(std::time::Duration::from_secs(60)),
            verify,
        )
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("could not verify first message, inspect session {id} before retrying"),
            )
        })?;
        Ok(result)
    }
}

impl Console {
    fn jobs_url(&self, thread: &str, key: Option<&str>) -> Result<reqwest::Url, Error> {
        uuid::Uuid::parse_str(thread)?;
        let mut url = self.base.join(&format!("/api/sessions/{thread}/jobs"))?;
        if let Some(key) = key {
            if matches!(key, "" | "." | "..") || key.contains(['/', '\\']) {
                return Err("invalid job key".into());
            }
            url.path_segments_mut()
                .map_err(|_| "invalid Hub URL")?
                .push(key);
        }
        Ok(url)
    }

    async fn jobs(&self, thread: &str) -> Result<Value, Error> {
        Ok(self
            .client
            .get(self.jobs_url(thread, None)?)
            .bearer_auth(&self.token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    pub async fn list_jobs(&self, thread: &str) -> Result<String, Error> {
        Ok(self.jobs(thread).await?.to_string())
    }

    pub async fn run_job(
        &self,
        thread: &str,
        key: &str,
        label: &str,
        args: &[&str],
    ) -> Result<(), Error> {
        self.run_with_options(
            thread,
            key,
            &["--label", label, "--progress", "unknown"],
            args,
        )
        .await
    }
    pub async fn run_with_options(
        &self,
        thread: &str,
        key: &str,
        options: &[&str],
        args: &[&str],
    ) -> Result<(), Error> {
        self.supervise_job(thread, key, options, args, false).await
    }

    pub async fn supervise_job(
        &self,
        thread: &str,
        key: &str,
        options: &[&str],
        args: &[&str],
        detached: bool,
    ) -> Result<(), Error> {
        let (program, args) = args.split_first().ok_or("missing job command")?;
        let mut inferred = options.to_vec();
        let deadline;
        if std::path::Path::new(program)
            .file_name()
            .is_some_and(|n| n == "sleep")
            && !args.is_empty()
            && args.iter().all(|n| n.parse::<u32>().is_ok())
        {
            if options
                .windows(2)
                .any(|pair| pair == ["--progress", "unknown"])
            {
                return Err("numeric sleep requires countdown progress".into());
            }
            if !options.contains(&"--progress") && !options.contains(&"--until") {
                let seconds: u64 = args
                    .iter()
                    .map(|n| u64::from(n.parse::<u32>().unwrap()))
                    .sum();
                deadline = format!("{seconds}s");
                inferred.extend(["--progress", "until", "--until", &deadline]);
            }
        }
        self.monitor_job(thread, key, &inferred, async {
            let mut command = tokio::process::Command::new(*program);
            if detached {
                use std::io::{Read, Write, stderr, stdin, stdout};
                // Only the supervisor may write to the registration pipe.
                command.stdout(std::process::Stdio::from(stderr()));
                eprintln!("[funfleet job run] registered");
                stdout().write_all(b"registered\n")?;
                stdout().flush()?;
                // EOF before the parent's acknowledgement cancels the launch.
                let mut ack = [0; 6];
                stdin().read_exact(&mut ack)?;
                if &ack != b"start\n" {
                    return Err("job launch cancelled".into());
                }
                command.stdin(std::process::Stdio::null());
            }
            runner::clear_hub_credentials(&mut command);
            let mut child = command.args(args).kill_on_drop(true).spawn()?;
            let status = child.wait().await?;
            if !status.success() {
                return Err(format!("job exited with {status}").into());
            }
            Ok(())
        })
        .await
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub async fn attach_job(
        &self,
        thread: &str,
        key: &str,
        pid: u32,
        options: &[&str],
    ) -> Result<(), Error> {
        if pid == 0 || pid == std::process::id() {
            return Err("invalid target pid".into());
        }
        let running = watch::process(pid)?;
        if !running()? {
            return Err("target process is not running".into());
        }
        self.monitor_job(thread, key, options, async {
            while running()? {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            eprintln!("Attached process exited, exit code unknown");
            Ok(())
        })
        .await
    }

    async fn monitor_job(
        &self,
        thread: &str,
        key: &str,
        options: &[&str],
        work: impl Future<Output = Result<(), Error>>,
    ) -> Result<(), Error> {
        let (mut body, end, wake) = job_options("run", options)?;
        if body.get("status").is_some() || body.get("runId").is_some() {
            return Err("run controls its own status and id".into());
        }
        let url = self.jobs_url(thread, Some(key))?;
        let prior = self.jobs(thread).await?;
        let previous = prior["jobs"]
            .as_array()
            .ok_or("missing jobs")?
            .iter()
            .find(|j| j["key"] == key)
            .map(|j| &j["runId"]);
        let run = uuid::Uuid::new_v4().to_string();
        if wake {
            body["wakeOnTerminal"] = json!(true);
        }
        body["runId"] = json!(run);
        body["replaceFromRunId"] = json!(previous);
        self.client
            .put(url.clone())
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        let patch = |body: Value| {
            self.client
                .patch(url.clone())
                .bearer_auth(&self.token)
                .json(&body)
                .send()
        };
        tokio::pin!(work);
        let result = loop {
            tokio::select! {
                result=&mut work=>break result,
                _=tokio::time::sleep(std::time::Duration::from_secs(30))=>{
                    let mut heartbeat=json!({"expectedRunId":run});
                    if let Some(end)=end{heartbeat["remaining"]=json!((end-now_ms()).max(0) as f64/1000.0);}
                    if !patch(heartbeat).await.is_ok_and(|r|r.status().is_success()){
                        eprintln!("Job heartbeat not acknowledged");
                    }
                }
            }
        };
        let success = result.is_ok();
        let terminal = json!({"expectedRunId":run,"status":if success{"completed"}else{"failed"}});
        let started = std::time::Instant::now();
        loop {
            let result = patch(terminal.clone()).await;
            let transient = match &result {
                Ok(res) => matches!(res.status().as_u16(), 502..=504),
                Err(e) => e.is_connect() || e.is_timeout(),
            };
            if !transient || started.elapsed().as_secs() >= 600 {
                result?.error_for_status()?;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
        result
    }
}

impl Console {
    pub async fn change_job(
        &self,
        action: &str,
        thread: &str,
        key: &str,
        args: &[&str],
    ) -> Result<String, Error> {
        let url = self.jobs_url(thread, Some(key))?;
        let (body, _, _) = job_options(action, args)?;
        let request = match action {
            "set" => self.client.put(url).json(&body),
            "update" => self.client.patch(url).json(&body),
            "clear"
                if body
                    .as_object()
                    .unwrap()
                    .keys()
                    .all(|key| key == "expectedRunId") =>
            {
                self.client.delete(url).query(&body)
            }
            _ => return Err("invalid job action or option".into()),
        };
        let reply: Value = request
            .bearer_auth(&self.token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if action == "set" && reply["job"]["status"] == "running" {
            eprintln!(
                "A running meter needs regular heartbeats. Use job run or send fenced job updates."
            );
        }
        Ok(reply.to_string())
    }
}

impl Console {
    pub async fn list_local_sessions_json(&self) -> Result<(), Error> {
        if self.peer {
            return Err("resume requires console credentials".into());
        }
        self.pick_local_session(true).await?;
        Ok(())
    }

    async fn pick_local_session(&self, json_lines: bool) -> Result<Option<String>, Error> {
        use std::io::IsTerminal;
        let machine: Value = serde_json::from_str(&runner::runner_control(None, false).await?)?;
        let interactive =
            !json_lines && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        let mut listed = 0;
        let mut search = String::new();
        let mut offset = 0;
        loop {
            let page = self
                .fleet(&[("offset", &offset.to_string()), ("q", &search)])
                .await?;
            let sessions = page["sessions"].as_array().ok_or("missing sessions")?;
            let mut choices = Vec::new();
            for row in sessions {
                if row["machine"] != machine["machine"]
                    || (row["resumable"] != 1 && row["state"] != "running")
                {
                    continue;
                }
                if json_lines {
                    println!(
                        "{}",
                        json!({"id":row["thread"],"agent":row["agent"],"workspace":row["workspace"],"title":row["title"]})
                    );
                    continue;
                }
                let id = row["thread"].as_str().ok_or("missing session ID")?;
                choices.push(id);
                listed += 1;
                let number = if interactive { choices.len() } else { listed };
                let state = if row["agentState"]["controlledByUser"] == true {
                    "local"
                } else if row["active"] == 1 {
                    "remote"
                } else {
                    "inactive"
                };
                let name = row["title"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(id);
                println!(
                    "{number}. {:8} {state:8} {}  {}  {}",
                    row["agent"]
                        .as_str()
                        .unwrap_or_default()
                        .escape_debug()
                        .to_string(),
                    name.escape_debug(),
                    row["workspace"].as_str().unwrap_or_default().escape_debug(),
                    id.escape_debug()
                );
            }
            let more = sessions.len() == 40;
            if !interactive || (choices.is_empty() && more) {
                if !more {
                    if json_lines {
                        return Ok(None);
                    }
                    return Err(if listed == 0 {
                        "No resumable sessions found for this machine"
                    } else {
                        "Run: funfleet resume <session-id>"
                    }
                    .into());
                }
                offset += 40;
                continue;
            }
            if choices.is_empty() {
                println!("No matching local sessions.");
            }
            println!("Select number, /search, :next, :first or Enter to cancel");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            match line.trim() {
                "" => return Ok(None),
                ":next" if more => offset += 40,
                ":first" => offset = 0,
                term if term.starts_with('/') => {
                    search = term[1..].trim().to_owned();
                    offset = 0;
                }
                n => {
                    if let Some(id) = n
                        .parse::<usize>()
                        .ok()
                        .and_then(|v| v.checked_sub(1))
                        .and_then(|v| choices.get(v))
                    {
                        return Ok(Some((*id).to_owned()));
                    } else {
                        eprintln!("Invalid selection.");
                    }
                }
            }
        }
    }

    async fn codex_session(&self, request: reqwest::RequestBuilder) -> Result<String, Error> {
        if self.peer {
            return Err("codex requires console credentials".into());
        }
        let result: Value = request
            .bearer_auth(&self.token)
            .header("x-funfleet-runner", std::env::var("FUNFLEET_RUNNER_TOKEN")?)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if result["type"] == "error" {
            return Err("Codex unavailable, check Runner and workspace".into());
        }
        let id = result["sessionId"]
            .as_str()
            .ok_or("missing Codex session")?;
        Ok(uuid::Uuid::parse_str(id)?.to_string())
    }

    pub async fn start_codex(
        &self,
        directory: &str,
        model: Option<&str>,
        effort: Option<&str>,
    ) -> Result<String, Error> {
        let request = self
            .client
            .post(self.base.join("/api/v1/codex")?)
            .header("idempotency-key", uuid::Uuid::new_v4().to_string())
            .json(&json!({"agent":"codex","directory":directory,"model":model,"effort":effort}));
        self.codex_session(request).await
    }

    pub async fn resolve_codex(&self, native: Option<&str>, all: bool) -> Result<String, Error> {
        let request = self.client.get(self.base.join("/api/v1/codex/resume")?);
        let request = match native {
            Some(id) if !all && history::local_id(Agent::Codex, id) => {
                request.query(&[("native", id)])
            }
            Some(_) => return Err("expected a native Codex UUID or --last [--all]".into()),
            None => request.query(&[("last", true), ("all", all)]),
        };
        self.codex_session(request).await
    }

    pub async fn submit_codex(&self, id: &str, prompt: &str) -> Result<String, Error> {
        if self.peer || !history::local_id(Agent::Codex, id) {
            return Err("expected Codex session and console credentials".into());
        }
        let view = self.view(id, false).await?;
        let session = &view["session"];
        let turn = &view["messages"][0];
        self.send(json!({"thread":id,"agent":"codex","machine":session["machine"],
            "workspace":session["workspace"],"prompt":prompt,"model":turn["model"],"effort":turn["effort"]})).await
    }

    pub async fn resume(&self, id: Option<&str>) -> Result<(), Error> {
        if self.peer {
            return Err("resume requires console credentials".into());
        }
        let runner = std::env::var("FUNFLEET_RUNNER_TOKEN")?;
        let picked;
        let id = if let Some(id) = id {
            id
        } else {
            picked = self.pick_local_session(false).await?;
            let Some(id) = picked.as_deref() else {
                return Ok(());
            };
            id
        };
        uuid::Uuid::parse_str(id)?;
        let terminal = self.base.join(&format!("/api/v1/sessions/{id}/terminal"))?;
        let claim = || {
            self.client
                .post(terminal.clone())
                .bearer_auth(&self.token)
                .header("x-funfleet-runner", &runner)
        };
        let grant: Value = claim().send().await?.error_for_status()?.json().await?;
        let ticket = grant["control"]
            .as_str()
            .ok_or("missing terminal control")?;
        let outcome:Result<(),Error>=async{
            use std::io::BufRead;
            let (tx,mut rx)=tokio::sync::mpsc::channel(1);
            std::thread::spawn(move||{
                for line in std::io::stdin().lock().lines(){
                    let Ok(line)=line else{break;};
                    if tx.blocking_send(line).is_err(){break;}
                }
            });
            let mut heartbeat=tokio::time::interval(std::time::Duration::from_secs(8));
            let mut interval=tokio::time::interval(std::time::Duration::from_secs(2));
            let mut view=self.view(id,true).await?;
            let mut last=Value::Null;
            let mut pending=Value::Null;
            eprintln!("Terminal connected. /exit returns control to the Hub.");
            loop {
                if view["approval"]!=pending{
                    pending=view["approval"].clone();
                    if !pending.is_null(){
                        println!("{}",json!({"approval":pending}));
                        eprintln!("Use /allow KEY, /deny KEY or /answer KEY TEXT for this request.");
                    }
                }
                if view["messages"][0]!=last{
                    last=view["messages"][0].clone();
                    println!("{}",json!({"state":last["state"],"output":last["output"]}));
                }
                tokio::select!{
                    _=tokio::signal::ctrl_c()=>break,
                    _=heartbeat.tick()=>{claim().header("x-funfleet-control",ticket).send().await?.error_for_status()?;}
                    _=interval.tick()=>{view=self.view(id,true).await?;
                        if view["session"]["agentState"]["controlledByUser"]!=true{break;}
                    }
                    line=rx.recv()=>{
                        let Some(line)=line else{break};
                        if line.trim()=="/exit"{break;}
                        if line.trim().is_empty(){continue;}
                        let mut parts=line.trim().splitn(3,' ');
                        let action=parts.next().unwrap_or_default();
                        if matches!(action,"/allow"|"/deny"|"/answer"){
                            let key=parts.next().unwrap_or_default();
                            let answer=parts.next();
                            if pending["key"]!=key || (action=="/answer")!=answer.is_some() || (action!="/deny" && (pending["question"]==1)!=(action=="/answer")){
                                eprintln!("Decision does not match the pending request.");
                                continue;
                            }
                            let task=pending["task"].as_str().ok_or("invalid task")?;
                            let suffix=task.strip_prefix("job-wake:").or_else(||task.strip_prefix("hapi-receipt:")).unwrap_or(task);
                            uuid::Uuid::parse_str(suffix)?;
                            let response=self.client.post(self.base.join(&format!("/api/v1/sessions/{task}/decision"))?).bearer_auth(&self.token)
                                .header("x-funfleet-control",ticket)
                                .json(&json!({"key":key,"allow":action!="/deny","answer":answer}))
                                .send().await?;
                            if !response.status().is_success(){eprintln!("Decision rejected ({})",response.status());}
                            view=self.view(id,true).await?;
                            continue;
                        }
                        let session=&view["session"];
                        let turn=&view["messages"][0];
                        self.client.post(self.base.join("/api/v1/sessions")?).bearer_auth(&self.token)
                            .header("x-funfleet-control",ticket)
                            .json(&json!({"id":uuid::Uuid::new_v4().to_string(),"thread":id,"machine":session["machine"],
                                "workspace":session["workspace"],"agent":session["agent"],"prompt":line,
                                "model":turn["model"],"effort":turn["effort"]}))
                            .send().await?.error_for_status()?;
                        view=self.view(id,true).await?;
                    }
                }
            }
            Ok(())
        }.await;
        let _ = self
            .client
            .post(self.base.join(&format!("/api/sessions/{id}/switch"))?)
            .bearer_auth(&self.token)
            .header("x-funfleet-control", ticket)
            .send()
            .await;
        outcome
    }
}

#[cfg(unix)]
impl Console {
    pub async fn share_pane(&self, id: &str, pane: &str) -> Result<(), Error> {
        self.share_pane_options(id, pane, false).await
    }

    pub async fn share_pane_options(&self, id: &str, pane: &str, color: bool) -> Result<(), Error> {
        self.share_terminal(id, pane, color, false).await
    }

    pub async fn share_terminal(
        &self,
        id: &str,
        pane: &str,
        color: bool,
        interactive: bool,
    ) -> Result<(), Error> {
        self.run_pane(id, pane, color, interactive, None).await
    }

    pub async fn new_terminal(&self, id: &str) -> Result<(), Error> {
        uuid::Uuid::parse_str(id)?;
        if self.peer || std::env::var_os("FUNFLEET_RUNNER_TOKEN").is_none() {
            return Err("requires console and runner credentials".into());
        }
        let server = format!("funfleet-{}", uuid::Uuid::new_v4().simple());
        let mut cmd = tmux(Some(&server));
        cmd.args([
            "-f",
            "/dev/null",
            "new-session",
            "-d",
            "-P",
            "-F",
            "#{pane_id}",
            "-x",
            "100",
            "-y",
            "28",
            "/bin/sh",
            "-i",
        ]);
        let created = funfleet_core::capture(cmd, "", 256, std::time::Duration::from_secs(5)).await;
        let result = match created {
            Ok((true, pane)) => {
                self.run_pane(id, pane.trim(), true, true, Some(&server))
                    .await
            }
            _ => Err("could not start isolated tmux server".into()),
        };
        let mut stop = tmux(Some(&server));
        stop.arg("kill-server");
        if !matches!(
            funfleet_core::capture(stop, "", 256, std::time::Duration::from_secs(3)).await,
            Ok((true, _))
        ) {
            eprintln!("Check whether tmux server {server} is still running.");
        }
        result
    }

    async fn run_pane(
        &self,
        id: &str,
        pane: &str,
        color: bool,
        interactive: bool,
        server: Option<&str>,
    ) -> Result<(), Error> {
        uuid::Uuid::parse_str(id)?;
        if self.peer
            || !pane
                .strip_prefix('%')
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        {
            return Err(
                "requires console credentials and an explicit tmux pane ID such as %3".into(),
            );
        }
        let runner = std::env::var("FUNFLEET_RUNNER_TOKEN")?;
        let slot = match std::env::var("FUNFLEET_TERMINAL_SLOT") {
            Err(std::env::VarError::NotPresent) => 1,
            Ok(raw) if matches!(raw.as_str(), "1" | "2" | "3" | "4") => raw.parse::<u8>()?,
            _ => return Err("FUNFLEET_TERMINAL_SLOT must be 1 through 4".into()),
        };
        let path = if slot == 1 {
            "screen".to_owned()
        } else {
            format!("screens/{slot}")
        };
        let uri = self.base.join(&format!("/api/v1/sessions/{id}/{path}"))?;
        let share = uuid::Uuid::new_v4().to_string();
        let publish = |text: Option<&str>, size: Option<&str>, runs: Option<&[screen::Run]>| {
            let mut request = self
                .client
                .put(uri.clone())
                .bearer_auth(&self.token)
                .header("x-funfleet-runner", &runner);
            if let Some(size) = size {
                request = request.header("x-funfleet-size", size);
            }
            let mut frame = json!({"share":share,"text":text});
            if interactive {
                frame["interactive"] = json!(true);
                request = request.header("x-funfleet-wait-input", "1");
            }
            if let Some(runs) = runs {
                frame["runs"] = json!(runs);
            }
            request.json(&frame).send()
        };
        let run = async {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            eprintln!(
                "Sharing visible text from {pane} in terminal {slot} with this Hub namespace. Ctrl+C stops sharing."
            );
            let identity = if interactive {
                if server.is_none() && std::env::var("TMUX_PANE").as_deref() == Ok(pane) {
                    return Err("start interactive sharing from a separate terminal".into());
                }
                let identity = pane_identity(server, pane).await?;
                eprintln!(
                    "WARNING: remote input permits commands as your OS user for 15 minutes. Never share the code or type secrets."
                );
                eprintln!("Input code: {share}");
                Some(identity)
            } else {
                None
            };
            let started = std::time::Instant::now();
            loop {
                tick.tick().await;
                let mut cmd = tmux(server);
                cmd.args([
                    "display-message",
                    "-p",
                    "-t",
                    pane,
                    "#{pane_width}x#{pane_height}",
                    ";",
                    "capture-pane",
                    "-pe",
                    "-t",
                    pane,
                ]);
                let (ok, text) =
                    funfleet_core::capture(cmd, "", 65552, std::time::Duration::from_secs(3))
                        .await?;
                if !ok {
                    return Err::<(), Error>("tmux pane unavailable".into());
                }
                let (size, body) = text
                    .split_once('\n')
                    .ok_or("missing tmux pane dimensions")?;
                // Keep SGR until validation even when the recipient only wants plain text.
                let runs = screen::parse(body)?;
                let plain: String = runs.iter().map(|r| r.text.as_str()).collect();
                if let Some(expected) = &identity {
                    if plain
                        .split_whitespace()
                        .collect::<String>()
                        .contains(&share)
                        || started.elapsed().as_secs() >= 900
                        || pane_identity(server, pane).await? != *expected
                    {
                        return Err("terminal changed or permission expired".into());
                    }
                }
                let reply = publish(Some(&plain), Some(size), color.then_some(&runs))
                    .await?
                    .error_for_status()?;
                if let Some(expected) = &identity {
                    let response: Value = reply.json().await?;
                    if let Some(raw) = response.get("input") {
                        let input: screen::Input = serde_json::from_value(raw.clone())?;
                        if !input.valid()
                            || started.elapsed().as_secs() >= 900
                            || pane_identity(server, pane).await? != *expected
                        {
                            return Err("terminal input refused".into());
                        }
                        let mut cmd = tmux(server);
                        match input {
                            screen::Input::Key(key) if key == "Disconnect" => return Ok(()),
                            screen::Input::Resize([cols, rows]) => {
                                cmd.args([
                                    "resize-window",
                                    "-t",
                                    pane,
                                    "-x",
                                    &cols.to_string(),
                                    "-y",
                                    &rows.to_string(),
                                ]);
                            }
                            screen::Input::Key(key) => {
                                cmd.args(["send-keys", "-t", pane, &key]);
                            }
                            screen::Input::Text(text) => {
                                cmd.args(["send-keys", "-t", pane, "-H"])
                                    .args(text.bytes().map(|b| format!("{b:02x}")));
                            }
                        }
                        if !funfleet_core::capture(cmd, "", 1024, std::time::Duration::from_secs(2))
                            .await?
                            .0
                        {
                            return Err("terminal input failed".into());
                        }
                        tick.reset_immediately();
                    }
                }
            }
        };
        let outcome = tokio::select! {result=run=>result,_=tokio::signal::ctrl_c()=>Ok(())};
        let _ = publish(None, None, None).await;
        outcome
    }
}

#[cfg(unix)]
fn tmux(server: Option<&str>) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("tmux");
    cmd.env_clear();
    for key in ["PATH", "HOME", "TMUX", "TMUX_TMPDIR", "LANG"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    if let Some(server) = server {
        cmd.env_remove("TMUX")
            .env("SHELL", "/bin/sh")
            .env("HISTFILE", "/dev/null")
            .args(["-L", server]);
    }
    cmd
}

#[cfg(unix)]
async fn pane_identity(server: Option<&str>, pane: &str) -> Result<String, Error> {
    let mut cmd = tmux(server);
    cmd.args([
        "display-message",
        "-p",
        "-t",
        pane,
        "#{pid}:#{pane_pid}:#{synchronize-panes}:#{pane_dead}",
    ]);
    let (ok, id) = funfleet_core::capture(cmd, "", 128, std::time::Duration::from_secs(2)).await?;
    if !ok
        || !matches!(id.trim().split(':').collect::<Vec<_>>().as_slice(),[server,process,"0" | "off","0"] if server.parse::<u32>().is_ok() && process.parse::<u32>().is_ok())
    {
        return Err("interactive sharing requires a live pane without synchronized input".into());
    }
    Ok(id)
}

fn now_ms() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}
fn deadline(text: &str, now: i64) -> Result<i64, Error> {
    if let Ok(ms) = text.parse::<i64>() {
        return Ok(ms);
    }
    if let Ok(date) =
        time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
    {
        return Ok((date.unix_timestamp_nanos() / 1_000_000).try_into()?);
    }
    let (count, unit) = text
        .split_at_checked(text.len().saturating_sub(1))
        .ok_or("invalid duration")?;
    let unit = match unit {
        "s" => 1000,
        "m" => 60000,
        "h" => 3600000,
        "d" => 86400000,
        _ => return Err("invalid deadline".into()),
    };
    Ok(count
        .parse::<i64>()?
        .checked_mul(unit)
        .and_then(|n| now.checked_add(n))
        .ok_or("deadline overflow")?)
}

fn job_options(action: &str, args: &[&str]) -> Result<(Value, Option<i64>, bool), Error> {
    let mut body = json!({});
    let mut mode = None;
    let mut until = None;
    let mut wake = false;
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        if arg == "--wake-on-terminal" && action == "run" && !wake {
            wake = true;
            continue;
        }
        let text = args.next().ok_or("missing job option value")?;
        let (name, value) = match arg {
            "--label" | "--unit" | "--detail" | "--status" => (&arg[2..], json!(text)),
            "--done" | "--remaining" | "--total" => {
                let value = text.parse::<f64>()?;
                if !value.is_finite() {
                    return Err("invalid count".into());
                }
                (&arg[2..], json!(value))
            }
            "--progress" if mode.is_none() && matches!(action, "set" | "run") => {
                mode = Some(text);
                continue;
            }
            "--until" if until.is_none() => {
                until = Some(text);
                continue;
            }
            "--wake-prompt" if action == "run" => ("wakePrompt", json!(text)),
            "--run-id" => ("runId", json!(text)),
            "--expected-run-id" => ("expectedRunId", json!(text)),
            "--started-at" => ("startedAt", json!(text.parse::<u64>()?)),
            _ => return Err("invalid job option".into()),
        };
        if body.get(name).is_some() {
            return Err("duplicate job option".into());
        }
        body[name] = value;
    }

    let now = now_ms();
    let counts = body.get("done").is_some()
        || body.get("remaining").is_some()
        || body.get("total").is_some();
    let end = match (mode, until) {
        (Some("until"), Some(text)) if !counts => {
            let end = deadline(text, now)?;
            let start = body["startedAt"].as_i64().unwrap_or(now);
            if end <= now || start > now || end > 9007199254740991 {
                return Err("invalid countdown window".into());
            }
            body["unit"] = json!("s");
            body["total"] = json!((end - start) as f64 / 1000.0);
            body["remaining"] = json!((end - now) as f64 / 1000.0);
            Some(end)
        }
        (Some("fraction"), None)
            if body.get("total").is_some()
                && (body.get("done").is_some() || body.get("remaining").is_some()) =>
        {
            None
        }
        (Some("unknown"), None) if !counts => None,
        (None, None) if action != "run" => None,
        _ => return Err("invalid progress mode or counts".into()),
    };
    Ok((body, end, wake))
}
