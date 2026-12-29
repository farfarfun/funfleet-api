//! A team Runner never registers in the personal fleet. No CLI, terminal,
//! native session, credentials or project mount is shared with the container.
use super::*;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

#[derive(Deserialize)]
struct Lease {
    id: String,
    generation: i64,
    path: String,
    action: String,
    model: String,
    lease: String,
    expires: i64,
}

#[derive(Clone)]
pub(super) struct Gate {
    client: Client,
    url: Url,
    token: String,
    proof: Value,
    pub(super) context: Value,
    pub(super) read_only: bool,
}
impl Gate {
    async fn report(&self, mut body: Value) -> Result<Value, Error> {
        body["generation"] = self.proof["generation"].clone();
        body["lease"] = self.proof["lease"].clone();
        let response = self
            .client
            .post(self.url.clone())
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        Ok(response.json().await?)
    }
    pub(super) async fn authorized(&self) -> bool {
        matches!(self.report(json!({"state":"heartbeat"})).await,Ok(v) if v["stop"]==false && v["approval"]["status"]=="consumed")
    }
}

// Read a single tracked file without invoking repository clean filters,
// status hooks, a checkout or a shell. Recheck the pinned bytes at execution.
pub(super) async fn source(root: &Path, path: &str) -> Option<(Value, String)> {
    if !project::writable_path(path)
        || root.canonicalize().ok()? != root
        || !root.join(".git").is_dir()
        || root.join(".git").is_symlink()
    {
        return None;
    }
    let git = async |args: &[&str], input: &str| {
        let mut cmd = project::git(root);
        cmd.args(args);
        let (ok, out) = funfleet_core::capture(cmd, input, 4096, Duration::from_secs(5))
            .await
            .ok()?;
        ok.then_some(out)
    };
    let head = git(&["rev-parse", "--verify", "HEAD"], "").await?;
    let head = head.trim();
    if !matches!(head.len(), 40 | 64) || !head.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let entry = git(
        &["--literal-pathspecs", "ls-tree", "-z", head, "--", path],
        "",
    )
    .await?;
    let (mode, name) = entry.split_once('\t')?;
    let (prefix, blob) = mode.rsplit_once(' ')?;
    if !matches!(prefix, "100644 blob" | "100755 blob") || name.strip_suffix('\0')? != path {
        return None;
    }
    let content = String::from_utf8(project::read_regular(root, path, 32768).ok()?).ok()?;
    if content.contains('\0') || content.contains("PRIVATE KEY-----") {
        return None;
    }
    let hash = git(&["hash-object", "--no-filters", "--stdin"], &content).await?;
    Some((
        json!({"head":head,"digest":project::digest(content.as_bytes()),"dirty":hash.trim()!=blob}),
        content,
    ))
}

fn binding(home: &Path, identity: &str) -> Result<fs::File, Error> {
    let path = home.join("team-resource");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&path)?;
    file.try_lock()
        .map_err(|_| "another runner owns this private directory")?;
    if !file.metadata()?.is_file()
        || file.metadata()?.nlink() != 1
        || file.metadata()?.mode() & 0o077 != 0
    {
        return Err("invalid team resource binding".into());
    }
    if file.metadata()?.len() == 0 {
        if fs::read_dir(home)?.count() != 1 {
            return Err("team runner requires an empty private directory".into());
        }
        (&file).write_all(identity.as_bytes())?;
        file.sync_all()?;
    } else if project::read_regular(home, "team-resource", 128)
        .ok()
        .as_deref()
        != Some(identity.as_bytes())
    {
        return Err("private directory is bound to another team resource".into());
    }
    Ok(file)
}

async fn execute(
    lease: &Lease,
    gate: &mut Gate,
    config: Arc<Config>,
    root: &Path,
    machine: &str,
) -> Result<Value, Error> {
    let (meta, _) = source(root, &lease.path)
        .await
        .ok_or("unavailable source")?;
    let operation = json!({"state":"prepare","head":meta["head"],"file_digest":meta["digest"],
        "dirty":meta["dirty"],"provider":config.url.origin().ascii_serialization()});
    let prepared = gate.report(operation).await?;
    let approval = &prepared["approval"];
    if prepared["stop"] == true {
        return Ok(json!({"state":"cancelled"}));
    }
    loop {
        if jiff::Timestamp::now().as_second() >= lease.expires {
            return Ok(json!({"state":"cancelled"}));
        }
        tokio::time::sleep(Duration::from_millis(750)).await;
        let seen = gate.report(json!({"state":"heartbeat"})).await?;
        if seen["stop"] != false {
            return Ok(json!({"state":"cancelled"}));
        }
        if seen["approval"]["id"] != approval["id"]
            || seen["approval"]["digest"] != approval["digest"]
        {
            return Err("approval changed".into());
        }
        if seen["approval"]["status"] == "approved" {
            break;
        }
    }
    let confirmed = gate
        .report(json!({"state":"begin","approval":approval["id"],"digest":approval["digest"]}))
        .await?;
    if confirmed["stop"] != false {
        return Ok(json!({"state":"cancelled"}));
    }
    if confirmed["context"]["agent"]["model"] != lease.model {
        return Err("model mismatch".into());
    }
    gate.context = confirmed["context"].clone();
    let task = Assignment {
        id: lease.id.clone(),
        generation: lease.generation,
        lease: lease.lease.clone(),
        team: Some(gate.clone()),
        scope: hub::writes::Scope {
            thread: lease.id.clone(),
            path: lease.path.clone(),
            machine: machine.into(),
            workspace: "team".into(),
            head: meta["head"].as_str().ok_or("missing HEAD")?.into(),
            digest: meta["digest"].as_str().ok_or("missing digest")?.into(),
            model: Some(lease.model.clone()),
            prompt: "Approved team operation".into(),
        },
    };
    let state = task
        .execute(config.clone(), root, &gate.client, &gate.url, &gate.token)
        .await?;
    if state != "review" {
        let stopped = state == "unknown"
            && task.cleanup().await
            && matches!(gate.report(json!({"state":"heartbeat"})).await,Ok(v) if v["stop"]==true);
        return Ok(json!({"state":if stopped {"cancelled"}else{state}}));
    }
    let dir = config.home.join(&lease.id);
    let data = project::read_regular(&dir, "candidate", 32768).map_err(|_| "no result")?;
    let text = if gate.read_only {
        String::from_utf8(data)?
    } else {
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
        let diff = tokio::time::timeout(Duration::from_secs(5), git.output()).await??;
        if diff.status.code() != Some(1) {
            return Err("no isolated difference".into());
        }
        let patch = String::from_utf8(diff.stdout)?;
        let (header, hunks) = patch.split_once("\n@@").ok_or("missing text diff")?;
        format!(
            "{}\n@@{}",
            header
                .replace("a/base", &format!("a/{}", lease.path))
                .replace("b/candidate", &format!("b/{}", lease.path)),
            hunks
        )
    };
    Ok(json!({"state":"completed","result":text}))
}

pub async fn team_runner(root: &Path) -> Result<(), Error> {
    let token = env::var("FUNFLEET_TEAM_RUNNER_TOKEN")?;
    let machine = env::var("FUNFLEET_TEAM_MACHINE")?;
    let url = env::var("FUNFLEET_URL")?;
    let origin = Url::parse(&url)?;
    let testing = cfg!(debug_assertions) && env::var("FUNFLEET_TEAM_TEST").as_deref() == Ok("1");
    let trusted = |u: &Url| {
        if testing {
            u.scheme() == "http" && u.host_str() == Some("127.0.0.1")
        } else {
            u.scheme() == "https"
        }
    };
    if !trusted(&origin)
        || origin.origin().ascii_serialization() != url
        || token.len() != 64
        || !token.bytes().all(|b| b.is_ascii_hexdigit())
        || machine.is_empty()
        || !root.is_absolute()
        || root.canonicalize()? != root
        || !root.join(".git").is_dir()
        || root.join(".git").is_symlink()
        || [
            "FUNFLEET_RUNNER_TOKEN",
            "FUNFLEET_TOKEN",
            "FUNFLEET_RUNNERS",
            "FUNFLEET_OIDC_CLIENT_SECRET",
            "FUNFLEET_TEAM_BOOTSTRAP",
            "FUNFLEET_TEAM_MODEL_KEY",
        ]
        .iter()
        .any(|k| env::var_os(k).is_some())
    {
        return Err("invalid team resource or shared credentials".into());
    }
    let roots = BTreeMap::from([("team".into(), root.to_path_buf())]);
    let config = Arc::new(
        Config::load(&roots).ok_or("missing private team directory or model configuration")?,
    );
    if !trusted(&config.url) || config.key == token {
        return Err("invalid model origin or shared credential".into());
    }
    let identity = project::digest(json!([url, machine, root, token]).to_string().as_bytes());
    let _guard = binding(&config.home, &identity)?;
    if !isolation::probe(&[Agent::Codex], 1).await {
        return Err("team execution requires verified isolation".into());
    }
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()?;
    let claim = origin.join("/api/v2/runner/team/claim")?;
    let resource = json!({"root":root,"machine":machine});
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let Ok(response) = client
            .post(claim.clone())
            .bearer_auth(&token)
            .json(&resource)
            .send()
            .await
        else {
            continue;
        };
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err("inactive team resource".into());
        }
        let Ok(Some(lease)) = response.json::<Option<Lease>>().await else {
            continue;
        };
        if !history::local_id(Agent::Codex, &lease.id)
            || !history::local_id(Agent::Codex, &lease.lease)
            || !matches!(lease.action.as_str(), "read" | "write")
            || !hub::valid_model(&lease.model)
            || !project::writable_path(&lease.path)
        {
            return Err("unsafe team assignment".into());
        }
        let mut gate = Gate {
            client: client.clone(),
            url: origin.join(&format!("/api/v2/runner/team/{}/report", lease.id))?,
            token: token.clone(),
            proof: json!({"generation":lease.generation,"lease":lease.lease}),
            context: Value::Null,
            read_only: lease.action == "read",
        };
        let result = execute(&lease, &mut gate, config.clone(), root, &machine)
            .await
            .unwrap_or_else(|_| json!({"state":"failed"}));
        let ack = gate.report(result.clone()).await;
        // Revocation can race the final result after the container has exited.
        if ack.is_err()
            || (result["state"] == "completed"
                && ack.is_ok_and(|reply| reply["stop"] == true)
                && gate.report(json!({"state":"cancelled"})).await.is_err())
        {
            eprintln!(
                "Outcome not acknowledged for {}; reconcile at the Hub",
                lease.id
            );
            continue;
        }
        if result["state"] != "unknown" {
            let view = project::View::WriteReview {
                workspace: "team".into(),
                id: lease.id,
                lease: lease.lease,
                path: lease.path,
                head: String::new(),
                digest: String::new(),
                decision: "discard".into(),
            };
            if review(&roots, &view).await.is_none() {
                eprintln!("Inspect retained team copy in the private directory");
            }
        }
    }
}
