use super::Error;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    time::Duration,
};
use tokio::net::UnixStream;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::WebSocketConfig},
};

fn private_dir(path: &Path, uid: u32) -> bool {
    path.is_absolute()
        && path
            .metadata()
            .is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o022 == 0)
}

struct Engine(WebSocketStream<UnixStream>, u64);

impl Engine {
    async fn connect(socket: &Path) -> Result<Self, Error> {
        if !socket.is_absolute() {
            return Err("expected an absolute local socket".into());
        }
        // SAFETY: geteuid has no arguments or memory preconditions.
        let uid = unsafe { libc::geteuid() };
        let path = socket.canonicalize()?;
        let metadata = path.metadata()?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != uid
            || metadata.mode() & 0o077 != 0
            || !path.parent().is_some_and(|dir| private_dir(dir, uid))
        {
            return Err("expected an owner-only socket in a private directory".into());
        }
        let stream = UnixStream::connect(path).await?;
        if stream.peer_cred()?.uid() != uid {
            return Err("external engine owner mismatch".into());
        }
        let config = WebSocketConfig::default()
            .max_message_size(Some(4 * 1024 * 1024))
            .max_frame_size(Some(4 * 1024 * 1024));
        let (ws, _) =
            tokio_tungstenite::client_async_with_config("ws://localhost/", stream, Some(config))
                .await?;
        let mut client = Self(ws, 0);
        let hello=client.call("initialize",json!({"clientInfo":{"name":"funfleet_observer","version":"1"},"capabilities":{"experimentalApi":true}})).await?;
        if !hello["codexHome"]
            .as_str()
            .is_some_and(|s| private_dir(Path::new(s), uid))
        {
            return Err("missing or unsafe external CODEX_HOME".into());
        }
        client.send(json!({"method":"initialized"})).await?;
        Ok(client)
    }

    async fn send(&mut self, msg: Value) -> Result<(), Error> {
        self.0.send(Message::Text(msg.to_string().into())).await?;
        Ok(())
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, Error> {
        self.1 += 1;
        self.send(json!({"id":self.1,"method":method,"params":params}))
            .await?;
        while let Some(frame) = self.0.next().await {
            if let Message::Text(text) = frame? {
                let mut message: Value = serde_json::from_str(&text)?;
                if message["id"] == self.1 && message.get("method").is_none() {
                    if message.get("error").is_some() || !message["result"].is_object() {
                        return Err(format!("external engine rejected {method}").into());
                    }
                    return Ok(message["result"].take());
                }
            }
        }
        Err("external engine disconnected".into())
    }

    async fn list(&mut self, only: Option<&str>) -> Result<Vec<Value>, Error> {
        let mut seen = HashSet::new();
        let mut cursor = Value::Null;
        let mut result = Vec::new();
        loop {
            let page = self
                .call("thread/loaded/list", json!({"cursor":cursor}))
                .await?;
            for id in page["data"].as_array().ok_or("invalid loaded threads")? {
                let id = id.as_str().ok_or("invalid thread id")?;
                if only.is_some_and(|target| target != id) {
                    continue;
                }
                uuid::Uuid::parse_str(id)?;
                let info = self
                    .call("thread/read", json!({"threadId":id,"includeTurns":false}))
                    .await?;
                let t = &info["thread"];
                let Some(cwd) = t["cwd"].as_str() else {
                    continue;
                };
                if t["id"] != id
                    || !t["parentThreadId"].is_null()
                    || t["ephemeral"] == true
                    || !t["source"]
                        .as_str()
                        .is_some_and(|s| !s.to_ascii_lowercase().contains("subagent"))
                    || !Path::new(cwd).is_absolute()
                    || !Path::new(cwd).is_dir()
                {
                    continue;
                }
                let mut item = json!({"id":id,"cwd":cwd,"name":t["name"].as_str()});
                if only.is_some() && t["historyMode"] == "paginated" {
                    item["paginated"] = json!(true);
                }
                result.push(item);
            }
            let Some(next) = page["nextCursor"].as_str().filter(|s| !s.is_empty()) else {
                break;
            };
            if !seen.insert(next.to_owned()) {
                return Err("repeated thread cursor".into());
            }
            cursor = json!(next);
        }
        Ok(result)
    }
    async fn paged_turns(&mut self, id: &str) -> Result<Vec<crate::history::Turn>, Error> {
        let mut cursor = Value::Null;
        let mut cursors = HashSet::new();
        let mut seen = HashSet::new();
        let mut turns = vec![];
        let mut bytes = 0;
        loop {
            let page=self.call("thread/turns/list",json!({"threadId":id,"cursor":cursor,"sortDirection":"asc","itemsView":"full","limit":32})).await?;
            let data = page["data"].as_array().ok_or("invalid turn page")?;
            for turn in data {
                let key = turn["id"]
                    .as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 256)
                    .ok_or("invalid turn id")?;
                if !seen.insert(key.to_owned()) || seen.len() > 500 {
                    return Err("duplicate or excessive desktop turns".into());
                }
            }
            for turn in visible_turns(data) {
                bytes += turn.prompt.len() + turn.output.len();
                if bytes > 16777216 {
                    return Err("oversized desktop history".into());
                }
                turns.push(turn);
            }
            if page["nextCursor"].is_null() {
                return Ok(turns);
            }
            let next = page["nextCursor"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 4096)
                .ok_or("invalid turn cursor")?;
            if data.is_empty() || !cursors.insert(next.to_owned()) {
                return Err("invalid turn pagination".into());
            }
            cursor = json!(next);
        }
    }
}

pub async fn desktop_threads(path: &Path) -> Result<String, Error> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut engine = Engine::connect(path).await?;
        let threads = engine.list(None).await?;
        Ok(serde_json::to_string(&threads)?)
    })
    .await?
}

fn visible_turns(items: &[Value]) -> Vec<crate::history::Turn> {
    let mut turns = vec![];
    for turn in items {
        if turn["status"] != "completed" {
            continue;
        }
        let mut input = vec![];
        let mut output = vec![];
        for item in turn["items"].as_array().into_iter().flatten() {
            match item["type"].as_str() {
                Some("userMessage") => {
                    for part in item["content"].as_array().into_iter().flatten() {
                        if part["type"] == "text"
                            && let Some(text) = part["text"].as_str()
                        {
                            input.push(text);
                        }
                    }
                }
                Some("agentMessage") => {
                    if let Some(text) = item["text"].as_str() {
                        output.push(text);
                    }
                }
                _ => {}
            }
        }
        let prompt = input.join("\n");
        let output = output.join("\n");
        if !prompt.trim().is_empty() && !output.trim().is_empty() {
            turns.push(crate::history::Turn {
                prompt,
                output,
                files: vec![],
                tools: vec![],
            });
        }
    }
    turns
}

fn control_file(id: &str, create: bool) -> Result<std::fs::File, Error> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let id = uuid::Uuid::parse_str(id)?;
    // SAFETY: geteuid has no arguments or memory preconditions.
    let uid = unsafe { libc::geteuid() };
    let dir = Path::new("/tmp").join(format!("funfleet-{uid}"));
    if create {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)?;
    }
    let metadata = dir.symlink_metadata()?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        return Err("unsafe desktop control directory".into());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(id.to_string()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        return Err("unsafe desktop control file".into());
    }
    Ok(file)
}

pub fn detach_desktop(id: &str) -> Result<(), Error> {
    let file = control_file(id, false)?;
    match file.try_lock() {
        Err(std::fs::TryLockError::WouldBlock) => file.set_len(1)?,
        Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        Ok(()) => return Err("desktop observer is not running".into()),
    }
    Ok(())
}

pub async fn attach_desktop(path: &Path, id: &str, new_view: bool) -> Result<(), Error> {
    uuid::Uuid::parse_str(id)?;
    let token = std::env::var("FUNFLEET_RUNNER_TOKEN")?;
    let (client, base) = crate::runner::connection()?;
    let endpoint = base.join("/api/v1/runner/import-desktop")?;
    let cwd = std::env::current_dir()?.canonicalize()?;
    let mut engine = tokio::time::timeout(Duration::from_secs(15), Engine::connect(path)).await??;
    let mut last = None;
    let mut view: Option<String> = None;
    let mut control: Option<std::fs::File> = None;
    let separate = new_view.then(uuid::Uuid::new_v4);
    let sync = async {
        loop {
            if let Some(file) = &control
                && file.metadata()?.len() != 0
            {
                return Ok(());
            }
            let turns = tokio::time::timeout(Duration::from_secs(15), async {
                let loaded = engine.list(Some(id)).await?;
                let meta = loaded
                    .iter()
                    .find(|t| t["id"] == id)
                    .ok_or("thread not loaded or not a persistent root")?;
                let verify = |t: &Value| -> Result<(), Error> {
                    if t["id"] != id
                        || Path::new(t["cwd"].as_str().ok_or("missing working directory")?)
                            .canonicalize()?
                            != cwd
                    {
                        return Err("run attach from the external thread working directory".into());
                    }
                    Ok(())
                };
                verify(meta)?;
                if meta["paginated"] == true {
                    return engine.paged_turns(id).await;
                }
                let info = engine
                    .call("thread/read", json!({"threadId":id,"includeTurns":true}))
                    .await?;
                verify(&info["thread"])?;
                Ok(visible_turns(
                    info["thread"]["turns"]
                        .as_array()
                        .ok_or("invalid desktop turns")?,
                ))
            })
            .await??;
            if !turns.is_empty() {
                let body = crate::history::History {
                    workspace: None,
                    native: id.to_string(),
                    agent: crate::Agent::Codex,
                    turns,
                };
                if !body.valid() {
                    return Err("invalid or oversized desktop history".into());
                }
                let encoded = serde_json::to_vec(&body)?;
                if last.as_ref() != Some(&encoded) {
                    let mut req = client
                        .post(endpoint.clone())
                        .bearer_auth(&token)
                        .header("content-type", "application/json");
                    if let Some(key) = separate {
                        req = req.header("x-funfleet-new-view", key.to_string());
                    }
                    if let Some(current) = &view {
                        req = req.header("x-funfleet-view", current);
                    }
                    let result: Value = req
                        .body(encoded.clone())
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    view = Some(
                        result["sessionId"]
                            .as_str()
                            .ok_or("missing Hub view")?
                            .to_owned(),
                    );
                    if control.is_none() {
                        let file = control_file(view.as_deref().unwrap(), true)?;
                        file.try_lock()?;
                        file.set_len(0)?;
                        control = Some(file);
                    }
                    println!("{result}");
                    last = Some(encoded);
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    };
    tokio::select! {result=sync=>result, stopped=tokio::signal::ctrl_c()=>{stopped?;Ok(())}}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[tokio::test]
    #[ignore = "requires test/native.py's isolated Hub and Codex socket"]
    async fn external_owner() -> Result<(), Error> {
        use tokio::io::{AsyncBufReadExt, BufReader};
        use tokio::process::Command;
        let socket = std::env::var("FIXTURE_SOCKET")?;
        let dir = Path::new(&socket).parent().unwrap();
        let cli = std::env::var("FIXTURE_CLI")?;
        let uri = format!("unix://{socket}");
        let mut owner = Engine::connect(Path::new(&socket)).await?;
        let started=owner.call("thread/start",json!({"cwd":dir,"developerInstructions":"owner-only-fixture","sandbox":"read-only","approvalPolicy":"never"})).await?;
        let native = started["thread"]["id"].as_str().unwrap();
        owner
            .call(
                "thread/metadata/update",
                json!({"threadId":native,"gitInfo":{"sha":null}}),
            )
            .await?;
        let list = Command::new(&cli)
            .args(["attach", "--socket", &uri, "--list"])
            .output()
            .await?;
        assert!(list.status.success(), "{:?}", list.stderr);
        let rows: Vec<Value> = serde_json::from_slice(&list.stdout)?;
        assert!(!String::from_utf8_lossy(&list.stdout).contains("owner-only-fixture"));
        assert!(
            rows.iter()
                .any(|t| t["id"] == native && t["cwd"] == json!(dir))
        );
        let read = json!({"threadId":native,"includeTurns":true});
        assert_eq!(
            owner.call("thread/read", read.clone()).await?["thread"]["turns"],
            json!([])
        );
        let mut cmd = Command::new(&cli);
        cmd.args(["attach", native, "--socket", &uri])
            .current_dir(dir)
            .kill_on_drop(true)
            .stdout(std::process::Stdio::piped());
        let mut observer = cmd.spawn()?;
        let mut lines = BufReader::new(observer.stdout.take().unwrap()).lines();
        let mut view = String::new();
        for (index, (prompt, expected)) in [
            ("prompt-turn-one", "ack-turn-one"),
            ("prompt-turn-two", "history-ok"),
        ]
        .iter()
        .enumerate()
        {
            owner
                .call(
                    "turn/start",
                    json!({"threadId":native,"input":[{"type":"text","text":prompt}]}),
                )
                .await?;
            let line = tokio::time::timeout(Duration::from_secs(40), lines.next_line())
                .await??
                .ok_or("observer exited")?;
            let receipt: Value = serde_json::from_str(&line)?;
            if index == 0 {
                view = receipt["sessionId"].as_str().unwrap().to_owned();
            }
            assert_eq!(
                receipt,
                json!({"sessionId":view,"added":1,"status":if index==0{"created"}else{"updated"}})
            );
            let page: Value = reqwest::Client::new()
                .get(format!(
                    "http://127.0.0.1:7310/api/v1/fleet?thread={view}&exact={view}"
                ))
                .bearer_auth(std::env::var("FIXTURE_TOKEN")?)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            assert_eq!(page["desktopView"], true);
            assert_eq!(page["sessions"][0]["unread"], index);
            assert_eq!(
                page["messages"][0]["output"].as_str().unwrap().trim(),
                *expected
            );
        }
        // SAFETY: this live child belongs to the test and has not been reaped.
        assert_eq!(
            unsafe { libc::kill(observer.id().unwrap() as i32, libc::SIGINT) },
            0
        );
        assert!(observer.wait().await?.success());
        let mut fresh = cmd.arg("--new-view").spawn()?;
        let line = BufReader::new(fresh.stdout.take().unwrap())
            .lines()
            .next_line()
            .await?
            .ok_or("new observer exited")?;
        let receipt: Value = serde_json::from_str(&line)?;
        let id = receipt["sessionId"].as_str().unwrap();
        assert_ne!(id, view);
        assert_eq!(receipt["added"], 2);
        assert!(
            !Command::new(&cli)
                .args(["detach", &view])
                .status()
                .await?
                .success()
        );
        assert!(
            Command::new(&cli)
                .args(["detach", id])
                .status()
                .await?
                .success()
        );
        assert!(fresh.wait().await?.success());
        assert_eq!(
            owner.call("thread/read", read).await?["thread"]["turns"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        Ok(())
    }

    #[test]
    fn share_completed_text_only() {
        let items = json!([
            {"type":"userMessage","content":[{"type":"text","text":"explain"},{"type":"image","url":"private"}]},
            {"type":"reasoning","text":"private"},
            {"type":"commandExecution","output":"private"},
            {"type":"agentMessage","text":"visible"}]);
        let turns = visible_turns(&[
            json!({"status":"completed","items":items}),
            json!({"status":"inProgress","items":items}),
        ]);
        assert_eq!(
            serde_json::to_value(turns).unwrap(),
            json!([{"prompt":"explain","output":"visible"}])
        );
    }

    #[tokio::test]
    async fn page_completed_text_and_refuse_inconsistent_history() {
        use tokio_tungstenite::tungstenite::protocol::Role;
        let (client, server) = UnixStream::pair().unwrap();
        let mut engine = Engine(
            WebSocketStream::from_raw_socket(client, Role::Client, None).await,
            0,
        );
        let serve = async {
            let mut ws = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
            for (index, (id, next)) in [
                ("a", Some("more")),
                ("b", None),
                ("a", Some("more")),
                ("a", None),
                ("a", Some("more")),
                ("b", Some("more")),
            ]
            .into_iter()
            .enumerate()
            {
                let frame = ws.next().await.unwrap().unwrap();
                let req: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
                assert_eq!(req["method"], "thread/turns/list");
                assert_eq!(
                    req["params"],
                    json!({"threadId":"root","cursor":(index%2==1).then_some("more"),"sortDirection":"asc","itemsView":"full","limit":32})
                );
                let result = json!({"data":[{"id":id,"status":"completed","items":[
                    {"type":"userMessage","content":[{"type":"text","text":id}]},
                    {"type":"reasoning","text":"private"},
                    {"type":"agentMessage","text":"visible"}]}],"nextCursor":next});
                ws.send(Message::Text(
                    json!({"id":req["id"],"result":result}).to_string().into(),
                ))
                .await
                .unwrap();
            }
        };
        let read = async {
            let turns = engine.paged_turns("root").await.unwrap();
            assert_eq!(
                serde_json::to_value(turns).unwrap(),
                json!([{"prompt":"a","output":"visible"},{"prompt":"b","output":"visible"}])
            );
            assert!(engine.paged_turns("root").await.is_err());
            assert!(engine.paged_turns("root").await.is_err());
        };
        tokio::join!(serve, read);
    }

    #[tokio::test]
    async fn discovery_only_reads_loaded_persistent_roots() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join("app.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(desktop_threads(&path).await.is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let root = uuid::Uuid::new_v4().to_string();
        let child = uuid::Uuid::new_v4().to_string();
        let serve = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            for method in [
                "initialize",
                "initialized",
                "thread/loaded/list",
                "thread/read",
                "thread/read",
            ] {
                let frame = ws.next().await.unwrap().unwrap();
                let req: Value = serde_json::from_str(frame.to_text().unwrap()).unwrap();
                assert_eq!(req["method"], method);
                let result = match method {
                    "initialize" => json!({"codexHome":dir}),
                    "initialized" => continue,
                    "thread/loaded/list" => json!({"data":[root,child]}),
                    _ => {
                        assert_eq!(req["params"]["includeTurns"], false);
                        let id = &req["params"]["threadId"];
                        json!({"thread":{"id":id,"cwd":dir,"source":"vscode","ephemeral":id.as_str()==Some(child.as_str()),"preview":"private"}})
                    }
                };
                ws.send(Message::Text(
                    json!({"id":req["id"],"result":result}).to_string().into(),
                ))
                .await
                .unwrap();
            }
        };
        let (_, result) = tokio::join!(serve, desktop_threads(&path));
        assert_eq!(
            serde_json::from_str::<Value>(&result.unwrap()).unwrap(),
            json!([{"id":root,"cwd":dir,"name":null}])
        );
        drop(listener);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
