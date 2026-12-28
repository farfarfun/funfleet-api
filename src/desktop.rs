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

    async fn list(&mut self) -> Result<Vec<Value>, Error> {
        let mut seen = HashSet::new();
        let mut cursor = Value::Null;
        let mut result = Vec::new();
        loop {
            let page = self
                .call("thread/loaded/list", json!({"cursor":cursor}))
                .await?;
            for id in page["data"].as_array().ok_or("invalid loaded threads")? {
                let id = id.as_str().ok_or("invalid thread id")?;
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
                result.push(json!({"id":id,"cwd":cwd,"name":t["name"].as_str()}));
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
}

pub async fn desktop_threads(path: &Path) -> Result<String, Error> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut engine = Engine::connect(path).await?;
        let threads = engine.list().await?;
        Ok(serde_json::to_string(&threads)?)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[tokio::test]
    #[ignore = "requires the pinned Codex CLI from GitHub Actions"]
    async fn discovery_with_codex_app_server() -> Result<(), Error> {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let socket = dir.join("engine.sock");
        let home = dir.join("codex");
        std::fs::DirBuilder::new().mode(0o700).create(&home)?;
        std::fs::write(
            home.join("config.toml"),
            "[analytics]\nenabled=false\n[feedback]\nenabled=false\n",
        )?;
        let mut server = tokio::process::Command::new("codex")
            .args([
                "app-server",
                "--listen",
                &format!("unix://{}", socket.display()),
            ])
            .current_dir(&dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &dir)
            .env("CODEX_HOME", &home)
            .kill_on_drop(true)
            .spawn()?;
        let result=tokio::time::timeout(Duration::from_secs(45),async{
            while !socket.exists(){
                if server.try_wait()?.is_some(){return Err::<(),Error>("Codex exited before listening".into());}
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            std::fs::set_permissions(&socket,std::fs::Permissions::from_mode(0o600))?;
            let mut owner=Engine::connect(&socket).await?;
            let started=owner.call("thread/start",json!({"cwd":dir,"developerInstructions":"owner-only-fixture","sandbox":"read-only","approvalPolicy":"never"})).await?;
            let id=started["thread"]["id"].as_str().ok_or("missing thread id")?;
            owner.call("thread/metadata/update",json!({"threadId":id,"gitInfo":{"sha":null}})).await?;
            let list=desktop_threads(&socket).await?;
            assert!(!list.contains("owner-only-fixture"));
            let rows:Vec<Value>=serde_json::from_str(&list)?;
            assert!(rows.iter().any(|t|t["id"]==id && t["cwd"]==json!(dir)));
            let current=owner.call("thread/read",json!({"threadId":id,"includeTurns":true})).await?;
            assert_eq!(current["thread"]["turns"],json!([]));
            Ok(())
        }).await;
        server.kill().await?;
        std::fs::remove_dir_all(dir)?;
        result?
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
