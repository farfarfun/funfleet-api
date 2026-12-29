use super::*;
use axum::Extension;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS devices(
        device TEXT NOT NULL,platform TEXT NOT NULL,token TEXT NOT NULL,push_key TEXT,
        preferences TEXT NOT NULL,PRIMARY KEY(device,platform));
        CREATE TABLE IF NOT EXISTS push_targets(
        device TEXT NOT NULL,platform TEXT NOT NULL,binding TEXT NOT NULL,revision TEXT NOT NULL UNIQUE,
        PRIMARY KEY(device,platform), FOREIGN KEY(device,platform) REFERENCES devices(device,platform) ON DELETE CASCADE);",
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Registration {
    token: String,
    device_id: String,
    platform: String,
    push_key: Option<String>,
    preferences: Option<Value>,
}

fn valid_token(token: &str) -> bool {
    !token.trim().is_empty() && token.len() <= 4096 && !token.chars().any(char::is_control)
}

fn store(db: &Connection, body: Value, binding: Option<String>) -> Result<(), StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    if body.get("preferences") == Some(&Value::Null) || body.get("pushKey") == Some(&Value::Null) {
        return Err(bad);
    }
    let req: Registration = serde_json::from_value(body).map_err(|_| bad)?;
    if !valid_token(&req.token) || !(1..=128).contains(&req.device_id.chars().count()) {
        return Err(bad);
    }
    let key = match (req.platform.as_str(), req.push_key) {
        ("wear", _) | ("phone", None) => None,
        ("phone" | "ios", Some(key)) => {
            let bytes = STANDARD
                .decode(&key)
                .or_else(|_| STANDARD_NO_PAD.decode(&key))
                .map_err(|_| bad)?;
            if bytes.len() != 32 {
                return Err(bad);
            }
            Some(STANDARD.encode(bytes))
        }
        _ => return Err(bad),
    };
    let mut flags = json!({});
    let explicit = req.preferences.is_some();
    let prefs = req.preferences.unwrap_or_else(|| json!({}));
    let prefs = prefs.as_object().ok_or(bad)?;
    for name in ["ready", "permissionRequest", "inputRequest", "modelError"] {
        flags[name] = json!(match prefs.get(name) {
            Some(v) => v.as_bool().ok_or(bad)?,
            None => true,
        });
    }
    db.execute(
        "INSERT INTO devices VALUES(?1,?2,?3,?4,?5)
        ON CONFLICT(device,platform) DO UPDATE SET token=excluded.token,push_key=excluded.push_key,
        preferences=CASE WHEN ?6 THEN excluded.preferences ELSE devices.preferences END",
        params![
            req.device_id,
            req.platform,
            req.token,
            key,
            flags.to_string(),
            explicit
        ],
    )
    .map_err(|_| INTERNAL)?;
    db.execute(
        "DELETE FROM push_targets WHERE device=?1 AND platform=?2",
        params![req.device_id, req.platform],
    )
    .map_err(|_| INTERNAL)?;
    if let Some(binding) = binding.filter(|_| key.is_some()) {
        db.execute(
            "INSERT INTO push_targets VALUES(?1,?2,?3,?4)",
            params![
                req.device_id,
                req.platform,
                binding,
                uuid::Uuid::new_v4().to_string()
            ],
        )
        .map_err(|_| INTERNAL)?;
    }
    Ok(())
}

pub(super) async fn register(
    Tenant(hub): Tenant,
    Extension(relay): Extension<Option<Relay>>,
    Extension(hub_id): Extension<uuid::Uuid>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    store(&tx, body, relay.map(|r| r.binding(&hub)))?;
    tx.commit().map_err(|_| INTERNAL)?;
    Ok(Json(json!({"ok":true,"hubId":hub_id.to_string()})))
}

pub(super) async fn unregister(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let token = body["token"]
        .as_str()
        .filter(|s| valid_token(s))
        .ok_or(StatusCode::BAD_REQUEST)?;
    hub.lock()?
        .execute("DELETE FROM devices WHERE token=?1", [token])
        .map_err(|_| INTERNAL)?;
    Ok(Json(json!({"ok":true})))
}

#[derive(Clone)]
pub(super) struct Relay {
    endpoint: reqwest::Url,
    client: reqwest::Client,
    hub_id: String,
    slots: Arc<tokio::sync::Semaphore>,
}

impl Relay {
    pub(super) fn configured(id: uuid::Uuid) -> Result<Option<Self>, Error> {
        let Some(raw) = env::var_os("FUNFLEET_PUSH_RELAY_URL") else {
            return Ok(None);
        };
        let mut endpoint = reqwest::Url::parse(raw.to_str().ok_or("invalid push relay URL")?)?;
        if !(endpoint.scheme() == "https"
            || endpoint.scheme() == "http" && endpoint.host_str() == Some("127.0.0.1"))
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err("expected HTTPS push relay without credentials or query".into());
        }
        endpoint
            .path_segments_mut()
            .map_err(|_| "invalid relay path")?
            .pop_if_empty()
            .extend(["v1", "push"]);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(10))
            .build()?;
        Ok(Some(Self {
            client,
            endpoint,
            hub_id: id.to_string(),
            slots: Arc::new(tokio::sync::Semaphore::new(32)),
        }))
    }

    fn binding(&self, hub: &Hub) -> String {
        format!("{}:{}", passkeys::fingerprint(hub), self.endpoint)
    }

    pub(super) fn notify(&self, hub: &Arc<Hub>, db: &Connection, task: &str, ask: Option<&Ask>) {
        let Ok(thread) = db.query_row("SELECT thread FROM sessions WHERE id=?1", [task], |row| {
            row.get::<_, String>(0)
        }) else {
            return;
        };
        let (preference, kind, text, severity) = match ask {
            Some(request) if request.question => {
                ("inputRequest", "input-request", "需要回答", "warning")
            }
            Some(_) => (
                "permissionRequest",
                "permission-request",
                "需要工具审批",
                "warning",
            ),
            None => ("ready", "ready", "任务已完成", "info"),
        };
        let mut body = json!({"body":text,"contractVersion":"1","hubId":self.hub_id,
            "sessionId":thread,"sessionName":"FunFleet","severity":severity,"title":"FunFleet",
            "type":kind,"url":format!("/sessions/{thread}")});
        if let Some(request) = ask {
            body["requestId"] = json!(request.key);
        }
        let payload = body.to_string();
        let Ok(mut stmt) = db.prepare(
            "SELECT revision FROM push_targets JOIN devices USING(device,platform)
            WHERE binding=?1 AND json_extract(preferences,?2)=1 AND push_key IS NOT NULL LIMIT 32",
        ) else {
            return;
        };
        let Ok(targets) = stmt.query_map([self.binding(hub), format!("$.{preference}")], |row| {
            row.get::<_, String>(0)
        }) else {
            return;
        };
        for revision in targets.flatten() {
            let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                break;
            };
            let (relay, hub, payload) = (self.clone(), hub.clone(), payload.clone());
            tokio::spawn(async move {
                let _slot = slot;
                relay.send(&hub, &revision, payload).await;
            });
        }
    }

    async fn send(&self, hub: &Hub, revision: &str, payload: String) -> Option<()> {
        use ring::rand::{SecureRandom, SystemRandom};
        let (platform,token,key):(String,String,String)=hub.lock().ok()?.query_row(
            "SELECT platform,token,push_key FROM push_targets JOIN devices USING(device,platform)
             WHERE revision=?1 AND binding=?2",
            params![revision,self.binding(hub)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).ok()?;
        let platform = match platform.as_str() {
            "phone" => "android",
            "ios" => "ios",
            _ => return None,
        };
        let mut nonce = [0; 12];
        SystemRandom::new().fill(&mut nonce).ok()?;
        let encrypted = envelope(&STANDARD.decode(key).ok()?, nonce, payload.into_bytes())?;
        let mut response = self
            .client
            .post(self.endpoint.clone())
            .json(&json!({
                "platform":platform,"token":token,"envelope":encrypted,"priority":10
            }))
            .send()
            .await
            .ok()?;
        if response.status() != reqwest::StatusCode::GONE {
            return None;
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if bytes.len() + chunk.len() > 4096 {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        let reply: Value = serde_json::from_slice(&bytes).ok()?;
        if reply["ok"] == false && reply["code"] == "unregistered" {
            hub.lock()
                .ok()?
                .execute(
                    "DELETE FROM devices WHERE (device,platform) IN
                (SELECT device,platform FROM push_targets WHERE revision=?1)",
                    [revision],
                )
                .ok()?;
        }
        Some(())
    }
}

fn envelope(key: &[u8], nonce: [u8; 12], mut data: Vec<u8>) -> Option<String> {
    use ring::aead;
    let cipher = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).ok()?);
    cipher
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(b"hapi-push-v1"),
            &mut data,
        )
        .ok()?;
    Some(STANDARD.encode([nonce.as_slice(), &data].concat()))
}

#[test]
fn matches_hapi_push_v1_fixture() {
    let payload=br#"{"body":"Ready for input","contractVersion":"1","sessionId":"s1","title":"HAPI","type":"ready"}"#;
    assert_eq!(
        envelope(
            &(0..32).collect::<Vec<u8>>(),
            std::array::from_fn(|i| i as u8),
            payload.to_vec()
        )
        .unwrap(),
        "AAECAwQFBgcICQoLPCC0dKGc4CGvE/Lq1ZBYC+ykp12eCyoIGkvH5nIHdMBgc9qqyrNh8RvKXdeqtgoUzCoF/im/zLR28wgjOpDEzNweshOnvUNDJnbiL7/GLMQa/rASE0FpSo+Y/6gB0sShxRvIOvgJGpKK+MjRlFlu"
    );
}
