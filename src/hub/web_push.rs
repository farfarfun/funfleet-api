use super::*;
use axum::Extension;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};

pub(super) struct Push {
    key: EcdsaKeyPair,
    public: String,
    subject: String,
    local: Option<String>,
    client: reqwest::Client,
    slots: Arc<tokio::sync::Semaphore>,
}
type Service = Option<Arc<Push>>;

impl Push {
    pub(super) fn configured(owner: &Hub) -> Result<Service, Error> {
        let Some(subject) = env::var_os("FUNFLEET_WEB_PUSH_SUBJECT") else {
            return Ok(None);
        };
        let subject = subject
            .into_string()
            .map_err(|_| "invalid Web Push subject")?;
        if !subject.starts_with("mailto:")
            || !subject.contains('@')
            || subject.len() > 256
            || !subject
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#'))
        {
            return Err("Web Push requires a mailto: contact".into());
        }
        let local = env::var_os("FUNFLEET_WEB_PUSH_LOCAL_PORT")
            .map(|port| {
                port.to_string_lossy()
                    .parse::<u16>()
                    .map(|p| format!("http://127.0.0.1:{p}"))
            })
            .transpose()?;
        let db = owner.db.lock().map_err(|_| "hub locked")?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS vapid(id INTEGER PRIMARY KEY, private BLOB NOT NULL)",
        )?;
        let rng = SystemRandom::new();
        if !db.query_row("SELECT EXISTS(SELECT 1 FROM vapid WHERE id=1)", [], |r| {
            r.get::<_, bool>(0)
        })? {
            let bytes = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .map_err(|_| "VAPID key generation failed")?;
            db.execute("INSERT INTO vapid VALUES(1,?1)", [bytes.as_ref()])?;
        }
        let bytes: Vec<u8> =
            db.query_row("SELECT private FROM vapid WHERE id=1", [], |r| r.get(0))?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &bytes, &rng)
            .map_err(|_| "invalid VAPID key")?;
        let public = B64.encode(key.public_key());
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(8))
            .build()?;
        Ok(Some(Arc::new(Self {
            key,
            public,
            subject,
            local,
            client,
            slots: Arc::new(tokio::sync::Semaphore::new(32)),
        })))
    }

    fn binding(&self, hub: &Hub) -> String {
        format!("{}:{}", passkeys::fingerprint(hub), self.public)
    }

    fn endpoint(&self, raw: &str) -> Option<reqwest::Url> {
        let url = reqwest::Url::parse(raw).ok()?;
        if raw.len() > 4096
            || url.as_str() != raw
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return None;
        }
        let origin = url.origin().ascii_serialization();
        let allowed = match &self.local {
            Some(local) => origin == *local && url.path().starts_with("/push/"),
            None => match origin.as_str() {
                "https://fcm.googleapis.com" => {
                    url.path().starts_with("/fcm/send/") || url.path().starts_with("/wp/")
                }
                "https://updates.push.services.mozilla.com" => url.path().starts_with("/wpush/"),
                "https://web.push.apple.com" => url.path().len() > 1,
                _ => false,
            },
        };
        allowed.then_some(url)
    }

    pub(super) fn notify(self: Arc<Self>, hub: &Arc<Hub>, db: &Connection) {
        let Ok(mut stmt) = db.prepare("SELECT revision FROM web_push WHERE binding=?1 LIMIT 32")
        else {
            return;
        };
        let Ok(rows) = stmt.query_map([self.binding(hub)], |r| r.get::<_, String>(0)) else {
            return;
        };
        for revision in rows.flatten() {
            let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                break;
            };
            let (service, hub) = (self.clone(), hub.clone());
            tokio::spawn(async move {
                let _slot = slot;
                service.send(&hub, &revision).await;
            });
        }
    }

    async fn send(&self, hub: &Hub, revision: &str) -> Option<()> {
        let target: String = hub
            .lock()
            .ok()?
            .query_row(
                "SELECT endpoint FROM web_push WHERE revision=?1 AND binding=?2",
                params![revision, self.binding(hub)],
                |r| r.get(0),
            )
            .ok()?;
        let url = self.endpoint(&target)?;
        let claims = json!({"aud":url.origin().ascii_serialization(),"exp":auth::now()?+3600,"sub":self.subject});
        let jwt = format!(
            "{}.{}",
            B64.encode(br#"{"typ":"JWT","alg":"ES256"}"#),
            B64.encode(claims.to_string())
        );
        let signature = self.key.sign(&SystemRandom::new(), jwt.as_bytes()).ok()?;
        let authorization = format!("vapid t={jwt}.{}, k={}", B64.encode(signature), self.public);
        // RFC 8030 permits empty messages. Never send session metadata to the push service.
        let response = self
            .client
            .post(url)
            .header("Authorization", authorization)
            .header("TTL", "120")
            .body(Vec::<u8>::new())
            .send()
            .await
            .ok()?;
        if matches!(response.status().as_u16(), 404 | 410) {
            hub.lock()
                .ok()?
                .execute("DELETE FROM web_push WHERE revision=?1", [revision])
                .ok()?;
        }
        Some(())
    }
}

pub(super) async fn public_key(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Extension(service): Extension<Service>,
) -> Reply {
    hub.authorize(&h)?;
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Json(json!({"publicKey":service.public})))
}

pub(super) async fn subscribe(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Extension(service): Extension<Service>,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let bad = StatusCode::BAD_REQUEST;
    let endpoint = body["endpoint"]
        .as_str()
        .and_then(|raw| service.endpoint(raw))
        .ok_or(bad)?;
    for (name, size) in [("auth", 16), ("p256dh", 65)] {
        let bytes = B64
            .decode(body["keys"][name].as_str().ok_or(bad)?)
            .map_err(|_| bad)?;
        if bytes.len() != size || (name == "p256dh" && bytes[0] != 4) {
            return Err(bad);
        }
    }
    let db = hub.lock()?;
    let binding = service.binding(&hub);
    db.execute("DELETE FROM web_push WHERE binding!=?1", [&binding])
        .map_err(|_| INTERNAL)?;
    if db.execute("INSERT OR REPLACE INTO web_push(endpoint,binding,revision)
        SELECT ?1,?2,?3 WHERE (SELECT count(*) FROM web_push)<32 OR EXISTS(SELECT 1 FROM web_push WHERE endpoint=?1)",
        params![endpoint.as_str(),binding,uuid::Uuid::new_v4().to_string()]).map_err(|_|INTERNAL)?==0{
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    Ok(Json(json!({"ok":true})))
}

pub(super) async fn unsubscribe(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let endpoint = body["endpoint"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(StatusCode::BAD_REQUEST)?;
    hub.lock()?
        .execute("DELETE FROM web_push WHERE endpoint=?1", [endpoint])
        .map_err(|_| INTERNAL)?;
    Ok(Json(json!({"ok":true})))
}
