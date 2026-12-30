use super::*;
use axum::extract::State;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::hmac;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn casdoor_only() -> Result<bool, Error> {
    match std::env::var("FUNFLEET_LOGIN") {
        Ok(mode) if mode == "casdoor" => Ok(true),
        Err(std::env::VarError::NotPresent) => Ok(false),
        _ => Err("unknown FUNFLEET_LOGIN".into()),
    }
}

/// A token identifies one local user. The default workspace and membership
/// are initialized before login and never recreated on subsequent sign-ins.
pub(super) struct Account {
    pub(super) id: String,
    pub(super) enabled: bool,
    pub(super) store: Option<Arc<team::Store>>,
}
impl Account {
    pub(super) fn load(db: &Connection, unified: bool) -> Result<Self, Error> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS console_account(
            slot INTEGER PRIMARY KEY CHECK(slot=1), user TEXT NOT NULL UNIQUE);",
        )?;
        let prior: Option<String> = db
            .query_row("SELECT user FROM console_account WHERE slot=1", [], |r| {
                r.get(0)
            })
            .optional()?;
        let fresh = prior.is_none();
        let id = prior.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let tx = db.unchecked_transaction()?;
        if fresh {
            tx.execute("INSERT INTO console_account VALUES(1,?1)", [&id])?;
        }
        let store = if unified {
            Some(team::database()?)
        } else {
            None
        };
        let enabled = match &store {
            Some(store) => {
                let directory = store.db.lock().map_err(|_| "locked directory")?;
                let directory_tx = directory.unchecked_transaction()?;
                let enabled = Self::provision(&directory_tx, &id, fresh)?;
                directory_tx.commit()?;
                enabled
            }
            None => {
                // Isolated legacy namespaces must never claim a shared team's resources.
                tx.execute_batch(include_str!("schema.sql"))?;
                Self::provision(&tx, &id, fresh)?
            }
        };
        tx.commit()?;
        Ok(Self { id, enabled, store })
    }
    fn provision(tx: &Connection, id: &str, fresh: bool) -> Result<bool, Error> {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS console_grants(
            space TEXT PRIMARY KEY REFERENCES spaces(id),user TEXT NOT NULL REFERENCES users(id));",
        )?;
        if fresh
            && !tx.query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |r| {
                r.get::<_, bool>(0)
            })?
        {
            tx.execute("INSERT INTO users(id,name) VALUES(?1,'Owner')", [id])?;
            tx.execute(
                "INSERT INTO space_members VALUES('default',?1,'owner')",
                [id],
            )?;
            tx.execute("INSERT INTO console_grants VALUES('default',?1)", [id])?;
        }
        // Fail closed on a mismatched workspace backup. Never grant access to
        // an existing admin merely because they own a team.
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=?1)",
            [id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err("console and team databases do not match".into());
        }
        let enabled = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM users u JOIN space_members m ON m.user=u.id
          JOIN console_grants g ON g.user=m.user AND g.space=m.space
          WHERE u.id=?1 AND u.enabled AND m.space='default' AND m.role='owner')",
            [id],
            |r| r.get(0),
        )?;
        Ok(enabled)
    }
}

const HEADER: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const LIFE: u64 = 4 * 3600;
pub(super) type LoginResult = Result<axum::response::Response, StatusCode>;

#[derive(Serialize, Deserialize)]
struct Claims {
    uid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<String>,
    ns: String,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Login {
    #[serde(rename = "pairingCode")]
    pairing: Option<String>,
    #[serde(rename = "accessToken")]
    access_token: Option<String>,
    #[serde(rename = "passkeySession")]
    passkey_session: Option<String>,
    #[serde(rename = "initData")]
    init_data: Option<String>,
    #[serde(rename = "cloudflareAccess")]
    cloudflare: Option<bool>,
}

pub(super) fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

pub(super) async fn exchange(
    State(registry): State<Registry>,
    h: HeaderMap,
    Json(login): Json<Login>,
) -> LoginResult {
    if let Some(code) = login.pairing {
        if login.access_token.is_some()
            || login.cloudflare.is_some()
            || login.init_data.is_some()
            || login.passkey_session.is_some()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let generation = code
            .strip_prefix("ffpair1.")
            .and_then(|v| v.split_once('.'))
            .and_then(|(id, _)| uuid::Uuid::parse_str(id).ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let hub = registry
            .values()
            .find(|hub| hub.generation == generation)
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let digest = ring::digest::digest(&ring::digest::SHA256, code.as_bytes());
        if hub
            .lock()?
            .execute(
                "DELETE FROM pairing WHERE digest=?1 AND expires>unixepoch()",
                [digest.as_ref()],
            )
            .map_err(|_| INTERNAL)?
            != 1
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
        return issue(hub, json!({"firstName":"Paired device"}));
    }
    if let Some(session) = login.passkey_session {
        if login.access_token.is_some() || login.cloudflare.is_some() || login.init_data.is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        return passkeys::refresh(&registry, &h, &session);
    }
    if let Some(raw) = login.init_data {
        if login.access_token.is_some() || login.cloudflare.is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        return telegram::login(&registry, &raw, None);
    }
    let mut deadline = None;
    let hub = match (login.access_token, login.cloudflare) {
        (Some(token), None) => registry
            .get(&token)
            .filter(|hub| hub.token == token)
            .ok_or(StatusCode::UNAUTHORIZED)?,
        (None, Some(true)) => {
            deadline = Some(cloudflare::verify(&h).await?);
            registry.values().find(|hub| hub.owner).ok_or(INTERNAL)?
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    issue_session(hub, json!({"firstName":"Web User"}), None, deadline)
}

pub(super) fn issue(hub: &Hub, user: Value) -> LoginResult {
    issue_session(hub, user, None, None)
}

pub(super) fn issue_session(
    hub: &Hub,
    user: Value,
    session: Option<&str>,
    deadline: Option<u64>,
) -> LoginResult {
    use axum::response::IntoResponse;
    let reply = session_body(hub, user, session, deadline)?;
    Ok(([("cache-control", "no-store")], Json(reply)).into_response())
}

pub(super) fn session_body(
    hub: &Hub,
    user: Value,
    session: Option<&str>,
    deadline: Option<u64>,
) -> Result<Value, StatusCode> {
    let token = signed_token(hub, None, deadline)?;
    let mut reply = json!({"token":token,"user":user});
    reply["user"]["id"] = json!(hub.account.id);
    reply["space"] = json!("default");
    if let Some(value) = session {
        reply["passkeySession"] = json!(value);
    }
    Ok(reply)
}

pub(super) fn signed_token(
    hub: &Hub,
    session: Option<String>,
    deadline: Option<u64>,
) -> Result<String, StatusCode> {
    if !hub.account.enabled {
        return Err(StatusCode::FORBIDDEN);
    }
    let iat = now().ok_or(INTERNAL)?;
    let exp = deadline.unwrap_or(u64::MAX).min(iat + LIFE);
    if exp <= iat {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let claims = Claims {
        uid: hub.account.id.clone(),
        session,
        ns: hub.namespace.clone(),
        iat,
        exp,
    };
    let payload = B64.encode(serde_json::to_vec(&claims).map_err(|_| INTERNAL)?);
    let input = format!("{HEADER}.{payload}");
    let signature = B64.encode(hmac::sign(&hub.signer, input.as_bytes()).as_ref());
    Ok(format!("{input}.{signature}"))
}

fn claims(token: &str) -> Option<Claims> {
    if token.len() > 2048 {
        return None;
    }
    let (header, rest) = token.split_once('.')?;
    if header != HEADER {
        return None;
    }
    let (payload, _) = rest.split_once('.')?;
    serde_json::from_slice(&B64.decode(payload).ok()?).ok()
}

pub(super) fn resolve<'a>(registry: &'a Registry, token: &str) -> Option<&'a Arc<Hub>> {
    let ns = claims(token)?.ns;
    registry
        .values()
        .find(|hub| hub.namespace == ns && verify(hub, token))
}

pub(super) fn verify(hub: &Hub, token: &str) -> bool {
    let Some((input, signature)) = token.rsplit_once('.') else {
        return false;
    };
    let Ok(signature) = B64.decode(signature) else {
        return false;
    };
    if hmac::verify(&hub.signer, input.as_bytes(), &signature).is_err() {
        return false;
    }
    let (Some(c), Some(now)) = (claims(token), now()) else {
        return false;
    };
    c.uid == hub.account.id
        && c.ns == hub.namespace
        && c.iat <= now
        && now < c.exp
        && c.exp - c.iat <= LIFE
}

pub(super) fn stream_expiry(
    hub: &Arc<Hub>,
    h: &HeaderMap,
) -> Result<impl Future<Output = ()> + use<>, StatusCode> {
    hub.authorize(h)?;
    let token = credential(h)?;
    let (exp, session) = if token == hub.token {
        (None, None)
    } else {
        let c = claims(token).ok_or(StatusCode::UNAUTHORIZED)?;
        (Some(c.exp), c.session)
    };
    let hub = hub.clone();
    Ok(async move {
        let Some(session) = session else {
            return wait_for_expiry(exp).await;
        };
        // An open browser stream must also stop after logout or suspension.
        let revoked = async move {
            loop {
                let active = hub
                    .account
                    .store
                    .as_ref()
                    .and_then(|store| store.db.lock().ok())
                    .and_then(|db| {
                        db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM login_sessions s JOIN users u ON u.id=s.user
                     JOIN space_members m ON m.user=u.id AND m.space='default'
                     JOIN console_grants g ON g.user=m.user AND g.space=m.space
                     WHERE s.id=?1 AND s.revoked IS NULL AND s.expires>unixepoch() AND u.enabled AND m.role='owner')",
                     [&session],|r|r.get::<_,bool>(0)).ok()
                    });
                if active != Some(true) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        };
        tokio::select! { _=wait_for_expiry(exp)=>(), _=revoked=>() }
    })
}

async fn wait_for_expiry(exp: Option<u64>) {
    let Some(exp) = exp else {
        return std::future::pending().await;
    };
    if let Ok(delay) =
        (UNIX_EPOCH + std::time::Duration::from_secs(exp)).duration_since(SystemTime::now())
    {
        tokio::time::sleep(delay).await;
    }
}

#[tokio::test]
async fn expired_stream_stops_before_replay() {
    use futures_util::stream;
    let replay = || stream::iter([1, 2]);
    assert!(
        replay()
            .take_until(wait_for_expiry(Some(0)))
            .collect::<Vec<_>>()
            .await
            .is_empty()
    );
    assert_eq!(
        replay()
            .take_until(wait_for_expiry(None))
            .collect::<Vec<_>>()
            .await,
        vec![1, 2]
    );
}

pub(super) async fn pairing(Tenant(hub): Tenant, h: HeaderMap) -> LoginResult {
    use axum::response::IntoResponse;
    use ring::rand::SecureRandom;
    if credential(&h)? != hub.token {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut secret = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| INTERNAL)?;
    let code = format!("ffpair1.{}.{}", hub.generation, B64.encode(secret));
    let digest = ring::digest::digest(&ring::digest::SHA256, code.as_bytes());
    hub.lock()?
        .execute(
            "INSERT OR REPLACE INTO pairing VALUES(1,?1,unixepoch()+300)",
            [digest.as_ref()],
        )
        .map_err(|_| INTERNAL)?;
    Ok((
        [("cache-control", "no-store")],
        Json(json!({"code":code,"expiresIn":300})),
    )
        .into_response())
}

pub(super) async fn private_response(
    mut response: axum::response::Response,
) -> axum::response::Response {
    use axum::http::header::{CACHE_CONTROL, HeaderValue, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS};
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}
