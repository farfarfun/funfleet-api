use super::*;
use axum::extract::State;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::hmac;
use std::time::{SystemTime, UNIX_EPOCH};

const HEADER: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const LIFE: u64 = 4 * 3600;
pub(super) type LoginResult = Result<axum::response::Response, StatusCode>;

#[derive(Serialize, Deserialize)]
struct Claims {
    uid: u64,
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
        return issue(hub, json!({"id":1,"firstName":"Paired device"}));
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
    issue_session(hub, json!({"id":1,"firstName":"Web User"}), None, deadline)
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
    let iat = now().ok_or(INTERNAL)?;
    let exp = deadline.unwrap_or(u64::MAX).min(iat + LIFE);
    if exp <= iat {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let claims = Claims {
        uid: 1,
        ns: hub.namespace.clone(),
        iat,
        exp,
    };
    let payload = B64.encode(serde_json::to_vec(&claims).map_err(|_| INTERNAL)?);
    let input = format!("{HEADER}.{payload}");
    let signature = B64.encode(hmac::sign(&hub.signer, input.as_bytes()).as_ref());
    let mut reply = json!({"token":format!("{input}.{signature}"),"user":user});
    if let Some(value) = session {
        reply["passkeySession"] = json!(value);
    }
    Ok(reply)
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
    c.uid == 1 && c.ns == hub.namespace && c.iat <= now && now < c.exp && c.exp - c.iat <= LIFE
}

pub(super) fn stream_expiry(
    hub: &Hub,
    h: &HeaderMap,
) -> Result<impl Future<Output = ()> + use<>, StatusCode> {
    hub.authorize(h)?;
    let token = credential(h)?;
    let exp = if token == hub.token {
        None
    } else {
        Some(claims(token).ok_or(StatusCode::UNAUTHORIZED)?.exp)
    };
    Ok(wait_for_expiry(exp))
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
