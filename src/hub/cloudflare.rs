use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use std::time::{Duration, Instant};

const DENY: StatusCode = StatusCode::UNAUTHORIZED;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

fn lookup(jwks: &Value, kid: &str) -> Result<Value, StatusCode> {
    let mut matches = jwks["keys"]
        .as_array()
        .ok_or(UNAVAILABLE)?
        .iter()
        .filter(|k| {
            k["kid"] == kid
                && k["kty"] == "RSA"
                && k.get("alg").is_none_or(|a| a == "RS256")
                && k.get("use").is_none_or(|u| u == "sig")
        });
    let key = matches.next().ok_or(DENY)?;
    if matches.next().is_some() {
        return Err(DENY);
    }
    Ok(key.clone())
}

struct Cache {
    issuer: String,
    fetched: Option<(Instant, Value)>,
    attempted: Instant,
    failed: bool,
}

async fn key(issuer: &str, kid: &str) -> Result<Value, StatusCode> {
    if let Ok(raw) = env::var("CF_ACCESS_JWKS") {
        return lookup(&serde_json::from_str(&raw).map_err(|_| UNAVAILABLE)?, kid);
    }
    static CACHE: tokio::sync::Mutex<Option<Cache>> = tokio::sync::Mutex::const_new(None);
    let mut cache = CACHE.lock().await;
    resolve(&mut cache, issuer, kid).await
}

async fn resolve(cache: &mut Option<Cache>, issuer: &str, kid: &str) -> Result<Value, StatusCode> {
    let now = Instant::now();
    if let Some(entry) = cache.as_ref()
        && entry.issuer == issuer
    {
        if let Some((stamp, keys)) = &entry.fetched
            && stamp.elapsed() < Duration::from_secs(300)
            && let Ok(key) = lookup(keys, kid)
        {
            return Ok(key);
        }
        // A new key ID can trigger an early refresh, at most once per cooldown.
        if entry.attempted.elapsed() < Duration::from_secs(30) {
            return Err(if entry.failed { UNAVAILABLE } else { DENY });
        }
    }
    let previous = cache
        .take()
        .filter(|c| c.issuer == issuer)
        .and_then(|c| c.fetched);
    let entry = cache.insert(Cache {
        issuer: issuer.into(),
        fetched: previous,
        attempted: now,
        failed: true,
    });
    let data = fetch(issuer).await?;
    if !data["keys"].as_array().is_some_and(|keys| !keys.is_empty()) {
        return Err(UNAVAILABLE);
    }
    let result = lookup(&data, kid);
    entry.fetched = Some((Instant::now(), data));
    entry.failed = false;
    result
}

async fn fetch(issuer: &str) -> Result<Value, StatusCode> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| UNAVAILABLE)?;
    let mut response = client
        .get(format!("{issuer}/cdn-cgi/access/certs"))
        .send()
        .await
        .map_err(|_| UNAVAILABLE)?;
    if !response.status().is_success() {
        return Err(UNAVAILABLE);
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| UNAVAILABLE)? {
        if data.len() + chunk.len() > 262144 {
            return Err(UNAVAILABLE);
        }
        data.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&data).map_err(|_| UNAVAILABLE)
}

pub(super) async fn verify(h: &HeaderMap) -> Result<u64, StatusCode> {
    let config = |key| {
        env::var(key)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or(DENY)
    };
    let domain = config("CF_ACCESS_TEAM_DOMAIN")?;
    let host = domain
        .trim()
        .trim_start_matches("https://")
        .trim_end_matches('/');
    if !host.ends_with(".cloudflareaccess.com")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(DENY);
    }
    let issuer = format!("https://{host}");
    let aud = config("CF_ACCESS_AUD")?;
    let allow = config("CF_ACCESS_ALLOWED_EMAILS")?;
    let mut assertions = h.get_all("cf-access-jwt-assertion").into_iter();
    let jwt = assertions
        .next()
        .filter(|_| assertions.next().is_none())
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.len() <= 16384)
        .ok_or(DENY)?;
    let (signed, sig) = jwt.rsplit_once('.').ok_or(DENY)?;
    let (header, payload) = signed.split_once('.').ok_or(DENY)?;
    let decode = |s: &str| B64.decode(s).map_err(|_| DENY);
    let info: Value = serde_json::from_slice(&decode(header)?).map_err(|_| DENY)?;
    let kid = info["kid"].as_str().filter(|k| !k.is_empty()).ok_or(DENY)?;
    if info["alg"] != "RS256" || info.get("crit").is_some() {
        return Err(DENY);
    }
    let key = key(&issuer, kid).await?;
    let public = RsaPublicKeyComponents {
        n: decode(key["n"].as_str().ok_or(DENY)?)?,
        e: decode(key["e"].as_str().ok_or(DENY)?)?,
    };
    public
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            signed.as_bytes(),
            &decode(sig)?,
        )
        .map_err(|_| DENY)?;
    let claims: Value = serde_json::from_slice(&decode(payload)?).map_err(|_| DENY)?;
    let now = auth::now().ok_or(INTERNAL)?;
    let audience = &claims["aud"];
    let expires = claims["exp"].as_u64().filter(|t| *t > now).ok_or(DENY)?;
    if claims["iss"] != issuer
        || claims
            .get("nbf")
            .is_some_and(|x| x.as_u64().is_none_or(|t| t > now))
        || (audience != aud.trim()
            && !audience
                .as_array()
                .is_some_and(|list| list.iter().any(|x| x == aud.trim())))
    {
        return Err(DENY);
    }
    let email = claims["email"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(StatusCode::FORBIDDEN)?;
    if !allow
        .split(',')
        .any(|s| s.trim().eq_ignore_ascii_case(email))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(expires)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn rotated_keys_and_failed_refresh_cooldown() {
        let app = Router::new().route(
            "/cdn-cgi/access/certs",
            get(|| async { Json(json!({"keys":[{"kid":"new","kty":"RSA"}]})) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let service = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut cache = Some(Cache {
            issuer: issuer.clone(),
            attempted: Instant::now(),
            failed: false,
            fetched: Some((Instant::now(), json!({"keys":[{"kid":"old","kty":"RSA"}]}))),
        });
        assert_eq!(resolve(&mut cache, &issuer, "new").await, Err(DENY));
        cache.as_mut().unwrap().attempted -= Duration::from_secs(31);
        assert_eq!(
            resolve(&mut cache, &issuer, "new").await.unwrap()["kid"],
            "new"
        );
        service.abort();
        let _ = service.await;
        assert_eq!(resolve(&mut cache, &issuer, "old").await, Err(DENY));
        cache.as_mut().unwrap().attempted -= Duration::from_secs(31);
        assert_eq!(
            resolve(&mut cache, &issuer, "missing").await,
            Err(UNAVAILABLE)
        );
        assert_eq!(
            resolve(&mut cache, &issuer, "other").await,
            Err(UNAVAILABLE)
        );
        assert!(resolve(&mut cache, &issuer, "new").await.is_ok());
    }
}
