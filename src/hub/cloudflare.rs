use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use std::time::{Duration, Instant};

const DENY: StatusCode = StatusCode::UNAUTHORIZED;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

async fn keys(issuer: &str) -> Result<Value, StatusCode> {
    if let Ok(raw) = env::var("CF_ACCESS_JWKS") {
        return serde_json::from_str(&raw).map_err(|_| UNAVAILABLE);
    }
    static CACHE: tokio::sync::Mutex<Option<(String, Instant, Value)>> =
        tokio::sync::Mutex::const_new(None);
    let mut cache = CACHE.lock().await;
    if let Some((name, stamp, keyset)) = cache.as_ref()
        && name == issuer
        && stamp.elapsed() < Duration::from_secs(300)
    {
        return Ok(keyset.clone());
    }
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
    let value: Value = serde_json::from_slice(&data).map_err(|_| UNAVAILABLE)?;
    *cache = Some((issuer.into(), Instant::now(), value.clone()));
    Ok(value)
}

pub(super) async fn verify(h: &HeaderMap) -> Result<(), StatusCode> {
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
    let jwt = h
        .get("cf-access-jwt-assertion")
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
    let jwks = keys(&issuer).await?;
    let key = jwks["keys"]
        .as_array()
        .ok_or(UNAVAILABLE)?
        .iter()
        .find(|k| {
            k["kid"] == kid
                && k["kty"] == "RSA"
                && k.get("alg").is_none_or(|a| a == "RS256")
                && k.get("use").is_none_or(|u| u == "sig")
        })
        .ok_or(DENY)?;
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
    if claims["iss"] != issuer
        || claims["exp"].as_u64().is_none_or(|t| now >= t)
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
    Ok(())
}
