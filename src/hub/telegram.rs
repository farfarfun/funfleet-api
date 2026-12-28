use super::*;
use axum::extract::State;
use ring::hmac;
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Binding {
    init_data: String,
    access_token: String,
}

pub(super) type LoginResult = Result<axum::response::Response, StatusCode>;

fn validate(raw: &str) -> Result<Value, StatusCode> {
    let invalid = StatusCode::UNAUTHORIZED;
    let bot = env::var("TELEGRAM_BOT_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if raw.len() > 16384 || raw.contains('#') {
        return Err(invalid);
    }
    let mut entries = BTreeMap::new();
    let url = reqwest::Url::parse(&format!("https://localhost/?{raw}")).map_err(|_| invalid)?;
    for (k, v) in url.query_pairs() {
        if k.is_empty()
            || !k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || v.contains(['\r', '\n'])
            || entries.insert(k.into_owned(), v.into_owned()).is_some()
        {
            return Err(invalid);
        }
    }
    let hash = entries
        .remove("hash")
        .filter(|s| s.len() == 64 && s.is_ascii())
        .ok_or(invalid)?;
    let mut signature = [0; 32];
    for (i, byte) in signature.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hash[2 * i..2 * i + 2], 16).map_err(|_| invalid)?;
    }
    let payload = entries
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let secret = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, b"WebAppData"),
        bot.as_bytes(),
    );
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, secret.as_ref()),
        payload.as_bytes(),
        &signature,
    )
    .map_err(|_| invalid)?;
    let issued = entries
        .get("auth_date")
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or(invalid)?;
    let now = auth::now().ok_or(INTERNAL)?;
    if issued > now || now - issued > 86400 {
        return Err(invalid);
    }
    let user: Value =
        serde_json::from_str(entries.get("user").ok_or(invalid)?).map_err(|_| invalid)?;
    let id = user["id"]
        .as_u64()
        .filter(|n| (1..=9007199254740991).contains(n))
        .ok_or(invalid)?;
    Ok(
        json!({"telegramId":id,"id":1,"username":user["username"].as_str(),"firstName":user["first_name"].as_str(),"lastName":user["last_name"].as_str()}),
    )
}

pub(super) async fn bind(
    State(registry): State<Registry>,
    Json(req): Json<Binding>,
) -> LoginResult {
    let hub = registry
        .get(&req.access_token)
        .filter(|hub| hub.token == req.access_token)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    login(&registry, &req.init_data, Some(&hub.namespace))
}

pub(super) fn login(registry: &Registry, raw: &str, bind: Option<&str>) -> LoginResult {
    use axum::response::IntoResponse;
    let user = validate(raw)?;
    let id = user["telegramId"].as_i64().ok_or(INTERNAL)?;
    let owner = registry.values().find(|h| h.owner).ok_or(INTERNAL)?;
    let db = owner.lock()?;
    if let Some(ns) = bind {
        db.execute(
            "INSERT OR IGNORE INTO telegram_bindings VALUES(?1,?2)",
            params![id, ns],
        )
        .map_err(|_| INTERNAL)?;
    }
    let ns: Option<String> = db
        .query_row(
            "SELECT namespace FROM telegram_bindings WHERE telegram_id=?1",
            [id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| INTERNAL)?;
    let Some(hub) = registry
        .values()
        .find(|h| Some(&h.namespace) == ns.as_ref())
    else {
        return Ok((
            StatusCode::UNAUTHORIZED,
            [("cache-control", "no-store")],
            Json(json!({"error":"not_bound","telegramId":id})),
        )
            .into_response());
    };
    if bind.is_some_and(|n| n != hub.namespace) {
        return Ok((StatusCode::CONFLICT, Json(json!({"error":"already_bound"}))).into_response());
    }
    auth::issue(hub, user)
}
