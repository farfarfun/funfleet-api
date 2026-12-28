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
) -> auth::LoginResult {
    let hub = registry
        .get(&req.access_token)
        .filter(|hub| hub.token == req.access_token)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    login(&registry, &req.init_data, Some(&hub.namespace))
}

pub(super) fn login(registry: &Registry, raw: &str, bind: Option<&str>) -> auth::LoginResult {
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

// Telegram executes the method in the webhook response. No outbound bot client is needed.
pub(super) async fn webhook(
    State(registry): State<Registry>,
    h: HeaderMap,
    Json(update): Json<Value>,
) -> Reply {
    let disabled = StatusCode::SERVICE_UNAVAILABLE;
    let secret = env::var("FUNFLEET_TELEGRAM_WEBHOOK_SECRET")
        .ok()
        .filter(|s| {
            (32..=256).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
        .ok_or(disabled)?;
    if h.get("x-telegram-bot-api-secret-token")
        .and_then(|v| v.to_str().ok())
        != Some(secret.as_str())
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let url = env::var("FUNFLEET_TELEGRAM_WEBAPP_URL")
        .ok()
        .and_then(|v| reqwest::Url::parse(&v).ok())
        .filter(|u| {
            u.scheme() == "https"
                && u.username().is_empty()
                && u.password().is_none()
                && u.path() == "/"
                && u.query().is_none()
                && u.fragment().is_none()
        })
        .ok_or(disabled)?;
    if env::var("TELEGRAM_BOT_TOKEN")
        .unwrap_or_default()
        .trim()
        .is_empty()
    {
        return Err(disabled);
    }
    let ignore = Json(json!({}));
    let message = &update["message"];
    let Some(chat) = message["chat"]["id"]
        .as_i64()
        .filter(|n| (1..=9007199254740991).contains(n))
    else {
        return Ok(ignore);
    };
    if message["chat"]["type"] != "private"
        || message["from"]["id"] != chat
        || message["from"]["is_bot"] != false
    {
        return Ok(ignore);
    }
    let text = match message["text"]
        .as_str()
        .and_then(|s| s.split_whitespace().next())
    {
        Some("/start") => "欢迎使用 FunFleet。打开小程序管理会话。",
        Some("/app") => "打开 FunFleet 小程序",
        _ => return Ok(ignore),
    };
    let id = update["update_id"]
        .as_i64()
        .filter(|n| *n >= 0)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let owner = registry.values().find(|h| h.owner).ok_or(INTERNAL)?;
    let db = owner.lock()?;
    db.execute(
        "DELETE FROM telegram_updates WHERE received<unixepoch()-172800",
        [],
    )
    .map_err(|_| INTERNAL)?;
    if db
        .execute(
            "INSERT OR IGNORE INTO telegram_updates VALUES(?1,unixepoch())",
            [id],
        )
        .map_err(|_| INTERNAL)?
        == 0
    {
        return Ok(ignore);
    }
    Ok(Json(
        json!({"method":"sendMessage","chat_id":chat,"text":text,
        "reply_markup":{"inline_keyboard":[[{"text":"打开应用","web_app":{"url":url.as_str()}}]]}}),
    ))
}
