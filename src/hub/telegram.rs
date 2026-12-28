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
    login(&registry, &req.init_data, Some(hub))
}

fn scope(hub: &Hub) -> String {
    format!("{}:{}", hub.read_scope, passkeys::fingerprint(hub))
}

fn bound<'a>(
    registry: &'a Registry,
    db: &Connection,
    id: i64,
) -> Result<Option<&'a Arc<Hub>>, StatusCode> {
    let binding: Option<(String, Option<String>)> = db
        .query_row(
            "SELECT namespace,scope FROM telegram_bindings WHERE telegram_id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?;
    let Some((ns, Some(stamp))) = binding else {
        return Ok(None);
    };
    Ok(registry
        .values()
        .find(|h| h.namespace == ns && scope(h) == stamp))
}

pub(super) fn login(registry: &Registry, raw: &str, bind: Option<&Hub>) -> auth::LoginResult {
    use axum::response::IntoResponse;
    let user = validate(raw)?;
    let id = user["telegramId"].as_i64().ok_or(INTERNAL)?;
    let owner = registry.values().find(|h| h.owner).ok_or(INTERNAL)?;
    let db = owner.lock()?;
    if let Some(hub) = bind {
        if db.execute("INSERT INTO telegram_bindings(telegram_id,namespace,scope) VALUES(?1,?2,?3)
            ON CONFLICT(telegram_id) DO UPDATE SET scope=excluded.scope WHERE namespace=excluded.namespace",
            params![id, hub.namespace, scope(hub)]).map_err(|_| INTERNAL)? == 0 {
            return Ok((StatusCode::CONFLICT, Json(json!({"error":"already_bound"}))).into_response());
        }
    }
    let Some(hub) = bound(registry, &db, id)? else {
        return Ok((
            StatusCode::UNAUTHORIZED,
            [("cache-control", "no-store")],
            Json(json!({"error":"not_bound","telegramId":id})),
        )
            .into_response());
    };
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
    let mut secrets = h.get_all("x-telegram-bot-api-secret-token").into_iter();
    if secrets
        .next()
        .filter(|_| secrets.next().is_none())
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
    let reviews = env::var("FUNFLEET_TELEGRAM_APPROVALS").as_deref() == Ok("1");
    let callback = update.get("callback_query");
    let message = callback.map_or(&update["message"], |q| &q["message"]);
    let sender = &callback.unwrap_or(message)["from"];
    let Some(chat) = message["chat"]["id"]
        .as_i64()
        .filter(|n| (1..=9007199254740991).contains(n))
    else {
        return Ok(ignore);
    };
    if message["chat"]["type"] != "private" || sender["id"] != chat || sender["is_bot"] != false {
        return Ok(ignore);
    }
    let command = if callback.is_some() {
        if !reviews || message["from"]["is_bot"] != true {
            return Ok(ignore);
        }
        Some("/review")
    } else {
        message["text"]
            .as_str()
            .and_then(|s| s.split_whitespace().next())
    };
    let text = match command {
        Some("/start") => {
            Some("欢迎使用 FunFleet。打开小程序管理会话，或使用 /pending 查询待处理数量。")
        }
        Some("/app") => Some("打开 FunFleet 小程序"),
        Some("/pending") => None,
        Some("/review") if reviews => None,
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
    let text = if let Some(text) = text {
        text.to_owned()
    } else {
        let target = bound(&registry, &db, chat)?;
        drop(db);
        if let Some(query) = callback {
            let id = query["id"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 128)
                .ok_or(StatusCode::BAD_REQUEST)?;
            let answer = if let Some(hub) = target {
                review_callback(hub, chat, query["data"].as_str().unwrap_or(""))?
            } else {
                "请先绑定当前空间"
            };
            return Ok(Json(
                json!({"method":"answerCallbackQuery","callback_query_id":id,"text":answer,"show_alert":true}),
            ));
        }
        if let Some(hub) = target {
            if command == Some("/review") {
                return review(hub, chat);
            }
            let (permissions,questions):(i64,i64) = hub.lock()?.query_row(
                "SELECT count(*) FILTER(WHERE question=0),count(*) FILTER(WHERE question=1)
                 FROM approvals a JOIN sessions s ON s.id=a.task WHERE s.state='running' AND a.allow IS NULL",
                [],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|INTERNAL)?;
            format!("待审批 {permissions} · 待回答 {questions}。请打开小程序核对并处理。")
        } else {
            "请先打开小程序绑定当前空间。".to_owned()
        }
    };
    Ok(Json(
        json!({"method":"sendMessage","chat_id":chat,"text":text,
        "reply_markup":{"inline_keyboard":[[{"text":"打开应用","web_app":{"url":url.as_str()}}]]}}),
    ))
}

fn review(hub: &Hub, chat: i64) -> Reply {
    let db = hub.lock()?;
    let pending:Option<(String,String,String,String,String)>=db.query_row(
        "SELECT a.task,a.key,s.machine,s.thread,a.details FROM approvals a JOIN sessions s ON s.id=a.task
         WHERE s.state='running' AND a.allow IS NULL AND a.question=0
         AND NOT EXISTS(SELECT 1 FROM terminal_control WHERE thread=s.thread AND expires>unixepoch())
         ORDER BY s.started,a.task LIMIT 1",
        [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(|_|INTERNAL)?;
    let mut result = json!({"method":"sendMessage","chat_id":chat,"protect_content":true,
        "link_preview_options":{"is_disabled":true},"text":"暂无待审批操作。"});
    if let Some((task, key, machine, thread, details)) = pending {
        if serde_json::from_str::<Value>(&details).is_ok_and(|v| v["targetUnspecified"] == true) {
            result["text"] =
                json!("Agent 未提供读取路径，请在小程序中核对。无法确认目标时请拒绝。");
            return Ok(Json(result));
        }
        result["text"] = json!("请在小程序中核对此请求。");
        let text = format!(
            "执行机 {machine} · 会话 {thread}\n按钮 2 分钟内有效。以下内容来自工具，请核对后操作。\n{details}"
        );
        if text.len() <= 4000
            && !details.trim().is_empty()
            && !text.chars().any(|ch| {
                (ch.is_control() && ch != '\n')
                    || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
        {
            let token = uuid::Uuid::new_v4().simple().to_string();
            db.execute(
                "INSERT OR REPLACE INTO telegram_reviews VALUES(?1,?2,?3,?4,unixepoch()+120)",
                params![chat, token, task, key],
            )
            .map_err(|_| INTERNAL)?;
            result["text"] = json!(text);
            result["reply_markup"] = json!({"inline_keyboard":[[
                {"text":"允许一次","callback_data":format!("ap:{token}")},
                {"text":"拒绝","callback_data":format!("dn:{token}")}
            ]]});
        }
    }
    Ok(Json(result))
}

fn review_callback(hub: &Hub, chat: i64, data: &str) -> Result<&'static str, StatusCode> {
    let stale = "请求已失效或已处理";
    let Some((action @ ("ap" | "dn"), nonce)) = data.split_once(':') else {
        return Ok(stale);
    };
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    let request:Option<(String,String,String)>=tx.query_row(
       "SELECT r.task,r.key,s.thread FROM telegram_reviews r JOIN approvals a ON a.task=r.task AND a.key=r.key JOIN sessions s ON s.id=r.task
        WHERE r.chat=?1 AND r.nonce=?2 AND r.expires>unixepoch() AND s.state='running' AND a.question=0 AND a.allow IS NULL",
        params![chat,nonce],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(|_|INTERNAL)?;
    let Some((task, key, thread)) = request else {
        return Ok(stale);
    };
    if control::check(&tx, &thread, None).is_err() {
        return Ok("会话控制权不可用");
    }
    let allow = action == "ap";
    if !resolve_approval(
        &tx,
        &task,
        &Decision {
            key,
            allow,
            answer: None,
        },
    )? {
        return Ok(stale);
    }
    tx.commit().map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(if allow {
        "已允许一次"
    } else {
        "已拒绝"
    })
}
