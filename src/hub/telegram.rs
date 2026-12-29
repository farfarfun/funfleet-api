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

fn web_app_url() -> Option<reqwest::Url> {
    env::var("FUNFLEET_TELEGRAM_WEBAPP_URL")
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
}

// Commands are answered through the webhook response.
pub(super) async fn webhook(
    axum::Extension(bot): axum::Extension<Option<Sender>>,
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
    let url = web_app_url().ok_or(disabled)?;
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
        Some("/notify_on")
            if bot.is_some()
                && message["text"] == "/notify_on"
                && message.get("forward_origin").is_none()
                && message["date"].as_u64().is_some_and(|issued| {
                    auth::now().is_some_and(|now| issued <= now && now - issued <= 120)
                }) =>
        {
            None
        }
        Some("/notify_off") => None,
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
        if matches!(command, Some("/notify_on" | "/notify_off")) {
            let (stamp, identity, reply) = if command == Some("/notify_off") {
                (String::new(), String::new(), "已关闭任务提醒。")
            } else if let (Some(hub), Some(bot)) = (target, bot) {
                (
                    scope(hub),
                    bot.identity,
                    "已开启当前空间的完成、审批和问答提醒。发送 /notify_off 关闭。",
                )
            } else {
                return Ok(ignore);
            };
            let Some(issued) = message["date"].as_i64().filter(|t| *t > 0) else {
                return Ok(ignore);
            };
            // Keep the opt-out timestamp. Telegram may deliver updates out of order
            // and randomizes update IDs after a week of inactivity.
            if db.execute(
                "INSERT INTO telegram_notices(chat,scope,bot,issued,last_update) VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(chat) DO UPDATE SET scope=excluded.scope,bot=excluded.bot,
                   issued=excluded.issued,last_update=excluded.last_update
                 WHERE (issued,last_update)<(excluded.issued,excluded.last_update)",
                params![chat, stamp, identity, issued, id],
            ).map_err(|_| INTERNAL)? == 0 {
                return Ok(ignore);
            }
            return Ok(Json(
                json!({"method":"sendMessage","chat_id":chat,"text":reply}),
            ));
        }
        drop(db);
        if let Some(query) = callback {
            let id = query["id"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 128)
                .ok_or(StatusCode::BAD_REQUEST)?;
            let (answer, changed) = if let Some(hub) = target {
                review_callback(hub, chat, query["data"].as_str().unwrap_or(""))?
            } else {
                ("请先绑定当前空间", false)
            };
            if changed
                && let Some(bot) = bot
                && env::var("FUNFLEET_TELEGRAM_EDIT_REVIEWS").as_deref() == Ok("1")
                && let Some(message_id) = message["message_id"].as_i64().filter(|v| *v > 0)
                && message["from"]["id"].as_u64() == Some(bot.id)
            {
                bot.finish_review(chat, message_id, answer);
            }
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

fn review_callback(hub: &Hub, chat: i64, data: &str) -> Result<(&'static str, bool), StatusCode> {
    let stale = "请求已失效或已处理";
    let Some((action @ ("ap" | "dn"), nonce)) = data.split_once(':') else {
        return Ok((stale, false));
    };
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    let request:Option<(String,String,String)>=tx.query_row(
       "SELECT r.task,r.key,s.thread FROM telegram_reviews r JOIN approvals a ON a.task=r.task AND a.key=r.key JOIN sessions s ON s.id=r.task
        WHERE r.chat=?1 AND r.nonce=?2 AND r.expires>unixepoch() AND s.state='running' AND a.question=0 AND a.allow IS NULL",
        params![chat,nonce],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(|_|INTERNAL)?;
    let Some((task, key, thread)) = request else {
        return Ok((stale, false));
    };
    if control::check(&tx, &thread, None).is_err() {
        return Ok(("会话控制权不可用", false));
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
        return Ok((stale, false));
    }
    tx.commit().map_err(|_| INTERNAL)?;
    hub.notify();
    Ok((
        if allow {
            "已允许一次"
        } else {
            "已拒绝"
        },
        true,
    ))
}

#[derive(Clone)]
pub(super) struct Sender {
    id: u64,
    owner: Arc<Hub>,
    client: reqwest::Client,
    endpoint: reqwest::Url,
    identity: String,
    slots: Arc<tokio::sync::Semaphore>,
}

impl Sender {
    pub(super) fn configured(owner: Arc<Hub>) -> Result<Option<Self>, Error> {
        if env::var("FUNFLEET_TELEGRAM_NOTIFICATIONS").as_deref() != Ok("1") {
            return Ok(None);
        }
        let token = env::var("TELEGRAM_BOT_TOKEN")?;
        let (id, secret) = token.split_once(':').ok_or("invalid bot token")?;
        if id.is_empty()
            || !id.bytes().all(|b| b.is_ascii_digit())
            || secret.is_empty()
            || !secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("invalid bot token".into());
        }
        let base = match env::var("FUNFLEET_TELEGRAM_LOCAL_PORT") {
            Ok(port) => format!("http://127.0.0.1:{}", port.parse::<u16>()?),
            Err(env::VarError::NotPresent) => "https://api.telegram.org".to_string(),
            Err(e) => return Err(e.into()),
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(6))
            .build()?;
        Ok(Some(Self {
            id: id.parse()?,
            owner,
            client,
            endpoint: reqwest::Url::parse(&format!("{base}/bot{token}/sendMessage"))?,
            identity: format!("{base}/{id}"),
            slots: Arc::new(tokio::sync::Semaphore::new(8)),
        }))
    }

    fn finish_review(self, chat: i64, message_id: i64, answer: &'static str) {
        let Ok(permit) = self.slots.clone().try_acquire_owned() else {
            return;
        };
        let Ok(url) = self.endpoint.join("editMessageText") else {
            return;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let _=self.client.post(url).json(&json!({"chat_id":chat,"message_id":message_id,"text":answer,"reply_markup":{"inline_keyboard":[]}})).send().await;
        });
    }

    pub(super) fn notify(self, hub: &Hub, db: &Connection, task: &str, request: Option<&Ask>) {
        let Ok(permit) = self.slots.clone().try_acquire_owned() else {
            return;
        };
        let stamp = scope(hub);
        let text = match request {
            Some(a) if a.question => "有新的待回答问题，请打开小程序。",
            Some(_) => "有新的工具审批，请打开小程序。",
            None => "任务已完成，请打开小程序查看。",
        };
        let mut body = json!({"text":text,"protect_content":true});
        if let Some(mut url) = web_app_url() {
            let mut label = "打开应用";
            if env::var("FUNFLEET_TELEGRAM_SESSION_LINKS").as_deref() == Ok("1")
                && let Ok(thread) =
                    db.query_row("SELECT thread FROM sessions WHERE id=?1", [task], |row| {
                        row.get::<_, String>(0)
                    })
                && uuid::Uuid::parse_str(&thread).is_ok()
            {
                url.query_pairs_mut()
                    .append_pair("startapp", &format!("session_{thread}"));
                label = "打开会话";
            }
            body["reply_markup"] =
                json!({"inline_keyboard":[[{"text":label,"web_app":{"url":url.as_str()}}]]});
        }
        tokio::spawn(async move {
            let _permit = permit;
            let chats = {
                let Ok(db) = self.owner.db.lock() else { return };
                let Ok(mut stmt)=db.prepare("SELECT chat FROM telegram_notices n JOIN telegram_bindings b ON b.telegram_id=n.chat AND b.scope=n.scope WHERE n.scope=?1 AND n.bot=?2 LIMIT 32") else{return};
                let Ok(rows) =
                    stmt.query_map(params![stamp, self.identity], |r| r.get::<_, i64>(0))
                else {
                    return;
                };
                rows.flatten().collect::<Vec<_>>()
            };
            for chat in chats {
                let subscribed=self.owner.db.lock().ok().is_some_and(|db|db.query_row("SELECT EXISTS(SELECT 1 FROM telegram_notices WHERE chat=?1 AND scope=?2 AND bot=?3)",params![chat,stamp,self.identity],|r|r.get::<_,bool>(0)).unwrap_or(false));
                if subscribed {
                    body["chat_id"] = json!(chat);
                    let _ = self
                        .client
                        .post(self.endpoint.clone())
                        .json(&body)
                        .send()
                        .await;
                }
            }
        });
    }
}
