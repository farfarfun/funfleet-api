//! Official HTTP endpoints only. A loopback substitute exists exclusively in
//! the Hub's debug-only, explicitly enabled test mode.
use super::*;
use base64::engine::general_purpose::STANDARD;
use reqwest::{RequestBuilder, Url};
use ring::hmac;
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct App {
    pub app: String,
    pub provider: String,
    pub space: String,
    pub app_id: String,
    secret_var: String,
    #[serde(default)]
    webhook_var: String,
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub push: bool,
    #[serde(default)]
    pub topics: bool,
    #[serde(default)]
    pub robot_code: String,
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    field: String,
}

fn variable(name: &str) -> Res<String> {
    if !name.starts_with("FUNFLEET_CHANNEL_")
        || !name
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
    {
        return Err(UNAVAILABLE);
    }
    std::env::var(name)
        .ok()
        .filter(|s| (12..=512).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic()))
        .ok_or(UNAVAILABLE)
}

impl App {
    pub fn scope(&self) -> String {
        json!([self.provider, self.app_id, self.tenant]).to_string()
    }
    pub fn launch(&self, team: &Team) -> String {
        let mut url = format!(
            "{}/channels/{}/?app={}",
            team.origin.trim_end_matches('/'),
            self.provider,
            self.app
        );
        if self.provider == "dingtalk" {
            url.push_str("&corp_id=");
            url.push_str(&self.tenant);
        }
        url
    }
    pub fn config_valid(&self) -> bool {
        if !label(&self.app)
            || !label(&self.app_id)
            || !label(&self.space)
            || self.app.contains(['.', ':'])
        {
            return false;
        }
        match self.provider.as_str() {
            "telegram" => self.tenant.is_empty() && decimal(&self.app_id),
            "wechat" => {
                self.tenant.is_empty()
                    && !self.topics
                    && (!self.push
                        || (label(&self.template)
                            && self.field.strip_prefix("thing").is_some_and(decimal)))
            }
            "dingtalk" => {
                label(&self.tenant) && !self.topics && (!self.push || label(&self.robot_code))
            }
            _ => false,
        }
    }
    pub fn key(&self) -> Res<String> {
        let key = variable(&self.secret_var)?;
        if self.provider == "telegram"
            && !key
                .split_once(':')
                .is_some_and(|(prefix, token)| prefix == self.app_id && label(token))
        {
            return Err(UNAVAILABLE);
        }
        Ok(key)
    }
    pub fn webhook(&self) -> Res<String> {
        let key = variable(&self.webhook_var)?;
        if key.len() < 32
            || key.len() > 256
            || !key
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(UNAVAILABLE);
        }
        Ok(key)
    }
}

pub(super) fn apps() -> Res<Vec<App>> {
    let Some(raw) = std::env::var_os("FUNFLEET_CHANNELS") else {
        return Ok(Vec::new());
    };
    let list: Vec<App> =
        serde_json::from_str(raw.to_str().ok_or(UNAVAILABLE)?).map_err(|_| UNAVAILABLE)?;
    let mut names = std::collections::BTreeSet::new();
    let mut scopes = std::collections::BTreeSet::new();
    if list.len() > 64
        || list
            .iter()
            .any(|c| !c.config_valid() || !names.insert(c.app.clone()) || !scopes.insert(c.scope()))
    {
        return Err(UNAVAILABLE);
    }
    Ok(list)
}

pub(super) fn app(name: &str) -> Res<App> {
    apps()?.into_iter().find(|c| c.app == name).ok_or(MISSING)
}

pub(super) fn decimal(value: &str) -> bool {
    !value.starts_with('0')
        && value.bytes().all(|c| c.is_ascii_digit())
        && value.parse::<i64>().is_ok_and(|v| v > 0)
}

fn telegram(auth: &str, key: &str) -> Res<(String, String, Option<i64>)> {
    if auth.len() > 16384 || auth.contains(['#', '\r', '\n', '\t']) {
        return Err(INVALID);
    }
    let raw = Url::parse(&format!("https://localhost/?{auth}")).map_err(|_| INVALID)?;
    let mut fields = BTreeMap::new();
    for (k, v) in raw.query_pairs() {
        if k.is_empty()
            || !k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || v.contains(['\r', '\n'])
            || fields.insert(k.into_owned(), v.into_owned()).is_some()
        {
            return Err(INVALID);
        }
    }
    let signature = fields
        .remove("hash")
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(INVALID)?;
    let mut tag = [0u8; 32];
    for (i, b) in tag.iter_mut().enumerate() {
        *b = u8::from_str_radix(&signature[2 * i..2 * i + 2], 16).map_err(|_| INVALID)?;
    }
    let text = fields
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let salt = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, b"WebAppData"),
        key.as_bytes(),
    );
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, salt.as_ref()),
        text.as_bytes(),
        &tag,
    )
    .map_err(|_| INVALID)?;
    let issued = fields
        .get("auth_date")
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or(INVALID)?;
    if !(now() - PLATFORM_WINDOW..=now() + PLATFORM_SKEW).contains(&issued) {
        return Err(INVALID);
    }
    let user: Value =
        serde_json::from_str(fields.get("user").ok_or(INVALID)?).map_err(|_| INVALID)?;
    let who = user["id"]
        .as_i64()
        .filter(|n| (1..=9007199254740991).contains(n) && user["is_bot"] != true)
        .ok_or(INVALID)?;
    // The canonical signature is invariant under query reordering/re-escaping.
    Ok((
        who.to_string(),
        digest(&signature.to_ascii_lowercase()),
        Some(issued),
    ))
}

pub(super) fn signed(headers: &HeaderMap, cfg: &App) -> Res<()> {
    fn header<'a>(h: &'a HeaderMap, k: &str) -> Res<&'a str> {
        let mut values = h.get_all(k).into_iter();
        values
            .next()
            .filter(|_| values.next().is_none())
            .and_then(|v| v.to_str().ok())
            .ok_or(INVALID)
    }
    match cfg.provider.as_str() {
        "telegram" => {
            let expected = cfg.webhook()?;
            let key = hmac::Key::new(hmac::HMAC_SHA256, expected.as_bytes());
            let tag = hmac::sign(&key, expected.as_bytes());
            hmac::verify(
                &key,
                header(headers, "x-telegram-bot-api-secret-token")?.as_bytes(),
                tag.as_ref(),
            )
            .map_err(|_| INVALID)
        }
        "dingtalk" if label(&cfg.robot_code) => {
            let time = header(headers, "timestamp")?;
            let seconds = time.parse::<i64>().map_err(|_| INVALID)? / 1000;
            if !(now() - 120..=now() + 5).contains(&seconds) {
                return Err(INVALID);
            }
            let key = cfg.key()?;
            let provided = STANDARD
                .decode(header(headers, "sign")?)
                .map_err(|_| INVALID)?;
            hmac::verify(
                &hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()),
                format!("{time}\n{key}").as_bytes(),
                &provided,
            )
            .map_err(|_| INVALID)
        }
        _ => Err(MISSING),
    }
}

fn base(team: &Team, official: &str) -> Res<String> {
    if !team.testing {
        return Ok(official.to_owned());
    }
    // Tests must never silently fall through to an external platform.
    let fake = std::env::var("FUNFLEET_CHANNEL_TEST_URL").map_err(|_| UNAVAILABLE)?;
    let url = Url::parse(&fake).map_err(|_| UNAVAILABLE)?;
    let port = url.port().filter(|&p| p != 0).ok_or(UNAVAILABLE)?;
    if fake != format!("http://127.0.0.1:{port}") {
        return Err(UNAVAILABLE);
    }
    Ok(fake)
}

#[derive(Debug)]
pub(super) enum Outcome {
    Sent(String),
    Retry(i64),
    Permanent(&'static str),
    Cancelled,
    Unknown,
}

async fn request(req: RequestBuilder, side_effect: bool) -> Result<Value, Outcome> {
    use Outcome::*;
    let interrupted = || if side_effect { Unknown } else { Retry(0) };
    let mut response = req
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|e| {
            if e.is_connect() {
                Retry(0)
            } else {
                interrupted()
            }
        })?;
    let code = response.status();
    let retry = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok()?.parse::<i64>().ok());
    let mut raw = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| interrupted())? {
        if raw.len() + chunk.len() > 131072 {
            return Err(interrupted());
        }
        raw.extend_from_slice(&chunk);
    }
    let value: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    if code == StatusCode::TOO_MANY_REQUESTS
        || value["error_code"] == 429
        || value["errcode"] == 45009
    {
        let delay = value["parameters"]["retry_after"]
            .as_i64()
            .or(retry)
            .unwrap_or(30);
        return Err(Retry(delay.clamp(1, 86400)));
    }
    if code.is_server_error() || code == StatusCode::REQUEST_TIMEOUT {
        return Err(interrupted());
    }
    // A WeChat one-shot subscription can be consumed or denied externally.
    // Do not block a new consent behind a permanently refused template send.
    if code.is_success() && side_effect && value["errcode"] == 43101 {
        return Err(Cancelled);
    }
    if !code.is_success()
        || value["ok"] == false
        || value["errcode"].as_i64().is_some_and(|v| v != 0)
    {
        return Err(Permanent("platform_rejected"));
    }
    if !value.is_object() {
        return Err(interrupted());
    }
    Ok(value)
}

async fn ding_token(team: &Team, cfg: &App, key: &str) -> Result<String, Outcome> {
    let api =
        base(team, "https://api.dingtalk.com").map_err(|_| Outcome::Permanent("configuration"))?;
    let data = request(
        team.client
            .post(format!("{api}/v1.0/oauth2/accessToken"))
            .json(&json!({"appKey":cfg.app_id,"appSecret":key})),
        false,
    )
    .await?;
    data["accessToken"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(String::from)
        .ok_or(Outcome::Permanent("application_denied"))
}

pub(super) async fn exchange(
    team: &Team,
    cfg: &App,
    grant: &str,
) -> Res<(String, String, Option<i64>)> {
    let key = cfg.key()?;
    if cfg.provider == "telegram" {
        return telegram(grant, &key);
    }
    if !label(grant) {
        return Err(INVALID);
    }
    let map = |e| {
        if matches!(e, Outcome::Permanent(_)) {
            INVALID
        } else {
            UNAVAILABLE
        }
    };
    let who = match cfg.provider.as_str() {
        "wechat" => {
            let api = base(team, "https://api.weixin.qq.com")?;
            let data = request(
                team.client
                    .get(format!("{api}/sns/jscode2session"))
                    .query(&[
                        ("appid", cfg.app_id.as_str()),
                        ("secret", key.as_str()),
                        ("js_code", grant),
                        ("grant_type", "authorization_code"),
                    ]),
                false,
            )
            .await
            .map_err(map)?;
            // Neither the session key nor UnionID is a FunFleet login credential.
            data["openid"].as_str().map(String::from)
        }
        "dingtalk" => {
            let api = base(team, "https://oapi.dingtalk.com")?;
            let token = ding_token(team, cfg, &key).await.map_err(map)?;
            let data = request(
                team.client
                    .post(format!("{api}/topapi/v2/user/getuserinfo"))
                    .query(&[("access_token", token)])
                    .json(&json!({"code":grant})),
                false,
            )
            .await
            .map_err(map)?;
            // Only enterprise-internal applications are supported. A staff ID is
            // always scoped to the configured app and its authorized corporation.
            for name in ["corpId", "corp_id", "corpid"] {
                if let Some(corp) = data["result"].get(name)
                    && corp.as_str() != Some(&cfg.tenant)
                {
                    return Err(INVALID);
                }
            }
            data["result"]["userid"].as_str().map(String::from)
        }
        _ => return Err(MISSING),
    }
    .filter(|s| label(s))
    .ok_or(INVALID)?;
    Ok((who, digest(grant), None))
}

pub(super) async fn notify(team: &Team, cfg: &App, job: &delivery::Dispatch) -> Outcome {
    match send(team, cfg, job).await {
        Ok(receipt) => Outcome::Sent(receipt),
        Err(outcome) => outcome,
    }
}

async fn send(team: &Team, cfg: &App, job: &delivery::Dispatch) -> Result<String, Outcome> {
    use Outcome::*;
    let (who, thread, text, recall) = (
        job.who.as_str(),
        job.thread.as_deref(),
        job.text.as_str(),
        job.recall(),
    );
    let invalid = |_| Permanent("configuration");
    let key = cfg.key().map_err(invalid)?;
    if recall.is_some() && cfg.provider != "telegram" {
        return Err(Permanent("no_recall"));
    }
    match cfg.provider.as_str() {
        "telegram" => {
            let api = base(team, "https://api.telegram.org").map_err(invalid)?;
            let (method, mut payload) = if let Some(id) = recall {
                let n = id.parse::<i64>().map_err(|_| Permanent("no_receipt"))?;
                ("deleteMessage", json!({"chat_id":who,"message_id":n}))
            } else {
                (
                    "sendMessage",
                    json!({"chat_id":who,"text":text,"link_preview_options":{"is_disabled":true},"protect_content":true}),
                )
            };
            if recall.is_none()
                && let Some(topic) = thread
            {
                payload["message_thread_id"] = json!(
                    topic
                        .parse::<i64>()
                        .map_err(|_| Permanent("invalid_topic"))?
                );
            }
            job.authorize(team, cfg)?;
            let value = request(
                team.client
                    .post(format!("{api}/bot{key}/{method}"))
                    .json(&payload),
                true,
            )
            .await?;
            if value["ok"] != true {
                return Err(Unknown);
            }
            if let Some(id) = recall {
                return if value["result"] == true {
                    Ok(id.to_owned())
                } else {
                    Err(Unknown)
                };
            }
            if value["result"]["chat"]["id"]
                .as_i64()
                .map(|v| v.to_string())
                .as_deref()
                != Some(who)
            {
                return Err(Unknown);
            }
            value["result"]["message_id"]
                .as_i64()
                .filter(|id| *id > 0)
                .map(|n| n.to_string())
                .ok_or(Unknown)
        }
        "wechat" => {
            let api = base(team, "https://api.weixin.qq.com").map_err(invalid)?;
            let v = request(
                team.client
                    .post(format!("{api}/cgi-bin/stable_token"))
                    .json(&json!({
                        "grant_type":"client_credential","appid":cfg.app_id,"secret":key
                    })),
                false,
            )
            .await?;
            let token = v["access_token"]
                .as_str()
                .ok_or(Permanent("application_denied"))?;
            job.authorize(team, cfg)?;
            let result = request(
                team.client
                    .post(format!("{api}/cgi-bin/message/subscribe/send"))
                    .query(&[("access_token", token)])
                    .json(&json!({
                        "touser":who,"template_id":cfg.template,"page":"pages/index/index",
                        "data":{(cfg.field.as_str()):{"value":"群聊有新消息"}}
                    })),
                true,
            )
            .await?;
            if result["errcode"] == 0 {
                Ok("accepted".to_owned())
            } else {
                Err(Unknown)
            }
        }
        "dingtalk" => {
            let api = base(team, "https://api.dingtalk.com").map_err(invalid)?;
            let token = ding_token(team, cfg, &key).await?;
            job.authorize(team, cfg)?;
            let result = request(
                team.client
                    .post(format!("{api}/v1.0/robot/oToMessages/batchSend"))
                    .header("x-acs-dingtalk-access-token", token)
                    .json(&json!({
                        "robotCode":cfg.robot_code,"userIds":[who],"msgKey":"sampleText",
                        "msgParam":json!({"content":text}).to_string()
                    })),
                true,
            )
            .await?;
            if result["invalidStaffIdList"]
                .as_array()
                .is_some_and(|ids| !ids.is_empty())
            {
                return Err(Permanent("recipient_denied"));
            }
            if let Some(ids) = result["flowControlledStaffIdList"].as_array()
                && !ids.is_empty()
            {
                return if ids.iter().any(|id| id.as_str() == Some(who)) {
                    Err(Retry(1))
                } else {
                    Err(Unknown)
                };
            }
            result["processQueryKey"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() < 512)
                .map(String::from)
                .ok_or(Unknown)
        }
        _ => Err(Permanent("unsupported")),
    }
}

// A DingTalk session webhook is a short-lived capability for a generic answer
// to this exact event. It never enters a route, a log or the durable outbox.
pub(super) async fn ding_reply(team: &Team, url: &str, expires: i64) {
    // DingTalk expresses the expiry in milliseconds. Reserve the full HTTP
    // timeout as well, so a reply cannot start with an almost-expired grant.
    if expires <= jiff::Timestamp::now().as_millisecond() + 6_000 {
        return;
    }
    let Ok(parsed) = Url::parse(url) else {
        return;
    };
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("oapi.dingtalk.com")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/robot/sendBySession"
        || parsed.fragment().is_some()
    {
        return;
    }
    let Ok(api) = base(team, "https://oapi.dingtalk.com") else {
        return;
    };
    let Some(query) = parsed.query() else {
        return;
    };
    let _ = request(
        team.client
            .post(format!("{api}/robot/sendBySession?{query}"))
            .json(&json!({
                "msgtype":"text","text":{"content":"请在工作台打开 FunFleet 选择目标群并确认。"}
            })),
        true,
    )
    .await;
}
