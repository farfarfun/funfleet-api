use super::*;
use axum::response::{IntoResponse, Response};

fn now() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

fn refresh(params: &HashMap<String, String>) -> bool {
    matches!(
        params.get("refresh").map(String::as_str),
        Some("1" | "true")
    )
}

fn credits_label(raw: &Value) -> Option<String> {
    let mut parts = Vec::new();
    if raw["unlimited"] == true {
        parts.push("Unlimited credits".to_owned());
    } else if let Some(amount) = raw["balance"].as_f64().filter(|v| v.is_finite()) {
        let rounded = format!("{amount:.2}");
        let (whole, fraction) = rounded.split_once('.')?;
        let mut number = String::new();
        for (i, c) in whole.char_indices() {
            if i > 0 && (whole.len() - i) % 3 == 0 && !number.ends_with('-') {
                number.push(',');
            }
            number.push(c);
        }
        let fraction = fraction.trim_end_matches('0');
        if !fraction.is_empty() {
            number.push('.');
            number.push_str(fraction);
        }
        parts.push(format!("{number} credits"));
    }
    if let Some(n) = raw["freeResets"].as_u64().filter(|n| *n > 0) {
        parts.push(format!("{n} free reset{}", if n == 1 { "" } else { "s" }));
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

fn pace(used: f64, minutes: Option<u64>, reset: Option<u64>, time: i64) -> Option<Value> {
    if used == 100.0 {
        return Some(json!({"status":"reached"}));
    }
    let duration = minutes?.checked_mul(60_000)? as f64;
    let remaining = reset? as f64 - time as f64;
    let elapsed = duration - remaining;
    // Ignore brief bursts at the start of a window.
    if used <= 0.0 || remaining <= 0.0 || elapsed < (duration * 0.01).clamp(60_000.0, 3_600_000.0) {
        return None;
    }
    let projected = used * duration / elapsed;
    if projected > 100.0 {
        let until_empty = elapsed * (100.0 - used) / used;
        return Some(json!({"status":"runsOut","at":time + until_empty.round() as i64}));
    }
    Some(json!({"status":if projected >= 90.0 {"tight"} else {"onTrack"}}))
}

async fn fetch(
    hub: Arc<Hub>,
    headers: HeaderMap,
    name: String,
    force: bool,
) -> Result<Value, StatusCode> {
    hub.authorize(&headers)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    if !force {
        let cached:Option<String>=hub.lock()?.query_row(
            "SELECT data FROM quota_cache JOIN machines ON name=machine WHERE machine=?1 AND quotas AND seen>=unixepoch()-15 AND expires>unixepoch()",
            [&name],|r|r.get(0)).optional().map_err(|_|INTERNAL)?;
        if let Some(data) = cached {
            return serde_json::from_str(&data).map_err(|_| INTERNAL);
        }
    }
    let Json(data) = inspect(
        Tenant(hub.clone()),
        headers,
        Path(name.clone()),
        Json(project::View::Quotas),
    )
    .await?;
    let raw: Value = if data.success {
        serde_json::from_str(&data.output).map_err(|_| StatusCode::BAD_GATEWAY)?
    } else {
        Value::Null
    };
    let time = now();
    let mut accounts = Vec::new();
    let mut ttl = 60;
    for agent in ["codex", "claude", "agy", "kimi"] {
        let raw = if raw[agent].is_object() {
            &raw[agent]
        } else if agent == "codex" && raw.get("codex").is_none() {
            &raw
        } else {
            continue;
        };
        if raw["readFailed"] == true {
            ttl = 30;
            accounts.push(json!({"agent":agent,"available":true,"status":"error","buckets":[],"updatedAt":time}));
            continue;
        }
        let mut buckets = vec![];
        let groups = raw["groups"]
            .as_object()
            .into_iter()
            .flatten()
            .take(32)
            .filter(|(id, _)| matches!(agent, "codex" | "agy") && codex::quota_id(id))
            .map(|(id, group)| (id.as_str(), group));
        let mut seen = std::collections::HashSet::new();
        let mut ids = std::collections::HashSet::new();
        for (id, entry) in std::iter::once((agent, raw)).chain(groups) {
            let group = entry["name"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 80 && !s.chars().any(char::is_control))
                .or_else(|| (id != agent).then_some(id));
            for key in ["primary", "secondary"] {
                let window = &entry[key];
                let Some(used) = window["used"]
                    .as_f64()
                    .filter(|v| (0.0..=100.0).contains(v))
                else {
                    continue;
                };
                let label = match window["minutes"].as_u64() {
                    Some(10080) => "7d".to_owned(),
                    Some(n) if n > 0 && n % 60 == 0 => format!("{}h", n / 60),
                    Some(n) if n > 0 => format!("{n}m"),
                    _ => key.to_owned(),
                };
                let reset = window["reset"]
                    .as_u64()
                    .filter(|n| *n > 0)
                    .map(|n| if n < 1000000000000 { n * 1000 } else { n })
                    .filter(|n| *n <= 253402300799999);
                if !seen.insert((group, label.clone(), used.to_bits(), reset))
                    || !ids.insert((id, key))
                {
                    continue;
                }
                let display =
                    group.map_or_else(|| label.clone(), |name| format!("{name} · {label}"));
                let mut bucket = json!({"id":format!("{id}-{key}"),"label":display,"usedPercent":used,"remainingPercent":100.0-used,"resetsAt":reset});
                if let Some(value) = pace(used, window["minutes"].as_u64(), reset, time) {
                    bucket["pace"] = value;
                }
                if let Some(group) = group {
                    bucket["group"] = json!(group);
                }
                buckets.push(bucket);
            }
        }
        let credits = if agent == "codex" {
            credits_label(raw)
        } else {
            None
        };
        let mut account = json!({"agent":agent,"available":true,"creditsLabel":credits,"status":if buckets.is_empty() {"unavailable"} else {"ok"},"buckets":buckets,"updatedAt":time});
        if agent == "codex" {
            if raw["signedOut"] == true {
                account["status"] = json!("unauthenticated");
            } else if raw["accountReadFailed"] == true {
                account["status"] = json!("error");
                ttl = 30;
            } else if raw["apiKeyAuth"] == true && buckets.is_empty() {
                account["status"] = json!("custom_provider");
                account["accountLabel"] = json!("OpenAI API Key");
                account["planLabel"] = json!("API Key");
            }
            if let Some(plan) = raw["plan"].as_str().and_then(codex::plan_label) {
                account["planLabel"] = json!(plan);
            }
            if raw["spendControlReached"] == true {
                account["note"] = json!("Spend control limit reached");
            }
        }
        if agent == "claude" {
            if raw["signedOut"] == true {
                account["status"] = json!("unauthenticated");
                account["buckets"] = json!([]);
            } else if raw["customProvider"] == true && buckets.is_empty() {
                account["status"] = json!("custom_provider");
            }
        }
        accounts.push(account);
    }
    let db = hub.lock()?;
    if db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM disabled_kimi_quota WHERE machine=?1)",
            [&name],
            |r| r.get::<_, bool>(0),
        )
        .map_err(|_| INTERNAL)?
    {
        accounts.retain(|v| v["agent"] != "kimi");
    }
    let data = json!({"accounts":accounts,"fetchedAt":time});
    db.execute(
        "INSERT OR REPLACE INTO quota_cache VALUES(?1,?2,unixepoch()+?3)",
        params![name, data.to_string(), ttl],
    )
    .map_err(|_| INTERNAL)?;
    Ok(data)
}

pub(super) async fn one(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(name): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response, StatusCode> {
    let (code, data) = match fetch(hub, h, name, refresh(&params)).await {
        Ok(data) => (StatusCode::OK, data),
        Err(StatusCode::CONFLICT) => (
            StatusCode::CONFLICT,
            json!({"code":"runner_upgrade_required","error":"Quota inspection unavailable"}),
        ),
        Err(e) => return Err(e),
    };
    Ok((code, [("cache-control", "no-store")], Json(data)).into_response())
}

pub(super) async fn all(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response, StatusCode> {
    hub.authorize(&h)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    let force = refresh(&params);
    let online = query(
        &*hub.lock()?,
        "SELECT json_object('machineId',name,'machineName',coalesce((SELECT label FROM machine_labels WHERE machine=machines.name),name),'supported',json(iif(quotas,'true','false')),'accounts',json('[]'),'fetchedAt',NULL) FROM machines WHERE seen>=unixepoch()-15 ORDER BY name",
        [],
    )?;
    let mut jobs = tokio::task::JoinSet::new();
    for mut item in online {
        let hub = hub.clone();
        let headers = h.clone();
        jobs.spawn(async move {
            if item["supported"] == true {
                match fetch(
                    hub,
                    headers,
                    item["machineId"].as_str().unwrap_or_default().into(),
                    force,
                )
                .await
                {
                    Ok(data) => {
                        item["accounts"] = data["accounts"].clone();
                        item["fetchedAt"] = data["fetchedAt"].clone();
                    }
                    Err(_) => item["error"] = json!("Quota inspection failed"),
                }
            }
            item
        });
    }
    let mut machines = vec![];
    while let Some(item) = jobs.join_next().await {
        machines.push(item.map_err(|_| INTERNAL)?);
    }
    machines.sort_by(|a, b| a["machineId"].as_str().cmp(&b["machineId"].as_str()));
    Ok((
        [("cache-control", "no-store")],
        Json(json!({"machines":machines,"updatedAt":now()})),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn project_only_after_a_meaningful_sample() {
        let time = 100_000_000;
        let sample = |used, elapsed: u64| pace(used, Some(300), Some(118_000_000 - elapsed), time);
        assert_eq!(sample(0., 9_000_000), None);
        assert_eq!(sample(50., 179_999), None);
        assert_eq!(
            sample(50., 180_000),
            Some(json!({"status":"runsOut","at":100_180_000}))
        );
        assert_eq!(sample(25., 9_000_000), Some(json!({"status":"onTrack"})));
        assert_eq!(sample(45., 9_000_000), Some(json!({"status":"tight"})));
        assert_eq!(sample(50., 9_000_000), Some(json!({"status":"tight"})));
        assert_eq!(sample(50., 18_000_000), None);
        assert_eq!(
            pace(100., None, None, time),
            Some(json!({"status":"reached"}))
        );
    }

    #[test]
    fn credits_accept_only_numeric_fields() {
        assert_eq!(
            credits_label(&json!({"balance":1234.5,"freeResets":1})).as_deref(),
            Some("1,234.5 credits · 1 free reset")
        );
        assert_eq!(
            credits_label(&json!({"unlimited":true,"balance":12,"freeResets":0})).as_deref(),
            Some("Unlimited credits")
        );
        assert_eq!(
            credits_label(&json!({"balance":"private","freeResets":-1})),
            None
        );
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UsageQuery {
    agent: Agent,
    #[serde(default)]
    force: bool,
}

pub(super) async fn usage_query(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(query): Json<UsageQuery>,
) -> Result<Response, StatusCode> {
    if !kimi_status(&hub, &h, &name, query.agent)? {
        return Err(StatusCode::CONFLICT);
    }
    let data = fetch(hub, h, name, query.force).await?;
    let account = data["accounts"]
        .as_array()
        .and_then(|a| a.iter().find(|v| v["agent"] == "kimi"))
        .ok_or(StatusCode::CONFLICT)?;
    let window = |id: &str| {
        account["buckets"]
            .as_array()?
            .iter()
            .find(|v| v["id"] == id)
            .map(|v| json!({"usedPercent":v["usedPercent"],"resetsAt":v["resetsAt"]}))
    };
    let result = json!({"agent":"kimi","templateId":"kimi-coding-plan","status":if account["status"]=="ok"{"success"}else{"error"},"fiveHour":window("kimi-primary"),"sevenDay":window("kimi-secondary"),"queriedAt":data["fetchedAt"],"stale":false});
    Ok(([("cache-control", "no-store")], Json(result)).into_response())
}

fn kimi_template() -> Value {
    json!({
        "id":"kimi-coding-plan","name":"Kimi Coding Plan",
        "description":"Kimi For Coding 5-hour and 7-day windows.","adapter":"kimi-coding",
        "request":{"url":"{{baseOrigin}}/coding/v1/usages","method":"GET","headers":{"Accept":"application/json","Authorization":"Bearer {{apiKey}}"}},
        "fiveHour":{"remainingPath":"limits[0].detail.remaining","limitPath":"limits[0].detail.limit","resetPath":"limits[0].detail.resetTime","resetUnit":"iso"},
        "sevenDay":{"remainingPath":"usage.remaining","limitPath":"usage.limit","resetPath":"usage.resetTime","resetUnit":"iso"}
    })
}

fn kimi_status(hub: &Hub, h: &HeaderMap, name: &str, agent: Agent) -> Result<bool, StatusCode> {
    hub.authorize(h)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    if agent != Agent::Kimi {
        return Err(StatusCode::BAD_REQUEST);
    }
    hub.lock()?.query_row("SELECT NOT EXISTS(SELECT 1 FROM disabled_kimi_quota WHERE machine=?1) FROM machines WHERE name=?1 AND kimi_quota AND quotas AND seen>=unixepoch()-15",[name],|r|r.get(0)).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::CONFLICT)
}

fn kimi_settings(enabled: bool) -> Response {
    let data = json!({"agent":"kimi","enabled":enabled,"templateId":"kimi-coding-plan","template":kimi_template(),
        "credentials":{"baseUrl":{"configured":true,"source":"config"},"apiKey":{"configured":true,"source":"environment"}}});
    ([("cache-control", "no-store")], Json(data)).into_response()
}

#[derive(Deserialize)]
pub(super) struct UsageAgent {
    agent: Agent,
}

pub(super) async fn settings(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(name): Path<String>,
    Query(query): Query<UsageAgent>,
) -> Result<Response, StatusCode> {
    Ok(kimi_settings(kimi_status(&hub, &h, &name, query.agent)?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SaveUsage {
    agent: Agent,
    enabled: bool,
    template_id: String,
    template: Value,
}

pub(super) async fn save_settings(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(query): Json<SaveUsage>,
) -> Result<Response, StatusCode> {
    kimi_status(&hub, &h, &name, query.agent)?;
    if query.template_id != "kimi-coding-plan" || query.template != kimi_template() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    tx.execute(
        if query.enabled {
            "DELETE FROM disabled_kimi_quota WHERE machine=?1"
        } else {
            "INSERT OR IGNORE INTO disabled_kimi_quota(machine) VALUES(?1)"
        },
        [&name],
    )
    .map_err(|_| INTERNAL)?;
    tx.execute("DELETE FROM quota_cache WHERE machine=?1", [&name])
        .map_err(|_| INTERNAL)?;
    tx.commit().map_err(|_| INTERNAL)?;
    Ok(kimi_settings(query.enabled))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TestUsage {
    agent: Agent,
    template: Value,
}

pub(super) async fn test_settings(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(query): Json<TestUsage>,
) -> Result<Response, StatusCode> {
    hub.authorize(&h)?;
    if query.template != kimi_template() {
        return Err(StatusCode::BAD_REQUEST);
    }
    usage_query(
        Tenant(hub),
        h,
        Path(name),
        Json(UsageQuery {
            agent: query.agent,
            force: true,
        }),
    )
    .await
}
