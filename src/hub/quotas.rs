use super::*;
use axum::response::{IntoResponse, Response};

fn now() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

async fn fetch(hub: Arc<Hub>, headers: HeaderMap, name: String) -> Result<Value, StatusCode> {
    let Json(data) = inspect(
        Tenant(hub),
        headers,
        Path(name),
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
    for agent in ["codex", "claude"] {
        let raw = if raw[agent].is_object() {
            &raw[agent]
        } else if agent == "codex" && raw.get("codex").is_none() {
            &raw
        } else {
            continue;
        };
        let mut buckets = vec![];
        for key in ["primary", "secondary"] {
            let window = &raw[key];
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
                .map(|n| if n < 100000000000 { n * 1000 } else { n })
                .filter(|n| *n <= 253402300799999);
            buckets.push(json!({"id":format!("{agent}-{key}"),"label":label,"usedPercent":used,"remainingPercent":100.0-used,"resetsAt":reset}));
        }
        accounts.push(json!({"agent":agent,"available":true,"status":if buckets.is_empty() {"unavailable"} else {"ok"},"buckets":buckets,"updatedAt":time}));
    }
    Ok(json!({"accounts":accounts,"fetchedAt":time}))
}

pub(super) async fn one(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(name): Path<String>,
) -> Result<Response, StatusCode> {
    let (code, data) = match fetch(hub, h, name).await {
        Ok(data) => (StatusCode::OK, data),
        Err(StatusCode::CONFLICT) => (
            StatusCode::CONFLICT,
            json!({"code":"runner_upgrade_required","error":"Quota inspection unavailable"}),
        ),
        Err(e) => return Err(e),
    };
    Ok((code, [("cache-control", "no-store")], Json(data)).into_response())
}

pub(super) async fn all(Tenant(hub): Tenant, h: HeaderMap) -> Result<Response, StatusCode> {
    hub.authorize(&h)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    let online = query(
        &*hub.lock()?,
        "SELECT json_object('machineId',name,'machineName',name,'supported',json(iif(quotas,'true','false')),'accounts',json('[]'),'fetchedAt',NULL) FROM machines WHERE seen>=unixepoch()-15 ORDER BY name",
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
