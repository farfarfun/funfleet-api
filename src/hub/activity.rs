use super::*;

#[derive(Deserialize)]
pub(super) struct Window {
    since: Option<i64>,
    until: Option<i64>,
}

pub(super) async fn activity(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Query(window): Query<Window>,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let now: i64 = db
        .query_row("SELECT unixepoch()*1000", [], |r| r.get(0))
        .map_err(|_| INTERNAL)?;
    let until = window.until.unwrap_or(now);
    let since = window
        .since
        .unwrap_or_else(|| until.saturating_sub(86400000));
    if since < 0 || since >= until || until - since > 31 * 86400000 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let sessions=query(&db,"WITH turns AS (
        SELECT thread,started*1000 AS begin_ms,ended*1000 AS finish_ms,state FROM sessions
        WHERE started*1000<?2 AND coalesce(ended*1000,?3)>?1 AND (ended IS NOT NULL OR state='running')
        ORDER BY started,rowid)
        SELECT json_object('id',r.id,'flavor',r.agent,'agentSessionId',r.native,'machineId',r.machine,
        'machineName',r.machine,'title',coalesce(r.title,substr(r.prompt,1,100)),
        'turns',json_group_array(json_object('start',begin_ms,'end',finish_ms,'endReason',iif(finish_ms IS NULL,NULL,t.state),'startedBy','user')),
        'waits',(SELECT json_group_array(json_object('start',w.start,'end',w.finish,'kind','permission','tool',w.tool))
          FROM waits w JOIN sessions m ON m.id=w.task WHERE m.thread=r.id AND w.start<?2 AND coalesce(w.finish,?3)>?1))
        FROM turns t JOIN sessions r ON t.thread=r.id GROUP BY r.id
        ORDER BY sum(min(coalesce(finish_ms,?3),?2)-max(begin_ms,?1)) DESC",params![since,until,now])?;
    Ok(Json(
        json!({"since":since,"until":until,"generatedAt":now,"sessions":sessions}),
    ))
}

pub(super) async fn storage(Tenant(hub): Tenant, h: HeaderMap) -> Reply {
    hub.authorize(&h)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    let path = "funfleet.sqlite";
    let size = |file: &str| match std::fs::metadata(file) {
        Ok(info) => Ok(info.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(_) => Err(INTERNAL),
    };
    let database = size(path)?;
    let wal = size("funfleet.sqlite-wal")?;
    let shm = size("funfleet.sqlite-shm")?;
    Ok(Json(
        json!({"path":path,"databaseBytes":database,"walBytes":wal,"shmBytes":shm,"totalBytes":database+wal+shm}),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UsageFilter {
    range: Option<String>,
    time_zone: Option<String>,
}

pub(super) async fn usage(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Query(filter): Query<UsageFilter>,
) -> Reply {
    hub.authorize(&h)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    // shortcut: UTC calendar days until named time zone data is available.
    if !matches!(filter.time_zone.as_deref(), None | Some("UTC" | "Etc/UTC")) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    let now: i64 = db
        .query_row("SELECT unixepoch()*1000", [], |r| r.get(0))
        .map_err(|_| INTERNAL)?;
    let from = match filter.range.as_deref().unwrap_or("7d") {
        "all" => None,
        "7d" => Some(now / 86400000 * 86400000 - 6 * 86400000),
        "30d" => Some(now / 86400000 * 86400000 - 29 * 86400000),
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let buckets = |key: &str, group: &str| {
        query(
            &db,
            &format!(
                "WITH events AS (
        SELECT thread,agent,model,ended,
        usage->>'inputTokens' AS i,usage->>'outputTokens' AS o,
        usage->>'cacheReadTokens' AS c,usage->>'cacheCreationTokens' AS w
        FROM sessions WHERE usage IS NOT NULL AND ended BETWEEN ?1 AND ?2)
        SELECT json_object('key',{key},'sessions',count(distinct thread),'requests',count(*),
        'inputTokens',coalesce(sum(i),0),'outputTokens',coalesce(sum(o),0),
        'cacheReadTokens',coalesce(sum(c),0),'cacheCreationTokens',coalesce(sum(w),0),
        'totalTokens',coalesce(sum(i+o),0),'uncachedTokens',coalesce(sum(i+o-c),0))
        FROM events {group}"
            ),
            params![from.unwrap_or_default() / 1000, now / 1000],
        )
    };
    let totals = buckets("NULL", "")?.pop().ok_or(INTERNAL)?;
    let daily = buckets(
        "date(ended,'unixepoch')",
        "GROUP BY date(ended,'unixepoch') ORDER BY date(ended,'unixepoch')",
    )?;
    let agents = buckets("agent", "GROUP BY agent ORDER BY sum(i+o) DESC")?;
    let models = buckets(
        "coalesce(model,'unknown')",
        "GROUP BY coalesce(model,'unknown') ORDER BY sum(i+o) DESC",
    )?;
    Ok(Json(
        json!({"range":{"from":from,"to":now},"totals":totals,"daily":daily,"byAgent":agents,"byModel":models,"updatedAt":now}),
    ))
}
