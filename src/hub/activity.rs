use super::*;
use jiff::{Span, Timestamp, tz::TimeZone};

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

fn calendar_start(now: Timestamp, zone: &TimeZone, days_back: i64) -> Result<i64, jiff::Error> {
    let start = now
        .to_zoned(zone.clone())
        .date()
        .checked_sub(Span::new().days(days_back))?;
    Ok(start
        .at(0, 0, 0, 0)
        .to_zoned(zone.clone())?
        .timestamp()
        .as_millisecond())
}

#[test]
fn calendar_windows_cross_both_dst_transitions() {
    let zone = TimeZone::get("America/New_York").unwrap();
    for (now, expected) in [
        ("2026-03-10T15:00:00Z", "2026-03-04T05:00:00Z"),
        ("2026-11-03T15:00:00Z", "2026-10-28T04:00:00Z"),
    ] {
        assert_eq!(
            calendar_start(now.parse().unwrap(), &zone, 6).unwrap(),
            expected.parse::<Timestamp>().unwrap().as_millisecond()
        );
    }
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
    use rusqlite::functions::FunctionFlags;
    let zone_name = filter.time_zone.as_deref().unwrap_or("UTC");
    let zone = TimeZone::get(zone_name).map_err(|_| StatusCode::BAD_REQUEST)?;
    let now = Timestamp::now();
    let days = match filter.range.as_deref().unwrap_or("7d") {
        "all" => None,
        "7d" => Some(6),
        "30d" => Some(29),
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let from = days
        .map(|days| calendar_start(now, &zone, days))
        .transpose()
        .map_err(|_| INTERNAL)?;
    let now = now.as_millisecond();
    let db = hub.lock()?;
    db.create_scalar_function(
        "usage_date",
        1,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        move |ctx| {
            let ended = Timestamp::from_second(ctx.get::<i64>(0)?)
                .map_err(|e| rusqlite::Error::UserFunctionError(Box::new(e)))?;
            Ok(ended.to_zoned(zone.clone()).date().to_string())
        },
    )
    .map_err(|_| INTERNAL)?;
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
        "usage_date(ended)",
        "GROUP BY usage_date(ended) ORDER BY usage_date(ended)",
    )?;
    let agents = buckets("agent", "GROUP BY agent ORDER BY sum(i+o) DESC")?;
    let models = buckets(
        "coalesce(model,'unknown')",
        "GROUP BY coalesce(model,'unknown') ORDER BY sum(i+o) DESC",
    )?;
    Ok(Json(
        json!({"timeZone":zone_name,"range":{"from":from,"to":now},"totals":totals,"daily":daily,"byAgent":agents,"byModel":models,"updatedAt":now}),
    ))
}

// Codex exec reports cumulative totals across resumes. Keep the baseline on the
// root so a priority change cannot reorder the subtraction.
pub(super) fn codex_delta(db: &Connection, id: &str, usage: &Usage) -> rusqlite::Result<()> {
    let previous:Option<Option<String>>=db.query_row("SELECT codex_total FROM sessions WHERE agent='codex' AND id=(SELECT thread FROM sessions WHERE id=?1)",[id],|row|row.get(0)).optional()?;
    let Some(previous) = previous else {
        return Ok(());
    };
    db.execute(
        "UPDATE sessions SET codex_total=?2 WHERE id=(SELECT thread FROM sessions WHERE id=?1)",
        params![id, json!(usage).to_string()],
    )?;
    if let Some(previous) = previous.and_then(|s| serde_json::from_str::<Usage>(&s).ok()) {
        let delta = || {
            Some(Usage {
                generation_ms: usage.generation_ms,
                turns: usage.turns,
                context_window: usage.context_window,
                context_used: usage.context_used,
                input_tokens: usage.input_tokens.checked_sub(previous.input_tokens)?,
                output_tokens: usage.output_tokens.checked_sub(previous.output_tokens)?,
                cache_read_tokens: usage
                    .cache_read_tokens
                    .checked_sub(previous.cache_read_tokens)?,
                cache_creation_tokens: usage
                    .cache_creation_tokens
                    .checked_sub(previous.cache_creation_tokens)?,
            })
        };
        if let Some(d) = delta() {
            db.execute(
                "UPDATE sessions SET usage=?2 WHERE id=?1",
                params![id, json!(d).to_string()],
            )?;
        }
    }
    Ok(())
}
