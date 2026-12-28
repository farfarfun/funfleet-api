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
