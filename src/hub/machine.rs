use super::*;

fn name<'a>(hub: &'a Hub, h: &HeaderMap) -> Result<&'a str, StatusCode> {
    hub.runners
        .get(credential(h)?)
        .map(String::as_str)
        .ok_or(StatusCode::UNAUTHORIZED)
}

pub(super) async fn status(Tenant(hub): Tenant, h: HeaderMap) -> Reply {
    let machine = name(&hub, &h)?;
    let db = hub.lock()?;
    let status=query(&db,"SELECT json_object('online',seen>=unixepoch()-15,'lastSeen',seen,
        'agents',json(agents),'workspaces',json(workspaces),'project',project) FROM machines WHERE name=?1",[machine])?
        .pop().unwrap_or_else(||json!({"online":0}));
    let tasks=query(&db,"SELECT json_object('id',id,'thread',thread,'state',state,'agent',agent,'workspace',workspace,'started',started)
        FROM sessions WHERE machine=?1 AND state IN ('queued','running') ORDER BY rowid",[machine])?;
    Ok(Json(
        json!({"machine":machine,"status":status,"tasks":tasks}),
    ))
}

pub(super) async fn stop(Tenant(hub): Tenant, h: HeaderMap, Path(thread): Path<String>) -> Reply {
    let machine = name(&hub, &h)?;
    let db = hub.lock()?;
    if db.execute("UPDATE sessions SET state='cancelled' WHERE machine=?1 AND thread=?2 AND state IN ('running','queued')",params![machine,thread]).map_err(|_|INTERNAL)?==0{return Err(StatusCode::NOT_FOUND);}
    hub.notify();
    Ok(Json(json!({"thread":thread,"state":"cancelled"})))
}
