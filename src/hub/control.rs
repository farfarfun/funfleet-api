use super::*;

pub(super) fn lease(h: &HeaderMap) -> Result<Option<&str>, StatusCode> {
    h.get("x-funfleet-control")
        .map(|v| v.to_str().map_err(|_| StatusCode::BAD_REQUEST))
        .transpose()
}

pub(super) fn check(db: &Connection, id: &str, presented: Option<&str>) -> Result<(), StatusCode> {
    let current: Option<String> = db
        .query_row(
            "SELECT ticket FROM terminal_control WHERE thread=?1 AND expires>unixepoch()",
            [id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| INTERNAL)?;
    if current.as_deref() != presented {
        return Err(StatusCode::CONFLICT);
    }
    Ok(())
}

pub(super) async fn claim(Tenant(hub): Tenant, h: HeaderMap, Path(thread): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let runner = h
        .get("x-funfleet-runner")
        .and_then(|v| v.to_str().ok())
        .and_then(|t| hub.runners.get(t))
        .ok_or(StatusCode::FORBIDDEN)?;
    let db = hub.lock()?;
    let existing = lease(&h)?;
    check(&db, &thread, existing)?;
    let id = existing
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    if db.execute("INSERT OR REPLACE INTO terminal_control(thread,ticket,expires)
       SELECT id,?1,unixepoch()+30 FROM sessions WHERE thread=id AND id=?2 AND archived=0 AND machine=?3 AND native IS NOT NULL",
        params![id,thread,runner]).map_err(|_|INTERNAL)?==0{return Err(StatusCode::CONFLICT);}
    if existing.is_none() {
        hub.notify();
    }
    Ok(Json(json!({"control":id})))
}

pub(super) async fn release(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(thread): Path<String>,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    if let Some(ticket) = lease(&h)? {
        check(&db, &thread, Some(ticket))?;
    }
    if db
        .execute("DELETE FROM terminal_control WHERE thread=?1", [thread])
        .map_err(|_| INTERNAL)?
        == 0
    {
        return Err(StatusCode::CONFLICT);
    }
    hub.notify();
    Ok(Json(json!({"ok":true})))
}
