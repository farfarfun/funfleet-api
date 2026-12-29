use super::*;

fn impact(db: &Connection, id: &str) -> Result<Value, StatusCode> {
    let rows=query(db,"SELECT json_object('id',r.id,'tasks',
      (SELECT json_group_array(id) FROM (SELECT id FROM sessions WHERE thread=r.id AND state IN ('running','queued') ORDER BY id)))
      FROM sessions r WHERE r.id=r.thread AND (r.id=?1 OR r.leader=?1) AND r.archived=0
      AND EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id AND leader IS NULL)
      AND EXISTS(SELECT 1 FROM sessions WHERE leader=?1) ORDER BY r.id",[id])?;
    if rows.is_empty() {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(json!({"sessions":rows}))
}

pub(super) async fn preview(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    Ok(Json(impact(&db, &id)?))
}

pub(super) async fn dissolve(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(expected): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    if impact(&tx, &id)? != expected {
        return Err(StatusCode::CONFLICT);
    }
    for session in expected["sessions"].as_array().ok_or(INTERNAL)? {
        writes::ensure_settled(&tx, session["id"].as_str().ok_or(INTERNAL)?)?;
    }
    tx.execute(
        "UPDATE sessions SET state='cancelled' WHERE state IN ('running','queued')
        AND thread IN (SELECT id FROM sessions WHERE id=?1 OR leader=?1)",
        [&id],
    )
    .map_err(|_| INTERNAL)?;
    tx.execute(
        "UPDATE sessions SET archived=1 WHERE id=?1 OR leader=?1",
        [&id],
    )
    .map_err(|_| INTERNAL)?;
    tx.commit().map_err(|_| INTERNAL)?;
    let mut frames = hub.screens.lock().map_err(|_| INTERNAL)?;
    for session in expected["sessions"].as_array().ok_or(INTERNAL)? {
        let id = session["id"].as_str().ok_or(INTERNAL)?;
        frames.retain(|key, _| key.id != id);
    }
    hub.notify();
    Ok(Json(json!({"id":id})))
}
