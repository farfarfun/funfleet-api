use super::*;

pub(super) async fn submit(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(task): Path<String>,
    Json(input): Json<Steer>,
) -> Reply {
    hub.authorize(&h)?;
    if uuid::Uuid::parse_str(&input.id).is_err()
        || input.text.trim().is_empty()
        || input.text.len() > 4096
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    insert(&db, &task, &input.id, &input.text)?;
    hub.notify();
    Ok(Json(json!({"id":input.id})))
}

pub(super) fn insert(db: &Connection, task: &str, id: &str, text: &str) -> Result<(), StatusCode> {
    let args = params![task, id, text];
    let changed=db.execute("INSERT OR IGNORE INTO steering(task,id,body) SELECT ?1,?2,?3
        WHERE EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND state='running' AND agent='codex' AND steerable=1 AND NOT EXISTS(SELECT 1 FROM terminal_control c WHERE c.thread=sessions.thread AND c.expires>unixepoch()))
        AND NOT EXISTS(SELECT 1 FROM sessions WHERE id=?2)
        AND NOT EXISTS(SELECT 1 FROM steering WHERE task=?1 AND state='pending')
        AND (SELECT count(*) FROM steering WHERE task=?1)<16",args).map_err(|_|INTERNAL)?;
    if changed == 0
        && !db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM steering WHERE task=?1 AND id=?2 AND body=?3)",
                args,
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
    {
        return Err(StatusCode::CONFLICT);
    }
    Ok(())
}

pub(super) fn settle(
    db: &Connection,
    task: &str,
    ack: Option<&SteerAck>,
) -> Result<(), StatusCode> {
    if let Some(ack) = ack {
        db.execute(
            "UPDATE steering SET state=?3,accepted_at=iif(?3='accepted',unixepoch()*1000,NULL) WHERE task=?1 AND id=?2 AND state='pending'",
            params![
                task,
                ack.id,
                if ack.accepted { "accepted" } else { "rejected" }
            ],
        )
        .map_err(|_| INTERNAL)?;
    }
    Ok(())
}
