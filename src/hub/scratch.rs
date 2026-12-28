use super::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Note {
    entry_id: Option<String>,
    text: String,
}

fn validate(text: &str) -> Result<(), StatusCode> {
    if text.trim().is_empty() || text.chars().count() > 10000 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

const ENTRY: &str = "json_object('entryId',id,'text',body,'createdAt',created,'updatedAt',updated,'attachments',json_array())";

pub(super) fn entries(db: &Connection, id: &str) -> Result<Vec<Value>, StatusCode> {
    query(
        db,
        &format!("SELECT {ENTRY} FROM scratch WHERE thread=?1 ORDER BY rowid DESC"),
        [id],
    )
}

pub(super) async fn list(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    Ok(Json(json!({"entries":entries(&db,&id)?})))
}

pub(super) async fn create(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(note): Json<Note>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    hub.authorize(&h)?;
    validate(&note.text)?;
    let key = note
        .entry_id
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    let n = db
        .execute(
            "INSERT OR IGNORE INTO scratch(thread,id,body,created,updated)
        SELECT ?1,?2,?3,unixepoch()*1000,unixepoch()*1000 FROM sessions WHERE id=?1 AND thread=id
        AND (SELECT count(*) FROM scratch WHERE thread=?1)<200",
            params![id, key, note.text],
        )
        .map_err(|_| INTERNAL)?;
    let entry = query(
        &db,
        &format!("SELECT {ENTRY} FROM scratch WHERE thread=?1 AND id=?2 AND body=?3"),
        params![id, key, note.text],
    )?
    .pop()
    .ok_or(StatusCode::CONFLICT)?;
    hub.notify();
    Ok((
        if n == 1 {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(json!({"entry":entry})),
    ))
}

pub(super) async fn edit(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((id, key)): Path<(String, String)>,
    Json(note): Json<Note>,
) -> Reply {
    hub.authorize(&h)?;
    validate(&note.text)?;
    let db = hub.lock()?;
    let entry=query(&db,&format!("UPDATE scratch SET body=?3,updated=unixepoch()*1000 WHERE thread=?1 AND id=?2 RETURNING {ENTRY}"),params![id,key,note.text])?.pop().ok_or(StatusCode::NOT_FOUND)?;
    hub.notify();
    Ok(Json(json!({"entry":entry})))
}

pub(super) async fn remove(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((id, key)): Path<(String, String)>,
) -> Reply {
    hub.authorize(&h)?;
    hub.lock()?
        .execute(
            "DELETE FROM scratch WHERE thread=?1 AND id=?2",
            params![id, key],
        )
        .map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(json!({"ok":true})))
}
