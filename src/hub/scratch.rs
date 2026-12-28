use super::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Note {
    entry_id: Option<String>,
    text: Option<String>,
    created_at: Option<i64>,
    attachments: Option<Vec<Value>>,
}

fn validate(db: &Connection, thread: &str, text: &str, items: &[Value]) -> Result<(), StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    if text.trim().is_empty() && items.is_empty() || text.chars().count() > 10000 || items.len() > 8
    {
        return Err(bad);
    }
    let mut total = 0;
    for (index, item) in items.iter().enumerate() {
        let id = item["id"].as_str().ok_or(bad)?;
        if items[..index].contains(item) {
            return Err(bad);
        }
        let stored = query(
            db,
            "SELECT metadata FROM scratch_files WHERE thread=?1 AND id=?2",
            params![thread, id],
        )?
        .pop()
        .ok_or(bad)?;
        if &stored != item {
            return Err(bad);
        }
        total += stored["size"].as_i64().ok_or(INTERNAL)?;
    }
    if total > MAX {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(())
}

const ENTRY: &str = "json_object('entryId',id,'text',body,'createdAt',created,'updatedAt',updated,'attachments',json(files))";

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
    if note
        .created_at
        .is_some_and(|t| !(0..=253402300799999).contains(&t))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let text = note.text.unwrap_or_default();
    let files = note.attachments.unwrap_or_default();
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
    validate(&db, &id, &text, &files)?;
    let encoded = json!(files).to_string();
    let n = db
        .execute(
            "INSERT OR IGNORE INTO scratch(thread,id,body,created,updated,files)
        SELECT ?1,?2,?3,coalesce(?5,unixepoch()*1000),unixepoch()*1000,?4 FROM sessions WHERE id=?1 AND thread=id
        AND (SELECT count(*) FROM scratch WHERE thread=?1)<200",
            params![id,key,text,encoded,note.created_at],
        )
        .map_err(|_| INTERNAL)?;
    let entry = query(
        &db,
        &format!("SELECT {ENTRY} FROM scratch WHERE thread=?1 AND id=?2"),
        params![id, key],
    )?
    .pop();
    let Some(entry) = entry else {
        if db
            .query_row(
                "SELECT count(*)>=200 FROM scratch WHERE thread=?1",
                [id],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
        {
            return Ok((
                StatusCode::CONFLICT,
                Json(json!({"code":"scratchlist_at_cap","error":"Scratchlist is full"})),
            ));
        }
        return Err(StatusCode::NOT_FOUND);
    };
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
    if note.text.is_none() && note.attachments.is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    let old = query(
        &db,
        &format!("SELECT {ENTRY} FROM scratch WHERE thread=?1 AND id=?2"),
        params![id, key],
    )?
    .pop()
    .ok_or(StatusCode::NOT_FOUND)?;
    let text = note
        .text
        .as_deref()
        .unwrap_or(old["text"].as_str().ok_or(INTERNAL)?);
    let files = note
        .attachments
        .as_ref()
        .unwrap_or(old["attachments"].as_array().ok_or(INTERNAL)?);
    validate(&db, &id, text, files)?;
    let entry=query(&db,&format!("UPDATE scratch SET body=?3,files=?4,updated=unixepoch()*1000 WHERE thread=?1 AND id=?2 RETURNING {ENTRY}"),params![id,key,text,json!(files).to_string()])?.pop().ok_or(StatusCode::NOT_FOUND)?;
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

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))? == 22 {
        db.execute_batch("BEGIN IMMEDIATE;
            ALTER TABLE scratch ADD COLUMN files TEXT NOT NULL DEFAULT '[]';
            CREATE TABLE scratch_files(thread TEXT REFERENCES sessions(id) ON DELETE CASCADE,id TEXT,metadata TEXT NOT NULL,bytes BLOB NOT NULL,PRIMARY KEY(thread,id));
            PRAGMA user_version=23; COMMIT;")?;
    }
    Ok(())
}

const MAX: i64 = 1048576;
const BUDGET: i64 = 16777216;
type FileReply = Result<Json<Value>, (StatusCode, Json<Value>)>;
fn error(status: StatusCode, code: &str) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({"success":false,"error":code,"code":code})),
    )
}
fn request_error(status: StatusCode) -> (StatusCode, Json<Value>) {
    error(status, status.as_str())
}

pub(super) async fn limits(Tenant(hub): Tenant, h: HeaderMap, Path(id): Path<String>) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    if !db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id)",
            [id],
            |r| r.get::<_, bool>(0),
        )
        .map_err(|_| INTERNAL)?
    {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(
        json!({"limits":{"maxBytesPerFile":MAX,"maxAttachmentsPerEntry":8,"maxBytesPerEntry":MAX,"maxBytesPerSession":BUDGET,"allowedMimeTypes":["image/png","image/jpeg","text/plain"]}}),
    ))
}

pub(super) async fn upload(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(thread): Path<String>,
    Json(input): Json<uploads::Upload>,
) -> FileReply {
    hub.authorize(&h).map_err(request_error)?;
    let file = input.file();
    let bytes = file
        .bytes()
        .filter(|data| !data.is_empty())
        .ok_or_else(|| request_error(StatusCode::BAD_REQUEST))?;
    if bytes.len() as i64 > MAX {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "scratchlist_attachment_too_large",
        ));
    }
    let db = hub.lock().map_err(request_error)?;
    let id = uuid::Uuid::new_v4().to_string();
    let meta = json!({"id":id,"filename":file.name,"mimeType":file.mime,"size":bytes.len(),"path":format!("scratch:{id}")});
    let n=db.execute("INSERT INTO scratch_files SELECT ?1,?2,?3,?4 FROM sessions WHERE id=?1 AND thread=id AND archived=0
        AND (SELECT count(*)<1600 AND coalesce(sum(length(bytes)),0)+length(?4)<=?5 FROM scratch_files WHERE thread=?1)",
        params![thread,id,meta.to_string(),bytes,BUDGET]).map_err(|_|request_error(INTERNAL))?;
    if n == 0 {
        return Err(error(
            StatusCode::CONFLICT,
            "scratchlist_attachment_unavailable",
        ));
    }
    Ok(Json(json!({"success":true,"attachment":meta})))
}

pub(super) async fn download(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let (mime, data): (String, Vec<u8>) = db
        .query_row(
            "SELECT metadata->>'mimeType',bytes FROM scratch_files WHERE thread=?1 AND id=?2",
            params![thread, id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok((
        [
            ("content-type", mime),
            ("cache-control", "private, no-store".to_owned()),
            ("x-content-type-options", "nosniff".to_owned()),
        ],
        data,
    ))
}

pub(super) async fn discard(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
) -> FileReply {
    hub.authorize(&h).map_err(request_error)?;
    let db = hub.lock().map_err(request_error)?;
    if db.query_row("SELECT EXISTS(SELECT 1 FROM scratch s,json_each(s.files) j WHERE s.thread=?1 AND j.value->>'id'=?2)",params![thread,id],|r|r.get::<_,bool>(0)).map_err(|_|request_error(INTERNAL))?{
        return Err(error(StatusCode::CONFLICT,"scratchlist_attachment_in_use"))
    }
    db.execute(
        "DELETE FROM scratch_files WHERE thread=?1 AND id=?2",
        params![thread, id],
    )
    .map_err(|_| request_error(INTERNAL))?;
    Ok(Json(json!({"ok":true})))
}
