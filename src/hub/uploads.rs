use super::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Upload {
    filename: String,
    mime_type: String,
    content: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Delete {
    path: String,
}

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch("CREATE TEMP TABLE uploads(path TEXT PRIMARY KEY,thread TEXT NOT NULL,name TEXT NOT NULL,mime TEXT NOT NULL,
        size INTEGER NOT NULL,content TEXT NOT NULL,expires INTEGER NOT NULL,next INTEGER,received INTEGER NOT NULL);
        CREATE TEMP TRIGGER discard_uploads AFTER DELETE ON main.sessions WHEN OLD.thread=OLD.id
          BEGIN DELETE FROM uploads WHERE thread=OLD.id; END;
        CREATE TABLE IF NOT EXISTS message_files(delivery TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,metadata TEXT NOT NULL);")
}

fn check(db: &Connection, thread: &str) -> Result<(), StatusCode> {
    if let Some(id) = thread.strip_prefix("draft-") {
        uuid::Uuid::parse_str(id).map_err(|_| StatusCode::BAD_REQUEST)?;
        return control::check(db, id, None);
    }
    let exists: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND thread=id AND archived=0)",
            [thread],
            |r| r.get(0),
        )
        .map_err(|_| INTERNAL)?;
    if !exists {
        return Err(StatusCode::NOT_FOUND);
    }
    control::check(db, thread, None)
}

pub(super) async fn upload(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(thread): Path<String>,
    Json(input): Json<Upload>,
) -> Reply {
    hub.authorize(&h)?;
    let file = input.file();
    let size = file
        .bytes()
        .filter(|b| !b.is_empty())
        .ok_or(StatusCode::BAD_REQUEST)?
        .len();
    if size > max_bytes().min(1048576) {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let db = hub.lock()?;
    check(&db, &thread)?;
    let path = format!("upload:{}", uuid::Uuid::new_v4());
    reserve(
        &db,
        &thread,
        &path,
        &Start {
            filename: file.name,
            mime_type: file.mime,
            size: size as i64,
        },
        Some(&file.data),
    )?;
    Ok(Json(json!({"success":true,"path":path})))
}

pub(super) async fn remove(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(thread): Path<String>,
    Json(input): Json<Delete>,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    check(&db, &thread)?;
    db.execute(
        "DELETE FROM uploads WHERE path=?1 AND thread=?2 AND next IS NULL",
        params![input.path, thread],
    )
    .map_err(|_| INTERNAL)?;
    Ok(Json(json!({"success":true})))
}

// Called inside the enqueue transaction. A rejected message leaves every upload available.
pub(super) fn take(
    db: &Connection,
    thread: &str,
    items: &[Value],
) -> Result<(Vec<attachments::File>, Vec<Value>), StatusCode> {
    let mut files = Vec::new();
    let mut metadata = Vec::new();
    let mut total = 0;
    let bad = StatusCode::BAD_REQUEST;
    for item in items {
        let path = item["path"].as_str().ok_or(bad)?;
        let id = item["id"]
            .as_str()
            .filter(|id| !id.trim().is_empty() && id.len() <= 256)
            .ok_or(bad)?;
        if metadata.iter().any(|v: &Value| v["id"] == id) {
            return Err(bad);
        }
        let (file, size): (attachments::File, i64) = db
            .query_row(
                "DELETE FROM uploads WHERE path=?1 AND thread=?2 AND next IS NULL AND expires>unixepoch()
            RETURNING name,mime,content,size",
                params![path, thread],
                |r| {
                    Ok((
                        attachments::File {
                            name: r.get(0)?,
                            mime: r.get(1)?,
                            data: r.get(2)?,
                        },
                        r.get(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| INTERNAL)?
            .ok_or(bad)?;
        if item["filename"] != file.name || item["mimeType"] != file.mime || item["size"] != size {
            return Err(bad);
        }
        total += size;
        if total > max_bytes() as i64 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        metadata.push(
            json!({"id":id,"path":path,"filename":file.name,"mimeType":file.mime,"size":size}),
        );
        files.push(file);
    }
    Ok((files, metadata))
}
pub(super) fn max_bytes() -> usize {
    env::var("FUNFLEET_MAX_UPLOAD_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(1048576)
        .min(attachments::MAX_TRANSFER)
}
pub(super) fn inline_bytes() -> usize {
    max_bytes().min(8 * 1024 * 1024)
}
pub(super) const CHUNK_MAX: usize = 8 * 1024 * 1024;
const CHUNK: usize = 4 * 1024 * 1024;
type UploadReply = Result<Json<Value>, (StatusCode, Json<Value>)>;
fn failure(code: &str) -> (StatusCode, Json<Value>) {
    let status = match code {
        "upload_not_found" => StatusCode::NOT_FOUND,
        "upload_incomplete" | "upload_size_mismatch" | "upload_conflict" => StatusCode::CONFLICT,
        "upload_too_large" | "upload_chunk_too_large" => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::BAD_REQUEST,
    };
    (
        status,
        Json(json!({"success":false,"code":code,"error":code})),
    )
}
fn request_error(status: StatusCode) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({"success":false,"error":status.as_str()})),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Start {
    filename: String,
    mime_type: String,
    size: i64,
}

pub(super) async fn start(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(thread): Path<String>,
    Json(input): Json<Start>,
) -> UploadReply {
    hub.authorize(&h).map_err(request_error)?;
    if input.size > max_bytes() as i64 {
        return Err(failure("upload_too_large"));
    }
    if input.size <= 0
        || !attachments::valid_name(&input.filename)
        || !matches!(
            input.mime_type.as_str(),
            "image/png" | "image/jpeg" | "text/plain"
        )
    {
        return Err(failure("upload_invalid_file"));
    }
    let db = hub.lock().map_err(request_error)?;
    check(&db, &thread).map_err(request_error)?;
    let id = uuid::Uuid::new_v4().to_string();
    reserve(&db, &thread, &id, &input, None).map_err(|e| {
        if e == StatusCode::TOO_MANY_REQUESTS {
            failure("upload_conflict")
        } else {
            request_error(e)
        }
    })?;
    Ok(Json(
        json!({"success":true,"uploadId":id,"chunkSize":CHUNK,"maxUploadBytes":max_bytes()}),
    ))
}

fn reserve(
    db: &Connection,
    thread: &str,
    id: &str,
    input: &Start,
    data: Option<&str>,
) -> Result<(), StatusCode> {
    db.execute("DELETE FROM uploads WHERE expires<=unixepoch()", [])
        .map_err(|_| INTERNAL)?;
    if db.execute("INSERT INTO uploads SELECT ?1,?2,?3,?4,?5,coalesce(?6,zeroblob(?5)),unixepoch()+1800,iif(?6 IS NULL,0,NULL),0
        WHERE (SELECT count(*) FROM uploads)<128 AND (SELECT coalesce(sum(size),0) FROM uploads)+?5<=?7 AND (?6 IS NOT NULL OR (SELECT count(*) FROM uploads WHERE next IS NOT NULL)<16)",
        params![id,thread,input.filename,input.mime_type,input.size,data,max_bytes().max(16777216) as i64]).map_err(|_|INTERNAL)?==0{return Err(StatusCode::TOO_MANY_REQUESTS)}
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct Index {
    index: Option<String>,
}
pub(super) async fn chunk(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
    Query(q): Query<Index>,
    body: Result<axum::body::Bytes, axum::extract::rejection::BytesRejection>,
) -> UploadReply {
    hub.authorize(&h).map_err(request_error)?;
    let body = body.map_err(|e| {
        if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            failure("upload_chunk_too_large")
        } else {
            failure("upload_invalid_chunk")
        }
    })?;
    if body.is_empty()
        || h.get("content-type").and_then(|v| v.to_str().ok()) != Some("application/octet-stream")
    {
        return Err(failure("upload_invalid_chunk"));
    }
    let index = q
        .index
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or_else(|| failure("upload_invalid_chunk"))?;
    let db = hub.lock().map_err(request_error)?;
    check(&db, &thread).map_err(request_error)?;
    let (next,received,size,rowid):(i64,i64,i64,i64)=db.query_row("SELECT next,received,size,rowid FROM uploads WHERE thread=?1 AND path=?2 AND expires>unixepoch() AND next IS NOT NULL",params![thread,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(|_|request_error(INTERNAL))?.ok_or_else(||failure("upload_not_found"))?;
    if next != index {
        return Err(failure("upload_invalid_chunk"));
    }
    let total = received + body.len() as i64;
    if total > size {
        db.execute("DELETE FROM uploads WHERE path=?1", [id])
            .map_err(|_| request_error(INTERNAL))?;
        return Err(failure("upload_size_mismatch"));
    }
    let tx = db
        .unchecked_transaction()
        .map_err(|_| request_error(INTERNAL))?;
    let mut blob = tx
        .blob_open("temp", "uploads", "content", rowid, false)
        .map_err(|_| request_error(INTERNAL))?;
    blob.write_at(&body, received as usize)
        .map_err(|_| request_error(INTERNAL))?;
    blob.close().map_err(|_| request_error(INTERNAL))?;
    tx.execute(
        "UPDATE uploads SET received=?1,next=next+1,expires=unixepoch()+1800 WHERE path=?2",
        params![total, id],
    )
    .map_err(|_| request_error(INTERNAL))?;
    tx.commit().map_err(|_| request_error(INTERNAL))?;
    Ok(Json(json!({"success":true,"receivedBytes":total})))
}

pub(super) async fn finalize(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
) -> UploadReply {
    use base64::{Engine, engine::general_purpose::STANDARD};
    hub.authorize(&h).map_err(request_error)?;
    let db = hub.lock().map_err(request_error)?;
    check(&db, &thread).map_err(request_error)?;
    let (file,size,len)=db.query_row("SELECT name,mime,CASE WHEN received=size THEN content ELSE X'' END,size FROM uploads WHERE thread=?1 AND path=?2 AND expires>unixepoch() AND next IS NOT NULL",params![thread,id],|r|{
        let data:Vec<u8>=r.get(2)?;
        Ok((attachments::File{name:r.get(0)?,mime:r.get(1)?,data:STANDARD.encode(&data)},r.get::<_,i64>(3)?,data.len() as i64))
    }).optional().map_err(|_|request_error(INTERNAL))?.ok_or_else(||failure("upload_not_found"))?;
    if len != size {
        return Err(failure("upload_incomplete"));
    }
    if file.bytes().is_none() {
        return Err(failure("upload_invalid_file"));
    }
    let path = format!("upload:{}", uuid::Uuid::new_v4());
    db.execute(
        "UPDATE uploads SET path=?1,content=?2,next=NULL,expires=unixepoch()+1800 WHERE path=?3",
        params![path, file.data, id],
    )
    .map_err(|_| request_error(INTERNAL))?;
    Ok(Json(json!({"success":true,"path":path})))
}

pub(super) async fn abort(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path((thread, id)): Path<(String, String)>,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    check(&db, &thread)?;
    db.execute(
        "DELETE FROM uploads WHERE path=?1 AND thread=?2 AND next IS NOT NULL",
        params![id, thread],
    )
    .map_err(|_| INTERNAL)?;
    Ok(Json(json!({"success":true})))
}

impl Upload {
    pub(super) fn file(self) -> attachments::File {
        attachments::File {
            name: self.filename,
            mime: self.mime_type,
            data: self.content,
        }
    }
}
