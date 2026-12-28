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
        size INTEGER NOT NULL,content TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TEMP TRIGGER discard_uploads AFTER DELETE ON main.sessions WHEN OLD.thread=OLD.id
          BEGIN DELETE FROM uploads WHERE thread=OLD.id; END;
        CREATE TABLE IF NOT EXISTS message_files(delivery TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,metadata TEXT NOT NULL);")
}

fn check(db: &Connection, thread: &str) -> Result<(), StatusCode> {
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
    let file = attachments::File {
        name: input.filename,
        mime: input.mime_type,
        data: input.content,
    };
    let size = file
        .bytes()
        .filter(|b| !b.is_empty())
        .ok_or(StatusCode::BAD_REQUEST)?
        .len();
    if size > 1048576 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let db = hub.lock()?;
    check(&db, &thread)?;
    db.execute("DELETE FROM uploads WHERE expires<=unixepoch()", [])
        .map_err(|_| INTERNAL)?;
    let path = format!("upload:{}", uuid::Uuid::new_v4());
    if db.execute("INSERT INTO uploads SELECT ?1,?2,?3,?4,?5,?6,unixepoch()+1800
        WHERE (SELECT count(*) FROM uploads)<128 AND (SELECT coalesce(sum(size),0) FROM uploads)+?5<=16777216",
        params![path,thread,file.name,file.mime,size as i64,file.data]).map_err(|_|INTERNAL)?==0{return Err(StatusCode::TOO_MANY_REQUESTS)}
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
        "DELETE FROM uploads WHERE path=?1 AND thread=?2",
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
                "DELETE FROM uploads WHERE path=?1 AND thread=?2 AND expires>unixepoch()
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
        if total > 1048576 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        metadata.push(
            json!({"id":id,"path":path,"filename":file.name,"mimeType":file.mime,"size":size}),
        );
        files.push(file);
    }
    Ok((files, metadata))
}
