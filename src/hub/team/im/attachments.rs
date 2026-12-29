use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .route("/api/v2/conversations/{room}/attachments", post(upload))
        .route(
            "/api/v2/conversations/{room}/attachments/{file}",
            get(download),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    name: String,
    mime: String,
    data: String,
}

fn valid(mime: &str, data: &[u8]) -> bool {
    !data.is_empty()
        && match mime {
            "image/png" => data.starts_with(b"\x89PNG\r\n\x1a\n"),
            "image/jpeg" => data.starts_with(b"\xff\xd8\xff") && data.ends_with(b"\xff\xd9"),
            "image/webp" => data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP"),
            "text/plain" | "text/markdown" => {
                !data.contains(&0) && std::str::from_utf8(data).is_ok()
            }
            "application/pdf" => data.starts_with(b"%PDF-"),
            _ => false,
        }
}

async fn upload(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(r): Path<String>,
    Json(input): Json<Upload>,
) -> Reply {
    if !label(&input.name, 180)
        || input.name.contains(['/', '\\'])
        || matches!(input.name.as_str(), "." | "..")
        || input.data.len() > 1_398_104
    {
        return Err(BAD);
    }
    let bytes = STANDARD.decode(input.data).map_err(|_| BAD)?;
    if bytes.len() > 1_048_576 || !valid(&input.mime, &bytes) {
        return Err(BAD);
    }
    team.tx(&a,|db|{
        let acc=access(db,&a,&r)?;
        db.execute("DELETE FROM im_attachments WHERE message IS NULL AND created<unixepoch()-3600",[]).map_err(sql)?;
        let total:i64=db.query_row("SELECT coalesce(sum(length(data)),0) FROM im_attachments WHERE uploader=?1",
            [&a.user],|row|row.get(0)).map_err(sql)?;
        if total+bytes.len() as i64>32*1024*1024{return Err(BUSY)}
        let file=id();
        db.execute("INSERT INTO im_attachments(id,room,uploader,generation,name,mime,data) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![file,r,a.user,acc.generation,input.name,input.mime,bytes]).map_err(sql)?;
        Ok(Json(json!({"id":file,"name":input.name,"mime":input.mime,"size":bytes.len()})))
    })
}

pub(super) fn bind(
    db: &Connection,
    r: &str,
    a: &Actor,
    generation: i64,
    mid: &str,
    files: &[String],
) -> Res<()> {
    for file in files {
        if db
            .execute(
                "UPDATE im_attachments SET message=?5 WHERE id=?1 AND room=?2 AND uploader=?3
            AND generation=?4 AND message IS NULL AND created>=unixepoch()-3600",
                params![file, r, a.user, generation, mid],
            )
            .map_err(sql)?
            != 1
        {
            return Err(HIDDEN);
        }
    }
    if !files.is_empty() {
        db.execute(
            "UPDATE im_messages SET kind=CASE WHEN EXISTS(SELECT 1 FROM im_attachments
            WHERE message=?1 AND mime NOT LIKE 'image/%') THEN 'file' ELSE 'image' END WHERE id=?1",
            [mid],
        )
        .map_err(sql)?;
    }
    Ok(())
}

async fn download(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path((r, file)): Path<(String, String)>,
) -> Reply {
    team.read(&a,|db|{
        let acc=access(db,&a,&r)?;
        db.query_row("SELECT f.name,f.mime,f.data FROM im_attachments f JOIN im_messages m ON m.id=f.message AND m.room=f.room
            WHERE f.id=?1 AND f.room=?2 AND m.seq>=?3 AND NOT m.withdrawn AND (m.task IS NULL OR ?4)",
            params![file,r,acc.visible_from,acc.internal],|row|{
                let data:Vec<u8>=row.get(2)?;
                Ok(Json(json!({"id":file,"name":row.get::<_,String>(0)?,"mime":row.get::<_,String>(1)?,"size":data.len(),"data":STANDARD.encode(data)})))
            }).optional().map_err(sql)?.ok_or(HIDDEN)
    })
}

#[cfg(test)]
mod tests {
    use super::valid;

    #[test]
    fn rejects_empty_mislabelled_and_binary_text_uploads() {
        assert!(valid("text/markdown", "## 核对".as_bytes()));
        assert!(valid("application/pdf", b"%PDF-1.7"));
        assert!(!valid("text/plain", b""));
        assert!(!valid("text/plain", b"a\x00b"));
        assert!(!valid("text/plain", b"\xff"));
        assert!(!valid("image/png", b"plain"));
        assert!(!valid("image/jpeg", b"\xff\xd8\xff"));
        assert!(!valid("image/webp", b"RIFF"));
        assert!(!valid("image/svg+xml", b"<svg/>"));
    }
}
