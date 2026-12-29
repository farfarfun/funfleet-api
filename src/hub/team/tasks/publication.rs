use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Preview {
    room: String,
    summary: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Publish {
    id: String,
    version: i64,
}

fn audience(db: &Connection, a: &Actor, t: &Task, room: &str) -> Res<Value> {
    t.owner(db, a, t.generation)?;
    if t.state != "completed" {
        return Err(CONFLICT);
    }
    // Membership version, route opt-ins and source edits must survive the review window unchanged.
    let sources = t.bound_sources(db, a)?;
    let target = im::room(db, a, room)?;
    // Client responses redact project ids for guests; use the actual binding here.
    let actual = im::access(db, a, room)?;
    if actual.direct
        || actual
            .project
            .as_ref()
            .is_some_and(|p| p != &t.plan.project)
    {
        return Err(FORBIDDEN);
    }
    let routes=query(db,"SELECT json_object('id',r.id,'app',c.app,'user',c.user,'mode',r.mode,'session',c.session)
        FROM channel_routes r JOIN channel_connections c ON c.id=r.connection WHERE r.room=?1 AND c.active ORDER BY r.id",[room])?;
    let hash = digest(
        &json!([
            target["version"],
            target["members"],
            target["external"],
            routes,
            sources
        ])
        .to_string(),
    );
    Ok(
        json!({"version":target["version"],"members":target["members"],"external":target["external"],"name":target["name"],"fingerprint":hash}),
    )
}
pub(super) async fn preview(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(key): Path<String>,
    Json(p): Json<Preview>,
) -> Reply {
    let text = p.summary.trim();
    if text.is_empty() || text.len() > 4096 || text.contains('\0') {
        return Err(BAD);
    }
    team.tx(&a,|db|{
        require_recent(db,&a)?;
        let t=task(db,&key)?;
        let target=audience(db,&a,&t,&p.room)?;
        let version=target["version"].as_i64().ok_or(INTERNAL)?;
        let (pid,expires)=(id(),now()+180);
        db.execute("DELETE FROM task_publications WHERE expires<=unixepoch() AND message IS NULL",[]).map_err(sql)?;
        db.execute("INSERT INTO task_publications(id,task,user,session,room,version,audience,summary,expires)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![pid,key,a.user,a.session,p.room,version,target["fingerprint"].as_str(),text,expires]).map_err(sql)?;
        audit(db,&a,"summary.preview",&format!("{key}/{pid}"))?;
        Ok(Json(json!({"id":pid,"room":p.room,"name":target["name"],"members":target["members"],
            "external":target["external"],"summary":text,"version":version,"expires":expires})))
    })
}
pub(super) async fn publish(
    State(team): State<Arc<Team>>,
    a: Actor,
    Path(key): Path<String>,
    Json(p): Json<Publish>,
) -> Reply {
    team.tx(&a, |db| {
        require_recent(db, &a)?;
        let t = task(db, &key)?;
        t.owner(db, &a, t.generation)?;
        let (room, text, hash, expires, message): (String, String, String, i64, Option<String>) =
            db.query_row(
                "SELECT room,summary,audience,expires,message FROM task_publications
            WHERE id=?1 AND task=?2 AND user=?3 AND session=?4 AND version=?5",
                params![p.id, key, a.user, a.session, p.version],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(sql)?
            .ok_or(MISSING)?;
        if let Some(mid) = message {
            return im::message(db, &a, &room, &mid).map(Json);
        }
        if expires <= now() {
            return Err(StatusCode::GONE);
        }
        if audience(db, &a, &t, &room)?["fingerprint"] != hash {
            return Err(CONFLICT);
        }
        let posted = im::publish(db, &a, &room, &format!("summary/{}", p.id), &text, None)?;
        let mid = posted["id"].as_str().ok_or(INTERNAL)?;
        db.execute(
            "UPDATE task_publications SET message=?2,summary='' WHERE id=?1",
            params![p.id, mid],
        )
        .map_err(sql)?;
        audit(
            db,
            &a,
            "summary.publish",
            &format!("{key}/{}/{}/{room}/{mid}", t.generation, p.id),
        )?;
        Ok(Json(posted))
    })
}
