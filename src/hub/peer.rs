use super::*;
use axum::extract::State;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::hmac;

pub(super) fn issue(hub: &Hub, id: &str, nonce: &str) -> String {
    let input = format!("peer/{}/{id}/{nonce}", hub.namespace);
    format!(
        "{input}/{}",
        B64.encode(hmac::sign(&hub.signer, input.as_bytes()).as_ref())
    )
}

pub(super) async fn tool(
    State(registry): State<Registry>,
    h: HeaderMap,
    Json(req): Json<Value>,
) -> Reply {
    let unauthorized = StatusCode::UNAUTHORIZED;
    let token = credential(&h)?;
    let (input, signature) = token.rsplit_once('/').ok_or(unauthorized)?;
    let parts: Vec<_> = input.split('/').collect();
    let ["peer", ns, id, _] = parts.as_slice() else {
        return Err(unauthorized);
    };
    let hub = registry
        .values()
        .find(|hub| hub.namespace == *ns)
        .ok_or(unauthorized)?;
    hmac::verify(
        &hub.signer,
        input.as_bytes(),
        &B64.decode(signature).map_err(|_| unauthorized)?,
    )
    .map_err(|_| unauthorized)?;
    let db = hub.lock()?;
    let (caller,group):(String,String)=db.query_row("SELECT r.id,coalesce(r.leader,r.id) FROM sessions t JOIN sessions r ON r.id=t.thread WHERE t.id=?1 AND t.state='running' AND t.peer_nonce=?2",params![id,parts[3]],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|INTERNAL)?.ok_or(unauthorized)?;
    let args = &req["arguments"];
    let bad = StatusCode::BAD_REQUEST;
    let result = match req["name"].as_str() {
        Some("list_peers" | "search_peers") => {
            let search = if req["name"] == "search_peers" {
                args["query"]
                    .as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 200)
                    .ok_or(bad)?
            } else {
                ""
            };
            let inactive = !search.is_empty() || args["includeInactive"] == true;
            let rows=query(&db,"WITH peers AS (SELECT r.id,r.machine,r.agent,r.workspace,r.title,
                EXISTS(SELECT 1 FROM sessions WHERE thread=r.id AND state IN ('queued','running')) active
                FROM sessions r WHERE r.thread=r.id AND r.id!=?1 AND r.archived=0 AND coalesce(r.leader,r.id)=?2)
                SELECT json_object('id',id,'name',title,'machine',machine,'agent',agent,'workspace',workspace,'active',active)
                FROM peers WHERE (?3 OR active) AND (instr(lower(coalesce(title,'')),lower(?4)) OR instr(id,?4)) LIMIT 100",params![caller,group,inactive,search])?;
            json!({"caller":caller,"sessions":rows})
        }
        Some("inspect_peer") => {
            let target = args["sessionId"].as_str().ok_or(bad)?;
            if !db.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND id=thread AND archived=0 AND coalesce(leader,id)=?2)",params![target,group],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)?{return Err(StatusCode::FORBIDDEN);}
            let messages = query(
                &db,
                "SELECT json_object('prompt',substr(prompt,1,4096),'output',substr(output,1,8192),'state',state) FROM sessions WHERE thread=?1 ORDER BY rowid DESC LIMIT 30",
                [target],
            )?;
            json!({"id":target,"messages":messages})
        }
        Some("change_title") => {
            let title = args["title"]
                .as_str()
                .filter(|s| !s.trim().is_empty() && s.len() <= 512)
                .ok_or(bad)?;
            db.execute(
                "UPDATE sessions SET title=?1 WHERE id=?2",
                params![title, caller],
            )
            .map_err(|_| INTERNAL)?;
            hub.notify();
            json!({"id":caller,"title":title})
        }
        _ => return Err(StatusCode::FORBIDDEN),
    };
    Ok(Json(result))
}
