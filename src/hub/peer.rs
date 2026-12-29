use super::*;
use axum::extract::State;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::hmac;

pub(super) fn issue(hub: &Hub, id: &str, nonce: &str, writes: bool) -> String {
    let scope = if writes { "delegate" } else { "peer" };
    let input = format!("{scope}/{}/{id}/{nonce}", hub.namespace);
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
    let ["peer" | "delegate", ns, id, _] = parts.as_slice() else {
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
    if req["name"] == "link_pr" {
        refs::check(&registry)?;
    }
    // Serialize policy changes with naming, always locking the owner first.
    let owner_db = if req["name"] == "change_title" && !hub.owner {
        Some(
            registry
                .values()
                .find(|h| h.owner)
                .ok_or(INTERNAL)?
                .lock()?,
        )
    } else {
        None
    };
    let mut db = hub.lock()?;
    let (caller,group):(String,String)=db.query_row("SELECT r.id,coalesce(r.leader,r.id) FROM sessions t JOIN sessions r ON r.id=t.thread WHERE t.id=?1 AND t.state='running' AND t.peer_nonce=?2",params![id,parts[3]],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|INTERNAL)?.ok_or(unauthorized)?;
    let args = &req["arguments"];
    let bad = StatusCode::BAD_REQUEST;
    let limit = match args.get("limit") {
        None => 30,
        Some(n) => n.as_i64().filter(|n| (1..=100).contains(n)).ok_or(bad)?,
    };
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
            let rows=query(&db,"WITH peers AS (SELECT r.id,r.machine,r.agent,r.workspace,coalesce(r.title,r.manual_summary,substr(r.prompt,1,100)) title,r.native,
                coalesce(r.manual_summary,(SELECT body->>'summary' FROM work_events WHERE body->>'relatedSessionId'=r.id AND body->>'provenance'='AGENT_NOTIFY_SUMMARY' ORDER BY body->>'ts' DESC,rowid DESC LIMIT 1)) summary,
                (SELECT max(rowid) FROM sessions WHERE thread=r.id) recent,
                EXISTS(SELECT 1 FROM sessions WHERE thread=r.id AND state IN ('queued','running')) active
                FROM sessions r WHERE r.thread=r.id AND r.id!=?1 AND r.archived=0 AND coalesce(r.leader,r.id)=?2)
                SELECT json_object('id',id,'name',title,'machine',machine,'agent',agent,'workspace',workspace,'active',active,'summary',summary)
                FROM peers WHERE (?3 OR active) AND (instr(lower(coalesce(title,'')),lower(?4)) OR instr(id,?4)
                    OR instr(lower(workspace),lower(?4)) OR instr(lower(native),lower(?4)) OR instr(lower(summary),lower(?4)))
                ORDER BY recent DESC LIMIT ?5",params![caller,group,inactive,search,limit])?;
            json!({"caller":caller,"sessions":rows})
        }
        Some("resolve_peer") => {
            let prefix = args["prefix"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 200)
                .ok_or(bad)?;
            let rows=query(&db,"SELECT json_object('id',id) FROM sessions WHERE id=thread AND archived=0 AND coalesce(leader,id)=?1
                AND substr(id,1,length(?2))=?2 ORDER BY (id=?2) DESC LIMIT 2",params![group,prefix])?;
            let first = rows.first().ok_or(StatusCode::FORBIDDEN)?;
            if rows.len() > 1 && first["id"] != prefix {
                return Err(bad);
            }
            first.clone()
        }
        Some("inspect_peer") => {
            let target = args["sessionId"].as_str().ok_or(bad)?;
            let session = query(&db, "SELECT json_object('id',id,'name',coalesce(title,substr(prompt,1,100)),
                'machine',machine,'workspace',workspace,'agent',agent,
                'active',EXISTS(SELECT 1 FROM sessions t WHERE t.thread=r.id AND t.state IN ('queued','running')))
                FROM sessions r WHERE id=?1 AND id=thread AND archived=0 AND coalesce(leader,id)=?2",
                params![target,group])?.pop().ok_or(StatusCode::FORBIDDEN)?;
            let messages = query(
                &db,
                "SELECT json_object('prompt',substr(prompt,1,4096),'output',substr(output,1,8192),'state',state) FROM sessions WHERE thread=?1 ORDER BY rowid DESC LIMIT ?2",
                params![target, limit],
            )?;
            json!({"id":target,"session":session,"messages":messages})
        }
        Some("collect_reply") if parts[0] == "delegate" => {
            return receipts::collect(&db, id, &caller, args["task"].as_str().ok_or(bad)?);
        }
        Some(op @ ("ping_peer" | "spawn_peer")) if parts[0] == "delegate" => {
            let tx = db.transaction().map_err(|_| INTERNAL)?;
            if tx.execute("UPDATE sessions SET peer_sent=peer_sent+1 WHERE id=?1 AND peer_writes=1 AND peer_sent<4",[id]).map_err(|_|INTERNAL)?==0{return Err(StatusCode::FORBIDDEN);}
            let msg = args["message"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or(bad)?;
            let spawning = op == "spawn_peer";
            let fields = args.as_object().ok_or(bad)?;
            if fields.keys().any(|k| match k.as_str() {
                "message" => false,
                "name" => !spawning || !args["name"].is_string(),
                "sessionId" => spawning,
                "replyVia" => !matches!(args["replyVia"].as_str(), Some("hub" | "caller")),
                "deliveryMode" => {
                    spawning
                        || !matches!(
                            args["deliveryMode"].as_str(),
                            Some("auto" | "steer" | "queue")
                        )
                }
                "wake" => spawning || !args["wake"].is_boolean(),
                _ => true,
            }) {
                return Err(bad);
            }
            let target = if spawning {
                caller.as_str()
            } else {
                args["sessionId"]
                    .as_str()
                    .filter(|t| *t != caller)
                    .ok_or(bad)?
            };
            let (machine,workspace,agent,active):(String,String,String,bool)=tx.query_row(
                "SELECT machine,workspace,agent,EXISTS(SELECT 1 FROM sessions WHERE thread=r.id AND state IN ('queued','running'))
                 FROM sessions r WHERE id=?1 AND thread=id AND archived=0 AND coalesce(leader,id)=?2
                 AND (machine,workspace,agent)=(SELECT machine,workspace,agent FROM sessions WHERE id=?3)
                 AND (?4=0 OR worktree IS NULL)",params![target,group,caller,spawning],
                 |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::FORBIDDEN)?;
            if !spawning {
                control::check(&tx, target, None)?;
            }
            if !spawning && !active && args["wake"] != true {
                return Err(StatusCode::CONFLICT);
            }
            let mut input = json!({"id":uuid::Uuid::new_v4().to_string(),"machine":machine,"workspace":workspace,"agent":agent,"prompt":msg});
            if spawning {
                input["parentSessionId"] = json!(caller);
                input["title"] = args["name"].clone();
            } else {
                let from = format!("From: /sessions/{caller}");
                if msg.starts_with("From: /sessions/") && msg.lines().next() != Some(from.as_str())
                {
                    return Err(bad);
                }
                input["thread"] = json!(target);
                if !msg.starts_with(&from) {
                    input["prompt"] = json!(format!("{from}\n\n{msg}"));
                }
            }
            let mode = args["deliveryMode"].as_str().unwrap_or("auto");
            if !spawning && mode != "queue" {
                let text = input["prompt"].as_str().ok_or(bad)?;
                let task:Option<String> = tx.query_row("SELECT id FROM sessions WHERE thread=?1 AND state='running' AND steerable=1 AND agent='codex'
                    AND NOT EXISTS(SELECT 1 FROM approvals WHERE task=sessions.id AND allow IS NULL)",[target],|r|r.get(0)).optional().map_err(|_|INTERNAL)?;
                if let Some(task) = task
                    && text.len() <= 4096
                {
                    let sid = input["id"].as_str().ok_or(INTERNAL)?;
                    match steer::insert(&tx, &task, sid, text) {
                        Ok(()) => {
                            let mut result = json!({"sessionId":target,"id":sid,"task":task,"deliveryMode":"steer","state":"pending"});
                            receipts::request(
                                &tx,
                                id,
                                &caller,
                                &agent,
                                &args["replyVia"],
                                &mut result,
                            )?;
                            tx.commit().map_err(|_| INTERNAL)?;
                            hub.notify();
                            return Ok(Json(result));
                        }
                        Err(StatusCode::CONFLICT) if mode == "auto" => (),
                        Err(e) => return Err(e),
                    }
                } else if mode == "steer" {
                    return Err(StatusCode::UNPROCESSABLE_ENTITY);
                }
            }
            let Json(mut result) =
                enqueue(hub, &tx, serde_json::from_value(input).map_err(|_| bad)?).map_err(
                    |status| {
                        if !spawning && !active && status == StatusCode::CONFLICT {
                            StatusCode::FAILED_DEPENDENCY
                        } else {
                            status
                        }
                    },
                )?;
            result["sessionId"] = result["thread"].clone();
            receipts::request(&tx, id, &caller, &agent, &args["replyVia"], &mut result)?;
            tx.commit().map_err(|_| INTERNAL)?;
            result["deliveryMode"] = json!("queue");
            result
        }
        Some("display_links_status") => {
            let count:i64=db.query_row("SELECT coalesce((SELECT json_array_length(body) FROM display_links WHERE task=?1),0)",[id],|r|r.get(0)).map_err(|_|INTERNAL)?;
            json!({"sessionId":caller,"remaining":8-count})
        }
        Some("display_links") => {
            let item = display_link(args)?;
            let tx = db.transaction().map_err(|_| INTERNAL)?;
            let data: Option<String> = tx
                .query_row("SELECT body FROM display_links WHERE task=?1", [id], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(|_| INTERNAL)?;
            let mut links: Vec<Value> =
                serde_json::from_str(data.as_deref().unwrap_or("[]")).map_err(|_| INTERNAL)?;
            links.retain(|v| v["href"] != item["href"]);
            if links.len() >= 8 {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
            links.push(item);
            tx.execute(
                "INSERT OR REPLACE INTO display_links VALUES(?1,?2)",
                params![id, json!(links).to_string()],
            )
            .map_err(|_| INTERNAL)?;
            tx.execute(
                "INSERT INTO broadcast(kind,target) VALUES('messages-invalidated',?1)",
                [&caller],
            )
            .map_err(|_| INTERNAL)?;
            tx.commit().map_err(|_| INTERNAL)?;
            hub.notify();
            json!({"sessionId":caller})
        }
        Some("link_pr") => return refs::link(hub, &db, &caller, args),
        Some("session_job") => return jobs::tool(hub, &mut db, &caller, args),
        Some("change_title") => {
            let title = args["title"]
                .as_str()
                .filter(|s| !s.trim().is_empty() && s.len() <= 512)
                .ok_or(bad)?;
            let lock_after_naming =
                settings::policy(owner_db.as_deref().unwrap_or(&db))? == "name_once";
            if db
                .execute(
                    "UPDATE sessions SET title=?1,title_locked=iif(?3,2,0) WHERE id=?2 AND title_locked=0",
                    params![title, caller, lock_after_naming],
                )
                .map_err(|_| INTERNAL)?
                == 0
            {
                return Err(StatusCode::CONFLICT);
            }
            hub.notify();
            json!({"id":caller,"title":title})
        }
        _ => return Err(StatusCode::FORBIDDEN),
    };
    Ok(Json(result))
}

fn display_link(args: &Value) -> Result<Value, StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    if args
        .as_object()
        .is_none_or(|o| o.keys().any(|k| !matches!(k.as_str(), "href" | "title")))
    {
        return Err(bad);
    }
    let href = args["href"].as_str().ok_or(bad)?.trim();
    let url = reqwest::Url::parse(href).map_err(|_| bad)?;
    if href.len() > 2048
        || url.as_str().len() > 2048
        || !matches!(url.scheme(), "http" | "https")
        || !href
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case(url.scheme()))
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || href.chars().any(char::is_control)
    {
        return Err(bad);
    }
    let title = match &args["title"] {
        Value::Null => None,
        Value::String(s) if s.len() <= 256 && !s.chars().any(char::is_control) => {
            Some(s.trim()).filter(|s| !s.is_empty())
        }
        _ => return Err(bad),
    };
    Ok(json!({"href":url.as_str(),"title":title}))
}
