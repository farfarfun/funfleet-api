use super::*;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Branch {
    request_id: String,
    message_id: Option<String>,
    message_local_id: Option<String>,
    boundary: Option<String>,
    agent: Agent,
    model: Option<String>,
    workspace: Option<String>,
    worktree_name: Option<String>,
    instruction: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_machine: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_workspace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    copy_scratch: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    send_attachments: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    omit_attachments: Option<bool>,
}

pub(super) async fn create(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(source): Path<String>,
    Json(req): Json<Branch>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    launch(&hub, &h, source, req)
        .map_err(|Rejection(status, message)| (status, Json(json!({"error":message}))))
}

struct Rejection(StatusCode, &'static str);
impl From<StatusCode> for Rejection {
    fn from(status: StatusCode) -> Self {
        Self(status, status.canonical_reason().unwrap_or("Branch failed"))
    }
}

fn launch(hub: &Hub, h: &HeaderMap, source: String, req: Branch) -> Result<Json<Value>, Rejection> {
    hub.authorize(h)?;
    let bad = StatusCode::BAD_REQUEST;
    let conflict = |message| Rejection(StatusCode::CONFLICT, message);
    let isolated = req.workspace.as_deref() == Some("worktree");
    let request = uuid::Uuid::parse_str(&req.request_id).map_err(|_| bad)?;
    if !matches!(req.agent, Agent::Claude | Agent::Codex | Agent::Pi)
        || req.message_id.is_some() && req.message_local_id.is_some()
        || !matches!(req.boundary.as_deref(), None | Some("before" | "after"))
        || !matches!(
            req.workspace.as_deref(),
            None | Some("current" | "worktree")
        )
        || req
            .model
            .as_deref()
            .is_some_and(|m| !valid_agent_model(req.agent, m))
        || req
            .worktree_name
            .as_deref()
            .is_some_and(|s| !isolated || !worktree::valid(s) || s.len() > 48)
        || req.instruction.trim().is_empty()
        || req.instruction.len() > 16384
        || req.instruction.chars().count() > 16000
    {
        return Err(bad.into());
    }
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    let signature = json!({"source":source,"options":req}).to_string();
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT id,branch FROM sessions WHERE branch_key=?1",
            [request.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?;
    if let Some((id, prior)) = existing {
        if prior != signature {
            return Err(conflict("Request ID already used with different options"));
        }
        return Ok(Json(json!({"sessionId":id})));
    }
    let (machine,workspace,original):(String,String,Option<String>)=tx.query_row(
        "SELECT machine,workspace,worktree FROM sessions WHERE id=?1 AND id=thread AND agent IN ('pi','codex','claude')",[&source],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::NOT_FOUND)?;
    if req.target_machine.is_some() != req.target_workspace.is_some() {
        return Err(bad.into());
    }
    if req.copy_scratch == Some(true) && req.target_machine.is_none() {
        return Err(bad.into());
    }
    // A cross-machine text handoff only needs the Hub transcript and an online target.
    if req.target_machine.as_ref().is_none_or(|m| m == &machine)
        && !tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM machines WHERE name=?1 AND seen>=unixepoch()-15)",
                [&machine],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
    {
        return Err(conflict("Source machine offline"));
    }
    let same_checkout = req.target_machine.as_ref().is_none_or(|m| m == &machine)
        && req
            .target_workspace
            .as_ref()
            .is_none_or(|w| w == &workspace);
    let send_files = req.send_attachments == Some(true);
    let omit_files = req.omit_attachments == Some(true);
    if send_files && omit_files
        || (send_files || omit_files)
            && (same_checkout || (req.message_id.is_none() && req.message_local_id.is_none()))
    {
        return Err(bad.into());
    }
    let machine = req.target_machine.as_ref().unwrap_or(&machine);
    let workspace = req.target_workspace.as_ref().unwrap_or(&workspace);
    let busy:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE thread=?1 AND state IN ('running','queued'))",[&source],|r|r.get(0)).map_err(|_|INTERNAL)?;
    if busy {
        return Err(conflict("Source has pending or running tasks"));
    }
    // Imported turns have no runner start time. Never include uninvoked queued input.
    let invoked = "thread=?1 AND id NOT GLOB 'job-wake:*' AND id NOT GLOB 'hapi-receipt:*' AND (started IS NOT NULL OR
        (state='done' AND (EXISTS(SELECT 1 FROM imported WHERE thread=?1) OR EXISTS(SELECT 1 FROM sessions WHERE id=?1 AND branch->>'nativeFork'=1))))";
    let cutoff = if req.message_id.is_some() || req.message_local_id.is_some() {
        // Use the same ordering as the message API. A turn's final reply follows all its steers.
        let (seq, next): (i64, Option<i64>) = tx
            .query_row(
                &format!(
                    "WITH inputs AS (
                SELECT rowid*128 AS seq,id FROM sessions WHERE {invoked}
                UNION ALL SELECT seq,id FROM rest_steers WHERE thread=?1 AND state='invoked'
                    AND task IN (SELECT id FROM sessions WHERE {invoked})
              ), ordered AS (SELECT seq,id,lead(seq) OVER(ORDER BY seq) AS following FROM inputs)
              SELECT seq,following FROM ordered WHERE id=coalesce(?2,
                (SELECT delivery FROM message_keys WHERE thread=?1 AND local=?3))"
                ),
                params![source, req.message_id, req.message_local_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|_| INTERNAL)?
            .ok_or(bad)?;
        if req.boundary.as_deref() != Some("after") {
            seq
        } else {
            next.unwrap_or(i64::MAX)
        }
    } else {
        i64::MAX
    };
    let mut files = Vec::<attachments::File>::new();
    let mut count = 0usize;
    let mut prompt = String::from("Previous conversation for reference (JSON lines):\n");
    {
        // Tool summaries have no per-steer timestamp. Only include them with the final reply.
        let mut stmt=tx.prepare(&format!("SELECT prompt,CASE WHEN rowid*128+127<?2 THEN output ELSE '' END,files,
            CASE WHEN rowid*128+127<?2 THEN (SELECT json_group_array(json_object('title',value->>'title','status',value->>'status')) FROM json_each(tools)) ELSE '[]' END,
            (SELECT json_group_array(body ORDER BY seq) FROM rest_steers WHERE thread=?1 AND task=sessions.id AND state='invoked' AND seq<?2)
            FROM sessions WHERE {invoked} AND rowid*128<?2 ORDER BY rowid")).map_err(|_|INTERNAL)?;
        let mut rows = stmt.query(params![source, cutoff]).map_err(|_| INTERNAL)?;
        while let Some(row) = rows.next().map_err(|_| INTERNAL)? {
            let start = files.len();
            let stored = row
                .get_ref(2)
                .map_err(|_| INTERNAL)?
                .as_str()
                .map_err(|_| INTERNAL)?;
            if stored != "[]" && !omit_files {
                if !send_files {
                    return Err(conflict("Reference contains attachments"));
                }
                if stored.len() > 2 * 1024 * 1024 {
                    return Err(Rejection(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Attachment handoff exceeds 1 MiB",
                    ));
                }
                files.extend(
                    serde_json::from_str::<Vec<attachments::File>>(stored).map_err(|_| INTERNAL)?,
                );
                if !attachments::valid(&files) {
                    return Err(conflict("Invalid attachments or more than 8 files / 1 MiB"));
                }
            }
            let text: String = row.get(1).map_err(|_| INTERNAL)?;
            let message: String = row.get(0).map_err(|_| INTERNAL)?;
            count += 1 + usize::from(!text.is_empty());
            let mut turn = json!({"user":message,"assistant":text});
            if omit_files && stored != "[]" {
                turn["attachmentsOmitted"] = json!(true);
            } else if files.len() > start {
                turn["attachments"] =
                    json!(files[start..].iter().map(|f| &f.name).collect::<Vec<_>>());
            }
            let tools: String = row.get(3).map_err(|_| INTERNAL)?;
            if tools != "[]" {
                turn["tools"] = serde_json::from_str(&tools).map_err(|_| INTERNAL)?;
            }
            let steering: String = row.get(4).map_err(|_| INTERNAL)?;
            if steering != "[]" {
                let items: Vec<String> = serde_json::from_str(&steering).map_err(|_| INTERNAL)?;
                count += items.len();
                turn["steering"] = json!(items);
            }
            let line = turn.to_string();
            if line.to_ascii_lowercase().contains("data:image/") {
                return Err(conflict("Reference contains an inline image"));
            }
            prompt.push_str(&line);
            prompt.push('\n');
            if prompt.len() > 262144 {
                return Err(Rejection(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Branch reference exceeds 256 KiB",
                ));
            }
        }
    }
    prompt.push_str("\nCurrent instruction:\n");
    prompt.push_str(&req.instruction);
    if prompt.len() > 262144 {
        return Err(Rejection(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Branch reference exceeds 256 KiB",
        ));
    }
    let id = uuid::Uuid::new_v4().to_string();
    let tree = if isolated {
        Some(format!(
            "{}-{}",
            req.worktree_name.as_deref().unwrap_or("branch"),
            id
        ))
    } else if same_checkout {
        original
    } else {
        None
    };
    if tx.execute("INSERT INTO sessions(id,thread,machine,agent,workspace,model,worktree,prompt,title,branch_key,branch,files)
        SELECT ?1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11 WHERE EXISTS(SELECT 1 FROM machines WHERE name=?2 AND seen>=unixepoch()-15
        AND (?6 IS NULL OR worktrees=1) AND ?3 IN (SELECT value FROM json_each(agents)) AND ?4 IN (SELECT value FROM json_each(workspaces)))",
        params![id,machine,req.agent.name(),workspace,req.model,tree,prompt,req.instruction.chars().take(100).collect::<String>(),request.to_string(),signature,serde_json::to_string(&files).map_err(|_|INTERNAL)?]).map_err(|_|INTERNAL)?!=1{
        return Err(conflict("Target machine, workspace or agent unavailable"));
    }
    if req.copy_scratch == Some(true) {
        tx.execute(
            "INSERT INTO scratch(thread,id,body,created,updated,files)
            SELECT ?2,id,body,created,updated,files FROM scratch WHERE thread=?1 ORDER BY rowid",
            params![source, id],
        )
        .map_err(|_| INTERNAL)?;
        tx.execute(
            "INSERT INTO scratch_files(thread,id,metadata,bytes)
            SELECT ?2,id,metadata,bytes FROM scratch_files WHERE thread=?1 AND id IN
            (SELECT f.value->>'id' FROM scratch s,json_each(s.files) f WHERE s.thread=?1)",
            params![source, id],
        )
        .map_err(|_| INTERNAL)?;
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, signature.as_bytes());
    let fingerprint = digest
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let mut metadata = json!({"sourceSessionId":source,"boundary":req.boundary.as_deref().unwrap_or("before"),
        "mode":"visible-text","requestFingerprint":fingerprint,"messageCount":count,
        "workspace":req.workspace.as_deref().unwrap_or("current")});
    if let Some(value) = req.message_id {
        metadata["messageId"] = json!(value);
    }
    if let Some(value) = req.message_local_id {
        metadata["messageLocalId"] = json!(value);
    }
    tx.execute(
        "INSERT INTO branch_metadata(thread,body) VALUES(?1,?2)",
        params![id, metadata.to_string()],
    )
    .map_err(|_| INTERNAL)?;
    tx.commit().map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(json!({"sessionId":id})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Fork {
    #[serde(default)]
    latest_completed: bool,
    message_local_id: Option<String>,
    message_id: Option<String>,
    boundary: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Preview {
    message_local_id: Option<String>,
    message_id: Option<String>,
    intent: String,
}

fn target<'a>(
    local: Option<&'a str>,
    id: Option<&'a str>,
) -> Result<Option<(&'static str, &'a str)>, StatusCode> {
    match (local, id) {
        (Some(_), Some(_)) => Err(StatusCode::BAD_REQUEST),
        (Some(key), None) => Ok(Some(("messageLocalId", key))),
        (None, Some(key)) => Ok(Some(("messageId", key))),
        _ => Ok(None),
    }
}

pub(super) fn check_rewind(db: &Connection, source: &str) -> Result<(), StatusCode> {
    if db.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE (thread=?1 AND (leader IS NOT NULL OR tools!='[]' OR peer_writes)) OR leader=?1
            UNION ALL SELECT 1 FROM receipts WHERE parent=?1 OR child=?1
            UNION ALL SELECT 1 FROM waits WHERE task IN (SELECT id FROM sessions WHERE thread=?1)
            UNION ALL SELECT 1 FROM session_jobs WHERE thread=?1
            UNION ALL SELECT 1 FROM optional_questions WHERE task IN (SELECT id FROM sessions WHERE thread=?1))",[&source],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)? {
            return Err(StatusCode::CONFLICT);
        }
    Ok(())
}

pub(super) async fn preview(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(source): Path<String>,
    Json(req): Json<Preview>,
) -> Reply {
    hub.authorize(&h)?;
    let at = target(req.message_local_id.as_deref(), req.message_id.as_deref())?;
    if !matches!(
        (req.intent.as_str(), at),
        ("current", None) | ("message" | "rewind", Some(_))
    ) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    let snapshot = fork_source(&db, &source, at)?;
    if req.intent == "rewind" {
        check_rewind(&db, &source)?;
    }
    messages::fork_preview(
        &db,
        &source,
        &snapshot.turn,
        snapshot.cut,
        at,
        req.intent == "rewind",
    )
}

#[derive(PartialEq)]
pub(super) struct Snapshot {
    machine: String,
    workspace: String,
    native: String,
    turn: String,
    cut: i64,
}

pub(super) fn fork_source(
    db: &Connection,
    source: &str,
    at: Option<(&str, &str)>,
) -> Result<Snapshot, StatusCode> {
    control::check(db, source, None)?;
    let cut = if let Some((kind, local)) = at {
        if local.trim().is_empty() || local.len() > 256 {
            return Err(StatusCode::BAD_REQUEST);
        }
        db.query_row("SELECT rowid FROM sessions WHERE thread=?1 AND id=CASE WHEN ?3='messageId' THEN ?2 ELSE (SELECT delivery FROM message_keys WHERE thread=?1 AND local=?2) END",params![source,local,kind],|r|r.get(0)).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::CONFLICT)?
    } else {
        i64::MAX
    };
    db.query_row("SELECT r.machine,r.workspace,r.native,c.turn
        FROM sessions r JOIN machines m ON m.name=r.machine
        JOIN codex_turns c ON c.task=(SELECT id FROM sessions WHERE thread=r.id AND rowid<?2 ORDER BY rowid DESC LIMIT 1)
        WHERE r.id=?1 AND r.thread=r.id AND r.agent='codex' AND r.archived=0
        AND r.worktree IS NULL AND r.native IS NOT NULL AND m.project AND m.fork_snapshot AND m.seen>=unixepoch()-15
        AND r.workspace IN (SELECT value FROM json_each(m.workspaces))
        AND NOT EXISTS(SELECT 1 FROM imported WHERE thread=r.id)
        AND NOT EXISTS(SELECT 1 FROM sessions WHERE thread=r.id AND
            (state!='done' OR files!='[]' OR translated IS NOT NULL OR id IN (SELECT task FROM steering)))",
        params![source,cut], |r|Ok(Snapshot{machine:r.get(0)?,workspace:r.get(1)?,native:r.get(2)?,turn:r.get(3)?,cut}))
        .optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::CONFLICT)
}

pub(super) async fn rewind(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(source): Path<String>,
    Json(options): Json<Fork>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    fork_native(hub, h, source, options, true)
        .await
        .map_err(fork_error)
}

pub(super) async fn fork(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(source): Path<String>,
    Json(options): Json<Fork>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    fork_native(hub, h, source, options, false)
        .await
        .map_err(fork_error)
}

fn fork_error(status: StatusCode) -> (StatusCode, Json<Value>) {
    if status == StatusCode::PRECONDITION_FAILED {
        (
            StatusCode::CONFLICT,
            Json(json!({"error":"Source changed since preview","code":"boundary_moved"})),
        )
    } else {
        (
            status,
            Json(json!({"error":status.canonical_reason().unwrap_or("Fork failed")})),
        )
    }
}

async fn fork_native(
    hub: Arc<Hub>,
    h: HeaderMap,
    source: String,
    options: Fork,
    rewind: bool,
) -> Reply {
    hub.authorize(&h)?;
    let local = target(
        options.message_local_id.as_deref(),
        options.message_id.as_deref(),
    )?;
    if options.latest_completed == local.is_some()
        || rewind && (local.is_none() || options.boundary.is_none())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let validated = |db: &Connection| {
        let snapshot = fork_source(db, &source, local).map_err(|status| {
            if status == StatusCode::CONFLICT && options.boundary.is_some() {
                StatusCode::PRECONDITION_FAILED
            } else {
                status
            }
        })?;
        if let Some(boundary) = &options.boundary {
            if *boundary != messages::fork_boundary(db, &source, &snapshot.turn, local, rewind)? {
                return Err(StatusCode::PRECONDITION_FAILED);
            }
        }
        if rewind {
            check_rewind(db, &source)?;
        }
        Ok(snapshot)
    };
    let snapshot = {
        let db = hub.lock()?;
        validated(&db)?
    };
    let Snapshot {
        machine,
        workspace,
        native,
        turn,
        cut,
    } = &snapshot;
    let Json(result) = request_inspection(
        &hub,
        machine.clone(),
        project::View::ForkSnapshot {
            workspace: workspace.clone(),
            native: native.clone(),
            turn: turn.clone(),
        },
    )
    .await?;
    let child = result.output;
    if !result.success
        || &child == native
        || !uuid::Uuid::parse_str(&child).is_ok_and(|id| id.to_string() == child)
    {
        return Err(StatusCode::CONFLICT);
    }
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    // The source may have advanced while the runner was creating the snapshot.
    if validated(&tx)? != snapshot || tx.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE machine=?1 AND agent='codex' AND native=?2 UNION ALL SELECT 1 FROM codex_continuations WHERE machine=?1 AND native=?2)",params![machine,child], |r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)?{
        return Err(StatusCode::CONFLICT);
    }
    let thread = uuid::Uuid::new_v4().to_string();
    let ids = query(
        &tx,
        "SELECT json_quote(id) FROM sessions WHERE thread=?1 AND rowid<?2 ORDER BY rowid",
        params![source, if rewind { i64::MAX } else { *cut }],
    )?;
    for id in ids {
        let root = id.as_str() == Some(source.as_str());
        let key = if root {
            thread.clone()
        } else {
            uuid::Uuid::new_v4().to_string()
        };
        tx.execute("INSERT INTO sessions(id,thread,machine,workspace,agent,prompt,output,state,native,branch,model,effort,tools,archived,usage,started,ended,created,codex_total)
          SELECT ?1,?2,machine,workspace,agent,prompt,output,'done',?3,?4,model,effort,tools,?6 AND id=thread,
            CASE WHEN ?6 AND rowid>=?7 THEN usage END, CASE WHEN ?6 AND rowid>=?7 THEN started END,
            CASE WHEN ?6 AND rowid>=?7 THEN ended END, CASE WHEN ?6 THEN created ELSE unixepoch() END, CASE WHEN ?6 THEN codex_total END
            FROM sessions WHERE id=?5",
          params![key,thread,root.then_some(if rewind {native}else{&child}),root.then(||json!({"source":source,"nativeFork":true}).to_string()),id.as_str().ok_or(INTERNAL)?,rewind,cut]).map_err(|_|INTERNAL)?;
        tx.execute(
            "INSERT INTO codex_turns(task,turn,total) SELECT ?1,turn,total FROM codex_turns WHERE task=?2",
            params![key, id.as_str().ok_or(INTERNAL)?],
        )
        .map_err(|_| INTERNAL)?;
    }
    // Copied turns are not billable again. Resume subtraction at the retained native boundary.
    tx.execute("UPDATE sessions SET codex_total=(SELECT c.total FROM sessions s JOIN codex_turns c ON c.task=s.id
        WHERE s.thread=?1 AND s.rowid<?2 ORDER BY s.rowid DESC LIMIT 1) WHERE id=?3",
        params![source,cut,if rewind {&source} else {&thread}]).map_err(|_|INTERNAL)?;
    if rewind {
        // Preserve the original native history in the archive. Keep local-id receipts to block duplicate sends.
        tx.execute("UPDATE sessions SET native=?2,manual=0,read_rev=head,read_version=read_version+1 WHERE id=?1",params![source,child]).map_err(|_|INTERNAL)?;
        if tx
            .execute(
                "DELETE FROM sessions WHERE thread=?1 AND rowid>=?2 AND id!=thread",
                params![source, cut],
            )
            .map_err(|_| INTERNAL)?
            == 0
        {
            return Err(StatusCode::CONFLICT);
        }
        tx.execute("UPDATE broadcast SET kind='messages-invalidated',payload=NULL WHERE target=?1 AND payload IS NOT NULL",[&source]).map_err(|_|INTERNAL)?;
        tx.execute("INSERT INTO broadcast(kind,target) VALUES('messages-invalidated',?1),('session-updated',?1)",[&source]).map_err(|_|INTERNAL)?;
    }
    tx.commit().map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(if rewind {
        json!({"success":true})
    } else {
        json!({"sessionId":thread})
    }))
}
