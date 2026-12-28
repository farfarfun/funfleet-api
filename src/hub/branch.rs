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
}

pub(super) async fn create(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(source): Path<String>,
    Json(req): Json<Branch>,
) -> Reply {
    hub.authorize(&h)?;
    let bad = StatusCode::BAD_REQUEST;
    let conflict = StatusCode::CONFLICT;
    let isolated = req.workspace.as_deref() == Some("worktree");
    let request = uuid::Uuid::parse_str(&req.request_id).map_err(|_| bad)?;
    if !matches!(req.agent, Agent::Claude | Agent::Codex)
        || req.message_id.is_some() && req.message_local_id.is_some()
        || !matches!(req.boundary.as_deref(), None | Some("before" | "after"))
        || !matches!(
            req.workspace.as_deref(),
            None | Some("current" | "worktree")
        )
        || req.model.as_deref().is_some_and(|m| !valid_model(m))
        || req
            .worktree_name
            .as_deref()
            .is_some_and(|s| !isolated || !worktree::valid(s) || s.len() > 48)
        || req.instruction.trim().is_empty()
        || req.instruction.len() > 16384
    {
        return Err(bad);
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
            return Err(conflict);
        }
        return Ok(Json(json!({"sessionId":id})));
    }
    let (machine,workspace,original):(String,String,Option<String>)=tx.query_row(
        "SELECT machine,workspace,worktree FROM sessions WHERE id=?1 AND id=thread AND agent IN ('pi','codex','claude')",[&source],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::NOT_FOUND)?;
    if req.target_machine.is_some() != req.target_workspace.is_some() {
        return Err(bad);
    }
    let machine = req.target_machine.as_ref().unwrap_or(&machine);
    let workspace = req.target_workspace.as_ref().unwrap_or(&workspace);
    if original.is_some() && !isolated {
        return Err(conflict);
    }
    let busy:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM sessions WHERE thread=?1 AND state IN ('running','queued'))",[&source],|r|r.get(0)).map_err(|_|INTERNAL)?;
    if busy {
        return Err(conflict);
    }
    let mark = req.message_id.as_ref().or(req.message_local_id.as_ref());
    let cutoff = if let Some(id) = mark {
        let n: i64 = tx
            .query_row(
                "SELECT rowid FROM sessions WHERE thread=?1 AND id=?2 AND started IS NOT NULL",
                params![source, id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| INTERNAL)?
            .ok_or(bad)?;
        n - i64::from(req.boundary.as_deref() == Some("before"))
    } else {
        i64::MAX
    };
    let mut prompt = String::from("Previous conversation for reference (JSON lines):\n");
    {
        let mut stmt=tx.prepare("SELECT prompt,output,files FROM sessions WHERE thread=?1 AND rowid<=?2 AND started IS NOT NULL ORDER BY rowid").map_err(|_|INTERNAL)?;
        let mut rows = stmt.query(params![source, cutoff]).map_err(|_| INTERNAL)?;
        while let Some(row) = rows.next().map_err(|_| INTERNAL)? {
            if row.get::<_, String>(2).map_err(|_| INTERNAL)? != "[]" {
                return Err(conflict);
            }
            let text: String = row.get(1).map_err(|_| INTERNAL)?;
            if text.contains("data:image/") {
                return Err(conflict);
            }
            let message: String = row.get(0).map_err(|_| INTERNAL)?;
            prompt.push_str(&json!({"user":message,"assistant":text}).to_string());
            prompt.push('\n');
            if prompt.len() > 262144 {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
        }
    }
    prompt.push_str("\nCurrent instruction:\n");
    prompt.push_str(&req.instruction);
    if prompt.len() > 262144 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let id = uuid::Uuid::new_v4().to_string();
    let tree = isolated.then(|| {
        format!(
            "{}-{}",
            req.worktree_name.as_deref().unwrap_or("branch"),
            id
        )
    });
    if tx.execute("INSERT INTO sessions(id,thread,machine,agent,workspace,model,worktree,prompt,title,branch_key,branch)
        SELECT ?1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10 WHERE EXISTS(SELECT 1 FROM machines WHERE name=?2 AND seen>=unixepoch()-15
        AND (?6 IS NULL OR worktrees=1) AND ?3 IN (SELECT value FROM json_each(agents)) AND ?4 IN (SELECT value FROM json_each(workspaces)))",
        params![id,machine,req.agent.name(),workspace,req.model,tree,prompt,req.instruction.chars().take(100).collect::<String>(),request.to_string(),signature]).map_err(|_|INTERNAL)?!=1{
        return Err(conflict);
    }
    tx.commit().map_err(|_| INTERNAL)?;
    hub.notify();
    Ok(Json(json!({"sessionId":id})))
}
