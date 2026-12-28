use super::*;
use crate::history::History;

// Only a successful live resume can establish the link between two Claude session IDs.
pub(super) fn rotate_claude(
    db: &Connection,
    machine: &str,
    task: &str,
    next: &str,
) -> Result<(), StatusCode> {
    let current:Option<(String,String)>=db.query_row(
        "SELECT r.id,r.native FROM sessions s JOIN sessions r ON r.id=s.thread
         WHERE s.id=?1 AND r.agent='claude' AND r.machine=?2 AND r.native IS NOT NULL AND r.native!=?3
         AND EXISTS(SELECT 1 FROM imported WHERE thread=r.id)",
        params![task,machine,next],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|INTERNAL)?;
    let Some((thread, old)) = current else {
        return Ok(());
    };
    let claimed = db
        .execute(
            "INSERT OR IGNORE INTO claude_previous(machine,native,thread)
        SELECT ?1,?2,?3 WHERE NOT EXISTS(SELECT 1 FROM sessions WHERE machine=?1 AND agent='claude'
        AND id=thread AND id!=?3 AND native IN (?2,?4))
        AND NOT EXISTS(SELECT 1 FROM claude_previous WHERE machine=?1 AND native=?4)",
            params![machine, old, thread, next],
        )
        .map_err(|_| INTERNAL)?;
    if claimed == 1 {
        db.execute(
            "UPDATE sessions SET native=?2 WHERE id=?1",
            params![thread, next],
        )
        .map_err(|_| INTERNAL)?;
    }
    Ok(())
}

pub(super) async fn ingest(
    Tenant(hub): Tenant,
    h: HeaderMap,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    Json(history): Json<History>,
) -> Reply {
    let machine = hub
        .runners
        .get(credential(&h)?)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let desktop = uri.path().ends_with("/import-desktop");
    if !history.valid()
        || desktop && history.agent != Agent::Codex
        || !uri.path().ends_with("/import-tools")
            && history.turns.iter().any(|t| !t.tools.is_empty())
        || !uri.path().ends_with("/import-tools")
            && !uri.path().ends_with("/import-images")
            && (uri.path().ends_with("/import-workspace") != history.workspace.is_some()
                || history.turns.iter().any(|turn| !turn.files.is_empty()))
        || history.workspace.as_deref() == Some("default")
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let agent = history.agent.name();
    let mut db = hub.lock()?;
    let tx = db.transaction().map_err(|_| INTERNAL)?;
    let conflict = StatusCode::CONFLICT;
    let workspace = history.workspace.as_deref().unwrap_or("default");
    if history.workspace.is_some() && !tx.query_row("SELECT EXISTS(SELECT 1 FROM machines WHERE name=?1 AND seen>=unixepoch()-15 AND ?2 IN(SELECT value FROM json_each(workspaces)) AND ?3 IN(SELECT value FROM json_each(agents)))",params![machine,workspace,agent],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)?{
        return Err(conflict)
    }
    if history.agent == Agent::Claude
        && tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM claude_previous WHERE machine=?1 AND native=?2)",
                params![machine, history.native],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
    {
        return Err(conflict);
    }
    if history.agent == Agent::Codex
        && !desktop
        && tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM codex_continuations WHERE machine=?1 AND native=?2)",
                params![machine, history.native],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
    {
        return Err(conflict);
    }
    let view_key = match h.get("x-funfleet-new-view") {
        Some(value) if desktop => {
            let key = value
                .to_str()
                .ok()
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
                .ok_or(StatusCode::BAD_REQUEST)?;
            format!("{}:{key}", history.native)
        }
        Some(_) => return Err(StatusCode::BAD_REQUEST),
        None => history.native.clone(),
    };
    let existing: Option<(String, bool)> = if desktop {
        tx.query_row(
            "SELECT s.id,s.workspace=?3 FROM desktop_views d JOIN sessions s ON s.id=d.thread
            WHERE d.machine=?1 AND d.native=?2",
            params![machine, view_key, workspace],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?
    } else {
        tx
        .query_row(
            "SELECT id,workspace=?4 AND EXISTS(SELECT 1 FROM imported WHERE thread=sessions.id) FROM sessions
        WHERE machine=?1 AND agent=?2 AND native=?3 AND id=thread ORDER BY rowid LIMIT 1",
            params![machine, agent, history.native,workspace],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?
    };
    if desktop
        && let Some(expected) = h.get("x-funfleet-view")
        && existing.as_ref().map(|(id, _)| id.as_bytes()) != Some(expected.as_bytes())
    {
        return Err(conflict);
    }
    let mut count = 0;
    let thread = match existing {
        Some((_, false)) => return Err(conflict),
        Some((thread, true)) => {
            let mut stmt = tx
                .prepare(
                    "SELECT prompt,output,state,files,tools FROM sessions WHERE thread=?1 ORDER BY rowid",
                )
                .map_err(|_| INTERNAL)?;
            let mut rows = stmt.query([&thread]).map_err(|_| INTERNAL)?;
            while let Some(row) = rows.next().map_err(|_| INTERNAL)? {
                let state: String = row.get(2).map_err(|_| INTERNAL)?;
                if matches!(state.as_str(), "queued" | "running") {
                    return Err(conflict);
                }
                let turn = history.turns.get(count).ok_or(conflict)?;
                if row.get::<_, String>(4).map_err(|_| INTERNAL)?
                    != serde_json::to_string(&turn.tools).map_err(|_| INTERNAL)?
                    || row.get::<_, String>(0).map_err(|_| INTERNAL)? != turn.prompt
                    || row.get::<_, String>(1).map_err(|_| INTERNAL)? != turn.output
                    || row.get::<_, String>(3).map_err(|_| INTERNAL)?
                        != serde_json::to_string(&turn.files).map_err(|_| INTERNAL)?
                {
                    return Err(conflict);
                }
                count += 1;
            }
            thread
        }
        None => uuid::Uuid::new_v4().to_string(),
    };
    for (i, turn) in history.turns.iter().enumerate().skip(count) {
        let root = i == 0;
        let id = if root {
            thread.clone()
        } else {
            uuid::Uuid::new_v4().to_string()
        };
        tx.execute(
            "INSERT INTO sessions(id,thread,machine,agent,native,prompt,output,state,archived,workspace,files,tools)
            VALUES(?1,?2,?3,?4,?5,?6,?7,'done',?8,?9,?10,?11)",
            params![
                id,
                thread,
                machine,
                agent,
                (root && !desktop).then_some(&history.native),
                turn.prompt,
                turn.output,
                root && history.agent != Agent::Codex,workspace,serde_json::to_string(&turn.files).map_err(|_|INTERNAL)?,serde_json::to_string(&turn.tools).map_err(|_|INTERNAL)?
            ],
        )
        .map_err(|_| INTERNAL)?;
        if desktop && count > 0 {
            tx.execute("UPDATE sessions SET head=head+1 WHERE id=?1", [&thread])
                .map_err(|_| INTERNAL)?;
            tx.execute(
                "UPDATE sessions SET revision=(SELECT head FROM sessions WHERE id=?1) WHERE id=?2",
                params![thread, id],
            )
            .map_err(|_| INTERNAL)?;
        }
    }
    if count == 0 {
        if desktop {
            tx.execute(
                "INSERT INTO desktop_views(thread,machine,native) VALUES(?1,?2,?3)",
                params![thread, machine, view_key],
            )
            .map_err(|_| INTERNAL)?;
        }
        tx.execute("INSERT INTO imported(thread) VALUES(?1)", [&thread])
            .map_err(|_| INTERNAL)?;
    }
    tx.commit().map_err(|_| INTERNAL)?;
    let added = history.turns.len() - count;
    if added > 0 {
        hub.notify();
    }
    let status = if count == 0 {
        "created"
    } else if added == 0 {
        "unchanged"
    } else {
        "updated"
    };
    Ok(Json(
        json!({"sessionId":thread,"status":status,"added":added}),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Local {
    machine_id: Option<String>,
    cwd: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Selection {
    machine_id: Option<String>,
    cwd: Option<String>,
    session_ids: Vec<String>,
}
fn machine_for(
    hub: &Hub,
    headers: &HeaderMap,
    requested: Option<String>,
    workspace: &str,
    agent: Agent,
) -> Result<String, StatusCode> {
    hub.authorize(headers)?;
    if let Some(name) = requested.filter(|s| !s.is_empty()) {
        return Ok(name);
    }
    hub.lock()?.query_row("SELECT name FROM machines WHERE project AND seen>=unixepoch()-15
        AND ?1 IN (SELECT value FROM json_each(workspaces)) AND ?2 IN (SELECT value FROM json_each(agents))
        ORDER BY first_seen,name LIMIT 1",params![workspace,agent.name()],|row|row.get(0))
        .optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::CONFLICT)
}

pub(super) async fn list(
    axum::Extension(agent): axum::Extension<Agent>,
    tenant: Tenant,
    h: HeaderMap,
    Query(q): Query<Local>,
) -> Reply {
    let workspace = q.cwd.unwrap_or_else(|| "default".into());
    let machine = machine_for(&tenant.0, &h, q.machine_id, &workspace, agent)?;
    let Json(data) = inspect(
        Tenant(tenant.0.clone()),
        h,
        Path(machine.clone()),
        Json(project::View::LocalHistory {
            agent,
            workspace: workspace.clone(),
            ids: None,
        }),
    )
    .await?;
    if !data.success {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut rows: Vec<Value> = serde_json::from_str(&data.output).map_err(|_| INTERNAL)?;
    let db = tenant.0.lock()?;
    for row in &mut rows {
        let id = row["id"]
            .as_str()
            .filter(|id| history::local_id(agent, id))
            .ok_or(INTERNAL)?;
        if let Some(thread)=db.query_row("SELECT id FROM sessions WHERE machine=?1 AND workspace=?2 AND agent=?4 AND id=thread AND
            (native=?3 OR (?4='codex' AND id IN (SELECT thread FROM codex_continuations WHERE machine=?1 AND native=?3)) OR (?4='claude' AND id IN (SELECT thread FROM claude_previous WHERE machine=?1 AND native=?3)))",params![machine,workspace,id,agent.name()],|r|r.get::<_,String>(0)).optional().map_err(|_|INTERNAL)?{
            row["hapiSessionId"]=json!(thread);
        }
    }
    Ok(Json(
        json!({"machineId":machine,"success":true,"sessions":rows}),
    ))
}
pub(super) async fn selected(
    axum::Extension(agent): axum::Extension<Agent>,
    tenant: Tenant,
    h: HeaderMap,
    Json(q): Json<Selection>,
) -> Reply {
    let workspace = q.cwd.unwrap_or_else(|| "default".into());
    let machine = machine_for(&tenant.0, &h, q.machine_id, &workspace, agent)?;
    let mut ids = q.session_ids;
    let mut seen = std::collections::HashSet::new();
    if ids.len() > 8 {
        return Err(StatusCode::BAD_REQUEST);
    }
    ids.retain(|id| seen.insert(id.clone()));
    let Json(data) = inspect(
        tenant,
        h,
        Path(machine.clone()),
        Json(project::View::LocalHistory {
            agent,
            workspace,
            ids: Some(ids.clone()),
        }),
    )
    .await?;
    if !data.success {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let results: Vec<Value> = serde_json::from_str(&data.output).map_err(|_| INTERNAL)?;
    let mut response = json!({"machineId":machine,"success":results.iter().all(|r|r.get("error").is_none()),"results":results});
    if agent == Agent::Codex {
        let synced: Vec<_> = results
            .iter()
            .filter_map(|r| r["hapiSessionId"].as_str())
            .collect();
        response["sessionIds"] = json!(ids);
        response["hapiSessionIds"] = json!(synced);
        response["syncedCount"] = json!(synced.len());
    }
    Ok(Json(response))
}
