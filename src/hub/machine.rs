use super::*;

fn name<'a>(hub: &'a Hub, h: &HeaderMap) -> Result<&'a str, StatusCode> {
    hub.runners
        .get(credential(h)?)
        .map(String::as_str)
        .ok_or(StatusCode::UNAUTHORIZED)
}

pub(super) async fn status(Tenant(hub): Tenant, h: HeaderMap) -> Reply {
    let machine = name(&hub, &h)?;
    let db = hub.lock()?;
    let status=query(&db,"SELECT json_object('online',seen>=unixepoch()-15,'lastSeen',seen,
        'agents',json(agents),'workspaces',json(workspaces),'project',project) FROM machines WHERE name=?1",[machine])?
        .pop().unwrap_or_else(||json!({"online":0}));
    let tasks=query(&db,"SELECT json_object('id',id,'thread',thread,'state',state,'agent',agent,'workspace',workspace,'started',started)
        FROM sessions WHERE machine=?1 AND state IN ('queued','running') ORDER BY rowid",[machine])?;
    Ok(Json(
        json!({"machine":machine,"status":status,"tasks":tasks}),
    ))
}

pub(super) async fn stop(Tenant(hub): Tenant, h: HeaderMap, Path(thread): Path<String>) -> Reply {
    let machine = name(&hub, &h)?;
    let db = hub.lock()?;
    if db.execute("UPDATE sessions SET state='cancelled' WHERE machine=?1 AND thread=?2 AND state IN ('running','queued')",params![machine,thread]).map_err(|_|INTERNAL)?==0{return Err(StatusCode::NOT_FOUND);}
    hub.notify();
    Ok(Json(json!({"thread":thread,"state":"cancelled"})))
}

pub(super) async fn list(Tenant(hub): Tenant, h: HeaderMap) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let machines=query(&db,"SELECT json_object('id',m.name,'namespace',?1,'seq',m.seen,'active',json('true'),
      'createdAt',m.first_seen*1000,'updatedAt',m.seen*1000,'activeAt',m.seen*1000,
      'metadata',json_patch(json_object('host',m.name,'platform',coalesce(m.platform,'unknown'),
        'happyCliVersion',coalesce(m.version,'unknown'),'workspaceRoots',json(m.workspaces)),
        json_object('displayName',n.label)),
      'metadataVersion',coalesce(n.version,0),'runnerState',NULL,'runnerStateVersion',0)
      FROM machines m LEFT JOIN machine_labels n ON m.name=n.machine WHERE m.seen>=unixepoch()-15 ORDER BY m.name",
      [&hub.namespace])?;
    Ok(Json(json!({"machines":machines})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Label {
    display_name: String,
}

pub(super) async fn rename(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Label>,
) -> Reply {
    hub.authorize(&h)?;
    let label = body.display_name.trim();
    if label.chars().count() > 64 || label.chars().any(char::is_control) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    if db
        .execute(
            "INSERT INTO machine_labels SELECT name,nullif(?2,''),1 FROM machines WHERE name=?1
      ON CONFLICT(machine) DO UPDATE SET label=excluded.label,version=version+1",
            params![id, label],
        )
        .map_err(|_| INTERNAL)?
        == 0
    {
        return Err(StatusCode::NOT_FOUND);
    }
    hub.notify();
    Ok(Json(json!({"ok":true})))
}

pub(super) async fn availability(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let installed = query(
        &db,
        "SELECT agents FROM machines WHERE name=?1 AND seen>=unixepoch()-15",
        [id],
    )?
    .pop()
    .ok_or(StatusCode::NOT_FOUND)?;
    let installed = installed.as_array().ok_or(INTERNAL)?;
    let agents = [
        Agent::Claude,
        Agent::Codex,
        Agent::Pi,
        Agent::Cursor,
        Agent::Grok,
        Agent::Copilot,
        Agent::Kimi,
        Agent::Opencode,
        Agent::Dsh,
        Agent::Antigravity,
    ]
    .map(|agent| {
        let name = if agent == Agent::Antigravity {
            "agy"
        } else {
            agent.name()
        };
        if installed.iter().any(|value| value == agent.name()) {
            json!({"agent":name,"available":true})
        } else {
            json!({"agent":name,"available":false,"reason":"not_found"})
        }
    });
    Ok(Json(json!({"agents":agents})))
}

pub(super) async fn codex_models(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    uri: axum::http::Uri,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let machine = if uri.path().starts_with("/api/sessions/") {
        let (machine,valid):(String,bool)=db.query_row("SELECT machine,agent='codex' AND EXISTS(SELECT 1 FROM sessions WHERE thread=?1 AND state IN ('queued','running'))
          FROM sessions WHERE id=?1 AND thread=id AND archived=0",[id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::NOT_FOUND)?;
        if !valid {
            return Ok((
                StatusCode::BAD_REQUEST,
                Json(json!({"success":false,"error":"An active Codex session is required"})),
            ));
        }
        machine
    } else {
        id
    };
    let models=query(&db,"SELECT coalesce(catalog,(SELECT json_group_array(json_object('id',value,'displayName',value,'isDefault',json('false'))) FROM json_each(codex_models)))
      FROM machines WHERE name=?1 AND seen>=unixepoch()-15 AND codex_models IS NOT NULL AND EXISTS(SELECT 1 FROM json_each(agents) WHERE value='codex')",[machine])?.pop();
    match models {
        Some(entries) if entries.as_array().is_some_and(|v| !v.is_empty()) => Ok((
            StatusCode::OK,
            Json(json!({"success":true,"models":entries})),
        )),
        _ => Ok((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(
                json!({"success":false,"error":"Codex model catalog unavailable","code":"rpc_target_missing"}),
            ),
        )),
    }
}
