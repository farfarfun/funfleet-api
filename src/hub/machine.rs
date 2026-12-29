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

pub(super) async fn restart(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let state: Option<(bool,Option<String>,bool)>=db.query_row(
        "SELECT seen>=unixepoch()-15,supervised_instance,EXISTS(SELECT 1 FROM sessions WHERE machine=?1 AND state='running')
         FROM machines WHERE name=?1",[&id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(|_|INTERNAL)?;
    let (status, code, error) = match state {
        None => (
            StatusCode::NOT_FOUND,
            "machine_not_found",
            "Machine not found",
        ),
        Some((false, ..)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "machine_offline",
            "Machine is offline",
        ),
        Some((_, None, _)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "restart_unsupported",
            "Restart requires a supervised single-slot foreground runner",
        ),
        Some((_, _, true)) => (
            StatusCode::CONFLICT,
            "restart_failed",
            "Runner has an active task",
        ),
        Some((true, Some(instance), false)) => {
            db.execute(
                "INSERT OR REPLACE INTO runner_restarts VALUES(?1,?2,unixepoch()+15)",
                params![id, instance],
            )
            .map_err(|_| INTERNAL)?;
            return Ok((
                StatusCode::OK,
                Json(json!({"message":"Runner stop requested; supervisor must relaunch"})),
            ));
        }
    };
    Ok((status, Json(json!({"error":error,"code":code}))))
}

pub(super) async fn list(Tenant(hub): Tenant, h: HeaderMap) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    let machines=query(&db,"SELECT json_object('id',m.name,'namespace',?1,'seq',m.seen,'active',json('true'),
      'createdAt',m.first_seen*1000,'updatedAt',m.seen*1000,'activeAt',m.seen*1000,
      'metadata',json_patch(json_object('host',m.name,'platform',coalesce(m.platform,'unknown'),
        'happyCliVersion',coalesce(m.version,'unknown'),'supervisedRestart',json(iif(m.supervised_instance IS NULL,'false','true')),'workspaceRoots',json(m.workspaces)),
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
        if codex_only() && agent != Agent::Codex {
            json!({"agent":name,"available":false,"reason":"disabled_by_policy"})
        } else if installed.iter().any(|value| value == agent.name()) {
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Spawn {
    directory: String,
    agent: Option<String>,
    model: Option<String>,
    effort: Option<String>,
    model_reasoning_effort: Option<String>,
    #[serde(default)]
    yolo: bool,
    permission_mode: Option<String>,
    session_type: Option<String>,
    worktree_name: Option<String>,
    service_tier: Option<String>,
    collaboration_mode: Option<String>,
    starting_mode: Option<String>,
    parent_session_id: Option<String>,
}

pub(super) async fn codex_start(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let machine = control::machine(&hub, &h)?;
    let key = h
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .filter(|id| history::local_id(Agent::Codex, id))
        .ok_or(StatusCode::BAD_REQUEST)?;
    let signature = body.to_string();
    let input: Spawn = serde_json::from_value(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if input.agent.as_deref() != Some("codex") || input.parent_session_id.is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    reserve(
        &hub,
        machine.clone(),
        input,
        Value::Null,
        Some((key, &signature)),
    )
}

pub(super) async fn spawn(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(machine): Path<String>,
    axum::extract::State(registry): axum::extract::State<Registry>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    hub.authorize(&h)?;
    if ["message", "prompt", "text"]
        .iter()
        .any(|key| body.get(*key).is_some())
    {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(
                json!({"error":"Send the first message after spawn","code":"spawn_remit_not_supported"}),
            ),
        ));
    }
    let input: Spawn = serde_json::from_value(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let defaults = if input.agent.is_none() {
        let owner = registry.values().find(|item| item.owner).ok_or(INTERNAL)?;
        let db = owner.lock()?;
        settings::spawn_defaults(&db)?
    } else {
        Value::Null
    };
    match reserve(&hub, machine, input, defaults, None) {
        Ok(result) => Ok((StatusCode::OK, result)),
        Err(StatusCode::CONFLICT) => Ok((
            StatusCode::OK,
            Json(
                json!({"type":"error","message":"Runner does not support the requested session options","code":"runner_upgrade_required"}),
            ),
        )),
        Err(status) => Err(status),
    }
}

fn reserve(
    hub: &Hub,
    machine: String,
    input: Spawn,
    defaults: Value,
    retry: Option<(&str, &str)>,
) -> Reply {
    let bad = StatusCode::BAD_REQUEST;
    let agent: Agent = match input
        .agent
        .as_deref()
        .or_else(|| defaults["agent"].as_str())
        .unwrap_or("claude")
    {
        "agy" => Agent::Antigravity,
        value => serde_json::from_value(json!(value)).map_err(|_| bad)?,
    };
    let mode = input
        .permission_mode
        .as_deref()
        .or_else(|| defaults["permissionMode"].as_str())
        .unwrap_or("default");
    let launch_plan = mode == "plan";
    if input.yolo
        || input.directory.trim().is_empty()
        || input
            .starting_mode
            .as_deref()
            .is_some_and(|s| s != "remote")
        || !matches!(mode, "default" | "plan")
        || input.model_reasoning_effort.is_some()
            && (agent != Agent::Codex || input.effort.is_some())
        || input
            .service_tier
            .as_deref()
            .is_some_and(|s| agent != Agent::Codex || !matches!(s, "fast" | "standard"))
        || input
            .collaboration_mode
            .as_deref()
            .is_some_and(|s| agent != Agent::Codex || !matches!(s, "plan" | "default"))
        || input.parent_session_id.as_deref() == Some("")
    {
        return Err(bad);
    }
    let worktree = match input.session_type.as_deref().unwrap_or("simple") {
        "simple" if input.worktree_name.is_none() => None,
        "worktree" => Some(input.worktree_name.unwrap_or_else(|| "session".into())),
        _ => return Err(bad),
    };
    let id = uuid::Uuid::new_v4().to_string();
    let plan = input.collaboration_mode.as_deref() == Some("plan");
    let mut request: Create = serde_json::from_value(json!({
        "machine":machine,"agent":agent,"id":id,"workspace":input.directory,"prompt":"",
        "worktreeName":worktree,"planMode":plan,"fast":input.service_tier.as_deref()==Some("fast"),
        "model":input.model.as_deref().or_else(||defaults["models"][agent.name()].as_str()),"effort":input.model_reasoning_effort.or(input.effort)
    }))
    .map_err(|_| bad)?;
    request.waiting = true;
    request.launch_plan = launch_plan;
    let mut guard = hub.lock()?;
    let tx = guard.transaction().map_err(|_| INTERNAL)?;
    if let Some((key, signature)) = retry
        && let Some((thread, same)) = tx.query_row(
            "SELECT c.thread,c.options=?3 AND s.archived=0 FROM codex_starts c JOIN sessions s ON s.id=c.thread WHERE c.machine=?1 AND c.request=?2",
            params![machine,key,signature], |r|Ok((r.get::<_,String>(0)?,r.get::<_,bool>(1)?))
        ).optional().map_err(|_|INTERNAL)? {
        if !same { return Err(StatusCode::CONFLICT); }
        return Ok(Json(json!({"type":"success","sessionId":thread})));
    }
    let (online,allowed,available):(bool,bool,bool)=tx.query_row(
        "SELECT seen>=unixepoch()-15,?2 IN (SELECT value FROM json_each(workspaces)),?3 IN (SELECT value FROM json_each(agents))
         FROM machines WHERE name=?1",params![machine,input.directory,agent.name()],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))
    ).optional().map_err(|_|INTERNAL)?.ok_or(StatusCode::NOT_FOUND)?;
    if !online {
        return Ok(Json(json!({"type":"error","message":"Machine is offline"})));
    }
    if !allowed {
        return Ok(Json(
            json!({"type":"error","message":"Directory outside registered workspaces","code":"outside_workspace_roots"}),
        ));
    }
    if !available {
        let name = if agent == Agent::Antigravity {
            "agy"
        } else {
            agent.name()
        };
        return Ok(Json(
            json!({"type":"error","message":"Agent unavailable","code":"agent_unavailable","agent":name}),
        ));
    }
    if input.service_tier.is_some()
        && !tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM machines WHERE name=?1 AND codex_tiers)",
                [&machine],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| INTERNAL)?
    {
        return Err(StatusCode::CONFLICT);
    }
    // Validate against the same live machine and options as a normal task.
    // The empty root never enters the dispatch queue outside this transaction.
    let _ = enqueue(hub, &tx, request)?;
    if let Some((key, signature)) = retry {
        tx.execute(
            "INSERT INTO codex_starts(machine,request,thread,options) VALUES(?1,?2,?3,?4)",
            params![machine, key, id, signature],
        )
        .map_err(|_| INTERNAL)?;
    }
    tx.execute("UPDATE sessions SET state='waiting',leader=(SELECT coalesce(leader,id) FROM sessions WHERE id=?2 AND thread=id AND archived=0 AND id!=?1) WHERE id=?1",params![id,input.parent_session_id]).map_err(|_|INTERNAL)?;
    tx.execute("INSERT INTO session_config SELECT id,model,effort FROM sessions WHERE id=?1 AND (model IS NOT NULL OR effort IS NOT NULL)",[&id]).map_err(|_|INTERNAL)?;
    if plan {
        tx.execute("INSERT INTO codex_plans VALUES(?1)", [&id])
            .map_err(|_| INTERNAL)?;
    }
    if let Some(tier) = input.service_tier {
        tx.execute("INSERT INTO codex_tiers VALUES(?1,?2)", params![id, tier])
            .map_err(|_| INTERNAL)?;
    }
    tx.commit().map_err(|_| INTERNAL)?;
    Ok(Json(json!({"type":"success","sessionId":id})))
}

#[derive(Deserialize)]
pub(super) struct ModelQuery {
    refresh: Option<bool>,
    cwd: Option<String>,
}

pub(super) async fn agent_models(
    Query(query): Query<ModelQuery>,
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    uri: axum::http::Uri,
) -> Reply {
    hub.authorize(&h)?;
    let variants = uri.path().ends_with("/opencode-model-variants");
    let field = if variants {
        "variants"
    } else {
        "availableModels"
    };
    let kind = match uri.path().rsplit('/').next() {
        Some("claude-models") => "claude",
        Some("pi-models") => "pi",
        Some("copilot-models") => "copilot",
        Some("grok-models") => "grok",
        Some("agy-models") => "antigravity",
        Some("dsh-models") => "dsh",
        Some("kimi-models") => "kimi",
        Some("opencode-models" | "opencode-model-variants") => "opencode",
        _ => return Err(StatusCode::NOT_FOUND),
    };
    let (name, workspace) = {
        let db = hub.lock()?;
        let (name, cwd) = if uri.path().starts_with("/api/sessions/") {
            let (machine, agent, workspace, tree): (String, String, String, bool) = db
                .query_row(
                    "SELECT machine,agent,workspace,worktree IS NOT NULL FROM sessions WHERE id=?1 AND thread=id AND archived=0",
                    [&id], |r| Ok((r.get(0)?, r.get(1)?,r.get(2)?,r.get(3)?)),
                ).optional().map_err(|_| INTERNAL)?.ok_or(StatusCode::NOT_FOUND)?;
            if agent != kind || (matches!(kind, "opencode" | "grok" | "copilot") && tree) {
                return Err(StatusCode::BAD_REQUEST);
            }
            (machine, Some(workspace))
        } else {
            (id, query.cwd)
        };
        if !db.query_row("SELECT EXISTS(SELECT 1 FROM machines,json_each(agents) WHERE name=?1 AND value=?2 AND project AND
            CASE ?2 WHEN 'antigravity' THEN agy_models WHEN 'copilot' THEN copilot_models WHEN 'grok' THEN grok_models WHEN 'dsh' THEN dsh_models WHEN 'kimi' THEN kimi_models WHEN 'pi' THEN pi_models WHEN 'opencode' THEN opencode_models ELSE claude_models END
            AND seen>=unixepoch()-15)",params![name,kind],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)? {
            return Err(StatusCode::CONFLICT);
        }
        if matches!(kind,"grok"|"kimi"|"opencode"|"copilot") && !db.query_row("SELECT EXISTS(SELECT 1 FROM machines,json_each(workspaces) WHERE name=?1 AND value=?2)",params![name,cwd],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)? {
            return Err(StatusCode::BAD_REQUEST);
        }
        (name, cwd.unwrap_or_default())
    };
    let cache_key = if variants {
        format!("opencode-variants:{workspace}")
    } else if matches!(kind, "opencode" | "grok" | "copilot") {
        format!("{kind}:{workspace}")
    } else {
        kind.to_owned()
    };
    let cached: Option<String> = hub
        .lock()?
        .query_row(
            "SELECT models FROM agent_catalog WHERE machine=?1 AND agent=?2 AND fetched>unixepoch()-60",
            params![name,cache_key],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| INTERNAL)?;
    if let Some(data) = cached
        && !(kind == "antigravity" && query.refresh == Some(true))
    {
        return Ok(Json(
            json!({"success":true,(field):serde_json::from_str::<Value>(&data).map_err(|_|INTERNAL)?}),
        ));
    }
    let Json(data) = request_inspection(
        &hub,
        name.clone(),
        match kind {
            "copilot" => project::View::CopilotModels { workspace },
            "grok" => project::View::GrokModels { workspace },
            "antigravity" => project::View::AgyModels,
            "dsh" => project::View::DshModels,
            "kimi" => project::View::KimiModels,
            "opencode" => project::View::OpencodeModels {
                workspace,
                variants,
            },
            "claude" => project::View::ClaudeModels,
            _ => project::View::PiModels,
        },
    )
    .await?;
    if !data.success {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let models = if variants {
        project::filter_variants(
            &serde_json::from_str(&data.output).map_err(|_| StatusCode::BAD_GATEWAY)?,
        )
    } else {
        let models: Vec<Value> = if kind == "opencode" {
            project::opencode_ids(&data.output)
                .into_iter()
                .map(|id| json!({"modelId":id}))
                .collect()
        } else {
            let models: Vec<Value> =
                serde_json::from_str(&data.output).map_err(|_| StatusCode::BAD_GATEWAY)?;
            if kind == "copilot" {
                project::model_aliases(Agent::Copilot, &models)
            } else if kind == "antigravity" {
                project::model_aliases(Agent::Antigravity, &models)
            } else if kind == "dsh" {
                project::model_aliases(Agent::Dsh, &models)
            } else if matches!(kind, "kimi" | "grok") {
                project::model_aliases(
                    if kind == "kimi" {
                        Agent::Kimi
                    } else {
                        Agent::Grok
                    },
                    &models,
                )
            } else if kind == "claude" {
                runner::claude_catalog(&models)
            } else {
                let mut models = pi::catalog(&models);
                for model in &mut models {
                    model["supportedReasoningEfforts"] = json!(pi::levels(model));
                }
                models
            }
        };
        json!(models)
    };
    if variants || models.as_array().is_some_and(|m| !m.is_empty()) {
        hub.lock()?
            .execute(
                "INSERT OR REPLACE INTO agent_catalog VALUES(?1,?2,?3,unixepoch())",
                params![name, cache_key, models.to_string()],
            )
            .map_err(|_| INTERNAL)?;
    }
    Ok(Json(json!({"success":true,(field):models})))
}
