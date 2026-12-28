use super::*;
use axum::extract::State;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Patch {
    peer_spawn_defaults: Defaults,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Defaults {
    agent: Option<Agent>,
    #[serde(default)]
    models: HashMap<String, String>,
}

fn settings(db: &Connection, owner: bool) -> Result<Value, StatusCode> {
    let raw: String = db
        .query_row("SELECT defaults FROM hub_settings WHERE id=1", [], |r| {
            r.get(0)
        })
        .map_err(|_| INTERNAL)?;
    let defaults: Value = serde_json::from_str(&raw).map_err(|_| INTERNAL)?;
    Ok(
        json!({"sessionSummaryContract":false,"sessionSummaryInChat":false,
        "autoBridgeTransientModelErrors":false,"translateInputByDefault":false,
        "followUpDefault":"queue","agentTitlePolicy":"allow_rename",
        "peerSpawnDefaults":defaults,"canEdit":owner}),
    )
}

pub(super) async fn get(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    h: HeaderMap,
) -> Reply {
    hub.authorize(&h)?;
    let owner = registry.values().find(|item| item.owner).ok_or(INTERNAL)?;
    let db = owner.lock()?;
    Ok(Json(settings(&db, hub.owner)?))
}

pub(super) async fn put(Tenant(hub): Tenant, h: HeaderMap, Json(patch): Json<Patch>) -> Reply {
    hub.authorize(&h)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    let patch = patch.peer_spawn_defaults;
    if patch.agent.is_none() && patch.models.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let db = hub.lock()?;
    let mut result = settings(&db, true)?;
    let defaults = &mut result["peerSpawnDefaults"];
    if let Some(agent) = patch.agent {
        defaults["agent"] = json!(agent);
    }
    for (key, model) in patch.models {
        if serde_json::from_value::<Agent>(json!(key)).is_err() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let model = model.trim();
        if model.is_empty() {
            defaults["models"]
                .as_object_mut()
                .ok_or(INTERNAL)?
                .remove(&key);
        } else if valid_model(model) {
            defaults["models"][key] = json!(model);
        } else {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    db.execute(
        "UPDATE hub_settings SET defaults=?1 WHERE id=1",
        [defaults.to_string()],
    )
    .map_err(|_| INTERNAL)?;
    Ok(Json(result))
}
