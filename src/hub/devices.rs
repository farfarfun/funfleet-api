use super::*;
use axum::Extension;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS devices(
        device TEXT NOT NULL,platform TEXT NOT NULL,token TEXT NOT NULL,push_key TEXT,
        preferences TEXT NOT NULL,PRIMARY KEY(device,platform));",
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Registration {
    token: String,
    device_id: String,
    platform: String,
    push_key: Option<String>,
    preferences: Option<Value>,
}

fn valid_token(token: &str) -> bool {
    !token.trim().is_empty() && token.len() <= 4096 && !token.chars().any(char::is_control)
}

fn store(db: &Connection, body: Value) -> Result<(), StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    if body.get("preferences") == Some(&Value::Null) || body.get("pushKey") == Some(&Value::Null) {
        return Err(bad);
    }
    let req: Registration = serde_json::from_value(body).map_err(|_| bad)?;
    if !valid_token(&req.token) || !(1..=128).contains(&req.device_id.chars().count()) {
        return Err(bad);
    }
    let key = match (req.platform.as_str(), req.push_key) {
        ("wear", _) | ("phone", None) => None,
        ("phone" | "ios", Some(key)) => {
            let bytes = STANDARD
                .decode(&key)
                .or_else(|_| STANDARD_NO_PAD.decode(&key))
                .map_err(|_| bad)?;
            if bytes.len() != 32 {
                return Err(bad);
            }
            Some(STANDARD.encode(bytes))
        }
        _ => return Err(bad),
    };
    let mut flags = json!({});
    let explicit = req.preferences.is_some();
    let prefs = req.preferences.unwrap_or_else(|| json!({}));
    let prefs = prefs.as_object().ok_or(bad)?;
    for name in ["ready", "permissionRequest", "inputRequest", "modelError"] {
        flags[name] = json!(match prefs.get(name) {
            Some(v) => v.as_bool().ok_or(bad)?,
            None => true,
        });
    }
    db.execute(
        "INSERT INTO devices VALUES(?1,?2,?3,?4,?5)
        ON CONFLICT(device,platform) DO UPDATE SET token=excluded.token,push_key=excluded.push_key,
        preferences=CASE WHEN ?6 THEN excluded.preferences ELSE devices.preferences END",
        params![
            req.device_id,
            req.platform,
            req.token,
            key,
            flags.to_string(),
            explicit
        ],
    )
    .map_err(|_| INTERNAL)?;
    Ok(())
}

pub(super) async fn register(
    Tenant(hub): Tenant,
    Extension(hub_id): Extension<uuid::Uuid>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let db = hub.lock()?;
    store(&db, body)?;
    Ok(Json(json!({"ok":true,"hubId":hub_id.to_string()})))
}

pub(super) async fn unregister(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    let token = body["token"]
        .as_str()
        .filter(|s| valid_token(s))
        .ok_or(StatusCode::BAD_REQUEST)?;
    hub.lock()?
        .execute("DELETE FROM devices WHERE token=?1", [token])
        .map_err(|_| INTERNAL)?;
    Ok(Json(json!({"ok":true})))
}
