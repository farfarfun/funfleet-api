use super::*;
use axum::{Extension, extract::State};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use std::time::Instant;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, Url, Uuid, Webauthn, WebauthnBuilder,
};

pub(super) mod browser;

enum Ceremony {
    Browser(browser::Binding, Box<Ceremony>),
    Enroll {
        ns: String,
        name: String,
        state: PasskeyRegistration,
    },
    Login(PasskeyAuthentication),
}
pub(super) struct Service {
    web: Webauthn,
    origin: String,
    rp: String,
    pending: Mutex<HashMap<String, (Instant, Ceremony)>>,
}

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::UNAUTHORIZED;

pub(super) fn init(db: &Connection, raw: &str) -> Result<Arc<Service>, Error> {
    let url = Url::parse(raw)?;
    let rp = url.domain().ok_or("passkeys require an HTTPS domain")?;
    if url.scheme() != "https" || url.origin().ascii_serialization() != raw {
        return Err("FUNFLEET_PASSKEY_ORIGIN requires an exact HTTPS origin".into());
    }
    let web = WebauthnBuilder::new(rp, &url)?
        .rp_name("FunFleet")
        .build()?;
    db.execute_batch("CREATE TEMP TABLE browser_codes(digest BLOB PRIMARY KEY,pkce TEXT NOT NULL,namespace TEXT NOT NULL,credential TEXT NOT NULL,registration_name TEXT,expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS passkeys(
      id TEXT PRIMARY KEY,namespace TEXT NOT NULL,rp TEXT NOT NULL,fingerprint TEXT NOT NULL,
      name TEXT NOT NULL,credential TEXT NOT NULL,created INTEGER DEFAULT(unixepoch()*1000),used INTEGER);
      CREATE TABLE IF NOT EXISTS passkey_sessions(digest BLOB PRIMARY KEY, credential TEXT NOT NULL REFERENCES passkeys(id) ON DELETE CASCADE,
          origin TEXT NOT NULL, expires INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS passkey_session_expiry ON passkey_sessions(expires);")?;
    Ok(Arc::new(Service {
        web,
        origin: raw.to_owned(),
        rp: rp.to_owned(),
        pending: Mutex::new(HashMap::new()),
    }))
}

pub(super) fn fingerprint(hub: &Hub) -> String {
    B64.encode(ring::digest::digest(
        &ring::digest::SHA256,
        hub.token.as_bytes(),
    ))
}

fn owner(registry: &Registry) -> Result<&Arc<Hub>, StatusCode> {
    registry.values().find(|h| h.owner).ok_or(INTERNAL)
}

fn check_origin(h: &HeaderMap, expected: &str) -> Result<(), StatusCode> {
    let mut values = h.get_all("origin").into_iter();
    if values.next().and_then(|value| value.to_str().ok()) == Some(expected)
        && values.next().is_none()
    {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

impl Service {
    fn check(&self, h: &HeaderMap) -> Result<(), StatusCode> {
        check_origin(h, &self.origin)
    }

    fn remember(&self, op: Ceremony, options: impl Serialize) -> Reply {
        let mut pending = self.pending.lock().map_err(|_| INTERNAL)?;
        pending.retain(|_, (start, _)| start.elapsed().as_secs() < 300);
        if pending.len() >= 128 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let id = Uuid::new_v4().to_string();
        pending.insert(id.clone(), (Instant::now(), op));
        Ok(Json(json!({"transaction":id,"options":options})))
    }

    fn take(&self, h: &HeaderMap, id: &str) -> Result<Ceremony, StatusCode> {
        self.check(h)?;
        self.pending
            .lock()
            .map_err(|_| INTERNAL)?
            .remove(id)
            .filter(|(start, _)| start.elapsed().as_secs() < 300)
            .map(|(_, op)| op)
            .ok_or(DENIED)
    }
}

pub(super) async fn enroll(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    Extension(s): Extension<Arc<Service>>,
    h: HeaderMap,
    Json(data): Json<Value>,
) -> Reply {
    hub.authorize(&h)?;
    s.check(&h)?;
    let name = data["name"].as_str().unwrap_or("Passkey").trim();
    if name.is_empty() || name.len() > 128 {
        return Err(BAD);
    }
    let db = owner(&registry)?.lock()?;
    let mut stmt = db
        .prepare("SELECT id FROM passkeys WHERE namespace=?1 AND rp=?2")
        .map_err(|_| INTERNAL)?;
    let ids = stmt
        .query_map(params![hub.namespace, s.rp], |r| r.get::<_, String>(0))
        .map_err(|_| INTERNAL)?
        .map(|id| B64.decode(id.map_err(|_| INTERNAL)?).map_err(|_| INTERNAL))
        .collect::<Result<Vec<_>, _>>()?;
    if ids.len() >= 20 {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let user = Uuid::parse_str(&hub.read_scope).map_err(|_| INTERNAL)?;
    let (options, state) = s
        .web
        .start_passkey_registration(user, &hub.namespace, "FunFleet", Some(ids))
        .map_err(|_| INTERNAL)?;
    s.remember(
        Ceremony::Enroll {
            ns: hub.namespace.clone(),
            name: name.to_owned(),
            state,
        },
        options,
    )
}

#[derive(Deserialize)]
pub(super) struct Finish {
    transaction: String,
    response: Value,
}

pub(super) async fn save(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    Extension(s): Extension<Arc<Service>>,
    h: HeaderMap,
    Json(data): Json<Finish>,
) -> Reply {
    hub.authorize(&h)?;
    let Ceremony::Enroll { ns, name, state } = s.take(&h, &data.transaction)? else {
        return Err(DENIED);
    };
    if ns != hub.namespace {
        return Err(DENIED);
    }
    let pass = verify_registration(&s, state, data.response)?;
    let db = owner(&registry)?.lock()?;
    let id = register(&db, &s, &hub, name, pass)?;
    Ok(Json(json!({"ok":true,"id":id})))
}

fn verify_registration(
    s: &Service,
    state: PasskeyRegistration,
    response: Value,
) -> Result<Passkey, StatusCode> {
    s.web
        .finish_passkey_registration(&serde_json::from_value(response).map_err(|_| BAD)?, &state)
        .map_err(|_| DENIED)
}

fn register(
    db: &Connection,
    s: &Service,
    hub: &Hub,
    name: String,
    pass: Passkey,
) -> Result<String, StatusCode> {
    let ns = &hub.namespace;
    let id = B64.encode(pass.cred_id());
    if db.execute("INSERT OR IGNORE INTO passkeys(id,namespace,rp,fingerprint,name,credential) SELECT ?1,?2,?3,?4,?5,?6
      WHERE (SELECT count(*) FROM passkeys WHERE namespace=?2 AND rp=?3)<20",
      params![id,ns,s.rp,fingerprint(&hub),name,serde_json::to_string(&pass).map_err(|_|INTERNAL)?]).map_err(|_|INTERNAL)?==0{return Err(StatusCode::CONFLICT);}
    Ok(id)
}

pub(super) async fn start(
    State(registry): State<Registry>,
    Extension(s): Extension<Arc<Service>>,
    h: HeaderMap,
    _: axum::body::Bytes,
) -> Reply {
    s.check(&h)?;
    let db = owner(&registry)?.lock()?;
    let mut stmt = db
        .prepare("SELECT namespace,fingerprint,credential FROM passkeys WHERE rp=?1")
        .map_err(|_| INTERNAL)?;
    let mut rows = stmt.query([&s.rp]).map_err(|_| INTERNAL)?;
    let mut credentials = Vec::new();
    while let Some(row) = rows.next().map_err(|_| INTERNAL)? {
        let ns: String = row.get(0).map_err(|_| INTERNAL)?;
        let fp: String = row.get(1).map_err(|_| INTERNAL)?;
        if registry
            .values()
            .any(|h| h.namespace == ns && fingerprint(h) == fp)
        {
            let raw: String = row.get(2).map_err(|_| INTERNAL)?;
            credentials.push(serde_json::from_str::<Passkey>(&raw).map_err(|_| INTERNAL)?);
        }
    }
    if credentials.is_empty() {
        return Err(DENIED);
    }
    let (options, state) = s
        .web
        .start_passkey_authentication(&credentials)
        .map_err(|_| INTERNAL)?;
    s.remember(Ceremony::Login(state), options)
}

pub(super) async fn finish(
    State(registry): State<Registry>,
    Extension(s): Extension<Arc<Service>>,
    h: HeaderMap,
    Json(data): Json<Finish>,
) -> auth::LoginResult {
    let Ceremony::Login(state) = s.take(&h, &data.transaction)? else {
        return Err(DENIED);
    };
    let (ns, id) = authenticate(&registry, &s, state, data.response)?;
    let db = owner(&registry)?.lock()?;
    let hub = active_key(&registry, &db, &s, &ns, &id)?;
    Ok(axum::response::IntoResponse::into_response(Json(
        new_session(&db, hub, &s, &id)?,
    )))
}

fn authenticate(
    registry: &Registry,
    s: &Service,
    state: PasskeyAuthentication,
    response: Value,
) -> Result<(String, String), StatusCode> {
    let result = s
        .web
        .finish_passkey_authentication(&serde_json::from_value(response).map_err(|_| BAD)?, &state)
        .map_err(|_| DENIED)?;
    let id = B64.encode(result.cred_id());
    let db = owner(&registry)?.lock()?;
    let (ns, fp, raw): (String, String, String) = db
        .query_row(
            "SELECT namespace,fingerprint,credential FROM passkeys WHERE id=?1 AND rp=?2",
            params![id, s.rp],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?
        .ok_or(DENIED)?;
    let hub = registry
        .values()
        .find(|h| h.namespace == ns && fingerprint(h) == fp)
        .ok_or(DENIED)?;
    let mut pass: Passkey = serde_json::from_str(&raw).map_err(|_| INTERNAL)?;
    pass.update_credential(&result).ok_or(DENIED)?;
    db.execute(
        "UPDATE passkeys SET credential=?1,used=unixepoch()*1000 WHERE id=?2",
        params![serde_json::to_string(&pass).map_err(|_| INTERNAL)?, id],
    )
    .map_err(|_| INTERNAL)?;
    Ok((hub.namespace.clone(), id))
}

fn active_key<'a>(
    registry: &'a Registry,
    db: &Connection,
    s: &Service,
    ns: &str,
    id: &str,
) -> Result<&'a Hub, StatusCode> {
    let hub = registry
        .values()
        .find(|hub| hub.namespace == ns)
        .ok_or(DENIED)?;
    if !db.query_row("SELECT EXISTS(SELECT 1 FROM passkeys WHERE id=?1 AND namespace=?2 AND rp=?3 AND fingerprint=?4)",params![id,ns,s.rp,fingerprint(hub)],|r|r.get::<_,bool>(0)).map_err(|_|INTERNAL)? {return Err(DENIED)}
    Ok(hub)
}

fn random_token() -> Result<String, StatusCode> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| INTERNAL)?;
    Ok(B64.encode(bytes))
}

fn new_session(db: &Connection, hub: &Hub, s: &Service, id: &str) -> Result<Value, StatusCode> {
    let session = random_token()?;
    db.execute(
        "DELETE FROM passkey_sessions WHERE expires<=unixepoch()",
        [],
    )
    .map_err(|_| INTERNAL)?;
    db.execute("INSERT INTO passkey_sessions(digest,credential,origin,expires) VALUES(?1,?2,?3,unixepoch()+2592000)",params![digest(&session)?,id,s.origin]).map_err(|_|INTERNAL)?;
    auth::session_body(
        hub,
        json!({"id":1,"firstName":"Web User"}),
        Some(&session),
        None,
    )
}

fn digest(session: &str) -> Result<Vec<u8>, StatusCode> {
    if session.len() != 43 || B64.decode(session).is_err() {
        return Err(DENIED);
    }
    Ok(
        ring::digest::digest(&ring::digest::SHA256, session.as_bytes())
            .as_ref()
            .to_vec(),
    )
}

pub(super) fn refresh(registry: &Registry, h: &HeaderMap, session: &str) -> auth::LoginResult {
    let origin = env::var("FUNFLEET_PASSKEY_ORIGIN").map_err(|_| DENIED)?;
    check_origin(h, &origin)?;
    let db = owner(registry)?.lock()?;
    let (ns,fp,expires):(String,String,i64)=db.query_row("SELECT p.namespace,p.fingerprint,s.expires FROM passkey_sessions s JOIN passkeys p ON s.credential=p.id
        WHERE s.digest=?1 AND s.origin=?2 AND s.expires>unixepoch()",params![digest(session)?,origin],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(|_|INTERNAL)?.ok_or(DENIED)?;
    let hub = registry
        .values()
        .find(|h| h.namespace == ns && fingerprint(h) == fp)
        .ok_or(DENIED)?;
    auth::issue_session(
        hub,
        json!({"id":1,"firstName":"Web User"}),
        None,
        Some(expires.try_into().map_err(|_| DENIED)?),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Logout {
    passkey_session: String,
}

pub(super) async fn logout(
    State(registry): State<Registry>,
    Extension(s): Extension<Arc<Service>>,
    h: HeaderMap,
    Json(body): Json<Logout>,
) -> Reply {
    s.check(&h)?;
    owner(&registry)?
        .lock()?
        .execute(
            "DELETE FROM passkey_sessions WHERE digest=?1 AND origin=?2",
            params![digest(&body.passkey_session)?, s.origin],
        )
        .map_err(|_| INTERNAL)?;
    Ok(Json(json!({"ok":true})))
}

pub(super) async fn list(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    Extension(s): Extension<Arc<Service>>,
    h: HeaderMap,
) -> Reply {
    hub.authorize(&h)?;
    let db = owner(&registry)?.lock()?;
    let keys=query(&db,"SELECT json_object('id',id,'name',name,'rpId',rp,'createdAt',created,'lastUsedAt',used,
        'valid',json(iif(fingerprint=?1 AND rp=?2,'true','false'))) FROM passkeys WHERE namespace=?3 ORDER BY created DESC",
        params![fingerprint(&hub),s.rp,hub.namespace])?;
    Ok(Json(json!({"passkeys":keys})))
}

pub(super) async fn remove(
    Tenant(hub): Tenant,
    State(registry): State<Registry>,
    Path(id): Path<String>,
    h: HeaderMap,
) -> Reply {
    hub.authorize(&h)?;
    let db = owner(&registry)?.lock()?;
    if db
        .execute(
            "DELETE FROM passkeys WHERE id=?1 AND namespace=?2",
            params![id, hub.namespace],
        )
        .map_err(|_| INTERNAL)?
        == 0
    {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(json!({"ok":true})))
}

#[test]
fn passkeys_require_one_matching_origin() {
    let mut h = HeaderMap::new();
    let origin = "https://hub.example";
    assert!(check_origin(&h, origin).is_err());
    h.append("origin", origin.parse().unwrap());
    assert!(check_origin(&h, origin).is_ok());
    h.append("origin", "https://other.example".parse().unwrap());
    assert!(check_origin(&h, origin).is_err());
}
