use super::*;
use axum::response::{Html, Redirect};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::hub) struct Binding {
    callback_origin: String,
    state: String,
    code_challenge: String,
    name: Option<String>,
}

fn valid(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

impl Binding {
    fn check(&self, s: &Service) -> Result<(), StatusCode> {
        if self.callback_origin != s.origin
            || !valid(&self.state)
            || !valid(&self.code_challenge)
            || self.name.as_ref().is_some_and(|n| n.chars().count() > 64)
        {
            return Err(BAD);
        }
        Ok(())
    }

    fn bind(self, s: &Service, Json(options): Json<Value>, operation: &str) -> Reply {
        let id = options["transaction"].as_str().ok_or(INTERNAL)?;
        let public = &options["options"]["publicKey"];
        let challenge = public["challenge"].as_str().ok_or(INTERNAL)?;
        let mut pending = s.pending.lock().map_err(|_| INTERNAL)?;
        let (time, op) = pending.remove(id).ok_or(DENIED)?;
        let request = json!({"hub":s.origin,"operation":operation,"options":public}).to_string();
        if request.len() > 32768 {
            return Err(BAD);
        }
        pending.insert(
            challenge.to_owned(),
            (time, Ceremony::Browser(self, Box::new(op))),
        );
        let hash =
            percent_encoding::utf8_percent_encode(&request, percent_encoding::NON_ALPHANUMERIC);
        Ok(Json(
            json!({"url":format!("{}/passkey/prompt#{hash}",s.origin)}),
        ))
    }
}

pub(in crate::hub) async fn login(
    registry: State<Registry>,
    Extension(s): Extension<Arc<Service>>,
    h: HeaderMap,
    Json(binding): Json<Binding>,
) -> Reply {
    binding.check(&s)?;
    let options = start(registry, Extension(s.clone()), h, Default::default()).await?;
    binding.bind(&s, options, "login")
}

pub(in crate::hub) async fn enroll(
    tenant: Tenant,
    registry: State<Registry>,
    Extension(s): Extension<Arc<Service>>,
    h: HeaderMap,
    Json(binding): Json<Binding>,
) -> Reply {
    binding.check(&s)?;
    let options = super::enroll(
        tenant,
        registry,
        Extension(s.clone()),
        h,
        Json(json!({"name":binding.name})),
    )
    .await?;
    binding.bind(&s, options, "register")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::hub) struct Completion {
    challenge: String,
    response: Option<String>,
    error: Option<String>,
}

fn authorize(
    registry: &Registry,
    s: &Service,
    op: Ceremony,
    response: Value,
    pkce: &str,
) -> Result<String, StatusCode> {
    let (ns, credential, registration_name) = match op {
        Ceremony::Login(state) => {
            let (ns, id) = authenticate(registry, s, state, response)?;
            (ns, id, None)
        }
        Ceremony::Enroll { ns, name, state } => {
            let pass = verify_registration(s, state, response)?;
            (
                ns,
                serde_json::to_string(&pass).map_err(|_| INTERNAL)?,
                Some(name),
            )
        }
        _ => return Err(DENIED),
    };
    let db = owner(registry)?.lock()?;
    db.execute("DELETE FROM browser_codes WHERE expires<=unixepoch()", [])
        .map_err(|_| INTERNAL)?;
    let code = random_token()?;
    if db.execute("INSERT INTO browser_codes SELECT ?1,?2,?3,?4,?5,unixepoch()+60 WHERE (SELECT count(*) FROM browser_codes)<256",params![digest(&code)?,pkce,ns,credential,registration_name]).map_err(|_|INTERNAL)?!=1{return Err(StatusCode::TOO_MANY_REQUESTS)}
    Ok(code)
}

pub(in crate::hub) async fn complete(
    State(registry): State<Registry>,
    Extension(s): Extension<Arc<Service>>,
    h: HeaderMap,
    axum::Form(body): axum::Form<Completion>,
) -> Result<Redirect, StatusCode> {
    let Ceremony::Browser(binding, op) = s.take(&h, &body.challenge)? else {
        return Err(DENIED);
    };
    let result = if body.error.as_deref() == Some("cancelled") {
        "error=cancelled".to_owned()
    } else {
        let response = body.response.as_deref().ok_or(BAD)?;
        match authorize(
            &registry,
            &s,
            *op,
            serde_json::from_str(response).map_err(|_| BAD)?,
            &binding.code_challenge,
        ) {
            Ok(code) => format!("code={code}"),
            Err(_) => "error=verification_failed".to_owned(),
        }
    };
    Ok(Redirect::to(&format!(
        "{}/passkey/callback#state={}&{result}",
        s.origin, binding.state
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::hub) struct Exchange {
    code: String,
    verifier: String,
}

pub(in crate::hub) async fn exchange(
    State(registry): State<Registry>,
    Extension(s): Extension<Arc<Service>>,
    h: HeaderMap,
    Json(data): Json<Exchange>,
) -> Reply {
    s.check(&h)?;
    if !valid(&data.verifier) || !valid(&data.code) {
        return Err(BAD);
    }
    let pkce = B64.encode(ring::digest::digest(
        &ring::digest::SHA256,
        data.verifier.as_bytes(),
    ));
    let db = owner(&registry)?.lock()?;
    let (ns, credential, name): (String, String, Option<String>) = db
        .query_row(
            "DELETE FROM browser_codes WHERE digest=?1 AND pkce=?2 AND expires>unixepoch()
         RETURNING namespace,credential,registration_name",
            params![digest(&data.code)?, pkce],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?
        .ok_or(DENIED)?;
    if let Some(name) = name {
        let hub = registry
            .values()
            .find(|hub| hub.namespace == ns)
            .ok_or(DENIED)?;
        register(
            &db,
            &s,
            hub,
            name,
            serde_json::from_str(&credential).map_err(|_| INTERNAL)?,
        )?;
        return Ok(Json(json!({"operation":"register"})));
    }
    let id = credential;
    let hub = active_key(&registry, &db, &s, &ns, &id)?;
    let mut body = new_session(&db, hub, &s, &id)?;
    body["operation"] = json!("login");
    Ok(Json(body))
}

pub(in crate::hub) async fn page() -> impl axum::response::IntoResponse {
    (
        [(
            "content-security-policy",
            "default-src 'none'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        )],
        Html(
            r#"<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="referrer" content="same-origin"><title>FunFleet</title><p>正在验证通行密钥…</p><script src="/passkey.js"></script><script src="/passkey-popup.js"></script></html>"#,
        ),
    )
}
