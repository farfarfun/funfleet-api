use super::*;
use axum::Form;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use openidconnect::{
    AccessToken, AccessTokenHash, ClientId, IssuerUrl, Nonce, PkceCodeChallenge,
    core::{CoreIdToken, CoreIdTokenVerifier, CoreJsonWebKeySet, CoreJwsSigningAlgorithm},
};
use std::str::FromStr;

#[path = "console.rs"]
mod console;
pub(super) use console::{needs_binding, protect};

const CASDOOR: &str = "https://id.farfarfun.com";
const CALLBACK: &str = "/api/v2/auth/oidc/callback";
const LIFE: i64 = 900;

pub(super) struct Config {
    pub(super) issuer: String,
    client: String,
    secret: String,
    bootstrap: Option<String>,
}
impl Config {
    pub(super) fn load(testing: bool, registry: &HashMap<String, Arc<Hub>>) -> Result<Self, Error> {
        let issuer = env::var("FUNFLEET_OIDC_ISSUER").unwrap_or_else(|_| CASDOOR.into());
        let u = reqwest::Url::parse(&issuer)?;
        if if testing {
            u.scheme() != "http"
                || u.host_str() != Some("127.0.0.1")
                || u.origin().ascii_serialization() != issuer
        } else {
            issuer != CASDOOR
        } {
            return Err("untrusted OIDC issuer".into());
        }
        let client = env::var("FUNFLEET_OIDC_CLIENT_ID")?;
        let secret = env::var("FUNFLEET_OIDC_CLIENT_SECRET")?;
        let bootstrap = env::var("FUNFLEET_TEAM_BOOTSTRAP").ok();
        if !valid_name(&client, 256)
            || secret.len() < 16
            || secret == client
            || registry.contains_key(&secret)
            || bootstrap
                .as_ref()
                .is_some_and(|s| s.len() < 32 || s == &secret || registry.contains_key(s))
        {
            return Err("invalid client or reused team bootstrap".into());
        }
        Ok(Self {
            issuer,
            client,
            secret,
            bootstrap: bootstrap.as_deref().map(digest),
        })
    }
}
pub(super) fn routes() -> Router<Arc<Team>> {
    Router::new()
        .route("/api/v2/auth/oidc/start", post(start))
        .route(CALLBACK, get(callback))
        .route("/api/v2/auth/oidc/backchannel-logout", post(backchannel))
        .route("/api/v2/auth/logout", post(logout))
        .route("/api/v2/me", get(me))
        .route("/api/v2/devices", get(devices))
        .layer(axum::extract::DefaultBodyLimit::max(32 * 1024))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    invite: Option<String>,
    bootstrap: Option<String>,
    device: Option<String>,
}
fn set_cookie(team: &Team, mut response: Response, key: &str, value: &str, ttl: i64) -> Response {
    let secure = if team.testing { "" } else { "; Secure" };
    let text = format!(
        "{}{key}={value}; Path=/; HttpOnly; Max-Age={ttl}; SameSite=Lax{secure}",
        team.cookie_name()
    );
    response
        .headers_mut()
        .append("set-cookie", text.parse().unwrap());
    response
}
async fn start(
    State(team): State<Arc<Team>>,
    h: HeaderMap,
    Json(input): Json<Start>,
) -> Res<Response> {
    team.same_origin(&h)?;
    if let Some(hub) = &team.console {
        if input.bootstrap.is_some() != needs_binding(&team, hub)? {
            return Err(FORBIDDEN);
        }
    }
    let device = input.device.unwrap_or_else(|| "Web".into());
    if !valid_name(&device, 96) || (input.invite.is_some() && input.bootstrap.is_some()) {
        return Err(BAD);
    }
    let bootstrap = input.bootstrap.is_some();
    if bootstrap && input.bootstrap.as_deref().map(digest) != team.oidc.bootstrap {
        return Err(FORBIDDEN);
    }
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (browser, state, nonce) = (secret(), secret(), secret());
    team.system(|db| {
        db.execute("DELETE FROM oidc_flows WHERE expires<=unixepoch()", [])
            .map_err(sql)?;
        let count: i64 = db
            .query_row("SELECT count(*) FROM oidc_flows", [], |r| r.get(0))
            .map_err(sql)?;
        if count >= 256 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        db.execute(
            "INSERT INTO oidc_flows VALUES(?1,?2,?3,?4,?5,?6,?7,unixepoch()+300)",
            params![
                digest(&state),
                digest(&browser),
                verifier.secret(),
                nonce,
                input.invite.as_deref().map(digest),
                bootstrap,
                device
            ],
        )
        .map_err(sql)?;
        Ok(())
    })?;
    let mut url = reqwest::Url::parse(&format!("{}/login/oauth/authorize", team.oidc.issuer))
        .map_err(|_| INTERNAL)?;
    url.query_pairs_mut().extend_pairs([
        ("client_id", team.oidc.client.as_str()),
        ("response_type", "code"),
        ("scope", "openid profile"),
        ("redirect_uri", &format!("{}{CALLBACK}", team.origin)),
        ("state", &state),
        ("nonce", &nonce),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("prompt", "login"),
        ("max_age", "900"),
    ]);
    Ok(set_cookie(
        &team,
        Json(json!({"url":url.as_str()})).into_response(),
        "_flow",
        &browser,
        300,
    ))
}

struct Flow {
    verifier: String,
    nonce: String,
    invite: Option<String>,
    bootstrap: bool,
    device: String,
}
#[derive(Deserialize)]
struct Callback {
    state: String,
    code: Option<String>,
    error: Option<String>,
    iss: Option<String>,
}
struct Identity {
    subject: String,
    name: String,
    sid: Option<String>,
    expires: i64,
    auth_time: i64,
    access: String,
}

async fn fetch(req: reqwest::RequestBuilder) -> Res<Value> {
    let mut response = req.send().await.map_err(|_| UNAVAILABLE)?;
    if !response.status().is_success() {
        return Err(
            if response.status().is_client_error()
                && response.status() != StatusCode::TOO_MANY_REQUESTS
            {
                INVALID
            } else {
                UNAVAILABLE
            },
        );
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| UNAVAILABLE)? {
        if body.len() + chunk.len() > 256 * 1024 {
            return Err(INVALID);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| INVALID)
}
impl Team {
    async fn keys(&self, kid: &str) -> Res<Value> {
        if !valid_name(kid, 256) {
            return Err(INVALID);
        }
        for _ in 0..2 {
            let set = fetch(
                self.client
                    .get(format!("{}/.well-known/jwks", self.oidc.issuer)),
            )
            .await?;
            let mut matching = set["keys"]
                .as_array()
                .ok_or(INVALID)?
                .iter()
                .filter(|k| k["kid"] == kid);
            if let Some(key) = matching.next() {
                if matching.next().is_some()
                    || key["kty"] != "RSA"
                    || key.get("use").is_some_and(|v| v != "sig")
                    || key.get("alg").is_some_and(|v| v != "RS256")
                    || key.get("key_ops").is_some_and(|v| {
                        v.as_array()
                            .is_none_or(|ops| !ops.iter().any(|op| op == "verify"))
                    })
                {
                    return Err(INVALID);
                }
                // Give both verifiers only the key whose usage was checked.
                return Ok(json!({"keys":[key]}));
            }
        }
        Err(INVALID)
    }
    // None denotes explicit suspension of this subject. A 401 alone only
    // establishes that the particular access token is no longer valid.
    async fn user_info(&self, access: &str, subject: &str) -> Res<Option<String>> {
        let info = fetch(
            self.client
                .get(format!("{}/api/userinfo", self.oidc.issuer))
                .bearer_auth(access),
        )
        .await?;
        if info["sub"] != subject
            || info
                .get("iss")
                .is_some_and(|v| v.as_str() != Some(&self.oidc.issuer))
            || info
                .get("aud")
                .is_some_and(|v| !audience(v, &self.oidc.client))
        {
            return Err(INVALID);
        }
        if info["isForbidden"] == true || info["disabled"] == true || info["active"] == false {
            return Ok(None);
        }
        Ok(Some(
            info["name"]
                .as_str()
                .or(info["preferred_username"].as_str())
                .filter(|s| valid_name(s, 128))
                .unwrap_or("FunFleet")
                .to_owned(),
        ))
    }
    pub(super) async fn check_upstream(&self, a: &Actor, path: &str) -> Res<()> {
        let audit_read = path.starts_with("/api/v2/audit");
        let sensitive = audit_read
            || (self.console.is_some()
                && (path == "/api/v1/sessions"
                    || path.starts_with("/api/v2/writes")
                    || path.ends_with("/messages")))
            || path == "/api/v2/discussions"
            || path
                .strip_prefix("/api/v2/conversations/")
                .is_some_and(|p| !p.contains('/'))
            || path.starts_with("/api/v2/projects")
            || path.starts_with("/api/v2/members")
            || path.starts_with("/api/v2/invitations")
            || path.starts_with("/api/v2/channels")
            || path.starts_with("/api/v2/tasks")
            || path.starts_with("/api/v2/skills")
            || path.starts_with("/api/v2/agents")
            || path.starts_with("/api/v2/roles")
            || path.starts_with("/api/v2/memories")
            || path.starts_with("/api/v2/proposals")
            || path.starts_with("/api/v2/spaces")
            || path == "/api/v2/conversations"
            || path.contains("/invites")
            || path.contains("/members/")
            || path.ends_with("/members")
            || path.ends_with("/transfer")
            || path.ends_with("/export")
            || path.starts_with("/api/v2/legacy");
        let data = self.read(a, |db| {
            db.query_row(
                "SELECT token,subject,checked FROM upstream_tokens WHERE session=?1",
                [&a.session],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(sql)
        })?;
        let Some((access, subject, checked)) = data else {
            return if sensitive { Err(INVALID) } else { Ok(()) };
        };
        if !sensitive && checked + 60 > now() {
            return Ok(());
        }
        match self.user_info(&access, &subject).await {
            // A read of the audit dashboard must not trigger a new SSE refresh.
            Ok(Some(_)) if audit_read => Ok(()),
            // This cache lives in the connection's TEMP database. Revalidate
            // the device after the network round trip without notifying every
            // SSE subscriber or counting a business write for a cache update.
            Ok(Some(_)) => self.read(a, |db| {
                db.execute(
                    "UPDATE upstream_tokens SET checked=unixepoch() WHERE session=?1",
                    [&a.session],
                )
                .map_err(sql)?;
                Ok(())
            }),
            Ok(None) => {
                self.tx(a, |db| {
                    projects::revoke_grants(db, &a.user)?;
                    audit(db, a, "auth.suspended", &a.user)
                })?;
                Err(INVALID)
            }
            Err(INVALID) => {
                self.tx(a, |db| {
                    revoke_device(db, &a.user, &a.session)?;
                    audit(db, a, "auth.revoked", &a.user)
                })?;
                Err(INVALID)
            }
            Err(e) if !sensitive && e == UNAVAILABLE => Ok(()),
            Err(e) => Err(e),
        }
    }
    async fn exchange(&self, flow: &Flow, code: &str) -> Res<Identity> {
        let cfg = &self.oidc;
        let response = fetch(
            self.client
                .post(format!("{}/api/login/oauth/access_token", cfg.issuer))
                .basic_auth(&cfg.client, Some(&cfg.secret))
                .form(&[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("code_verifier", flow.verifier.as_str()),
                    ("redirect_uri", &format!("{}{CALLBACK}", self.origin)),
                ]),
        )
        .await?;
        let raw = response["id_token"].as_str().ok_or(INVALID)?;
        let header = decode_header(raw).map_err(|_| INVALID)?;
        if header.alg != Algorithm::RS256 {
            return Err(INVALID);
        }
        let set = self.keys(&header.kid.ok_or(INVALID)?).await?;
        let keys: CoreJsonWebKeySet = serde_json::from_value(set).map_err(|_| INVALID)?;
        let verifier = CoreIdTokenVerifier::new_public_client(
            ClientId::new(cfg.client.clone()),
            IssuerUrl::new(cfg.issuer.clone()).map_err(|_| INTERNAL)?,
            keys,
        )
        .set_allowed_algs([CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256]);
        let token = CoreIdToken::from_str(raw).map_err(|_| INVALID)?;
        let claims = token
            .claims(&verifier, &Nonce::new(flow.nonce.clone()))
            .map_err(|_| INVALID)?;
        let subject = claims.subject().as_str().to_owned();
        let issued = claims.issue_time().timestamp();
        // Issuance time is not proof of a fresh credential challenge.
        let auth_time = claims.auth_time().ok_or(INVALID)?.timestamp();
        if !valid_name(&subject, 512)
            || !(now() - 300..=now() + 30).contains(&issued)
            || !(now() - LIFE..=issued).contains(&auth_time)
            || claims
                .authorized_party()
                .is_some_and(|c| c.as_str() != cfg.client)
            || claims.audiences().len() != 1
        {
            return Err(INVALID);
        }
        // sid is an extension claim. Read only the exact token already verified above.
        let body = URL_SAFE_NO_PAD
            .decode(raw.split('.').nth(1).ok_or(INVALID)?)
            .map_err(|_| INVALID)?;
        let body: Value = serde_json::from_slice(&body).map_err(|_| INVALID)?;
        let sid = optional_id(&body, "sid")?.map(str::to_owned);
        let access = response["access_token"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(INVALID)?
            .to_owned();
        if response["token_type"]
            .as_str()
            .is_none_or(|s| !s.eq_ignore_ascii_case("Bearer"))
        {
            return Err(INVALID);
        }
        if let Some(expected) = claims.access_token_hash() {
            let actual = AccessTokenHash::from_token(
                &AccessToken::new(access.clone()),
                token.signing_alg().map_err(|_| INVALID)?,
                token.signing_key(&verifier).map_err(|_| INVALID)?,
            )
            .map_err(|_| INVALID)?;
            if &actual != expected {
                return Err(INVALID);
            }
        }
        let name = self.user_info(&access, &subject).await?.ok_or(INVALID)?;
        let expires = claims.expiration().timestamp().min(now() + LIFE).min(
            now()
                + response["expires_in"]
                    .as_i64()
                    .unwrap_or(LIFE)
                    .clamp(0, LIFE),
        );
        if expires <= now() {
            return Err(INVALID);
        }
        Ok(Identity {
            subject,
            name,
            sid,
            expires,
            auth_time,
            access,
        })
    }
}

fn enroll(db: &Connection, team: &Team, identity: &Identity, flow: &Flow, token: &str) -> Res<()> {
    let issuer = &team.oidc.issuer;
    // Only the independent binding proof may attach an external identity to
    // the pre-existing account. The unique indexes arbitrate racing callbacks.
    if let Some(hub) = &team.console
        && flow.bootstrap
    {
        if identity.auth_time < now() - 300 {
            return Err(FORBIDDEN);
        }
        db.execute(
            "INSERT INTO oidc_subjects(issuer,subject,user) VALUES(?1,?2,?3)",
            params![issuer, identity.subject, hub.account.id],
        )
        .map_err(sql)?;
    }
    let known: Option<String> = db
        .query_row(
            "SELECT user FROM oidc_subjects WHERE issuer=?1 AND subject=?2",
            params![issuer, identity.subject],
            |r| r.get(0),
        )
        .optional()
        .map_err(sql)?;
    let user = known.clone().unwrap_or_else(id);
    if known.is_none() {
        if !flow.bootstrap && flow.invite.is_none() {
            return Err(FORBIDDEN);
        }
        db.execute(
            "INSERT INTO users(id,name) VALUES(?1,?2)",
            params![user, identity.name],
        )
        .map_err(sql)?;
        db.execute(
            "INSERT INTO oidc_subjects VALUES(?1,?2,?3)",
            params![issuer, identity.subject, user],
        )
        .map_err(sql)?;
    } else if db
        .execute(
            "UPDATE users SET name=?2 WHERE id=?1 AND enabled",
            params![user, identity.name],
        )
        .map_err(sql)?
        != 1
    {
        return Err(FORBIDDEN);
    }
    if flow.bootstrap && team.console.is_none() {
        if identity.auth_time < now() - 300
            || db
                .execute(
                    "INSERT INTO space_members SELECT 'default',?1,'owner'
            WHERE NOT EXISTS(SELECT 1 FROM space_members WHERE space='default' AND role='owner')",
                    [&user],
                )
                .map_err(sql)?
                != 1
        {
            return Err(FORBIDDEN);
        }
    }
    if let Some(key) = &flow.invite {
        if !im::claim_invite(db, &user, key)? {
            projects::accept(db, &user, key)?;
        }
    }
    let seed:String=db.query_row("SELECT space FROM space_members WHERE user=?1 ORDER BY space='default' DESC,space LIMIT 1",[&user],|r|r.get(0))
        .optional().map_err(sql)?.ok_or(FORBIDDEN)?;
    let a = current(db, &seed, &user)?;
    db.execute(
        "INSERT INTO login_sessions(session,id,user,device,sid,expires,auth_time)
        VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            digest(token),
            id(),
            user,
            flow.device,
            identity.sid,
            identity.expires,
            identity.auth_time
        ],
    )
    .map_err(sql)?;
    db.execute("DELETE FROM upstream_tokens WHERE session NOT IN (SELECT session FROM login_sessions WHERE revoked IS NULL AND expires>unixepoch())",[]).map_err(sql)?;
    db.execute(
        "INSERT INTO upstream_tokens VALUES(?1,?2,?3,unixepoch())",
        params![digest(token), identity.access, identity.subject],
    )
    .map_err(sql)?;
    audit(
        db,
        &a,
        if flow.bootstrap && team.console.is_some() {
            "auth.bind"
        } else if flow.bootstrap {
            "auth.bootstrap"
        } else {
            "auth.login"
        },
        &user,
    )
}
async fn finish(team: &Team, h: &HeaderMap, q: Callback) -> Res<(String, i64)> {
    let flow_cookie = cookie(h, &format!("{}_flow", team.cookie_name())).ok_or(INVALID)?;
    let flow = team.system(|db| {
        db.query_row(
            "DELETE FROM oidc_flows WHERE state=?1 AND browser=?2 AND expires>unixepoch()
            RETURNING verifier,nonce,invitation,bootstrap,device",
            params![digest(&q.state), digest(flow_cookie)],
            |r| {
                Ok(Flow {
                    verifier: r.get(0)?,
                    nonce: r.get(1)?,
                    invite: r.get(2)?,
                    bootstrap: r.get(3)?,
                    device: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(sql)?
        .ok_or(INVALID)
    })?;
    if q.error.is_some() || q.iss.is_some_and(|v| v != team.oidc.issuer) {
        return Err(INVALID);
    }
    let code = q.code.filter(|s| valid_name(s, 8192)).ok_or(INVALID)?;
    let identity = team.exchange(&flow, &code).await?;
    let token = secret();
    let old = cookie(h, team.cookie_name())
        .filter(|v| v.len() == 64)
        .map(digest);
    team.system(|db| {
        // Roll back the replacement too if invitation acceptance or login fails.
        if let Some(old) = old {
            db.execute("UPDATE login_sessions SET revoked=unixepoch() WHERE session=?1 AND space IS NULL AND revoked IS NULL",[old]).map_err(sql)?;
        }
        enroll(db, team, &identity, &flow, &token)
    })?;
    Ok((token, identity.expires - now()))
}
async fn callback(
    State(team): State<Arc<Team>>,
    h: HeaderMap,
    Query(q): Query<Callback>,
) -> Response {
    let redirect = |url| (StatusCode::FOUND, [("location", url)]).into_response();
    let response = match finish(&team, &h, q).await {
        Ok((token, life)) => set_cookie(
            &team,
            redirect(if team.console.is_some() {
                "/"
            } else {
                "/?team=1"
            }),
            "",
            &token,
            life,
        ),
        Err(UNAVAILABLE) => redirect("/?team=1&error=UNAVAILABLE"),
        Err(FORBIDDEN) => redirect("/?team=1&error=FORBIDDEN"),
        Err(_) => redirect("/?team=1&error=AUTH_REQUIRED"),
    };
    set_cookie(&team, response, "_flow", "", 0)
}
#[derive(Deserialize)]
struct LogoutToken {
    logout_token: String,
}
fn optional_id<'a>(v: &'a Value, key: &str) -> Res<Option<&'a str>> {
    v.get(key)
        .map(|value| value.as_str().filter(|s| valid_name(s, 512)).ok_or(INVALID))
        .transpose()
}
fn audience(v: &Value, client: &str) -> bool {
    v == client
        || v.as_array()
            .is_some_and(|list| list.len() == 1 && list[0] == client)
}
async fn backchannel(State(team): State<Arc<Team>>, Form(body): Form<LogoutToken>) -> Reply {
    let raw = &body.logout_token;
    let header = decode_header(raw).map_err(|_| INVALID)?;
    if header.alg != Algorithm::RS256 {
        return Err(INVALID);
    }
    let kid = header.kid.ok_or(INVALID)?;
    let keys: JwkSet = serde_json::from_value(team.keys(&kid).await?).map_err(|_| INVALID)?;
    let key = DecodingKey::from_jwk(keys.find(&kid).ok_or(INVALID)?).map_err(|_| INVALID)?;
    let mut val = Validation::new(Algorithm::RS256);
    val.set_required_spec_claims(&["iss", "aud"]);
    val.set_issuer(&[&team.oidc.issuer]);
    val.set_audience(&[&team.oidc.client]);
    val.leeway = 0;
    val.validate_nbf = true;
    let v = decode::<Value>(raw, &key, &val)
        .map_err(|_| INVALID)?
        .claims;
    let jti = v["jti"]
        .as_str()
        .filter(|s| valid_name(s, 512))
        .ok_or(INVALID)?;
    let sid = optional_id(&v, "sid")?;
    let sub = optional_id(&v, "sub")?;
    if (sid.is_none() && sub.is_none())
        || !audience(&v["aud"], &team.oidc.client)
        || v.get("nonce").is_some()
        || v["iat"]
            .as_i64()
            .is_none_or(|t| !(now() - 300..=now() + 30).contains(&t))
        || !v["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object()
    {
        return Err(INVALID);
    }
    team.system(|db|{
        db.execute("DELETE FROM logout_events WHERE created<unixepoch()-600",[]).map_err(sql)?;
        db.execute("INSERT INTO logout_events(jti) VALUES(?1)",[digest(jti)]).map_err(sql)?;
        let count=db.execute("UPDATE login_sessions SET revoked=unixepoch() WHERE (?1 IS NULL OR sid=?1)
            AND user IN (SELECT user FROM oidc_subjects WHERE issuer=?2 AND (?3 IS NULL OR subject=?3))
            AND revoked IS NULL",params![sid,team.oidc.issuer,sub]).map_err(sql)?;
        if count==0{return Err(INVALID);}
        db.execute("DELETE FROM upstream_tokens WHERE session IN (SELECT session FROM login_sessions WHERE revoked IS NOT NULL)",[]).map_err(sql)?;
        db.execute("INSERT INTO audit_log(space,user,action,target) VALUES('','issuer','auth.backchannel',?1)",[digest(jti)]).map_err(sql)?;
        Ok(Json(json!({"ok":true})))
    })
}
async fn me(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a,|db|{
        let (name,session,expires):(String,String,i64)=db.query_row("SELECT u.name,s.id,s.expires FROM users u JOIN login_sessions s ON s.user=u.id
            WHERE s.session=?1",[&a.session],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(sql)?;
        let spaces=query(db,"SELECT json_object('id',p.id,'name',p.name,'role',m.role) FROM space_members m
            JOIN spaces p ON p.id=m.space JOIN login_sessions s ON s.user=m.user WHERE s.session=?1 AND (s.space IS NULL OR s.space=m.space) ORDER BY p.id",[&a.session])?;
        let mut result=json!({"id":a.user,"name":name,"space":a.space,"role":a.role,"spaces":spaces,"session":session,"expires_at":expires,"server_time":now()});
        if let Some(hub)=&team.console {result["console"]=json!(console::allowed(db,hub,&a)?);}
        Ok(Json(result))
    })
}
async fn devices(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    team.read(&a,|db|{
        let devices=query(db,"SELECT json_object('id',id,'device',device,'created',created,'expires',expires,'current',json(iif(session=?1,'true','false')))
            FROM login_sessions WHERE user=?2 AND expires>unixepoch() AND revoked IS NULL AND
            (session=?1 OR (SELECT space FROM login_sessions WHERE session=?1) IS NULL) ORDER BY created DESC",params![a.session,a.user])?;
        Ok(Json(json!({"devices":devices})))
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Logout {
    #[serde(default)]
    all: bool,
    session: Option<String>,
}
async fn logout(
    State(team): State<Arc<Team>>,
    a: Actor,
    Json(input): Json<Logout>,
) -> Res<Response> {
    if input.all && input.session.is_some() {
        return Err(BAD);
    }
    let clear=team.system(|db|{
        let (current, delegated)=verified_session(db,&a.space,&a.user,&a.session)?;
        if current!=a{return Err(INVALID);}
        let key=if let Some(session)=input.session{
            db.query_row("SELECT session FROM login_sessions WHERE id=?1 AND user=?2",params![session,a.user],|r|r.get::<_,String>(0))
                .optional().map_err(sql)?.ok_or(MISSING)?
        }else{a.session.clone()};
        if delegated && (input.all || key!=a.session){return Err(FORBIDDEN);}
        if input.all{
            db.execute("UPDATE login_sessions SET revoked=unixepoch() WHERE user=?1 AND revoked IS NULL",[&a.user]).map_err(sql)?;
            db.execute("DELETE FROM upstream_tokens WHERE session IN(SELECT session FROM login_sessions WHERE user=?1)",[&a.user]).map_err(sql)?;
        }else{revoke_device(db,&a.user,&key)?;}
        audit(db,&a,if input.all{"auth.logout_all"}else{"auth.logout"},&a.user)?;
        Ok(!delegated && (input.all||key==a.session))
    })?;
    let reply = Json(json!({"ok":true})).into_response();
    Ok(if clear {
        set_cookie(&team, reply, "", "", 0)
    } else {
        reply
    })
}
