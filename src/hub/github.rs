use super::*;
use axum::response::{IntoResponse, Response};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const GITHUB_API: &str = "https://api.github.com";
const MAX_REV: i64 = 9007199254740991;
type Status = Result<Response, StatusCode>;

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS github_credential(
        id INTEGER PRIMARY KEY,revision INTEGER NOT NULL,secret BLOB,summary TEXT);
        INSERT OR IGNORE INTO github_credential VALUES(1,0,NULL,NULL);",
    )
}

fn key() -> Result<aead::LessSafeKey, StatusCode> {
    let raw = STANDARD
        .decode(
            env::var("FUNFLEET_GITHUB_KEY")
                .map_err(|_| UNAVAILABLE)?
                .trim(),
        )
        .map_err(|_| UNAVAILABLE)?;
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &raw).map_err(|_| UNAVAILABLE)?,
    ))
}

fn encrypt(key: &aead::LessSafeKey, token: &str) -> Result<Vec<u8>, StatusCode> {
    let mut nonce = [0; 12];
    SystemRandom::new().fill(&mut nonce).map_err(|_| INTERNAL)?;
    let mut buf = token.as_bytes().to_vec();
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(b"funfleet/github"),
        &mut buf,
    )
    .map_err(|_| INTERNAL)?;
    buf.extend(nonce);
    Ok(buf)
}

fn decrypt(key: &aead::LessSafeKey, data: &mut [u8]) -> Result<String, StatusCode> {
    let (buf, nonce) = data.split_at_mut(data.len().checked_sub(12).ok_or(INTERNAL)?);
    let token = key
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| INTERNAL)?,
            aead::Aad::from(b"funfleet/github"),
            buf,
        )
        .map_err(|_| UNAVAILABLE)?;
    String::from_utf8(token.to_vec()).map_err(|_| INTERNAL)
}

fn owner(hub: &Hub, h: &HeaderMap) -> Result<(), StatusCode> {
    hub.authorize(h)?;
    if !hub.owner {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

fn status(db: &Connection) -> Result<Value, StatusCode> {
    let (rev, summary): (i64, Option<String>) = db
        .query_row(
            "SELECT revision,summary FROM github_credential WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| INTERNAL)?;
    let mut value = match summary {
        Some(s) => serde_json::from_str(&s).map_err(|_| INTERNAL)?,
        None => {
            json!({"configured":false,"hint":null,"check":null,"broadScopeWarning":false,"confirmedExpiresAt":null})
        }
    };
    value["revision"] = json!(rev);
    Ok(value)
}

fn response(value: Value, conflict: bool) -> Response {
    let (code, body) = if conflict {
        (
            StatusCode::CONFLICT,
            json!({"code":"conflict","error":"Credential changed","status":value}),
        )
    } else {
        (StatusCode::OK, value)
    };
    (code, [("cache-control", "no-store")], Json(body)).into_response()
}

fn save(db: &Connection, rev: i64, secret: Option<Vec<u8>>, summary: Option<Value>) -> Status {
    if !(0..MAX_REV).contains(&rev) {
        return Err(BAD);
    }
    let changed=db.execute("UPDATE github_credential SET revision=revision+1,secret=?1,summary=?2 WHERE id=1 AND revision=?3",
        params![secret,summary.map(|s|s.to_string()),rev]).map_err(|_|INTERNAL)?;
    Ok(response(status(db)?, changed == 0))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Update {
    token: String,
    expected_revision: i64,
}

pub(super) async fn get(Tenant(hub): Tenant, h: HeaderMap) -> Status {
    owner(&hub, &h)?;
    let db = hub.lock()?;
    Ok(response(status(&db)?, false))
}

pub(super) async fn clear(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Status {
    owner(&hub, &h)?;
    let rev = params
        .get("expectedRevision")
        .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
        .ok_or(BAD)?
        .parse()
        .map_err(|_| BAD)?;
    let db = hub.lock()?;
    save(&db, rev, None, None)
}

pub(super) async fn put(Tenant(hub): Tenant, h: HeaderMap, Json(input): Json<Value>) -> Status {
    owner(&hub, &h)?;
    let data: Update = serde_json::from_value(input).map_err(|_| BAD)?;
    let token = data.token.trim();
    if !(0..MAX_REV).contains(&data.expected_revision)
        || !(16..=512).contains(&token.len())
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(BAD);
    }
    {
        let db = hub.lock()?;
        let current = status(&db)?;
        if current["revision"] != data.expected_revision {
            return Ok(response(current, true));
        }
    }
    let secret = encrypt(&key()?, token)?;
    check(
        &hub,
        token,
        secret,
        data.expected_revision,
        false,
        GITHUB_API,
    )
    .await
}

pub(super) async fn recheck(Tenant(hub): Tenant, h: HeaderMap) -> Status {
    owner(&hub, &h)?;
    let (rev, secret) = {
        let db = hub.lock()?;
        claim(&db, false)?.ok_or(BAD)?
    };
    verify(&hub, rev, secret).await
}

fn claim(db: &Connection, automatic: bool) -> Result<Option<(i64, Vec<u8>)>, StatusCode> {
    // Stamp before network I/O so failed requests and restarts share the same retry window.
    db.query_row("WITH timing AS (
        SELECT max(coalesce(unixepoch(summary->>'$.check.checkedAt'),0),coalesce(summary->>'lastAttempt',0)) last,
          unixepoch(summary->>'$.check.expiresAt') expiry FROM github_credential WHERE id=1
        )
        UPDATE github_credential SET summary=json_set(summary,'$.lastAttempt',unixepoch())
        WHERE id=1 AND secret IS NOT NULL AND (NOT ?1 OR EXISTS(
          SELECT 1 FROM timing WHERE last<=unixepoch()-21600 OR (expiry>last AND expiry<=unixepoch())))
        RETURNING revision,secret",[automatic],|r| Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|INTERNAL)
}

pub(super) async fn periodic(hub: Arc<Hub>) {
    loop {
        let pending = hub.lock().and_then(|db| claim(&db, true));
        match pending {
            Ok(Some((rev, secret))) => {
                if verify(&hub, rev, secret).await.is_err() {
                    eprintln!("GitHub credential recheck failed");
                }
            }
            Err(_) => eprintln!("GitHub credential status unavailable"),
            Ok(None) => {}
        }
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}

async fn verify(hub: &Hub, rev: i64, secret: Vec<u8>) -> Status {
    let token = decrypt(&key()?, &mut secret.clone())?;
    check(hub, &token, secret, rev, true, GITHUB_API).await
}

fn expiration(text: &str) -> Option<String> {
    let iso = text.trim().replace(" UTC", "Z").replacen(' ', "T", 1);
    time::OffsetDateTime::parse(&iso, &time::format_description::well_known::Rfc3339).ok()?;
    Some(iso)
}

fn rejection(previous: &Value, message: &str, now: i64) -> Option<&'static str> {
    if message.to_ascii_lowercase().contains("expired")
        || previous["check"]["expiredReason"] == "confirmed"
    {
        return Some("confirmed");
    }
    // Rejection before the known expiry remains invalid even after that date.
    if previous["check"]["result"] == "invalid" {
        return None;
    }
    let date = previous["confirmedExpiresAt"].as_str()?;
    let expires =
        time::OffsetDateTime::parse(date, &time::format_description::well_known::Rfc3339).ok()?;
    (expires.unix_timestamp() <= now).then_some("inferred")
}

async fn rate_limited(response: reqwest::Response) -> bool {
    match response.status().as_u16() {
        429 => true,
        403 => {
            if response.headers().contains_key("retry-after")
                || response
                    .headers()
                    .get("x-ratelimit-remaining")
                    .is_some_and(|v| v == "0")
            {
                return true;
            }
            let body = response.json::<Value>().await.unwrap_or_default();
            let message = body["message"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            message.contains("rate limit") || message.contains("abuse detection")
        }
        _ => false,
    }
}

async fn repositories(response: reqwest::Response) -> Result<(usize, Vec<String>, bool), String> {
    let failed = "Repository lookup failed";
    if response.status() != StatusCode::OK {
        let delay = response
            .headers()
            .get("retry-after")
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse::<u32>().ok());
        return Err(if rate_limited(response).await {
            delay
                .map(|s| format!("GitHub rate-limited the repository check — retry in {s}s"))
                .unwrap_or_else(|| {
                    "GitHub rate-limited the repository check — try again later".into()
                })
        } else {
            failed.into()
        });
    }
    let more = response
        .headers()
        .get("link")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|link| link.contains("rel=\"next\""));
    #[derive(Deserialize)]
    struct Repository {
        full_name: String,
    }
    let rows = response
        .json::<Vec<Repository>>()
        .await
        .map_err(|_| failed)?;
    Ok((
        rows.len(),
        rows.into_iter().take(20).map(|r| r.full_name).collect(),
        more,
    ))
}

async fn check(
    hub: &Hub,
    token: &str,
    secret: Vec<u8>,
    rev: i64,
    rechecking: bool,
    base: &str,
) -> Status {
    let client = github_client()?;
    let user = client
        .get(format!("{base}/user"))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let previous = if rechecking {
        let db = hub.lock()?;
        let value = status(&db)?;
        if value["revision"] != rev {
            return Ok(response(value, true));
        }
        value
    } else {
        Value::Null
    };
    let expires = user
        .headers()
        .get("github-authentication-token-expiration")
        .and_then(|v| v.to_str().ok())
        .and_then(expiration)
        .or_else(|| previous["check"]["expiresAt"].as_str().map(String::from));
    let mut reason = None;
    let scopes: Vec<_> = user
        .headers()
        .get("x-oauth-scopes")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let broad = scopes
        .iter()
        .any(|s| s == "repo" || s.starts_with("admin:"));
    let mut repos = Vec::new();
    let mut repo_error = None;
    let mut count = None;
    let mut more = false;
    let (result, login) = match user.status().as_u16() {
        200 => {
            #[derive(Deserialize)]
            struct Identity {
                login: String,
            }
            let user = user
                .json::<Identity>()
                .await
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
            if user.login.trim().is_empty() {
                return Err(StatusCode::BAD_GATEWAY);
            }
            let visible = match client
                .get(format!("{base}/user/repos?per_page=100&sort=full_name"))
                .bearer_auth(token)
                .send()
                .await
            {
                Ok(response) => repositories(response).await,
                Err(_) => Err("Repository lookup failed".into()),
            };
            match visible {
                Ok((n, names, next)) => {
                    count = Some(n);
                    repos = names;
                    more = next;
                }
                Err(error) => repo_error = Some(error),
            }
            ("valid", Some(user.login))
        }
        401 if !rechecking => return Err(StatusCode::UNPROCESSABLE_ENTITY),
        401 => {
            let body = user.json::<Value>().await.unwrap_or_default();
            reason = rejection(
                &previous,
                body["message"].as_str().unwrap_or_default(),
                time::OffsetDateTime::now_utc().unix_timestamp(),
            );
            (
                if reason.is_some() {
                    "expired"
                } else {
                    "invalid"
                },
                None,
            )
        }
        _ => {
            return Err(if rate_limited(user).await {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::BAD_GATEWAY
            });
        }
    };
    let db = hub.lock()?;
    let checked: String = db
        .query_row("SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')", [], |r| {
            r.get(0)
        })
        .map_err(|_| INTERNAL)?;
    let confirmed = if login.is_some() || reason == Some("confirmed") {
        json!(expires)
    } else {
        previous["confirmedExpiresAt"].clone()
    };
    let summary = json!({"configured":true,"hint":format!("••••{}",&token[token.len()-4..]),"broadScopeWarning":broad,
      "confirmedExpiresAt":confirmed,"check":{"result":result,"expiredReason":reason,"login":login,"expiresAt":expires,"visibleRepoCount":count,
      "visibleRepos":repos,"hasMoreRepos":more,"visibleReposError":repo_error,"classicScopes":scopes,"error":null,"checkedAt":checked}});
    save(&db, rev, Some(secret), Some(summary))
}

fn github_client() -> Result<reqwest::Client, StatusCode> {
    reqwest::Client::builder()
        .user_agent("FunFleet")
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .map_err(|_| INTERNAL)
}

async fn pr_details(base: &str, token: &str, repo: &str, number: u64) -> Result<Value, StatusCode> {
    let client = github_client()?;
    let failed = StatusCode::BAD_GATEWAY;
    let read = |path: String| async {
        let mut reply = client
            .get(path)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| failed)?;
        if reply.status() != StatusCode::OK {
            return Err(failed);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = reply.chunk().await.map_err(|_| failed)? {
            if bytes.len() + chunk.len() > 2097152 {
                return Err(failed);
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice::<Value>(&bytes).map_err(|_| failed)
    };
    let root = format!("{base}/repos/{repo}");
    let pr = read(format!("{root}/pulls/{number}")).await?;
    let state = match pr["state"].as_str() {
        Some("open") if pr["draft"] == true => "draft",
        Some("open") => "open",
        Some("closed") if pr["merged"] == true => "merged",
        Some("closed") => "closed",
        _ => return Err(failed),
    };
    let sha = pr["head"]["sha"]
        .as_str()
        .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(failed)?;
    let mut result = json!({"state":state,"checks":null});
    if let Ok(checks) = read(format!("{root}/commits/{sha}/check-runs?per_page=100")).await
        && let Some(runs) = checks["check_runs"].as_array()
        && let Some(total) = checks["total_count"].as_u64()
    {
        let mut pending = 0;
        let mut failed = 0;
        for run in runs {
            if run["status"] != "completed" {
                pending += 1;
            } else if !matches!(
                run["conclusion"].as_str(),
                Some("success" | "neutral" | "skipped")
            ) {
                failed += 1;
            }
        }
        result["checks"] =
            json!({"total":total,"sampled":runs.len(),"pending":pending,"failed":failed});
    }
    Ok(result)
}

pub(super) async fn pr_status(
    Tenant(hub): Tenant,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Value>,
) -> Status {
    owner(&hub, &h)?;
    let url = input["expected"].as_str().ok_or(BAD)?;
    let (repo, number) = refs::github_pr(url).ok_or(BAD)?;
    let verify = |db: &Connection| -> Result<(), StatusCode> {
        if !refs::enabled(db)? {
            return Err(StatusCode::FORBIDDEN);
        }
        if !refs::read(db, &id)?
            .iter()
            .any(|v| v["role"] == "primary" && v["url"] == url)
        {
            return Err(StatusCode::CONFLICT);
        }
        Ok(())
    };
    let (revision, mut secret): (i64, Vec<u8>) = {
        let db = hub.lock()?;
        verify(&db)?;
        db.query_row(
            "SELECT revision,secret FROM github_credential WHERE id=1 AND secret IS NOT NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| INTERNAL)?
        .ok_or(StatusCode::PRECONDITION_FAILED)?
    };
    let token = decrypt(&key()?, &mut secret)?;
    let result = pr_details(GITHUB_API, &token, &repo, number).await?;
    let db = hub.lock()?;
    verify(&db)?;
    if status(&db)?["revision"] != revision {
        return Err(StatusCode::CONFLICT);
    }
    Ok(([("cache-control", "no-store")], Json(result)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn check_isolated_account_and_rejected_replacement() {
        let app = Router::new()
            .route("/repos/alice/example/pulls/4",axum::routing::get(|h:HeaderMap|async move {
                assert_eq!(h["authorization"],"Bearer fixture-valid-1234");
                Json(json!({"state":"closed","merged":true,"title":"private","head":{"sha":"1".repeat(40)}}))
            }))
            .route("/repos/alice/example/commits/{sha}/check-runs",axum::routing::get(||async{
                Json(json!({"total_count":3,"check_runs":[{"status":"completed","conclusion":"failure","name":"private"},{"status":"in_progress"},{"status":"completed","conclusion":"success"}]}))
            }))
            .route(
                "/user",
                axum::routing::get(|h: HeaderMap| async move {
                    match h["authorization"].to_str().unwrap() {
                        "Bearer fixture-valid-1234" => (
                            [
                                ("x-oauth-scopes", "repo, read:user"),
                                (
                                    "github-authentication-token-expiration",
                                    "2031-01-02 13:00:00 UTC",
                                ),
                            ],
                            Json(json!({"login":"alice","email":"private"})),
                        )
                            .into_response(),
                        "Bearer fixture-redirect" => {
                            axum::response::Redirect::temporary("/user/repos").into_response()
                        }
                        _ => StatusCode::UNAUTHORIZED.into_response(),
                    }
                }),
            )
            .route(
                "/user/repos",
                axum::routing::get(|h: HeaderMap| async move {
                    assert_eq!(h["authorization"], "Bearer fixture-valid-1234");
                    Json(json!([{"full_name":"alice/example","description":"private"}]))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let hub = open(
            path.to_str().unwrap(),
            "default",
            Namespace {
                token: "a".repeat(32),
                runners: HashMap::from([("test".to_owned(), "b".repeat(32))]),
            },
        )
        .unwrap();
        let key =
            aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &[1; 32]).unwrap());
        init(&hub.lock().unwrap()).unwrap();
        let token = "fixture-valid-1234";
        assert_eq!(
            pr_details(&base, token, "alice/example", 4).await.unwrap(),
            json!({"state":"merged","checks":{"sampled":3,"total":3,"failed":1,"pending":1}})
        );
        let secret = encrypt(&key, token).unwrap();
        assert_eq!(
            check(&hub, token, secret.clone(), 0, false, &base)
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let before = status(&hub.lock().unwrap()).unwrap();
        assert_eq!(before["check"]["visibleRepos"], json!(["alice/example"]));
        assert_eq!(before["confirmedExpiresAt"], "2031-01-02T13:00:00Z");
        assert_eq!(before["broadScopeWarning"], true);
        assert!(!before.to_string().contains("private") && !before.to_string().contains(token));
        for (candidate, code) in [
            ("fixture-redirect", StatusCode::BAD_GATEWAY),
            ("fixture-invalid", StatusCode::UNPROCESSABLE_ENTITY),
        ] {
            assert_eq!(
                check(
                    &hub,
                    candidate,
                    encrypt(&key, candidate).unwrap(),
                    1,
                    false,
                    &base
                )
                .await
                .unwrap_err(),
                code
            );
        }
        assert_eq!(status(&hub.lock().unwrap()).unwrap(), before);
        assert_eq!(
            claim(&hub.lock().unwrap(), false).unwrap(),
            Some((1, secret))
        );
        drop(hub);
        std::fs::remove_file(path).unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn repository_sample_and_rate_limit() {
        let rows = (0..25)
            .map(|i| json!({"full_name":format!("alice/project{i}")}))
            .collect::<Vec<_>>();
        let response = axum::http::Response::builder()
            .header(
                "link",
                "<https://api.github.com/user/repos?page=2>; rel=\"next\"",
            )
            .body(json!(rows).to_string())
            .unwrap();
        let (n, names, more) = repositories(response.into()).await.unwrap();
        assert_eq!((n, names.len(), more), (25, 20, true));
        let limited = axum::http::Response::builder()
            .status(403)
            .header("retry-after", "60")
            .body(String::new())
            .unwrap();
        assert!(
            repositories(limited.into())
                .await
                .unwrap_err()
                .ends_with("60s")
        );
        let body = axum::http::Response::builder()
            .status(403)
            .body(json!({"message":"secondary rate limit"}).to_string())
            .unwrap();
        assert!(rate_limited(body.into()).await);
    }

    #[test]
    fn expiration_requires_rejection_and_same_token_evidence() {
        let expiry = expiration("2024-01-01 00:00:00 UTC").unwrap();
        assert_eq!(expiry, "2024-01-01T00:00:00Z");
        assert!(expiration("2024-02-31 00:00:00 UTC").is_none());
        let mut prior = json!({"confirmedExpiresAt":expiry,"check":{"result":"valid"}});
        assert_eq!(rejection(&prior, "Bad credentials", 1704067199), None);
        assert_eq!(
            rejection(&prior, "Bad credentials", 1704067200),
            Some("inferred")
        );
        prior["check"]["result"] = json!("invalid");
        assert_eq!(rejection(&prior, "Bad credentials", 1704067201), None);
        assert_eq!(
            rejection(&Value::Null, "Token expired", 0),
            Some("confirmed")
        );
        assert_eq!(rejection(&Value::Null, "Bad credentials", 1704067201), None);
    }
    #[test]
    fn overdue_check_is_claimed_once_across_restarts() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        assert!(claim(&db, true).unwrap().is_none());
        save(&db, 0, Some(vec![1]), Some(json!({"configured":true}))).unwrap();
        assert_eq!(claim(&db, true).unwrap(), Some((1, vec![1])));
        init(&db).unwrap();
        assert!(claim(&db, true).unwrap().is_none());
        db.execute("UPDATE github_credential SET summary=json_set(summary,'$.lastAttempt',unixepoch()-60,'$.check.expiresAt',datetime('now','-30 seconds'))",[]).unwrap();
        assert!(claim(&db, true).unwrap().is_some());
        assert!(claim(&db, true).unwrap().is_none());
        assert!(claim(&db, false).unwrap().is_some());
    }
    #[test]
    fn owner_secret_and_stale_edits() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        let key =
            aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &[1; 32]).unwrap());
        let token = "fixture-token-never-in-status";
        let secret = encrypt(&key, token).unwrap();
        assert_ne!(secret, token.as_bytes());
        let written = save(&db, 0, Some(secret), Some(json!({"configured":true}))).unwrap();
        assert_eq!(written.headers()["cache-control"], "no-store");
        assert_eq!(
            save(&db, 0, None, None).unwrap().status(),
            StatusCode::CONFLICT
        );
        let mut stored: Vec<u8> = db
            .query_row("SELECT secret FROM github_credential", [], |r| r.get(0))
            .unwrap();
        assert_eq!(decrypt(&key, &mut stored).unwrap(), token);
        assert_eq!(
            status(&db).unwrap(),
            json!({"configured":true,"revision":1})
        );
        assert_eq!(save(&db, 1, None, None).unwrap().status(), StatusCode::OK);
        assert_eq!(status(&db).unwrap()["configured"], false);
    }
}
