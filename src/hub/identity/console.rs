//! The original console is a resource of the default workspace. Authenticate
//! with the same session as every other team API, then check its local grant.
use super::*;
use axum::{
    extract::Request,
    middleware::{Next, from_fn_with_state},
};

pub(in crate::hub::team) fn needs_binding(team: &Team, hub: &Hub) -> Res<bool> {
    team.db
        .lock()
        .map_err(|_| INTERNAL)?
        .query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM oidc_subjects WHERE user=?1)",
            [&hub.account.id],
            |r| r.get(0),
        )
        .map_err(sql)
}
pub(in crate::hub::team) fn protect(app: Router, team: &Arc<Team>) -> Result<Router, Error> {
    let hub = team.console.as_ref().ok_or("missing console")?;
    if needs_binding(team, hub).map_err(|_| "cannot read identity binding")?
        && team.oidc.bootstrap.is_none()
    {
        return Err("unbound console account requires a private binding code".into());
    }
    Ok(app.route_layer(from_fn_with_state(team.clone(), authorize)))
}
pub(super) fn allowed(db: &Connection, hub: &Hub, a: &Actor) -> Res<bool> {
    if a.user != hub.account.id || a.space != "default" || a.role != "owner" {
        return Ok(false);
    }
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM console_grants WHERE space=?1 AND user=?2)",
        params![a.space, a.user],
        |r| r.get(0),
    )
    .map_err(sql)
}

async fn authorize(State(team): State<Arc<Team>>, request: Request, next: Next) -> Res<Response> {
    let hub = team.console.as_ref().ok_or(INTERNAL)?;
    let (mut parts, body) = request.into_parts();
    if parts.headers.contains_key("authorization")
        || !parts.headers.contains_key("x-funfleet-session")
    {
        return Err(INVALID);
    }
    let a = Actor::from_request_parts(&mut parts, &team).await?;
    let (session, expires): (String, i64) = team.read(&a, |db| {
        if !allowed(db, hub, &a)? {
            return Err(FORBIDDEN);
        }
        db.query_row(
            "SELECT id,expires FROM login_sessions WHERE session=?1 AND space IS NULL",
            [&a.session],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql)?
        .ok_or(INVALID)
    })?;
    // Internal adapter for namespace handlers. No bearer leaves this request.
    let jwt = auth::signed_token(hub, Some(session), Some(expires as u64))?;
    let mut header =
        axum::http::HeaderValue::from_str(&format!("Bearer {jwt}")).map_err(|_| INTERNAL)?;
    header.set_sensitive(true);
    parts.headers.insert("authorization", header);
    parts.headers.remove("cookie");
    let mut response = next.run(Request::from_parts(parts, body)).await;
    response
        .headers_mut()
        .insert("cache-control", "private, no-store".parse().unwrap());
    Ok(response)
}
