//! Admin UI served on the base-domain apex.
//!
//! The apex is never a tunnel. Until an administrator exists, the page asks
//! for the first one. After that, people sign in with a username or email and
//! a password. Tunnel hostnames still splice bytes and do not read this module.

use std::path::Path as FsPath;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use include_dir::{include_dir, Dir};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;

use crate::access::{parse_grant_pattern, under_base};
use crate::accounts::{grant_belongs_on_domain, Domain};
use crate::agent::{check_custom_dns, ensure_custom_certificate};
use crate::serve::App;
use crate::store::{Store, User};

static WEB: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../web/dist");

#[derive(Clone)]
struct AdminState {
    app: App,
}

pub async fn serve(tls: TlsStream<TcpStream>, app: App) -> anyhow::Result<()> {
    let router = router(AdminState { app });
    let io = TokioIo::new(tls);
    http1::Builder::new()
        .serve_connection(io, hyper_util::service::TowerToHyperService::new(router))
        .await
        .map_err(|err| anyhow::anyhow!("admin connection failed: {err}"))?;
    Ok(())
}

fn router(state: AdminState) -> Router {
    Router::new()
        .route("/verify/{token}", get(verify_email))
        .route("/api/setup", get(setup_status).post(setup))
        .route("/api/register", post(register))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/me/password", post(change_own_password))
        .route("/api/me/verify", post(resend_verification))
        .route("/api/sessions", get(sessions))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users/{name}/role", post(set_role))
        .route("/api/users/{name}/password", post(set_password))
        .route("/api/users/{name}/ephemeral", post(set_ephemeral))
        .route("/api/users/{name}/remove", post(remove_user))
        .route("/api/tokens", get(list_tokens).post(create_token))
        .route("/api/tokens/{id}/revoke", post(revoke_token))
        .route("/api/projects", get(list_projects).post(create_project))
        .route("/api/projects/{id}/members", post(add_member))
        .route("/api/projects/{id}/members/role", post(set_project_role))
        .route("/api/projects/{id}/members/remove", post(remove_member))
        .route("/api/projects/{id}/remove", post(remove_project))
        .route("/api/domains", get(list_domains).post(add_domain))
        .route("/api/domains/assign", post(assign_domain))
        .route("/api/domains/remove", post(remove_domain))
        .route("/api/domains/refresh", post(refresh_domain))
        .route("/api/grants", get(list_grants))
        .route("/api/grants/remove", post(remove_grant))
        .route("/api/settings", get(get_settings).post(save_settings))
        .route("/api/settings/check", post(check_smtp))
        .fallback(fallback)
        .with_state(state)
}

async fn fallback(request: Request<Body>) -> Response {
    let path = request.uri().path();
    if path.starts_with("/api/") {
        return ApiError::not_found("not found").into_response();
    }
    serve_asset(path)
}

fn serve_asset(path: &str) -> Response {
    let rel = path.trim_start_matches('/');
    if !rel.is_empty() {
        if let Some(file) = WEB.get_file(rel) {
            return file_response(rel, file.contents());
        }
        if rel.starts_with("assets/") {
            return StatusCode::NOT_FOUND.into_response();
        }
    }
    let index = WEB
        .get_file("index.html")
        .expect("web/dist/index.html is missing");
    file_response("index.html", index.contents())
}

fn file_response(path: &str, body: &'static [u8]) -> Response {
    let cache = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    (
        [
            (header::CONTENT_TYPE, content_type(path)),
            (header::CACHE_CONTROL, cache),
        ],
        body,
    )
        .into_response()
}

fn content_type(path: &str) -> &'static str {
    match FsPath::new(path).extension().and_then(|ext| ext.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

async fn verify_email(
    State(state): State<AdminState>,
    Path(token): Path<String>,
) -> Html<&'static str> {
    match state.app.store.confirm_email(&token).await {
        Ok(()) => Html("Email confirmed. You can sign in with it now."),
        Err(_) => Html("This confirmation link is not valid."),
    }
}

async fn setup_status(State(state): State<AdminState>) -> Result<Json<SetupStatus>, ApiError> {
    let setup_required = !state.app.store.has_admin().await.map_err(ApiError::from)?;
    let signup_enabled = !setup_required
        && state
            .app
            .store
            .signup_enabled()
            .await
            .map_err(ApiError::from)?;
    Ok(Json(SetupStatus {
        setup_required,
        signup_enabled,
        base_domain: state.app.base_domain.clone(),
    }))
}

async fn setup(
    State(state): State<AdminState>,
    Json(body): Json<AccountForm>,
) -> Result<(StatusCode, Json<AuthBody>), ApiError> {
    if state.app.store.has_admin().await.map_err(ApiError::from)? {
        return Err(ApiError::conflict("an administrator already exists"));
    }
    let user = state
        .app
        .store
        .create_account(
            &body.name,
            body.email.as_deref(),
            &body.password,
            "admin",
            false,
        )
        .await
        .map_err(ApiError::from)?;
    let notice = send_verification(&state.app, &user).await;
    Ok((
        StatusCode::CREATED,
        Json(auth_body(&state, &user, notice).await?),
    ))
}

async fn register(
    State(state): State<AdminState>,
    Json(body): Json<AccountForm>,
) -> Result<(StatusCode, Json<AuthBody>), ApiError> {
    if !state
        .app
        .store
        .signup_enabled()
        .await
        .map_err(ApiError::from)?
    {
        return Err(ApiError::forbidden("registration is disabled"));
    }
    let user = state
        .app
        .store
        .create_account(
            &body.name,
            body.email.as_deref(),
            &body.password,
            "user",
            false,
        )
        .await
        .map_err(ApiError::from)?;
    let notice = send_verification(&state.app, &user).await;
    Ok((
        StatusCode::CREATED,
        Json(auth_body(&state, &user, notice).await?),
    ))
}

async fn login(
    State(state): State<AdminState>,
    Json(body): Json<LoginBody>,
) -> Result<Json<AuthBody>, ApiError> {
    let user = state
        .app
        .store
        .authenticate_password(&body.login, &body.password)
        .await
        .map_err(ApiError::from)?;
    Ok(Json(auth_body(&state, &user, None).await?))
}

async fn logout(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    if let Some(token) = bearer(&headers) {
        state
            .app
            .store
            .delete_session(token)
            .await
            .map_err(ApiError::from)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn me(State(state): State<AdminState>, headers: HeaderMap) -> Result<Json<MeBody>, ApiError> {
    let user = caller(&state, &headers).await?;
    let projects = state
        .app
        .store
        .list_projects(&user.id, user.role == "admin")
        .await
        .map_err(ApiError::from)?;
    Ok(Json(MeBody {
        name: user.name,
        email: user.email,
        role: user.role,
        ephemeral: user.ephemeral,
        email_verified: user.email_verified,
        base_domain: state.app.base_domain.clone(),
        public_port: state.app.public_port,
        projects: projects
            .into_iter()
            .map(|project| ProjectBody {
                id: project.id,
                name: project.name,
                role: project.role,
                members: Vec::new(),
            })
            .collect(),
    }))
}

async fn sessions(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<SessionsBody>, ApiError> {
    let caller = caller(&state, &headers).await?;
    let users = if caller.role == "admin" {
        state.app.store.list_users().await.map_err(ApiError::from)?
    } else {
        vec![caller.clone()]
    };
    let now = std::time::Instant::now();
    let mut listed = state.app.router.list(now);
    listed.extend(state.app.tcp.list(now));
    let sessions = listed
        .into_iter()
        .filter(|route| caller.role == "admin" || route.user_id == caller.id)
        .map(|route| {
            let user = users
                .iter()
                .find(|user| user.id == route.user_id)
                .map(|user| user.name.clone())
                .unwrap_or(route.user_id);
            SessionBody {
                hostname: route.hostname,
                user,
                local: route.local_display,
                live: route.live,
            }
        })
        .collect();
    Ok(Json(SessionsBody { sessions }))
}

async fn list_users(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<UsersBody>, ApiError> {
    require_instance_admin(&caller(&state, &headers).await?)?;
    let users = state
        .app
        .store
        .list_users()
        .await
        .map_err(ApiError::from)?
        .into_iter()
        .map(user_body)
        .collect();
    Ok(Json(UsersBody { users }))
}

async fn create_user(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(body): Json<CreateUser>,
) -> Result<(StatusCode, Json<UserBody>), ApiError> {
    require_instance_admin(&caller(&state, &headers).await?)?;
    let user = state
        .app
        .store
        .create_account(
            &body.name,
            body.email.as_deref(),
            &body.password,
            &body.role,
            body.ephemeral,
        )
        .await
        .map_err(ApiError::from)?;
    Ok((StatusCode::CREATED, Json(user_body(user))))
}

async fn set_password(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<PasswordBody>,
) -> Result<StatusCode, ApiError> {
    require_instance_admin(&caller(&state, &headers).await?)?;
    state
        .app
        .store
        .set_password(&name, &body.password)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_role(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<RoleBody>,
) -> Result<StatusCode, ApiError> {
    require_instance_admin(&caller(&state, &headers).await?)?;
    state
        .app
        .store
        .set_role(&name, &body.role)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn change_own_password(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(body): Json<OwnPassword>,
) -> Result<StatusCode, ApiError> {
    let user = caller(&state, &headers).await?;
    let matches = state
        .app
        .store
        .password_matches(&user.name, &body.current)
        .await
        .map_err(ApiError::from)?;
    if !matches {
        return Err(ApiError::unauthorized_message(
            "current password is not valid",
        ));
    }
    state
        .app
        .store
        .set_password(&user.name, &body.password)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn resend_verification(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<NoticeBody>, ApiError> {
    let user = caller(&state, &headers).await?;
    if user.email.is_none() {
        return Err(ApiError::bad_request("this account has no email address"));
    }
    if user.email_verified {
        return Err(ApiError::bad_request("this email is already confirmed"));
    }
    let notice = send_verification(&state.app, &user)
        .await
        .unwrap_or_else(|| "The confirmation email could not be sent.".to_string());
    Ok(Json(NoticeBody { notice }))
}

async fn remove_user(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let caller = caller(&state, &headers).await?;
    require_instance_admin(&caller)?;
    if caller.name == name {
        return Err(ApiError::bad_request("you cannot delete your own account"));
    }
    state
        .app
        .store
        .delete_user(&name)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_ephemeral(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<EphemeralBody>,
) -> Result<StatusCode, ApiError> {
    require_instance_admin(&caller(&state, &headers).await?)?;
    state
        .app
        .store
        .set_ephemeral(&name, body.enabled)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_tokens(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<TokensBody>, ApiError> {
    let user = caller(&state, &headers).await?;
    let tokens = state
        .app
        .store
        .list_tokens(&user.name)
        .await
        .map_err(ApiError::from)?
        .into_iter()
        .map(|token| TokenBody {
            id: token.id,
            name: token.name,
            created_at: token.created_at,
            revoked_at: token.revoked_at,
        })
        .collect();
    Ok(Json(TokensBody { tokens }))
}

async fn create_token(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(body): Json<CreateToken>,
) -> Result<(StatusCode, Json<IssuedToken>), ApiError> {
    let user = caller(&state, &headers).await?;
    let token = state
        .app
        .store
        .create_token(&user.name, &body.name)
        .await
        .map_err(ApiError::from)?;
    Ok((StatusCode::CREATED, Json(IssuedToken { token })))
}

async fn revoke_token(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let user = caller(&state, &headers).await?;
    let owned = state
        .app
        .store
        .list_tokens(&user.name)
        .await
        .map_err(ApiError::from)?;
    if !owned.iter().any(|token| token.id == id) {
        return Err(ApiError::not_found("token not found"));
    }
    state
        .app
        .store
        .revoke_token(&id)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_projects(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<ProjectsBody>, ApiError> {
    let user = caller(&state, &headers).await?;
    let admin = user.role == "admin";
    let projects = state
        .app
        .store
        .list_projects(&user.id, admin)
        .await
        .map_err(ApiError::from)?;
    let mut body = Vec::new();
    for project in projects {
        let members = state
            .app
            .store
            .list_member_names(&project.id)
            .await
            .map_err(ApiError::from)?
            .into_iter()
            .map(|(name, role)| MemberBody { name, role })
            .collect();
        body.push(ProjectBody {
            id: project.id,
            name: project.name,
            role: project.role,
            members,
        });
    }
    Ok(Json(ProjectsBody { projects: body }))
}

async fn create_project(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(body): Json<NameBody>,
) -> Result<(StatusCode, Json<ProjectBody>), ApiError> {
    let user = caller(&state, &headers).await?;
    require_instance_admin(&user)?;
    let project = state
        .app
        .store
        .create_project(&body.name, &user.id)
        .await
        .map_err(ApiError::from)?;
    Ok((
        StatusCode::CREATED,
        Json(ProjectBody {
            id: project.id,
            name: project.name,
            role: project.role,
            members: vec![MemberBody {
                name: user.name,
                role: "admin".to_string(),
            }],
        }),
    ))
}

async fn add_member(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<MemberRequest>,
) -> Result<StatusCode, ApiError> {
    let user = caller(&state, &headers).await?;
    let managing = can_manage_project(&state.app.store, &user, &id).await?;
    if !managing {
        return Err(ApiError::forbidden("not allowed"));
    }
    if body.role == "admin" && user.role != "admin" {
        return Err(ApiError::forbidden("not allowed"));
    }
    let member = state
        .app
        .store
        .user_by_name(&body.user)
        .await
        .map_err(ApiError::from)?;
    state
        .app
        .store
        .add_member(&id, &member.id, &body.role)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_project_role(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<MemberRequest>,
) -> Result<StatusCode, ApiError> {
    let user = caller(&state, &headers).await?;
    require_instance_admin(&user)?;
    let member = state
        .app
        .store
        .user_by_name(&body.user)
        .await
        .map_err(ApiError::from)?;
    state
        .app
        .store
        .set_member_role(&id, &member.id, &body.role)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_member(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UserName>,
) -> Result<StatusCode, ApiError> {
    let user = caller(&state, &headers).await?;
    if !can_manage_project(&state.app.store, &user, &id).await? {
        return Err(ApiError::forbidden("not allowed"));
    }
    let member = state
        .app
        .store
        .user_by_name(&body.user)
        .await
        .map_err(ApiError::from)?;
    state
        .app
        .store
        .drop_member_grants(&id, &member.name)
        .await
        .map_err(ApiError::from)?;
    state
        .app
        .store
        .remove_member(&id, &member.id)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_project(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_instance_admin(&caller(&state, &headers).await?)?;
    state
        .app
        .store
        .delete_project(&id)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_domains(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<DomainsBody>, ApiError> {
    let user = caller(&state, &headers).await?;
    let admin = user.role == "admin";
    let domains = state
        .app
        .store
        .list_domains(&user.id, admin)
        .await
        .map_err(ApiError::from)?;
    let grants = state
        .app
        .store
        .list_grants()
        .await
        .map_err(ApiError::from)?;
    let connected = state
        .app
        .store
        .connected_patterns()
        .await
        .map_err(ApiError::from)?;
    let mut body = Vec::new();
    for domain in domains {
        let can_manage = can_manage_project(&state.app.store, &user, &domain.project_id).await?;
        let members = state
            .app
            .store
            .list_member_names(&domain.project_id)
            .await
            .map_err(ApiError::from)?
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        let covered = grants
            .iter()
            .filter(|grant| grant_belongs_on_domain(&domain.pattern, &grant.pattern, &connected))
            .map(|grant| GrantBody {
                pattern: grant.pattern.clone(),
                user: grant.user_name.clone(),
            })
            .collect();
        body.push(domain_body(
            &state.app, &domain, covered, members, can_manage,
        ));
    }
    Ok(Json(DomainsBody { domains: body }))
}

async fn add_domain(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(body): Json<AddDomain>,
) -> Result<(StatusCode, Json<PatternBody>), ApiError> {
    let user = caller(&state, &headers).await?;
    if !can_manage_project(&state.app.store, &user, &body.project_id).await? {
        return Err(ApiError::forbidden("not allowed"));
    }
    let pattern = state
        .app
        .store
        .add_domain(&body.project_id, &body.pattern, &state.app.base_domain)
        .await
        .map_err(ApiError::from)?;
    Ok((StatusCode::CREATED, Json(PatternBody { pattern })))
}

async fn assign_domain(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(body): Json<AssignDomain>,
) -> Result<(StatusCode, Json<GrantBody>), ApiError> {
    let user = caller(&state, &headers).await?;
    let domain = parse_grant_pattern(&body.domain).map_err(ApiError::bad_request)?;
    let pattern = if body.pattern.trim().is_empty() {
        domain.clone()
    } else {
        parse_grant_pattern(&body.pattern).map_err(ApiError::bad_request)?
    };
    if !Store::domain_covers(&domain, &pattern) {
        return Err(ApiError::bad_request(
            "that name is outside the connected domain",
        ));
    }
    let located = state
        .app
        .store
        .domain_project(&domain)
        .await
        .map_err(ApiError::from)?;
    let Some((project_id, _)) = located else {
        return Err(ApiError::not_found("domain not found"));
    };
    if !can_manage_project(&state.app.store, &user, &project_id).await? {
        return Err(ApiError::forbidden("not allowed"));
    }
    let member = state
        .app
        .store
        .user_by_name(&body.user)
        .await
        .map_err(ApiError::from)?;
    let membership = state
        .app
        .store
        .project_role(&project_id, &member.id)
        .await
        .map_err(ApiError::from)?;
    if user.role != "admin" && membership.is_none() {
        return Err(ApiError::bad_request("user is not in this project"));
    }
    let grant = state
        .app
        .store
        .add_grant(&member.name, &pattern)
        .await
        .map_err(ApiError::from)?;
    Ok((
        StatusCode::CREATED,
        Json(GrantBody {
            pattern: grant.pattern,
            user: grant.user_name,
        }),
    ))
}

async fn remove_domain(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(body): Json<DomainName>,
) -> Result<StatusCode, ApiError> {
    let user = caller(&state, &headers).await?;
    let located = state
        .app
        .store
        .domain_project(&body.domain)
        .await
        .map_err(ApiError::from)?;
    let Some((project_id, _)) = located else {
        return Err(ApiError::not_found("domain not found"));
    };
    if !can_manage_project(&state.app.store, &user, &project_id).await? {
        return Err(ApiError::forbidden("not allowed"));
    }
    state
        .app
        .store
        .remove_domain(&body.domain)
        .await
        .map_err(ApiError::from)?;
    state
        .app
        .store
        .drop_grants_owned_by_domain(&body.domain)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn refresh_domain(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(body): Json<DomainName>,
) -> Result<StatusCode, ApiError> {
    let user = caller(&state, &headers).await?;
    let pattern = parse_grant_pattern(&body.domain).map_err(ApiError::bad_request)?;
    if pattern.starts_with("*.") {
        return Err(ApiError::bad_request(
            "echom does not issue a wildcard certificate",
        ));
    }
    if under_base(&pattern, &state.app.base_domain) {
        return Err(ApiError::bad_request(
            "this name is already on the base certificate",
        ));
    }
    let located = state
        .app
        .store
        .domain_project(&pattern)
        .await
        .map_err(ApiError::from)?;
    let Some((project_id, _)) = located else {
        return Err(ApiError::not_found("domain not found"));
    };
    if !can_manage_project(&state.app.store, &user, &project_id).await? {
        return Err(ApiError::forbidden("not allowed"));
    }
    if state.app.acme.is_none() {
        return Err(ApiError::bad_request("ACME is off"));
    }
    if state.app.public_ips.is_empty() {
        return Err(ApiError::bad_request("public address is not configured"));
    }
    if let Err(message) = check_custom_dns(&state.app, &pattern).await {
        return Err(ApiError::bad_request(message));
    }
    ensure_custom_certificate(&state.app, &pattern)
        .await
        .map_err(|message| ApiError::bad_request(&message))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_grants(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<GrantsBody>, ApiError> {
    let user = caller(&state, &headers).await?;
    let mut grants = state
        .app
        .store
        .list_grants()
        .await
        .map_err(ApiError::from)?;
    grants.retain(|grant| grant.user_name == user.name);
    Ok(Json(GrantsBody {
        grants: grants
            .into_iter()
            .map(|grant| GrantBody {
                pattern: grant.pattern,
                user: grant.user_name,
            })
            .collect(),
    }))
}

async fn remove_grant(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(body): Json<DomainName>,
) -> Result<StatusCode, ApiError> {
    let user = caller(&state, &headers).await?;
    if user.role != "admin" {
        let domains = state
            .app
            .store
            .list_domains(&user.id, false)
            .await
            .map_err(ApiError::from)?;
        let mut allowed = false;
        for domain in domains {
            if Store::domain_covers(&domain.pattern, &body.domain)
                && can_manage_project(&state.app.store, &user, &domain.project_id).await?
            {
                allowed = true;
                break;
            }
        }
        if !allowed {
            return Err(ApiError::forbidden("not allowed"));
        }
    }
    state
        .app
        .store
        .remove_grant(&body.domain)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_settings(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<SettingsBody>, ApiError> {
    require_instance_admin(&caller(&state, &headers).await?)?;
    Ok(Json(settings_body(&state).await?))
}

async fn save_settings(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(body): Json<SettingsBody>,
) -> Result<StatusCode, ApiError> {
    require_instance_admin(&caller(&state, &headers).await?)?;
    state
        .app
        .store
        .set_signup_enabled(body.signup_enabled)
        .await
        .map_err(ApiError::from)?;
    let password = if body.smtp_password.is_empty() {
        None
    } else {
        Some(body.smtp_password.as_str())
    };
    state
        .app
        .store
        .save_smtp(
            &body.smtp_host,
            body.smtp_port,
            &body.smtp_username,
            password,
            &body.smtp_from,
            &body.smtp_tls,
        )
        .await
        .map_err(ApiError::from)?;
    if !body.smtp_host.trim().is_empty() {
        let stored = state.app.store.smtp().await.map_err(ApiError::from)?;
        if let Some(smtp) = stored {
            crate::mail::probe(&smtp)
                .await
                .map_err(|err| ApiError::bad_request(&err.to_string()))?;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn check_smtp(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Json(body): Json<SettingsBody>,
) -> Result<StatusCode, ApiError> {
    require_instance_admin(&caller(&state, &headers).await?)?;
    if body.smtp_host.trim().is_empty() {
        return Err(ApiError::bad_request("smtp host is empty"));
    }
    let stored = state.app.store.smtp().await.map_err(ApiError::from)?;
    let password = if body.smtp_password.is_empty() {
        stored.map(|smtp| smtp.password).unwrap_or_default()
    } else {
        body.smtp_password
    };
    let settings = crate::accounts::SmtpSettings {
        host: body.smtp_host,
        port: body.smtp_port,
        username: body.smtp_username,
        password,
        from: body.smtp_from,
        tls: body.smtp_tls,
    };
    crate::mail::probe(&settings)
        .await
        .map_err(|err| ApiError::bad_request(&err.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn settings_body(state: &AdminState) -> Result<SettingsBody, ApiError> {
    let smtp = state.app.store.smtp().await.map_err(ApiError::from)?;
    let (host, port, username, from, tls) = match smtp {
        Some(smtp) => (smtp.host, smtp.port, smtp.username, smtp.from, smtp.tls),
        None => (
            String::new(),
            587,
            String::new(),
            String::new(),
            "starttls".to_string(),
        ),
    };
    Ok(SettingsBody {
        signup_enabled: state
            .app
            .store
            .signup_enabled()
            .await
            .map_err(ApiError::from)?,
        smtp_host: host,
        smtp_port: port,
        smtp_username: username,
        smtp_password: String::new(),
        smtp_from: from,
        smtp_tls: tls,
    })
}

async fn auth_body(
    state: &AdminState,
    user: &User,
    notice: Option<String>,
) -> Result<AuthBody, ApiError> {
    let token = state
        .app
        .store
        .create_session(&user.id)
        .await
        .map_err(ApiError::from)?;
    Ok(AuthBody {
        token,
        name: user.name.clone(),
        role: user.role.clone(),
        notice,
    })
}

async fn send_verification(app: &App, user: &User) -> Option<String> {
    let email = user.email.as_deref()?;
    let Ok(Some(smtp)) = app.store.smtp().await else {
        return Some(
            "Email is saved. It can be used to sign in after confirmation is configured."
                .to_string(),
        );
    };
    let Ok(token) = app.store.create_email_token(&user.id).await else {
        return Some("Account created, but the confirmation email could not be sent.".to_string());
    };
    let origin = if app.public_port == 443 {
        format!("https://{}", app.base_domain)
    } else {
        format!("https://{}:{}", app.base_domain, app.public_port)
    };
    let body = format!(
        "Confirm your echom account by opening this link:\n\n{origin}/verify/{token}\n\nIf you did not register, ignore this message.\n"
    );
    match crate::mail::send(&smtp, email, "Confirm your echom account", &body).await {
        Ok(()) => Some("Check your email to confirm the address.".to_string()),
        Err(_) => {
            Some("Account created, but the confirmation email could not be sent.".to_string())
        }
    }
}

async fn caller(state: &AdminState, headers: &HeaderMap) -> Result<User, ApiError> {
    let Some(token) = bearer(headers) else {
        return Err(ApiError::unauthorized());
    };
    match state
        .app
        .store
        .session_user(token)
        .await
        .map_err(ApiError::from)?
    {
        Some(user) => Ok(user),
        None => Err(ApiError::unauthorized()),
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
}

fn require_instance_admin(user: &User) -> Result<&User, ApiError> {
    if user.role == "admin" {
        Ok(user)
    } else {
        Err(ApiError::forbidden("not allowed"))
    }
}

async fn can_manage_project(
    store: &Store,
    user: &User,
    project_id: &str,
) -> Result<bool, ApiError> {
    if user.role == "admin" {
        return Ok(true);
    }
    let role = store
        .project_role(project_id, &user.id)
        .await
        .map_err(ApiError::from)?;
    Ok(role.as_deref() == Some("admin"))
}

fn user_body(user: User) -> UserBody {
    UserBody {
        name: user.name,
        email: user.email,
        role: user.role,
        ephemeral: user.ephemeral,
        email_verified: user.email_verified,
    }
}

fn domain_body(
    app: &App,
    domain: &Domain,
    grants: Vec<GrantBody>,
    members: Vec<String>,
    can_manage: bool,
) -> DomainBody {
    DomainBody {
        pattern: domain.pattern.clone(),
        project: domain.project_name.clone(),
        guide: domain_guide(app, &domain.pattern, can_manage),
        grants,
        members,
        can_manage,
    }
}

fn domain_guide(app: &App, pattern: &str, show_certificate: bool) -> DomainGuide {
    let server = format!("{}:{}", app.base_domain, app.public_port);
    let quoted = if pattern.starts_with("*.") {
        format!("'{pattern}'")
    } else {
        pattern.to_string()
    };
    let command = format!("echom http 3000 --domain {quoted}");
    let config = format!("server = \"{server}\"\ntoken = \"<authtoken>\"");
    let under_base = pattern.ends_with(&format!(".{}", app.base_domain));
    if under_base {
        return DomainGuide {
            records: Vec::new(),
            certificate: Vec::new(),
            note: format!(
                "This name is under {}. It is already on the certificate for *.{}, so no DNS record and no extra certificate are required. The agent still connects to {server}.",
                app.base_domain, app.base_domain
            ),
            command,
            config,
            issue: false,
            ready: true,
        };
    }
    let dns_name = pattern.to_string();
    let records = if app.public_ips.is_empty() {
        vec![DnsRecord {
            kind: "A".to_string(),
            name: dns_name,
            value: "public address is not configured".to_string(),
        }]
    } else {
        app.public_ips
            .iter()
            .map(|ip| DnsRecord {
                kind: if ip.is_ipv4() { "A" } else { "AAAA" }.to_string(),
                name: dns_name.clone(),
                value: ip.to_string(),
            })
            .collect()
    };
    let ready = app.certs.has_name(pattern);
    if app.acme.is_some() && !pattern.starts_with("*.") {
        let note = if ready {
            format!("The certificate for {pattern} is loaded. Press Refresh to check the A record again. The agent connects to {server}.")
        } else {
            format!("Add the A record, then press Refresh. echom checks that {pattern} points here and requests a certificate. The agent connects to {server}.")
        };
        return DomainGuide {
            records,
            certificate: Vec::new(),
            note,
            command,
            config,
            issue: true,
            ready,
        };
    }
    let dir = app.data_dir.join("custom-certs").join(pattern);
    let note = if pattern.starts_with("*.") {
        format!("echom does not issue {pattern}. The certificate files must already contain that name. Restart echom-server after saving them. The agent connects to {server}.")
    } else {
        format!("ACME is off. Save a certificate that contains {pattern}, then restart echom-server. The agent connects to {server}.")
    };
    let certificate = if show_certificate {
        vec![
            dir.join("cert.pem").display().to_string(),
            dir.join("key.pem").display().to_string(),
        ]
    } else {
        Vec::new()
    };
    DomainGuide {
        records,
        certificate,
        note,
        command,
        config,
        issue: false,
        ready,
    }
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    error: String,
}

impl ApiError {
    fn unauthorized() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: "unauthorized".to_string(),
        }
    }

    fn unauthorized_message(message: &str) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: message.to_string(),
        }
    }

    fn forbidden(message: &str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            error: message.to_string(),
        }
    }

    fn not_found(message: &str) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            error: message.to_string(),
        }
    }

    fn conflict(message: &str) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            error: message.to_string(),
        }
    }

    fn bad_request(message: &str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: message.to_string(),
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        let message = err.to_string();
        let status = if message.contains("invalid username")
            || message.contains("confirm this email")
        {
            StatusCode::UNAUTHORIZED
        } else if message.contains("not allowed") || message.contains("registration is disabled") {
            StatusCode::FORBIDDEN
        } else if message.contains("not found") || message.contains("not valid") {
            StatusCode::NOT_FOUND
        } else if message.contains("already") {
            StatusCode::CONFLICT
        } else {
            StatusCode::BAD_REQUEST
        };
        Self {
            status,
            error: message,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(ErrorBody { error: self.error })).into_response()
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Serialize)]
struct SetupStatus {
    setup_required: bool,
    signup_enabled: bool,
    base_domain: String,
}

#[derive(Deserialize)]
struct AccountForm {
    name: String,
    #[serde(default)]
    email: Option<String>,
    password: String,
}

#[derive(Deserialize)]
struct LoginBody {
    login: String,
    password: String,
}

#[derive(Serialize)]
struct AuthBody {
    token: String,
    name: String,
    role: String,
    notice: Option<String>,
}

#[derive(Serialize)]
struct MeBody {
    name: String,
    email: Option<String>,
    role: String,
    ephemeral: bool,
    email_verified: bool,
    base_domain: String,
    public_port: u16,
    projects: Vec<ProjectBody>,
}

#[derive(Deserialize)]
struct OwnPassword {
    current: String,
    password: String,
}

#[derive(Serialize)]
struct NoticeBody {
    notice: String,
}

#[derive(Serialize)]
struct SessionsBody {
    sessions: Vec<SessionBody>,
}

#[derive(Serialize)]
struct SessionBody {
    hostname: String,
    user: String,
    local: String,
    live: bool,
}

#[derive(Serialize)]
struct UsersBody {
    users: Vec<UserBody>,
}

#[derive(Serialize)]
struct UserBody {
    name: String,
    email: Option<String>,
    role: String,
    ephemeral: bool,
    email_verified: bool,
}

#[derive(Deserialize)]
struct CreateUser {
    name: String,
    #[serde(default)]
    email: Option<String>,
    password: String,
    role: String,
    #[serde(default)]
    ephemeral: bool,
}

#[derive(Deserialize)]
struct PasswordBody {
    password: String,
}

#[derive(Deserialize)]
struct RoleBody {
    role: String,
}

#[derive(Deserialize)]
struct EphemeralBody {
    enabled: bool,
}

#[derive(Serialize)]
struct TokensBody {
    tokens: Vec<TokenBody>,
}

#[derive(Serialize)]
struct TokenBody {
    id: String,
    name: String,
    created_at: String,
    revoked_at: Option<String>,
}

#[derive(Deserialize)]
struct CreateToken {
    name: String,
}

#[derive(Serialize)]
struct IssuedToken {
    token: String,
}

#[derive(Serialize)]
struct ProjectsBody {
    projects: Vec<ProjectBody>,
}

#[derive(Serialize)]
struct ProjectBody {
    id: String,
    name: String,
    role: String,
    members: Vec<MemberBody>,
}

#[derive(Serialize)]
struct MemberBody {
    name: String,
    role: String,
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

#[derive(Deserialize)]
struct MemberRequest {
    user: String,
    role: String,
}

#[derive(Deserialize)]
struct UserName {
    user: String,
}

#[derive(Serialize)]
struct DomainsBody {
    domains: Vec<DomainBody>,
}

#[derive(Serialize)]
struct DomainBody {
    pattern: String,
    project: String,
    guide: DomainGuide,
    grants: Vec<GrantBody>,
    members: Vec<String>,
    can_manage: bool,
}

#[derive(Serialize)]
struct DomainGuide {
    records: Vec<DnsRecord>,
    certificate: Vec<String>,
    note: String,
    command: String,
    config: String,
    issue: bool,
    ready: bool,
}

#[derive(Serialize)]
struct DnsRecord {
    #[serde(rename = "type")]
    kind: String,
    name: String,
    value: String,
}

#[derive(Deserialize)]
struct AddDomain {
    project_id: String,
    pattern: String,
}

#[derive(Deserialize)]
struct AssignDomain {
    domain: String,
    user: String,
    #[serde(default)]
    pattern: String,
}

#[derive(Deserialize)]
struct DomainName {
    domain: String,
}

#[derive(Serialize)]
struct PatternBody {
    pattern: String,
}

#[derive(Serialize)]
struct GrantsBody {
    grants: Vec<GrantBody>,
}

#[derive(Serialize, Clone)]
struct GrantBody {
    pattern: String,
    user: String,
}

#[derive(Serialize, Deserialize)]
struct SettingsBody {
    signup_enabled: bool,
    smtp_host: String,
    smtp_port: u16,
    smtp_username: String,
    #[serde(default)]
    smtp_password: String,
    smtp_from: String,
    smtp_tls: String,
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;
    use crate::router::Route;
    use echom_proto::Link;

    async fn state() -> AdminState {
        let store = Store::open("sqlite::memory:").await.unwrap();
        store.migrate().await.unwrap();
        let routes = crate::router::Router::default();
        routes
            .insert(
                "app.echom.test",
                Route {
                    user_id: "missing".to_string(),
                    session_id: "s".to_string(),
                    tunnel_id: "t".to_string(),
                    local_display: "127.0.0.1:3000".to_string(),
                    link: Link::inert(),
                    allow: Vec::new(),
                    node_id: String::new(),
                },
                std::time::Instant::now(),
            )
            .unwrap();
        AdminState {
            app: App::for_admin_tests(store, routes),
        }
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<&str>,
    ) -> Response {
        let mut request = Request::builder().method(method).uri(uri);
        if !token.is_empty() {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = if let Some(body) = body {
            request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        } else {
            request.body(Body::empty()).unwrap()
        };
        app.clone().oneshot(request).await.unwrap()
    }

    async fn json(response: Response) -> Value {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn the_panel_starts_without_an_administrator() {
        let app = router(state().await);
        let page = call(&app, "GET", "/", "", None).await;
        assert_eq!(page.status(), StatusCode::OK);
        let html = String::from_utf8(
            page.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("id=\"root\""));

        let denied = call(&app, "GET", "/api/users", "", None).await;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

        let setup = json(
            call(
                &app,
                "POST",
                "/api/setup",
                "",
                Some(r#"{"name":"ada","email":"ada@example.com","password":"password1"}"#),
            )
            .await,
        )
        .await;
        let ada = setup["token"].as_str().unwrap();
        let again = call(
            &app,
            "POST",
            "/api/setup",
            "",
            Some(r#"{"name":"eve","password":"password1"}"#),
        )
        .await;
        assert_eq!(again.status(), StatusCode::CONFLICT);

        let project = json(
            call(
                &app,
                "POST",
                "/api/projects",
                ada,
                Some(r#"{"name":"shop"}"#),
            )
            .await,
        )
        .await;
        let project_id = project["id"].as_str().unwrap();
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/users",
                ada,
                Some(r#"{"name":"bob","password":"password1","role":"user"}"#),
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        let members = format!("/api/projects/{project_id}/members");
        assert_eq!(
            call(
                &app,
                "POST",
                &members,
                ada,
                Some(r#"{"user":"bob","role":"admin"}"#),
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        let bob = json(
            call(
                &app,
                "POST",
                "/api/login",
                "",
                Some(r#"{"login":"bob","password":"password1"}"#),
            )
            .await,
        )
        .await["token"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/users/bob/password",
                ada,
                Some(r#"{"password":"password2"}"#),
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/login",
                "",
                Some(r#"{"login":"bob","password":"password2"}"#),
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "GET", "/api/users", &bob, None).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/domains",
                &bob,
                Some(&format!(
                    r#"{{"project_id":"{project_id}","pattern":"*.example.com"}}"#
                )),
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/users",
                ada,
                Some(r#"{"name":"cara","password":"password1","role":"user"}"#),
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &members,
                &bob,
                Some(r#"{"user":"cara","role":"admin"}"#),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "POST",
                &members,
                &bob,
                Some(r#"{"user":"cara","role":"member"}"#),
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/domains/assign",
                &bob,
                Some(r#"{"domain":"*.example.com","user":"cara","pattern":"*.example.com"}"#),
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        let cara = json(
            call(
                &app,
                "POST",
                "/api/login",
                "",
                Some(r#"{"login":"cara","password":"password1"}"#),
            )
            .await,
        )
        .await["token"]
            .as_str()
            .unwrap()
            .to_string();
        let grants = json(call(&app, "GET", "/api/grants", &cara, None).await).await;
        assert_eq!(grants["grants"][0]["pattern"], "*.example.com");
        let issued = json(
            call(
                &app,
                "POST",
                "/api/tokens",
                &cara,
                Some(r#"{"name":"laptop"}"#),
            )
            .await,
        )
        .await;
        assert!(issued["token"].as_str().unwrap().starts_with("ehm_"));
        let sessions = json(call(&app, "GET", "/api/sessions", ada, None).await).await;
        assert_eq!(sessions["sessions"][0]["hostname"], "app.echom.test");

        assert_eq!(
            call(
                &app,
                "POST",
                "/api/settings",
                ada,
                Some(r#"{"signup_enabled":false,"smtp_host":"","smtp_port":587,"smtp_username":"","smtp_password":"","smtp_from":"","smtp_tls":"plain"}"#),
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/register",
                "",
                Some(r#"{"name":"nope","password":"password1"}"#),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = std::sync::Arc::new(tokio::sync::Mutex::new(String::new()));
        let sink_body = received.clone();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let sink_body = sink_body.clone();
                tokio::spawn(async move {
                    let mut socket = tokio::io::BufReader::new(socket);
                    let mut line = String::new();
                    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
                    socket.write_all(b"220 localhost\r\n").await.unwrap();
                    loop {
                        line.clear();
                        if socket.read_line(&mut line).await.unwrap() == 0 {
                            break;
                        }
                        let upper = line.to_ascii_uppercase();
                        if upper.starts_with("DATA") {
                            socket.write_all(b"354 go\r\n").await.unwrap();
                            let mut message = String::new();
                            loop {
                                line.clear();
                                socket.read_line(&mut line).await.unwrap();
                                if line.trim() == "." {
                                    break;
                                }
                                message.push_str(&line);
                            }
                            *sink_body.lock().await = message;
                            socket.write_all(b"250 queued\r\n").await.unwrap();
                        } else if upper.starts_with("QUIT") {
                            socket.write_all(b"221 bye\r\n").await.unwrap();
                            break;
                        } else {
                            socket.write_all(b"250 ok\r\n").await.unwrap();
                        }
                    }
                });
            }
        });
        let settings = format!(
            r#"{{"signup_enabled":true,"smtp_host":"127.0.0.1","smtp_port":{port},"smtp_username":"","smtp_password":"","smtp_from":"panel@example.com","smtp_tls":"plain"}}"#
        );
        assert_eq!(
            call(&app, "POST", "/api/settings", ada, Some(&settings))
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        let registered = call(
            &app,
            "POST",
            "/api/register",
            "",
            Some(r#"{"name":"dora","email":"dora@example.com","password":"password1"}"#),
        )
        .await;
        assert_eq!(registered.status(), StatusCode::CREATED);
        let mail = received.lock().await.clone();
        let link = mail
            .split_whitespace()
            .find(|part| part.contains("/verify/"))
            .unwrap();
        let token = link.rsplit('/').next().unwrap().trim();
        let confirmed = call(&app, "GET", &format!("/verify/{token}"), "", None).await;
        assert_eq!(confirmed.status(), StatusCode::OK);
        assert!(String::from_utf8(
            confirmed
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec()
        )
        .unwrap()
        .contains("Email confirmed"));
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/login",
                "",
                Some(r#"{"login":"dora@example.com","password":"password1"}"#),
            )
            .await
            .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn the_domain_guide_lists_the_address_and_certificate_files() {
        let mut app = state().await.app;
        app.public_ips = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        app.data_dir = std::path::PathBuf::from("/var/lib/echom");
        let guide = domain_guide(&app, "preview.example.com", true);
        assert_eq!(guide.records[0].kind, "A");
        assert_eq!(guide.records[0].name, "preview.example.com");
        assert_eq!(guide.records[0].value, "203.0.113.10");
        assert_eq!(guide.records[1].kind, "AAAA");
        assert_eq!(guide.records[1].value, "2001:db8::1");
        assert_eq!(
            guide.certificate,
            vec![
                "/var/lib/echom/custom-certs/preview.example.com/cert.pem".to_string(),
                "/var/lib/echom/custom-certs/preview.example.com/key.pem".to_string(),
            ]
        );
        assert_eq!(
            guide.command,
            "echom http 3000 --domain preview.example.com"
        );
        assert!(guide.config.contains("server = \"echom.test:443\""));
        assert!(!guide.issue);
        app.acme = Some(crate::config::AcmeConfig {
            directory: "https://acme.example/directory".to_string(),
            contact: "mailto:admin@example.com".to_string(),
            http_listen: None,
            names: Vec::new(),
            dns: None,
            prepare: None,
        });
        let issued = domain_guide(&app, "preview.example.com", true);
        assert!(issued.issue);
        assert!(!issued.ready);
        assert!(issued.certificate.is_empty());
        assert!(issued.note.contains("Refresh"));
        let wildcard = domain_guide(&app, "*.example.com", true);
        assert_eq!(wildcard.records[0].name, "*.example.com");
        assert!(!wildcard.issue);
        let owned = domain_guide(&app, "app.echom.test", true);
        let hidden = domain_guide(&app, "preview.example.com", false);
        assert!(hidden.certificate.is_empty());
        assert!(owned.records.is_empty());
        assert!(owned.certificate.is_empty());
        assert!(!owned.issue);
    }

    #[tokio::test]
    async fn refresh_checks_dns_before_requesting_a_certificate() {
        let mut admin = state().await;
        admin.app.public_ips = vec!["203.0.113.10".parse().unwrap()];
        admin.app.acme = Some(crate::config::AcmeConfig {
            directory: "https://acme.example/directory".to_string(),
            contact: "mailto:admin@example.com".to_string(),
            http_listen: None,
            names: Vec::new(),
            dns: None,
            prepare: Some("/usr/bin/false".to_string()),
        });
        let app = router(admin);
        let ada = json(
            call(
                &app,
                "POST",
                "/api/setup",
                "",
                Some(r#"{"name":"ada","password":"password1"}"#),
            )
            .await,
        )
        .await["token"]
            .as_str()
            .unwrap()
            .to_string();
        let project_id = json(
            call(
                &app,
                "POST",
                "/api/projects",
                &ada,
                Some(r#"{"name":"shop"}"#),
            )
            .await,
        )
        .await["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/domains",
                &ada,
                Some(&format!(
                    r#"{{"project_id":"{project_id}","pattern":"preview.invalid"}}"#
                )),
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        let refused = json(
            call(
                &app,
                "POST",
                "/api/domains/refresh",
                &ada,
                Some(r#"{"domain":"preview.invalid"}"#),
            )
            .await,
        )
        .await;
        assert_eq!(refused["error"], "could not resolve hostname");
        let wildcard = json(
            call(
                &app,
                "POST",
                "/api/domains",
                &ada,
                Some(&format!(
                    r#"{{"project_id":"{project_id}","pattern":"*.example.com"}}"#
                )),
            )
            .await,
        )
        .await;
        assert!(wildcard.get("pattern").is_some());
        let blocked = json(
            call(
                &app,
                "POST",
                "/api/domains/refresh",
                &ada,
                Some(r#"{"domain":"*.example.com"}"#),
            )
            .await,
        )
        .await;
        assert_eq!(
            blocked["error"],
            "echom does not issue a wildcard certificate"
        );
    }

    #[tokio::test]
    async fn disconnecting_a_domain_or_member_drops_the_grant() {
        let app = router(state().await);
        let ada = json(
            call(
                &app,
                "POST",
                "/api/setup",
                "",
                Some(r#"{"name":"ada","password":"password1"}"#),
            )
            .await,
        )
        .await["token"]
            .as_str()
            .unwrap()
            .to_string();
        let me = json(call(&app, "GET", "/api/me", &ada, None).await).await;
        assert_eq!(me["ephemeral"], false);
        assert_eq!(me["public_port"], 443);
        let project_id = json(
            call(
                &app,
                "POST",
                "/api/projects",
                &ada,
                Some(r#"{"name":"shop"}"#),
            )
            .await,
        )
        .await["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/users",
                &ada,
                Some(r#"{"name":"bob","password":"password1","role":"user"}"#),
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        let members = format!("/api/projects/{project_id}/members");
        assert_eq!(
            call(
                &app,
                "POST",
                &members,
                &ada,
                Some(r#"{"user":"bob","role":"member"}"#),
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        for pattern in ["*.example.com", "preview.example.com", "app.echom.test"] {
            assert_eq!(
                call(
                    &app,
                    "POST",
                    "/api/domains",
                    &ada,
                    Some(&format!(
                        r#"{{"project_id":"{project_id}","pattern":"{pattern}"}}"#
                    )),
                )
                .await
                .status(),
                StatusCode::CREATED
            );
        }
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/domains/assign",
                &ada,
                Some(r#"{"domain":"preview.example.com","user":"ada","pattern":"preview.example.com"}"#),
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/domains/assign",
                &ada,
                Some(r#"{"domain":"*.example.com","user":"bob","pattern":"shop.example.com"}"#),
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/domains/assign",
                &ada,
                Some(r#"{"domain":"app.echom.test","user":"bob","pattern":"app.echom.test"}"#),
            )
            .await
            .status(),
            StatusCode::CREATED
        );
        let domains = json(call(&app, "GET", "/api/domains", &ada, None).await).await;
        let wildcard = domains["domains"]
            .as_array()
            .unwrap()
            .iter()
            .find(|domain| domain["pattern"] == "*.example.com")
            .unwrap();
        let listed: Vec<&str> = wildcard["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|grant| grant["pattern"].as_str().unwrap())
            .collect();
        assert_eq!(listed, vec!["shop.example.com"]);
        let admin_grants = json(call(&app, "GET", "/api/grants", &ada, None).await).await;
        let own: Vec<&str> = admin_grants["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|grant| grant["pattern"].as_str().unwrap())
            .collect();
        assert_eq!(own, vec!["preview.example.com"]);

        assert_eq!(
            call(
                &app,
                "POST",
                "/api/domains/remove",
                &ada,
                Some(r#"{"domain":"app.echom.test"}"#),
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        let bob = json(
            call(
                &app,
                "POST",
                "/api/login",
                "",
                Some(r#"{"login":"bob","password":"password1"}"#),
            )
            .await,
        )
        .await["token"]
            .as_str()
            .unwrap()
            .to_string();
        let bob_grants = json(call(&app, "GET", "/api/grants", &bob, None).await).await;
        let bob_names: Vec<&str> = bob_grants["grants"]
            .as_array()
            .unwrap()
            .iter()
            .map(|grant| grant["pattern"].as_str().unwrap())
            .collect();
        assert_eq!(bob_names, vec!["shop.example.com"]);

        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/api/projects/{project_id}/members/remove"),
                &ada,
                Some(r#"{"user":"bob"}"#),
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        let bob_grants = json(call(&app, "GET", "/api/grants", &bob, None).await).await;
        assert!(bob_grants["grants"].as_array().unwrap().is_empty());
    }
}
