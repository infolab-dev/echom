//! Admin UI served on the base-domain apex.
//!
//! Tunnel hostnames still splice bytes. This module runs only when the client
//! SNI is the apex and `admin_token` is configured.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;

use crate::serve::App;

const INDEX: &str = include_str!("../admin/index.html");

#[derive(Clone)]
struct AdminState {
    app: App,
    token: Arc<str>,
}

pub async fn serve(tls: TlsStream<TcpStream>, app: App) -> anyhow::Result<()> {
    let Some(token) = app.admin_token.clone() else {
        return Ok(());
    };
    let router = router(AdminState {
        app,
        token: Arc::from(token),
    });
    let io = TokioIo::new(tls);
    http1::Builder::new()
        .serve_connection(io, hyper_util::service::TowerToHyperService::new(router))
        .await
        .map_err(|err| anyhow::anyhow!("admin connection failed: {err}"))?;
    Ok(())
}

fn router(state: AdminState) -> Router {
    let guarded = Router::new()
        .route("/api/sessions", get(sessions))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/users/{name}/ephemeral", post(set_ephemeral))
        .route("/api/users/{name}/tokens", post(create_token))
        .route("/api/grants", get(list_grants).post(add_grant))
        .route("/api/grants/remove", post(remove_grant))
        .layer(middleware::from_fn_with_state(state.clone(), require_admin));
    Router::new()
        .route("/", get(index))
        .route("/api/login", post(login))
        .merge(guarded)
        .fallback(fallback)
        .with_state(state)
}

async fn index() -> Html<&'static str> {
    Html(INDEX)
}

async fn fallback(request: Request<Body>) -> Response {
    if request.uri().path().starts_with("/api/") {
        return ApiError::not_found("not found").into_response();
    }
    Html(INDEX).into_response()
}

async fn require_admin(
    State(state): State<AdminState>,
    headers: HeaderMap,
    request: Request<Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("");
    if !constant_time_eq(presented.as_bytes(), state.token.as_bytes()) {
        return Err(ApiError::unauthorized());
    }
    Ok(next.run(request).await)
}

async fn login(
    State(state): State<AdminState>,
    Json(body): Json<LoginBody>,
) -> Result<StatusCode, ApiError> {
    if constant_time_eq(body.token.as_bytes(), state.token.as_bytes()) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::unauthorized())
    }
}

async fn sessions(State(state): State<AdminState>) -> Result<Json<SessionsBody>, ApiError> {
    let users = state.app.store.list_users().await.map_err(ApiError::from)?;
    let now = std::time::Instant::now();
    let mut listed = state.app.router.list(now);
    listed.extend(state.app.tcp.list(now));
    let sessions = listed
        .into_iter()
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
    Ok(Json(SessionsBody {
        base_domain: state.app.base_domain.clone(),
        sessions,
    }))
}

async fn list_users(State(state): State<AdminState>) -> Result<Json<UsersBody>, ApiError> {
    let users = state
        .app
        .store
        .list_users()
        .await
        .map_err(ApiError::from)?
        .into_iter()
        .map(|user| UserBody {
            name: user.name,
            ephemeral: user.ephemeral,
        })
        .collect();
    Ok(Json(UsersBody { users }))
}

async fn create_user(
    State(state): State<AdminState>,
    Json(body): Json<CreateUser>,
) -> Result<(StatusCode, Json<UserBody>), ApiError> {
    let user = state
        .app
        .store
        .create_user(&body.name, body.ephemeral)
        .await
        .map_err(ApiError::from)?;
    Ok((
        StatusCode::CREATED,
        Json(UserBody {
            name: user.name,
            ephemeral: user.ephemeral,
        }),
    ))
}

async fn set_ephemeral(
    State(state): State<AdminState>,
    Path(name): Path<String>,
    Json(body): Json<EphemeralBody>,
) -> Result<StatusCode, ApiError> {
    state
        .app
        .store
        .set_ephemeral(&name, body.enabled)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_token(
    State(state): State<AdminState>,
    Path(name): Path<String>,
    Json(body): Json<CreateToken>,
) -> Result<(StatusCode, Json<IssuedToken>), ApiError> {
    let token = state
        .app
        .store
        .create_token(&name, &body.name)
        .await
        .map_err(ApiError::from)?;
    Ok((StatusCode::CREATED, Json(IssuedToken { token })))
}

async fn list_grants(State(state): State<AdminState>) -> Result<Json<GrantsBody>, ApiError> {
    let grants = state
        .app
        .store
        .list_grants()
        .await
        .map_err(ApiError::from)?
        .into_iter()
        .map(|grant| GrantBody {
            pattern: grant.pattern,
            user: grant.user_name,
        })
        .collect();
    Ok(Json(GrantsBody { grants }))
}

async fn add_grant(
    State(state): State<AdminState>,
    Json(body): Json<GrantRequest>,
) -> Result<(StatusCode, Json<GrantBody>), ApiError> {
    let grant = state
        .app
        .store
        .add_grant(&body.user, &body.domain)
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

async fn remove_grant(
    State(state): State<AdminState>,
    Json(body): Json<RemoveGrant>,
) -> Result<StatusCode, ApiError> {
    state
        .app
        .store
        .remove_grant(&body.domain)
        .await
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = left.len() ^ right.len();
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= (*a ^ *b) as usize;
    }
    diff == 0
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

    fn not_found(message: &str) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            error: message.to_string(),
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        let message = err.to_string();
        let status = if message.contains("not found") {
            StatusCode::NOT_FOUND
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

#[derive(Deserialize)]
struct LoginBody {
    token: String,
}

#[derive(Serialize)]
struct SessionsBody {
    base_domain: String,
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
    ephemeral: bool,
}

#[derive(Deserialize)]
struct CreateUser {
    name: String,
    ephemeral: bool,
}

#[derive(Deserialize)]
struct EphemeralBody {
    enabled: bool,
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
struct GrantsBody {
    grants: Vec<GrantBody>,
}

#[derive(Serialize)]
struct GrantBody {
    pattern: String,
    user: String,
}

#[derive(Deserialize)]
struct GrantRequest {
    user: String,
    domain: String,
}

#[derive(Deserialize)]
struct RemoveGrant {
    domain: String,
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::router::Route;
    use crate::store::Store;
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
            token: Arc::from("secret"),
        }
    }

    async fn body_text(response: Response) -> String {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn admin_requires_the_token_and_manages_users() {
        let app = router(state().await);
        let denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/users")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

        let created = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/users")
                    .header(header::AUTHORIZATION, "Bearer secret")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"name":"alice","ephemeral":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);

        let listed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/sessions")
                    .header(header::AUTHORIZATION, "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(listed.status(), StatusCode::OK);
        assert!(body_text(listed).await.contains("app.echom.test"));

        let page = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        assert!(body_text(page).await.contains("Admin token"));
    }
}
