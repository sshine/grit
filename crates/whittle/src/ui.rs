//! Server-rendered OIDC-protected overview UI for Whittle.

use axum::Router;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use url::form_urlencoded;

use crate::oidc::{OidcConfig, pkce_challenge};
use crate::schema::Schema;
use crate::server::AppState;
use crate::store::{
    LoginState, ServiceOverview, SessionRecord, TokenCounts, TokenFilter, TokenRecord, TokenStatus,
};
use crate::util;

const SITE_CSS: &str = include_str!("../assets/site.css");
const SESSION_COOKIE: &str = "whittle_session";
const STATE_COOKIE: &str = "whittle_oidc_state";
const SESSION_TTL_SECONDS: u64 = 12 * 60 * 60;
const LOGIN_STATE_TTL_SECONDS: u64 = 10 * 60;
const TOKEN_PAGE_SIZE: u64 = 50;
const REVOCATION_PAGE_SIZE: u64 = 50;

/// Browser UI configuration. The OIDC client secret stays server-side.
#[derive(Clone)]
pub struct UiConfig {
    pub oidc: OidcConfig,
}

/// Build the UI routes. Protected pages require a valid browser session.
pub fn routes(state: AppState) -> Router<AppState> {
    let protected = Router::new()
        .route("/", get(overview))
        .route("/services", get(services_page))
        .route("/services/{name}", get(service_detail))
        .route("/capabilities", get(capabilities_page))
        .route("/tokens", get(tokens_page))
        .route("/tokens/{jti}", get(token_detail))
        .route("/revocations", get(revocations_page))
        .route("/logout", post(logout))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));
    Router::new()
        .route("/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/ui/site.css", get(site_css))
        .merge(protected)
}

#[derive(Clone)]
struct UiSession {
    record: SessionRecord,
}

mod auth;
mod pages;

use auth::*;
use pages::*;
