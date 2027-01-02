//! Whittle: a stand-alone capability token issuance and attenuation service.
//!
//! The crate exposes a library (`Whittle`, `Store`, capability/schema/token
//! types) and an Axum HTTP router (`build_router`). See `docs/whittle.md`.

pub mod capability;
pub mod config;
pub mod core;
pub mod metrics;
pub mod oidc;
pub mod schema;
pub mod server;
pub mod store;
pub mod token;
pub mod ui;
pub mod util;

pub use capability::{Capability, DELEGATION_CAPABILITY, glob_contains};
pub use config::{Cli, Command, ServeArgs, run};
pub use core::{
    DEFAULT_MAX_DEPTH, DEFAULT_MAX_TTL_SECONDS, DEFAULT_TTL_SECONDS, ExchangeRequest,
    ExchangeResponse, IssueRequest, IssueResponse, Whittle, WhittleError,
};
pub use oidc::OidcConfig;
pub use schema::{ConstraintKind, Schema, check_attenuation};
pub use server::{AppState, build_router};
pub use store::{ServiceRecord, Store, TokenRecord};
pub use token::{Act, Audience, Claims, KeyPair};
pub use ui::UiConfig;
