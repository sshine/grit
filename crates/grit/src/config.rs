use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::auth::OidcVerifier;
use crate::enroute::EnrouteBackend;
use crate::hook_sig::load_hook_keys;
use crate::server::{AppState, OidcPublicConfig};
use crate::store::{BootstrapConfig, Store};

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub bind: SocketAddr,
    pub database: PathBuf,
    pub public_url: String,
    pub hook_endpoint_url: String,
    pub hook_signing_keys: Vec<PathBuf>,
    pub oidc_issuer: String,
    pub oidc_client_id: String,
    pub oidc_audience: String,
    pub oidc_jwks_url: Option<String>,
    pub oidc_roles_claim: String,
    pub oidc_groups_claim: String,
    pub enroute_url: String,
    pub bootstrap: Option<PathBuf>,
}

impl ServerConfig {
    pub fn bootstrap_config(&self) -> Result<Option<BootstrapConfig>, String> {
        let Some(path) = &self.bootstrap else {
            return Ok(None);
        };
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("read bootstrap config {}: {error}", path.display()))?;
        let config: BootstrapConfig = serde_json::from_str(&text)
            .map_err(|error| format!("parse bootstrap config {}: {error}", path.display()))?;
        Ok(Some(config))
    }

    pub fn build_state(&self) -> Result<AppState, String> {
        let store = Arc::new(
            Store::open(&self.database).map_err(|error| format!("open database: {error}"))?,
        );
        if let Some(bootstrap) = self.bootstrap_config()? {
            store
                .apply_bootstrap(&bootstrap)
                .map_err(|error| format!("apply bootstrap policy: {error}"))?;
        }
        let hook_keys = load_hook_keys(&self.hook_signing_keys)
            .map_err(|error| format!("load hook verifying keys: {error}"))?;
        let verifier = Arc::new(OidcVerifier::new(
            self.oidc_issuer.clone(),
            self.oidc_audience.clone(),
            self.oidc_jwks_url.clone(),
            self.oidc_roles_claim.clone(),
            self.oidc_groups_claim.clone(),
        ));
        let backend = Arc::new(
            EnrouteBackend::connect_lazy(&self.enroute_url)
                .map_err(|error| format!("configure Enroute client: {error}"))?,
        );
        AppState::new(
            store,
            verifier,
            backend,
            hook_keys,
            &self.hook_endpoint_url,
            self.public_url.clone(),
            OidcPublicConfig {
                issuer: self.oidc_issuer.clone(),
                client_id: self.oidc_client_id.clone(),
                audience: self.oidc_audience.clone(),
            },
        )
    }
}
