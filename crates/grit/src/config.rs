use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::auth::OidcVerifier;
use crate::config_files::RootConfigFile;
use crate::enroute::EnrouteBackend;
use crate::hook_sig::load_hook_keys;
use crate::releases::AssetStore;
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
    pub defaults: Option<PathBuf>,
    pub asset_max_bytes: u64,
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

    pub fn defaults_config(&self) -> Result<RootConfigFile, String> {
        let Some(path) = &self.defaults else {
            return Ok(RootConfigFile::default());
        };
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("read Helm defaults {}: {error}", path.display()))?;
        toml::from_str(&text)
            .map_err(|error| format!("parse Helm defaults {}: {error}", path.display()))
    }

    pub async fn register_whittle_schema(&self) -> Result<(), String> {
        let Some(config) = crate::whittle::WhittleConfig::from_env() else {
            return Ok(());
        };
        let client = crate::whittle::WhittleClient::new(config)
            .map_err(|error| format!("configure Whittle client: {error}"))?;
        client
            .register_schema(&crate::whittle::grit_capability_schema())
            .await
            .map_err(|error| format!("register Grit capability schema with Whittle: {error}"))?;
        Ok(())
    }

    pub fn build_state(&self) -> Result<AppState, String> {
        let store = Arc::new(
            Store::open(&self.database).map_err(|error| format!("open database: {error}"))?,
        );
        let asset_dir = self
            .database
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("assets");
        let assets = AssetStore::new(asset_dir, self.asset_max_bytes)?;
        let hook_keys = load_hook_keys(&self.hook_signing_keys)
            .map_err(|error| format!("load hook verifying keys: {error}"))?;
        let verifier = Arc::new(OidcVerifier::new(
            self.oidc_issuer.clone(),
            self.oidc_audience.clone(),
            self.oidc_jwks_url.clone(),
            self.oidc_roles_claim.clone(),
            self.oidc_groups_claim.clone(),
        ));
        let mut job_token_issuer: Option<Arc<dyn crate::ci::local::JobTokenIssuer>> = None;
        let verifier: Arc<dyn crate::auth::TokenVerifier> =
            if let Some(whittle_config) = crate::whittle::WhittleConfig::from_env() {
                let audience = whittle_config.audience.clone();
                let client = crate::whittle::WhittleClient::new(whittle_config.clone())
                    .map_err(|error| format!("configure Whittle job token issuer: {error}"))?;
                job_token_issuer = Some(Arc::new(crate::ci::local::WhittleJobTokenIssuer::new(
                    client,
                    audience,
                    Some(whittle_config.base_url.clone()),
                )));
                let whittle = Arc::new(
                    crate::whittle::WhittleVerifier::new(whittle_config)
                        .map_err(|error| format!("configure Whittle verifier: {error}"))?,
                );
                Arc::new(crate::whittle::LayeredVerifier::new(
                    verifier,
                    Some(whittle),
                ))
            } else {
                verifier
            };
        let backend = Arc::new(
            EnrouteBackend::connect_lazy(&self.enroute_url)
                .map_err(|error| format!("configure Enroute client: {error}"))?,
        );
        let state = AppState::new(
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
            self.defaults_config()?,
            assets,
        )?;
        Ok(match job_token_issuer {
            Some(issuer) => state.with_job_token_issuer(issuer),
            None => state,
        })
    }
}
