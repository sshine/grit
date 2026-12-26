//! OIDC profile enrichment and avatar caching.
//!
//! ZITADEL's JWT access tokens carry the subject but normally omit profile
//! claims such as the user's name and picture. Once the login requests the
//! `profile` and `email` scopes, the UserInfo endpoint exposes them. Grit
//! caches that profile in SQLite and refreshes it periodically so changed
//! avatars eventually appear without probing the provider on every request.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::auth::TokenVerifier;
use crate::model::Identity;
use crate::store::{ProfileRecord, Store};

/// How long a cached OIDC profile/avatar is considered fresh.
pub const PROFILE_REFRESH_SECS: i64 = 15 * 60;
const MAX_AVATAR_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct ProfileClaims {
    pub name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub preferred_username: Option<String>,
    pub nickname: Option<String>,
    pub email: Option<String>,
    pub picture: Option<String>,
}

impl ProfileClaims {
    pub fn fill_from_extra(&mut self, extra: &BTreeMap<String, Value>) {
        let read = |keys: &[&str]| {
            keys.iter().find_map(|key| {
                extra
                    .get(*key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
            })
        };
        if self.name.is_none() {
            self.name = read(&[
                "urn:zitadel:iam:user:display_name",
                "urn:zitadel:iam:user:name",
            ]);
        }
        if self.given_name.is_none() {
            self.given_name = read(&["urn:zitadel:iam:user:given_name"]);
        }
        if self.family_name.is_none() {
            self.family_name = read(&["urn:zitadel:iam:user:family_name"]);
        }
        if self.preferred_username.is_none() {
            self.preferred_username = read(&[
                "urn:zitadel:iam:user:preferred_username",
                "urn:zitadel:iam:user:username",
            ]);
        }
        if self.nickname.is_none() {
            self.nickname = read(&["urn:zitadel:iam:user:nickname"]);
        }
        if self.email.is_none() {
            self.email = read(&["urn:zitadel:iam:user:email"]);
        }
        if self.picture.is_none() {
            self.picture = read(&[
                "urn:zitadel:iam:user:picture",
                "urn:zitadel:iam:user:avatar_url",
                "urn:zitadel:iam:user:avatar",
            ]);
        }
    }

    /// Full name from the OIDC profile claims, without falling back to the
    /// username or nickname.
    pub fn full_name(&self) -> Option<String> {
        clean(self.name.as_deref()).or_else(|| {
            match (
                clean(self.given_name.as_deref()),
                clean(self.family_name.as_deref()),
            ) {
                (Some(given), Some(family)) => Some(format!("{given} {family}")),
                (Some(given), None) => Some(given),
                (None, Some(family)) => Some(family),
                (None, None) => None,
            }
        })
    }

    pub fn display_name(&self) -> Option<String> {
        self.full_name()
            .or_else(|| clean(self.preferred_username.as_deref()))
            .or_else(|| clean(self.nickname.as_deref()))
    }

    pub fn username(&self) -> Option<String> {
        clean(self.preferred_username.as_deref()).or_else(|| clean(self.nickname.as_deref()))
    }

    pub fn email(&self) -> Option<String> {
        clean(self.email.as_deref())
    }

    pub fn picture_url(&self) -> Option<String> {
        clean(self.picture.as_deref())
    }

    pub fn has_profile_data(&self) -> bool {
        self.display_name().is_some()
            || self.username().is_some()
            || self.email().is_some()
            || self.picture_url().is_some()
    }
}

fn clean(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

pub fn avatar_key(issuer: &str, subject: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(issuer.as_bytes());
    hasher.update([0]);
    hasher.update(subject.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub struct ProfileService {
    http: reqwest::Client,
}

impl Default for ProfileService {
    fn default() -> Self {
        Self::new()
    }
}

impl ProfileService {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { http }
    }

    pub async fn enrich(
        &self,
        store: &Store,
        verifier: &dyn TokenVerifier,
        token: &str,
        mut identity: Identity,
    ) -> Identity {
        if identity.anonymous {
            return identity;
        }
        let now = unix_now();
        let existing = store
            .find_profile(&identity.issuer, &identity.subject)
            .ok()
            .flatten();
        if let Some(record) = &existing {
            let cached_name = clean(record.display_name.as_deref());
            let current_name = clean(identity.name.as_deref());
            let current_username = clean(identity.preferred_username.as_deref());
            // A token may expose only `preferred_username`, which the verifier
            // puts in `name` as a fallback. Prefer the cached full name when it
            // is richer than that username fallback.
            let name_is_username_fallback =
                current_name.is_some() && current_name == current_username;
            if current_name.is_none()
                || (name_is_username_fallback
                    && cached_name.is_some()
                    && cached_name != current_name)
            {
                identity.name = record.display_name.clone();
            }
            if clean(identity.email.as_deref()).is_none() {
                identity.email = record.email.clone();
            }
            if clean(identity.preferred_username.as_deref()).is_none() {
                identity.preferred_username = record.preferred_username.clone();
            }
            if clean(identity.picture_url.as_deref()).is_none() {
                identity.picture_url = record.picture_url.clone();
            }
            identity.avatar_key = record.avatar_key.clone();
        }
        if !verifier.enriches_profile() {
            return identity;
        }
        let stale = existing
            .as_ref()
            .is_none_or(|record| now.saturating_sub(record.fetched_at) >= PROFILE_REFRESH_SECS);
        if !stale {
            return identity;
        }

        let claims = verifier
            .fetch_profile(token, &identity.subject)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let has_profile_data = claims.has_profile_data();
        let claims_username = claims.username();
        let current_name = clean(identity.name.as_deref());
        let current_username = clean(identity.preferred_username.as_deref());
        let current_name_is_username_fallback =
            current_name.is_some() && current_name == current_username;
        let existing_name = existing
            .as_ref()
            .and_then(|record| clean(record.display_name.as_deref()));
        let display_name = claims
            .full_name()
            .or_else(|| {
                current_name
                    .clone()
                    .filter(|_| !current_name_is_username_fallback)
            })
            .or_else(|| {
                existing_name
                    .clone()
                    .filter(|name| claims_username.as_deref() != Some(name.as_str()))
            })
            .or_else(|| claims.display_name())
            .or(existing_name)
            .or(current_name);
        let preferred_username = claims
            .username()
            .or_else(|| {
                existing
                    .as_ref()
                    .and_then(|record| record.preferred_username.clone())
            })
            .or_else(|| clean(identity.preferred_username.as_deref()));
        let email = claims
            .email()
            .or_else(|| existing.as_ref().and_then(|record| record.email.clone()))
            .or_else(|| clean(identity.email.as_deref()));
        let picture_url = if has_profile_data {
            claims
                .picture_url()
                .and_then(|url| normalize_picture_url(&identity.issuer, &url))
        } else {
            existing
                .as_ref()
                .and_then(|record| record.picture_url.clone())
                .or_else(|| {
                    identity
                        .picture_url
                        .as_deref()
                        .and_then(|url| normalize_picture_url(&identity.issuer, url))
                })
        };

        let mut avatar_bytes = existing
            .as_ref()
            .and_then(|record| record.avatar_bytes.clone());
        let mut avatar_content_type = existing
            .as_ref()
            .and_then(|record| record.avatar_content_type.clone());
        if let Some(url) = &picture_url {
            if has_profile_data {
                if let Some((bytes, content_type)) = self.fetch_avatar(url).await {
                    avatar_bytes = Some(bytes);
                    avatar_content_type = Some(content_type);
                } else if existing
                    .as_ref()
                    .and_then(|record| record.picture_url.as_deref())
                    != Some(url.as_str())
                {
                    // Keep any previously downloaded avatar until a later refresh
                    // succeeds with the new URL.
                    avatar_bytes = existing
                        .as_ref()
                        .and_then(|record| record.avatar_bytes.clone());
                    avatar_content_type = existing
                        .as_ref()
                        .and_then(|record| record.avatar_content_type.clone());
                }
            }
        } else if has_profile_data {
            avatar_bytes = None;
            avatar_content_type = None;
        }
        let avatar_key = avatar_bytes
            .as_ref()
            .map(|_| avatar_key(&identity.issuer, &identity.subject));
        let record = ProfileRecord {
            display_name: display_name.clone(),
            email: email.clone(),
            preferred_username: preferred_username.clone(),
            picture_url: picture_url.clone(),
            avatar_bytes,
            avatar_content_type,
            avatar_key: avatar_key.clone(),
            fetched_at: now,
        };
        let has_any_profile = display_name.is_some()
            || preferred_username.is_some()
            || email.is_some()
            || picture_url.is_some()
            || avatar_key.is_some();
        if (has_any_profile || existing.is_some())
            && let Err(error) = store.upsert_profile(&identity.issuer, &identity.subject, &record)
        {
            tracing::warn!(%error, subject = %identity.subject, "failed to cache OIDC profile");
        }

        identity.name = display_name;
        identity.email = email;
        identity.preferred_username = preferred_username;
        identity.picture_url = picture_url;
        identity.avatar_key = avatar_key;
        identity
    }

    async fn fetch_avatar(&self, url: &str) -> Option<(Vec<u8>, String)> {
        let response = self.http.get(url).send().await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_AVATAR_BYTES as u64)
        {
            return None;
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)?
            .to_str()
            .ok()?
            .split(';')
            .next()?
            .trim()
            .to_ascii_lowercase();
        if !matches!(
            content_type.as_str(),
            "image/png" | "image/jpeg" | "image/jpg" | "image/webp" | "image/gif"
        ) {
            return None;
        }
        let bytes = response.bytes().await.ok()?;
        if bytes.is_empty() || bytes.len() > MAX_AVATAR_BYTES {
            return None;
        }
        Some((bytes.to_vec(), content_type))
    }
}

fn normalize_picture_url(issuer: &str, value: &str) -> Option<String> {
    let parsed = match reqwest::Url::parse(value) {
        Ok(url) => url,
        Err(_) => reqwest::Url::parse(issuer).ok()?.join(value).ok()?,
    };
    matches!(parsed.scheme(), "http" | "https").then(|| parsed.to_string())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthError;
    use crate::model::Delegator;
    use async_trait::async_trait;
    use std::sync::Mutex;

    #[derive(Default)]
    struct TestProfileVerifier {
        profile: Mutex<Option<ProfileClaims>>,
        calls: Mutex<usize>,
    }

    #[async_trait]
    impl TokenVerifier for TestProfileVerifier {
        async fn verify(&self, _token: &str) -> Result<Identity, AuthError> {
            unimplemented!("not needed for profile tests")
        }

        fn enriches_profile(&self) -> bool {
            true
        }

        async fn fetch_profile(
            &self,
            _token: &str,
            _subject: &str,
        ) -> Result<Option<ProfileClaims>, AuthError> {
            *self.calls.lock().expect("calls lock poisoned") += 1;
            Ok(self.profile.lock().expect("profile lock poisoned").clone())
        }
    }

    fn identity() -> Identity {
        Identity {
            subject: "398483154014308154".to_string(),
            issuer: "https://idp.example".to_string(),
            name: None,
            email: None,
            preferred_username: None,
            picture_url: None,
            avatar_key: None,
            org: None,
            groups: Vec::new(),
            roles: Vec::new(),
            scopes: Vec::new(),
            client_id: None,
            jti: None,
            delegator: None::<Delegator>,
            expires_at: None,
            anonymous: false,
        }
    }

    #[test]
    fn composes_real_name_from_profile_claims() {
        let claims = ProfileClaims {
            given_name: Some("Ada".to_string()),
            family_name: Some("Lovelace".to_string()),
            preferred_username: Some("ada@example.com".to_string()),
            ..ProfileClaims::default()
        };
        assert_eq!(claims.display_name().as_deref(), Some("Ada Lovelace"));
        assert_eq!(claims.username().as_deref(), Some("ada@example.com"));
    }

    #[test]
    fn normalizes_picture_urls() {
        assert_eq!(
            normalize_picture_url("https://idp.example", "/avatar/1").as_deref(),
            Some("https://idp.example/avatar/1")
        );
        assert!(normalize_picture_url("https://idp.example", "javascript:alert(1)").is_none());
    }

    #[tokio::test]
    async fn caches_profile_and_refreshes_after_ttl() {
        let store = Store::open_in_memory().expect("store");
        let verifier = TestProfileVerifier::default();
        *verifier.profile.lock().unwrap() = Some(ProfileClaims {
            name: Some("Ada Lovelace".to_string()),
            preferred_username: Some("ada".to_string()),
            email: Some("ada@example.com".to_string()),
            ..ProfileClaims::default()
        });
        let service = ProfileService::new();
        let enriched = service.enrich(&store, &verifier, "token", identity()).await;
        assert_eq!(enriched.name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(enriched.preferred_username.as_deref(), Some("ada"));
        assert_eq!(enriched.email.as_deref(), Some("ada@example.com"));
        assert_eq!(*verifier.calls.lock().unwrap(), 1);

        // A fresh cache avoids another UserInfo probe.
        let cached = service.enrich(&store, &verifier, "token", identity()).await;
        assert_eq!(cached.name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(*verifier.calls.lock().unwrap(), 1);

        // An aged cache is refreshed.
        let mut record = store
            .find_profile("https://idp.example", "398483154014308154")
            .expect("find profile")
            .expect("profile exists");
        record.fetched_at = unix_now() - PROFILE_REFRESH_SECS - 1;
        store
            .upsert_profile("https://idp.example", "398483154014308154", &record)
            .expect("age profile");
        *verifier.profile.lock().unwrap() = Some(ProfileClaims {
            name: Some("Ada B. Lovelace".to_string()),
            ..ProfileClaims::default()
        });
        let refreshed = service.enrich(&store, &verifier, "token", identity()).await;
        assert_eq!(refreshed.name.as_deref(), Some("Ada B. Lovelace"));
        assert_eq!(*verifier.calls.lock().unwrap(), 2);
    }

    #[test]
    fn full_name_excludes_username_fallback() {
        let claims = ProfileClaims {
            preferred_username: Some("ada".to_string()),
            ..ProfileClaims::default()
        };
        assert_eq!(claims.full_name(), None);
        assert_eq!(claims.display_name().as_deref(), Some("ada"));
    }

    #[tokio::test]
    async fn prefers_cached_full_name_over_token_username_fallback() {
        let store = Store::open_in_memory().expect("store");
        let verifier = TestProfileVerifier::default();
        let service = ProfileService::new();
        store
            .upsert_profile(
                "https://idp.example",
                "398483154014308154",
                &ProfileRecord {
                    display_name: Some("Ada Lovelace".to_string()),
                    email: Some("ada@example.com".to_string()),
                    preferred_username: Some("ada".to_string()),
                    picture_url: None,
                    avatar_bytes: None,
                    avatar_content_type: None,
                    avatar_key: None,
                    fetched_at: unix_now(),
                },
            )
            .expect("seed profile");
        let mut username_only_token = identity();
        username_only_token.name = Some("ada".to_string());
        username_only_token.preferred_username = Some("ada".to_string());
        let enriched = service
            .enrich(&store, &verifier, "token", username_only_token.clone())
            .await;
        assert_eq!(enriched.name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(enriched.commit_identity().name, "Ada Lovelace");
        assert_eq!(*verifier.calls.lock().unwrap(), 0);

        // A UserInfo refresh that only exposes the username must not replace
        // an already cached full name.
        let mut record = store
            .find_profile("https://idp.example", "398483154014308154")
            .expect("find profile")
            .expect("profile exists");
        record.fetched_at = unix_now() - PROFILE_REFRESH_SECS - 1;
        store
            .upsert_profile("https://idp.example", "398483154014308154", &record)
            .expect("age profile");
        *verifier.profile.lock().unwrap() = Some(ProfileClaims {
            preferred_username: Some("ada".to_string()),
            ..ProfileClaims::default()
        });
        let refreshed = service
            .enrich(&store, &verifier, "token", username_only_token)
            .await;
        assert_eq!(refreshed.name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(refreshed.commit_identity().name, "Ada Lovelace");
        assert_eq!(*verifier.calls.lock().unwrap(), 1);
    }
}
