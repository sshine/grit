//! JWT claim model, Ed25519 key handling and signing/verification.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};

use crate::capability::Capability;
use crate::util;

/// JWT audience claim accepting either a string or an array of strings and
/// serializing a single audience as a string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audience(pub Vec<String>);

impl Audience {
    pub fn new(values: Vec<String>) -> Self {
        Self(values)
    }

    pub fn as_slice(&self) -> &[String] {
        &self.0
    }

    pub fn contains(&self, audience: &str) -> bool {
        self.0.iter().any(|value| value == audience)
    }

    /// Whether every value in `self` is present in `parent`.
    pub fn is_subset_of(&self, parent: &Audience) -> bool {
        self.0.iter().all(|value| parent.contains(value))
    }
}

impl Serialize for Audience {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0.len() == 1 {
            serializer.serialize_str(&self.0[0])
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Audience {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AudienceVisitor;

        impl<'de> Visitor<'de> for AudienceVisitor {
            type Value = Audience;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string or an array of strings")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(Audience(vec![value.to_string()]))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(Audience(vec![value]))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element::<String>()? {
                    values.push(value);
                }
                Ok(Audience(values))
            }
        }

        deserializer.deserialize_any(AudienceVisitor)
    }
}

impl From<String> for Audience {
    fn from(value: String) -> Self {
        Audience(vec![value])
    }
}

impl From<Vec<String>> for Audience {
    fn from(values: Vec<String>) -> Self {
        Audience(values)
    }
}

/// Actor recorded when an actor token (or explicit actor) is supplied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Act {
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

/// Claims included in every Whittle access token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    pub aud: Audience,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
    /// Space-separated canonical capability strings (standard OAuth scope).
    pub scope: String,
    /// Canonical capability strings. Whittle uses canonical strings rather
    /// than structured objects for this claim.
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_jti: Option<String>,
    pub root_jti: String,
    pub depth: u32,
    pub issued_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Act>,
}

impl Claims {
    /// Parse the `capabilities` claim and cross-check it with `scope`.
    pub fn parsed_capabilities(&self) -> Result<Vec<Capability>, TokenError> {
        let mut capabilities = Vec::with_capacity(self.capabilities.len());
        for raw in &self.capabilities {
            let capability = Capability::parse(raw)
                .map_err(|error| TokenError::InvalidToken(error.to_string()))?;
            capabilities.push(capability);
        }
        let canonical_scope = capabilities
            .iter()
            .map(|capability| capability.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        if canonical_scope != self.scope {
            return Err(TokenError::InvalidToken(
                "scope claim does not match capabilities claim".into(),
            ));
        }
        Ok(capabilities)
    }
}

/// Errors while loading or generating signing keys.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("failed to read or write key file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse PKCS#8 Ed25519 signing key")]
    InvalidKey,
    #[error("failed to encode signing key: {0}")]
    Encode(String),
}

/// Errors while signing or verifying tokens.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("invalid token: {0}")]
    InvalidToken(String),
    #[error("token signature failed verification")]
    InvalidSignature,
    #[error("token has expired")]
    Expired,
    #[error("failed to sign token: {0}")]
    Signing(String),
}

/// Ed25519 signing material with stable key id and public JWK Set.
pub struct KeyPair {
    signing: SigningKey,
    kid: String,
    public_b64: String,
}

impl KeyPair {
    /// Generate a fresh Ed25519 signing key.
    pub fn generate() -> Result<Self, KeyError> {
        let bytes = util::random_bytes(32)?;
        let mut seed = [0_u8; 32];
        seed.copy_from_slice(&bytes);
        Ok(Self::from_seed(seed))
    }

    /// Construct a key pair from a 32-byte Ed25519 seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        // RFC 7638 thumbprint of the public JWK over its required members.
        let public_bytes = signing.verifying_key().to_bytes();
        let public_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_bytes);
        let canonical = format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{public_b64}\"}}");
        let digest = Sha256::digest(canonical.as_bytes());
        let kid = util::hex_encode(&digest);
        Self {
            signing,
            kid,
            public_b64,
        }
    }

    /// Load a PKCS#8 PEM signing key from `path`, generating and persisting a
    /// new one (with mode 0600 on Unix) when the file does not exist.
    pub fn load_or_generate(path: &Path) -> Result<Self, KeyError> {
        if path.exists() {
            let pem = fs::read_to_string(path)?;
            let signing = SigningKey::from_pkcs8_pem(&pem).map_err(|_| KeyError::InvalidKey)?;
            return Ok(Self::from_private_key(signing));
        }
        let key = Self::generate()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let pem = key
            .signing
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|error| KeyError::Encode(error.to_string()))?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        match options.open(path) {
            Ok(mut file) => {
                // The private key is never logged or printed.
                file.write_all(pem.as_bytes())?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let pem = fs::read_to_string(path)?;
                let signing = SigningKey::from_pkcs8_pem(&pem).map_err(|_| KeyError::InvalidKey)?;
                return Ok(Self::from_private_key(signing));
            }
            Err(error) => return Err(error.into()),
        }
        Ok(key)
    }

    fn from_private_key(signing: SigningKey) -> Self {
        let public_bytes = signing.verifying_key().to_bytes();
        let public_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_bytes);
        let canonical = format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{public_b64}\"}}");
        let digest = Sha256::digest(canonical.as_bytes());
        let kid = util::hex_encode(&digest);
        Self {
            signing,
            kid,
            public_b64,
        }
    }

    /// Stable key identifier included in the JWT `kid` header and JWKS.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Base64url public key bytes without padding.
    pub fn public_key_b64(&self) -> &str {
        &self.public_b64
    }

    /// Public JWK Set suitable for `jsonwebtoken::jwk::JwkSet`.
    pub fn jwks(&self) -> serde_json::Value {
        serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": self.kid,
                "alg": "EdDSA",
                "use": "sig",
                "x": self.public_b64,
            }]
        })
    }

    fn encoding_key(&self) -> Result<EncodingKey, TokenError> {
        let der = self
            .signing
            .to_pkcs8_der()
            .map_err(|error| TokenError::Signing(error.to_string()))?;
        Ok(EncodingKey::from_ed_der(der.as_bytes()))
    }

    fn decoding_key(&self) -> DecodingKey {
        DecodingKey::from_ed_der(self.signing.verifying_key().as_bytes())
    }

    /// Sign claims into a compact JWT with an EdDSA header and `kid`.
    pub fn sign(&self, claims: &Claims) -> Result<String, TokenError> {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.kid.clone());
        header.typ = Some("JWT".to_string());
        let key = self.encoding_key()?;
        encode(&header, claims, &key).map_err(|error| TokenError::Signing(error.to_string()))
    }

    /// Verify signature, issuer and time claims and decode the claims.
    pub fn verify(&self, token: &str, issuer: &str) -> Result<Claims, TokenError> {
        let header = decode_header(token)
            .map_err(|error| TokenError::InvalidToken(format!("malformed header: {error}")))?;
        if header.alg != Algorithm::EdDSA {
            return Err(TokenError::InvalidToken(format!(
                "unsupported algorithm {:?}",
                header.alg
            )));
        }
        if let Some(kid) = &header.kid
            && kid != &self.kid
        {
            return Err(TokenError::InvalidToken("unknown signing key id".into()));
        }
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.leeway = 0;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.validate_aud = false;
        validation.set_issuer(&[issuer]);
        validation.set_required_spec_claims(&["exp", "iss", "sub", "jti", "aud"]);
        let data =
            decode::<Claims>(token, &self.decoding_key(), &validation).map_err(
                |error| match error.kind() {
                    jsonwebtoken::errors::ErrorKind::ExpiredSignature => TokenError::Expired,
                    jsonwebtoken::errors::ErrorKind::InvalidSignature => {
                        TokenError::InvalidSignature
                    }
                    _ => TokenError::InvalidToken(error.to_string()),
                },
            )?;
        Ok(data.claims)
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("kid", &self.kid)
            .field("public_key_b64", &self.public_b64)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::jwk::JwkSet;

    fn claims(now: u64) -> Claims {
        Claims {
            iss: "http://example.test".into(),
            sub: "user:alice".into(),
            aud: Audience::from("grit".to_string()),
            iat: now,
            exp: now + 60,
            jti: "jti-1".into(),
            scope: "delegation:token:*:delegate".into(),
            capabilities: vec!["delegation:token:*:delegate".into()],
            parent_jti: None,
            root_jti: "jti-1".into(),
            depth: 0,
            issued_by: "grit".into(),
            trace_id: None,
            act: None,
        }
    }

    #[test]
    fn audience_roundtrips_as_string_and_array() {
        let one: Audience = serde_json::from_value(serde_json::json!("grit")).unwrap();
        assert_eq!(one.0, vec!["grit"]);
        assert_eq!(
            serde_json::to_value(&one).unwrap(),
            serde_json::json!("grit")
        );

        let many: Audience = serde_json::from_value(serde_json::json!(["grit", "other"])).unwrap();
        assert_eq!(many.0, vec!["grit", "other"]);
        assert_eq!(
            serde_json::to_value(&many).unwrap(),
            serde_json::json!(["grit", "other"])
        );
    }

    #[test]
    fn sign_verify_and_decode_with_jwks() {
        let key = KeyPair::from_seed([7_u8; 32]);
        let now = util::unix_now();
        let token = key.sign(&claims(now)).unwrap();
        let verified = key.verify(&token, "http://example.test").unwrap();
        assert_eq!(verified.sub, "user:alice");
        assert_eq!(verified.scope, "delegation:token:*:delegate");

        let jwks: JwkSet = serde_json::from_value(key.jwks()).unwrap();
        assert_eq!(jwks.keys.len(), 1);
        let jwk = &jwks.keys[0];
        let decoding = DecodingKey::from_jwk(jwk).unwrap();
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_aud = false;
        validation.set_issuer(&["http://example.test"]);
        let decoded = decode::<Claims>(&token, &decoding, &validation).unwrap();
        assert_eq!(decoded.claims.jti, "jti-1");
    }

    #[test]
    fn rejects_wrong_issuer_and_tampering() {
        let key = KeyPair::from_seed([7_u8; 32]);
        let now = util::unix_now();
        let token = key.sign(&claims(now)).unwrap();
        assert!(key.verify(&token, "http://wrong.test").is_err());
        let other = KeyPair::from_seed([8_u8; 32]);
        assert!(other.verify(&token, "http://example.test").is_err());
        assert!(key.verify("not.a.token", "http://example.test").is_err());
    }

    #[test]
    fn rejects_expired_token() {
        let key = KeyPair::from_seed([7_u8; 32]);
        let now = util::unix_now();
        let token = key.sign(&claims(now.saturating_sub(120))).unwrap();
        assert!(matches!(
            key.verify(&token, "http://example.test"),
            Err(TokenError::Expired)
        ));
    }

    #[test]
    fn load_or_generate_persists_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested/key.pem");
        let first = KeyPair::load_or_generate(&path).unwrap();
        let second = KeyPair::load_or_generate(&path).unwrap();
        assert_eq!(first.kid(), second.kid());
        assert!(path.exists());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("PRIVATE KEY"));
    }
}
