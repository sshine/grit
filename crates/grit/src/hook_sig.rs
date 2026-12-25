use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::pkcs8::DecodePublicKey as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use http::{HeaderMap, HeaderValue};
use sha2::{Digest as _, Sha256};

const COVERED: &str = r#"("@method" "@authority" "@path" "content-digest")"#;
const COMPONENTS: [&str; 4] = ["@method", "@authority", "@path", "content-digest"];
pub const MAX_SKEW_SECS: u64 = 300;
pub const CONTENT_DIGEST_HEADER: &str = "content-digest";
pub const SIGNATURE_INPUT_HEADER: &str = "signature-input";
pub const SIGNATURE_HEADER: &str = "signature";

#[derive(Clone, Debug)]
pub struct HookVerifyingKey {
    inner: VerifyingKey,
    keyid: String,
}

impl HookVerifyingKey {
    pub fn from_pem(pem: &str) -> Result<Self, HookSigError> {
        let inner = VerifyingKey::from_public_key_pem(pem).map_err(|_| HookSigError::BadKey)?;
        let keyid = thumbprint(&inner);
        Ok(Self { inner, keyid })
    }

    pub fn keyid(&self) -> &str {
        &self.keyid
    }
}

pub fn load_hook_keys(paths: &[std::path::PathBuf]) -> Result<Vec<HookVerifyingKey>, HookSigError> {
    let mut keys = Vec::new();
    for path in paths {
        let text = std::fs::read_to_string(path).map_err(|_| HookSigError::BadKey)?;
        keys.extend(parse_pem_bundle(&text)?);
    }
    if keys.is_empty() {
        return Err(HookSigError::BadKey);
    }
    Ok(keys)
}

pub fn parse_pem_bundle(text: &str) -> Result<Vec<HookVerifyingKey>, HookSigError> {
    let mut keys = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN PUBLIC KEY-----") {
        rest = &rest[start..];
        let Some(end) = rest.find("-----END PUBLIC KEY-----") else {
            return Err(HookSigError::BadKey);
        };
        let end = end + "-----END PUBLIC KEY-----".len();
        keys.push(HookVerifyingKey::from_pem(&rest[..end])?);
        rest = &rest[end..];
    }
    if keys.is_empty() {
        return Err(HookSigError::BadKey);
    }
    Ok(keys)
}

pub fn load_hook_key_file(path: &Path) -> Result<Vec<HookVerifyingKey>, HookSigError> {
    let text = std::fs::read_to_string(path).map_err(|_| HookSigError::BadKey)?;
    parse_pem_bundle(&text)
}

#[derive(Debug, Clone, Copy)]
pub struct Covered<'a> {
    pub method: &'a str,
    pub authority: &'a str,
    pub path: &'a str,
    pub body: &'a [u8],
}

#[derive(Debug, thiserror::Error)]
pub enum HookSigError {
    #[error("not a usable ed25519 public key")]
    BadKey,
    #[error("missing or unreadable `{0}`")]
    MissingHeader(&'static str),
    #[error("malformed `{SIGNATURE_INPUT_HEADER}`: {0}")]
    Malformed(&'static str),
    #[error("signature covers {0}, not {COVERED}")]
    Coverage(String),
    #[error("signed {0}s away from now, past the {MAX_SKEW_SECS}s limit")]
    Skewed(u64),
    #[error("no key with id `{0}`")]
    UnknownKey(String),
    #[error("`{CONTENT_DIGEST_HEADER}` does not match the body")]
    Digest,
    #[error("`{SIGNATURE_HEADER}` does not verify")]
    Mismatch,
}

/// Sign a covered request with an Ed25519 signing key. The returned headers
/// contain `content-digest`, `signature-input` and `signature`; the caller
/// sets the HTTP method/path/authority and body exactly as passed in
/// `covered`.
pub fn sign_headers(signing_key: &SigningKey, covered: &Covered<'_>) -> HeaderMap {
    let digest = content_digest(covered.body);
    let created = now_unix_secs();
    let keyid = thumbprint(&signing_key.verifying_key());
    let params = format!(
        "(\"@method\" \"@authority\" \"@path\" \"content-digest\");created={created};keyid=\"{keyid}\""
    );
    let base = signature_base(covered, &digest, &params);
    let signature = signing_key.sign(base.as_bytes());
    let mut headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_str(&digest) {
        headers.insert(CONTENT_DIGEST_HEADER, value);
    }
    if let Ok(value) = HeaderValue::from_str(&format!("sig1={params}")) {
        headers.insert(SIGNATURE_INPUT_HEADER, value);
    }
    if let Ok(value) =
        HeaderValue::from_str(&format!("sig1=:{}:", STANDARD.encode(signature.to_bytes())))
    {
        headers.insert(SIGNATURE_HEADER, value);
    }
    headers
}

pub fn verify(
    keys: &[HookVerifyingKey],
    covered: &Covered<'_>,
    headers: &HeaderMap,
    now_unix_secs: u64,
) -> Result<(), HookSigError> {
    let inputs: sfv::Dictionary = parse(headers, SIGNATURE_INPUT_HEADER)?;
    let lists = inputs.iter().filter_map(|(label, entry)| match entry {
        sfv::ListEntry::InnerList(list) => Some((label, list)),
        sfv::ListEntry::Item(_) => None,
    });
    let (label, list) = lists
        .clone()
        .find(|(_, list)| covers_ours(list))
        .ok_or_else(|| {
            HookSigError::Coverage(
                lists
                    .map(|(_, list)| serialize(list))
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        })?;

    let created = list
        .params
        .get("created")
        .and_then(sfv::BareItem::as_integer)
        .ok_or(HookSigError::Malformed("no created"))?;
    let created = u64::try_from(i64::from(created))
        .map_err(|_| HookSigError::Malformed("created is not unix seconds"))?;
    let skew = now_unix_secs.abs_diff(created);
    if skew > MAX_SKEW_SECS {
        return Err(HookSigError::Skewed(skew));
    }

    let keyid = list
        .params
        .get("keyid")
        .and_then(sfv::BareItem::as_string)
        .ok_or(HookSigError::Malformed("no keyid"))?
        .as_str();
    let key = keys
        .iter()
        .find(|key| key.keyid == keyid)
        .ok_or_else(|| HookSigError::UnknownKey(keyid.to_string()))?;

    let digest = header(headers, CONTENT_DIGEST_HEADER)?;
    if digest != content_digest(covered.body) {
        return Err(HookSigError::Digest);
    }

    let signatures: sfv::Dictionary = parse(headers, SIGNATURE_HEADER)?;
    let presented: [u8; 64] = match signatures.get(label) {
        Some(sfv::ListEntry::Item(item)) => item.bare_item.as_byte_sequence(),
        _ => None,
    }
    .ok_or(HookSigError::Malformed("signature is not a byte sequence"))?
    .try_into()
    .map_err(|_| HookSigError::Mismatch)?;

    let base = signature_base(covered, digest, &serialize(list));
    key.inner
        .verify(base.as_bytes(), &Signature::from_bytes(&presented))
        .map_err(|_| HookSigError::Mismatch)
}

pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(body)))
}

fn signature_base(covered: &Covered<'_>, digest: &str, params: &str) -> String {
    lines_to_base(
        &[
            ("@method", covered.method),
            ("@authority", covered.authority),
            ("@path", covered.path),
            ("content-digest", digest),
        ],
        params,
    )
}

fn lines_to_base(lines: &[(&str, &str)], params: &str) -> String {
    let mut base = String::new();
    for (name, value) in lines {
        base.push('"');
        base.push_str(name);
        base.push_str("\": ");
        base.push_str(value);
        base.push('\n');
    }
    base.push_str("\"@signature-params\": ");
    base.push_str(params);
    base
}

fn covers_ours(list: &sfv::InnerList) -> bool {
    list.items.len() == COMPONENTS.len()
        && list.items.iter().zip(COMPONENTS).all(|(item, name)| {
            item.params.is_empty()
                && item.bare_item.as_string().map(sfv::StringRef::as_str) == Some(name)
        })
}

fn serialize(list: &sfv::InnerList) -> String {
    let mut out = sfv::ListSerializer::new();
    out.members([&sfv::ListEntry::InnerList(list.clone())]);
    out.finish().unwrap_or_default()
}

fn parse(headers: &HeaderMap, name: &'static str) -> Result<sfv::Dictionary, HookSigError> {
    let lines = headers
        .get_all(name)
        .iter()
        .map(|value| {
            value
                .to_str()
                .map_err(|_| HookSigError::MissingHeader(name))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if lines.is_empty() {
        return Err(HookSigError::MissingHeader(name));
    }
    sfv::Parser::new(&lines.join(", "))
        .parse()
        .map_err(|_| HookSigError::Malformed("not a structured field dictionary"))
}

fn header<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str, HookSigError> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .ok_or(HookSigError::MissingHeader(name))
}

pub fn thumbprint(key: &VerifyingKey) -> String {
    let x = URL_SAFE_NO_PAD.encode(key.to_bytes());
    let jwk = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(jwk.as_bytes()))
}

/// Derive the authority and path Enroute signs from the configured hook URL.
pub fn authority_and_path(url: &str) -> Result<(String, String), HookSigError> {
    let parsed = url::Url::parse(url).map_err(|_| HookSigError::BadKey)?;
    let host = parsed.host_str().ok_or(HookSigError::BadKey)?;
    let authority = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let path = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    if authority.is_empty() || path.is_empty() {
        return Err(HookSigError::BadKey);
    }
    Ok((authority, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
        MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=\n\
        -----END PUBLIC KEY-----\n";

    fn test_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-digest",
            "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:"
                .parse()
                .expect("digest header"),
        );
        headers.insert(
            "signature-input",
            r#"sig1=("@method" "@authority" "@path" "content-digest");created=1700000000;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U""#
                .parse()
                .expect("signature-input header"),
        );
        headers.insert(
            "signature",
            "sig1=:szerawmIvPHHZZJI/5wM+7a5l9CSpl34E2JgSeQFLfZIrF9MgJ28y7BGGG6sbYQineXZm83p3K3SKMkhu7g6DQ==:"
                .parse()
                .expect("signature header"),
        );
        headers
    }

    #[test]
    fn verifies_the_enroute_test_vector() {
        let key = HookVerifyingKey::from_pem(TEST_PUBLIC_KEY).expect("test key");
        assert_eq!(key.keyid(), "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U");
        let covered = Covered {
            method: "POST",
            authority: "example.com",
            path: "/api/enroute/hooks",
            body: b"hello",
        };
        verify(&[key], &covered, &test_headers(), 1_700_000_000).expect("test vector verifies");
    }

    #[test]
    fn rejects_a_modified_body() {
        let key = HookVerifyingKey::from_pem(TEST_PUBLIC_KEY).expect("test key");
        let covered = Covered {
            method: "POST",
            authority: "example.com",
            path: "/api/enroute/hooks",
            body: b"hello!",
        };
        assert!(verify(&[key], &covered, &test_headers(), 1_700_000_000).is_err());
    }

    #[test]
    fn rejects_a_different_authority() {
        let key = HookVerifyingKey::from_pem(TEST_PUBLIC_KEY).expect("test key");
        let covered = Covered {
            method: "POST",
            authority: "other.example",
            path: "/api/enroute/hooks",
            body: b"hello",
        };
        assert!(verify(&[key], &covered, &test_headers(), 1_700_000_000).is_err());
    }

    #[test]
    fn parses_authority_and_path() {
        let (authority, path) =
            authority_and_path("http://grit.ns.svc.cluster.local/api/enroute/hooks").expect("url");
        assert_eq!(authority, "grit.ns.svc.cluster.local");
        assert_eq!(path, "/api/enroute/hooks");
        let (authority, path) =
            authority_and_path("http://grit.grit.svc.cluster.local:80/internal/defaults")
                .expect("url");
        assert_eq!(authority, "grit.grit.svc.cluster.local");
        assert_eq!(path, "/internal/defaults");
    }
}
