//! Content-addressed action registry and the built-in Grit Action catalog.
//!
//! Action payloads are identified by a SHA-256 content digest and shared
//! between releases, so many workflows pinning the same built-in version share
//! one registry payload instead of duplicating it on disk.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::actions::manifest::{
    ActionManifest, ActionRuns, DeprecatedInfo, InputSpec, InputType, OutputSpec,
};
use crate::actions::reference::{ActionId, SemVer};

/// Canonical organisation namespace for Grit's built-in actions.
pub const BUILTIN_ORG: &str = "actions";
/// Canonical id of the built-in checkout action.
pub const BUILTIN_CHECKOUT: &str = "actions/checkout";
/// Canonical id of the built-in generic cache action.
pub const BUILTIN_CACHE: &str = "actions/cache";
/// Canonical id of the built-in optimized Nix cache action.
pub const BUILTIN_NIX_CACHE: &str = "actions/nix-cache";

/// How a compatibility alias differs from a repository rename.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasKind {
    /// A repository was renamed; resolving still works with a high warning.
    Rename,
    /// A built-in compatibility mapping such as `actions/checkout`.
    Compatibility,
}

/// Mapping from an old or compatibility action id to its canonical target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionAlias {
    pub from: ActionId,
    pub to: ActionId,
    pub kind: AliasKind,
}

/// The content payload addressed by a digest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionContent {
    pub manifest: ActionManifest,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, String>,
}

impl ActionContent {
    pub fn from_manifest(manifest: ActionManifest) -> Self {
        Self {
            manifest,
            files: BTreeMap::new(),
        }
    }

    /// Validate the manifest and compute the canonical content digest.
    pub fn validated_digest(&self) -> Result<String, String> {
        self.manifest.validate()?;
        Ok(self.compute_digest())
    }

    /// Deterministic SHA-256 digest of the canonical JSON encoding.
    pub fn compute_digest(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("action content is JSON-serializable");
        let hash = Sha256::digest(&bytes);
        format!("sha256:{}", hex_lower(&hash))
    }

    pub fn manifest(&self) -> &ActionManifest {
        &self.manifest
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Validate the canonical `sha256:<64 lowercase hex>` format.
pub fn validate_digest_format(digest: &str) -> Result<(), String> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(format!(
            "invalid content digest `{digest}`: expected `sha256:<64 hex characters>`"
        ));
    };
    if hex.len() != 64
        || !hex
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
    {
        return Err(format!(
            "invalid content digest `{digest}`: expected 64 lowercase hexadecimal characters"
        ));
    }
    Ok(())
}

/// One immutable release of an action: a SemVer version bound to a Git tag and
/// a content digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRelease {
    pub action: ActionId,
    pub version: SemVer,
    pub tag: String,
    pub digest: String,
}

/// Registry interface used by the resolver and intended for server/runtime
/// integration.
pub trait ActionRegistry {
    /// Releases for `action`, in deterministic order.
    fn releases(&self, action: &ActionId) -> Vec<ActionRelease>;

    /// Content payload for a digest.
    fn content(&self, digest: &str) -> Option<ActionContent>;

    /// Optional rename or built-in compatibility mapping.
    fn alias(&self, _action: &ActionId) -> Option<ActionAlias> {
        None
    }

    /// Whether an administrator revoked a content hash.
    fn is_blocked(&self, _digest: &str) -> bool {
        false
    }

    fn release_by_version(&self, action: &ActionId, version: &SemVer) -> Option<ActionRelease> {
        self.releases(action)
            .into_iter()
            .find(|release| &release.version == version)
    }

    fn release_by_tag(&self, action: &ActionId, tag: &str) -> Option<ActionRelease> {
        self.releases(action)
            .into_iter()
            .find(|release| release.tag == tag)
    }
}

/// In-memory content-addressed registry used by the built-in catalog and tests.
#[derive(Clone, Debug, Default)]
pub struct InMemoryRegistry {
    contents: BTreeMap<String, ActionContent>,
    releases: BTreeMap<ActionId, Vec<ActionRelease>>,
    aliases: BTreeMap<ActionId, ActionAlias>,
    blocked: BTreeSet<String>,
}

impl InMemoryRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put_content(&mut self, content: ActionContent) -> Result<String, String> {
        let digest = content.validated_digest()?;
        self.contents.entry(digest.clone()).or_insert(content);
        Ok(digest)
    }

    pub fn publish(
        &mut self,
        action: ActionId,
        version: SemVer,
        tag: impl Into<String>,
        content: ActionContent,
    ) -> Result<String, String> {
        let digest = self.put_content(content)?;
        self.add_release(action, version, tag, digest.clone())?;
        Ok(digest)
    }

    pub fn add_release(
        &mut self,
        action: ActionId,
        version: SemVer,
        tag: impl Into<String>,
        digest: impl Into<String>,
    ) -> Result<(), String> {
        let tag = tag.into();
        let digest = digest.into();
        validate_digest_format(&digest)?;
        if !self.contents.contains_key(&digest) {
            return Err(format!(
                "cannot add release `{action}@v{version}`: content `{digest}` is not in the registry"
            ));
        }
        let release = ActionRelease {
            action: action.clone(),
            version,
            tag,
            digest,
        };
        let entries = self.releases.entry(action).or_default();
        if let Some(existing) = entries
            .iter()
            .find(|entry| entry.version == release.version)
        {
            return Err(format!(
                "duplicate release version `{}`: already bound to tag `{}`",
                existing.version, existing.tag
            ));
        }
        if let Some(existing) = entries.iter().find(|entry| entry.tag == release.tag) {
            return Err(format!(
                "duplicate release tag `{}`: already bound to version `{}`",
                release.tag, existing.version
            ));
        }
        entries.push(release);
        entries.sort_by(|a, b| a.version.cmp(&b.version));
        Ok(())
    }

    pub fn set_alias(&mut self, alias: ActionAlias) {
        self.aliases.insert(alias.from.clone(), alias);
    }

    pub fn block_hash(&mut self, digest: impl Into<String>) -> Result<(), String> {
        let digest = digest.into();
        validate_digest_format(&digest)?;
        self.blocked.insert(digest);
        Ok(())
    }

    pub fn unblock_hash(&mut self, digest: &str) {
        self.blocked.remove(digest);
    }

    pub fn len_contents(&self) -> usize {
        self.contents.len()
    }

    pub fn len_releases(&self) -> usize {
        self.releases.values().map(Vec::len).sum()
    }
}

impl ActionRegistry for InMemoryRegistry {
    fn releases(&self, action: &ActionId) -> Vec<ActionRelease> {
        self.releases.get(action).cloned().unwrap_or_default()
    }

    fn content(&self, digest: &str) -> Option<ActionContent> {
        self.contents.get(digest).cloned()
    }

    fn alias(&self, action: &ActionId) -> Option<ActionAlias> {
        self.aliases.get(action).cloned()
    }

    fn is_blocked(&self, digest: &str) -> bool {
        self.blocked.contains(digest)
    }
}

/// Build the content-addressed registry of built-in Grit Actions.
pub fn builtin_registry() -> InMemoryRegistry {
    let mut registry = InMemoryRegistry::new();
    for (version, tag) in [
        ("1.0.0", "v1.0.0"),
        ("4.0.0", "v4.0.0"),
        ("4.1.0", "v4.1.0"),
        ("4.1.2", "v4.1.2"),
        ("4.2.0", "v4.2.0"),
    ] {
        let version_value = SemVer::parse(version).expect("builtin SemVer");
        let manifest = checkout_manifest();
        let mut files = BTreeMap::new();
        files.insert(
            "builtin".to_string(),
            format!("{BUILTIN_CHECKOUT}@{version_value}"),
        );
        let content = ActionContent { manifest, files };
        registry
            .publish(
                ActionId::parse(BUILTIN_CHECKOUT).expect("builtin action id"),
                version_value,
                tag,
                content,
            )
            .expect("builtin checkout release");
    }
    for (version, tag) in [
        ("1.0.0", "v1.0.0"),
        ("4.0.0", "v4.0.0"),
        ("4.1.0", "v4.1.0"),
        ("4.2.0", "v4.2.0"),
    ] {
        let version_value = SemVer::parse(version).expect("builtin SemVer");
        let manifest = cache_manifest();
        let mut files = BTreeMap::new();
        files.insert(
            "builtin".to_string(),
            format!("{BUILTIN_CACHE}@{version_value}"),
        );
        let content = ActionContent { manifest, files };
        registry
            .publish(
                ActionId::parse(BUILTIN_CACHE).expect("builtin action id"),
                version_value,
                tag,
                content,
            )
            .expect("builtin cache release");
    }
    {
        let version_value = SemVer::parse("1.0.0").expect("builtin SemVer");
        let manifest = nix_cache_manifest();
        let mut files = BTreeMap::new();
        files.insert(
            "builtin".to_string(),
            format!("{BUILTIN_NIX_CACHE}@{version_value}"),
        );
        let content = ActionContent { manifest, files };
        registry
            .publish(
                ActionId::parse(BUILTIN_NIX_CACHE).expect("builtin action id"),
                version_value,
                "v1.0.0",
                content,
            )
            .expect("builtin nix-cache release");
    }
    // Legacy Grit CI canonicalized built-ins to `grit/<name>@v1`; keep those
    // spellings working through compatibility mappings to the actions/ ids.
    for (from, to) in [
        ("grit/checkout", BUILTIN_CHECKOUT),
        ("grit/cache", BUILTIN_CACHE),
        ("grit/nix-cache", BUILTIN_NIX_CACHE),
    ] {
        registry.set_alias(ActionAlias {
            from: ActionId::parse(from).expect("legacy builtin id"),
            to: ActionId::parse(to).expect("builtin action id"),
            kind: AliasKind::Compatibility,
        });
    }
    registry
}

fn string_input(required: bool, default: Option<&str>, description: &str) -> InputSpec {
    InputSpec {
        input_type: InputType::String,
        required,
        default: default.map(|value| serde_json::json!(value)),
        description: Some(description.to_string()),
    }
}

fn cache_manifest() -> ActionManifest {
    let mut inputs = BTreeMap::new();
    inputs.insert(
        "key".to_string(),
        string_input(true, None, "Exact cache key to restore and save"),
    );
    inputs.insert(
        "path".to_string(),
        string_input(
            true,
            None,
            "Newline-separated files or directories to archive",
        ),
    );
    inputs.insert(
        "restore-keys".to_string(),
        string_input(
            false,
            Some(""),
            "Newline-separated key prefixes tried when the exact key misses",
        ),
    );
    inputs.insert(
        "scope".to_string(),
        string_input(false, Some("default"), "Logical cache scope namespace"),
    );
    inputs.insert(
        "fail-on-cache-miss".to_string(),
        InputSpec {
            input_type: InputType::Boolean,
            required: false,
            default: Some(serde_json::json!(false)),
            description: Some(
                "Fail the step when neither the exact key nor a restore-key prefix matches"
                    .to_string(),
            ),
        },
    );
    ActionManifest {
        name: "cache".to_string(),
        description: Some(
            "Restore and save paths in the repository cache keyed by a deterministic key"
                .to_string(),
        ),
        inputs,
        outputs: BTreeMap::new(),
        runs: ActionRuns::builtin("cache"),
        privileged: false,
        archived: false,
        deprecated: None,
    }
}

fn nix_cache_manifest() -> ActionManifest {
    let mut inputs = BTreeMap::new();
    inputs.insert(
        "key".to_string(),
        string_input(
            false,
            None,
            "Override the cache key derived automatically from flake.lock",
        ),
    );
    inputs.insert(
        "restore-keys".to_string(),
        string_input(
            false,
            None,
            "Newline-separated key prefixes; defaults to the Nix system prefix",
        ),
    );
    inputs.insert(
        "path".to_string(),
        string_input(false, Some("/nix/store"), "Nix store paths to archive"),
    );
    inputs.insert(
        "flake-lock".to_string(),
        string_input(
            false,
            Some("flake.lock"),
            "Path to the flake.lock file used to derive the key",
        ),
    );
    inputs.insert(
        "system".to_string(),
        string_input(false, None, "Nix system string included in derived keys"),
    );
    inputs.insert(
        "scope".to_string(),
        string_input(false, Some("nix-cache"), "Logical cache scope namespace"),
    );
    inputs.insert(
        "prune".to_string(),
        string_input(
            false,
            Some("keep=5"),
            "Prune policy after save: off, or keep=N, max-age=DAYS and max-bytes=N",
        ),
    );
    ActionManifest {
        name: "nix-cache".to_string(),
        description: Some(
            "Restore and save the Nix store through the repository cache, deriving keys from flake.lock"
                .to_string(),
        ),
        inputs,
        outputs: BTreeMap::new(),
        runs: ActionRuns::builtin("nix-cache"),
        privileged: false,
        archived: false,
        deprecated: None,
    }
}

fn checkout_manifest() -> ActionManifest {
    let mut inputs = BTreeMap::new();
    inputs.insert(
        "ref".to_string(),
        InputSpec {
            input_type: InputType::String,
            required: false,
            default: None,
            description: Some("Git ref to check out; defaults to the workflow ref".to_string()),
        },
    );
    inputs.insert(
        "path".to_string(),
        InputSpec {
            input_type: InputType::String,
            required: false,
            default: Some(serde_json::json!(".")),
            description: Some("Relative path to check out into".to_string()),
        },
    );
    inputs.insert(
        "fetch-depth".to_string(),
        InputSpec {
            input_type: InputType::Number,
            required: false,
            default: Some(serde_json::json!(1)),
            description: Some("Number of commits to fetch; 0 fetches full history".to_string()),
        },
    );
    let mut outputs = BTreeMap::new();
    outputs.insert(
        "commit".to_string(),
        OutputSpec {
            output_type: InputType::String,
            description: Some("Checked out commit SHA".to_string()),
        },
    );
    ActionManifest {
        name: "checkout".to_string(),
        description: Some("Check out a repository at a ref".to_string()),
        inputs,
        outputs,
        runs: ActionRuns::builtin("checkout"),
        privileged: false,
        archived: false,
        deprecated: None,
    }
}

/// Compatibility aliases for old built-in spellings, exposed for registries
/// that want the same defaults as the built-in catalog.
pub fn compatibility_alias(action: &ActionId) -> Option<ActionAlias> {
    if action.org != "grit" || !action.path.is_empty() {
        return None;
    }
    let target = match action.repo.as_str() {
        "checkout" => BUILTIN_CHECKOUT,
        "cache" => BUILTIN_CACHE,
        "nix-cache" => BUILTIN_NIX_CACHE,
        _ => return None,
    };
    Some(ActionAlias {
        from: action.clone(),
        to: ActionId::parse(target).expect("builtin action id"),
        kind: AliasKind::Compatibility,
    })
}

/// Convenience constructor for a deprecated/composite manifest in tests and
/// future custom-action registration.
pub fn deprecated_info(
    message: impl Into<String>,
    replacement: Option<String>,
    migration: Option<String>,
) -> DeprecatedInfo {
    DeprecatedInfo {
        message: Some(message.into()),
        replacement,
        migration,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::manifest::ManifestStep;

    fn simple_manifest(name: &str) -> ActionContent {
        ActionContent::from_manifest(ActionManifest {
            name: name.to_string(),
            description: None,
            inputs: BTreeMap::new(),
            outputs: BTreeMap::new(),
            runs: ActionRuns::composite(vec![ManifestStep {
                run: Some("echo ok".to_string()),
                ..ManifestStep::default()
            }]),
            privileged: false,
            archived: false,
            deprecated: None,
        })
    }

    #[test]
    fn builtin_catalog_resolves_checkout_versions() {
        let registry = builtin_registry();
        let checkout = ActionId::parse(BUILTIN_CHECKOUT).unwrap();
        let releases = registry.releases(&checkout);
        let versions: Vec<String> = releases
            .iter()
            .map(|release| release.version.to_string())
            .collect();
        assert_eq!(versions, vec!["1.0.0", "4.0.0", "4.1.0", "4.1.2", "4.2.0"]);
        let alias = registry
            .alias(&ActionId::parse("grit/checkout").unwrap())
            .unwrap();
        assert_eq!(alias.kind, AliasKind::Compatibility);
        assert_eq!(alias.to, checkout);
    }

    #[test]
    fn builtin_catalog_resolves_cache_actions_and_legacy_aliases() {
        let registry = builtin_registry();
        let cache = ActionId::parse(BUILTIN_CACHE).unwrap();
        let versions: Vec<String> = registry
            .releases(&cache)
            .iter()
            .map(|release| release.version.to_string())
            .collect();
        assert_eq!(versions, vec!["1.0.0", "4.0.0", "4.1.0", "4.2.0"]);
        let cache_alias = registry
            .alias(&ActionId::parse("grit/cache").unwrap())
            .unwrap();
        assert_eq!(cache_alias.kind, AliasKind::Compatibility);
        assert_eq!(cache_alias.to, cache);
        let nix = ActionId::parse(BUILTIN_NIX_CACHE).unwrap();
        let nix_versions: Vec<String> = registry
            .releases(&nix)
            .iter()
            .map(|release| release.version.to_string())
            .collect();
        assert_eq!(nix_versions, vec!["1.0.0"]);
        let nix_alias = registry
            .alias(&ActionId::parse("grit/nix-cache").unwrap())
            .unwrap();
        assert_eq!(nix_alias.kind, AliasKind::Compatibility);
        assert_eq!(nix_alias.to, nix);
    }

    #[test]
    fn content_addressed_registry_deduplicates_identical_payloads() {
        let mut registry = InMemoryRegistry::new();
        let content = simple_manifest("same");
        let action = ActionId::parse("acme/same").unwrap();
        let digest1 = registry
            .publish(
                action.clone(),
                SemVer::parse("1.0.0").unwrap(),
                "v1.0.0",
                content.clone(),
            )
            .unwrap();
        let digest2 = registry
            .publish(
                action.clone(),
                SemVer::parse("1.0.1").unwrap(),
                "v1.0.1",
                content,
            )
            .unwrap();
        assert_eq!(digest1, digest2);
        assert_eq!(registry.len_contents(), 1);
        assert_eq!(registry.len_releases(), 2);
        assert_eq!(registry.content(&digest1).unwrap().manifest.name, "same");
    }

    #[test]
    fn rejects_bad_digest_format_and_duplicate_release_bindings() {
        assert!(validate_digest_format("sha256:abc").is_err());
        assert!(validate_digest_format("md5:abc").is_err());
        let mut registry = InMemoryRegistry::new();
        let action = ActionId::parse("acme/same").unwrap();
        let digest = registry
            .publish(
                action.clone(),
                SemVer::parse("1.0.0").unwrap(),
                "v1.0.0",
                simple_manifest("same"),
            )
            .unwrap();
        assert!(registry.block_hash(digest).is_ok());
        assert!(
            registry
                .add_release(
                    action,
                    SemVer::parse("1.0.0").unwrap(),
                    "v1.0.1",
                    "sha256:bad"
                )
                .is_err()
        );
    }
}
