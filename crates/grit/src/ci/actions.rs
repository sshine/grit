//! Grit action references, manifests, built-in actions and attenuation.
//!
//! A Grit action reference has the form `org/repo[/path]@ref`, for example
//! `actions/checkout@v4`, `grit/echo@v1` or `org/shared-action@v1`.
//! Built-in actions are vendored with Grit and embedded in the binary; remote
//! actions are never fetched over the network.
//!
//! Action manifests are `action.yml`/`action.yaml` files with typed `inputs`
//! and `outputs`, an explicit `privileged` opt-in (default `false`) and a
//! `runs:` block for either an embedded built-in or a `composite` sequence of
//! steps.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

use crate::ci::permissions::{
    DELEGATION_CAPABILITY, JobCapabilityInput, PermissionsSpec, derive_job_capabilities,
    parse_permissions_value,
};

/// Canonical reference for Grit's built-in checkout action.
pub const CANONICAL_CHECKOUT: &str = "grit/checkout@v1";
/// Canonical reference for Grit's built-in composite echo action.
pub const CANONICAL_ECHO: &str = "grit/echo@v1";
/// Canonical reference for Grit's built-in generic cache action.
pub const CANONICAL_CACHE: &str = "grit/cache@v1";
/// Canonical reference for Grit's built-in optimized Nix cache action.
pub const CANONICAL_NIX_CACHE: &str = "grit/nix-cache@v1";
/// Canonical reference for the built-in artifact upload action.
pub const CANONICAL_UPLOAD_ARTIFACT: &str = "grit/upload-artifact@v1";
/// Canonical reference for the built-in artifact download action.
pub const CANONICAL_DOWNLOAD_ARTIFACT: &str = "grit/download-artifact@v1";
/// Canonical reference for the built-in Cargo cache action.
pub const CANONICAL_RUST_CACHE: &str = "grit/rust-cache@v1";
/// Canonical reference for the built-in Nix setup action.
pub const CANONICAL_SETUP_NIX: &str = "grit/setup-nix@v1";
/// Canonical reference for the built-in Grit release action.
pub const CANONICAL_RELEASE: &str = "grit/release@v1";
/// Canonical reference for the built-in softprops-inspired release action.
pub const CANONICAL_GH_RELEASE: &str = "grit/gh-release@v1";

const CHECKOUT_MANIFEST: &str = include_str!("../../actions/checkout/action.yml");
const ECHO_MANIFEST: &str = include_str!("../../actions/echo/action.yml");
const CACHE_MANIFEST: &str = include_str!("../../actions/cache/action.yml");
const NIX_CACHE_MANIFEST: &str = include_str!("../../actions/nix-cache/action.yml");
const UPLOAD_ARTIFACT_MANIFEST: &str = include_str!("../../actions/upload-artifact/action.yml");
const DOWNLOAD_ARTIFACT_MANIFEST: &str = include_str!("../../actions/download-artifact/action.yml");
const RUST_CACHE_MANIFEST: &str = include_str!("../../actions/rust-cache/action.yml");
const SETUP_NIX_MANIFEST: &str = include_str!("../../actions/setup-nix/action.yml");
const RELEASE_MANIFEST: &str = include_str!("../../actions/release/action.yml");
const GH_RELEASE_MANIFEST: &str = include_str!("../../actions/gh-release/action.yml");

const CHECKOUT_DOCUMENTATION: &str = include_str!("../../actions/checkout/README.md");
const ECHO_DOCUMENTATION: &str = include_str!("../../actions/echo/README.md");
const CACHE_DOCUMENTATION: &str = include_str!("../../actions/cache/README.md");
const NIX_CACHE_DOCUMENTATION: &str = include_str!("../../actions/nix-cache/README.md");
const UPLOAD_ARTIFACT_DOCUMENTATION: &str = include_str!("../../actions/upload-artifact/README.md");
const DOWNLOAD_ARTIFACT_DOCUMENTATION: &str =
    include_str!("../../actions/download-artifact/README.md");
const RUST_CACHE_DOCUMENTATION: &str = include_str!("../../actions/rust-cache/README.md");
const SETUP_NIX_DOCUMENTATION: &str = include_str!("../../actions/setup-nix/README.md");
const RELEASE_DOCUMENTATION: &str = include_str!("../../actions/release/README.md");
const GH_RELEASE_DOCUMENTATION: &str = include_str!("../../actions/gh-release/README.md");

/// Embedded Markdown documentation for each built-in action repository name.
const BUILTIN_DOCUMENTATION: &[(&str, &str)] = &[
    ("checkout", CHECKOUT_DOCUMENTATION),
    ("echo", ECHO_DOCUMENTATION),
    ("cache", CACHE_DOCUMENTATION),
    ("nix-cache", NIX_CACHE_DOCUMENTATION),
    ("upload-artifact", UPLOAD_ARTIFACT_DOCUMENTATION),
    ("download-artifact", DOWNLOAD_ARTIFACT_DOCUMENTATION),
    ("rust-cache", RUST_CACHE_DOCUMENTATION),
    ("setup-nix", SETUP_NIX_DOCUMENTATION),
    ("release", RELEASE_DOCUMENTATION),
    ("gh-release", GH_RELEASE_DOCUMENTATION),
];

/// The default `actions/` catalog: repository name, canonical runtime
/// reference and embedded manifest.
const BUILTIN_CATALOG: &[(&str, &str, &str)] = &[
    ("checkout", CANONICAL_CHECKOUT, CHECKOUT_MANIFEST),
    ("echo", CANONICAL_ECHO, ECHO_MANIFEST),
    ("cache", CANONICAL_CACHE, CACHE_MANIFEST),
    ("nix-cache", CANONICAL_NIX_CACHE, NIX_CACHE_MANIFEST),
    (
        "upload-artifact",
        CANONICAL_UPLOAD_ARTIFACT,
        UPLOAD_ARTIFACT_MANIFEST,
    ),
    (
        "download-artifact",
        CANONICAL_DOWNLOAD_ARTIFACT,
        DOWNLOAD_ARTIFACT_MANIFEST,
    ),
    ("rust-cache", CANONICAL_RUST_CACHE, RUST_CACHE_MANIFEST),
    ("setup-nix", CANONICAL_SETUP_NIX, SETUP_NIX_MANIFEST),
    ("release", CANONICAL_RELEASE, RELEASE_MANIFEST),
    ("gh-release", CANONICAL_GH_RELEASE, GH_RELEASE_MANIFEST),
];

const BUILTIN_NAMES: &[&str] = &[
    "checkout",
    "echo",
    "cache",
    "nix-cache",
    "upload-artifact",
    "download-artifact",
    "rust-cache",
    "setup-nix",
    "release",
    "gh-release",
];

/// A parsed Grit action reference `org/repo[/path]@ref`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRef {
    pub org: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub version: String,
}

impl ActionRef {
    /// Parse and validate an action reference.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("action reference must not be empty".to_string());
        }
        if raw.starts_with("docker://") {
            return Err(format!(
                "Docker action `{raw}` is not supported; use a Grit action reference `org/repo[/path]@ref`"
            ));
        }
        if raw.starts_with("./") || raw.starts_with("../") {
            return Err(format!(
                "local action path `{raw}` is not supported; use a Grit action reference `org/repo[/path]@ref`"
            ));
        }
        if raw.starts_with("http://") || raw.starts_with("https://") {
            return Err(format!(
                "remote URL `{raw}` is not supported: Grit never fetches actions over the network"
            ));
        }
        let Some((location, version)) = raw.split_once('@') else {
            return Err(format!(
                "action reference `{raw}` must include a version, for example `{raw}@v1`"
            ));
        };
        if version.is_empty() {
            return Err(format!(
                "action reference `{raw}` has an empty version after `@`"
            ));
        }
        if !is_valid_version(version) {
            return Err(format!(
                "action reference `{raw}` has an invalid version `{version}`: use a tag, branch or full commit hash"
            ));
        }
        let location = location.trim();
        let segments: Vec<&str> = location.split('/').collect();
        if segments.len() < 2 {
            return Err(format!(
                "malformed action reference `{raw}`: expected `org/repo[/path]@ref`"
            ));
        }
        for (index, segment) in segments.iter().enumerate() {
            if segment.is_empty() || *segment == "." || *segment == ".." {
                return Err(format!(
                    "malformed action reference `{raw}`: path segment {} is empty or relative",
                    index + 1
                ));
            }
            if !is_valid_name_segment(segment) {
                return Err(format!(
                    "malformed action reference `{raw}`: invalid segment `{segment}`; segments may contain letters, digits, `.`, `_` and `-`"
                ));
            }
        }
        let org = segments[0].to_string();
        let repo = segments[1].to_string();
        let path = if segments.len() > 2 {
            Some(segments[2..].join("/"))
        } else {
            None
        };
        Ok(Self {
            org,
            repo,
            path,
            version: version.to_string(),
        })
    }

    /// The `org/repo[/path]` part without the version.
    pub fn location(&self) -> String {
        match &self.path {
            Some(path) => format!("{}/{}/{}", self.org, self.repo, path),
            None => format!("{}/{}", self.org, self.repo),
        }
    }

    /// Normalized `org/repo[/path]@ref` spelling.
    pub fn reference(&self) -> String {
        format!("{}@{}", self.location(), self.version)
    }
}

fn is_valid_name_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn is_valid_version(version: &str) -> bool {
    !version.is_empty()
        && !version.chars().any(char::is_whitespace)
        && version
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '+' | '/'))
        && !version.contains("..")
}

fn major_version(version: &str) -> Option<u64> {
    let trimmed = version.strip_prefix('v').unwrap_or(version);
    let major = trimmed.split(['.', '-', '+']).next()?;
    major.parse().ok()
}

/// Canonicalize an action reference, mapping built-in aliases to canonical refs.
///
/// Returns `Ok(None)` for a syntactically valid custom (non-built-in)
/// reference; validation of custom resolution happens against a repository.
pub fn canonicalize_action_reference(raw: &str) -> Result<Option<String>, String> {
    let action = ActionRef::parse(raw)?;
    if action.org != "actions" && action.org != "grit" {
        return Ok(None);
    }
    if let Some(path) = &action.path {
        return Err(format!(
            "unknown built-in action `{raw}`: built-in actions live directly under `actions/` or `grit/` (found extra path `{path}`)"
        ));
    }
    for (repo, canonical, _) in BUILTIN_CATALOG {
        if action.repo == *repo {
            if *repo == "echo" && major_version(&action.version) != Some(1) {
                return Err(format!(
                    "unknown version `{}` for built-in action `{raw}`: built-in `echo` is available at `v1`",
                    action.version
                ));
            }
            return Ok(Some((*canonical).to_string()));
        }
    }
    Err(format!(
        "unknown built-in action `{raw}`: the default `actions/` catalog includes checkout, cache, nix-cache, upload-artifact, download-artifact, rust-cache, setup-nix, release, gh-release and echo (aliases under `grit/`); other actions are not fetched from a marketplace"
    ))
}

/// Canonicalize a workflow or composite `uses:` value.
pub fn canonicalize_uses(raw: &str) -> Result<String, String> {
    let action = ActionRef::parse(raw)?;
    if let Some(canonical) = canonicalize_action_reference(raw)? {
        return Ok(canonical);
    }
    Ok(action.reference())
}

/// Typed value kinds supported by action inputs and outputs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActionValueType {
    #[default]
    String,
    Number,
    Boolean,
}

impl FromStr for ActionValueType {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "string" => Ok(Self::String),
            "number" => Ok(Self::Number),
            "boolean" | "bool" => Ok(Self::Boolean),
            other => Err(format!(
                "unknown input/output type `{other}`; expected `string`, `number` or `boolean`"
            )),
        }
    }
}

impl ActionValueType {
    /// Validate a string value against this type.
    pub fn validate(&self, value: &str) -> Result<(), String> {
        match self {
            Self::String => Ok(()),
            Self::Number => value
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|number| number.is_finite())
                .map(|_| ())
                .ok_or_else(|| format!("`{value}` is not a valid number")),
            Self::Boolean => match value.trim().to_ascii_lowercase().as_str() {
                "true" | "false" => Ok(()),
                _ => Err(format!(
                    "`{value}` is not a valid boolean (expected true or false)"
                )),
            },
        }
    }

    /// Return a normalized string spelling of a valid value.
    pub fn normalize(&self, value: &str) -> Result<String, String> {
        self.validate(value)?;
        match self {
            Self::String => Ok(value.to_string()),
            Self::Number => Ok(value.trim().to_string()),
            Self::Boolean => Ok(value.trim().to_ascii_lowercase()),
        }
    }
}

/// One typed input declared by an action manifest.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActionInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "type", default)]
    pub value_type: ActionValueType,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
}

/// One typed output declared by an action manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActionOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "type", default)]
    pub value_type: ActionValueType,
    /// Expression producing the output value, using `inputs.*` and
    /// `steps.<id>.outputs.*` (and `github.*` for built-ins).
    pub value: String,
}

/// Runtime section of an action manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActionRuns {
    pub using: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<CompositeStep>,
}

/// One step of a composite action.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompositeStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub with: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(rename = "if", default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(
        rename = "working-directory",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub working_directory: Option<String>,
    #[serde(rename = "continue-on-error", default)]
    pub continue_on_error: bool,
}

/// A validated Grit action manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActionManifest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub inputs: BTreeMap<String, ActionInput>,
    #[serde(default)]
    pub outputs: BTreeMap<String, ActionOutput>,
    /// Maximum Grit actions this action may use, attenuated against the job
    /// token. Omitted means no capabilities (least privilege).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<PermissionsSpec>,
    /// Opt-in privilege flag. Defaults to false; privileged actions require
    /// explicit policy opt-in at resolution and execution time.
    #[serde(default)]
    pub privileged: bool,
    pub runs: ActionRuns,
}

impl ActionManifest {
    /// Whether this is an embedded built-in checkout action.
    pub fn is_builtin_checkout(&self) -> bool {
        self.runs.using == "builtin" && self.runs.builtin.as_deref() == Some("checkout")
    }

    /// Resolve and type-check the inputs supplied to this action.
    ///
    /// Values containing `${{ ... }}` expressions are treated as dynamic and
    /// validated again by the runner after interpolation.
    pub fn resolve_inputs(
        &self,
        reference: &str,
        provided: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, String> {
        for key in provided.keys() {
            if !self.inputs.contains_key(key) {
                let supported = self.inputs.keys().cloned().collect::<Vec<_>>().join(", ");
                let supported = if supported.is_empty() {
                    "none".to_string()
                } else {
                    supported
                };
                return Err(format!(
                    "action `{reference}` does not accept input `{key}` (supported inputs: {supported})"
                ));
            }
        }
        let mut resolved = BTreeMap::new();
        for (name, spec) in &self.inputs {
            let value = match provided.get(name) {
                Some(value) => Some(value.clone()),
                None => spec.default.clone(),
            };
            match value {
                Some(value) if is_dynamic_expression(&value) => {
                    if spec.required && value.trim().is_empty() {
                        return Err(format!("action `{reference}` requires input `{name}`"));
                    }
                    resolved.insert(name.clone(), value);
                }
                Some(value) => {
                    if spec.required && value.trim().is_empty() {
                        return Err(format!(
                            "action `{reference}` requires a non-empty input `{name}`"
                        ));
                    }
                    let normalized = spec.value_type.normalize(&value).map_err(|error| {
                        format!(
                            "action `{reference}` input `{name}` has invalid {} value {error}",
                            type_name(spec.value_type)
                        )
                    })?;
                    resolved.insert(name.clone(), normalized);
                }
                None if spec.required => {
                    return Err(format!("action `{reference}` requires input `{name}`"));
                }
                None => {}
            }
        }
        Ok(resolved)
    }

    /// Whether the manifest declares a composite runtime.
    pub fn composite_steps(&self) -> Option<&[CompositeStep]> {
        (self.runs.using == "composite").then_some(self.runs.steps.as_slice())
    }
}

fn type_name(value_type: ActionValueType) -> &'static str {
    match value_type {
        ActionValueType::String => "string",
        ActionValueType::Number => "number",
        ActionValueType::Boolean => "boolean",
    }
}

/// Whether a value contains a `${{ ... }}` expression placeholder.
pub fn is_dynamic_expression(value: &str) -> bool {
    value.contains("${{")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawActionManifest {
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    inputs: BTreeMap<String, RawActionInput>,
    #[serde(default)]
    outputs: BTreeMap<String, RawActionOutput>,
    #[serde(default)]
    permissions: Option<Value>,
    #[serde(default)]
    privileged: Option<bool>,
    runs: RawActionRuns,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawActionInput {
    #[serde(default)]
    description: Option<String>,
    #[serde(rename = "type", default)]
    value_type: Option<String>,
    #[serde(default)]
    required: Option<bool>,
    #[serde(default)]
    default: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawActionOutput {
    #[serde(default)]
    description: Option<String>,
    #[serde(rename = "type", default)]
    value_type: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

#[derive(Deserialize)]
struct RawActionRuns {
    using: String,
    #[serde(default)]
    builtin: Option<String>,
    #[serde(default)]
    steps: Vec<CompositeStep>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

/// Parse and validate an `action.yml`/`action.yaml` manifest.
pub fn parse_action_manifest(source: &str, yaml: &str) -> Result<ActionManifest, String> {
    let raw: RawActionManifest = serde_yaml::from_str(yaml)
        .map_err(|error| format!("invalid action manifest `{source}`: {error}"))?;
    let name = raw
        .name
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| format!("invalid action manifest `{source}`: `name` is required"))?;
    let mut inputs = BTreeMap::new();
    for (name, input) in raw.inputs {
        validate_declared_name(&name, "input", source)?;
        let value_type = match input.value_type {
            Some(kind) => ActionValueType::from_str(&kind)
                .map_err(|error| format!("action manifest `{source}` input `{name}`: {error}"))?,
            None => ActionValueType::String,
        };
        let default = match input.default {
            None | Some(Value::Null) => None,
            Some(value) => {
                let text = scalar_to_string(&value).ok_or_else(|| {
                    format!("action manifest `{source}` input `{name}` default must be a scalar")
                })?;
                value_type
                    .normalize(&text)
                    .map_err(|error| {
                        format!(
                            "action manifest `{source}` input `{name}` default has invalid {} value {error}",
                            type_name(value_type)
                        )
                    })?;
                Some(text)
            }
        };
        inputs.insert(
            name,
            ActionInput {
                description: input.description,
                value_type,
                required: input.required.unwrap_or(false),
                default,
            },
        );
    }
    let mut outputs = BTreeMap::new();
    for (name, output) in raw.outputs {
        validate_declared_name(&name, "output", source)?;
        let value_type = match output.value_type {
            Some(kind) => ActionValueType::from_str(&kind)
                .map_err(|error| format!("action manifest `{source}` output `{name}`: {error}"))?,
            None => ActionValueType::String,
        };
        let value = output
            .value
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                format!(
                    "action manifest `{source}` output `{name}` must define a `value` expression"
                )
            })?;
        outputs.insert(
            name,
            ActionOutput {
                description: output.description,
                value_type,
                value,
            },
        );
    }
    let permissions = match raw.permissions {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            parse_permissions_value(&value)
                .map_err(|error| format!("action manifest `{source}` permissions: {error}"))?,
        ),
    };
    let using = raw.runs.using.trim().to_ascii_lowercase();
    let mut runs = ActionRuns {
        using: using.clone(),
        builtin: raw
            .runs
            .builtin
            .map(|value| value.trim().to_ascii_lowercase()),
        steps: raw.runs.steps,
    };
    match using.as_str() {
        "builtin" => {
            if !raw.runs.extra.is_empty() {
                return Err(format!(
                    "action manifest `{source}`: unsupported key(s) {} in `runs`",
                    raw.runs
                        .extra
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            let Some(builtin) = runs.builtin.as_deref() else {
                return Err(format!(
                    "action manifest `{source}`: `runs.using: builtin` requires `runs.builtin`"
                ));
            };
            if !BUILTIN_NAMES.contains(&builtin) {
                return Err(format!(
                    "action manifest `{source}`: unknown built-in `{builtin}`"
                ));
            }
            if !runs.steps.is_empty() {
                return Err(format!(
                    "action manifest `{source}`: builtin actions must not define `runs.steps`"
                ));
            }
        }
        "composite" => {
            if !raw.runs.extra.is_empty() {
                return Err(format!(
                    "action manifest `{source}`: unsupported key(s) {} in `runs`",
                    raw.runs
                        .extra
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if runs.builtin.is_some() {
                return Err(format!(
                    "action manifest `{source}`: composite actions must not set `runs.builtin`"
                ));
            }
            if runs.steps.is_empty() {
                return Err(format!(
                    "action manifest `{source}`: composite actions must define at least one step"
                ));
            }
            let mut ids = BTreeSet::new();
            for (index, step) in runs.steps.iter_mut().enumerate() {
                let step_number = index + 1;
                match (&mut step.run, &mut step.uses) {
                    (Some(_), Some(_)) | (None, None) => {
                        return Err(format!(
                            "action manifest `{source}` step {step_number}: must set exactly one of `run` or `uses`"
                        ));
                    }
                    (Some(run), None) => {
                        if run.trim().is_empty() {
                            return Err(format!(
                                "action manifest `{source}` step {step_number}: `run` must not be empty"
                            ));
                        }
                        if !step.with.is_empty() {
                            return Err(format!(
                                "action manifest `{source}` step {step_number}: `with` requires `uses`"
                            ));
                        }
                    }
                    (None, Some(uses)) => {
                        let canonical = canonicalize_uses(uses).map_err(|error| {
                            format!("action manifest `{source}` step {step_number}: {error}")
                        })?;
                        *uses = canonical;
                        if step.shell.is_some() {
                            return Err(format!(
                                "action manifest `{source}` step {step_number}: `shell` requires `run`"
                            ));
                        }
                    }
                }
                if let Some(id) = &step.id {
                    validate_identifier(
                        id,
                        &format!("action manifest `{source}` step {step_number} id"),
                    )?;
                    if !ids.insert(id.clone()) {
                        return Err(format!(
                            "action manifest `{source}`: duplicate step id `{id}`"
                        ));
                    }
                }
            }
        }
        other => {
            return Err(format!(
                "action manifest `{source}`: unsupported runtime `runs.using: {other}`; only `composite` and embedded `builtin` actions are supported (JavaScript and Docker actions are not supported)"
            ));
        }
    }
    Ok(ActionManifest {
        name,
        description: raw.description,
        inputs,
        outputs,
        permissions,
        privileged: raw.privileged.unwrap_or(false),
        runs,
    })
}

fn scalar_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn validate_declared_name(name: &str, kind: &str, source: &str) -> Result<(), String> {
    if name.is_empty() || !is_safe_identifier(name) {
        return Err(format!(
            "action manifest `{source}`: invalid {kind} name `{name}`; must match [A-Za-z_][A-Za-z0-9_-]*"
        ));
    }
    Ok(())
}

fn validate_identifier(value: &str, what: &str) -> Result<(), String> {
    if !is_safe_identifier(value) {
        return Err(format!(
            "{what} `{value}` is invalid; must match [A-Za-z_][A-Za-z0-9_-]*"
        ));
    }
    Ok(())
}

fn is_safe_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
}

static BUILTIN_MANIFESTS: LazyLock<Result<BTreeMap<String, ActionManifest>, String>> =
    LazyLock::new(|| {
        let mut manifests = BTreeMap::new();
        for (repo, canonical, source) in BUILTIN_CATALOG {
            let manifest = parse_action_manifest(&format!("builtin:grit/{repo}"), source)?;
            manifests.insert((*canonical).to_string(), manifest);
        }
        Ok(manifests)
    });

/// All built-in action manifests keyed by canonical reference.
pub fn builtin_manifests() -> Result<&'static BTreeMap<String, ActionManifest>, String> {
    BUILTIN_MANIFESTS.as_ref().map_err(Clone::clone)
}

/// Look up a built-in action manifest by canonical reference.
pub fn builtin_action(canonical: &str) -> Result<Option<ActionManifest>, String> {
    Ok(builtin_manifests()?.get(canonical).cloned())
}

/// One built-in action with its embedded manifest source and Markdown docs.
#[derive(Clone, Debug)]
pub struct BuiltinActionDoc {
    pub name: &'static str,
    pub manifest: ActionManifest,
    pub manifest_yaml: &'static str,
    pub markdown: &'static str,
}

/// All built-in action documentation entries in catalog order.
pub fn builtin_action_docs() -> Result<Vec<BuiltinActionDoc>, String> {
    let manifests = builtin_manifests()?;
    let mut docs = Vec::with_capacity(BUILTIN_DOCUMENTATION.len());
    for (name, markdown) in BUILTIN_DOCUMENTATION {
        let Some((_, canonical, manifest_yaml)) =
            BUILTIN_CATALOG.iter().find(|(repo, _, _)| repo == name)
        else {
            return Err(format!(
                "built-in documentation `{name}` has no catalog manifest"
            ));
        };
        let manifest = manifests
            .get(*canonical)
            .cloned()
            .ok_or_else(|| format!("missing built-in manifest for `{canonical}`"))?;
        docs.push(BuiltinActionDoc {
            name,
            manifest,
            manifest_yaml,
            markdown,
        });
    }
    Ok(docs)
}

/// Look up embedded documentation for one built-in action repository name.
pub fn builtin_action_doc(name: &str) -> Result<Option<BuiltinActionDoc>, String> {
    Ok(builtin_action_docs()?
        .into_iter()
        .find(|doc| doc.name == name))
}

/// Where a resolved action came from.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionOrigin {
    Builtin,
    Repository,
}

/// A resolved action with its vendored manifest and attenuated capabilities.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvedAction {
    pub reference: String,
    pub origin: ActionOrigin,
    pub manifest: ActionManifest,
    /// Capabilities derived for this action, always a subset of the job token.
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// Policy controlling action resolution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActionResolutionPolicy {
    /// Privileged actions are rejected unless explicitly opted in.
    pub allow_privileged_actions: bool,
}

/// Repository context for resolving custom actions without network access.
#[derive(Clone, Copy, Debug)]
pub struct ActionSource<'a> {
    pub org: &'a str,
    pub repo: &'a str,
    pub action_files: &'a BTreeMap<String, String>,
}

/// Resolve an action reference to a vendored built-in or repository manifest.
///
/// Built-ins are embedded in the binary. Custom actions must parse as
/// `org/repo[/path]@ref` in the triggering repository and have an
/// `action.yml`/`action.yaml` manifest in `action_files`. Remote actions are
/// never fetched.
pub fn resolve_action(
    reference: &str,
    source: &ActionSource<'_>,
    policy: &ActionResolutionPolicy,
) -> Result<ResolvedAction, String> {
    let canonical = canonicalize_uses(reference)?;
    let (manifest, origin) = if let Some(manifest) = builtin_action(&canonical)? {
        (manifest, ActionOrigin::Builtin)
    } else {
        let action = ActionRef::parse(&canonical)?;
        if action.org != source.org || action.repo != source.repo {
            return Err(format!(
                "cannot resolve action `{canonical}`: only built-in actions and actions in repository `{}/{}` are vendored; Grit does not fetch actions over the network",
                source.org, source.repo
            ));
        }
        let manifest = find_repository_manifest(&canonical, &action, source.action_files)?;
        if manifest.runs.using == "builtin" {
            return Err(format!(
                "action `{canonical}` cannot declare `runs.using: builtin`; only Grit's embedded actions may use built-in runtimes"
            ));
        }
        (manifest, ActionOrigin::Repository)
    };
    if manifest.privileged && !policy.allow_privileged_actions {
        return Err(format!(
            "action `{canonical}` is privileged and requires explicit opt-in; privileged actions are disabled by default"
        ));
    }
    Ok(ResolvedAction {
        reference: canonical,
        origin,
        manifest,
        capabilities: Vec::new(),
    })
}

fn find_repository_manifest(
    canonical: &str,
    action: &ActionRef,
    action_files: &BTreeMap<String, String>,
) -> Result<ActionManifest, String> {
    let mut candidates = Vec::new();
    match &action.path {
        Some(path) => {
            candidates.push((format!("{path}/action.yml"), format!("{path}/action.yml")));
            candidates.push((format!("{path}/action.yaml"), format!("{path}/action.yaml")));
            candidates.push((
                format!(".grit/actions/{path}/action.yml"),
                format!(".grit/actions/{path}/action.yml"),
            ));
            candidates.push((
                format!(".grit/actions/{path}/action.yaml"),
                format!(".grit/actions/{path}/action.yaml"),
            ));
        }
        None => {
            candidates.push(("action.yml".to_string(), "action.yml".to_string()));
            candidates.push(("action.yaml".to_string(), "action.yaml".to_string()));
            candidates.push((
                ".grit/actions/action.yml".to_string(),
                ".grit/actions/action.yml".to_string(),
            ));
            candidates.push((
                ".grit/actions/action.yaml".to_string(),
                ".grit/actions/action.yaml".to_string(),
            ));
        }
    }
    for (key, label) in &candidates {
        if let Some(yaml) = action_files.get(key) {
            return parse_action_manifest(label, yaml);
        }
    }
    let searched = candidates
        .iter()
        .map(|(_, label)| format!("`{label}`"))
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "unknown action `{canonical}`: no manifest found in repository `{}/{}` (looked for {searched}); remote actions are never fetched",
        action.org, action.repo
    ))
}

/// Repository context used to derive an action's attenuated capabilities.
#[derive(Clone, Copy, Debug)]
pub struct ActionCapabilityContext<'a> {
    pub repo_org: &'a str,
    pub repo_name: &'a str,
    pub default_branch: &'a str,
    pub trigger_ref: &'a str,
    pub trigger_event: &'a str,
}

/// Derive the attenuated capabilities for one action from the job token.
///
/// The action's manifest `permissions:` are resolved in the same request
/// context as the job and intersected with the job capabilities. Omitted
/// permissions grant no capabilities and delegation is never granted to an
/// action token.
pub fn derive_action_capabilities(
    job_capabilities: &[String],
    manifest: &ActionManifest,
    context: &ActionCapabilityContext<'_>,
) -> Result<Vec<String>, String> {
    let Some(permissions) = &manifest.permissions else {
        return Ok(Vec::new());
    };
    let requested = derive_job_capabilities(&JobCapabilityInput {
        repo_org: context.repo_org,
        repo_name: context.repo_name,
        default_branch: context.default_branch,
        trigger_ref: context.trigger_ref,
        trigger_event: context.trigger_event,
        effective_permissions: permissions,
        delegable: false,
    })?;
    Ok(attenuate_capabilities(job_capabilities, &requested))
}

/// Intersect requested capabilities with the job token capabilities.
///
/// Capabilities are matched exactly in the same repository/ref context and
/// the delegation capability is always removed from action tokens.
pub fn attenuate_capabilities(job_capabilities: &[String], requested: &[String]) -> Vec<String> {
    let job: BTreeSet<&str> = job_capabilities
        .iter()
        .map(String::as_str)
        .filter(|capability| *capability != DELEGATION_CAPABILITY)
        .collect();
    requested
        .iter()
        .filter(|capability| capability.as_str() != DELEGATION_CAPABILITY)
        .filter(|capability| job.contains(capability.as_str()))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Validate that an action's capabilities are contained in the job token.
pub fn validate_action_capabilities(
    reference: &str,
    job_capabilities: &[String],
    action_capabilities: &[String],
) -> Result<(), String> {
    let job: BTreeSet<&str> = job_capabilities.iter().map(String::as_str).collect();
    for capability in action_capabilities {
        if capability == DELEGATION_CAPABILITY {
            return Err(format!(
                "action `{reference}` may not receive the delegation capability"
            ));
        }
        if !job.contains(capability.as_str()) {
            return Err(format!(
                "action `{reference}` requests capability `{capability}` which is not granted to the job token"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ECHO_INPUTS: &[(&str, &str)] = &[("message", "hello"), ("uppercase", "false")];

    fn source<'a>(action_files: &'a BTreeMap<String, String>) -> ActionSource<'a> {
        ActionSource {
            org: "acme",
            repo: "widget",
            action_files,
        }
    }

    #[test]
    fn parses_and_canonicalizes_action_references() {
        assert_eq!(
            canonicalize_uses("actions/checkout@v4").unwrap(),
            CANONICAL_CHECKOUT
        );
        assert_eq!(
            canonicalize_uses("grit/checkout@v1").unwrap(),
            CANONICAL_CHECKOUT
        );
        assert_eq!(
            canonicalize_uses("actions/echo@v1.2.3").unwrap(),
            CANONICAL_ECHO
        );
        assert_eq!(
            canonicalize_uses("org/shared-action@v1").unwrap(),
            "org/shared-action@v1"
        );
        assert_eq!(
            canonicalize_uses("org/repo/actions/greet@v1").unwrap(),
            "org/repo/actions/greet@v1"
        );
        assert_eq!(
            canonicalize_uses("org/repo@refs/tags/v1").unwrap(),
            "org/repo@refs/tags/v1"
        );
    }

    #[test]
    fn rejects_malformed_and_remote_action_references() {
        for raw in [
            "",
            "actions/checkout",
            "actions/checkout@",
            "actions",
            "docker://alpine",
            "./local-action",
            "https://example.com/action",
            "org//repo@v1",
            "org/repo/@v1",
            "org/../repo@v1",
            "org/repo@v 1",
            "org/repo@v1@v2",
        ] {
            assert!(
                canonicalize_uses(raw).is_err(),
                "expected `{raw}` to be rejected"
            );
        }
        assert!(canonicalize_uses("actions/unknown@v4").is_err());
        assert!(canonicalize_uses("grit/unknown@v1").is_err());
        assert!(canonicalize_uses("actions/checkout/sub@v4").is_err());
        assert!(canonicalize_uses("actions/echo@v2").is_err());
    }

    #[test]
    fn builtin_manifests_validate_and_expose_types() {
        let manifests = builtin_manifests().unwrap();
        assert!(manifests.contains_key(CANONICAL_CHECKOUT));
        assert!(manifests.contains_key(CANONICAL_ECHO));
        for (_, canonical, _) in BUILTIN_CATALOG {
            assert!(
                manifests.contains_key(*canonical),
                "missing manifest for {canonical}"
            );
        }
        assert_eq!(
            canonicalize_uses("actions/upload-artifact@v4").unwrap(),
            CANONICAL_UPLOAD_ARTIFACT
        );
        assert_eq!(
            canonicalize_uses("actions/rust-cache@v1").unwrap(),
            CANONICAL_RUST_CACHE
        );
        assert_eq!(
            canonicalize_uses("actions/setup-nix@v1").unwrap(),
            CANONICAL_SETUP_NIX
        );
        assert!(canonicalize_uses("actions/setup-node@v4").is_err());
        let checkout = &manifests[CANONICAL_CHECKOUT];
        assert!(checkout.is_builtin_checkout());
        assert_eq!(
            checkout.inputs["fetch-depth"].value_type,
            ActionValueType::Number
        );
        assert_eq!(checkout.inputs["fetch-depth"].default.as_deref(), Some("1"));
        assert!(!checkout.privileged);
        let echo = &manifests[CANONICAL_ECHO];
        assert_eq!(echo.composite_steps().map(<[CompositeStep]>::len), Some(1));
        assert_eq!(
            echo.inputs["uppercase"].value_type,
            ActionValueType::Boolean
        );
        assert!(echo.inputs["message"].required);
        assert_eq!(echo.outputs["message"].value_type, ActionValueType::String);
        assert_eq!(
            echo.outputs["message"].value,
            "${{ steps.print.outputs.message }}"
        );
    }

    #[test]
    fn builtin_action_documentation_covers_the_catalog() {
        let docs = builtin_action_docs().unwrap();
        assert_eq!(docs.len(), BUILTIN_CATALOG.len());
        for (repo, _, _) in BUILTIN_CATALOG {
            let doc = builtin_action_doc(repo).unwrap().unwrap();
            assert!(
                doc.markdown.starts_with("# "),
                "documentation for {repo} should start with a Markdown heading"
            );
            assert_eq!(doc.name, *repo);
            assert!(!doc.manifest_yaml.trim().is_empty());
        }
        assert!(builtin_action_doc("missing").unwrap().is_none());
    }

    #[test]
    fn builtin_composite_scripts_have_valid_shell_syntax() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let manifests = builtin_manifests().unwrap();
        for (reference, manifest) in manifests {
            let Some(steps) = manifest.composite_steps() else {
                continue;
            };
            for (index, step) in steps.iter().enumerate() {
                let Some(script) = step.run.as_deref() else {
                    continue;
                };
                let shell = step.shell.as_deref().unwrap_or("sh");
                let program = if shell == "bash" { "bash" } else { "sh" };
                let mut child = Command::new(program)
                    .arg("-n")
                    .stdin(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap_or_else(|error| panic!("spawn {program} -n for {reference}: {error}"));
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(script.as_bytes())
                    .unwrap();
                let output = child.wait_with_output().unwrap();
                assert!(
                    output.status.success(),
                    "{reference} step {} has invalid {program} syntax: {}",
                    index + 1,
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }

    #[test]
    fn builtin_cache_manifests_validate_and_expose_inputs() {
        let manifests = builtin_manifests().unwrap();
        assert!(manifests.contains_key(CANONICAL_CACHE));
        assert!(manifests.contains_key(CANONICAL_NIX_CACHE));
        let cache = &manifests[CANONICAL_CACHE];
        assert_eq!(cache.runs.using, "builtin");
        assert_eq!(cache.runs.builtin.as_deref(), Some("cache"));
        assert!(cache.inputs["key"].required);
        assert!(cache.inputs["path"].required);
        assert_eq!(
            cache.inputs["fail-on-cache-miss"].value_type,
            ActionValueType::Boolean
        );
        assert_eq!(cache.inputs["scope"].default.as_deref(), Some("default"));
        let nix = &manifests[CANONICAL_NIX_CACHE];
        assert_eq!(nix.runs.builtin.as_deref(), Some("nix-cache"));
        assert_eq!(nix.inputs["path"].default.as_deref(), Some("/nix/store"));
        assert_eq!(
            nix.inputs["flake-lock"].default.as_deref(),
            Some("flake.lock")
        );
        assert_eq!(nix.inputs["scope"].default.as_deref(), Some("nix-cache"));
        assert_eq!(nix.inputs["prune"].default.as_deref(), Some("keep=5"));
        assert_eq!(
            canonicalize_uses("actions/cache@v4").unwrap(),
            CANONICAL_CACHE
        );
        assert_eq!(canonicalize_uses("grit/cache@v1").unwrap(), CANONICAL_CACHE);
        assert_eq!(
            canonicalize_uses("actions/nix-cache@v1").unwrap(),
            CANONICAL_NIX_CACHE
        );
    }

    #[test]
    fn parses_typed_manifest_and_rejects_invalid_runtime() {
        let manifest = parse_action_manifest(
            "action.yml",
            r#"
name: Greet
inputs:
  who:
    type: string
    required: true
  repeat:
    type: number
    default: 1
  loud:
    type: boolean
    default: false
outputs:
  greeting:
    type: string
    value: ${{ steps.greet.outputs.greeting }}
permissions:
  contents: read
privileged: false
runs:
  using: composite
  steps:
    - id: greet
      shell: sh
      run: echo hi
"#,
        )
        .unwrap();
        assert_eq!(manifest.inputs["repeat"].default.as_deref(), Some("1"));
        assert_eq!(manifest.inputs["loud"].default.as_deref(), Some("false"));
        assert!(manifest.permissions.is_some());
        assert!(!manifest.privileged);

        let error = parse_action_manifest(
            "action.yml",
            "name: Node\nruns:\n  using: node20\n  main: index.js\n",
        )
        .unwrap_err();
        assert!(error.contains("unsupported runtime"), "{error}");
        assert!(error.contains("node20"), "{error}");

        let error = parse_action_manifest(
            "action.yml",
            "name: Bad\nruns:\n  using: composite\n  steps: []\n",
        )
        .unwrap_err();
        assert!(error.contains("at least one step"), "{error}");

        let error = parse_action_manifest(
            "action.yml",
            "name: Bad\ninputs:\n  x:\n    type: bogus\nruns:\n  using: composite\n  steps:\n    - run: echo\n",
        )
        .unwrap_err();
        assert!(error.contains("unknown input/output type"), "{error}");
    }

    #[test]
    fn typed_input_validation_applies_defaults_and_rejects_mismatches() {
        let manifest = builtin_action(CANONICAL_CHECKOUT).unwrap().unwrap();
        let provided = BTreeMap::from([("fetch-depth".to_string(), "0".to_string())]);
        let resolved = manifest
            .resolve_inputs(CANONICAL_CHECKOUT, &provided)
            .unwrap();
        assert_eq!(resolved["fetch-depth"], "0");
        assert_eq!(resolved["path"], ".");

        let bad = BTreeMap::from([("fetch-depth".to_string(), "nope".to_string())]);
        let error = manifest
            .resolve_inputs(CANONICAL_CHECKOUT, &bad)
            .unwrap_err();
        assert!(error.contains("fetch-depth"), "{error}");
        assert!(error.contains("number"), "{error}");

        let echo = builtin_action(CANONICAL_ECHO).unwrap().unwrap();
        let missing = echo.resolve_inputs(CANONICAL_ECHO, &BTreeMap::new());
        assert!(missing.unwrap_err().contains("requires input `message`"));
        let bad_bool = BTreeMap::from([
            ("message".to_string(), "hi".to_string()),
            ("uppercase".to_string(), "maybe".to_string()),
        ]);
        assert!(echo.resolve_inputs(CANONICAL_ECHO, &bad_bool).is_err());
        let dynamic = BTreeMap::from([("message".to_string(), "${{ inputs.x }}".to_string())]);
        let resolved = echo.resolve_inputs(CANONICAL_ECHO, &dynamic).unwrap();
        assert_eq!(resolved["message"], "${{ inputs.x }}");
        assert_eq!(resolved["uppercase"], "false");

        let unknown = BTreeMap::from([
            ("message".to_string(), "hi".to_string()),
            ("bogus".to_string(), "x".to_string()),
        ]);
        let error = echo.resolve_inputs(CANONICAL_ECHO, &unknown).unwrap_err();
        assert!(error.contains("does not accept input `bogus`"), "{error}");
    }

    #[test]
    fn resolves_builtin_and_repository_actions_without_network() {
        let files = BTreeMap::from([(
            "greet/action.yml".to_string(),
            r#"
name: Greet
inputs:
  who:
    type: string
    required: true
runs:
  using: composite
  steps:
    - id: greet
      shell: sh
      run: echo hello
"#
            .to_string(),
        )]);
        let policy = ActionResolutionPolicy::default();
        let checkout = resolve_action("actions/checkout@v4", &source(&files), &policy).unwrap();
        assert_eq!(checkout.reference, CANONICAL_CHECKOUT);
        assert_eq!(checkout.origin, ActionOrigin::Builtin);

        let custom = resolve_action("acme/widget/greet@v1", &source(&files), &policy).unwrap();
        assert_eq!(custom.reference, "acme/widget/greet@v1");
        assert_eq!(custom.origin, ActionOrigin::Repository);
        assert_eq!(custom.manifest.name, "Greet");

        let missing =
            resolve_action("acme/widget/missing@v1", &source(&files), &policy).unwrap_err();
        assert!(missing.contains("unknown action"), "{missing}");
        assert!(missing.contains("never fetched"), "{missing}");
        assert!(
            resolve_action("other/repo@v1", &source(&files), &policy)
                .unwrap_err()
                .contains("does not fetch")
        );
    }

    #[test]
    fn rejects_privileged_actions_unless_opted_in() {
        let files = BTreeMap::from([(
            "root-action/action.yml".to_string(),
            r#"
name: Root
privileged: true
runs:
  using: composite
  steps:
    - run: echo root
"#
            .to_string(),
        )]);
        let error = resolve_action(
            "acme/widget/root-action@v1",
            &source(&files),
            &ActionResolutionPolicy::default(),
        )
        .unwrap_err();
        assert!(error.contains("privileged"), "{error}");
        assert!(error.contains("disabled by default"), "{error}");

        let policy = ActionResolutionPolicy {
            allow_privileged_actions: true,
        };
        let resolved =
            resolve_action("acme/widget/root-action@v1", &source(&files), &policy).unwrap();
        assert!(resolved.manifest.privileged);
    }

    #[test]
    fn derives_and_validates_attenuated_action_capabilities() {
        let manifest = builtin_action(CANONICAL_CHECKOUT).unwrap().unwrap();
        let job = vec![
            DELEGATION_CAPABILITY.to_string(),
            "grit:repo:acme/widget:contents:read?ref=refs/heads/main".to_string(),
            "grit:repo:acme/widget:contents:write?ref=refs/heads/main".to_string(),
            "grit:repo:acme/widget:release:write?ref=refs/heads/main".to_string(),
        ];
        let context = ActionCapabilityContext {
            repo_org: "acme",
            repo_name: "widget",
            default_branch: "refs/heads/main",
            trigger_ref: "refs/heads/main",
            trigger_event: "push",
        };
        let caps = derive_action_capabilities(&job, &manifest, &context).unwrap();
        assert_eq!(
            caps,
            vec!["grit:repo:acme/widget:contents:read?ref=refs/heads/main"]
        );
        validate_action_capabilities(CANONICAL_CHECKOUT, &job, &caps).unwrap();

        let echo = builtin_action(CANONICAL_ECHO).unwrap().unwrap();
        assert!(
            derive_action_capabilities(&job, &echo, &context)
                .unwrap()
                .is_empty()
        );

        let error = validate_action_capabilities(
            CANONICAL_CHECKOUT,
            &job,
            &["grit:repo:acme/widget:rule:manage".to_string()],
        )
        .unwrap_err();
        assert!(error.contains("not granted"), "{error}");

        let delegation_only = attenuate_capabilities(
            &[DELEGATION_CAPABILITY.to_string()],
            &[DELEGATION_CAPABILITY.to_string()],
        );
        assert!(delegation_only.is_empty());
        assert_eq!(ECHO_INPUTS.len(), 2);
    }
}
