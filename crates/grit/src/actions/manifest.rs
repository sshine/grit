//! Grit Action manifest: typed inputs and outputs, runs shape, privilege
//! opt-in and lifecycle metadata.
//!
//! A repository or sub-path action stores its manifest in `action.toml`. The
//! top-level manifest is an [`ActionManifest`]; `runs.using` is either
//! `builtin` (shipped in lockstep with Grit) or `composite` (nested steps).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::actions::reference::ActionRef;

/// Canonical manifest filename for a repository or sub-path Grit Action.
pub const ACTION_MANIFEST_FILE: &str = "action.toml";

/// Value type for a typed action input or output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InputType {
    #[serde(alias = "bool")]
    Boolean,
    #[serde(alias = "integer", alias = "float")]
    Number,
    String,
}

impl InputType {
    pub const fn as_str(self) -> &'static str {
        match self {
            InputType::Boolean => "boolean",
            InputType::Number => "number",
            InputType::String => "string",
        }
    }
}

impl fmt::Display for InputType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Declaration of one typed action input.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputSpec {
    #[serde(rename = "type")]
    pub input_type: InputType,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Declaration of one typed action output.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSpec {
    #[serde(rename = "type")]
    pub output_type: InputType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Which implementation shape an action uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunsKind {
    Builtin,
    Composite,
}

/// The `runs` section of an action manifest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRuns {
    pub using: RunsKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<ManifestStep>,
}

impl ActionRuns {
    pub fn builtin(name: impl Into<String>) -> Self {
        Self {
            using: RunsKind::Builtin,
            builtin: Some(name.into()),
            steps: Vec::new(),
        }
    }

    pub fn composite(steps: Vec<ManifestStep>) -> Self {
        Self {
            using: RunsKind::Composite,
            builtin: None,
            steps,
        }
    }
}

/// One nested step of a composite action.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestStep {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(
        rename = "working-directory",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub working_directory: Option<String>,
}

/// Deprecation metadata with migration hints.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeprecatedInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Suggested replacement action reference, for example `actions/checkout@v4`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
    /// Optional migration instructions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<String>,
}

impl DeprecatedInfo {
    pub fn hint(&self) -> String {
        let mut parts = Vec::new();
        if let Some(replacement) = self.replacement.as_deref() {
            parts.push(format!("use `{replacement}`"));
        }
        if let Some(migration) = self.migration.as_deref() {
            parts.push(migration.to_string());
        }
        if parts.is_empty() {
            "migrate to a maintained action version".to_string()
        } else {
            parts.join("; ")
        }
    }
}

/// A Grit Action manifest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionManifest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inputs: BTreeMap<String, InputSpec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub outputs: BTreeMap<String, OutputSpec>,
    pub runs: ActionRuns,
    /// Privileged mode is opt-in per action; the default is unprivileged.
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<DeprecatedInfo>,
}

impl ActionManifest {
    pub fn from_toml(raw: &str) -> Result<Self, String> {
        let manifest: Self = toml::from_str(raw).map_err(|error| error.to_string())?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn to_toml(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|error| error.to_string())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("action manifest `name` must not be empty".to_string());
        }
        for (name, input) in &self.inputs {
            validate_name(name, "input")?;
            if let Some(default) = &input.default {
                if default.is_null() {
                    return Err(format!(
                        "input `{name}` default must not be null; use a typed boolean, number or string"
                    ));
                }
                if !value_matches(input.input_type, default) {
                    return Err(format!(
                        "input `{name}` default {default} does not match declared type `{}`",
                        input.input_type
                    ));
                }
            }
            if let Some(description) = &input.description
                && description.trim().is_empty()
            {
                return Err(format!(
                    "input `{name}` description must not be empty when present"
                ));
            }
        }
        for (name, output) in &self.outputs {
            validate_name(name, "output")?;
            if let Some(description) = &output.description
                && description.trim().is_empty()
            {
                return Err(format!(
                    "output `{name}` description must not be empty when present"
                ));
            }
            let _ = output.output_type;
        }
        match self.runs.using {
            RunsKind::Builtin => {
                if self
                    .runs
                    .builtin
                    .as_deref()
                    .is_none_or(|name| name.trim().is_empty())
                {
                    return Err(
                        "builtin action `runs` must set a non-empty `builtin` implementation"
                            .to_string(),
                    );
                }
                if !self.runs.steps.is_empty() {
                    return Err("builtin action `runs` must not define `steps`".to_string());
                }
            }
            RunsKind::Composite => {
                if self
                    .runs
                    .builtin
                    .as_deref()
                    .is_some_and(|name| !name.trim().is_empty())
                {
                    return Err("composite action `runs` must not set `builtin`".to_string());
                }
                if self.runs.steps.is_empty() {
                    return Err("composite action `runs` must define at least one step".to_string());
                }
                for (index, step) in self.runs.steps.iter().enumerate() {
                    let what = format!("composite step {}", index + 1);
                    match (&step.run, &step.uses) {
                        (Some(_), Some(_)) | (None, None) => {
                            return Err(format!(
                                "{what}: a step must set exactly one of `run` or `uses`"
                            ));
                        }
                        (Some(run), None) => {
                            if run.trim().is_empty() {
                                return Err(format!("{what}: `run` must not be empty"));
                            }
                        }
                        (None, Some(uses)) => {
                            let trimmed = uses.trim();
                            ActionRef::parse(trimmed)
                                .map_err(|error| format!("{what}: invalid `uses`: {error}"))?;
                        }
                    }
                }
            }
        }
        if let Some(deprecated) = &self.deprecated
            && deprecated
                .message
                .as_deref()
                .is_none_or(|text| text.trim().is_empty())
            && deprecated
                .replacement
                .as_deref()
                .is_none_or(|text| text.trim().is_empty())
            && deprecated
                .migration
                .as_deref()
                .is_none_or(|text| text.trim().is_empty())
        {
            return Err(
                "`deprecated` metadata must set at least one of `message`, `replacement` or `migration`"
                    .to_string(),
            );
        }
        Ok(())
    }
}

fn validate_name(name: &str, kind: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err(format!("{kind} name must not be empty"));
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
    {
        return Err(format!(
            "{kind} name `{name}` contains invalid characters; use letters, digits, `_` or `-`"
        ));
    }
    Ok(())
}

/// Whether a literal value (or string representation of it) matches a type.
///
/// Workflow `with` values are often strings even for booleans and numbers, so
/// `"true"`/`"false"` and numeric strings are accepted for those types.
pub fn value_matches(expected: InputType, value: &serde_json::Value) -> bool {
    match expected {
        InputType::String => value.is_string(),
        InputType::Boolean => match value {
            serde_json::Value::Bool(_) => true,
            serde_json::Value::String(text) => {
                matches!(text.trim().to_ascii_lowercase().as_str(), "true" | "false")
            }
            _ => false,
        },
        InputType::Number => match value {
            serde_json::Value::Number(_) => true,
            serde_json::Value::String(text) => text.trim().parse::<f64>().is_ok(),
            _ => false,
        },
    }
}

/// Whether a value is a workflow expression whose type is only known at runtime.
pub fn is_expression(value: &serde_json::Value) -> bool {
    value
        .as_str()
        .is_some_and(|text| text.contains("${{") && text.contains("}}"))
}

/// A typed input validation failure for one action invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputError {
    pub code: &'static str,
    pub input: String,
    pub message: String,
    pub help: Option<String>,
}

/// Validate provided inputs against an action's typed interface.
///
/// Expressions such as `${{ inputs.foo }}` are accepted for any declared type
/// because their value is only known when the workflow runs. Missing required
/// inputs, unknown names and literal type mismatches are errors.
pub fn validate_inputs(
    manifest: &ActionManifest,
    provided: &BTreeMap<String, serde_json::Value>,
) -> Vec<InputError> {
    let mut errors = Vec::new();
    for name in provided.keys() {
        if !manifest.inputs.contains_key(name) {
            let available: Vec<String> = manifest.inputs.keys().cloned().collect();
            errors.push(InputError {
                code: "input::unknown",
                input: name.clone(),
                message: format!("action `{}` has no input `{name}`", manifest.name),
                help: if available.is_empty() {
                    Some("this action takes no inputs".to_string())
                } else {
                    Some(format!("declared inputs: {}", available.join(", ")))
                },
            });
        }
    }
    for (name, spec) in &manifest.inputs {
        match provided.get(name) {
            Some(value) => {
                if is_expression(value) {
                    continue;
                }
                if !value_matches(spec.input_type, value) {
                    errors.push(InputError {
                        code: "input::type-mismatch",
                        input: name.clone(),
                        message: format!(
                            "input `{name}` expects `{}`, got {}",
                            spec.input_type,
                            describe_json_value(value)
                        ),
                        help: Some(format!("pass a {} value for `{name}`", spec.input_type)),
                    });
                }
            }
            None => {
                if spec.required && spec.default.is_none() {
                    errors.push(InputError {
                        code: "input::missing-required",
                        input: name.clone(),
                        message: format!("required input `{name}` was not provided"),
                        help: Some(format!("set `{name}` in `with:`")),
                    });
                }
            }
        }
    }
    errors.sort_by(|a, b| a.code.cmp(b.code).then_with(|| a.input.cmp(&b.input)));
    errors
}

fn describe_json_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Bool(flag) => format!("boolean `{flag}`"),
        serde_json::Value::Number(number) => format!("number `{number}`"),
        serde_json::Value::String(text) => format!("string `{text}`"),
        serde_json::Value::Array(_) => "array".to_string(),
        serde_json::Value::Object(_) => "object".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUILTIN: &str = r#"
name = "checkout"
description = "Check out the repository"
privileged = false

[inputs.ref]
type = "string"
required = false
description = "Ref to check out"

[inputs.fetch-depth]
type = "number"
default = 1

[outputs.commit]
type = "string"
description = "Checked out commit"

[runs]
using = "builtin"
builtin = "checkout"
"#;

    #[test]
    fn parses_builtin_manifest_and_privileged_defaults_false() {
        let mut manifest = ActionManifest::from_toml(BUILTIN).expect("valid manifest");
        assert_eq!(manifest.name, "checkout");
        assert!(!manifest.privileged);
        assert_eq!(manifest.inputs["fetch-depth"].input_type, InputType::Number);
        assert_eq!(manifest.outputs["commit"].output_type, InputType::String);
        manifest.privileged = true;
        let roundtrip = manifest.to_toml().unwrap();
        let reparsed = ActionManifest::from_toml(&roundtrip).unwrap();
        assert!(reparsed.privileged);
    }

    #[test]
    fn omitted_privileged_defaults_false() {
        let manifest = ActionManifest::from_toml(
            "name = \"a\"\n[runs]\nusing = \"builtin\"\nbuiltin = \"x\"\n",
        )
        .unwrap();
        assert!(!manifest.privileged);
        assert!(!manifest.archived);
        assert!(manifest.deprecated.is_none());
    }

    #[test]
    fn parses_composite_and_deprecated_metadata() {
        let manifest = ActionManifest::from_toml(
            r#"
name = "setup"
archived = true

[deprecated]
message = "use v2"
replacement = "acme/setup@v2"
migration = "replace inputs.foo with inputs.bar"

[runs]
using = "composite"

[[runs.steps]]
uses = "actions/checkout@v4"

[[runs.steps]]
name = "build"
run = "make"

[[runs.steps]]
name = "tool"
uses = "acme/tools/run@v1"
with = { name = "${{ inputs.name }}" }
"#,
        )
        .unwrap();
        assert!(manifest.archived);
        assert_eq!(manifest.runs.using, RunsKind::Composite);
        assert_eq!(manifest.runs.steps.len(), 3);
        assert_eq!(manifest.runs.steps[2].with["name"], "${{ inputs.name }}");
        let hint = manifest.deprecated.as_ref().unwrap().hint();
        assert!(hint.contains("acme/setup@v2"));
        assert!(hint.contains("replace inputs.foo"));
    }

    #[test]
    fn rejects_bad_manifest_shapes_and_defaults() {
        assert!(
            ActionManifest::from_toml(
                "name = \"a\"\n[inputs.x]\ntype = \"number\"\ndefault = \"nope\"\n[runs]\nusing = \"builtin\"\nbuiltin = \"a\"\n"
            )
            .is_err()
        );
        assert!(
            ActionManifest::from_toml("name = \"a\"\n[runs]\nusing = \"composite\"\n").is_err()
        );
        assert!(
            ActionManifest::from_toml(
                "name = \"a\"\n[runs]\nusing = \"builtin\"\nbuiltin = \"a\"\n[[runs.steps]]\nrun = \"x\"\n"
            )
            .is_err()
        );
        assert!(
            ActionManifest::from_toml(
                "name = \"a\"\n[runs]\nusing = \"composite\"\n[[runs.steps]]\nrun = \"x\"\nuses = \"actions/checkout@v4\"\n"
            )
            .is_err()
        );
    }

    #[test]
    fn validates_typed_inputs() {
        let manifest = ActionManifest::from_toml(BUILTIN).unwrap();
        let mut provided = BTreeMap::new();
        provided.insert("fetch-depth".to_string(), serde_json::json!("abc"));
        provided.insert("ref".to_string(), serde_json::json!(true));
        let errors = validate_inputs(&manifest, &provided);
        assert_eq!(errors.len(), 2);
        assert!(
            errors
                .iter()
                .any(|e| e.code == "input::type-mismatch" && e.input == "fetch-depth")
        );
        assert!(
            errors
                .iter()
                .any(|e| e.code == "input::type-mismatch" && e.input == "ref")
        );

        let mut required = manifest.clone();
        required.inputs.get_mut("ref").unwrap().required = true;
        let errors = validate_inputs(&required, &BTreeMap::new());
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code, "input::missing-required");

        let mut expression = BTreeMap::new();
        expression.insert("ref".to_string(), serde_json::json!("main"));
        expression.insert(
            "fetch-depth".to_string(),
            serde_json::json!("${{ inputs.depth }}"),
        );
        assert!(validate_inputs(&required, &expression).is_empty());
    }
}
