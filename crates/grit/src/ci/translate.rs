//! Workflow discovery and translation from GitHub/Forgejo dialects to Grit CI.
//!
//! Precedence for discovering workflows from a repository tree follows the
//! configured [`crate::config_files::WorkflowSource`]: `grit` uses only
//! `.grit/workflows/`; `github` and `forgejo` fall back to that forge's
//! directory; `either` uses a single `.github/` or `.forgejo/` directory when
//! only one exists and neither when both exist.
//!
//! Translation normalizes GitHub/Forgejo syntax into Grit's workflow model:
//! `on` string/list/mapping forms, GitHub-style permission mappings, and
//! built-in checkout uses (`actions/checkout@*` and `grit/checkout@*` are
//! canonicalized to `grit/checkout@v1`). Grit action references
//! (`org/repo[/path]@ref`) are preserved for resolution against built-ins and
//! repository-vendored composite actions; remote marketplace actions with
//! unknown names are rejected with a clear diagnostic and never fetched over
//! the network. GitHub-style `${{ ... }}` expressions are left intact for the
//! runner to evaluate.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

use crate::ci::workflow::{Workflow, WorkflowError, parse_workflow_value};
use crate::config_files::WorkflowSource;

/// Which repository workflow convention a discovered workflow came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowDialect {
    Grit,
    Forgejo,
    GitHub,
}

impl WorkflowDialect {
    pub const fn as_str(self) -> &'static str {
        match self {
            WorkflowDialect::Grit => "grit",
            WorkflowDialect::Forgejo => "forgejo",
            WorkflowDialect::GitHub => "github",
        }
    }

    pub const fn workflow_dir(self) -> &'static str {
        match self {
            WorkflowDialect::Grit => ".grit/workflows/",
            WorkflowDialect::Forgejo => ".forgejo/workflows/",
            WorkflowDialect::GitHub => ".github/workflows/",
        }
    }
}

impl fmt::Display for WorkflowDialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A workflow discovered in a repository tree.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiscoveredWorkflow {
    pub path: String,
    pub dialect: WorkflowDialect,
    pub workflow: Workflow,
}

/// Discover workflows in a repository file map, applying directory precedence.
///
/// Each file is parsed independently; failures are returned per-file in path
/// order so a caller can surface diagnostics for all workflows at once. If no
/// workflow files exist in any supported directory, the result is empty.
pub fn discover_workflows(
    files: &BTreeMap<String, String>,
    source: WorkflowSource,
) -> Vec<Result<DiscoveredWorkflow, WorkflowError>> {
    let mut grit_paths = Vec::new();
    let mut forgejo_paths = Vec::new();
    let mut github_paths = Vec::new();
    for path in files.keys() {
        if is_direct_workflow_file(path, WorkflowDialect::Grit.workflow_dir()) {
            grit_paths.push(path.clone());
        } else if is_direct_workflow_file(path, WorkflowDialect::Forgejo.workflow_dir()) {
            forgejo_paths.push(path.clone());
        } else if is_direct_workflow_file(path, WorkflowDialect::GitHub.workflow_dir()) {
            github_paths.push(path.clone());
        }
    }
    grit_paths.sort();
    forgejo_paths.sort();
    github_paths.sort();

    let (paths, dialect) = if !grit_paths.is_empty() {
        (grit_paths, WorkflowDialect::Grit)
    } else {
        match source {
            WorkflowSource::Grit => (Vec::new(), WorkflowDialect::Grit),
            WorkflowSource::Github => (github_paths, WorkflowDialect::GitHub),
            WorkflowSource::Forgejo => (forgejo_paths, WorkflowDialect::Forgejo),
            WorkflowSource::Either => match (github_paths.is_empty(), forgejo_paths.is_empty()) {
                (false, true) => (github_paths, WorkflowDialect::GitHub),
                (true, false) => (forgejo_paths, WorkflowDialect::Forgejo),
                _ => (Vec::new(), WorkflowDialect::Grit),
            },
        }
    };

    paths
        .into_iter()
        .map(|path| {
            let yaml = files.get(&path).map(String::as_str).unwrap_or("");
            let value: Value = serde_yaml::from_str(yaml)
                .map_err(|error| WorkflowError::new(&path, format!("invalid YAML: {error}")))?;
            let workflow = translate_workflow(&value, dialect, &path)?;
            Ok(DiscoveredWorkflow {
                path,
                dialect,
                workflow,
            })
        })
        .collect()
}

fn is_direct_workflow_file(path: &str, dir: &str) -> bool {
    let Some(rest) = path.strip_prefix(dir) else {
        return false;
    };
    if rest.is_empty() || rest.contains('/') {
        return false;
    }
    let Some((stem, extension)) = rest.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty() && matches!(extension, "yml" | "yaml")
}

/// Translate a parsed YAML workflow value from `dialect` into Grit's model.
///
/// Grit, GitHub and Forgejo workflows all share the parser's flexible handling
/// of `on` forms and permissions forms; dialect translation adds canonical
/// normalization and names the dialect in unsupported-feature diagnostics.
pub fn translate_workflow(
    value: &Value,
    dialect: WorkflowDialect,
    path: &str,
) -> Result<Workflow, WorkflowError> {
    let normalized = normalize_dialect_value(value);
    parse_workflow_value(path, &normalized).map_err(|error| {
        let message = if dialect == WorkflowDialect::Grit {
            error.message
        } else {
            format!("{} translation: {}", dialect, error.message)
        };
        WorkflowError::new(path, message)
    })
}

/// Normalize dialect-level spellings before parsing into the shared model.
///
/// In particular, some YAML 1.1 parsers expose the unquoted `on` key as the
/// boolean `true`; rewrite that key to the canonical string `on`.
fn normalize_dialect_value(value: &Value) -> Value {
    let Some(map) = value.as_mapping() else {
        return value.clone();
    };
    let has_on = map
        .keys()
        .any(|key| matches!(key, Value::String(text) if text == "on"));
    if has_on {
        return value.clone();
    }
    let mut normalized = map.clone();
    if let Some(entry) = normalized.remove(Value::Bool(true)) {
        normalized.insert(Value::String("on".to_string()), entry);
    }
    Value::Mapping(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci::workflow::CANONICAL_CHECKOUT;

    fn files(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(path, content)| ((*path).to_string(), (*content).to_string()))
            .collect()
    }

    const MINIMAL: &str =
        "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n";

    #[test]
    fn precedence_grit_over_forgejo_over_github() {
        let all = files(&[
            (".grit/workflows/ci.yml", MINIMAL),
            (".forgejo/workflows/ci.yml", MINIMAL),
            (".github/workflows/ci.yml", MINIMAL),
        ]);
        for source in [
            WorkflowSource::Grit,
            WorkflowSource::Github,
            WorkflowSource::Forgejo,
            WorkflowSource::Either,
        ] {
            let discovered = discover_workflows(&all, source);
            assert_eq!(discovered.len(), 1);
            let found = discovered[0].as_ref().unwrap();
            assert_eq!(found.path, ".grit/workflows/ci.yml");
            assert_eq!(found.dialect, WorkflowDialect::Grit);
        }

        let github_only = files(&[(".github/workflows/ci.yml", MINIMAL)]);
        for source in [WorkflowSource::Github, WorkflowSource::Either] {
            let discovered = discover_workflows(&github_only, source);
            assert_eq!(discovered.len(), 1);
            assert_eq!(
                discovered[0].as_ref().unwrap().dialect,
                WorkflowDialect::GitHub
            );
        }
        for source in [WorkflowSource::Grit, WorkflowSource::Forgejo] {
            assert!(discover_workflows(&github_only, source).is_empty());
        }

        let forgejo_only = files(&[(".forgejo/workflows/ci.yml", MINIMAL)]);
        for source in [WorkflowSource::Forgejo, WorkflowSource::Either] {
            let discovered = discover_workflows(&forgejo_only, source);
            assert_eq!(discovered.len(), 1);
            assert_eq!(
                discovered[0].as_ref().unwrap().dialect,
                WorkflowDialect::Forgejo
            );
        }
        for source in [WorkflowSource::Grit, WorkflowSource::Github] {
            assert!(discover_workflows(&forgejo_only, source).is_empty());
        }

        let both = files(&[
            (".forgejo/workflows/ci.yaml", MINIMAL),
            (".github/workflows/ci.yml", MINIMAL),
        ]);
        assert!(discover_workflows(&both, WorkflowSource::Either).is_empty());
        assert_eq!(
            discover_workflows(&both, WorkflowSource::Github)[0]
                .as_ref()
                .unwrap()
                .dialect,
            WorkflowDialect::GitHub
        );
        assert_eq!(
            discover_workflows(&both, WorkflowSource::Forgejo)[0]
                .as_ref()
                .unwrap()
                .dialect,
            WorkflowDialect::Forgejo
        );
    }

    #[test]
    fn multiple_files_are_sorted_and_errors_are_per_file() {
        let tree = files(&[
            (".github/workflows/b.yml", MINIMAL),
            (".github/workflows/a.yml", "on: [pull_request]\njobs: {}\n"),
            (".github/workflows/notes.txt", "ignored"),
            (".github/workflows/sub/nested.yml", "ignored"),
        ]);
        let discovered = discover_workflows(&tree, WorkflowSource::Github);
        assert_eq!(discovered.len(), 2);
        assert_eq!(
            discovered[0].as_ref().unwrap_err().path,
            ".github/workflows/a.yml"
        );
        assert_eq!(
            discovered[1].as_ref().unwrap().path,
            ".github/workflows/b.yml"
        );
    }

    #[test]
    fn github_on_forms_and_checkout_translate() {
        let yaml = r#"
name: GitHub CI
on:
  push:
    branches: [main]
  workflow_dispatch:
permissions:
  contents: read
  packages: write
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.ref }}
          fetch-depth: 1
      - name: Test
        if: ${{ success() }}
        run: cargo test
"#;
        let value: Value = serde_yaml::from_str(yaml).unwrap();
        let error = translate_workflow(&value, WorkflowDialect::GitHub, ".github/workflows/ci.yml")
            .unwrap_err();
        assert!(error.message.contains("packages"), "{error}");
        assert!(error.message.contains("github translation"), "{error}");

        let mut value: Value = serde_yaml::from_str(yaml).unwrap();
        value
            .as_mapping_mut()
            .unwrap()
            .get_mut(Value::String("permissions".to_string()))
            .unwrap()
            .as_mapping_mut()
            .unwrap()
            .remove(Value::String("packages".to_string()));
        let workflow =
            translate_workflow(&value, WorkflowDialect::GitHub, ".github/workflows/ci.yml")
                .unwrap();
        assert_eq!(workflow.name.as_deref(), Some("GitHub CI"));
        let step = &workflow.jobs["test"].steps[0];
        assert_eq!(step.uses.as_deref(), Some(CANONICAL_CHECKOUT));
        assert_eq!(step.run, None);
        assert_eq!(
            step.with.get("ref").map(String::as_str),
            Some("${{ github.ref }}")
        );
        assert_eq!(
            workflow.jobs["test"].steps[1].if_condition.as_deref(),
            Some("${{ success() }}")
        );
    }

    #[test]
    fn unsupported_action_names_dialect_and_limitation() {
        let yaml = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/github-script@v7\n";
        let value: Value = serde_yaml::from_str(yaml).unwrap();
        let error = translate_workflow(&value, WorkflowDialect::GitHub, ".github/workflows/ci.yml")
            .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("actions/github-script@v7"), "{text}");
        assert!(text.contains("unknown built-in action"), "{text}");
        assert!(text.contains("not fetched"), "{text}");
        assert!(text.contains("github translation"), "{text}");
    }

    #[test]
    fn custom_and_builtin_composite_actions_translate_for_github() {
        let yaml = r#"
on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
      - uses: actions/echo@v1
        with:
          message: hi
      - uses: acme/shared-action@v1
"#;
        let value: Value = serde_yaml::from_str(yaml).unwrap();
        let workflow =
            translate_workflow(&value, WorkflowDialect::GitHub, ".github/workflows/ci.yml")
                .unwrap();
        let steps = &workflow.jobs["a"].steps;
        assert_eq!(steps[0].uses.as_deref(), Some(CANONICAL_CHECKOUT));
        assert_eq!(steps[1].uses.as_deref(), Some("grit/echo@v1"));
        assert_eq!(steps[2].uses.as_deref(), Some("acme/shared-action@v1"));
    }

    #[test]
    fn forgejo_is_github_compatible() {
        let yaml = "on: [push, workflow_dispatch]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v3\n";
        let tree = files(&[(".forgejo/workflows/ci.yml", yaml)]);
        let discovered = discover_workflows(&tree, WorkflowSource::Forgejo);
        let found = discovered[0].as_ref().unwrap();
        assert_eq!(found.dialect, WorkflowDialect::Forgejo);
        assert_eq!(
            found.workflow.jobs["a"].steps[0].uses.as_deref(),
            Some(CANONICAL_CHECKOUT)
        );
    }

    #[test]
    fn bool_on_key_is_normalized_for_github() {
        let yaml = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n";
        let mut value: Value = serde_yaml::from_str(yaml).unwrap();
        let map = value.as_mapping_mut().unwrap();
        let entry = map.remove(Value::String("on".to_string())).unwrap();
        map.insert(Value::Bool(true), entry);
        let workflow =
            translate_workflow(&value, WorkflowDialect::GitHub, ".github/workflows/ci.yml")
                .unwrap();
        assert!(workflow.on.push.is_some());
    }

    #[test]
    fn no_workflows_returns_empty() {
        let tree = files(&[("README.md", "hi"), (".github/workflows/readme.md", "x")]);
        for source in [
            WorkflowSource::Grit,
            WorkflowSource::Github,
            WorkflowSource::Forgejo,
            WorkflowSource::Either,
        ] {
            assert!(discover_workflows(&tree, source).is_empty());
            assert!(discover_workflows(&BTreeMap::new(), source).is_empty());
        }
    }
}
