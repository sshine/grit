//! Progressive validation and diagnostic rendering for `_config` repositories.
//!
//! The same engine validates local working trees (`grit config validate`) and
//! server-side configuration trees on Git pushes and API writes. Reports are
//! structured so the CLI can render human diagnostics or JSON, and the server
//! can return the exact rendered diagnostics as a rejection reason.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Range;
use std::str::FromStr;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use toml::de::{DeTable, DeValue};

use crate::config_files::{
    ActionPolicyMode, ActionPolicySettings, BindingSpec, CONFIG_REPO, DEFAULTS_FILE,
    MAX_REPO_DESCRIPTION_CHARS, ORG_FILE, OrgFile, OrgsFile, ROOT_CONFIG_FILE, ROOT_ORG,
    ROOT_ORG_TEMPLATE_FILE, ROOT_ORGS_FILE, ROOT_REPO_DEFAULTS_FILE, RepoDefaultsFile, RepoFile,
    RepoSidebarComponent, RepoTab, RootConfigFile, RunnerDefinition, normalize_branch,
    repo_file_path, runner_definition_errors, validate_action_policy_target, validate_org_name,
    validate_repo_description, validate_repo_name,
};
use crate::model::{Action, SubjectRef, VisibilityPreset};
use crate::rules::{
    COMMIT_METADATA_FIELDS, RULE_ARRAY_FIELDS, RULE_BOOL_FIELDS, RULE_ENFORCEMENT_VALUES,
    RULE_FIELDS, RULE_FILE_FIELDS, RuleEnforcement,
};

/// Which `_config` repository layout is being validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigKind {
    /// `_root/_config`: `config.toml`, `orgs.toml`, `org-template.toml`, `repo-defaults.toml`.
    Root,
    /// An organisation's `_config`: `org.toml`, `defaults.toml`, `repos/*.toml`.
    Org,
}

impl ConfigKind {
    pub const fn label(self) -> &'static str {
        match self {
            ConfigKind::Root => "root",
            ConfigKind::Org => "org",
        }
    }
}

impl fmt::Display for ConfigKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// The progressive validation stages. Diagnostics retain their stage so output
/// clearly shows which layer of the configuration failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    Layout,
    Syntax,
    Schema,
    Semantic,
}

impl Stage {
    pub const ALL: [Stage; 4] = [Stage::Layout, Stage::Syntax, Stage::Schema, Stage::Semantic];

    pub const fn number(self) -> u8 {
        match self {
            Stage::Layout => 1,
            Stage::Syntax => 2,
            Stage::Schema => 3,
            Stage::Semantic => 4,
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Stage::Layout => "Layout",
            Stage::Syntax => "TOML syntax",
            Stage::Schema => "Schema",
            Stage::Semantic => "Semantics",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

/// A source position in a configuration file. Line and column are 1-based;
/// line 0 is used for diagnostics that refer to a file as a whole (for example
/// a missing file).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

impl Location {
    fn file_only(file: impl Into<String>) -> Self {
        Self {
            file: file.into(),
            line: 0,
            column: 0,
            end_line: 0,
            end_column: 0,
        }
    }

    fn file_start(file: impl Into<String>) -> Self {
        Self {
            file: file.into(),
            line: 1,
            column: 1,
            end_line: 1,
            end_column: 1,
        }
    }
}

/// The source line and caret span rendered under a diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceContext {
    pub line: usize,
    pub text: String,
    pub caret_start: usize,
    pub caret_len: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatedLocation {
    pub location: Location,
    pub message: String,
}

/// A single structured validation diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub stage: Stage,
    pub severity: Severity,
    /// Stable namespaced code such as `config::unknown-action`.
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<SourceContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<RelatedLocation>,
}

impl Diagnostic {
    fn error(stage: Stage, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            stage,
            severity: Severity::Error,
            code: code.into(),
            message: message.into(),
            location: None,
            context: None,
            help: None,
            related: Vec::new(),
        }
    }

    /// Render one diagnostic with source snippet, caret, help and related sites.
    pub fn render_human(&self) -> String {
        let mut out = String::new();
        let severity = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        out.push_str(&format!("  {severity}[{}]: {}\n", self.code, self.message));
        if let Some(location) = &self.location {
            if location.line == 0 {
                out.push_str(&format!("    --> {}\n", location.file));
            } else if let Some(context) = &self.context {
                out.push_str(&format!(
                    "    --> {}:{}:{}\n",
                    location.file, location.line, location.column
                ));
                let width = location.line.to_string().len();
                out.push_str(&format!(
                    "    {:>width$} | {}\n",
                    context.line, context.text
                ));
                let caret_indent =
                    " ".repeat(4 + width + 3 + context.caret_start.saturating_sub(1));
                out.push_str(&caret_indent);
                out.push_str(&"^".repeat(context.caret_len.max(1)));
                out.push('\n');
            } else {
                out.push_str(&format!(
                    "    --> {}:{}:{}\n",
                    location.file, location.line, location.column
                ));
            }
        }
        if let Some(help) = &self.help {
            out.push_str(&format!("    help: {help}\n"));
        }
        for related in &self.related {
            if related.location.line == 0 {
                out.push_str(&format!(
                    "    note: {}\n      --> {}\n",
                    related.message, related.location.file
                ));
            } else {
                out.push_str(&format!(
                    "    note: {}\n      --> {}:{}:{}\n",
                    related.message,
                    related.location.file,
                    related.location.line,
                    related.location.column
                ));
            }
        }
        out
    }
}

/// The complete result of validating one configuration tree.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidationReport {
    pub kind: ConfigKind,
    pub files_checked: usize,
    pub diagnostics: Vec<Diagnostic>,
}

impl ValidationReport {
    pub fn is_valid(&self) -> bool {
        !self
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == Severity::Error)
    }

    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Warning)
            .count()
    }

    pub fn diagnostics_for(&self, stage: Stage) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(move |diagnostic| diagnostic.stage == stage)
    }

    /// Render the report as progressive, stage-grouped human diagnostics.
    /// This exact string is reused by CLI output and Git push/API rejection
    /// reasons so local and server diagnostics match.
    pub fn render_human(&self) -> String {
        let mut out = String::new();
        let files_word = if self.files_checked == 1 {
            "file"
        } else {
            "files"
        };
        let errors = self.error_count();
        let warnings = self.warning_count();
        let warning_suffix = if warnings > 0 {
            format!(
                ", {warnings} {}",
                if warnings == 1 { "warning" } else { "warnings" }
            )
        } else {
            String::new()
        };
        if self.is_valid() {
            out.push_str(&format!(
                "✓ Configuration is valid ({}): {} {files_word} checked{warning_suffix}\n",
                self.kind.label(),
                self.files_checked
            ));
        } else {
            let error_word = if errors == 1 { "error" } else { "errors" };
            let files_with_errors = self
                .diagnostics
                .iter()
                .filter_map(|diagnostic| diagnostic.location.as_ref())
                .map(|location| location.file.as_str())
                .collect::<BTreeSet<_>>()
                .len();
            let files_with_errors_word = if files_with_errors == 1 {
                "file"
            } else {
                "files"
            };
            out.push_str(&format!(
                "Configuration validation failed ({}): {} {files_word} checked, {errors} {error_word} in {files_with_errors} {files_with_errors_word}{warning_suffix}\n",
                self.kind.label(),
                self.files_checked,
            ));
        }
        out.push('\n');
        for stage in Stage::ALL {
            let stage_errors = self
                .diagnostics_for(stage)
                .filter(|diagnostic| diagnostic.severity == Severity::Error)
                .count();
            let stage_warnings = self
                .diagnostics_for(stage)
                .filter(|diagnostic| diagnostic.severity == Severity::Warning)
                .count();
            let mark = if stage_errors == 0 { "✓" } else { "✗" };
            let status = match (stage_errors, stage_warnings) {
                (0, 0) => "passed".to_string(),
                (0, warnings) => format!(
                    "{warnings} {}",
                    if warnings == 1 { "warning" } else { "warnings" }
                ),
                (errors, 0) => format!("{errors} {}", if errors == 1 { "error" } else { "errors" }),
                (errors, warnings) => format!(
                    "{errors} {}, {warnings} {}",
                    if errors == 1 { "error" } else { "errors" },
                    if warnings == 1 { "warning" } else { "warnings" }
                ),
            };
            out.push_str(&format!(
                "  {mark} Stage {} · {:<13} {status}\n",
                stage.number(),
                stage.display_name()
            ));
        }
        if !self.diagnostics.is_empty() {
            for stage in Stage::ALL {
                let stage_diagnostics = self.diagnostics_for(stage).collect::<Vec<_>>();
                if stage_diagnostics.is_empty() {
                    continue;
                }
                out.push('\n');
                out.push_str(&format!(
                    "── Stage {} · {} ──\n",
                    stage.number(),
                    stage.display_name()
                ));
                for diagnostic in stage_diagnostics {
                    out.push_str(&diagnostic.render_human());
                }
            }
        }
        out.trim_end().to_string()
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("validation report serializes to JSON")
    }
}

/// Detect whether a file map looks like the root `_config` or an org `_config`.
/// Callers may still override this with `--kind`.
pub fn detect_kind(files: &BTreeMap<String, String>) -> ConfigKind {
    let mut root_markers = 0usize;
    let mut org_markers = 0usize;
    for path in files.keys() {
        match path.as_str() {
            ROOT_CONFIG_FILE
            | ROOT_ORGS_FILE
            | ROOT_ORG_TEMPLATE_FILE
            | ROOT_REPO_DEFAULTS_FILE => root_markers += 1,
            ORG_FILE | DEFAULTS_FILE => org_markers += 1,
            other
                if (other.starts_with("repos/") || other.starts_with("rules/"))
                    && other.ends_with(".toml") =>
            {
                org_markers += 1;
            }
            _ => {}
        }
    }
    if root_markers > 0 && org_markers == 0 {
        ConfigKind::Root
    } else if org_markers > 0 && root_markers == 0 {
        ConfigKind::Org
    } else if root_markers >= org_markers {
        ConfigKind::Root
    } else {
        ConfigKind::Org
    }
}

/// Validate a complete configuration tree. Non-TOML documentation files are
/// ignored so the same function works on Git trees and working directories.
pub fn validate_config_files(
    kind: ConfigKind,
    files: &BTreeMap<String, String>,
) -> ValidationReport {
    let mut report = ValidationReport {
        kind,
        files_checked: files.keys().filter(|path| path.ends_with(".toml")).count(),
        diagnostics: Vec::new(),
    };
    match kind {
        ConfigKind::Root => root_stages(files, &mut report.diagnostics),
        ConfigKind::Org => org_stages(files, &mut report.diagnostics),
    }
    report
}

fn root_stages(files: &BTreeMap<String, String>, diagnostics: &mut Vec<Diagnostic>) {
    let required = [
        ROOT_CONFIG_FILE,
        ROOT_ORG_TEMPLATE_FILE,
        ROOT_REPO_DEFAULTS_FILE,
        ROOT_ORGS_FILE,
    ];
    for path in files.keys().filter(|path| path.ends_with(".toml")) {
        check_relative_path(path, diagnostics);
        if !required.contains(&path.as_str()) {
            let mut diagnostic = Diagnostic::error(
                Stage::Layout,
                "config::unexpected-file",
                format!("unexpected configuration file `{path}`"),
            );
            diagnostic.location = Some(Location::file_only(path));
            diagnostic.help = Some(format!(
                "root `_config` allows only {}",
                required.join(", ")
            ));
            diagnostics.push(diagnostic);
        }
    }
    for file in required {
        if !files.contains_key(file) {
            let mut diagnostic = Diagnostic::error(
                Stage::Layout,
                "config::missing-file",
                format!("`{file}` is required"),
            );
            diagnostic.location = Some(Location::file_only(file));
            diagnostic.help = Some(root_file_help(file));
            diagnostics.push(diagnostic);
        }
    }
    if let Some(source) = files.get(ROOT_ORGS_FILE)
        && let Ok(document) = DeTable::parse(source)
        && let Ok(orgs) = toml::from_str::<OrgsFile>(source)
    {
        let mut meta = FileMeta::default();
        collect_table_meta(document.get_ref(), "", &mut meta);
        for (index, org) in orgs.orgs.iter().enumerate() {
            if let Err(error) = validate_org_name(org) {
                let mut diagnostic = diagnostic_at(
                    Stage::Layout,
                    "config::invalid-org-name",
                    error,
                    ROOT_ORGS_FILE,
                    source,
                    meta.orgs_items.get(index).cloned(),
                );
                diagnostic.help = Some(
                    "use ASCII letters, digits, `.`, `_` and `-`; maximum 100 characters"
                        .to_string(),
                );
                diagnostics.push(diagnostic);
            }
        }
    }

    let syntax_ok = syntax_stage(files, diagnostics);
    let mut metas = BTreeMap::new();
    let mut root_config: Option<RootConfigFile> = None;
    let mut org_template: Option<OrgFile> = None;
    let mut repo_defaults: Option<RepoDefaultsFile> = None;
    let mut orgs: Option<OrgsFile> = None;

    for path in files.keys() {
        if !syntax_ok.contains(path) {
            continue;
        }
        if !required.contains(&path.as_str()) {
            continue;
        }
        let source = &files[path];
        let Ok(document) = DeTable::parse(source) else {
            continue;
        };
        let table = document.get_ref();
        let before = diagnostics.len();
        match path.as_str() {
            ROOT_CONFIG_FILE => schema_check_root_config(path, source, table, diagnostics),
            ROOT_ORG_TEMPLATE_FILE => schema_check_org_file(path, source, table, diagnostics),
            ROOT_REPO_DEFAULTS_FILE => schema_check_repo_defaults(path, source, table, diagnostics),
            ROOT_ORGS_FILE => schema_check_orgs(path, source, table, diagnostics),
            _ => continue,
        }
        let mut meta = FileMeta::default();
        collect_table_meta(table, "", &mut meta);
        metas.insert(path.clone(), meta);
        if diagnostics.len() != before {
            continue;
        }
        match path.as_str() {
            ROOT_CONFIG_FILE => {
                root_config = parse_typed_schema::<RootConfigFile>(path, source, diagnostics);
            }
            ROOT_ORG_TEMPLATE_FILE => {
                org_template = parse_typed_schema::<OrgFile>(path, source, diagnostics);
            }
            ROOT_REPO_DEFAULTS_FILE => {
                repo_defaults = parse_typed_schema::<RepoDefaultsFile>(path, source, diagnostics);
            }
            ROOT_ORGS_FILE => {
                orgs = parse_typed_schema::<OrgsFile>(path, source, diagnostics);
            }
            _ => {}
        }
    }

    if metas.contains_key(ROOT_CONFIG_FILE)
        && let Some(source) = files.get(ROOT_CONFIG_FILE)
        && let Ok(document) = DeTable::parse(source)
        && let Some(display) = document
            .get_ref()
            .get("display")
            .and_then(|entry| entry.get_ref().as_table())
    {
        let mut check = SemanticCheck {
            file: ROOT_CONFIG_FILE,
            source,
            diagnostics,
        };
        validate_repo_sidebar(&mut check, display);
        validate_repo_tabs(&mut check, display);
    }

    if let Some(root_config) = &root_config {
        let source = files
            .get(ROOT_CONFIG_FILE)
            .map(String::as_str)
            .unwrap_or("");
        let meta = metas.get(ROOT_CONFIG_FILE).cloned().unwrap_or_default();
        let mut check = SemanticCheck {
            file: ROOT_CONFIG_FILE,
            source,
            diagnostics,
        };
        validate_runners(&mut check, &root_config.runner, &meta.runners);
        validate_action_policy(&mut check, &root_config.actions, "actions", &meta);
    }

    if let Some(org_template) = &org_template {
        let source = files
            .get(ROOT_ORG_TEMPLATE_FILE)
            .map(String::as_str)
            .unwrap_or("");
        let meta = metas
            .get(ROOT_ORG_TEMPLATE_FILE)
            .cloned()
            .unwrap_or_default();
        let mut check = SemanticCheck {
            file: ROOT_ORG_TEMPLATE_FILE,
            source,
            diagnostics,
        };
        validate_bindings(&mut check, &org_template.bindings, &meta.bindings);
    }
    if let Some(repo_defaults) = &repo_defaults {
        let source = files
            .get(ROOT_REPO_DEFAULTS_FILE)
            .map(String::as_str)
            .unwrap_or("");
        let meta = metas
            .get(ROOT_REPO_DEFAULTS_FILE)
            .cloned()
            .unwrap_or_default();
        let mut check = SemanticCheck {
            file: ROOT_REPO_DEFAULTS_FILE,
            source,
            diagnostics,
        };
        validate_repo_defaults(&mut check, repo_defaults, &meta);
    }
    if let Some(orgs) = &orgs {
        let source = files.get(ROOT_ORGS_FILE).map(String::as_str).unwrap_or("");
        let meta = metas.get(ROOT_ORGS_FILE).cloned().unwrap_or_default();
        let mut check = SemanticCheck {
            file: ROOT_ORGS_FILE,
            source,
            diagnostics,
        };
        validate_orgs(&mut check, &orgs.orgs, &meta);
    }
}

fn root_file_help(file: &str) -> String {
    match file {
        ROOT_CONFIG_FILE => {
            "add `config.toml` with `[gitops]` and `[display]` sections".to_string()
        }
        ROOT_ORG_TEMPLATE_FILE => "add `org-template.toml` with an `[org]` section".to_string(),
        ROOT_REPO_DEFAULTS_FILE => "add `repo-defaults.toml` with a `[repo]` section".to_string(),
        ROOT_ORGS_FILE => {
            "add `orgs.toml` listing organisations as an `orgs = [...]` array".to_string()
        }
        _ => "add the required configuration file".to_string(),
    }
}

fn org_stages(files: &BTreeMap<String, String>, diagnostics: &mut Vec<Diagnostic>) {
    for path in files.keys().filter(|path| path.ends_with(".toml")) {
        check_relative_path(path, diagnostics);
    }
    for file in [ORG_FILE, DEFAULTS_FILE] {
        if !files.contains_key(file) {
            let mut diagnostic = Diagnostic::error(
                Stage::Layout,
                "config::missing-file",
                format!("`{file}` is required"),
            );
            diagnostic.location = Some(Location::file_only(file));
            diagnostic.help = Some(match file {
                ORG_FILE => "add `org.toml` with an `[org]` section".to_string(),
                DEFAULTS_FILE => "add `defaults.toml` with a `[repo]` section".to_string(),
                _ => "add the required configuration file".to_string(),
            });
            diagnostics.push(diagnostic);
        }
    }
    let config_repo_path = repo_file_path(CONFIG_REPO);
    if !files.contains_key(&config_repo_path) {
        let mut diagnostic = Diagnostic::error(
            Stage::Layout,
            "config::missing-file",
            format!(
                "{config_repo_path} is required to configure the reserved `{CONFIG_REPO}` repository"
            ),
        );
        diagnostic.location = Some(Location::file_only(&config_repo_path));
        diagnostic.help = Some(format!("add `{config_repo_path}` with a `[repo]` section"));
        diagnostics.push(diagnostic);
    }

    let mut known_repos = BTreeSet::new();
    let mut known_rule_repos = BTreeSet::new();
    for path in files.keys().filter(|path| path.ends_with(".toml")) {
        if path == ORG_FILE || path == DEFAULTS_FILE {
            continue;
        }
        if let Some(rest) = path.strip_prefix("repos/")
            && let Some(name) = rest.strip_suffix(".toml")
        {
            if name.is_empty() || name.contains('/') {
                let mut diagnostic = Diagnostic::error(
                    Stage::Layout,
                    "config::invalid-repo-path",
                    format!("invalid repository configuration path `{path}`"),
                );
                diagnostic.location = Some(Location::file_only(path));
                diagnostic.help = Some(
                    "repository files must be named `repos/<name>.toml` without nested directories"
                        .to_string(),
                );
                diagnostics.push(diagnostic);
            } else {
                known_repos.insert(name.to_string());
                if let Err(error) = validate_repo_name(name) {
                    let mut diagnostic =
                        Diagnostic::error(Stage::Layout, "config::invalid-repo-name", error);
                    diagnostic.location = Some(Location::file_only(path));
                    diagnostic.help = Some(
                        "use ASCII letters, digits, `.`, `_` and `-` for repository names"
                            .to_string(),
                    );
                    diagnostics.push(diagnostic);
                }
            }
            continue;
        }
        if let Some(rest) = path.strip_prefix("rules/") {
            if let Some(name) = rest.strip_suffix(".toml")
                && !name.is_empty()
                && !name.contains('/')
            {
                if let Err(error) = validate_repo_name(name) {
                    let mut diagnostic =
                        Diagnostic::error(Stage::Layout, "config::invalid-repo-name", error);
                    diagnostic.location = Some(Location::file_start(path));
                    diagnostic.help = Some(
                        "use ASCII letters, digits, `.`, `_` and `-` for repository names"
                            .to_string(),
                    );
                    diagnostics.push(diagnostic);
                } else {
                    known_rule_repos.insert(name.to_string());
                }
                continue;
            }
            let mut diagnostic = Diagnostic::error(
                Stage::Layout,
                "config::invalid-rule-path",
                format!("invalid rules configuration path `{path}`"),
            );
            diagnostic.location = Some(Location::file_only(path));
            diagnostic.help = Some(
                "rules files must be named `rules/<name>.toml` without nested directories"
                    .to_string(),
            );
            diagnostics.push(diagnostic);
            continue;
        }
        let mut diagnostic = Diagnostic::error(
            Stage::Layout,
            "config::unexpected-file",
            format!("unexpected configuration file `{path}`"),
        );
        diagnostic.location = Some(Location::file_only(path));
        diagnostic.help = Some(
            "organisation `_config` allows `org.toml`, `defaults.toml`, `repos/<name>.toml` and `rules/<name>.toml`"
                .to_string(),
        );
        diagnostics.push(diagnostic);
    }
    for name in &known_rule_repos {
        if !known_repos.contains(name) {
            let path = format!("rules/{name}.toml");
            let mut diagnostic = Diagnostic::error(
                Stage::Semantic,
                "config::unknown-rule-repository",
                format!("rules file references undefined repository `{name}`"),
            );
            diagnostic.location = Some(Location::file_start(path));
            diagnostic.help = Some(format!("add `repos/{name}.toml` or remove the rules file"));
            diagnostics.push(diagnostic);
        }
    }

    let syntax_ok = syntax_stage(files, diagnostics);
    let mut metas = BTreeMap::new();
    let mut org_file: Option<OrgFile> = None;
    let mut defaults_file: Option<RepoDefaultsFile> = None;
    let mut repo_files: BTreeMap<String, RepoFile> = BTreeMap::new();
    let mut rule_file_names: BTreeMap<String, String> = BTreeMap::new();

    for path in files.keys() {
        if !syntax_ok.contains(path) {
            continue;
        }
        let kind = match classify_org_file(path) {
            Some(kind) => kind,
            None => continue,
        };
        let source = &files[path];
        let Ok(document) = DeTable::parse(source) else {
            continue;
        };
        let table = document.get_ref();
        let before = diagnostics.len();
        match &kind {
            OrgFileKind::Org => schema_check_org_file(path, source, table, diagnostics),
            OrgFileKind::Defaults => schema_check_repo_defaults(path, source, table, diagnostics),
            OrgFileKind::Repo(_) => schema_check_repo_file(path, source, table, diagnostics),
            OrgFileKind::Rules(_) => schema_check_rule_file(path, source, table, diagnostics),
        }
        let mut meta = FileMeta::default();
        collect_table_meta(table, "", &mut meta);
        metas.insert(path.clone(), meta);
        if diagnostics.len() != before {
            continue;
        }
        match kind {
            OrgFileKind::Org => {
                org_file = parse_typed_schema::<OrgFile>(path, source, diagnostics);
            }
            OrgFileKind::Defaults => {
                defaults_file = parse_typed_schema::<RepoDefaultsFile>(path, source, diagnostics);
            }
            OrgFileKind::Repo(name) => {
                if let Some(repo) = parse_typed_schema::<RepoFile>(path, source, diagnostics) {
                    repo_files.insert(name, repo);
                }
            }
            OrgFileKind::Rules(name) => {
                rule_file_names.insert(name, path.clone());
            }
        }
    }

    if let Some(org_file) = &org_file {
        let source = files.get(ORG_FILE).map(String::as_str).unwrap_or("");
        let meta = metas.get(ORG_FILE).cloned().unwrap_or_default();
        let mut check = SemanticCheck {
            file: ORG_FILE,
            source,
            diagnostics,
        };
        validate_bindings(&mut check, &org_file.bindings, &meta.bindings);
    }
    if let Some(defaults_file) = &defaults_file {
        let source = files.get(DEFAULTS_FILE).map(String::as_str).unwrap_or("");
        let meta = metas.get(DEFAULTS_FILE).cloned().unwrap_or_default();
        let mut check = SemanticCheck {
            file: DEFAULTS_FILE,
            source,
            diagnostics,
        };
        validate_repo_defaults(&mut check, defaults_file, &meta);
    }

    let mut storage_keys: BTreeMap<String, (String, String, Option<Range<usize>>)> =
        BTreeMap::new();
    for (name, repo) in &repo_files {
        let path = repo_file_path(name);
        let source = files.get(&path).map(String::as_str).unwrap_or("");
        let meta = metas.get(&path).cloned().unwrap_or_default();
        let mut check = SemanticCheck {
            file: &path,
            source,
            diagnostics,
        };
        validate_repo(&mut check, name, repo, &meta, &known_repos);
        if let Some(storage_key) = repo.repo.storage_key.as_ref()
            && is_valid_storage_key(storage_key)
        {
            let range = meta.fields.get("repo.storage_key").cloned();
            if let Some((other_name, other_path, other_range)) = storage_keys.get(storage_key) {
                let other_source = files.get(other_path).map(String::as_str).unwrap_or("");
                let mut diagnostic = diagnostic_at(
                    Stage::Semantic,
                    "config::duplicate-storage-key",
                    format!(
                        "storage_key `{storage_key}` is already used by repository `{other_name}`"
                    ),
                    &path,
                    source,
                    range,
                );
                diagnostic.help = Some(
                    "each repository must have a unique stable storage_key; remove this one to let Grit allocate it"
                        .to_string(),
                );
                diagnostic.related.push(RelatedLocation {
                    location: location_at(other_path, other_source, other_range.clone()),
                    message: format!("storage_key first used by `{other_name}`"),
                });
                diagnostics.push(diagnostic);
            } else {
                storage_keys.insert(storage_key.clone(), (name.clone(), path.clone(), range));
            }
        }
    }
    detect_inheritance_cycles(&repo_files, files, &metas, diagnostics);

    for (name, path) in &rule_file_names {
        let source = files.get(path).map(String::as_str).unwrap_or("");
        if let Some(repo) = repo_files.get(name)
            && let Some(config_from) = repo.repo.config_from.as_deref()
        {
            let repo_path = repo_file_path(name);
            let repo_source = files.get(&repo_path).map(String::as_str).unwrap_or("");
            let repo_meta = metas.get(&repo_path).cloned().unwrap_or_default();
            let range = repo_meta.fields.get("repo.config_from").cloned();
            let mut diagnostic = Diagnostic::error(
                Stage::Semantic,
                "config::config-from-rules",
                format!(
                    "rules file `{path}` is not allowed because repository `{name}` uses config_from `{config_from}`"
                ),
            );
            diagnostic.location = Some(Location::file_start(path));
            diagnostic.help = Some(format!(
                "edit the source repository's `rules/{config_from}.toml` or remove `{path}`"
            ));
            diagnostic.related.push(RelatedLocation {
                location: location_at(&repo_path, repo_source, range),
                message: format!("`{name}` inherits configuration from `{config_from}`"),
            });
            diagnostics.push(diagnostic);
        }
        let Ok(document) = DeTable::parse(source) else {
            continue;
        };
        let meta = metas.get(path).cloned().unwrap_or_default();
        let branch = if repo_files.contains_key(name) {
            effective_default_branch(name, &repo_files, defaults_file.as_ref())
        } else {
            None
        };
        let before = diagnostics.len();
        {
            let mut check = SemanticCheck {
                file: path,
                source,
                diagnostics,
            };
            validate_rule_file_semantics(&mut check, document.get_ref(), &meta, branch.as_deref());
        }
        if diagnostics.len() == before
            && let Err(error) = crate::rules::parse_rule_file(path, source)
        {
            let mut diagnostic = Diagnostic::error(Stage::Semantic, "config::invalid-rule", error);
            diagnostic.location = Some(Location::file_start(path));
            diagnostic.help = Some(
                "rules require a name, a target, at least one restriction, valid regexes and unique names"
                    .to_string(),
            );
            diagnostics.push(diagnostic);
        }
    }
}

fn effective_default_branch(
    name: &str,
    repo_files: &BTreeMap<String, RepoFile>,
    defaults: Option<&RepoDefaultsFile>,
) -> Option<String> {
    let mut current = name;
    let mut seen = BTreeSet::new();
    loop {
        if !seen.insert(current.to_string()) {
            return None;
        }
        let repo = repo_files.get(current)?;
        if let Some(source) = &repo.repo.config_from {
            current = source;
            continue;
        }
        if let Some(branch) = &repo.repo.default_branch {
            return normalize_branch(branch).ok();
        }
        if let Some(base) = &repo.repo.extends {
            current = base;
            continue;
        }
        return defaults
            .and_then(|defaults| defaults.repo.default_branch.as_deref())
            .and_then(|branch| normalize_branch(branch).ok())
            .or_else(|| Some("refs/heads/main".to_string()));
    }
}

enum OrgFileKind {
    Org,
    Defaults,
    Repo(String),
    Rules(String),
}

fn classify_org_file(path: &str) -> Option<OrgFileKind> {
    if path == ORG_FILE {
        Some(OrgFileKind::Org)
    } else if path == DEFAULTS_FILE {
        Some(OrgFileKind::Defaults)
    } else if let Some(name) = path
        .strip_prefix("repos/")
        .and_then(|rest| rest.strip_suffix(".toml"))
        && !name.is_empty()
        && !name.contains('/')
    {
        Some(OrgFileKind::Repo(name.to_string()))
    } else if let Some(name) = path
        .strip_prefix("rules/")
        .and_then(|rest| rest.strip_suffix(".toml"))
        && !name.is_empty()
        && !name.contains('/')
    {
        Some(OrgFileKind::Rules(name.to_string()))
    } else {
        None
    }
}

fn check_relative_path(path: &str, diagnostics: &mut Vec<Diagnostic>) {
    let valid = !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..");
    if !valid {
        let mut diagnostic = Diagnostic::error(
            Stage::Layout,
            "config::invalid-path",
            format!("invalid configuration path `{path}`"),
        );
        diagnostic.location = Some(Location::file_only(path));
        diagnostic.help = Some(
            "configuration paths must be relative, use `/`, and contain no `.` or `..` segments"
                .to_string(),
        );
        diagnostics.push(diagnostic);
    }
}

fn syntax_stage(
    files: &BTreeMap<String, String>,
    diagnostics: &mut Vec<Diagnostic>,
) -> BTreeSet<String> {
    let mut syntax_ok = BTreeSet::new();
    for (path, source) in files {
        if !path.ends_with(".toml") {
            continue;
        }
        let (_document, errors) = DeTable::parse_recoverable(source);
        if errors.is_empty() {
            syntax_ok.insert(path.clone());
            continue;
        }
        for error in errors {
            let message = error.message().trim().to_string();
            let message = if message.is_empty() {
                "invalid TOML syntax".to_string()
            } else {
                message
            };
            let mut diagnostic = diagnostic_at(
                Stage::Syntax,
                "config::syntax",
                message,
                path,
                source,
                error.span(),
            );
            diagnostic.help = Some(
                "check for missing quotes, brackets, `=` signs or table headers near this location"
                    .to_string(),
            );
            diagnostics.push(diagnostic);
        }
    }
    syntax_ok
}

// ---------------------------------------------------------------------------
// Source locations and snippets
// ---------------------------------------------------------------------------

fn diagnostic_at(
    stage: Stage,
    code: &str,
    message: impl Into<String>,
    file: &str,
    source: &str,
    range: Option<Range<usize>>,
) -> Diagnostic {
    let mut diagnostic = Diagnostic::error(stage, code, message);
    match range {
        Some(range) => {
            let (location, context) = location_with_context(file, source, range);
            diagnostic.location = Some(location);
            diagnostic.context = context;
        }
        None => {
            diagnostic.location = Some(Location::file_start(file));
        }
    }
    diagnostic
}

fn location_at(file: &str, source: &str, range: Option<Range<usize>>) -> Location {
    match range {
        Some(range) => location_with_context(file, source, range).0,
        None => Location::file_start(file),
    }
}

fn location_with_context(
    file: &str,
    source: &str,
    range: Range<usize>,
) -> (Location, Option<SourceContext>) {
    let start = clamp_boundary(source, range.start.min(source.len()));
    let raw_end = range.end.max(range.start).min(source.len());
    let end = if raw_end > start {
        clamp_boundary(source, raw_end)
    } else {
        clamp_boundary(source, (start + 1).min(source.len()))
    };
    let (line, column) = offset_to_line_col(source, start);
    let (end_line, end_column) = offset_to_line_col(source, end);
    let location = Location {
        file: file.to_string(),
        line,
        column,
        end_line,
        end_column,
    };
    if source.is_empty() {
        return (location, None);
    }
    let text = source
        .split('\n')
        .nth(line.saturating_sub(1))
        .unwrap_or("")
        .trim_end_matches('\r')
        .to_string();
    let line_chars = text.chars().count();
    let caret_start = column.clamp(1, line_chars + 1);
    let max_len = line_chars
        .saturating_sub(caret_start.saturating_sub(1))
        .max(1);
    let caret_len = if end_line == line {
        end_column.saturating_sub(column).max(1)
    } else {
        max_len
    }
    .min(max_len);
    let context = SourceContext {
        line,
        text,
        caret_start,
        caret_len,
    };
    (location, Some(context))
}

fn clamp_boundary(source: &str, mut offset: usize) -> usize {
    while offset > 0 && !source.is_char_boundary(offset) {
        offset -= 1;
    }
    offset
}

fn offset_to_line_col(source: &str, offset: usize) -> (usize, usize) {
    let offset = clamp_boundary(source, offset.min(source.len()));
    let before = &source[..offset];
    let line = before.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let line_start = before.rfind('\n').map(|index| index + 1).unwrap_or(0);
    let column = source[line_start..offset].chars().count() + 1;
    (line, column)
}

// ---------------------------------------------------------------------------
// Stage 3: schema validation with spans
// ---------------------------------------------------------------------------

struct SchemaCheck<'a> {
    file: &'a str,
    source: &'a str,
    diagnostics: &'a mut Vec<Diagnostic>,
}

impl<'a> SchemaCheck<'a> {
    fn push(
        &mut self,
        code: &str,
        message: impl Into<String>,
        range: Option<Range<usize>>,
        help: Option<String>,
    ) {
        let mut diagnostic =
            diagnostic_at(Stage::Schema, code, message, self.file, self.source, range);
        diagnostic.help = help;
        self.diagnostics.push(diagnostic);
    }

    fn missing_section(&mut self, section: &str, help: impl Into<String>) {
        let mut diagnostic = Diagnostic::error(
            Stage::Schema,
            "config::missing-section",
            format!("missing required section `[{section}]`"),
        );
        diagnostic.location = Some(Location::file_start(self.file));
        diagnostic.help = Some(help.into());
        self.diagnostics.push(diagnostic);
    }

    fn missing_field(
        &mut self,
        field: &str,
        parent: &str,
        anchor: Option<Range<usize>>,
        help: impl Into<String>,
    ) {
        let message = if parent.is_empty() || parent == "root" {
            format!("missing required field `{field}`")
        } else {
            format!("missing required field `{field}` in `{parent}`")
        };
        let mut diagnostic = diagnostic_at(
            Stage::Schema,
            "config::missing-field",
            message,
            self.file,
            self.source,
            anchor,
        );
        diagnostic.help = Some(help.into());
        self.diagnostics.push(diagnostic);
    }

    fn unknown_fields(&mut self, table: &DeTable<'_>, allowed: &[&str], parent: Option<&str>) {
        for (key, _value) in table {
            let name: &str = key.get_ref().as_ref();
            if allowed.contains(&name) {
                continue;
            }
            let message = match parent {
                Some(parent) if !parent.is_empty() => {
                    format!("unknown field `{name}` in `{parent}`")
                }
                _ => format!("unknown field `{name}`"),
            };
            let help = match nearest(name, allowed) {
                Some(suggestion) => Some(format!("did you mean `{suggestion}`?")),
                None => Some(format!("allowed fields: {}", allowed.join(", "))),
            };
            self.push("config::unknown-field", message, Some(key.span()), help);
        }
    }
}

fn schema_check_root_config(
    file: &str,
    source: &str,
    table: &DeTable<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut check = SchemaCheck {
        file,
        source,
        diagnostics,
    };
    check.unknown_fields(
        table,
        &[
            "schema_version",
            "gitops",
            "display",
            "site",
            "ci",
            "activity",
            "actions",
            "runner",
        ],
        None,
    );
    if let Some(entry) = table.get("schema_version") {
        if let Some(integer) = entry.get_ref().as_integer() {
            let parsed = i64::from_str_radix(integer.as_str(), integer.radix()).ok();
            if !matches!(parsed, Some(value) if (0..=i64::from(u32::MAX)).contains(&value)) {
                check.push(
                    "config::invalid-value",
                    "schema_version must be a non-negative 32-bit integer",
                    Some(entry.span()),
                    Some(
                        "use the schema version written by Grit, or omit it to let Grit migrate"
                            .to_string(),
                    ),
                );
            }
        } else {
            check.push(
                "config::wrong-type",
                format!(
                    "`schema_version` must be an integer, found {}",
                    entry.get_ref().type_str()
                ),
                Some(entry.span()),
                Some("use an integer such as `schema_version = 1`".to_string()),
            );
        }
    }
    if let Some(gitops) = table_field(&mut check, table, "gitops", true, "root", true) {
        check.unknown_fields(gitops, &["allow_mutations"], Some("gitops"));
        let _ = bool_field(&mut check, gitops, "allow_mutations", true, "gitops", None);
    }
    if let Some(display) = table_field(&mut check, table, "display", true, "root", true) {
        check.unknown_fields(
            display,
            &[
                "hide_underscore_repos",
                "hide_unauthorized_pages",
                "repo_sidebar",
                "repo_tabs",
            ],
            Some("display"),
        );
        let _ = bool_field(
            &mut check,
            display,
            "hide_underscore_repos",
            true,
            "display",
            None,
        );
        let _ = bool_field(
            &mut check,
            display,
            "hide_unauthorized_pages",
            false,
            "display",
            None,
        );
        let _ = string_array_field(&mut check, display, "repo_sidebar", false, "display");
        let _ = string_array_field(&mut check, display, "repo_tabs", false, "display");
    }
    if let Some(site) = table_field(&mut check, table, "site", false, "root", true) {
        check.unknown_fields(site, &["title", "subtitle", "description"], Some("site"));
        let _ = string_field(&mut check, site, "title", false, "site", None);
        let _ = string_field(&mut check, site, "subtitle", false, "site", None);
        let _ = string_field(&mut check, site, "description", false, "site", None);
    }
    if let Some(ci) = table_field(&mut check, table, "ci", false, "root", true) {
        check.unknown_fields(ci, &["workflows"], Some("ci"));
        let _ = string_field(&mut check, ci, "workflows", false, "ci", None);
    }
    if let Some(activity) = table_field(&mut check, table, "activity", false, "root", true) {
        check.unknown_fields(activity, &["retain_force_pushed"], Some("activity"));
        let _ = bool_field(
            &mut check,
            activity,
            "retain_force_pushed",
            false,
            "activity",
            None,
        );
    }
    if let Some(actions) = table_field(&mut check, table, "actions", false, "root", true) {
        schema_check_action_policy(&mut check, actions, "actions");
    }
    schema_check_runners(&mut check, table);
}

fn schema_check_action_policy(check: &mut SchemaCheck<'_>, table: &DeTable<'_>, parent: &str) {
    check.unknown_fields(
        table,
        &["mode", "allow", "fast_forward", "fast_forward_override"],
        Some(parent),
    );
    let _ = enum_string_field(
        check,
        table,
        "mode",
        &["builtins", "all", "allowlist"],
        "config::invalid-action-policy-mode",
        parent,
    );
    let _ = string_array_field(check, table, "allow", false, parent);
    let _ = enum_string_field(
        check,
        table,
        "fast_forward",
        &["strict", "advisory"],
        "config::invalid-fast-forward-policy",
        parent,
    );
    schema_check_fast_forward_override(check, table, parent);
}

fn schema_check_fast_forward_override(
    check: &mut SchemaCheck<'_>,
    table: &DeTable<'_>,
    parent: &str,
) {
    let Some(entry) = table.get("fast_forward_override") else {
        return;
    };
    let Some(array) = entry.get_ref().as_array() else {
        check.push(
            "config::wrong-type",
            format!(
                "`{parent}.fast_forward_override` must be an array of tables, found {}",
                entry.get_ref().type_str()
            ),
            Some(entry.span()),
            Some(format!(
                "declare overrides with `[[{parent}.fast_forward_override]]`"
            )),
        );
        return;
    };
    for (index, item) in array.iter().enumerate() {
        let item_parent = format!("{parent}.fast_forward_override[{index}]");
        let Some(override_table) = item.get_ref().as_table() else {
            check.push(
                "config::wrong-type",
                format!(
                    "`{item_parent}` must be a table, found {}",
                    item.get_ref().type_str()
                ),
                Some(item.span()),
                Some("declare each override as a table with `action` and `policy`".to_string()),
            );
            continue;
        };
        check.unknown_fields(override_table, &["action", "policy"], Some(&item_parent));
        let anchor = Some(item.span());
        let _ = string_field(
            check,
            override_table,
            "action",
            true,
            &item_parent,
            anchor.clone(),
        );
        if override_table.get("policy").is_none() {
            check.missing_field(
                "policy",
                &item_parent,
                anchor,
                "add `policy = \"strict\"` or `policy = \"advisory\"`",
            );
        } else {
            let _ = enum_string_field(
                check,
                override_table,
                "policy",
                &["strict", "advisory"],
                "config::invalid-fast-forward-policy",
                &item_parent,
            );
        }
    }
}

fn enum_string_field(
    check: &mut SchemaCheck<'_>,
    table: &DeTable<'_>,
    key: &str,
    allowed: &[&str],
    code: &str,
    parent: &str,
) -> Option<String> {
    let entry = table.get(key)?;
    let Some(value) = entry.get_ref().as_str() else {
        check.push(
            "config::wrong-type",
            format!(
                "`{}` must be a string, found {}",
                field_path(parent, key),
                entry.get_ref().type_str()
            ),
            Some(entry.span()),
            Some(format!("allowed values: {}", allowed.join(", "))),
        );
        return None;
    };
    if !allowed.contains(&value) {
        check.push(
            code,
            format!(
                "invalid value `{value}` for `{}`; allowed values: {}",
                field_path(parent, key),
                allowed.join(", ")
            ),
            Some(entry.span()),
            Some(format!("use one of: {}", allowed.join(", "))),
        );
        return None;
    }
    Some(value.to_string())
}

fn schema_check_runners(check: &mut SchemaCheck<'_>, table: &DeTable<'_>) {
    let Some(entry) = table.get("runner") else {
        return;
    };
    let Some(array) = entry.get_ref().as_array() else {
        check.push(
            "config::wrong-type",
            format!(
                "`runner` must be an array of tables, found {}",
                entry.get_ref().type_str()
            ),
            Some(entry.span()),
            Some("declare runner definitions with `[[runner]]`".to_string()),
        );
        return;
    };
    for (index, item) in array.iter().enumerate() {
        let parent = format!("runner[{index}]");
        let Some(runner_table) = item.get_ref().as_table() else {
            check.push(
                "config::wrong-type",
                format!(
                    "`{parent}` must be a table, found {}",
                    item.get_ref().type_str()
                ),
                Some(item.span()),
                Some("declare each runner definition as a `[[runner]]` table".to_string()),
            );
            continue;
        };
        check.unknown_fields(
            runner_table,
            &[
                "name",
                "labels",
                "image",
                "pull_policy",
                "privileged",
                "cpu_request",
                "memory_request",
                "cpu_limit",
                "memory_limit",
                "capacity",
                "timeout_seconds",
                "node_selector",
                "affinity",
                "tolerations",
                "pod_labels",
                "pod_annotations",
                "env",
            ],
            Some(&parent),
        );
        let anchor = Some(item.span());
        let _ = string_field(check, runner_table, "name", true, &parent, anchor.clone());
        let _ = string_array_field(check, runner_table, "labels", true, &parent);
        let _ = string_field(check, runner_table, "image", true, &parent, anchor);
        let _ = string_field(check, runner_table, "pull_policy", false, &parent, None);
        let _ = bool_field(check, runner_table, "privileged", false, &parent, None);
        for field in ["cpu_request", "memory_request", "cpu_limit", "memory_limit"] {
            let _ = string_field(check, runner_table, field, false, &parent, None);
        }
        let _ = integer_field(check, runner_table, "capacity", false, &parent, None);
        let _ = integer_field(check, runner_table, "timeout_seconds", false, &parent, None);
        for field in ["node_selector", "pod_labels", "pod_annotations"] {
            schema_check_string_map(check, runner_table, field, &parent);
        }
        if let Some(entry) = runner_table.get("affinity")
            && entry.get_ref().as_table().is_none()
        {
            check.push(
                "config::wrong-type",
                format!(
                    "`{parent}.affinity` must be a table, found {}",
                    entry.get_ref().type_str()
                ),
                Some(entry.span()),
                Some("declare affinity under `[runner.affinity]`".to_string()),
            );
        }
        schema_check_runner_tolerations(check, runner_table, &parent);
        schema_check_runner_env(check, runner_table, &parent);
    }
}

fn schema_check_string_map(
    check: &mut SchemaCheck<'_>,
    table: &DeTable<'_>,
    key: &str,
    parent: &str,
) {
    let Some(entry) = table.get(key) else {
        return;
    };
    let Some(inner) = entry.get_ref().as_table() else {
        check.push(
            "config::wrong-type",
            format!(
                "`{}` must be a table of strings, found {}",
                field_path(parent, key),
                entry.get_ref().type_str()
            ),
            Some(entry.span()),
            Some(format!("declare `{key}` under `[{parent}.{key}]`")),
        );
        return;
    };
    for (field, value) in inner {
        if value.get_ref().as_str().is_none() {
            let name: &str = field.get_ref().as_ref();
            check.push(
                "config::wrong-type",
                format!(
                    "`{}.{key}.{name}` must be a string, found {}",
                    parent,
                    value.get_ref().type_str()
                ),
                Some(value.span()),
                Some(format!("`{key}` values must be strings")),
            );
        }
    }
}

fn schema_check_runner_tolerations(
    check: &mut SchemaCheck<'_>,
    runner_table: &DeTable<'_>,
    parent: &str,
) {
    let Some(entry) = runner_table.get("tolerations") else {
        return;
    };
    let Some(array) = entry.get_ref().as_array() else {
        check.push(
            "config::wrong-type",
            format!(
                "`{parent}.tolerations` must be an array of tables, found {}",
                entry.get_ref().type_str()
            ),
            Some(entry.span()),
            Some("declare tolerations with `[[runner.tolerations]]`".to_string()),
        );
        return;
    };
    for (index, item) in array.iter().enumerate() {
        let toleration_parent = format!("{parent}.tolerations[{index}]");
        let Some(toleration_table) = item.get_ref().as_table() else {
            check.push(
                "config::wrong-type",
                format!(
                    "`{toleration_parent}` must be a table, found {}",
                    item.get_ref().type_str()
                ),
                Some(item.span()),
                Some("declare each toleration as a `[[runner.tolerations]]` table".to_string()),
            );
            continue;
        };
        check.unknown_fields(
            toleration_table,
            &["key", "operator", "value", "effect", "toleration_seconds"],
            Some(&toleration_parent),
        );
        for field in ["key", "operator", "value", "effect"] {
            let _ = string_field(
                check,
                toleration_table,
                field,
                false,
                &toleration_parent,
                None,
            );
        }
        let _ = integer_field(
            check,
            toleration_table,
            "toleration_seconds",
            false,
            &toleration_parent,
            None,
        );
    }
}

fn schema_check_runner_env(check: &mut SchemaCheck<'_>, runner_table: &DeTable<'_>, parent: &str) {
    let Some(entry) = runner_table.get("env") else {
        return;
    };
    let Some(array) = entry.get_ref().as_array() else {
        check.push(
            "config::wrong-type",
            format!(
                "`{parent}.env` must be an array of tables, found {}",
                entry.get_ref().type_str()
            ),
            Some(entry.span()),
            Some("declare environment variables with `[[runner.env]]`".to_string()),
        );
        return;
    };
    for (index, item) in array.iter().enumerate() {
        let env_parent = format!("{parent}.env[{index}]");
        let Some(env_table) = item.get_ref().as_table() else {
            check.push(
                "config::wrong-type",
                format!(
                    "`{env_parent}` must be a table, found {}",
                    item.get_ref().type_str()
                ),
                Some(item.span()),
                Some("declare each environment variable as a `[[runner.env]]` table".to_string()),
            );
            continue;
        };
        check.unknown_fields(env_table, &["name", "value"], Some(&env_parent));
        let anchor = Some(item.span());
        let _ = string_field(check, env_table, "name", true, &env_parent, anchor.clone());
        let _ = string_field(check, env_table, "value", true, &env_parent, anchor);
    }
}

fn schema_check_org_file(
    file: &str,
    source: &str,
    table: &DeTable<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut check = SchemaCheck {
        file,
        source,
        diagnostics,
    };
    check.unknown_fields(table, &["org", "binding"], None);
    if let Some(org) = table_field(&mut check, table, "org", true, "root", true) {
        check.unknown_fields(org, &["description"], Some("org"));
        let _ = string_field(&mut check, org, "description", false, "org", None);
    }
    schema_check_bindings(&mut check, table);
}

fn schema_check_bindings(check: &mut SchemaCheck<'_>, table: &DeTable<'_>) {
    let Some(entry) = table.get("binding") else {
        return;
    };
    let Some(array) = entry.get_ref().as_array() else {
        check.push(
            "config::wrong-type",
            format!(
                "`binding` must be an array of tables, found {}",
                entry.get_ref().type_str()
            ),
            Some(entry.span()),
            Some("declare bindings with `[[binding]]`".to_string()),
        );
        return;
    };
    for (index, item) in array.iter().enumerate() {
        let parent = format!("binding[{index}]");
        let Some(binding_table) = item.get_ref().as_table() else {
            check.push(
                "config::wrong-type",
                format!(
                    "`{parent}` must be a table, found {}",
                    item.get_ref().type_str()
                ),
                Some(item.span()),
                Some("declare each binding as a `[[binding]]` table".to_string()),
            );
            continue;
        };
        check.unknown_fields(
            binding_table,
            &["subject", "action", "ref_pattern"],
            Some(&parent),
        );
        let anchor = Some(item.span());
        let _ = string_field(
            check,
            binding_table,
            "subject",
            true,
            &parent,
            anchor.clone(),
        );
        let _ = string_field(check, binding_table, "action", true, &parent, anchor);
        let _ = string_field(check, binding_table, "ref_pattern", false, &parent, None);
    }
}

fn schema_check_repo_defaults(
    file: &str,
    source: &str,
    table: &DeTable<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut check = SchemaCheck {
        file,
        source,
        diagnostics,
    };
    check.unknown_fields(table, &["repo"], None);
    if let Some(repo) = table_field(&mut check, table, "repo", true, "root", true) {
        check.unknown_fields(
            repo,
            &[
                "visibility",
                "default_branch",
                "archived",
                "immutable_releases",
                "workflows",
                "actions",
            ],
            Some("repo"),
        );
        let _ = string_field(&mut check, repo, "visibility", false, "repo", None);
        let _ = string_field(&mut check, repo, "default_branch", false, "repo", None);
        let _ = bool_field(&mut check, repo, "archived", false, "repo", None);
        let _ = bool_field(&mut check, repo, "immutable_releases", false, "repo", None);
        let _ = string_field(&mut check, repo, "workflows", false, "repo", None);
        if let Some(actions) = table_field(&mut check, repo, "actions", false, "repo", true) {
            schema_check_action_policy(&mut check, actions, "repo.actions");
        }
    }
}

fn schema_check_repo_file(
    file: &str,
    source: &str,
    table: &DeTable<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut check = SchemaCheck {
        file,
        source,
        diagnostics,
    };
    check.unknown_fields(table, &["repo", "binding"], None);
    if let Some(repo) = table_field(&mut check, table, "repo", true, "root", true) {
        check.unknown_fields(
            repo,
            &[
                "description",
                "storage_key",
                "extends",
                "config_from",
                "visibility",
                "default_branch",
                "archived",
                "immutable_releases",
                "workflows",
                "actions",
            ],
            Some("repo"),
        );
        let _ = string_field(&mut check, repo, "description", false, "repo", None);
        let _ = string_field(&mut check, repo, "storage_key", false, "repo", None);
        let _ = string_field(&mut check, repo, "extends", false, "repo", None);
        let _ = string_field(&mut check, repo, "config_from", false, "repo", None);
        let _ = string_field(&mut check, repo, "visibility", false, "repo", None);
        let _ = string_field(&mut check, repo, "default_branch", false, "repo", None);
        let _ = bool_field(&mut check, repo, "archived", false, "repo", None);
        let _ = bool_field(&mut check, repo, "immutable_releases", false, "repo", None);
        let _ = string_field(&mut check, repo, "workflows", false, "repo", None);
        if let Some(actions) = table_field(&mut check, repo, "actions", false, "repo", true) {
            schema_check_action_policy(&mut check, actions, "repo.actions");
        }
    }
    schema_check_bindings(&mut check, table);
}

fn schema_check_rule_file(
    file: &str,
    source: &str,
    table: &DeTable<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut check = SchemaCheck {
        file,
        source,
        diagnostics,
    };
    check.unknown_fields(table, RULE_FILE_FIELDS, None);
    let Some(entry) = table.get("rule") else {
        check.missing_field("rule", "root", None, "add one or more `[[rule]]` tables");
        return;
    };
    let Some(array) = entry.get_ref().as_array() else {
        check.push(
            "config::wrong-type",
            format!(
                "`rule` must be an array of tables, found {}",
                entry.get_ref().type_str()
            ),
            Some(entry.span()),
            Some("declare rules with `[[rule]]`".to_string()),
        );
        return;
    };
    for (index, item) in array.iter().enumerate() {
        let parent = format!("rule[{index}]");
        let Some(rule_table) = item.get_ref().as_table() else {
            check.push(
                "config::wrong-type",
                format!(
                    "`{parent}` must be a table, found {}",
                    item.get_ref().type_str()
                ),
                Some(item.span()),
                Some("declare each rule as a `[[rule]]` table".to_string()),
            );
            continue;
        };
        check.unknown_fields(rule_table, RULE_FIELDS, Some(&parent));
        let anchor = Some(item.span());
        let _ = string_field(
            &mut check,
            rule_table,
            "name",
            true,
            &parent,
            anchor.clone(),
        );
        let _ = string_field(&mut check, rule_table, "enforcement", false, &parent, None);
        for field in RULE_BOOL_FIELDS {
            let _ = bool_field(&mut check, rule_table, field, false, &parent, None);
        }
        for field in RULE_ARRAY_FIELDS {
            let _ = string_array_field(&mut check, rule_table, field, false, &parent);
        }
        if let Some(metadata) = table_field(
            &mut check,
            rule_table,
            "commit_metadata",
            false,
            &parent,
            true,
        ) {
            let metadata_parent = format!("{parent}.commit_metadata");
            check.unknown_fields(metadata, COMMIT_METADATA_FIELDS, Some(&metadata_parent));
            for field in COMMIT_METADATA_FIELDS {
                let _ = string_array_field(&mut check, metadata, field, false, &metadata_parent);
            }
        }
    }
}

fn string_array_field(
    check: &mut SchemaCheck<'_>,
    table: &DeTable<'_>,
    key: &str,
    required: bool,
    parent: &str,
) -> Option<Vec<String>> {
    match table.get(key) {
        Some(entry) => {
            let Some(array) = entry.get_ref().as_array() else {
                check.push(
                    "config::wrong-type",
                    format!(
                        "`{}` must be an array of strings, found {}",
                        field_path(parent, key),
                        entry.get_ref().type_str()
                    ),
                    Some(entry.span()),
                    Some(format!("write `{key} = [\"...\"]`")),
                );
                return None;
            };
            let mut values = Vec::new();
            for (index, item) in array.iter().enumerate() {
                if let Some(value) = item.get_ref().as_str() {
                    values.push(value.to_string());
                } else {
                    check.push(
                        "config::wrong-type",
                        format!(
                            "`{}[{index}]` must be a string, found {}",
                            field_path(parent, key),
                            item.get_ref().type_str()
                        ),
                        Some(item.span()),
                        Some(format!("`{key}` entries must be strings")),
                    );
                }
            }
            Some(values)
        }
        None => {
            if required {
                check.missing_field(key, parent, None, format!("add `{key} = [\"...\"]`"));
            }
            None
        }
    }
}

fn schema_check_orgs(
    file: &str,
    source: &str,
    table: &DeTable<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut check = SchemaCheck {
        file,
        source,
        diagnostics,
    };
    check.unknown_fields(table, &["orgs"], None);
    let Some(entry) = table.get("orgs") else {
        check.missing_field(
            "orgs",
            "root",
            None,
            "list organisations as `orgs = [\"acme\"]`",
        );
        return;
    };
    let Some(array) = entry.get_ref().as_array() else {
        check.push(
            "config::wrong-type",
            format!(
                "`orgs` must be an array of strings, found {}",
                entry.get_ref().type_str()
            ),
            Some(entry.span()),
            Some("write `orgs = [\"acme\"]`".to_string()),
        );
        return;
    };
    for (index, item) in array.iter().enumerate() {
        if item.get_ref().as_str().is_none() {
            check.push(
                "config::wrong-type",
                format!(
                    "`orgs[{index}]` must be a string, found {}",
                    item.get_ref().type_str()
                ),
                Some(item.span()),
                Some("organisation entries must be strings".to_string()),
            );
        }
    }
}

fn table_field<'t, 'i>(
    check: &mut SchemaCheck<'_>,
    table: &'t DeTable<'i>,
    key: &str,
    required: bool,
    parent: &str,
    section: bool,
) -> Option<&'t DeTable<'i>> {
    match table.get(key) {
        Some(entry) => match entry.get_ref().as_table() {
            Some(inner) => Some(inner),
            None => {
                check.push(
                    "config::wrong-type",
                    format!(
                        "`{}` must be a table, found {}",
                        field_path(parent, key),
                        entry.get_ref().type_str()
                    ),
                    Some(entry.span()),
                    Some(format!("use a `[{key}]` table")),
                );
                None
            }
        },
        None => {
            if required {
                if section {
                    check.missing_section(key, format!("add a `[{key}]` table"));
                } else {
                    check.missing_field(key, parent, None, format!("add `{key}`"));
                }
            }
            None
        }
    }
}

fn string_field<'t, 'i>(
    check: &mut SchemaCheck<'_>,
    table: &'t DeTable<'i>,
    key: &str,
    required: bool,
    parent: &str,
    anchor: Option<Range<usize>>,
) -> Option<&'t str> {
    match table.get(key) {
        Some(entry) => match entry.get_ref().as_str() {
            Some(value) => Some(value),
            None => {
                check.push(
                    "config::wrong-type",
                    format!(
                        "`{}` must be a string, found {}",
                        field_path(parent, key),
                        entry.get_ref().type_str()
                    ),
                    Some(entry.span()),
                    Some(format!("use a string value for `{key}`")),
                );
                None
            }
        },
        None => {
            if required {
                check.missing_field(
                    key,
                    parent,
                    anchor,
                    format!("add `{key} = \"...\"` to `[{parent}]`"),
                );
            }
            None
        }
    }
}

fn integer_field(
    check: &mut SchemaCheck<'_>,
    table: &DeTable<'_>,
    key: &str,
    required: bool,
    parent: &str,
    anchor: Option<Range<usize>>,
) -> Option<i64> {
    match table.get(key) {
        Some(entry) => match entry.get_ref().as_integer() {
            Some(integer) => i64::from_str_radix(integer.as_str(), integer.radix()).ok(),
            None => {
                check.push(
                    "config::wrong-type",
                    format!(
                        "`{}` must be an integer, found {}",
                        field_path(parent, key),
                        entry.get_ref().type_str()
                    ),
                    Some(entry.span()),
                    Some(format!("use an integer value for `{key}`")),
                );
                None
            }
        },
        None => {
            if required {
                check.missing_field(
                    key,
                    parent,
                    anchor,
                    format!("add `{key} = 1` to `[{parent}]`"),
                );
            }
            None
        }
    }
}

fn bool_field(
    check: &mut SchemaCheck<'_>,
    table: &DeTable<'_>,
    key: &str,
    required: bool,
    parent: &str,
    anchor: Option<Range<usize>>,
) -> Option<bool> {
    match table.get(key) {
        Some(entry) => match entry.get_ref().as_bool() {
            Some(value) => Some(value),
            None => {
                check.push(
                    "config::wrong-type",
                    format!(
                        "`{}` must be a boolean, found {}",
                        field_path(parent, key),
                        entry.get_ref().type_str()
                    ),
                    Some(entry.span()),
                    Some(format!("use `true` or `false` for `{key}`")),
                );
                None
            }
        },
        None => {
            if required {
                check.missing_field(
                    key,
                    parent,
                    anchor,
                    format!("add `{key} = true` or `{key} = false` to `[{parent}]`"),
                );
            }
            None
        }
    }
}

fn field_path(parent: &str, key: &str) -> String {
    if parent.is_empty() || parent == "root" {
        key.to_string()
    } else {
        format!("{parent}.{key}")
    }
}

fn parse_typed_schema<T: DeserializeOwned>(
    file: &str,
    source: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<T> {
    match toml::from_str::<T>(source) {
        Ok(value) => Some(value),
        Err(error) => {
            let message = error.message().trim();
            let message = if message.is_empty() {
                "invalid configuration schema".to_string()
            } else {
                format!("invalid configuration schema: {message}")
            };
            let mut diagnostic = diagnostic_at(
                Stage::Schema,
                "config::schema",
                message,
                file,
                source,
                error.span(),
            );
            diagnostic.help = Some("check the value against the configuration schema".to_string());
            diagnostics.push(diagnostic);
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Stage 4: semantic validation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct BindingMeta {
    item: Option<Range<usize>>,
    subject: Option<Range<usize>>,
    action: Option<Range<usize>>,
    ref_pattern: Option<Range<usize>>,
}

impl BindingMeta {
    fn for_field(&self, field: &str) -> Option<Range<usize>> {
        match field {
            "subject" => self.subject.clone().or_else(|| self.item.clone()),
            "action" => self.action.clone().or_else(|| self.item.clone()),
            "ref_pattern" => self.ref_pattern.clone().or_else(|| self.item.clone()),
            _ => self.item.clone(),
        }
    }
}

#[derive(Clone, Debug, Default)]
struct RuleMeta {
    item: Option<Range<usize>>,
    fields: BTreeMap<String, Range<usize>>,
    arrays: BTreeMap<String, Vec<Range<usize>>>,
}

impl RuleMeta {
    fn field(&self, field: &str) -> Option<Range<usize>> {
        self.fields
            .get(field)
            .cloned()
            .or_else(|| self.item.clone())
    }

    fn array_item(&self, field: &str, index: usize) -> Option<Range<usize>> {
        self.arrays
            .get(field)
            .and_then(|items| items.get(index).cloned())
            .or_else(|| self.fields.get(field).cloned())
            .or_else(|| self.item.clone())
    }
}

#[derive(Clone, Debug, Default)]
struct FileMeta {
    fields: BTreeMap<String, Range<usize>>,
    bindings: Vec<BindingMeta>,
    orgs_items: Vec<Range<usize>>,
    rules: Vec<RuleMeta>,
    runners: Vec<Range<usize>>,
}

fn collect_table_meta(table: &DeTable<'_>, prefix: &str, meta: &mut FileMeta) {
    for (key, spanned) in table {
        let key_name: &str = key.get_ref().as_ref();
        let full = if prefix.is_empty() {
            key_name.to_string()
        } else {
            format!("{prefix}.{key_name}")
        };
        let range = spanned.span();
        match spanned.get_ref() {
            DeValue::Table(inner) => {
                meta.fields
                    .entry(full.clone())
                    .or_insert_with(|| range.clone());
                collect_table_meta(inner, &full, meta);
            }
            DeValue::Array(array) => {
                meta.fields.insert(full, range);
                if key_name == "binding" {
                    for item in array.iter() {
                        let mut binding = BindingMeta {
                            item: Some(item.span()),
                            ..BindingMeta::default()
                        };
                        if let Some(binding_table) = item.get_ref().as_table() {
                            binding.subject = binding_table.get("subject").map(|v| v.span());
                            binding.action = binding_table.get("action").map(|v| v.span());
                            binding.ref_pattern =
                                binding_table.get("ref_pattern").map(|v| v.span());
                        }
                        meta.bindings.push(binding);
                    }
                } else if key_name == "orgs" {
                    meta.orgs_items.extend(array.iter().map(|item| item.span()));
                } else if key_name == "runner" {
                    meta.runners.extend(array.iter().map(|item| item.span()));
                } else if key_name == "rule" {
                    for item in array.iter() {
                        let mut rule = RuleMeta {
                            item: Some(item.span()),
                            ..RuleMeta::default()
                        };
                        if let Some(rule_table) = item.get_ref().as_table() {
                            collect_rule_meta(rule_table, "", &mut rule);
                        }
                        meta.rules.push(rule);
                    }
                }
            }
            _ => {
                meta.fields.insert(full, range);
            }
        }
    }
}

fn collect_rule_meta(table: &DeTable<'_>, prefix: &str, meta: &mut RuleMeta) {
    for (key, spanned) in table {
        let key_name: &str = key.get_ref().as_ref();
        let full = if prefix.is_empty() {
            key_name.to_string()
        } else {
            format!("{prefix}.{key_name}")
        };
        let range = spanned.span();
        meta.fields
            .entry(full.clone())
            .or_insert_with(|| range.clone());
        if let DeValue::Array(array) = spanned.get_ref() {
            meta.arrays.insert(
                full,
                array.iter().map(|item| item.span()).collect::<Vec<_>>(),
            );
        } else if let DeValue::Table(inner) = spanned.get_ref() {
            collect_rule_meta(inner, &full, meta);
        }
    }
}

struct SemanticCheck<'a> {
    file: &'a str,
    source: &'a str,
    diagnostics: &'a mut Vec<Diagnostic>,
}

impl SemanticCheck<'_> {
    fn push(
        &mut self,
        code: &str,
        message: impl Into<String>,
        range: Option<Range<usize>>,
        help: Option<String>,
    ) {
        let mut diagnostic = diagnostic_at(
            Stage::Semantic,
            code,
            message,
            self.file,
            self.source,
            range,
        );
        diagnostic.help = help;
        self.diagnostics.push(diagnostic);
    }
}

type BindingKey = (String, String, Option<String>);
type BindingFirstSeen = (usize, Option<Range<usize>>);

fn validate_bindings(
    check: &mut SemanticCheck<'_>,
    bindings: &[BindingSpec],
    metas: &[BindingMeta],
) {
    let mut seen: BTreeMap<BindingKey, BindingFirstSeen> = BTreeMap::new();
    for (index, binding) in bindings.iter().enumerate() {
        let meta = metas.get(index).cloned().unwrap_or_default();
        let subject_range = meta.for_field("subject");
        let action_range = meta.for_field("action");
        let ref_range = meta.for_field("ref_pattern");

        if let Err(error) = SubjectRef::from_str(&binding.subject) {
            let help = match suggest_subject(&binding.subject) {
                Some(suggestion) => Some(format!("did you mean `{suggestion}`?")),
                None => Some(
                    "use `user:<id>`, `group:<id>`, `org:<id>`, `role:<id>`, `client:<id>`, `authenticated` or `anonymous`"
                        .to_string(),
                ),
            };
            check.push(
                "config::invalid-subject",
                format!("invalid binding subject `{}`: {error}", binding.subject),
                subject_range.clone(),
                help,
            );
        }

        let parsed_action = match Action::from_str(&binding.action) {
            Ok(action) => Some(action),
            Err(_) => {
                let help = match nearest(&binding.action, &Action::ALL.map(Action::as_str)) {
                    Some(suggestion) => Some(format!("did you mean `{suggestion}`?")),
                    None => Some(format!(
                        "valid actions: {}",
                        Action::ALL.map(Action::as_str).join(", ")
                    )),
                };
                check.push(
                    "config::unknown-action",
                    format!("unknown action `{}`", binding.action),
                    action_range.clone(),
                    help,
                );
                None
            }
        };

        if let Some(action) = parsed_action {
            if !action.is_ref_scoped() && binding.ref_pattern.is_some() {
                check.push(
                    "config::ref-pattern-not-allowed",
                    format!("action `{action}` is not ref-scoped and cannot have a ref_pattern"),
                    ref_range.clone().or_else(|| action_range.clone()),
                    Some(
                        "remove `ref_pattern` or use a ref-scoped action such as `contents:write`"
                            .to_string(),
                    ),
                );
            } else if let Some(pattern) = binding.ref_pattern.as_deref() {
                validate_ref_pattern_value(check, pattern, ref_range.clone());
            }
        } else if let Some(pattern) = binding.ref_pattern.as_deref() {
            validate_ref_pattern_value(check, pattern, ref_range.clone());
        }

        let key = (
            binding.subject.clone(),
            binding.action.clone(),
            binding.ref_pattern.clone(),
        );
        if let Some((first_index, first_range)) = seen.get(&key) {
            let mut diagnostic = diagnostic_at(
                Stage::Semantic,
                "config::duplicate-binding",
                duplicate_binding_message(binding),
                check.file,
                check.source,
                meta.item.clone().or_else(|| subject_range.clone()),
            );
            diagnostic.help = Some(
                "remove the duplicate binding or change its subject, action or ref_pattern"
                    .to_string(),
            );
            diagnostic.related.push(RelatedLocation {
                location: location_at(check.file, check.source, first_range.clone()),
                message: format!("first declaration is binding {}", first_index + 1),
            });
            check.diagnostics.push(diagnostic);
        } else {
            seen.insert(
                key,
                (index, meta.item.clone().or_else(|| subject_range.clone())),
            );
        }
    }
}

fn duplicate_binding_message(binding: &BindingSpec) -> String {
    match binding.ref_pattern.as_deref() {
        Some(pattern) => format!(
            "duplicate binding for subject `{}` and action `{}` on `{pattern}`",
            binding.subject, binding.action
        ),
        None => format!(
            "duplicate binding for subject `{}` and action `{}`",
            binding.subject, binding.action
        ),
    }
}

fn validate_ref_pattern_value(
    check: &mut SemanticCheck<'_>,
    pattern: &str,
    range: Option<Range<usize>>,
) {
    if let Err(error) = validate_ref_pattern(pattern) {
        let help = if !pattern.starts_with("refs/") {
            Some("ref patterns match full ref names and should start with `refs/`".to_string())
        } else {
            Some(
                "use a glob ref pattern such as `refs/heads/main` or `refs/heads/feature/*` (`*` and `?` are supported)"
                    .to_string(),
            )
        };
        check.push("config::invalid-ref-pattern", error, range, help);
    }
}

fn validate_ref_pattern(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("ref pattern cannot be empty".to_string());
    }
    if pattern
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(format!(
            "ref pattern `{pattern}` cannot contain whitespace or control characters"
        ));
    }
    if !pattern.starts_with("refs/") {
        return Err(format!("ref pattern `{pattern}` must start with `refs/`"));
    }
    if pattern.ends_with('/') || pattern.contains("..") || pattern.contains("//") {
        return Err(format!(
            "ref pattern `{pattern}` contains an invalid ref component"
        ));
    }
    if let Some(bad) = pattern
        .chars()
        .find(|character| matches!(character, '~' | '^' | ':' | '\\' | '[' | ']'))
    {
        return Err(format!(
            "ref pattern `{pattern}` contains unsupported character `{bad}`"
        ));
    }
    if pattern.contains("@{") {
        return Err(format!("ref pattern `{pattern}` cannot contain `@{{`"));
    }
    if pattern
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(format!(
            "ref pattern `{pattern}` contains an invalid ref component"
        ));
    }
    Ok(())
}

fn rule_string(table: &DeTable<'_>, key: &str) -> Option<String> {
    table
        .get(key)
        .and_then(|entry| entry.get_ref().as_str())
        .map(str::to_string)
}

fn rule_bool(table: &DeTable<'_>, key: &str) -> bool {
    table
        .get(key)
        .and_then(|entry| entry.get_ref().as_bool())
        .unwrap_or(false)
}

fn rule_string_array(table: &DeTable<'_>, key: &str) -> Vec<String> {
    table
        .get(key)
        .and_then(|entry| entry.get_ref().as_array())
        .map(|array| {
            array
                .iter()
                .filter_map(|item| item.get_ref().as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn validate_rule_file_semantics(
    check: &mut SemanticCheck<'_>,
    table: &DeTable<'_>,
    meta: &FileMeta,
    default_branch: Option<&str>,
) {
    let Some(entry) = table.get("rule") else {
        return;
    };
    let Some(array) = entry.get_ref().as_array() else {
        return;
    };
    if array.is_empty() {
        check.push(
            "config::empty-rule-file",
            "rule file must contain at least one `[[rule]]` entry",
            meta.fields
                .get("rule")
                .cloned()
                .or_else(|| Some(entry.span())),
            Some("add a `[[rule]]` table or delete the file to remove rules".to_string()),
        );
        return;
    }
    let mut seen_names: BTreeMap<String, Option<Range<usize>>> = BTreeMap::new();
    for (index, item) in array.iter().enumerate() {
        let rule_meta = meta.rules.get(index).cloned().unwrap_or_default();
        let Some(rule_table) = item.get_ref().as_table() else {
            continue;
        };
        let rule_before = check.diagnostics.len();
        let raw_name = rule_string(rule_table, "name").unwrap_or_default();
        let name = raw_name.trim().to_string();
        let name_is_valid = match crate::rules::validate_rule_name_value(&raw_name) {
            Ok(()) => true,
            Err(error) => {
                check.push(
                    "config::invalid-rule-name",
                    error,
                    rule_meta.field("name"),
                    Some("give the rule a unique name of 1 to 100 characters".to_string()),
                );
                false
            }
        };
        let enforcement = match rule_string(rule_table, "enforcement").as_deref() {
            None => Some(RuleEnforcement::Disabled),
            Some("active") => Some(RuleEnforcement::Active),
            Some("disabled") => Some(RuleEnforcement::Disabled),
            Some(other) => {
                let allowed = RULE_ENFORCEMENT_VALUES
                    .iter()
                    .map(|value| format!("`{value}`"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let help = match nearest(other, RULE_ENFORCEMENT_VALUES) {
                    Some(suggestion) => {
                        format!("did you mean `{suggestion}`? allowed values: {allowed}")
                    }
                    None => format!("allowed values: {allowed}"),
                };
                check.push(
                    "config::invalid-enforcement",
                    format!("unknown rule enforcement `{other}`"),
                    rule_meta.field("enforcement"),
                    Some(help),
                );
                None
            }
        };
        let default_branch_enabled = rule_bool(rule_table, "default_branch");
        let branch_patterns = rule_string_array(rule_table, "branch_patterns");
        let tag_patterns = rule_string_array(rule_table, "tag_patterns");
        let exclude = rule_string_array(rule_table, "exclude");
        let branch_name_patterns = rule_string_array(rule_table, "branch_name_patterns");
        let commit_metadata_entry = rule_table.get("commit_metadata");
        let commit_metadata = commit_metadata_entry.and_then(|entry| entry.get_ref().as_table());
        let commit_metadata_present = commit_metadata_entry.is_some();

        for field in RULE_ARRAY_FIELDS {
            let field = *field;
            if let Some(entry) = rule_table.get(field)
                && entry
                    .get_ref()
                    .as_array()
                    .is_some_and(|values| values.is_empty())
            {
                check.push(
                    "config::empty-array",
                    crate::rules::empty_array_message(field),
                    rule_meta
                        .fields
                        .get(field)
                        .cloned()
                        .or_else(|| Some(entry.span())),
                    Some(format!("remove `{field}` or list at least one value")),
                );
            }
        }
        if let Some(metadata) = commit_metadata {
            for field in COMMIT_METADATA_FIELDS {
                let field = *field;
                if let Some(entry) = metadata.get(field)
                    && entry
                        .get_ref()
                        .as_array()
                        .is_some_and(|values| values.is_empty())
                {
                    let full = format!("commit_metadata.{field}");
                    check.push(
                        "config::empty-array",
                        crate::rules::empty_array_message(&full),
                        rule_meta
                            .fields
                            .get(&full)
                            .cloned()
                            .or_else(|| Some(entry.span())),
                        Some(format!("remove `{full}` or list at least one regex")),
                    );
                }
            }
        }

        let has_branch_target = default_branch_enabled || !branch_patterns.is_empty();
        let has_tag_target = !tag_patterns.is_empty();
        if !has_branch_target && !has_tag_target {
            check.push(
                "config::missing-rule-target",
                format!(
                    "rule `{name}` must target default_branch, branch_patterns, or tag_patterns"
                ),
                rule_meta.item.clone(),
                Some(
                    "set `default_branch = true` or add `branch_patterns`/`tag_patterns`"
                        .to_string(),
                ),
            );
        }
        let has_restriction = rule_bool(rule_table, "block_force_push")
            || rule_bool(rule_table, "restrict_creations")
            || rule_bool(rule_table, "restrict_updates")
            || rule_bool(rule_table, "restrict_deletions")
            || !branch_name_patterns.is_empty()
            || commit_metadata_present;
        if !has_restriction {
            check.push(
                "config::missing-rule-restriction",
                format!("rule `{name}` defines no restrictions"),
                rule_meta.item.clone(),
                Some(
                    "set `block_force_push`, `restrict_creations`, `restrict_updates`, `restrict_deletions`, `branch_name_patterns` or `commit_metadata`"
                        .to_string(),
                ),
            );
        }
        for (pattern_index, pattern) in branch_patterns.iter().enumerate() {
            if let Err(error) =
                crate::rules::validate_short_pattern("branch pattern", pattern, "refs/heads/")
            {
                check.push(
                    "config::invalid-branch-pattern",
                    error,
                    rule_meta.array_item("branch_patterns", pattern_index),
                    Some(
                        "write a short branch pattern without `refs/heads/`, such as `main` or `release/*`"
                            .to_string(),
                    ),
                );
            }
        }
        for (pattern_index, pattern) in tag_patterns.iter().enumerate() {
            if let Err(error) =
                crate::rules::validate_short_pattern("tag pattern", pattern, "refs/tags/")
            {
                check.push(
                    "config::invalid-tag-pattern",
                    error,
                    rule_meta.array_item("tag_patterns", pattern_index),
                    Some(
                        "write a short tag pattern without `refs/tags/`, such as `v*`".to_string(),
                    ),
                );
            }
        }
        for (pattern_index, pattern) in exclude.iter().enumerate() {
            if let Err(error) = crate::rules::validate_exclude_pattern(&name, pattern) {
                check.push(
                    "config::invalid-exclude-pattern",
                    error,
                    rule_meta.array_item("exclude", pattern_index),
                    Some(
                        "write full ref glob patterns starting with `refs/`, such as `refs/heads/release/next`"
                            .to_string(),
                    ),
                );
            }
        }
        if !branch_name_patterns.is_empty() {
            if !has_branch_target {
                check.push(
                    "config::branch-only-field",
                    format!("rule `{name}` branch_name_patterns requires a branch target"),
                    rule_meta.field("branch_name_patterns"),
                    Some(
                        "add `default_branch = true` or `branch_patterns`, or remove `branch_name_patterns`"
                            .to_string(),
                    ),
                );
            }
            for (pattern_index, pattern) in branch_name_patterns.iter().enumerate() {
                if let Err(error) =
                    crate::rules::validate_regex_pattern("branch_name_patterns", pattern)
                {
                    check.push(
                        "config::invalid-regex",
                        error,
                        rule_meta.array_item("branch_name_patterns", pattern_index),
                        Some(
                            "use a valid Rust regex; branch name patterns are full-match allowlists"
                                .to_string(),
                        ),
                    );
                }
            }
        }
        if let Some(metadata) = commit_metadata {
            if !has_branch_target {
                check.push(
                    "config::branch-only-field",
                    format!("rule `{name}` commit_metadata requires a branch target"),
                    rule_meta.field("commit_metadata"),
                    Some(
                        "add `default_branch = true` or `branch_patterns`, or remove `commit_metadata`"
                            .to_string(),
                    ),
                );
            }
            if metadata.is_empty() {
                check.push(
                    "config::empty-commit-metadata",
                    format!("rule `{name}` commit_metadata must configure at least one pattern"),
                    rule_meta.field("commit_metadata"),
                    Some(
                        "add at least one commit metadata pattern such as `email` or `message_subject`, or remove `commit_metadata`"
                            .to_string(),
                    ),
                );
            }
            for field in COMMIT_METADATA_FIELDS {
                let field = *field;
                let values = rule_string_array(metadata, field);
                for (pattern_index, pattern) in values.iter().enumerate() {
                    let label = format!("commit_metadata.{field}");
                    if let Err(error) = crate::rules::validate_regex_pattern(&label, pattern) {
                        check.push(
                            "config::invalid-regex",
                            error,
                            rule_meta.array_item(&label, pattern_index),
                            Some(format!(
                                "use a valid Rust regex; `{label}` patterns are full-match allowlists"
                            )),
                        );
                    }
                }
            }
        }
        if name_is_valid {
            if let Some(first_range) = seen_names.get(&name).cloned() {
                let mut diagnostic = diagnostic_at(
                    Stage::Semantic,
                    "config::duplicate-rule-name",
                    format!("duplicate rule name `{name}`"),
                    check.file,
                    check.source,
                    rule_meta.field("name"),
                );
                diagnostic.help = Some("rename or remove the duplicate rule".to_string());
                diagnostic.related.push(RelatedLocation {
                    location: location_at(check.file, check.source, first_range),
                    message: format!("rule `{name}` is first declared here"),
                });
                check.diagnostics.push(diagnostic);
            } else {
                seen_names.insert(name.clone(), rule_meta.field("name"));
            }
        }
        if check.diagnostics.len() == rule_before
            && let Some(enforcement) = enforcement
            && let Some(default_branch) = default_branch
            && let Err(error) = crate::rules::validate_rule_for_repo_values(
                &raw_name,
                enforcement.is_active(),
                crate::rules::RuleMatchPatterns {
                    default_branch: default_branch_enabled,
                    branch_patterns: &branch_patterns,
                    tag_patterns: &tag_patterns,
                    exclude: &exclude,
                    branch_name_patterns: &branch_name_patterns,
                },
                default_branch,
            )
        {
            check.push(
                "config::rule-default-branch-mismatch",
                error,
                rule_meta.field("branch_name_patterns"),
                Some(
                    "update the rule's branch_name_patterns or the repository's default branch"
                        .to_string(),
                ),
            );
        }
    }
}

fn validate_repo_defaults(
    check: &mut SemanticCheck<'_>,
    defaults: &RepoDefaultsFile,
    meta: &FileMeta,
) {
    if let Some(visibility) = defaults.repo.visibility.as_deref() {
        validate_visibility(
            check,
            visibility,
            meta.fields.get("repo.visibility").cloned(),
        );
    }
    if let Some(branch) = defaults.repo.default_branch.as_deref() {
        validate_branch(
            check,
            branch,
            meta.fields.get("repo.default_branch").cloned(),
        );
    }
    if let Some(actions) = defaults.repo.actions.as_ref() {
        validate_action_policy(check, actions, "repo.actions", meta);
    }
}

fn validate_repo(
    check: &mut SemanticCheck<'_>,
    name: &str,
    repo: &RepoFile,
    meta: &FileMeta,
    known_repos: &BTreeSet<String>,
) {
    if let Err(error) = validate_repo_description(&repo.repo.description) {
        check.push(
            "config::invalid-repo-description",
            error,
            meta.fields.get("repo.description").cloned(),
            Some(format!(
                "shorten the description to at most {MAX_REPO_DESCRIPTION_CHARS} characters"
            )),
        );
    }
    if let Some(storage_key) = repo.repo.storage_key.as_deref()
        && let Err(error) = validate_storage_key(storage_key)
    {
        check.push(
            "config::invalid-storage-key",
            error,
            meta.fields.get("repo.storage_key").cloned(),
            Some(
                "use a non-empty storage_key without whitespace or control characters".to_string(),
            ),
        );
    }
    if let Some(visibility) = repo.repo.visibility.as_deref() {
        validate_visibility(
            check,
            visibility,
            meta.fields.get("repo.visibility").cloned(),
        );
    }
    if let Some(branch) = repo.repo.default_branch.as_deref() {
        validate_branch(
            check,
            branch,
            meta.fields.get("repo.default_branch").cloned(),
        );
    }
    if let Some(source) = repo.repo.config_from.as_deref() {
        let range = meta.fields.get("repo.config_from").cloned();
        if source == name {
            check.push(
                "config::config-from-cycle",
                format!("repository `{name}` cannot use itself as config_from"),
                range,
                Some("remove `config_from` or point it at another repository".to_string()),
            );
        } else if !known_repos.contains(source) {
            check.push(
                "config::unknown-config-from",
                format!("repository `{name}` has config_from unknown repository `{source}`"),
                range,
                Some(format!(
                    "add `repos/{source}.toml` or change/remove `config_from`"
                )),
            );
        }
        for (field, key) in [
            ("description", "repo.description"),
            ("extends", "repo.extends"),
            ("visibility", "repo.visibility"),
            ("default_branch", "repo.default_branch"),
            ("archived", "repo.archived"),
            ("immutable_releases", "repo.immutable_releases"),
            ("workflows", "repo.workflows"),
            ("actions", "repo.actions"),
        ] {
            if let Some(range) = meta.fields.get(key).cloned() {
                check.push(
                    "config::config-from-conflict",
                    format!(
                        "repository `{name}` uses config_from `{source}` and cannot also set `{field}`"
                    ),
                    Some(range),
                    Some(format!(
                        "remove `{field}` from this repository file; edit `repos/{source}.toml` instead"
                    )),
                );
            }
        }
        if meta.fields.contains_key("binding")
            || !repo.bindings.is_empty()
            || !meta.bindings.is_empty()
        {
            let range = meta.fields.get("binding").cloned().or_else(|| {
                meta.bindings
                    .first()
                    .and_then(|binding| binding.item.clone())
            });
            check.push(
                "config::config-from-conflict",
                format!(
                    "repository `{name}` uses config_from `{source}` and cannot declare bindings"
                ),
                range,
                Some(format!(
                    "remove `[[binding]]` entries from this repository file; edit `repos/{source}.toml` instead"
                )),
            );
        }
    } else if let Some(base) = repo.repo.extends.as_deref() {
        let range = meta.fields.get("repo.extends").cloned();
        if base == name {
            check.push(
                "config::template-cycle",
                format!("repository `{name}` cannot extend itself"),
                range,
                Some("remove `extends` or point it at another repository".to_string()),
            );
        } else if !known_repos.contains(base) {
            check.push(
                "config::unknown-extends",
                format!("repository `{name}` extends unknown repository `{base}`"),
                range,
                Some(format!(
                    "add `repos/{base}.toml` or change/remove `extends`"
                )),
            );
        }
    }
    if let Some(actions) = repo.repo.actions.as_ref() {
        validate_action_policy(check, actions, "repo.actions", meta);
    }
    validate_bindings(check, &repo.bindings, &meta.bindings);
}

fn validate_action_policy(
    check: &mut SemanticCheck<'_>,
    policy: &ActionPolicySettings,
    prefix: &str,
    meta: &FileMeta,
) {
    let allow_range = meta.fields.get(&format!("{prefix}.allow")).cloned();
    let mut seen = BTreeSet::new();
    for entry in &policy.allow {
        if let Err(error) = validate_action_policy_target(entry) {
            check.push(
                "config::invalid-action-allow-entry",
                error,
                allow_range.clone(),
                Some(
                    "use a namespace like `org` or `org/*`, or an action like `org/repo/path` without `@version`"
                        .to_string(),
                ),
            );
        } else if !seen.insert(entry.clone()) {
            check.push(
                "config::duplicate-action-allow-entry",
                format!("duplicate action allowlist entry `{entry}`"),
                allow_range.clone(),
                Some("remove the duplicate entry".to_string()),
            );
        }
    }
    if policy.mode == ActionPolicyMode::Allowlist && policy.allow.is_empty() {
        check.push(
            "config::empty-action-allowlist",
            "Grit Actions policy mode `allowlist` requires at least one entry in `allow`",
            meta.fields.get(&format!("{prefix}.mode")).cloned(),
            Some("add a namespace/action to `allow`, or use mode `builtins` or `all`".to_string()),
        );
    }
    let override_range = meta
        .fields
        .get(&format!("{prefix}.fast_forward_override"))
        .cloned();
    let mut seen_overrides = BTreeSet::new();
    for entry in &policy.fast_forward_override {
        if let Err(error) = validate_action_policy_target(&entry.action) {
            check.push(
                "config::invalid-action-fast-forward-override",
                error,
                override_range.clone(),
                Some("use an allowlist-style namespace or action target in `action`".to_string()),
            );
        } else if !seen_overrides.insert(entry.action.clone()) {
            check.push(
                "config::duplicate-action-fast-forward-override",
                format!(
                    "duplicate fast_forward_override for action target `{}`",
                    entry.action
                ),
                override_range.clone(),
                Some("keep one override per action or namespace target".to_string()),
            );
        }
    }
}

fn validate_visibility(
    check: &mut SemanticCheck<'_>,
    visibility: &str,
    range: Option<Range<usize>>,
) {
    if VisibilityPreset::from_str(visibility).is_ok() {
        return;
    }
    let allowed = ["public", "internal", "private"];
    let help = match nearest(visibility, &allowed) {
        Some(suggestion) => format!("did you mean `{suggestion}`?"),
        None => "use `public`, `internal` or `private`".to_string(),
    };
    check.push(
        "config::invalid-visibility",
        format!("unknown visibility preset `{visibility}`"),
        range,
        Some(help),
    );
}

fn validate_branch(check: &mut SemanticCheck<'_>, branch: &str, range: Option<Range<usize>>) {
    if let Err(error) = normalize_branch(branch) {
        check.push(
            "config::invalid-branch",
            error,
            range,
            Some(
                "use a branch such as `main` or `refs/heads/main` without whitespace, `..` or `//`"
                    .to_string(),
            ),
        );
    }
}

fn validate_storage_key(storage_key: &str) -> Result<(), String> {
    if storage_key.is_empty() {
        return Err("storage_key cannot be empty".to_string());
    }
    if storage_key.trim() != storage_key {
        return Err(format!(
            "storage_key `{storage_key}` cannot have leading or trailing whitespace"
        ));
    }
    if storage_key
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(format!(
            "storage_key `{storage_key}` cannot contain whitespace or control characters"
        ));
    }
    if storage_key.len() > 255 {
        return Err("storage_key must be at most 255 bytes".to_string());
    }
    Ok(())
}

fn is_valid_storage_key(storage_key: &str) -> bool {
    validate_storage_key(storage_key).is_ok()
}

fn validate_runners(
    check: &mut SemanticCheck<'_>,
    runners: &[RunnerDefinition],
    runner_items: &[Range<usize>],
) {
    for (index, message) in runner_definition_errors(runners) {
        check.push(
            "config::invalid-runner",
            message,
            runner_items.get(index).cloned(),
            Some("fix the runner definition in `[[runner]]`".to_string()),
        );
    }
}

fn validate_repo_sidebar(check: &mut SemanticCheck<'_>, display: &DeTable<'_>) {
    let Some(entry) = display.get("repo_sidebar") else {
        return;
    };
    let Some(array) = entry.get_ref().as_array() else {
        return;
    };
    let allowed = RepoSidebarComponent::ALL
        .iter()
        .map(|component| component.as_str())
        .collect::<Vec<_>>();
    let mut seen: BTreeMap<RepoSidebarComponent, Range<usize>> = BTreeMap::new();
    for (index, item) in array.iter().enumerate() {
        let Some(raw) = item.get_ref().as_str() else {
            continue;
        };
        let range = item.span();
        match raw.parse::<RepoSidebarComponent>() {
            Ok(component) => {
                if let Some(first_range) = seen.get(&component) {
                    let mut diagnostic = diagnostic_at(
                        Stage::Semantic,
                        "config::duplicate-sidebar-component",
                        format!(
                            "right-hand bar component `{raw}` is listed more than once in `display.repo_sidebar`"
                        ),
                        check.file,
                        check.source,
                        Some(range),
                    );
                    diagnostic.help = Some(
                        "list each right-hand bar component at most once; omit a component to hide it"
                            .to_string(),
                    );
                    diagnostic.related.push(RelatedLocation {
                        location: location_at(check.file, check.source, Some(first_range.clone())),
                        message: format!("`{raw}` first appears here"),
                    });
                    check.diagnostics.push(diagnostic);
                } else {
                    seen.insert(component, range);
                }
            }
            Err(_) => {
                let help = match nearest(raw, &allowed) {
                    Some(suggestion) => format!("did you mean `{suggestion}`?"),
                    None => format!("use one of: {}", allowed.join(", ")),
                };
                check.push(
                    "config::invalid-sidebar-component",
                    format!(
                        "`display.repo_sidebar[{index}]` has unknown right-hand bar component `{raw}`"
                    ),
                    Some(range),
                    Some(help),
                );
            }
        }
    }
}

fn validate_repo_tabs(check: &mut SemanticCheck<'_>, display: &DeTable<'_>) {
    let Some(entry) = display.get("repo_tabs") else {
        return;
    };
    let Some(array) = entry.get_ref().as_array() else {
        return;
    };
    let allowed = RepoTab::ALL
        .iter()
        .map(|tab| tab.as_str())
        .collect::<Vec<_>>();
    let mut seen: BTreeMap<RepoTab, Range<usize>> = BTreeMap::new();
    for (index, item) in array.iter().enumerate() {
        let Some(raw) = item.get_ref().as_str() else {
            continue;
        };
        let range = item.span();
        match raw.parse::<RepoTab>() {
            Ok(tab) => {
                if let Some(first_range) = seen.get(&tab) {
                    let mut diagnostic = diagnostic_at(
                        Stage::Semantic,
                        "config::duplicate-repo-tab",
                        format!(
                            "repository tab `{raw}` is listed more than once in `display.repo_tabs`"
                        ),
                        check.file,
                        check.source,
                        Some(range),
                    );
                    diagnostic.help = Some(
                        "list each repository tab at most once; omit a tab to hide it".to_string(),
                    );
                    diagnostic.related.push(RelatedLocation {
                        location: location_at(check.file, check.source, Some(first_range.clone())),
                        message: format!("`{raw}` first appears here"),
                    });
                    check.diagnostics.push(diagnostic);
                } else {
                    seen.insert(tab, range);
                }
            }
            Err(_) => {
                let help = match nearest(raw, &allowed) {
                    Some(suggestion) => format!("did you mean `{suggestion}`?"),
                    None => format!("use one of: {}", allowed.join(", ")),
                };
                check.push(
                    "config::invalid-repo-tab",
                    format!("`display.repo_tabs[{index}]` has unknown repository tab `{raw}`"),
                    Some(range),
                    Some(help),
                );
            }
        }
    }
}

fn validate_orgs(check: &mut SemanticCheck<'_>, orgs: &[String], meta: &FileMeta) {
    let mut seen: BTreeMap<String, Option<Range<usize>>> = BTreeMap::new();
    for (index, org) in orgs.iter().enumerate() {
        let range = meta.orgs_items.get(index).cloned();
        if org == ROOT_ORG {
            check.push(
                "config::reserved-name",
                format!("`{ROOT_ORG}` is reserved and cannot be listed in {ROOT_ORGS_FILE}"),
                range.clone(),
                Some(
                    "remove `_root` from `orgs.toml`; the root organisation is implicit"
                        .to_string(),
                ),
            );
        }
        if org == "actions" {
            check.push(
                "config::reserved-name",
                format!("`actions` is reserved for built-in CI actions and cannot be listed in {ROOT_ORGS_FILE}"),
                range.clone(),
                Some(
                    "remove `actions` from `orgs.toml`; built-in actions are provided by Grit itself"
                        .to_string(),
                ),
            );
        }
        if let Some(first_range) = seen.get(org) {
            let mut diagnostic = diagnostic_at(
                Stage::Semantic,
                "config::duplicate-org",
                format!("organisation `{org}` is listed more than once"),
                check.file,
                check.source,
                range.clone(),
            );
            diagnostic.help =
                Some("remove the duplicate organisation from `orgs.toml`".to_string());
            diagnostic.related.push(RelatedLocation {
                location: location_at(check.file, check.source, first_range.clone()),
                message: format!("`{org}` first appears here"),
            });
            check.diagnostics.push(diagnostic);
        } else {
            seen.insert(org.clone(), range);
        }
    }
}

fn repo_config_edge(repo: &RepoFile) -> Option<(&'static str, &'static str, &str)> {
    if let Some(source) = repo.repo.config_from.as_deref() {
        Some(("config_from", "repo.config_from", source))
    } else {
        repo.repo
            .extends
            .as_deref()
            .map(|base| ("extends", "repo.extends", base))
    }
}

/// Detect cycles across both `extends` and `config_from` edges. A cycle made
/// only of `extends` edges keeps the historical `config::template-cycle` code;
/// cycles involving `config_from` use `config::config-from-cycle`.
fn detect_inheritance_cycles(
    repos: &BTreeMap<String, RepoFile>,
    files: &BTreeMap<String, String>,
    metas: &BTreeMap<String, FileMeta>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut reported = BTreeSet::new();
    for start in repos.keys() {
        let mut chain: Vec<(String, String, &'static str, &'static str)> = Vec::new();
        let mut current = start.clone();
        loop {
            if let Some(position) = chain.iter().position(|(name, _, _, _)| name == &current) {
                let cycle_edges = chain[position..].to_vec();
                let cycle_nodes = cycle_edges
                    .iter()
                    .map(|(node, _, _, _)| node.clone())
                    .collect::<Vec<_>>();
                let mut canonical = cycle_nodes.clone();
                canonical.sort();
                if reported.insert(canonical) {
                    let mut shown = cycle_nodes.clone();
                    shown.push(current.clone());
                    let path = repo_file_path(&current);
                    let source = files.get(&path).map(String::as_str).unwrap_or("");
                    let repeated = repos.get(&current);
                    let (repeated_field, repeated_kind) = repeated
                        .and_then(repo_config_edge)
                        .map(|(kind, field, _)| (field, kind))
                        .unwrap_or((cycle_edges[0].3, cycle_edges[0].2));
                    let range = metas
                        .get(&path)
                        .and_then(|meta| meta.fields.get(repeated_field).cloned());
                    let includes_config_from = cycle_edges
                        .iter()
                        .any(|(_, _, kind, _)| *kind == "config_from");
                    let (code, label, help) = if includes_config_from {
                        (
                            "config::config-from-cycle",
                            "config_from cycle",
                            format!(
                                "remove one `{repeated_kind}` edge so config_from references are acyclic"
                            ),
                        )
                    } else {
                        (
                            "config::template-cycle",
                            "config inheritance cycle",
                            format!(
                                "remove one `{repeated_kind}` edge so repository inheritance is acyclic"
                            ),
                        )
                    };
                    let mut diagnostic = diagnostic_at(
                        Stage::Semantic,
                        code,
                        format!("repository {label}: {}", shown.join(" -> ")),
                        &path,
                        source,
                        range,
                    );
                    diagnostic.help = Some(help);
                    for (node, target, kind, field) in &cycle_edges {
                        if !cycle_nodes.contains(target) {
                            continue;
                        }
                        let node_path = repo_file_path(node);
                        let node_source = files.get(&node_path).map(String::as_str).unwrap_or("");
                        let node_range = metas
                            .get(&node_path)
                            .and_then(|meta| meta.fields.get(*field).cloned());
                        diagnostic.related.push(RelatedLocation {
                            location: location_at(&node_path, node_source, node_range),
                            message: format!("`{node}` {kind} `{target}`"),
                        });
                    }
                    diagnostics.push(diagnostic);
                }
                break;
            }
            let Some(repo) = repos.get(&current) else {
                break;
            };
            let Some((kind, field, target)) = repo_config_edge(repo) else {
                break;
            };
            if target == current {
                break;
            }
            chain.push((current.clone(), target.to_string(), kind, field));
            current = target.to_string();
        }
    }
}

fn suggest_subject(subject: &str) -> Option<String> {
    if subject == "anonymous" || subject == "authenticated" {
        return None;
    }
    let (kind, id) = subject.split_once(':')?;
    let kinds = ["user", "group", "org", "role", "client"];
    let suggestion = nearest(kind, &kinds)?;
    if suggestion == kind {
        None
    } else {
        Some(format!("{suggestion}:{id}"))
    }
}

fn nearest<'a>(input: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let mut best: Option<(&'a str, usize)> = None;
    for candidate in candidates {
        let distance = levenshtein(&input.to_ascii_lowercase(), &candidate.to_ascii_lowercase());
        if best.is_none_or(|(_, best_distance)| distance < best_distance) {
            best = Some((candidate, distance));
        }
    }
    let (candidate, distance) = best?;
    let input_len = input.chars().count().max(1);
    if distance <= 2 || distance * 3 <= input_len {
        Some(candidate)
    } else {
        None
    }
}

fn levenshtein(left: &str, right: &str) -> usize {
    let left = left.chars().collect::<Vec<_>>();
    let right = right.chars().collect::<Vec<_>>();
    let mut previous = (0..=right.len()).collect::<Vec<_>>();
    let mut current = vec![0; right.len() + 1];
    for (i, left_char) in left.iter().enumerate() {
        current[0] = i + 1;
        for (j, right_char) in right.iter().enumerate() {
            let substitution = previous[j] + usize::from(left_char != right_char);
            let insertion = current[j] + 1;
            let deletion = previous[j + 1] + 1;
            current[j + 1] = substitution.min(insertion).min(deletion);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[right.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(path, content)| ((*path).to_string(), (*content).to_string()))
            .collect()
    }

    fn root_files() -> BTreeMap<String, String> {
        files(&[
            (
                ROOT_CONFIG_FILE,
                r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true

[site]
title = "grit"
"#,
            ),
            (ROOT_ORG_TEMPLATE_FILE, "[org]\ndescription = \"\"\n"),
            (
                ROOT_REPO_DEFAULTS_FILE,
                "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\n",
            ),
            (ROOT_ORGS_FILE, "orgs = [\"acme\"]\n"),
        ])
    }

    fn org_files() -> BTreeMap<String, String> {
        files(&[
            (
                ORG_FILE,
                "[org]\ndescription = \"Acme\"\n\n[[binding]]\nsubject = \"user:alice\"\naction = \"org:manage\"\n",
            ),
            (
                DEFAULTS_FILE,
                "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\n",
            ),
            (
                "repos/base.toml",
                "[repo]\nstorage_key = \"repo-base\"\nvisibility = \"public\"\n\n[[binding]]\nsubject = \"group:devs\"\naction = \"contents:read\"\n",
            ),
            (
                "repos/widget.toml",
                "[repo]\nstorage_key = \"repo-widget\"\nextends = \"base\"\ndefault_branch = \"trunk\"\n",
            ),
            (
                "repos/_config.toml",
                "[repo]\nstorage_key = \"repo-config\"\nvisibility = \"private\"\n",
            ),
        ])
    }

    #[test]
    fn reserved_actions_org_is_rejected_in_root_orgs() {
        let mut root = root_files();
        root.insert(
            ROOT_ORGS_FILE.to_string(),
            "orgs = [\"acme\", \"actions\"]\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &root);
        assert!(!report.is_valid());
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "config::reserved-name"),
            "{}",
            report.render_human()
        );
    }

    #[test]
    fn valid_root_and_org_configs_pass() {
        let root = validate_config_files(ConfigKind::Root, &root_files());
        assert!(root.is_valid(), "{}", root.render_human());
        assert!(
            root.render_human()
                .contains("Configuration is valid (root)")
        );

        let org = validate_config_files(ConfigKind::Org, &org_files());
        assert!(org.is_valid(), "{}", org.render_human());
        assert!(org.render_human().contains("Stage 4 · Semantics"));
    }

    #[test]
    fn detects_root_and_org_kinds_from_files() {
        assert_eq!(detect_kind(&root_files()), ConfigKind::Root);
        assert_eq!(detect_kind(&org_files()), ConfigKind::Org);
        assert_eq!(
            detect_kind(&files(&[("repos/widget.toml", "[repo]\n")])),
            ConfigKind::Org
        );
        assert_eq!(
            detect_kind(&files(&[("config.toml", "[gitops]\n")])),
            ConfigKind::Root
        );
    }

    #[test]
    fn root_repo_sidebar_order_is_validated() {
        let mut custom = root_files();
        custom.insert(
            ROOT_CONFIG_FILE.to_string(),
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true
repo_sidebar = ["command_line", "about", "languages"]
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &custom);
        assert!(report.is_valid(), "{}", report.render_human());

        let mut hidden = root_files();
        hidden.insert(
            ROOT_CONFIG_FILE.to_string(),
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\nrepo_sidebar = []\n"
                .to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &hidden);
        assert!(report.is_valid(), "{}", report.render_human());

        let mut invalid = root_files();
        invalid.insert(
            ROOT_CONFIG_FILE.to_string(),
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true
repo_sidebar = ["about", "relases", "about"]
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &invalid);
        let unknown = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::invalid-sidebar-component")
            .expect("unknown sidebar component");
        assert_eq!(unknown.stage, Stage::Semantic);
        assert!(unknown.message.contains("relases"));
        assert!(
            unknown
                .help
                .as_deref()
                .is_some_and(|help| help.contains("releases"))
        );
        assert!(unknown.location.is_some());
        assert!(unknown.context.is_some());
        let duplicate = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::duplicate-sidebar-component")
            .expect("duplicate sidebar component");
        assert_eq!(duplicate.stage, Stage::Semantic);
        assert!(duplicate.message.contains("about"));
        assert!(!duplicate.related.is_empty());
        assert!(duplicate.context.is_some());

        let mut wrong_type = root_files();
        wrong_type.insert(
            ROOT_CONFIG_FILE.to_string(),
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true
repo_sidebar = "about"
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &wrong_type);
        assert!(report.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "config::wrong-type"
                && diagnostic.stage == Stage::Schema
                && diagnostic.message.contains("repo_sidebar")
        }));
        assert!(!report.is_valid());
    }

    #[test]
    fn root_repo_tabs_order_is_validated() {
        let mut custom = root_files();
        custom.insert(
            ROOT_CONFIG_FILE.to_string(),
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true
repo_tabs = ["code", "commits", "branches", "tags", "actions", "releases", "settings"]
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &custom);
        assert!(report.is_valid(), "{}", report.render_human());

        let mut hidden = root_files();
        hidden.insert(
            ROOT_CONFIG_FILE.to_string(),
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\nrepo_tabs = []\n"
                .to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &hidden);
        assert!(report.is_valid(), "{}", report.render_human());

        let mut invalid = root_files();
        invalid.insert(
            ROOT_CONFIG_FILE.to_string(),
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true
repo_tabs = ["code", "commitz", "code"]
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &invalid);
        let unknown = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::invalid-repo-tab")
            .expect("unknown repository tab");
        assert_eq!(unknown.stage, Stage::Semantic);
        assert!(unknown.message.contains("commitz"));
        assert!(
            unknown
                .help
                .as_deref()
                .is_some_and(|help| help.contains("commits"))
        );
        let duplicate = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::duplicate-repo-tab")
            .expect("duplicate repository tab");
        assert_eq!(duplicate.stage, Stage::Semantic);
        assert!(duplicate.message.contains("code"));
        assert!(!duplicate.related.is_empty());

        let mut wrong_type = root_files();
        wrong_type.insert(
            ROOT_CONFIG_FILE.to_string(),
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true
repo_tabs = "code"
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &wrong_type);
        assert!(report.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "config::wrong-type"
                && diagnostic.stage == Stage::Schema
                && diagnostic.message.contains("repo_tabs")
        }));
    }

    #[test]
    fn syntax_error_has_line_snippet_and_caret() {
        let mut config = org_files();
        config.insert(
            ORG_FILE.to_string(),
            "[org]\ndescription = \"Acme\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        assert!(!report.is_valid());
        let diagnostic = report
            .diagnostics_for(Stage::Syntax)
            .next()
            .expect("syntax diagnostic");
        assert_eq!(diagnostic.code, "config::syntax");
        assert_eq!(diagnostic.location.as_ref().map(|l| l.line), Some(2));
        assert!(diagnostic.context.is_some());
        let rendered = report.render_human();
        assert!(rendered.contains("Stage 2 · TOML syntax"));
        assert!(rendered.contains("--> org.toml:2:"));
        assert!(rendered.contains('^'));
    }

    #[test]
    fn reports_syntax_errors_across_files() {
        let mut config = org_files();
        config.insert(ORG_FILE.to_string(), "[org\n".to_string());
        config.insert(DEFAULTS_FILE.to_string(), "[repo\n".to_string());
        let report = validate_config_files(ConfigKind::Org, &config);
        let syntax_files = report
            .diagnostics_for(Stage::Syntax)
            .filter_map(|diagnostic| diagnostic.location.as_ref())
            .map(|location| location.file.as_str())
            .collect::<BTreeSet<_>>();
        assert!(syntax_files.contains(ORG_FILE));
        assert!(syntax_files.contains(DEFAULTS_FILE));
    }

    #[test]
    fn unknown_field_suggests_nearest_field() {
        let mut config = root_files();
        config.insert(
            ROOT_CONFIG_FILE.to_string(),
            "[gitops]\nallow_mutation = true\n\n[display]\nhide_underscore_repos = true\n"
                .to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &config);
        let diagnostic = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::unknown-field")
            .expect("unknown field diagnostic");
        assert_eq!(diagnostic.stage, Stage::Schema);
        assert!(diagnostic.message.contains("allow_mutation"));
        assert!(
            diagnostic
                .help
                .as_deref()
                .is_some_and(|help| help.contains("allow_mutations")),
            "help: {:?}",
            diagnostic.help
        );
        assert!(diagnostic.context.is_some());
    }

    #[test]
    fn unknown_action_suggests_valid_action() {
        let mut config = org_files();
        config.insert(
            ORG_FILE.to_string(),
            "[org]\ndescription = \"Acme\"\n\n[[binding]]\nsubject = \"user:alice\"\naction = \"contents:reed\"\n"
                .to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        let diagnostic = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::unknown-action")
            .expect("unknown action diagnostic");
        assert_eq!(diagnostic.stage, Stage::Semantic);
        assert!(diagnostic.message.contains("contents:reed"));
        assert!(
            diagnostic
                .help
                .as_deref()
                .is_some_and(|help| help.contains("contents:read")),
            "help: {:?}",
            diagnostic.help
        );
    }

    #[test]
    fn invalid_ref_pattern_and_invalid_subject_are_reported() {
        let mut config = org_files();
        config.insert(
            "repos/widget.toml".to_string(),
            "[repo]\nextends = \"base\"\n\n[[binding]]\nsubject = \"usr:bob\"\naction = \"contents:write\"\nref_pattern = \"refs/heads/[bad\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        let codes = report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>();
        assert!(codes.contains(&"config::invalid-ref-pattern"));
        assert!(codes.contains(&"config::invalid-subject"));
    }

    #[test]
    fn ref_pattern_not_allowed_for_non_ref_scoped_action() {
        let mut config = org_files();
        config.insert(
            ORG_FILE.to_string(),
            "[org]\n\n[[binding]]\nsubject = \"user:alice\"\naction = \"org:manage\"\nref_pattern = \"refs/heads/main\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "config::ref-pattern-not-allowed")
        );
    }

    #[test]
    fn duplicate_binding_reports_related_location() {
        let mut config = org_files();
        config.insert(
            ORG_FILE.to_string(),
            "[org]\n\n[[binding]]\nsubject = \"user:alice\"\naction = \"org:manage\"\n\n[[binding]]\nsubject = \"user:alice\"\naction = \"org:manage\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        let diagnostic = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::duplicate-binding")
            .expect("duplicate binding diagnostic");
        assert!(diagnostic.related.len() == 1);
        assert!(diagnostic.related[0].message.contains("first declaration"));
    }

    #[test]
    fn missing_sections_and_fields_are_reported() {
        let mut config = root_files();
        config.insert(
            ROOT_CONFIG_FILE.to_string(),
            "[gitops]\nallow_mutations = true\n".to_string(),
        );
        config.insert(ROOT_ORGS_FILE.to_string(), String::new());
        config.insert(
            "repos/widget.toml".to_string(),
            "[repo]\ndescription = \"x\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &config);
        let codes = report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>();
        assert!(codes.contains(&"config::missing-section"));
        assert!(codes.contains(&"config::missing-field"));
        assert!(codes.contains(&"config::unexpected-file"));
    }

    #[test]
    fn inheritance_cycle_is_reported_once_with_related_edges() {
        let mut config = org_files();
        config.insert(
            "repos/one.toml".to_string(),
            "[repo]\nextends = \"two\"\n".to_string(),
        );
        config.insert(
            "repos/two.toml".to_string(),
            "[repo]\nextends = \"one\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        let cycles = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config::template-cycle")
            .collect::<Vec<_>>();
        assert_eq!(cycles.len(), 1);
        assert!(cycles[0].message.contains("one"));
        assert!(cycles[0].message.contains("two"));
        assert!(cycles[0].related.len() >= 2);
    }

    #[test]
    fn unknown_extends_and_invalid_values_are_reported() {
        let mut config = org_files();
        config.insert(
            "repos/widget.toml".to_string(),
            "[repo]\nstorage_key = \"bad key\"\nextends = \"missing\"\nvisibility = \"world\"\ndefault_branch = \"a..b\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        let codes = report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<BTreeSet<_>>();
        assert!(codes.contains("config::invalid-storage-key"));
        assert!(codes.contains("config::unknown-extends"));
        assert!(codes.contains("config::invalid-visibility"));
        assert!(codes.contains("config::invalid-branch"));
    }

    #[test]
    fn reports_multiple_independent_schema_errors() {
        let mut config = root_files();
        config.insert(
            ROOT_CONFIG_FILE.to_string(),
            "[gitops]\nallow_mutations = \"yes\"\nunknown_one = true\n\n[display]\nhide_underscore_repos = true\n\n[site]\ntitle = 42\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &config);
        let schema_errors = report.diagnostics_for(Stage::Schema).count();
        assert!(schema_errors >= 3, "{}", report.render_human());
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "config::wrong-type")
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "config::unknown-field")
        );
    }

    #[test]
    fn layout_reports_missing_and_invalid_names() {
        let mut config = org_files();
        config.remove("repos/_config.toml");
        config.insert("repos/bad name.toml".to_string(), "[repo]\n".to_string());
        config.insert("surprise.toml".to_string(), "[x]\n".to_string());
        let report = validate_config_files(ConfigKind::Org, &config);
        let codes = report
            .diagnostics_for(Stage::Layout)
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<BTreeSet<_>>();
        assert!(codes.contains("config::missing-file"));
        assert!(codes.contains("config::invalid-repo-name"));
        assert!(codes.contains("config::unexpected-file"));
    }

    #[test]
    fn rendered_report_groups_stages_and_json_roundtrips() {
        let mut config = org_files();
        config.insert(
            ORG_FILE.to_string(),
            "[org]\ndescription = \"Acme\"\n\n[[binding]]\nsubject = \"user:alice\"\naction = \"nope\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        let rendered = report.render_human();
        assert!(rendered.contains("Configuration validation failed (org)"));
        assert!(rendered.contains("Stage 1 · Layout"));
        assert!(rendered.contains("Stage 4 · Semantics"));
        assert!(rendered.contains("error[config::unknown-action]"));
        let json = report.render_json();
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(parsed["kind"], "org");
        assert!(
            !parsed["diagnostics"]
                .as_array()
                .expect("diagnostics")
                .is_empty()
        );
    }

    #[test]
    fn valid_config_from_repository_passes() {
        let mut config = org_files();
        config.insert(
            "repos/child.toml".to_string(),
            "[repo]\nconfig_from = \"widget\"\nstorage_key = \"repo-child\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        assert!(report.is_valid(), "{}", report.render_human());
    }

    #[test]
    fn config_from_unknown_self_cycle_and_conflicts_are_reported() {
        let mut config = org_files();
        config.insert(
            "repos/missing.toml".to_string(),
            "[repo]\nconfig_from = \"nowhere\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        let missing = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::unknown-config-from")
            .expect("unknown config_from diagnostic");
        assert_eq!(missing.stage, Stage::Semantic);
        assert!(missing.context.is_some());
        assert!(missing.message.contains("nowhere"));
        assert!(
            missing
                .help
                .as_deref()
                .is_some_and(|help| help.contains("repos/nowhere.toml"))
        );

        let mut self_ref = org_files();
        self_ref.insert(
            "repos/self.toml".to_string(),
            "[repo]\nconfig_from = \"self\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &self_ref);
        assert!(report.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "config::config-from-cycle"
                && diagnostic.message.contains("cannot use itself")
        }));

        let mut cycle = org_files();
        cycle.insert(
            "repos/one.toml".to_string(),
            "[repo]\nconfig_from = \"two\"\n".to_string(),
        );
        cycle.insert(
            "repos/two.toml".to_string(),
            "[repo]\nconfig_from = \"one\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &cycle);
        let cycles = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config::config-from-cycle")
            .collect::<Vec<_>>();
        assert_eq!(cycles.len(), 1);
        assert!(cycles[0].message.contains("one"));
        assert!(cycles[0].message.contains("two"));
        assert!(cycles[0].related.len() >= 2);

        let mut conflicts = org_files();
        conflicts.insert(
            "repos/child.toml".to_string(),
            r#"# ignored
[repo]
config_from = "widget"
storage_key = "repo-child"
description = "not allowed"
visibility = "public"
archived = true

[[binding]]
subject = "user:bob"
action = "contents:read"
"#
            .to_string(),
        );
        conflicts.insert(
            "rules/child.toml".to_string(),
            r#"
[[rule]]
name = "child-rule"
enforcement = "active"
default_branch = true
restrict_deletions = true
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &conflicts);
        let conflict_diagnostics = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config::config-from-conflict")
            .collect::<Vec<_>>();
        assert!(conflict_diagnostics.len() >= 4, "{}", report.render_human());
        assert!(
            conflict_diagnostics
                .iter()
                .all(|diagnostic| diagnostic.context.is_some())
        );
        let rules = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::config-from-rules")
            .expect("config_from rules diagnostic");
        assert!(rules.message.contains("rules/child.toml"));
        assert!(!rules.related.is_empty());
    }

    #[test]
    fn unknown_config_from_field_typo_suggests_config_from() {
        let mut config = org_files();
        config.insert(
            "repos/child.toml".to_string(),
            "[repo]\nconfig_form = \"widget\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        let unknown = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::unknown-field")
            .expect("unknown field diagnostic");
        assert!(
            unknown
                .help
                .as_deref()
                .is_some_and(|help| help.contains("config_from")),
            "help: {:?}",
            unknown.help
        );
    }

    fn org_files_with_rule(repo: &str, content: &str) -> BTreeMap<String, String> {
        let mut config = org_files();
        config.insert(format!("rules/{repo}.toml"), content.to_string());
        config
    }

    const FULL_RULE_FILE: &str = r#"
[[rule]]
name = "everything"
enforcement = "active"
default_branch = true
branch_patterns = ["release/*"]
tag_patterns = ["v*"]
exclude = ["refs/heads/release/next"]
block_force_push = true
restrict_creations = true
restrict_updates = true
restrict_deletions = true
branch_name_patterns = ["^trunk$", "^release/[0-9]+$"]

[rule.commit_metadata]
email = ["^.+@simonshine\\.dk$"]
message_subject = ["^(feat|fix): .+"]
"#;

    #[test]
    fn valid_rules_file_with_all_fields_and_commit_metadata_passes() {
        let config = org_files_with_rule("widget", FULL_RULE_FILE);
        let report = validate_config_files(ConfigKind::Org, &config);
        assert!(report.is_valid(), "{}", report.render_human());
        let parsed = crate::rules::parse_rule_file("rules/widget.toml", FULL_RULE_FILE)
            .expect("valid rule file");
        assert_eq!(parsed.rules.len(), 1);
        let rule = &parsed.rules[0];
        assert_eq!(rule.name, "everything");
        assert!(rule.is_active());
        assert!(rule.default_branch);
        assert_eq!(rule.branch_patterns, vec!["release/*"]);
        assert_eq!(rule.tag_patterns, vec!["v*"]);
        assert_eq!(rule.exclude, vec!["refs/heads/release/next"]);
        assert!(rule.block_force_push);
        assert!(rule.restrict_creations);
        assert!(rule.restrict_updates);
        assert!(rule.restrict_deletions);
        assert_eq!(
            rule.branch_name_patterns,
            vec!["^trunk$", "^release/[0-9]+$"]
        );
        let metadata = rule.commit_metadata.as_ref().expect("commit metadata");
        assert_eq!(metadata.email, vec!["^.+@simonshine\\.dk$"]);
        assert_eq!(metadata.message_subject, vec!["^(feat|fix): .+"]);
    }

    #[test]
    fn rules_layout_reports_invalid_paths_names_and_unknown_repositories() {
        let valid_rule = "[[rule]]\nname = \"x\"\ndefault_branch = true\nblock_force_push = true\n";
        let mut config = org_files();
        config.insert(
            "rules/nested/widget.toml".to_string(),
            valid_rule.to_string(),
        );
        config.insert("rules/bad name.toml".to_string(), valid_rule.to_string());
        config.insert("rules/missing.toml".to_string(), valid_rule.to_string());
        let report = validate_config_files(ConfigKind::Org, &config);
        let invalid_path = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::invalid-rule-path")
            .expect("invalid rule path");
        assert_eq!(invalid_path.stage, Stage::Layout);
        assert!(invalid_path.message.contains("rules/nested/widget.toml"));
        assert!(
            invalid_path
                .help
                .as_deref()
                .is_some_and(|help| help.contains("rules/<name>.toml"))
        );
        assert!(invalid_path.location.is_some());

        let invalid_name = report
            .diagnostics
            .iter()
            .find(|diagnostic| {
                diagnostic.code == "config::invalid-repo-name"
                    && diagnostic
                        .location
                        .as_ref()
                        .is_some_and(|location| location.file == "rules/bad name.toml")
            })
            .expect("invalid rule name");
        assert_eq!(invalid_name.stage, Stage::Layout);
        assert!(invalid_name.message.contains("bad name"));
        assert!(invalid_name.help.is_some());

        let unknown_repo = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::unknown-rule-repository")
            .expect("unknown rule repository");
        assert_eq!(unknown_repo.stage, Stage::Semantic);
        assert!(
            unknown_repo
                .message
                .contains("undefined repository `missing`")
        );
        assert!(
            unknown_repo
                .help
                .as_deref()
                .is_some_and(|help| help.contains("repos/missing.toml"))
        );
        assert_eq!(
            unknown_repo.location.as_ref().map(|location| location.line),
            Some(1)
        );
    }

    #[test]
    fn rules_schema_reports_unknown_fields_with_nearest_suggestions() {
        let config = org_files_with_rule(
            "widget",
            r#"
rules = []

[[rule]]
name = "typo"
enforcement = "active"
default_branch = true
block_force_push = true
default_branhc = true

[rule.commit_metadata]
emai = ["^.+@simonshine\\.dk$"]
"#,
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        let unknown = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config::unknown-field")
            .collect::<Vec<_>>();
        assert_eq!(unknown.len(), 3, "{}", report.render_human());
        for diagnostic in &unknown {
            assert_eq!(diagnostic.stage, Stage::Schema);
            assert!(diagnostic.location.is_some());
            assert!(diagnostic.context.is_some());
        }
        let top = unknown
            .iter()
            .find(|diagnostic| diagnostic.message.contains("`rules`"))
            .expect("top-level unknown field");
        assert!(
            top.help
                .as_deref()
                .is_some_and(|help| help.contains("`rule`"))
        );
        let rule = unknown
            .iter()
            .find(|diagnostic| diagnostic.message.contains("`default_branhc`"))
            .expect("rule unknown field");
        assert!(rule.message.contains("rule[0]"));
        assert!(
            rule.help
                .as_deref()
                .is_some_and(|help| help.contains("`default_branch`"))
        );
        let metadata = unknown
            .iter()
            .find(|diagnostic| diagnostic.message.contains("`emai`"))
            .expect("metadata unknown field");
        assert!(metadata.message.contains("rule[0].commit_metadata"));
        assert!(
            metadata
                .help
                .as_deref()
                .is_some_and(|help| help.contains("`email`"))
        );
    }

    #[test]
    fn rules_schema_reports_missing_name_rule_array_and_wrong_types() {
        let report = validate_config_files(
            ConfigKind::Org,
            &org_files_with_rule(
                "widget",
                "[[rule]]\nenforcement = \"active\"\ndefault_branch = true\nblock_force_push = true\n",
            ),
        );
        let missing_name = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::missing-field")
            .expect("missing rule name");
        assert_eq!(missing_name.stage, Stage::Schema);
        assert!(
            missing_name
                .message
                .contains("missing required field `name` in `rule[0]`")
        );
        assert!(missing_name.help.is_some());
        assert!(missing_name.location.is_some());

        let report = validate_config_files(
            ConfigKind::Org,
            &org_files_with_rule("widget", "# no rules here\n"),
        );
        let missing_rules = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::missing-field")
            .expect("missing rule array");
        assert_eq!(missing_rules.stage, Stage::Schema);
        assert!(missing_rules.message.contains("`rule`"));
        assert!(
            missing_rules
                .help
                .as_deref()
                .is_some_and(|help| help.contains("[[rule]]"))
        );
        assert_eq!(
            missing_rules
                .location
                .as_ref()
                .map(|location| location.file.as_str()),
            Some("rules/widget.toml")
        );

        let report = validate_config_files(
            ConfigKind::Org,
            &org_files_with_rule(
                "widget",
                r#"
[[rule]]
name = 42
enforcement = 1
default_branch = "yes"
branch_patterns = "main"
tag_patterns = [1]
block_force_push = "no"

[rule.commit_metadata]
email = "x"
"#,
            ),
        );
        let wrong_type = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config::wrong-type")
            .collect::<Vec<_>>();
        assert!(wrong_type.len() >= 7, "{}", report.render_human());
        for diagnostic in &wrong_type {
            assert_eq!(diagnostic.stage, Stage::Schema);
            assert!(diagnostic.help.is_some());
            assert!(diagnostic.location.is_some());
            assert!(diagnostic.context.is_some());
        }
        for expected in [
            "`rule[0].name` must be a string",
            "`rule[0].enforcement` must be a string",
            "`rule[0].default_branch` must be a boolean",
            "`rule[0].branch_patterns` must be an array of strings",
            "`rule[0].tag_patterns[0]` must be a string",
            "`rule[0].block_force_push` must be a boolean",
            "`rule[0].commit_metadata.email` must be an array of strings",
        ] {
            assert!(
                wrong_type
                    .iter()
                    .any(|diagnostic| diagnostic.message.contains(expected)),
                "missing wrong-type diagnostic containing `{expected}` in:\n{}",
                report.render_human()
            );
        }
    }

    #[test]
    fn rules_semantics_report_enforcement_targets_and_restrictions() {
        let report = validate_config_files(
            ConfigKind::Org,
            &org_files_with_rule(
                "widget",
                r#"
[[rule]]
name = "bad-enforcement"
enforcement = "actve"
default_branch = true
block_force_push = true

[[rule]]
name = "no-target"
enforcement = "active"
restrict_deletions = true

[[rule]]
name = "no-restrictions"
enforcement = "active"
default_branch = true

[[rule]]
name = "   "
enforcement = "active"
default_branch = true
block_force_push = true
"#,
            ),
        );
        let enforcement = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::invalid-enforcement")
            .expect("invalid enforcement");
        assert_eq!(enforcement.stage, Stage::Semantic);
        assert!(enforcement.message.contains("`actve`"));
        let help = enforcement.help.as_deref().expect("enforcement help");
        assert!(help.contains("`active`"), "help: {help}");
        assert!(help.contains("`disabled`"), "help: {help}");
        assert!(help.contains("did you mean `active`?"), "help: {help}");
        assert!(enforcement.context.is_some());

        let no_target = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::missing-rule-target")
            .expect("missing target");
        assert_eq!(no_target.stage, Stage::Semantic);
        assert!(no_target.message.contains("no-target"));
        assert!(no_target.message.contains("branch_patterns"));
        assert!(
            no_target
                .help
                .as_deref()
                .is_some_and(|help| help.contains("default_branch = true"))
        );
        assert!(no_target.context.is_some());

        let no_restriction = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::missing-rule-restriction")
            .expect("missing restriction");
        assert_eq!(no_restriction.stage, Stage::Semantic);
        assert!(no_restriction.message.contains("defines no restrictions"));
        assert!(
            no_restriction
                .help
                .as_deref()
                .is_some_and(|help| help.contains("block_force_push"))
        );

        let empty_name = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::invalid-rule-name")
            .expect("invalid rule name");
        assert_eq!(empty_name.stage, Stage::Semantic);
        assert!(empty_name.message.contains("must not be empty"));
        assert!(empty_name.help.is_some());
    }

    #[test]
    fn rules_semantics_report_invalid_patterns_and_empty_arrays() {
        let report = validate_config_files(
            ConfigKind::Org,
            &org_files_with_rule(
                "widget",
                r#"
[[rule]]
name = "patterns"
default_branch = true
block_force_push = true
branch_patterns = ["refs/heads/main", ""]
tag_patterns = ["refs/tags/v1"]
exclude = ["main", ""]

[[rule]]
name = "empty-arrays"
default_branch = true
block_force_push = true
branch_patterns = []
tag_patterns = []
exclude = []
branch_name_patterns = []

[rule.commit_metadata]
email = []
"#,
            ),
        );
        let branch_patterns = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config::invalid-branch-pattern")
            .collect::<Vec<_>>();
        assert_eq!(branch_patterns.len(), 2);
        assert!(branch_patterns.iter().any(|diagnostic| {
            diagnostic
                .message
                .contains("without the `refs/heads/` prefix")
        }));
        assert!(
            branch_patterns
                .iter()
                .any(|diagnostic| diagnostic.message.contains("must not be empty"))
        );
        for diagnostic in &branch_patterns {
            assert!(diagnostic.help.is_some());
            assert!(diagnostic.context.is_some());
        }

        let tag_patterns = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::invalid-tag-pattern")
            .expect("invalid tag pattern");
        assert!(tag_patterns.message.contains("refs/tags/"));
        assert_eq!(tag_patterns.stage, Stage::Semantic);

        let exclude = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config::invalid-exclude-pattern")
            .collect::<Vec<_>>();
        assert_eq!(exclude.len(), 2);
        for diagnostic in &exclude {
            assert!(diagnostic.message.contains("exclude pattern"));
            assert!(diagnostic.help.is_some());
        }

        let empty_arrays = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config::empty-array")
            .collect::<Vec<_>>();
        assert_eq!(empty_arrays.len(), 5, "{}", report.render_human());
        for expected in [
            "`branch_patterns`",
            "`tag_patterns`",
            "`exclude`",
            "`branch_name_patterns`",
            "`commit_metadata.email`",
        ] {
            let diagnostic = empty_arrays
                .iter()
                .find(|diagnostic| diagnostic.message.contains(expected))
                .unwrap_or_else(|| panic!("missing empty-array diagnostic for {expected}"));
            assert_eq!(diagnostic.stage, Stage::Semantic);
            assert!(diagnostic.message.contains("must not be an empty array"));
            assert!(diagnostic.help.is_some());
            assert!(diagnostic.context.is_some());
        }
    }

    #[test]
    fn rules_semantics_report_invalid_regexes_for_all_metadata_fields() {
        let config = org_files_with_rule(
            "widget",
            r#"
[[rule]]
name = "regexes"
enforcement = "active"
default_branch = true
restrict_creations = true
branch_name_patterns = ["^trunk$", "(["]

[rule.commit_metadata]
email = ["(["]
message_subject = ["(["]
"#,
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        let invalid = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config::invalid-regex")
            .collect::<Vec<_>>();
        assert_eq!(invalid.len(), 3, "{}", report.render_human());
        let mut lines = BTreeSet::new();
        for diagnostic in &invalid {
            assert_eq!(diagnostic.stage, Stage::Semantic);
            assert!(diagnostic.message.contains("has invalid regex `([`"));
            assert!(
                diagnostic
                    .help
                    .as_deref()
                    .is_some_and(|help| help.contains("Rust regex")),
                "help: {:?}",
                diagnostic.help
            );
            let location = diagnostic.location.as_ref().expect("regex location");
            assert_eq!(location.file, "rules/widget.toml");
            assert!(location.line > 1);
            assert!(diagnostic.context.is_some());
            lines.insert(location.line);
        }
        assert_eq!(lines.len(), 3);
        for label in [
            "branch_name_patterns",
            "commit_metadata.email",
            "commit_metadata.message_subject",
        ] {
            assert!(
                invalid
                    .iter()
                    .any(|diagnostic| diagnostic.message.contains(label)),
                "missing invalid-regex diagnostic for {label} in:\n{}",
                report.render_human()
            );
        }

        let empty_regex = validate_config_files(
            ConfigKind::Org,
            &org_files_with_rule(
                "widget",
                r#"
[[rule]]
name = "empty-regex"
default_branch = true
block_force_push = true
branch_name_patterns = [""]
"#,
            ),
        );
        let diagnostic = empty_regex
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::invalid-regex")
            .expect("empty regex diagnostic");
        assert!(diagnostic.message.contains("empty regex"));
        assert!(diagnostic.help.is_some());
    }

    #[test]
    fn tag_only_rule_rejects_branch_only_fields() {
        let report = validate_config_files(
            ConfigKind::Org,
            &org_files_with_rule(
                "widget",
                r#"
[[rule]]
name = "tag-only"
enforcement = "active"
tag_patterns = ["v*"]
restrict_deletions = true
branch_name_patterns = ["^trunk$"]

[rule.commit_metadata]
email = ["^.+@simonshine\\.dk$"]
"#,
            ),
        );
        let branch_only = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code == "config::branch-only-field")
            .collect::<Vec<_>>();
        assert_eq!(branch_only.len(), 2, "{}", report.render_human());
        assert!(
            branch_only
                .iter()
                .any(|diagnostic| diagnostic.message.contains("branch_name_patterns"))
        );
        assert!(
            branch_only
                .iter()
                .any(|diagnostic| diagnostic.message.contains("commit_metadata"))
        );
        for diagnostic in &branch_only {
            assert_eq!(diagnostic.stage, Stage::Semantic);
            assert!(diagnostic.message.contains("requires a branch target"));
            assert!(
                diagnostic
                    .help
                    .as_deref()
                    .is_some_and(|help| help.contains("default_branch = true"))
            );
            assert!(diagnostic.context.is_some());
        }
    }

    #[test]
    fn rules_semantics_report_default_branch_mismatch_against_effective_branch() {
        let mut config = org_files_with_rule(
            "widget",
            r#"
[[rule]]
name = "default-only-trunk"
enforcement = "active"
default_branch = true
branch_name_patterns = ["^trunk$"]
block_force_push = true
"#,
        );
        // Removing the repository override makes `widget` inherit `main` from
        // `defaults.toml`, so the rule's `^trunk$` allowlist no longer matches.
        config.insert(
            "repos/widget.toml".to_string(),
            "[repo]\nstorage_key = \"repo-widget\"\nextends = \"base\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &config);
        let mismatch = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::rule-default-branch-mismatch")
            .expect("default branch mismatch");
        assert_eq!(mismatch.stage, Stage::Semantic);
        assert_eq!(
            mismatch.message,
            "rule `default-only-trunk` default branch `main` does not match branch_name_patterns"
        );
        assert!(
            mismatch
                .help
                .as_deref()
                .is_some_and(|help| help.contains("branch_name_patterns"))
        );
        let location = mismatch.location.as_ref().expect("mismatch location");
        assert_eq!(location.file, "rules/widget.toml");
        assert!(location.line > 1);
        assert!(mismatch.context.is_some());
    }

    #[test]
    fn duplicate_rule_names_report_related_first_location() {
        let report = validate_config_files(
            ConfigKind::Org,
            &org_files_with_rule(
                "widget",
                r#"
[[rule]]
name = "duplicate"
enforcement = "active"
default_branch = true
block_force_push = true

[[rule]]
name = " duplicate "
enforcement = "active"
default_branch = true
block_force_push = true
"#,
            ),
        );
        let duplicate = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::duplicate-rule-name")
            .expect("duplicate rule name");
        assert_eq!(duplicate.stage, Stage::Semantic);
        assert_eq!(duplicate.message, "duplicate rule name `duplicate`");
        assert!(duplicate.help.is_some());
        let location = duplicate.location.as_ref().expect("duplicate location");
        assert_eq!(location.file, "rules/widget.toml");
        assert_eq!(duplicate.related.len(), 1);
        let first = &duplicate.related[0];
        assert!(first.message.contains("first declared here"));
        assert_eq!(first.location.file, "rules/widget.toml");
        assert!(first.location.line < location.line);
    }

    #[test]
    fn multiple_rule_errors_in_one_file_are_reported_and_rendered() {
        let report = validate_config_files(
            ConfigKind::Org,
            &org_files_with_rule(
                "widget",
                r#"
[[rule]]
name = "bundled"
enforcement = "sometimes"
default_branch = true
branch_name_patterns = ["^trunk$", "(["]

[[rule]]
name = "empty"
"#,
            ),
        );
        assert!(!report.is_valid());
        let codes = report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>();
        assert!(codes.contains(&"config::invalid-enforcement"));
        assert!(codes.contains(&"config::invalid-regex"));
        assert!(codes.contains(&"config::missing-rule-target"));
        assert!(codes.contains(&"config::missing-rule-restriction"));
        assert!(report.error_count() >= 4, "{}", report.render_human());
        let rendered = report.render_human();
        assert!(rendered.contains("error[config::invalid-enforcement]"));
        assert!(rendered.contains("error[config::invalid-regex]"));
        assert!(rendered.contains("--> rules/widget.toml:"));
        let json: serde_json::Value =
            serde_json::from_str(&report.render_json()).expect("valid report json");
        assert!(
            json["diagnostics"]
                .as_array()
                .is_some_and(|diagnostics| diagnostics.len() >= 4)
        );
    }

    #[test]
    fn rule_validation_agrees_with_parse_rule_file_authority() {
        let cases = [
            FULL_RULE_FILE,
            "[[rule]]\nname = \"ok\"\ndefault_branch = true\nblock_force_push = true\n",
            "[[rule]]\nname = \"tag-ok\"\ntag_patterns = [\"v*\"]\nrestrict_deletions = true\n",
            "[[rule]]\nname = \"bad-enforcement\"\nenforcement = \"sometimes\"\ndefault_branch = true\nblock_force_push = true\n",
            "[[rule]]\nname = \"no-target\"\nrestrict_deletions = true\n",
            "[[rule]]\nname = \"no-restriction\"\ndefault_branch = true\n",
            "[[rule]]\nname = \"   \"\ndefault_branch = true\nblock_force_push = true\n",
            "[[rule]]\nname = \"bad-regex\"\ndefault_branch = true\nblock_force_push = true\nbranch_name_patterns = [\"([\"]\n",
            "[[rule]]\nname = \"bad-meta-regex\"\ndefault_branch = true\nblock_force_push = true\n[rule.commit_metadata]\nemail = [\"([\"]\n",
            "[[rule]]\nname = \"empty-meta\"\ndefault_branch = true\nblock_force_push = true\n[rule.commit_metadata]\n",
            "[[rule]]\nname = \"empty-array\"\ndefault_branch = true\nblock_force_push = true\nbranch_patterns = []\n",
            "[[rule]]\nname = \"empty-meta-array\"\ndefault_branch = true\nblock_force_push = true\n[rule.commit_metadata]\nemail = []\n",
            "[[rule]]\nname = \"tag-branch-name\"\ntag_patterns = [\"v*\"]\nrestrict_deletions = true\nbranch_name_patterns = [\"^main$\"]\n",
            "[[rule]]\nname = \"tag-metadata\"\ntag_patterns = [\"v*\"]\nrestrict_deletions = true\n[rule.commit_metadata]\nemail = [\"^.+$\"]\n",
            "[[rule]]\nname = \"dup\"\ndefault_branch = true\nblock_force_push = true\n[[rule]]\nname = \"dup\"\ndefault_branch = true\nblock_force_push = true\n",
            "[[rule]]\nname = \"prefixed\"\ndefault_branch = true\nblock_force_push = true\nbranch_patterns = [\"refs/heads/main\"]\n",
            "[[rule]]\nname = \"bad-exclude\"\ndefault_branch = true\nblock_force_push = true\nexclude = [\"main\"]\n",
            "[[rule]]\nname = \"unknown\"\ndefault_branch = true\nblock_force_push = true\nbogus = true\n",
            "[[rule]]\ndefault_branch = true\nblock_force_push = true\n",
            "[[rule]]\nname = \"wrong-type\"\ndefault_branch = \"yes\"\nblock_force_push = true\n",
            "",
            "rule = []\n",
        ];
        for source in cases {
            let report =
                validate_config_files(ConfigKind::Org, &org_files_with_rule("widget", source));
            let parsed_ok = crate::rules::parse_rule_file("rules/widget.toml", source).is_ok();
            assert_eq!(
                report.is_valid(),
                parsed_ok,
                "validation drifted for source:\n{source}\nreport:\n{}",
                report.render_human()
            );
        }
    }

    #[test]
    fn runner_scheduling_schema_accepts_fields_and_reports_wrong_types() {
        let valid_runner = r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true

[[runner]]
name = "nixos-pool"
labels = ["nixos"]
image = "image:latest"

[runner.node_selector]
"kubernetes.io/os" = "linux"

[runner.pod_labels]
pool = "nixos"

[runner.pod_annotations]
example = "yes"

[[runner.tolerations]]
key = "dedicated"
operator = "Equal"
value = "nixos"
effect = "NoSchedule"
toleration_seconds = 60

[runner.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution]
foo = "bar"
"#;
        let mut files = root_files();
        files.insert(ROOT_CONFIG_FILE.to_string(), valid_runner.to_string());
        let report = validate_config_files(ConfigKind::Root, &files);
        assert!(report.is_valid(), "{}", report.render_human());

        let cases = [
            (
                "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\nnode_selector = \"bad\"\n",
                "`runner[0].node_selector` must be a table of strings",
            ),
            (
                "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n[runner.pod_labels]\npool = 1\n",
                "`runner[0].pod_labels.pool` must be a string",
            ),
            (
                "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\naffinity = \"bad\"\n",
                "`runner[0].affinity` must be a table",
            ),
            (
                "[[runner]]\nname = \"linux\"\nlabels = [\"linux\"]\nimage = \"img\"\n[[runner.tolerations]]\ntoleration_seconds = \"soon\"\n",
                "`runner[0].tolerations[0].toleration_seconds` must be an integer",
            ),
        ];
        for (runner, expected) in cases {
            let mut files = root_files();
            files.insert(
                ROOT_CONFIG_FILE.to_string(),
                format!(
                    "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n\n{runner}"
                ),
            );
            let report = validate_config_files(ConfigKind::Root, &files);
            assert!(
                report.diagnostics.iter().any(|diagnostic| {
                    diagnostic.code == "config::wrong-type" && diagnostic.message.contains(expected)
                }),
                "missing `{expected}` for:\n{runner}\n{}",
                report.render_human()
            );
        }
    }

    #[test]
    fn immutable_releases_valid_values_pass_and_wrong_types_fail() {
        let mut org = org_files();
        org.insert(
            DEFAULTS_FILE.to_string(),
            "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\nimmutable_releases = true\n".to_string(),
        );
        org.insert(
            "repos/widget.toml".to_string(),
            "[repo]\nstorage_key = \"repo-widget\"\nextends = \"base\"\ndefault_branch = \"trunk\"\nimmutable_releases = false\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &org);
        assert!(report.is_valid(), "{}", report.render_human());

        let mut root = root_files();
        root.insert(
            ROOT_REPO_DEFAULTS_FILE.to_string(),
            "[repo]\nvisibility = \"internal\"\ndefault_branch = \"main\"\nimmutable_releases = true\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &root);
        assert!(report.is_valid(), "{}", report.render_human());

        let cases = [
            (
                ConfigKind::Root,
                {
                    let mut files = root_files();
                    files.insert(
                        ROOT_REPO_DEFAULTS_FILE.to_string(),
                        "[repo]\nimmutable_releases = \"yes\"\n".to_string(),
                    );
                    files
                },
                ROOT_REPO_DEFAULTS_FILE,
            ),
            (
                ConfigKind::Org,
                {
                    let mut files = org_files();
                    files.insert(
                        DEFAULTS_FILE.to_string(),
                        "[repo]\nimmutable_releases = 1\n".to_string(),
                    );
                    files
                },
                DEFAULTS_FILE,
            ),
            (
                ConfigKind::Org,
                {
                    let mut files = org_files();
                    files.insert(
                        "repos/widget.toml".to_string(),
                        "[repo]\nstorage_key = \"repo-widget\"\nimmutable_releases = [true]\n"
                            .to_string(),
                    );
                    files
                },
                "repos/widget.toml",
            ),
        ];
        for (kind, files, path) in cases {
            let report = validate_config_files(kind, &files);
            let diagnostic = report
                .diagnostics
                .iter()
                .find(|diagnostic| {
                    diagnostic.code == "config::wrong-type"
                        && diagnostic.message.contains("immutable_releases")
                })
                .unwrap_or_else(|| {
                    panic!(
                        "missing immutable_releases type error for {path}:\n{}",
                        report.render_human()
                    )
                });
            assert_eq!(diagnostic.stage, Stage::Schema);
            assert!(
                diagnostic
                    .message
                    .contains("`repo.immutable_releases` must be a boolean")
            );
            assert!(diagnostic.help.is_some());
            assert_eq!(
                diagnostic
                    .location
                    .as_ref()
                    .map(|location| location.file.as_str()),
                Some(path)
            );
            assert!(diagnostic.context.is_some());
        }
    }

    #[test]
    fn action_policy_valid_root_org_and_repo_configs_pass() {
        let mut root = root_files();
        root.insert(
            ROOT_CONFIG_FILE.to_string(),
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true

[site]
title = "grit"

[actions]
mode = "allowlist"
allow = ["acme/*", "actions/checkout"]
fast_forward = "advisory"

[[actions.fast_forward_override]]
action = "acme/actions/deploy"
policy = "strict"
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &root);
        assert!(report.is_valid(), "{}", report.render_human());

        let mut org = org_files();
        org.insert(
            DEFAULTS_FILE.to_string(),
            r#"[repo]
visibility = "internal"
default_branch = "main"

[repo.actions]
mode = "all"
fast_forward = "advisory"
"#
            .to_string(),
        );
        org.insert(
            "repos/widget.toml".to_string(),
            r#"[repo]
storage_key = "repo-widget"
extends = "base"

[repo.actions]
mode = "allowlist"
allow = ["acme/*", "grit/release"]

[[repo.actions.fast_forward_override]]
action = "acme/actions/deploy"
policy = "strict"
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &org);
        assert!(report.is_valid(), "{}", report.render_human());
    }

    #[test]
    fn action_policy_reports_invalid_modes_entries_types_and_conflicts() {
        let mut root = root_files();
        root.insert(
            ROOT_CONFIG_FILE.to_string(),
            r#"[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true

[actions]
mode = "allowlist"
allow = ["acme/*", "acme/*", "acme//deploy", "acme/actions@v4"]
fast_forward = "advisory"

[[actions.fast_forward_override]]
action = "acme/actions/deploy"
policy = "strict"

[[actions.fast_forward_override]]
action = "acme/actions/deploy"
policy = "advisory"
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &root);
        assert!(!report.is_valid(), "{}", report.render_human());
        let codes = report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>();
        for expected in [
            "config::invalid-action-allow-entry",
            "config::duplicate-action-allow-entry",
            "config::duplicate-action-fast-forward-override",
        ] {
            assert!(
                codes.contains(&expected),
                "missing {expected}: {}",
                report.render_human()
            );
        }

        let mut root_bad_mode = root_files();
        root_bad_mode.insert(
            ROOT_CONFIG_FILE.to_string(),
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n\n[actions]\nmode = \"sometimes\"\nfast_forward = \"floating\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &root_bad_mode);
        let codes = report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>();
        assert!(
            codes.contains(&"config::invalid-action-policy-mode"),
            "{}",
            report.render_human()
        );
        assert!(
            codes.contains(&"config::invalid-fast-forward-policy"),
            "{}",
            report.render_human()
        );

        let mut root_bad_override_policy = root_files();
        root_bad_override_policy.insert(
            ROOT_CONFIG_FILE.to_string(),
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n\n[actions]\nmode = \"all\"\n\n[[actions.fast_forward_override]]\naction = \"actions/checkout\"\npolicy = \"sometimes\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &root_bad_override_policy);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "config::invalid-fast-forward-policy"),
            "{}",
            report.render_human()
        );

        let mut root_empty = root_files();
        root_empty.insert(
            ROOT_CONFIG_FILE.to_string(),
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n\n[actions]\nmode = \"allowlist\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &root_empty);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "config::empty-action-allowlist"),
            "{}",
            report.render_human()
        );

        let mut root_types = root_files();
        root_types.insert(
            ROOT_CONFIG_FILE.to_string(),
            "[gitops]\nallow_mutations = true\n\n[display]\nhide_underscore_repos = true\n\n[actions]\nallow = \"acme/*\"\n".to_string(),
        );
        let report = validate_config_files(ConfigKind::Root, &root_types);
        assert!(report.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "config::wrong-type"
                && diagnostic.message.contains("`actions.allow`")
        }));

        let mut org = org_files();
        org.insert(
            "repos/child.toml".to_string(),
            r#"[repo]
config_from = "widget"
storage_key = "repo-child"

[repo.actions]
mode = "all"
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &org);
        let conflict = report
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "config::config-from-conflict")
            .unwrap_or_else(|| panic!("{}", report.render_human()));
        assert!(conflict.message.contains("actions"), "{}", conflict.message);

        let mut bad_override = org_files();
        bad_override.insert(
            DEFAULTS_FILE.to_string(),
            r#"[repo]
visibility = "internal"
default_branch = "main"

[repo.actions]
mode = "allowlist"
allow = ["acme/*"]

[[repo.actions.fast_forward_override]]
action = "acme/actions@v4"
policy = "strict"
"#
            .to_string(),
        );
        let report = validate_config_files(ConfigKind::Org, &bad_override);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "config::invalid-action-fast-forward-override"),
            "{}",
            report.render_human()
        );
    }
}
