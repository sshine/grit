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
    BindingSpec, CONFIG_REPO, DEFAULTS_FILE, MAX_REPO_DESCRIPTION_CHARS, ORG_FILE, OrgFile,
    OrgsFile, ROOT_CONFIG_FILE, ROOT_ORG, ROOT_ORG_TEMPLATE_FILE, ROOT_ORGS_FILE,
    ROOT_REPO_DEFAULTS_FILE, RepoDefaultsFile, RepoFile, normalize_branch, repo_file_path,
    validate_org_name, validate_repo_description, validate_repo_name,
};
use crate::model::{Action, SubjectRef, VisibilityPreset};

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
                    diagnostic.location = Some(Location::file_only(path));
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
            diagnostic.location = Some(Location::file_only(path));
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
        let rule_file = match crate::rules::parse_rule_file(path, source) {
            Ok(rule_file) => rule_file,
            Err(error) => {
                let mut diagnostic =
                    Diagnostic::error(Stage::Semantic, "config::invalid-rule", error);
                diagnostic.location = Some(Location::file_start(path));
                diagnostic.help = Some(
                    "rules require a name, a target, at least one restriction, valid regexes and unique names"
                        .to_string(),
                );
                diagnostics.push(diagnostic);
                continue;
            }
        };
        let branch = repo_files
            .contains_key(name)
            .then(|| effective_default_branch(name, &repo_files, defaults_file.as_ref()))
            .flatten();
        if let Some(branch) = branch {
            for rule in &rule_file.rules {
                if let Err(error) = rule.validate_for_repo(name, &branch) {
                    let mut diagnostic =
                        Diagnostic::error(Stage::Semantic, "config::invalid-rule", error);
                    diagnostic.location = Some(Location::file_start(path));
                    diagnostic.help = Some(
                        "update the rule's branch_name_patterns or the repository's default branch"
                            .to_string(),
                    );
                    diagnostics.push(diagnostic);
                }
            }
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
        &["schema_version", "gitops", "display", "site"],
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
            &["hide_underscore_repos", "hide_unauthorized_pages"],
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
    }
    if let Some(site) = table_field(&mut check, table, "site", false, "root", true) {
        check.unknown_fields(site, &["title", "subtitle", "description"], Some("site"));
        let _ = string_field(&mut check, site, "title", false, "site", None);
        let _ = string_field(&mut check, site, "subtitle", false, "site", None);
        let _ = string_field(&mut check, site, "description", false, "site", None);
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
            ],
            Some("repo"),
        );
        let _ = string_field(&mut check, repo, "visibility", false, "repo", None);
        let _ = string_field(&mut check, repo, "default_branch", false, "repo", None);
        let _ = bool_field(&mut check, repo, "archived", false, "repo", None);
        let _ = bool_field(&mut check, repo, "immutable_releases", false, "repo", None);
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
                "visibility",
                "default_branch",
                "archived",
                "immutable_releases",
            ],
            Some("repo"),
        );
        let _ = string_field(&mut check, repo, "description", false, "repo", None);
        let _ = string_field(&mut check, repo, "storage_key", false, "repo", None);
        let _ = string_field(&mut check, repo, "extends", false, "repo", None);
        let _ = string_field(&mut check, repo, "visibility", false, "repo", None);
        let _ = string_field(&mut check, repo, "default_branch", false, "repo", None);
        let _ = bool_field(&mut check, repo, "archived", false, "repo", None);
        let _ = bool_field(&mut check, repo, "immutable_releases", false, "repo", None);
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
    check.unknown_fields(table, &["rule"], None);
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
        check.unknown_fields(
            rule_table,
            &[
                "name",
                "enforcement",
                "default_branch",
                "branch_patterns",
                "tag_patterns",
                "exclude",
                "block_force_push",
                "restrict_creations",
                "restrict_updates",
                "restrict_deletions",
                "branch_name_patterns",
                "commit_metadata",
            ],
            Some(&parent),
        );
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
        for field in [
            "default_branch",
            "block_force_push",
            "restrict_creations",
            "restrict_updates",
            "restrict_deletions",
        ] {
            let _ = bool_field(&mut check, rule_table, field, false, &parent, None);
        }
        for field in [
            "branch_patterns",
            "tag_patterns",
            "exclude",
            "branch_name_patterns",
        ] {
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
            check.unknown_fields(
                metadata,
                &[
                    "author_email",
                    "committer_email",
                    "author_name",
                    "committer_name",
                    "message_subject",
                    "message_body",
                ],
                Some(&metadata_parent),
            );
            for field in [
                "author_email",
                "committer_email",
                "author_name",
                "committer_name",
                "message_subject",
                "message_body",
            ] {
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
struct FileMeta {
    fields: BTreeMap<String, Range<usize>>,
    bindings: Vec<BindingMeta>,
    orgs_items: Vec<Range<usize>>,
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
                }
            }
            _ => {
                meta.fields.insert(full, range);
            }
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
    if let Some(base) = repo.repo.extends.as_deref() {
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
    validate_bindings(check, &repo.bindings, &meta.bindings);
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

fn detect_inheritance_cycles(
    repos: &BTreeMap<String, RepoFile>,
    files: &BTreeMap<String, String>,
    metas: &BTreeMap<String, FileMeta>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut reported = BTreeSet::new();
    for start in repos.keys() {
        let mut chain = Vec::new();
        let mut current = start.clone();
        loop {
            if let Some(position) = chain.iter().position(|name| name == &current) {
                let cycle = chain[position..].to_vec();
                let mut canonical = cycle.clone();
                canonical.sort();
                if reported.insert(canonical) {
                    let mut shown = cycle.clone();
                    shown.push(current.clone());
                    let path = repo_file_path(&current);
                    let source = files.get(&path).map(String::as_str).unwrap_or("");
                    let range = metas
                        .get(&path)
                        .and_then(|meta| meta.fields.get("repo.extends").cloned());
                    let mut diagnostic = diagnostic_at(
                        Stage::Semantic,
                        "config::template-cycle",
                        format!(
                            "repository config inheritance cycle: {}",
                            shown.join(" -> ")
                        ),
                        &path,
                        source,
                        range,
                    );
                    diagnostic.help = Some(
                        "remove one `extends` edge so repository inheritance is acyclic"
                            .to_string(),
                    );
                    for node in &cycle {
                        let node_path = repo_file_path(node);
                        let node_source = files.get(&node_path).map(String::as_str).unwrap_or("");
                        if let Some(base) =
                            repos.get(node).and_then(|repo| repo.repo.extends.as_ref())
                            && cycle.contains(base)
                        {
                            let node_range = metas
                                .get(&node_path)
                                .and_then(|meta| meta.fields.get("repo.extends").cloned());
                            diagnostic.related.push(RelatedLocation {
                                location: location_at(&node_path, node_source, node_range),
                                message: format!("`{node}` extends `{base}`"),
                            });
                        }
                    }
                    diagnostics.push(diagnostic);
                }
                break;
            }
            chain.push(current.clone());
            let Some(repo) = repos.get(&current) else {
                break;
            };
            let Some(base) = repo.repo.extends.as_ref() else {
                break;
            };
            if base == &current {
                break;
            }
            current = base.clone();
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
}
