//! Repository rules: named restrictions applied to matching refs.
//!
//! Rules live in an organisation's `_config` repository under
//! `rules/<repo>.toml`. The `_config` tree is the source of truth; SQLite
//! keeps a JSON projection on each repository so hook checks stay cheap.

use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::enroute::CommitView;
use crate::policy::ref_matches;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleEnforcement {
    Active,
    #[default]
    Disabled,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CommitMetadataRule {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub author_email: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub committer_email: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub author_name: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub committer_name: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub message_subject: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub message_body: Vec<String>,
}

impl CommitMetadataRule {
    pub fn is_empty(&self) -> bool {
        self.author_email.is_empty()
            && self.committer_email.is_empty()
            && self.author_name.is_empty()
            && self.committer_name.is_empty()
            && self.message_subject.is_empty()
            && self.message_body.is_empty()
    }

    pub fn validate(&self, context: &str) -> Result<(), String> {
        if self.is_empty() {
            return Err(format!(
                "{context}: commit_metadata must configure at least one pattern"
            ));
        }
        for (field, patterns) in self.pattern_fields() {
            if !patterns.is_empty() {
                validate_regex_list(field, patterns, context)?;
            }
        }
        Ok(())
    }

    fn pattern_fields(&self) -> [(&'static str, &[String]); 6] {
        [
            ("author_email", &self.author_email),
            ("committer_email", &self.committer_email),
            ("author_name", &self.author_name),
            ("committer_name", &self.committer_name),
            ("message_subject", &self.message_subject),
            ("message_body", &self.message_body),
        ]
    }

    pub fn check(&self, commit: &CommitView) -> Result<(), String> {
        let checks: [(&str, &[String], &str); 6] = [
            ("author email", &self.author_email, &commit.author.email),
            (
                "committer email",
                &self.committer_email,
                &commit.committer.email,
            ),
            ("author name", &self.author_name, &commit.author.name),
            (
                "committer name",
                &self.committer_name,
                &commit.committer.name,
            ),
            (
                "commit message subject",
                &self.message_subject,
                &commit.summary,
            ),
            ("commit message body", &self.message_body, &commit.body),
        ];
        for (label, patterns, value) in checks {
            if patterns.is_empty() {
                continue;
            }
            if !any_full_match(patterns, value) {
                return Err(format!(
                    "commit `{}` has {label} `{value}` which matches none of: {}",
                    short_id(&commit.id),
                    patterns
                        .iter()
                        .map(|pattern| format!("`{pattern}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub name: String,
    #[serde(default)]
    pub enforcement: RuleEnforcement,
    #[serde(default)]
    pub default_branch: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branch_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tag_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub block_force_push: bool,
    #[serde(default)]
    pub restrict_creations: bool,
    #[serde(default)]
    pub restrict_updates: bool,
    #[serde(default)]
    pub restrict_deletions: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branch_name_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_metadata: Option<CommitMetadataRule>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    #[serde(default, rename = "rule", skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleSpec>,
}

impl RuleSpec {
    pub fn is_active(&self) -> bool {
        self.enforcement == RuleEnforcement::Active
    }

    pub fn has_branch_target(&self) -> bool {
        self.default_branch || !self.branch_patterns.is_empty()
    }

    pub fn has_tag_target(&self) -> bool {
        !self.tag_patterns.is_empty()
    }

    pub fn has_restriction(&self) -> bool {
        self.block_force_push
            || self.restrict_creations
            || self.restrict_updates
            || self.restrict_deletions
            || !self.branch_name_patterns.is_empty()
            || self.commit_metadata.is_some()
    }

    pub fn validate(&self, context: &str) -> Result<(), String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(format!("{context}: rule name must not be empty"));
        }
        if name.chars().count() > 100 {
            return Err(format!(
                "{context}: rule name `{name}` must be at most 100 characters"
            ));
        }
        if !self.has_branch_target() && !self.has_tag_target() {
            return Err(format!(
                "{context}: rule `{name}` must target default_branch, branch_patterns, or tag_patterns"
            ));
        }
        if !self.has_restriction() {
            return Err(format!("{context}: rule `{name}` defines no restrictions"));
        }
        for pattern in &self.branch_patterns {
            validate_short_pattern("branch pattern", pattern, "refs/heads/", context)?;
        }
        for pattern in &self.tag_patterns {
            validate_short_pattern("tag pattern", pattern, "refs/tags/", context)?;
        }
        for pattern in &self.exclude {
            if pattern.trim().is_empty() || !pattern.starts_with("refs/") {
                return Err(format!(
                    "{context}: rule `{name}` exclude pattern `{pattern}` must be a full ref pattern starting with `refs/`"
                ));
            }
        }
        if !self.branch_name_patterns.is_empty() {
            if !self.has_branch_target() {
                return Err(format!(
                    "{context}: rule `{name}` branch_name_patterns requires a branch target"
                ));
            }
            validate_regex_list("branch_name_patterns", &self.branch_name_patterns, context)?;
        }
        if let Some(metadata) = &self.commit_metadata {
            if !self.has_branch_target() {
                return Err(format!(
                    "{context}: rule `{name}` commit_metadata requires a branch target"
                ));
            }
            metadata.validate(context)?;
        }
        Ok(())
    }

    pub fn validate_for_repo(&self, repo: &str, default_branch: &str) -> Result<(), String> {
        if !self.is_active() || self.branch_name_patterns.is_empty() {
            return Ok(());
        }
        let Some(branch) = default_branch.strip_prefix("refs/heads/") else {
            return Ok(());
        };
        if !self.matches_ref(default_branch, default_branch) {
            return Ok(());
        }
        if !any_full_match(&self.branch_name_patterns, branch) {
            return Err(format!(
                "rules/{repo}.toml: rule `{}` default branch `{branch}` does not match branch_name_patterns",
                self.name
            ));
        }
        Ok(())
    }

    pub fn matches_ref(&self, default_branch: &str, refname: &str) -> bool {
        if self
            .exclude
            .iter()
            .any(|pattern| ref_matches(pattern, refname))
        {
            return false;
        }
        if self.default_branch && refname == default_branch {
            return true;
        }
        if let Some(branch) = refname.strip_prefix("refs/heads/") {
            if self
                .branch_patterns
                .iter()
                .any(|pattern| ref_matches(&format!("refs/heads/{pattern}"), refname))
                || (self.default_branch && refname == default_branch)
            {
                return true;
            }
            let _ = branch;
        }
        if refname.starts_with("refs/tags/")
            && self
                .tag_patterns
                .iter()
                .any(|pattern| ref_matches(&format!("refs/tags/{pattern}"), refname))
        {
            return true;
        }
        false
    }

    pub fn check_branch_name(&self, refname: &str) -> Result<(), String> {
        if self.branch_name_patterns.is_empty() {
            return Ok(());
        }
        let Some(branch) = refname.strip_prefix("refs/heads/") else {
            return Ok(());
        };
        if any_full_match(&self.branch_name_patterns, branch) {
            return Ok(());
        }
        Err(format!(
            "branch name `{branch}` is not allowed by rule `{}`; allowed patterns: {}",
            self.name,
            self.branch_name_patterns
                .iter()
                .map(|pattern| format!("`{pattern}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }
}

fn validate_short_pattern(
    label: &str,
    pattern: &str,
    prefix: &str,
    context: &str,
) -> Result<(), String> {
    if pattern.trim().is_empty() {
        return Err(format!("{context}: {label} must not be empty"));
    }
    if pattern.starts_with("refs/") {
        return Err(format!(
            "{context}: {label} `{pattern}` must be written without the `{prefix}` prefix"
        ));
    }
    Ok(())
}

fn validate_regex_list(label: &str, patterns: &[String], context: &str) -> Result<(), String> {
    if patterns.is_empty() {
        return Err(format!("{context}: {label} must not be empty when present"));
    }
    for pattern in patterns {
        if pattern.trim().is_empty() {
            return Err(format!("{context}: {label} contains an empty regex"));
        }
        full_match_regex(pattern).map_err(|error| {
            format!("{context}: {label} has invalid regex `{pattern}`: {error}")
        })?;
    }
    Ok(())
}

fn full_match_regex(pattern: &str) -> Result<Regex, regex::Error> {
    Regex::new(&format!("^(?:{pattern})$"))
}

fn any_full_match(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|pattern| {
        full_match_regex(pattern)
            .map(|regex| regex.is_match(value))
            .unwrap_or(false)
    })
}

fn short_id(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

/// Parse a rules file. The caller supplies the `rules/<repo>.toml` path for
/// diagnostics.
pub fn parse_rule_file(path: &str, text: &str) -> Result<RuleFile, String> {
    let file: RuleFile = toml::from_str(text).map_err(|error| format!("parse {path}: {error}"))?;
    if file.rules.is_empty() {
        return Err(format!(
            "{path}: rule file must contain at least one `[[rule]]` entry; delete the file to remove rules"
        ));
    }
    let mut names = std::collections::BTreeSet::new();
    for rule in &file.rules {
        rule.validate(path)?;
        let normalized = rule.name.trim().to_string();
        if !names.insert(normalized) {
            return Err(format!("{path}: duplicate rule name `{}`", rule.name));
        }
    }
    Ok(file)
}

pub fn render_rule_file(file: &RuleFile) -> Result<String, String> {
    toml::to_string_pretty(file).map_err(|error| format!("render rules file: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enroute::{CommitView, IdentityView};

    fn commit(author_email: &str, summary: &str, body: &str) -> CommitView {
        CommitView {
            id: "0123456789abcdef0123456789abcdef01234567".to_string(),
            parent_ids: Vec::new(),
            tree_id: String::new(),
            author: IdentityView {
                name: "Simon Shine".to_string(),
                email: author_email.to_string(),
                timestamp: None,
                utc_offset_seconds: 0,
            },
            committer: IdentityView {
                name: "Simon Shine".to_string(),
                email: author_email.to_string(),
                timestamp: None,
                utc_offset_seconds: 0,
            },
            summary: summary.to_string(),
            body: body.to_string(),
        }
    }

    #[test]
    fn matches_default_branch_by_value_not_by_literal_name() {
        let rule = RuleSpec {
            name: "default".to_string(),
            enforcement: RuleEnforcement::Active,
            default_branch: true,
            block_force_push: true,
            ..RuleSpec::default()
        };
        assert!(rule.matches_ref("refs/heads/trunk", "refs/heads/trunk"));
        assert!(!rule.matches_ref("refs/heads/trunk", "refs/heads/main"));
        assert!(rule.matches_ref("refs/heads/main", "refs/heads/main"));
    }

    #[test]
    fn branch_and_tag_patterns_and_exclusions_work() {
        let rule = RuleSpec {
            name: "release".to_string(),
            enforcement: RuleEnforcement::Active,
            branch_patterns: vec!["release/*".to_string()],
            tag_patterns: vec!["v*".to_string()],
            exclude: vec!["refs/heads/release/next".to_string()],
            restrict_deletions: true,
            ..RuleSpec::default()
        };
        assert!(rule.matches_ref("refs/heads/main", "refs/heads/release/1.0"));
        assert!(!rule.matches_ref("refs/heads/main", "refs/heads/release/next"));
        assert!(rule.matches_ref("refs/heads/main", "refs/tags/v1.0"));
        assert!(!rule.matches_ref("refs/heads/main", "refs/tags/other"));
    }

    #[test]
    fn branch_name_patterns_are_full_match_allowlists() {
        let rule = RuleSpec {
            name: "names".to_string(),
            enforcement: RuleEnforcement::Active,
            branch_patterns: vec!["*".to_string()],
            branch_name_patterns: vec!["^feature/[a-z0-9._-]+$".to_string()],
            restrict_creations: true,
            ..RuleSpec::default()
        };
        assert!(rule.check_branch_name("refs/heads/feature/new-ui").is_ok());
        assert!(rule.check_branch_name("refs/heads/feature/").is_err());
        assert!(rule.check_branch_name("refs/heads/main").is_err());
    }

    #[test]
    fn commit_metadata_patterns_are_full_match_allowlists() {
        let metadata = CommitMetadataRule {
            author_email: vec!["^[^@]+@simonshine\\.dk$".to_string()],
            message_subject: vec!["^(feat|fix): .+".to_string()],
            ..CommitMetadataRule::default()
        };
        metadata.validate("rules/widget.toml").expect("valid");
        assert!(
            metadata
                .check(&commit("simon@simonshine.dk", "feat: ok", ""))
                .is_ok()
        );
        assert!(
            metadata
                .check(&commit("other@example.com", "feat: ok", ""))
                .is_err()
        );
        assert!(
            metadata
                .check(&commit("simon@simonshine.dk", "bad", ""))
                .is_err()
        );
    }

    #[test]
    fn parse_rule_file_validates_required_fields_and_regexes() {
        let good = r#"
[[rule]]
name = "protect-main"
enforcement = "active"
default_branch = true
block_force_push = true
restrict_deletions = true
branch_name_patterns = ["^main$"]
"#;
        let parsed = parse_rule_file("rules/widget.toml", good).expect("valid rule file");
        assert_eq!(parsed.rules.len(), 1);
        let bad_regex = good.replace("^main$", "([");

        assert!(
            parse_rule_file("rules/widget.toml", &bad_regex)
                .expect_err("invalid regex")
                .contains("invalid regex")
        );
        let no_restriction = r#"
[[rule]]
name = "empty"
enforcement = "active"
default_branch = true
"#;
        assert!(
            parse_rule_file("rules/widget.toml", no_restriction)
                .expect_err("no restriction")
                .contains("defines no restrictions")
        );
    }
}
