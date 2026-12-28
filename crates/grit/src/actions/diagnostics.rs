//! Diagnostics shared by the Grit Actions validator, resolver and planner.
//!
//! Errors are hard failures (nonzero CLI exit). Warnings carry severity tiers
//! so direct staleness and rename flags are not drowned out by transitive
//! advisory noise. Diagnostics always sort deterministically: most severe
//! first, then by code, action reference and message.

use serde::{Deserialize, Serialize};

/// Diagnostic severity. `Error` is a hard failure; the rest are warnings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Error,
}

impl Severity {
    pub const fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Error => "error",
        }
    }

    pub const fn is_error(self) -> bool {
        matches!(self, Severity::Error)
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// A structured resolver, pin-validation or plan diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_ref: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
}

impl Diagnostic {
    pub fn error(
        code: impl Into<String>,
        action_ref: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: Severity::Error,
            code: code.into(),
            action_ref,
            message: message.into(),
            help: None,
        }
    }

    pub fn warning(
        severity: Severity,
        code: impl Into<String>,
        action_ref: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            code: code.into(),
            action_ref,
            message: message.into(),
            help: None,
        }
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    pub fn is_error(&self) -> bool {
        self.severity.is_error()
    }

    pub fn render_human(&self) -> String {
        let prefix = if self.is_error() {
            format!("error[{}]", self.code)
        } else {
            format!("warning({})[{}]", self.severity, self.code)
        };
        let mut line = match &self.action_ref {
            Some(reference) if !reference.is_empty() => {
                format!("{prefix} {reference}: {}", self.message)
            }
            _ => format!("{prefix}: {}", self.message),
        };
        if let Some(help) = &self.help {
            line.push_str(&format!(" (help: {help})"));
        }
        line
    }
}

/// Deterministically order diagnostics by descending severity, then by code,
/// action reference and message.
pub fn sort_diagnostics(diagnostics: &mut [Diagnostic]) {
    diagnostics.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.action_ref.cmp(&b.action_ref))
            .then_with(|| a.message.cmp(&b.message))
    });
}

/// Per-policy status shown by `grit actions plan`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyStatus {
    Pass,
    Advisory,
    FastForward,
    Fail,
}

impl std::fmt::Display for PolicyStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PolicyStatus::Pass => "pass",
            PolicyStatus::Advisory => "advisory",
            PolicyStatus::FastForward => "fast-forward",
            PolicyStatus::Fail => "fail",
        })
    }
}

/// One policy check result for a resolved action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCheck {
    pub policy: String,
    pub status: PolicyStatus,
    pub detail: String,
}

impl PolicyCheck {
    pub fn new(policy: impl Into<String>, status: PolicyStatus, detail: impl Into<String>) -> Self {
        Self {
            policy: policy.into(),
            status,
            detail: detail.into(),
        }
    }
}
