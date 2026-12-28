//! Action reference syntax, SemVer shorthand and action identities.
//!
//! A Grit Action reference is `org/repo[/path]@version`. Versions use SemVer
//! shorthand: `@v4` floats within major version 4, `@v4.1` floats within
//! minor version 4.1, and `@v4.1.2` is exact.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Error parsing an action id, reference, SemVer or version requirement.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ActionRefError(pub String);

impl ActionRefError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// A canonical action identity: `org/repo` plus an optional in-repository path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionId {
    pub org: String,
    pub repo: String,
    pub path: Vec<String>,
}

impl ActionId {
    pub fn parse(raw: &str) -> Result<Self, ActionRefError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ActionRefError::new("action id must not be empty"));
        }
        if trimmed.starts_with("docker:") || trimmed.starts_with("./") {
            return Err(ActionRefError::new(format!(
                "unsupported action id `{raw}`: action references must use `org/repo[/path]`"
            )));
        }
        let components: Vec<&str> = trimmed.split('/').collect();
        if components.len() < 2 {
            return Err(ActionRefError::new(format!(
                "invalid action id `{raw}`: expected `org/repo[/path]`"
            )));
        }
        for component in &components {
            if component.is_empty() {
                return Err(ActionRefError::new(format!(
                    "invalid action id `{raw}`: empty path component"
                )));
            }
            if *component == "." || *component == ".." {
                return Err(ActionRefError::new(format!(
                    "invalid action id `{raw}`: path traversal is not allowed"
                )));
            }
            if !component
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
            {
                return Err(ActionRefError::new(format!(
                    "invalid action id `{raw}`: component `{component}` contains invalid characters"
                )));
            }
        }
        Ok(Self {
            org: components[0].to_string(),
            repo: components[1].to_string(),
            path: components[2..]
                .iter()
                .map(|part| (*part).to_string())
                .collect(),
        })
    }

    /// Whether this action is inside the built-in `actions/` namespace.
    pub fn is_builtin_namespace(&self) -> bool {
        self.org == "actions"
    }
}

impl fmt::Display for ActionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.org, self.repo)?;
        for part in &self.path {
            write!(f, "/{part}")?;
        }
        Ok(())
    }
}

impl FromStr for ActionId {
    type Err = ActionRefError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ActionId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ActionId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        ActionId::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// A full SemVer version, including optional prerelease and ignored build
/// metadata.
#[derive(Clone, Debug, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self, ActionRefError> {
        let raw = raw.trim();
        let raw = raw.strip_prefix('v').unwrap_or(raw);
        let (without_build, build) = match raw.split_once('+') {
            Some((left, right)) => (left, Some(right)),
            None => (raw, None),
        };
        if let Some(build) = build
            && (build.is_empty()
                || !build
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.')))
        {
            return Err(ActionRefError::new(format!(
                "invalid SemVer `{raw}`: invalid build metadata"
            )));
        }
        let (core, pre) = match without_build.split_once('-') {
            Some((left, right)) => {
                if right.is_empty()
                    || !right
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.'))
                {
                    return Err(ActionRefError::new(format!(
                        "invalid SemVer `{raw}`: invalid prerelease"
                    )));
                }
                (left, Some(right.to_string()))
            }
            None => (without_build, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(ActionRefError::new(format!(
                "invalid SemVer `{raw}`: expected `major.minor.patch`"
            )));
        }
        let parse_number = |part: &str| -> Result<u64, ActionRefError> {
            if part.is_empty() || !part.chars().all(|ch| ch.is_ascii_digit()) {
                return Err(ActionRefError::new(format!(
                    "invalid SemVer `{raw}`: `{part}` is not a number"
                )));
            }
            part.parse::<u64>().map_err(|_| {
                ActionRefError::new(format!("invalid SemVer `{raw}`: number overflow"))
            })
        };
        Ok(Self {
            major: parse_number(parts[0])?,
            minor: parse_number(parts[1])?,
            patch: parse_number(parts[2])?,
            pre,
        })
    }

    pub fn is_prerelease(&self) -> bool {
        self.pre.is_some()
    }
}

fn cmp_prerelease(left: Option<&str>, right: Option<&str>) -> Ordering {
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => {
            let a_parts: Vec<&str> = a.split('.').collect();
            let b_parts: Vec<&str> = b.split('.').collect();
            for (a_part, b_part) in a_parts.iter().zip(b_parts.iter()) {
                let a_num = a_part.parse::<u64>().ok();
                let b_num = b_part.parse::<u64>().ok();
                let ordering = match (a_num, b_num) {
                    (Some(x), Some(y)) => x.cmp(&y),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => a_part.cmp(b_part),
                };
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            a_parts.len().cmp(&b_parts.len())
        }
    }
}

impl PartialEq for SemVer {
    fn eq(&self, other: &Self) -> bool {
        self.major == other.major
            && self.minor == other.minor
            && self.patch == other.patch
            && self.pre == other.pre
    }
}

impl Hash for SemVer {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.major.hash(state);
        self.minor.hash(state);
        self.patch.hash(state);
        self.pre.hash(state);
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| cmp_prerelease(self.pre.as_deref(), other.pre.as_deref()))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = &self.pre {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

impl FromStr for SemVer {
    type Err = ActionRefError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for SemVer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SemVer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        SemVer::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// A SemVer shorthand requirement: floating major, floating minor or exact.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum VersionReq {
    Major(u64),
    Minor(u64, u64),
    Exact(SemVer),
}

impl VersionReq {
    pub fn parse(raw: &str) -> Result<Self, ActionRefError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ActionRefError::new("version must not be empty"));
        }
        let without_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let core_part = without_v.split(['-', '+']).next().unwrap_or(without_v);
        let parts: Vec<&str> = core_part.split('.').collect();
        match parts.len() {
            1 => {
                let major = parts[0]
                    .parse::<u64>()
                    .map_err(|_| ActionRefError::new(format!("invalid version `{raw}`")))?;
                Ok(VersionReq::Major(major))
            }
            2 => {
                let major = parts[0]
                    .parse::<u64>()
                    .map_err(|_| ActionRefError::new(format!("invalid version `{raw}`")))?;
                let minor = parts[1]
                    .parse::<u64>()
                    .map_err(|_| ActionRefError::new(format!("invalid version `{raw}`")))?;
                Ok(VersionReq::Minor(major, minor))
            }
            3 => Ok(VersionReq::Exact(SemVer::parse(without_v)?)),
            _ => Err(ActionRefError::new(format!(
                "invalid version `{raw}`: expected `v<major>`, `v<major>.<minor>` or `v<major>.<minor>.<patch>`"
            ))),
        }
    }

    /// Whether an exact release version satisfies this shorthand.
    ///
    /// Floating major/minor requirements do not match prerelease versions;
    /// exact requirements match prereleases only when spelled exactly.
    pub fn matches(&self, version: &SemVer) -> bool {
        match self {
            VersionReq::Major(major) => version.major == *major && !version.is_prerelease(),
            VersionReq::Minor(major, minor) => {
                version.major == *major && version.minor == *minor && !version.is_prerelease()
            }
            VersionReq::Exact(exact) => exact == version,
        }
    }

    pub const fn kind_label(&self) -> &'static str {
        match self {
            VersionReq::Major(_) => "major float",
            VersionReq::Minor(_, _) => "minor float",
            VersionReq::Exact(_) => "exact",
        }
    }

    pub fn raw_with_v(&self) -> String {
        match self {
            VersionReq::Major(major) => format!("v{major}"),
            VersionReq::Minor(major, minor) => format!("v{major}.{minor}"),
            VersionReq::Exact(exact) => format!("v{exact}"),
        }
    }
}

impl fmt::Display for VersionReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw_with_v())
    }
}

impl FromStr for VersionReq {
    type Err = ActionRefError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for VersionReq {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for VersionReq {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        VersionReq::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// A parsed Grit Action reference: `org/repo[/path]@version`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ActionRef {
    pub action: ActionId,
    pub version: VersionReq,
}

impl ActionRef {
    pub fn parse(raw: &str) -> Result<Self, ActionRefError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ActionRefError::new("action reference must not be empty"));
        }
        let (id, version) = trimmed.rsplit_once('@').ok_or_else(|| {
            ActionRefError::new(format!(
                "invalid action reference `{raw}`: expected `org/repo[/path]@version`"
            ))
        })?;
        if id.is_empty() || version.trim().is_empty() {
            return Err(ActionRefError::new(format!(
                "invalid action reference `{raw}`: expected `org/repo[/path]@version`"
            )));
        }
        Ok(Self {
            action: ActionId::parse(id)?,
            version: VersionReq::parse(version)?,
        })
    }
}

impl fmt::Display for ActionRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.action, self.version)
    }
}

impl FromStr for ActionRef {
    type Err = ActionRefError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ActionRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ActionRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        ActionRef::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_org_repo_path_and_version() {
        let parsed = ActionRef::parse("acme/widget/path/to/action@v4").expect("valid ref");
        assert_eq!(parsed.action.org, "acme");
        assert_eq!(parsed.action.repo, "widget");
        assert_eq!(parsed.action.path, vec!["path", "to", "action"]);
        assert_eq!(parsed.version, VersionReq::Major(4));
        assert_eq!(parsed.to_string(), "acme/widget/path/to/action@v4");
    }

    #[test]
    fn semver_shorthand_floats_major_and_minor_and_exact() {
        let v112 = SemVer::parse("4.1.2").unwrap();
        let v420 = SemVer::parse("4.2.0").unwrap();
        let v510 = SemVer::parse("5.1.0").unwrap();
        assert!(VersionReq::Major(4).matches(&v112));
        assert!(VersionReq::Major(4).matches(&v420));
        assert!(!VersionReq::Major(4).matches(&v510));
        assert!(VersionReq::Minor(4, 1).matches(&v112));
        assert!(!VersionReq::Minor(4, 1).matches(&v420));
        assert!(VersionReq::Exact(v112.clone()).matches(&v112));
        assert!(!VersionReq::Exact(v112).matches(&v420));
    }

    #[test]
    fn semver_ordering_handles_prerelease() {
        let release = SemVer::parse("1.2.3").unwrap();
        let pre = SemVer::parse("1.2.3-rc.1").unwrap();
        assert!(pre < release);
        assert!(SemVer::parse("1.2.4").unwrap() > release);
        assert!(SemVer::parse("1.1.9").unwrap() < release);
    }

    #[test]
    fn rejects_bad_references() {
        for raw in [
            "actions/checkout",
            "actions/checkout@",
            "@v4",
            "checkout@v4",
            "docker://alpine@v1",
            "./local@v1",
            "org/../repo@v1",
            "org/repo@v1.2.3.4",
            "org/repo@v1.x",
        ] {
            assert!(ActionRef::parse(raw).is_err(), "expected `{raw}` to fail");
        }
    }
}
