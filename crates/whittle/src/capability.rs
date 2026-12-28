//! Structured capability grammar, canonical formatting and glob containment.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

/// The built-in capability that permits a token holder to exchange a token
/// for an attenuated child token.
pub const DELEGATION_CAPABILITY: &str = "delegation:token:*:delegate";

/// Namespace reserved for built-in capabilities.
pub const DELEGATION_NAMESPACE: &str = "delegation";

/// A structured capability:
/// `<namespace>:<resource_type>:<resource>:<action>[?<constraints>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    pub namespace: String,
    pub resource_type: String,
    pub resource: String,
    pub action: String,
    #[serde(default)]
    pub constraints: BTreeMap<String, String>,
}

impl Capability {
    /// Parse a capability string, percent-decoding the resource path and
    /// constraint values. The resulting value canonicalizes through `Display`.
    pub fn parse(input: &str) -> Result<Self, CapabilityError> {
        let mut parts = input.splitn(4, ':');
        let namespace = parts
            .next()
            .ok_or_else(|| CapabilityError::Syntax("missing namespace".into()))?;
        let resource_type = parts
            .next()
            .ok_or_else(|| CapabilityError::Syntax("missing resource type".into()))?;
        let resource_raw = parts
            .next()
            .ok_or_else(|| CapabilityError::Syntax("missing resource path".into()))?;
        let action_and_query = parts
            .next()
            .ok_or_else(|| CapabilityError::Syntax("missing action".into()))?;

        let (action_raw, query) = match action_and_query.split_once('?') {
            Some((action, query)) => (action, Some(query)),
            None => (action_and_query, None),
        };

        if namespace.is_empty() {
            return Err(CapabilityError::Syntax("empty namespace".into()));
        }
        if !is_token_name(namespace) {
            return Err(CapabilityError::Syntax(format!(
                "invalid namespace `{namespace}`"
            )));
        }
        if resource_type.is_empty() {
            return Err(CapabilityError::Syntax("empty resource type".into()));
        }
        if !is_token_name(resource_type) {
            return Err(CapabilityError::Syntax(format!(
                "invalid resource type `{resource_type}`"
            )));
        }
        if resource_raw.is_empty() {
            return Err(CapabilityError::Syntax("empty resource path".into()));
        }
        if action_raw.is_empty() {
            return Err(CapabilityError::Syntax("empty action".into()));
        }
        if !is_action(action_raw) {
            return Err(CapabilityError::Syntax(format!(
                "invalid action `{action_raw}`"
            )));
        }

        let resource = percent_decode(resource_raw)?;
        if resource.is_empty() {
            return Err(CapabilityError::Syntax("empty resource path".into()));
        }
        if resource.contains(':') {
            return Err(CapabilityError::Syntax(
                "resource path must not contain `:`".into(),
            ));
        }
        if resource.chars().any(|c| c.is_control()) {
            return Err(CapabilityError::Syntax(
                "resource path must not contain control characters".into(),
            ));
        }

        let mut constraints = BTreeMap::new();
        if let Some(query) = query
            && !query.is_empty()
        {
            for pair in query.split('&') {
                let (key, value_raw) = pair.split_once('=').ok_or_else(|| {
                    CapabilityError::Syntax(format!(
                        "constraint `{pair}` must have the form key=value"
                    ))
                })?;
                if key.is_empty() || !is_token_name(key) {
                    return Err(CapabilityError::Syntax(format!(
                        "invalid constraint name `{key}`"
                    )));
                }
                if constraints.contains_key(key) {
                    return Err(CapabilityError::Syntax(format!(
                        "duplicate constraint `{key}`"
                    )));
                }
                let value = percent_decode(value_raw)?;
                constraints.insert(key.to_string(), value);
            }
        }

        Ok(Self {
            namespace: namespace.to_string(),
            resource_type: resource_type.to_string(),
            resource,
            action: action_raw.to_string(),
            constraints,
        })
    }

    /// Whether this is the exact built-in delegation capability.
    pub fn is_delegation(&self) -> bool {
        self.namespace == DELEGATION_NAMESPACE && self.to_string() == DELEGATION_CAPABILITY
    }

    /// Whether this capability belongs to the reserved delegation namespace.
    pub fn is_delegation_namespace(&self) -> bool {
        self.namespace == DELEGATION_NAMESPACE
    }

    /// Return the canonical string form.
    pub fn canonical(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}:{}",
            self.namespace,
            self.resource_type,
            percent_encode(&self.resource, false),
            self.action
        )?;
        if !self.constraints.is_empty() {
            write!(f, "?")?;
            for (index, (key, value)) in self.constraints.iter().enumerate() {
                if index > 0 {
                    write!(f, "&")?;
                }
                write!(f, "{}={}", key, percent_encode(value, true))?;
            }
        }
        Ok(())
    }
}

/// Errors produced while parsing a capability string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityError {
    #[error("invalid capability: {0}")]
    Syntax(String),
}

/// Clamp a candidate attenuation error explanation.
pub type AttenuationError = String;

fn is_token_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn is_action(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

fn should_encode(c: char, in_value: bool) -> bool {
    c == '%'
        || c == '?'
        || c.is_control()
        || c.is_whitespace()
        || (in_value && (c == '&' || c == '='))
}

fn percent_encode(value: &str, in_value: bool) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if should_encode(c, in_value) {
            let mut buffer = [0_u8; 4];
            for byte in c.encode_utf8(&mut buffer).as_bytes() {
                out.push('%');
                out.push(hex_digit(byte >> 4));
                out.push(hex_digit(byte & 0x0f));
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        _ => (b'A' + (nibble - 10)) as char,
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(value: &str) -> Result<String, CapabilityError> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(CapabilityError::Syntax("truncated percent escape".into()));
            }
            let high = hex_value(bytes[index + 1])
                .ok_or_else(|| CapabilityError::Syntax("invalid percent escape".into()))?;
            let low = hex_value(bytes[index + 2])
                .ok_or_else(|| CapabilityError::Syntax("invalid percent escape".into()))?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| CapabilityError::Syntax("invalid UTF-8 in percent escape".into()))
}

/// Whether the glob language of `child` is contained in that of `parent`.
///
/// `*` matches any sequence of characters (including `/`) and `?` matches
/// exactly one character. The implementation builds a small epsilon-NFA for
/// each pattern and explores the product of their determinized state sets
/// over the finite abstract alphabet: every literal character in either
/// pattern plus one representative for all other characters. This is exact
/// for the `*`/`?` glob language; if the exploration budget is exhausted it
/// conservatively returns `false`.
pub fn glob_contains(parent: &str, child: &str) -> bool {
    let parent_pattern: Vec<char> = parent.chars().collect();
    let child_pattern: Vec<char> = child.chars().collect();

    let mut literals = BTreeSet::new();
    for c in parent_pattern.iter().chain(child_pattern.iter()) {
        if !matches!(c, '*' | '?') {
            literals.insert(*c);
        }
    }
    let mut alphabet: Vec<Option<char>> = literals.into_iter().map(Some).collect();
    // `None` represents any character that is not one of the literals.
    alphabet.push(None);

    let start = (
        epsilon_closure(&child_pattern, BTreeSet::from([0])),
        epsilon_closure(&parent_pattern, BTreeSet::from([0])),
    );
    let mut queue = std::collections::VecDeque::from([start.clone()]);
    let mut visited: std::collections::HashSet<(BTreeSet<usize>, BTreeSet<usize>)> =
        std::collections::HashSet::from([start]);
    let mut explored = 0_usize;
    const MAX_STATES: usize = 50_000;

    while let Some((child_states, parent_states)) = queue.pop_front() {
        explored += 1;
        if explored > MAX_STATES {
            return false;
        }
        let child_accepts = child_states.contains(&child_pattern.len());
        let parent_accepts = parent_states.contains(&parent_pattern.len());
        if child_accepts && !parent_accepts {
            return false;
        }
        for symbol in &alphabet {
            let next_child = step(&child_pattern, &child_states, *symbol);
            let next_parent = step(&parent_pattern, &parent_states, *symbol);
            if next_child.is_empty() && next_parent.is_empty() {
                continue;
            }
            let state = (next_child, next_parent);
            if visited.insert(state.clone()) {
                queue.push_back(state);
            }
        }
    }
    true
}

fn epsilon_closure(pattern: &[char], states: BTreeSet<usize>) -> BTreeSet<usize> {
    let mut result = states;
    let mut changed = true;
    while changed {
        changed = false;
        let current: Vec<usize> = result.iter().copied().collect();
        for state in current {
            if state < pattern.len() && pattern[state] == '*' && result.insert(state + 1) {
                changed = true;
            }
        }
    }
    result
}

fn step(pattern: &[char], states: &BTreeSet<usize>, symbol: Option<char>) -> BTreeSet<usize> {
    let mut next = BTreeSet::new();
    for &state in states {
        if state >= pattern.len() {
            continue;
        }
        match pattern[state] {
            '*' => {
                next.insert(state);
            }
            '?' => {
                next.insert(state + 1);
            }
            literal => {
                if symbol == Some(literal) {
                    next.insert(state + 1);
                }
            }
        }
    }
    epsilon_closure(pattern, next)
}

/// A glob containment helper usable as a named type in library consumers.
#[derive(Debug, Clone, Copy, Default)]
pub struct GlobContainment;

impl GlobContainment {
    /// Return whether `parent` contains `child`.
    pub fn contains(parent: &str, child: &str) -> bool {
        glob_contains(parent, child)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> Capability {
        Capability::parse(input).expect("valid capability")
    }

    #[test]
    fn parses_canonical_example_with_colon_action_and_ref_constraint() {
        let cap = parse("grit:repo:acme/widget:contents:read?ref=refs/heads/main");
        assert_eq!(cap.namespace, "grit");
        assert_eq!(cap.resource_type, "repo");
        assert_eq!(cap.resource, "acme/widget");
        assert_eq!(cap.action, "contents:read");
        assert_eq!(
            cap.constraints.get("ref").map(String::as_str),
            Some("refs/heads/main")
        );
        assert_eq!(
            cap.to_string(),
            "grit:repo:acme/widget:contents:read?ref=refs/heads/main"
        );
    }

    #[test]
    fn parse_non_canonical_and_percent_encoding_roundtrip() {
        let raw = "grit:repo:acme/a%20b:contents:read?ref=refs/heads/fe%3Fture&x=a%26b%3Dc";
        let cap = parse(raw);
        assert_eq!(cap.resource, "acme/a b");
        assert_eq!(cap.constraints["ref"], "refs/heads/fe?ture");
        assert_eq!(cap.constraints["x"], "a&b=c");
        let canonical = cap.to_string();
        assert_eq!(
            canonical,
            "grit:repo:acme/a%20b:contents:read?ref=refs/heads/fe%3Fture&x=a%26b%3Dc"
        );
        assert_eq!(parse(&canonical), cap);
    }

    #[test]
    fn wildcard_question_mark_in_resource_is_encodable_and_parseable() {
        let cap = parse("grit:repo:acme/repo-%3F:contents:read");
        assert_eq!(cap.resource, "acme/repo-?");
        assert_eq!(cap.to_string(), "grit:repo:acme/repo-%3F:contents:read");
        // A literal wildcard in the resource path also parses.
        let literal = parse("grit:repo:acme/repo-?:contents:read");
        assert_eq!(literal.resource, "acme/repo-?");
    }

    #[test]
    fn constraints_are_sorted_in_canonical_form() {
        let cap = parse("grit:repo:acme/widget:contents:read?z=1&a=2");
        assert_eq!(
            cap.to_string(),
            "grit:repo:acme/widget:contents:read?a=2&z=1"
        );
    }

    #[test]
    fn rejects_malformed_capabilities() {
        for input in [
            "grit:repo:read",                  // missing action
            "grit:repo::read",                 // empty resource
            ":repo:acme:read",                 // empty namespace
            "grit:repo:acme:",                 // empty action
            "grit:repo:acme:read?ref",         // missing =
            "grit:repo:acme:read?ref=a&ref=b", // duplicate
            "grit:repo:acme:read?bad%zz",      // bad escape
            "grit:rep o:acme:read",            // invalid resource type
        ] {
            assert!(
                Capability::parse(input).is_err(),
                "expected error for {input}"
            );
        }
        // An action may itself contain colons.
        assert!(Capability::parse("grit:repo:acme:read:missing").is_ok());
    }

    #[test]
    fn glob_containment_basics() {
        assert!(glob_contains("refs/heads/*", "refs/heads/main"));
        assert!(glob_contains("refs/heads/*", "refs/heads/feature/x"));
        assert!(glob_contains("refs/heads/*", "refs/heads/"));
        assert!(!glob_contains("refs/heads/*", "refs/tags/*"));
        assert!(!glob_contains("refs/heads/*", "refs/heads"));
        assert!(glob_contains("*", "anything/at/all"));
        assert!(glob_contains("*", ""));
        assert!(glob_contains("literal", "literal"));
        assert!(!glob_contains("literal", "literal2"));
        assert!(!glob_contains("literal", "*"));
    }

    #[test]
    fn glob_containment_question_mark() {
        assert!(glob_contains("refs/heads/v?", "refs/heads/v1"));
        assert!(!glob_contains("refs/heads/v?", "refs/heads/v10"));
        assert!(!glob_contains("refs/heads/v?", "refs/heads/v"));
        assert!(glob_contains("refs/heads/v*", "refs/heads/v?"));
        assert!(!glob_contains("refs/heads/v?", "refs/heads/v*"));
        assert!(glob_contains("a?c", "abc"));
    }

    #[test]
    fn glob_containment_question_mark_same_pattern() {
        // `?` is a wildcard in both patterns, so the languages are identical.
        assert!(glob_contains("a?c", "a?c"));
        assert!(glob_contains("refs/heads/v?", "refs/heads/v?"));
    }

    #[test]
    fn glob_containment_star_absorbs_literals_and_crosses_slashes() {
        assert!(glob_contains("a*b*c", "a*b*c"));
        assert!(glob_contains("a*c", "a*b*c"));
        assert!(glob_contains("a*c", "a*b/x*c"));
        assert!(!glob_contains("a*b*c", "a*c"));
        assert!(glob_contains("*c", "abc"));
        assert!(glob_contains("*?*", "abc"));
        assert!(!glob_contains("*?", ""));
        assert!(glob_contains("", ""));
        assert!(!glob_contains("", "a"));
        assert!(glob_contains("*", "??"));
    }

    #[test]
    fn glob_containment_is_reflexive() {
        for pattern in ["a", "*", "?", "a*b?", "refs/heads/*", "x/y/*/z?", ""] {
            assert!(glob_contains(pattern, pattern), "pattern {pattern}");
        }
    }
}
