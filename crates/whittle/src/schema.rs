//! Service capability schemas, validation and attenuation checks.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::capability::{Capability, DELEGATION_CAPABILITY, DELEGATION_NAMESPACE, glob_contains};

/// A service's registered capability schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schema {
    pub namespace: String,
    pub resource_types: Vec<ResourceType>,
    pub actions: Vec<String>,
    pub constraints: Vec<ConstraintSchema>,
}

/// A resource type and its optional parent type in the same namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceType {
    pub name: String,
    #[serde(default)]
    pub parent: Option<String>,
}

/// A named constraint and whether its value is a glob or an exact string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstraintSchema {
    pub name: String,
    pub kind: ConstraintKind,
}

/// Constraint value comparison mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConstraintKind {
    Glob,
    String,
}

/// The built-in schema for the `delegation` namespace.
pub fn delegation_schema() -> Schema {
    Schema {
        namespace: DELEGATION_NAMESPACE.to_string(),
        resource_types: vec![ResourceType {
            name: "token".to_string(),
            parent: None,
        }],
        actions: vec!["delegate".to_string()],
        constraints: Vec::new(),
    }
}

fn is_name(value: &str) -> bool {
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

impl Schema {
    /// Find a resource type definition by name.
    pub fn resource_type(&self, name: &str) -> Option<&ResourceType> {
        self.resource_types.iter().find(|rt| rt.name == name)
    }

    /// Find a constraint definition by name.
    pub fn constraint(&self, name: &str) -> Option<&ConstraintSchema> {
        self.constraints.iter().find(|c| c.name == name)
    }

    /// Find the kind of a constraint by name.
    pub fn constraint_kind(&self, name: &str) -> Option<ConstraintKind> {
        self.constraint(name).map(|c| c.kind)
    }

    /// Whether `child` is the same type as, or a descendant type of, `parent`.
    pub fn is_descendant_of(&self, child: &str, parent: &str) -> bool {
        let mut current = Some(child);
        let mut visited = HashSet::new();
        while let Some(name) = current {
            if name == parent {
                return true;
            }
            if !visited.insert(name) {
                return false;
            }
            current = self
                .resource_type(name)
                .and_then(|resource_type| resource_type.parent.as_deref());
        }
        false
    }

    /// Validate schema structure: names, uniqueness, parents and acyclicity.
    pub fn validate(&self) -> Result<(), String> {
        if self.namespace == DELEGATION_NAMESPACE {
            return Err(
                "the `delegation` namespace is reserved for the built-in capability".into(),
            );
        }
        if !is_name(&self.namespace) {
            return Err(format!("invalid namespace `{}`", self.namespace));
        }

        let mut resource_types = HashSet::new();
        for resource_type in &self.resource_types {
            if !is_name(&resource_type.name) {
                return Err(format!(
                    "invalid resource type name `{}`",
                    resource_type.name
                ));
            }
            if !resource_types.insert(resource_type.name.as_str()) {
                return Err(format!("duplicate resource type `{}`", resource_type.name));
            }
        }
        for resource_type in &self.resource_types {
            if let Some(parent) = &resource_type.parent {
                if parent == &resource_type.name {
                    return Err(format!(
                        "resource type `{}` cannot be its own parent",
                        resource_type.name
                    ));
                }
                if !resource_types.contains(parent.as_str()) {
                    return Err(format!(
                        "resource type `{}` references unknown parent `{parent}`",
                        resource_type.name
                    ));
                }
            }
        }
        // Detect cycles by walking each parent chain.
        for resource_type in &self.resource_types {
            let mut seen = HashSet::new();
            let mut current = Some(resource_type.name.as_str());
            while let Some(name) = current {
                if !seen.insert(name) {
                    return Err(format!(
                        "resource type `{}` has a cyclic parent chain",
                        resource_type.name
                    ));
                }
                current = self
                    .resource_type(name)
                    .and_then(|entry| entry.parent.as_deref());
            }
        }

        let mut actions = HashSet::new();
        for action in &self.actions {
            if !is_action(action) {
                return Err(format!("invalid action `{action}`"));
            }
            if !actions.insert(action.as_str()) {
                return Err(format!("duplicate action `{action}`"));
            }
        }

        let mut constraints = HashSet::new();
        for constraint in &self.constraints {
            if !is_name(&constraint.name) {
                return Err(format!("invalid constraint name `{}`", constraint.name));
            }
            if !constraints.insert(constraint.name.as_str()) {
                return Err(format!("duplicate constraint `{}`", constraint.name));
            }
        }

        Ok(())
    }

    /// Validate a capability against this schema.
    ///
    /// In the reserved `delegation` namespace only the exact built-in
    /// capability `delegation:token:*:delegate` is accepted.
    pub fn validate_capability(&self, capability: &Capability) -> Result<(), String> {
        if capability.is_delegation_namespace() {
            if capability.to_string() == DELEGATION_CAPABILITY {
                return Ok(());
            }
            return Err(format!(
                "only `{DELEGATION_CAPABILITY}` is allowed in the `delegation` namespace"
            ));
        }
        if capability.namespace != self.namespace {
            return Err(format!(
                "capability namespace `{}` does not match schema namespace `{}`",
                capability.namespace, self.namespace
            ));
        }
        if self.resource_type(&capability.resource_type).is_none() {
            return Err(format!(
                "unknown resource type `{}` for namespace `{}`",
                capability.resource_type, self.namespace
            ));
        }
        if capability.resource.is_empty() {
            return Err("resource path must be non-empty".into());
        }
        if capability.resource.contains(':') {
            return Err("resource path must not contain `:`".into());
        }
        if !self
            .actions
            .iter()
            .any(|action| action == &capability.action)
        {
            return Err(format!(
                "unknown action `{}` for namespace `{}`",
                capability.action, self.namespace
            ));
        }
        for key in capability.constraints.keys() {
            if self.constraint(key).is_none() {
                return Err(format!(
                    "unknown constraint `{key}` for namespace `{}`",
                    self.namespace
                ));
            }
        }
        Ok(())
    }
}

/// Structural attenuation check: `child` must be contained in `parent`.
///
/// This is conservative: if containment cannot be proven it returns an error.
pub fn check_attenuation(
    child: &Capability,
    parent: &Capability,
    schema: &Schema,
) -> Result<(), String> {
    if child.namespace != parent.namespace {
        return Err(format!(
            "child namespace `{}` does not match parent namespace `{}`",
            child.namespace, parent.namespace
        ));
    }
    if parent.is_delegation_namespace() {
        if parent.to_string() != DELEGATION_CAPABILITY || child.to_string() != DELEGATION_CAPABILITY
        {
            return Err(format!(
                "only `{DELEGATION_CAPABILITY}` is valid in the `delegation` namespace"
            ));
        }
        return Ok(());
    }
    if schema.namespace != parent.namespace {
        return Err(format!(
            "schema namespace `{}` does not match capability namespace `{}`",
            schema.namespace, parent.namespace
        ));
    }
    if child.action != parent.action {
        return Err(format!(
            "action `{}` is not contained in parent action `{}`",
            child.action, parent.action
        ));
    }

    if child.resource_type == parent.resource_type {
        if !glob_contains(&parent.resource, &child.resource) {
            return Err(format!(
                "resource `{}` is not contained in parent resource `{}`",
                child.resource, parent.resource
            ));
        }
    } else if schema.is_descendant_of(&child.resource_type, &parent.resource_type) {
        let prefix_pattern = format!("{}/*", parent.resource);
        if !glob_contains(&prefix_pattern, &child.resource) {
            return Err(format!(
                "resource `{}` of descendant type `{}` is not contained under parent `{}` resource `{}`",
                child.resource, child.resource_type, parent.resource_type, parent.resource
            ));
        }
    } else {
        return Err(format!(
            "resource type `{}` is not `{}` or a descendant of it",
            child.resource_type, parent.resource_type
        ));
    }

    for (key, parent_value) in &parent.constraints {
        let child_value = child
            .constraints
            .get(key)
            .ok_or_else(|| format!("child drops parent constraint `{key}`"))?;
        let kind = schema.constraint_kind(key).ok_or_else(|| {
            format!(
                "unknown constraint `{key}` in schema `{}`",
                schema.namespace
            )
        })?;
        match kind {
            ConstraintKind::Glob => {
                if !glob_contains(parent_value, child_value) {
                    return Err(format!(
                        "constraint `{key}` value `{child_value}` is not contained in parent value `{parent_value}`"
                    ));
                }
            }
            ConstraintKind::String => {
                if child_value != parent_value {
                    return Err(format!(
                        "constraint `{key}` value `{child_value}` must equal parent value `{parent_value}`"
                    ));
                }
            }
        }
    }

    // A child may add constraints, but only constraints known to the schema.
    for key in child.constraints.keys() {
        if schema.constraint(key).is_none() {
            return Err(format!(
                "unknown constraint `{key}` for namespace `{}`",
                schema.namespace
            ));
        }
    }

    Ok(())
}

/// Convenience helper returning the effective schema for a namespace lookup.
pub fn lookup_constraint_kinds(schema: &Schema) -> BTreeMap<&str, ConstraintKind> {
    schema
        .constraints
        .iter()
        .map(|constraint| (constraint.name.as_str(), constraint.kind))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grit_schema() -> Schema {
        Schema {
            namespace: "grit".into(),
            resource_types: vec![
                ResourceType {
                    name: "org".into(),
                    parent: None,
                },
                ResourceType {
                    name: "repo".into(),
                    parent: Some("org".into()),
                },
            ],
            actions: vec![
                "contents:read".into(),
                "contents:write".into(),
                "ref:delete".into(),
            ],
            constraints: vec![
                ConstraintSchema {
                    name: "ref".into(),
                    kind: ConstraintKind::Glob,
                },
                ConstraintSchema {
                    name: "ticket".into(),
                    kind: ConstraintKind::String,
                },
            ],
        }
    }

    fn cap(input: &str) -> Capability {
        Capability::parse(input).unwrap()
    }

    #[test]
    fn schema_validation_accepts_well_formed_schema() {
        assert!(grit_schema().validate().is_ok());
    }

    #[test]
    fn schema_validation_rejects_bad_shapes() {
        let mut schema = grit_schema();
        schema.resource_types.push(ResourceType {
            name: "repo".into(),
            parent: Some("org".into()),
        });
        assert!(schema.validate().unwrap_err().contains("duplicate"));

        let mut schema = grit_schema();
        schema.resource_types[0].parent = Some("repo".into());
        assert!(schema.validate().is_err());

        let mut schema = grit_schema();
        schema.resource_types[1].parent = Some("missing".into());
        assert!(schema.validate().unwrap_err().contains("unknown parent"));

        let mut schema = grit_schema();
        schema.namespace = DELEGATION_NAMESPACE.into();
        assert!(schema.validate().is_err());

        let mut schema = grit_schema();
        schema.actions.push("contents:read".into());
        assert!(schema.validate().is_err());
    }

    #[test]
    fn validates_capabilities_against_schema() {
        let schema = grit_schema();
        assert!(
            schema
                .validate_capability(&cap(
                    "grit:repo:acme/widget:contents:read?ref=refs/heads/main"
                ))
                .is_ok()
        );
        assert!(
            schema
                .validate_capability(&cap("grit:repo:acme/widget:release:write"))
                .is_err()
        );
        assert!(
            schema
                .validate_capability(&cap("grit:widget:acme/widget:contents:read"))
                .is_err()
        );
        assert!(
            schema
                .validate_capability(&cap("grit:repo:acme/widget:contents:read?branch=main"))
                .is_err()
        );
        assert!(
            schema
                .validate_capability(&cap("other:repo:acme/widget:contents:read"))
                .is_err()
        );
        assert!(
            schema
                .validate_capability(&cap("delegation:token:*:delegate"))
                .is_ok()
        );
        assert!(
            schema
                .validate_capability(&cap("delegation:token:abc:delegate"))
                .is_err()
        );
    }

    #[test]
    fn attenuation_same_resource_type_glob_constraints() {
        let schema = grit_schema();
        let parent = cap("grit:repo:acme/*:contents:read?ref=refs/heads/*");
        let child = cap("grit:repo:acme/widget:contents:read?ref=refs/heads/main");
        assert!(check_attenuation(&child, &parent, &schema).is_ok());

        let child = cap("grit:repo:acme/widget:contents:read?ref=refs/tags/v1");
        assert!(check_attenuation(&child, &parent, &schema).is_err());
    }

    #[test]
    fn attenuation_rejects_action_widening_and_resource_widening() {
        let schema = grit_schema();
        let parent = cap("grit:repo:acme/widget:contents:read?ref=refs/heads/main");
        let wrong_action = cap("grit:repo:acme/widget:contents:write?ref=refs/heads/main");
        assert!(check_attenuation(&wrong_action, &parent, &schema).is_err());
        let wider_resource = cap("grit:repo:acme/*:contents:read?ref=refs/heads/main");
        assert!(check_attenuation(&wider_resource, &parent, &schema).is_err());
    }

    #[test]
    fn attenuation_constraints_must_be_present_and_not_widened() {
        let schema = grit_schema();
        let parent = cap("grit:repo:acme/widget:contents:read?ref=refs/heads/main&ticket=abc");
        let dropped = cap("grit:repo:acme/widget:contents:read?ref=refs/heads/main");
        assert!(check_attenuation(&dropped, &parent, &schema).is_err());
        let changed_string =
            cap("grit:repo:acme/widget:contents:read?ref=refs/heads/main&ticket=xyz");
        assert!(check_attenuation(&changed_string, &parent, &schema).is_err());
        let added = cap("grit:repo:acme/widget:contents:read?ref=refs/heads/main&ticket=abc");
        assert!(check_attenuation(&added, &parent, &schema).is_ok());
        // A child may add an extra constraint not present on the parent.
        let parent_unconstrained = cap("grit:repo:acme/widget:contents:read");
        let child_added = cap("grit:repo:acme/widget:contents:read?ref=refs/heads/main");
        assert!(check_attenuation(&child_added, &parent_unconstrained, &schema).is_ok());
    }

    #[test]
    fn attenuation_descendant_resource_type_prefix_semantics() {
        let schema = grit_schema();
        let parent_org = cap("grit:org:acme:contents:read");
        let child_repo = cap("grit:repo:acme/widget:contents:read");
        assert!(check_attenuation(&child_repo, &parent_org, &schema).is_ok());

        let wrong_prefix = cap("grit:repo:acme-other/widget:contents:read");
        assert!(check_attenuation(&wrong_prefix, &parent_org, &schema).is_err());

        let child_wildcard = cap("grit:repo:acme/*:contents:read");
        assert!(check_attenuation(&child_wildcard, &parent_org, &schema).is_ok());

        let parent_glob_org = cap("grit:org:acme*:contents:read");
        assert!(check_attenuation(&child_repo, &parent_glob_org, &schema).is_ok());

        // Same type does not get `/` prefix semantics.
        assert!(
            check_attenuation(&parent_org, &cap("grit:org:acme:contents:read"), &schema).is_ok()
        );
        assert!(
            check_attenuation(
                &child_repo,
                &cap("grit:repo:acme/widget:contents:read"),
                &schema
            )
            .is_ok()
        );
        assert!(check_attenuation(&parent_org, &child_repo, &schema).is_err());
    }

    #[test]
    fn attenuation_glob_constraint_direction() {
        let schema = grit_schema();
        let parent = cap("grit:repo:acme/widget:contents:read?ref=refs/heads/*");
        let child_broad = cap("grit:repo:acme/widget:contents:read?ref=refs/*");
        assert!(check_attenuation(&child_broad, &parent, &schema).is_err());
        let child_narrow = cap("grit:repo:acme/widget:contents:read?ref=refs/heads/main");
        assert!(check_attenuation(&child_narrow, &parent, &schema).is_ok());
    }
}
