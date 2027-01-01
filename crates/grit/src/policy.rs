use crate::model::{
    Action, BindingRecord, Delegator, Identity, RepoRecord, SubjectRef, VisibilityPreset,
};
use std::str::FromStr;

pub struct Policy;

impl Policy {
    /// Evaluate the full authorization expression for one request:
    /// token scope ∩ subject/group bindings ∩ resource bindings ∩ ref
    /// constraints. A `None` refname asks whether a grant could apply to at
    /// least one ref (the Git request-level check); the exact ref is checked
    /// again on `pre_receive`.
    pub fn evaluate(
        identity: &Identity,
        bindings: &[BindingRecord],
        action: Action,
        org: &str,
        repo: Option<&RepoRecord>,
        refname: Option<&str>,
    ) -> Result<(), String> {
        // Whittle capability tokens carry their own attenuated grants. A
        // capability token is checked directly against the requested action,
        // resource and ref; Grit bindings and ZITADEL scopes do not apply.
        if let Some(capabilities) = crate::whittle::capabilities_from_scopes(&identity.scopes) {
            if crate::whittle::capability_grants(
                &capabilities,
                action.as_str(),
                org,
                repo.map(|record| record.name.as_str()),
                refname,
            ) {
                return Ok(());
            }
            return Err(format!(
                "Token capability does not allow the action `{action}` for {}{}. \
                 Delegate a capability that includes this action instead.",
                resource_name(org, repo),
                ref_suffix(refname)
            ));
        }

        if !identity.anonymous
            && !scope_allows(
                &identity.scopes,
                action,
                org,
                repo.map(|record| record.name.as_str()),
                refname,
            )
        {
            return Err(format!(
                "Token scope does not allow the action `{action}` for {}{}. \
                 Maybe you need a broader token scope.",
                resource_name(org, repo),
                ref_suffix(refname)
            ));
        }

        if !binding_allows(identity, bindings, action, refname) {
            return Err(format!(
                "Could not find the action `{action}` for {}{}. \
                 Maybe you need a stronger role preset.",
                resource_name(org, repo),
                ref_suffix(refname)
            ));
        }

        if let Some(delegator) = &identity.delegator
            && !delegator_binding_allows(delegator, bindings, action, refname)
        {
            return Err(format!(
                "Could not find the action `{action}` for delegator `{}` on {}{}. \
                 Maybe the delegator needs a stronger role preset.",
                delegator.sub,
                resource_name(org, repo),
                ref_suffix(refname)
            ));
        }

        Ok(())
    }

    pub fn token_scope_allows(
        identity: &Identity,
        action: Action,
        org: &str,
        repo: Option<&str>,
        refname: Option<&str>,
    ) -> bool {
        if let Some(capabilities) = crate::whittle::capabilities_from_scopes(&identity.scopes) {
            return crate::whittle::capability_grants(
                &capabilities,
                action.as_str(),
                org,
                repo,
                refname,
            );
        }
        identity.anonymous || scope_allows(&identity.scopes, action, org, repo, refname)
    }

    pub fn scope_allows(
        scopes: &[String],
        action: Action,
        org: &str,
        repo: Option<&str>,
        refname: Option<&str>,
    ) -> bool {
        scope_allows(scopes, action, org, repo, refname)
    }
}

fn resource_name(org: &str, repo: Option<&RepoRecord>) -> String {
    match repo {
        Some(repo) => format!("{org}/{}", repo.name),
        None => org.to_string(),
    }
}

fn ref_suffix(refname: Option<&str>) -> String {
    refname.map_or_else(String::new, |name| format!(" at `{name}`"))
}

fn binding_allows(
    identity: &Identity,
    bindings: &[BindingRecord],
    action: Action,
    refname: Option<&str>,
) -> bool {
    bindings.iter().any(|binding| {
        binding.action == action.as_str()
            && binding_ref_matches(binding, refname)
            && subject_matches(identity, &binding.subject)
    })
}

fn delegator_binding_allows(
    delegator: &Delegator,
    bindings: &[BindingRecord],
    action: Action,
    refname: Option<&str>,
) -> bool {
    bindings.iter().any(|binding| {
        binding.action == action.as_str()
            && binding_ref_matches(binding, refname)
            && delegator_matches(delegator, &binding.subject)
    })
}

fn binding_ref_matches(binding: &BindingRecord, refname: Option<&str>) -> bool {
    match &binding.ref_pattern {
        Some(pattern) => refname.is_none_or(|name| ref_matches(pattern, name)),
        None => true,
    }
}

fn subject_matches(identity: &Identity, subject: &str) -> bool {
    let Ok(subject) = SubjectRef::from_str(subject) else {
        return false;
    };
    match subject {
        SubjectRef::Anonymous => identity.anonymous,
        SubjectRef::Authenticated => !identity.anonymous,
        SubjectRef::User(value) => identity.subject == value,
        SubjectRef::Group(value) => identity.groups.iter().any(|group| group == &value),
        SubjectRef::Org(value) => identity.org.as_deref() == Some(value.as_str()),
        SubjectRef::Role(value) => identity.roles.iter().any(|role| role == &value),
        SubjectRef::Client(value) => identity.client_id.as_deref() == Some(value.as_str()),
    }
}

fn delegator_matches(delegator: &Delegator, subject: &str) -> bool {
    let Ok(subject) = SubjectRef::from_str(subject) else {
        return false;
    };
    match subject {
        SubjectRef::Anonymous => false,
        SubjectRef::Authenticated => true,
        SubjectRef::User(value) => delegator.sub == value,
        SubjectRef::Group(value) => delegator.groups.iter().any(|group| group == &value),
        SubjectRef::Org(value) => delegator.org.as_deref() == Some(value.as_str()),
        SubjectRef::Role(value) => delegator.roles.iter().any(|role| role == &value),
        SubjectRef::Client(_) => false,
    }
}

fn scope_allows(
    scopes: &[String],
    action: Action,
    org: &str,
    repo: Option<&str>,
    refname: Option<&str>,
) -> bool {
    scopes
        .iter()
        .any(|scope| single_scope_allows(scope, action, org, repo, refname))
}

fn single_scope_allows(
    scope: &str,
    action: Action,
    org: &str,
    repo: Option<&str>,
    refname: Option<&str>,
) -> bool {
    if !scope.contains(':') {
        return false;
    }

    if scope == "org:read" {
        return action == Action::OrgRead;
    }
    if scope == "org:manage" {
        return matches!(action, Action::OrgManage | Action::RunnerManage);
    }
    if scope == "repo:create" {
        return action == Action::RepoCreate;
    }
    if let Ok(parsed) = Action::from_str(scope) {
        return parsed == action;
    }

    if let Some(org_scope) = scope.strip_prefix("org:") {
        let Some((name, scope_suffix)) = org_scope.rsplit_once(':') else {
            return false;
        };
        if name != org {
            return false;
        }
        return scope_suffix == "read" && action == Action::OrgRead
            || scope_suffix == "manage"
                && matches!(action, Action::OrgManage | Action::RunnerManage);
    }

    let Some(repo_scope) = scope.strip_prefix("repo:") else {
        return false;
    };
    let Some((resource, scope_part)) = repo_scope.split_once(':') else {
        // Global repository scopes.
        return match repo_scope {
            "read" => matches!(action, Action::ContentsRead | Action::ReleaseRead),
            "write" => matches!(
                action,
                Action::ContentsRead
                    | Action::ContentsWrite
                    | Action::ReleaseRead
                    | Action::ReleaseWrite
                    | Action::RunnerExec
            ),
            "maintain" => matches!(
                action,
                Action::ContentsRead
                    | Action::ContentsWrite
                    | Action::RefForce
                    | Action::RefDelete
                    | Action::ReleaseRead
                    | Action::ReleaseWrite
                    | Action::RuleManage
                    | Action::RunnerExec
            ),
            "manage" => matches!(
                action,
                Action::RepoManage
                    | Action::ContentsRead
                    | Action::ReleaseRead
                    | Action::RuleManage
            ),
            _ => false,
        };
    };
    let Some((scope_org, scope_repo)) = resource.split_once('/') else {
        return false;
    };
    if scope_org != org || repo != Some(scope_repo) {
        return false;
    }
    let (scope_part, ref_pattern) = match scope_part.split_once('@') {
        Some((scope_part, pattern)) => (scope_part, Some(pattern)),
        None => (scope_part, None),
    };
    if let Some(pattern) = ref_pattern
        && refname.is_some_and(|name| !ref_matches(pattern, name))
    {
        return false;
    }
    scope_grants(scope_part, action)
}

fn scope_grants(scope_part: &str, action: Action) -> bool {
    match scope_part {
        "read" | "contents:read" => {
            matches!(action, Action::ContentsRead | Action::ReleaseRead)
        }
        "write" | "contents:write" => matches!(
            action,
            Action::ContentsRead
                | Action::ContentsWrite
                | Action::ReleaseRead
                | Action::ReleaseWrite
                | Action::RunnerExec
        ),
        "maintain" => matches!(
            action,
            Action::ContentsRead
                | Action::ContentsWrite
                | Action::RefForce
                | Action::RefDelete
                | Action::ReleaseRead
                | Action::ReleaseWrite
                | Action::RuleManage
                | Action::RunnerExec
        ),
        "manage" => matches!(
            action,
            Action::RepoManage | Action::ContentsRead | Action::ReleaseRead | Action::RuleManage
        ),
        other => Action::from_str(other).is_ok_and(|parsed| parsed == action),
    }
}

/// Glob matching for ref namespaces. `*` matches any run of characters,
/// including `/`; `?` matches one character.
pub fn ref_matches(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let mut previous = vec![false; name.len() + 1];
    previous[0] = true;
    for token in &pattern {
        let mut current = vec![false; name.len() + 1];
        if *token == '*' {
            current[0] = previous[0];
            for position in 1..=name.len() {
                current[position] = previous[position] || current[position - 1];
            }
        } else {
            for position in 1..=name.len() {
                let matched = *token == '?' || *token == name[position - 1];
                current[position] = matched && previous[position - 1];
            }
        }
        previous = current;
    }
    previous[name.len()]
}

/// Expand a visibility preset into bindings. Presets are policy data, not an
/// enum consulted by authorization.
pub fn visibility_bindings(preset: &VisibilityPreset) -> Vec<(&'static str, Action)> {
    match preset {
        VisibilityPreset::Public => vec![
            ("anonymous", Action::ContentsRead),
            ("anonymous", Action::ReleaseRead),
            ("authenticated", Action::ContentsRead),
            ("authenticated", Action::ReleaseRead),
        ],
        VisibilityPreset::Internal => vec![
            ("authenticated", Action::ContentsRead),
            ("authenticated", Action::ReleaseRead),
        ],
        VisibilityPreset::Private => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(subject: &str, scopes: &[&str]) -> Identity {
        Identity {
            subject: subject.to_string(),
            issuer: "https://idp.example".to_string(),
            name: None,
            email: None,
            preferred_username: None,
            picture_url: None,
            avatar_key: None,
            org: None,
            groups: Vec::new(),
            roles: Vec::new(),
            scopes: scopes.iter().map(|scope| (*scope).to_string()).collect(),
            client_id: Some("cli".to_string()),
            jti: Some("jti-1".to_string()),
            delegator: None,
            expires_at: Some(u64::MAX),
            anonymous: false,
        }
    }

    fn binding(subject: &str, action: Action, pattern: Option<&str>) -> BindingRecord {
        BindingRecord {
            id: 1,
            org_id: 1,
            repo_id: Some(1),
            subject: subject.to_string(),
            action: action.as_str().to_string(),
            ref_pattern: pattern.map(str::to_string),
            origin: "test".to_string(),
        }
    }

    fn repo() -> RepoRecord {
        RepoRecord {
            id: 1,
            org_id: 1,
            org: "acme".to_string(),
            name: "widget".to_string(),
            description: String::new(),
            storage_key: "repo-1".to_string(),
            visibility: "private".to_string(),
            default_branch: "refs/heads/main".to_string(),
            hidden: false,
            archived: false,
            immutable_releases: false,
            last_pushed_at: None,
            rules: Vec::new(),
        }
    }

    #[test]
    fn read_only_scope_cannot_write_even_with_owner_bindings() {
        let alice = identity("alice", &["repo:read"]);
        let bindings = [binding("user:alice", Action::ContentsWrite, None)];
        let decision = Policy::evaluate(
            &alice,
            &bindings,
            Action::ContentsWrite,
            "acme",
            Some(&repo()),
            Some("refs/heads/main"),
        );
        assert!(decision.is_err());
    }

    #[test]
    fn capability_tokens_authorize_directly_and_enforce_ref_bounds() {
        let job = identity(
            "job:7",
            &[
                "cap:grit:repo:acme/widget:contents:read?ref=refs/heads/main",
                "cap:grit:repo:acme/widget:contents:write?ref=refs/heads/feature/*",
            ],
        );
        assert!(
            Policy::evaluate(
                &job,
                &[],
                Action::ContentsRead,
                "acme",
                Some(&repo()),
                Some("refs/heads/main"),
            )
            .is_ok()
        );
        assert!(
            Policy::evaluate(
                &job,
                &[],
                Action::ContentsWrite,
                "acme",
                Some(&repo()),
                Some("refs/heads/feature/x"),
            )
            .is_ok()
        );
        assert!(
            Policy::evaluate(
                &job,
                &[],
                Action::ContentsWrite,
                "acme",
                Some(&repo()),
                Some("refs/heads/main"),
            )
            .is_err()
        );
        assert!(
            Policy::evaluate(
                &job,
                &[],
                Action::ReleaseWrite,
                "acme",
                Some(&repo()),
                Some("refs/heads/main"),
            )
            .is_err()
        );
    }

    #[test]
    fn denial_messages_use_action_and_token_scope_wording() {
        let reader = identity("alice", &["repo:read"]);
        let bindings = [binding("user:alice", Action::ContentsWrite, None)];
        let scope_denial = Policy::evaluate(
            &reader,
            &bindings,
            Action::ContentsWrite,
            "acme",
            Some(&repo()),
            Some("refs/heads/main"),
        )
        .expect_err("read scope cannot write");
        assert_eq!(
            scope_denial,
            "Token scope does not allow the action `contents:write` for acme/widget at `refs/heads/main`. Maybe you need a broader token scope."
        );

        let writer = identity("bob", &["repo:write"]);
        let binding_denial = Policy::evaluate(
            &writer,
            &[],
            Action::ContentsWrite,
            "acme",
            Some(&repo()),
            Some("refs/heads/main"),
        )
        .expect_err("missing binding denies write");
        assert_eq!(
            binding_denial,
            "Could not find the action `contents:write` for acme/widget at `refs/heads/main`. Maybe you need a stronger role preset."
        );

        let mut agent = identity("agent-7", &["repo:write"]);
        agent.delegator = Some(Delegator {
            sub: "alice".to_string(),
            org: None,
            groups: Vec::new(),
            roles: Vec::new(),
        });
        let delegator_bindings = [binding("user:agent-7", Action::ContentsWrite, None)];
        let delegator_denial = Policy::evaluate(
            &agent,
            &delegator_bindings,
            Action::ContentsWrite,
            "acme",
            Some(&repo()),
            Some("refs/heads/main"),
        )
        .expect_err("missing delegator binding denies write");
        assert_eq!(
            delegator_denial,
            "Could not find the action `contents:write` for delegator `alice` on acme/widget at `refs/heads/main`. Maybe the delegator needs a stronger role preset."
        );
    }

    #[test]
    fn write_scope_allows_normal_push_and_refuses_force_without_force_scope() {
        let bob = identity("bob", &["repo:write"]);
        let bindings = [binding("user:bob", Action::ContentsWrite, None)];
        assert!(
            Policy::evaluate(
                &bob,
                &bindings,
                Action::ContentsWrite,
                "acme",
                Some(&repo()),
                Some("refs/heads/main")
            )
            .is_ok()
        );
        assert!(
            Policy::evaluate(
                &bob,
                &bindings,
                Action::RefForce,
                "acme",
                Some(&repo()),
                Some("refs/heads/main")
            )
            .is_err()
        );
    }

    #[test]
    fn ref_scoped_scope_and_binding_both_bound_the_push() {
        let token = identity(
            "ci",
            &["repo:acme/widget:contents:write@refs/heads/feature/*"],
        );
        let bindings = [binding(
            "user:ci",
            Action::ContentsWrite,
            Some("refs/heads/feature/*"),
        )];
        assert!(
            Policy::evaluate(
                &token,
                &bindings,
                Action::ContentsWrite,
                "acme",
                Some(&repo()),
                Some("refs/heads/feature/add")
            )
            .is_ok()
        );
        assert!(
            Policy::evaluate(
                &token,
                &bindings,
                Action::ContentsWrite,
                "acme",
                Some(&repo()),
                Some("refs/heads/main")
            )
            .is_err()
        );
    }

    #[test]
    fn force_and_delete_are_separate_actions() {
        let maintainer = identity("m", &["repo:maintain"]);
        let bindings = [
            binding("user:m", Action::ContentsWrite, None),
            binding("user:m", Action::RefForce, None),
            binding("user:m", Action::RefDelete, None),
        ];
        assert!(
            Policy::evaluate(
                &maintainer,
                &bindings,
                Action::RefDelete,
                "acme",
                Some(&repo()),
                Some("refs/heads/main")
            )
            .is_ok()
        );
        let writer = identity("w", &["repo:write"]);
        let writer_bindings = [binding("user:w", Action::ContentsWrite, None)];
        assert!(
            Policy::evaluate(
                &writer,
                &writer_bindings,
                Action::RefForce,
                "acme",
                Some(&repo()),
                Some("refs/heads/main")
            )
            .is_err()
        );
    }

    #[test]
    fn delegation_intersects_both_subjects() {
        let mut agent = identity("agent-7", &["repo:write"]);
        agent.delegator = Some(Delegator {
            sub: "alice".to_string(),
            org: None,
            groups: Vec::new(),
            roles: Vec::new(),
        });
        let bindings = [
            binding("user:agent-7", Action::ContentsWrite, None),
            binding("user:alice", Action::ContentsWrite, None),
        ];
        assert!(
            Policy::evaluate(
                &agent,
                &bindings,
                Action::ContentsWrite,
                "acme",
                Some(&repo()),
                Some("refs/heads/main")
            )
            .is_ok()
        );

        let without_user = [binding("user:agent-7", Action::ContentsWrite, None)];
        assert!(
            Policy::evaluate(
                &agent,
                &without_user,
                Action::ContentsWrite,
                "acme",
                Some(&repo()),
                Some("refs/heads/main")
            )
            .is_err()
        );
    }

    #[test]
    fn visibility_presets_are_bindings() {
        let public = visibility_bindings(&VisibilityPreset::Public);
        assert_eq!(
            public,
            vec![
                ("anonymous", Action::ContentsRead),
                ("anonymous", Action::ReleaseRead),
                ("authenticated", Action::ContentsRead),
                ("authenticated", Action::ReleaseRead)
            ]
        );
        let internal = visibility_bindings(&VisibilityPreset::Internal);
        assert_eq!(
            internal,
            vec![
                ("authenticated", Action::ContentsRead),
                ("authenticated", Action::ReleaseRead)
            ]
        );
        assert!(visibility_bindings(&VisibilityPreset::Private).is_empty());

        let anonymous = Identity::anonymous();
        let bindings = [
            binding("anonymous", Action::ContentsRead, None),
            binding("authenticated", Action::ContentsRead, None),
        ];
        assert!(
            Policy::evaluate(
                &anonymous,
                &bindings,
                Action::ContentsRead,
                "acme",
                Some(&repo()),
                None
            )
            .is_ok()
        );
        assert!(
            Policy::evaluate(
                &anonymous,
                &bindings,
                Action::ContentsWrite,
                "acme",
                Some(&repo()),
                None
            )
            .is_err()
        );

        let alice = identity("alice", &["repo:read"]);
        assert!(
            Policy::evaluate(
                &alice,
                &bindings,
                Action::ContentsRead,
                "acme",
                Some(&repo()),
                None
            )
            .is_ok()
        );
    }

    #[test]
    fn runner_actions_follow_writer_maintainer_and_org_manage_scopes() {
        for scope in ["repo:write", "repo:maintain"] {
            assert!(
                Policy::scope_allows(&[scope.to_string()], Action::RunnerExec, "acme", None, None),
                "{scope} should allow runner:exec"
            );
            assert!(
                !Policy::scope_allows(
                    &[scope.to_string()],
                    Action::RunnerManage,
                    "acme",
                    None,
                    None
                ),
                "{scope} should not allow runner:manage"
            );
        }
        for scope in [
            "repo:acme/widget:write",
            "repo:acme/widget:maintain",
            "repo:acme/widget:runner:exec",
        ] {
            assert!(
                Policy::scope_allows(
                    &[scope.to_string()],
                    Action::RunnerExec,
                    "acme",
                    Some("widget"),
                    None
                ),
                "{scope} should allow runner:exec on acme/widget"
            );
        }
        assert!(
            !Policy::scope_allows(
                &["repo:acme/widget:write".to_string()],
                Action::RunnerExec,
                "acme",
                Some("other"),
                None
            ),
            "repository-specific runner:exec scope stays within its repository"
        );
        for scope in [
            "org:manage",
            "org:acme:manage",
            "runner:manage",
            "runner:exec",
        ] {
            let action = if scope == "runner:exec" {
                Action::RunnerExec
            } else {
                Action::RunnerManage
            };
            assert!(
                Policy::scope_allows(&[scope.to_string()], action, "acme", None, None),
                "{scope} should allow {action}"
            );
        }
        assert!(
            !Policy::scope_allows(
                &["org:acme:manage".to_string()],
                Action::RunnerManage,
                "other",
                None,
                None
            ),
            "organisation-scoped runner:manage stays within its organisation"
        );
        assert!(
            !Policy::scope_allows(
                &["repo:manage".to_string()],
                Action::RunnerManage,
                "acme",
                None,
                None
            ),
            "repo:manage is repository settings scope, not runner definition management"
        );
    }

    #[test]
    fn glob_matches_namespaces() {
        assert!(ref_matches("refs/heads/feature/*", "refs/heads/feature/a"));
        assert!(!ref_matches("refs/heads/feature/*", "refs/heads/main"));
        assert!(ref_matches("refs/tags/v?", "refs/tags/v1"));
        assert!(!ref_matches("refs/tags/v?", "refs/tags/v10"));
        assert!(ref_matches("*", "refs/heads/main"));
    }
}
