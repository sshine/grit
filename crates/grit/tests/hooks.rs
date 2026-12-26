mod common;

use anyhow::{Result, anyhow};
use common::{
    Harness, add_binding, authorize, authorize_context, denied, grant_repo_owner, granted,
    identity, make_simple_repo, pre_receive, ref_command, visible_refs,
};
use grit::enroute::RefView;
use grit::model::{Action, Identity, VisibilityPreset};
use grit::proto::enroute::hook::v1alpha1 as hook;
use grit::rules::{RuleEnforcement, RuleSpec};

#[tokio::test]
async fn authorize_hook_grants_and_denies_requests() -> Result<()> {
    let harness = Harness::new()?;
    let (_org, widget) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    let org = harness
        .store
        .find_org("acme")?
        .ok_or_else(|| anyhow!("acme org missing"))?;
    add_binding(
        &harness.store,
        &org,
        Some(&widget),
        "user:alice",
        Action::ContentsRead,
        None,
    )?;
    add_binding(
        &harness.store,
        &org,
        Some(&widget),
        "user:bob",
        Action::ContentsRead,
        None,
    )?;
    add_binding(
        &harness.store,
        &org,
        Some(&widget),
        "user:bob",
        Action::ContentsWrite,
        None,
    )?;
    let (_pub_org, pub_repo) = make_simple_repo(&harness.store, "pub", VisibilityPreset::Public)?;

    let alice = authorize(
        &harness,
        "/acme/widget",
        Some("alice-read"),
        hook::Access::Read,
    )
    .await?;
    let grant = granted(&alice)?;
    assert_eq!(
        grant.repo.as_ref().map(|repo| repo.key.as_str()),
        Some(widget.storage_key.as_str())
    );
    assert_eq!(grant.actor, "alice");
    assert!(!grant.context.is_empty());
    let context_identity: Identity = serde_json::from_slice(&grant.context)?;
    assert_eq!(context_identity.subject, "alice");
    assert!(!context_identity.anonymous);

    let bob = authorize(
        &harness,
        "/acme/widget.git",
        Some("bob-write"),
        hook::Access::Write,
    )
    .await?;
    let bob_grant = granted(&bob)?;
    assert_eq!(
        bob_grant.repo.as_ref().map(|repo| repo.key.as_str()),
        Some(widget.storage_key.as_str())
    );
    assert_eq!(bob_grant.actor, "bob");

    let anonymous = authorize(&harness, "/acme/pub", None, hook::Access::Read).await?;
    let anonymous_grant = granted(&anonymous)?;
    assert_eq!(
        anonymous_grant.repo.as_ref().map(|repo| repo.key.as_str()),
        Some(pub_repo.storage_key.as_str())
    );
    assert_eq!(anonymous_grant.actor, "anonymous");
    assert!(!anonymous_grant.context.is_empty());

    let anonymous_write = authorize(&harness, "/acme/pub", None, hook::Access::Write).await?;
    let denial = denied(&anonymous_write)?;
    assert_eq!(denial.denial, hook::Denial::Unauthorized as i32);
    let challenge = denial
        .challenge
        .as_ref()
        .ok_or_else(|| anyhow!("unauthorized denial is missing a challenge"))?;
    assert!(challenge.www_authenticate.contains("Basic"));
    assert!(!challenge.help.is_empty());

    let invalid = authorize(&harness, "/acme/pub", Some("bogus"), hook::Access::Read).await?;
    let denial = denied(&invalid)?;
    assert_eq!(denial.denial, hook::Denial::Unauthorized as i32);
    assert!(
        denial
            .challenge
            .as_ref()
            .is_some_and(|challenge| challenge.www_authenticate.contains("Basic"))
    );

    let forbidden = authorize(
        &harness,
        "/acme/widget",
        Some("alice-read"),
        hook::Access::Write,
    )
    .await?;
    let denial = denied(&forbidden)?;
    assert_eq!(denial.denial, hook::Denial::Forbidden as i32);
    assert!(denial.challenge.is_none());

    let private_anonymous = authorize(&harness, "/acme/widget", None, hook::Access::Read).await?;
    let denial = denied(&private_anonymous)?;
    assert_eq!(denial.denial, hook::Denial::Unauthorized as i32);
    assert!(denial.challenge.is_some());

    let _ = make_simple_repo(&harness.store, "locked", VisibilityPreset::Private)?;
    let locked = authorize(
        &harness,
        "/acme/locked",
        Some("alice-read"),
        hook::Access::Read,
    )
    .await?;
    assert_eq!(denied(&locked)?.denial, hook::Denial::Forbidden as i32);

    for path in ["/acme/missing", "/missing/widget"] {
        let response = authorize(&harness, path, Some("alice-read"), hook::Access::Read).await?;
        assert_eq!(
            denied(&response)?.denial,
            hook::Denial::NotFound as i32,
            "path {path}"
        );
    }

    let unspecified = authorize(
        &harness,
        "/acme/pub",
        Some("alice-read"),
        hook::Access::Unspecified,
    )
    .await?;
    assert_eq!(denied(&unspecified)?.denial, hook::Denial::NotFound as i32);

    Ok(())
}

#[tokio::test]
async fn owner_bindings_cannot_override_read_only_token_scope() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    grant_repo_owner(&harness.store, &org, &repo, "user:alice")?;

    let write_authorize = authorize(
        &harness,
        "/acme/widget",
        Some("alice-read"),
        hook::Access::Write,
    )
    .await?;
    assert_eq!(
        denied(&write_authorize)?.denial,
        hook::Denial::Forbidden as i32
    );

    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("alice-read"),
        hook::Access::Read,
    )
    .await?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let response = pre_receive(
        &harness,
        &repo.storage_key,
        context,
        vec![ref_command(
            "refs/heads/main",
            Some(&old),
            Some(&new),
            false,
        )],
    )
    .await?;
    assert_eq!(response.judgements.len(), 1);
    let judgement = &response.judgements[0];
    assert_eq!(judgement.refname, "refs/heads/main");
    assert_eq!(judgement.judgement, hook::Judgement::Refuse as i32);
    assert!(judgement.reason.contains("scope"));
    assert!(!judgement.reason.is_empty());

    Ok(())
}

#[tokio::test]
async fn fine_grained_scope_and_binding_intersect_on_ref_patterns() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:ci",
        Action::ContentsWrite,
        Some("refs/heads/feature/*"),
    )?;

    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("ci-branch"),
        hook::Access::Write,
    )
    .await?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let commands = vec![
        ref_command("refs/heads/feature/add", Some(&old), Some(&new), false),
        ref_command("refs/heads/main", Some(&old), Some(&new), false),
    ];

    let response = pre_receive(
        &harness,
        &repo.storage_key,
        context.clone(),
        commands.clone(),
    )
    .await?;
    assert_eq!(response.judgements.len(), commands.len());
    for (judgement, command) in response.judgements.iter().zip(&commands) {
        assert_eq!(judgement.refname, command.refname);
        assert!(
            judgement.judgement == hook::Judgement::Allow as i32
                || judgement.judgement == hook::Judgement::Refuse as i32,
            "command {} has no judgement",
            command.refname
        );
    }
    let feature = &response.judgements[0];
    assert_eq!(feature.judgement, hook::Judgement::Allow as i32);
    assert!(feature.reason.is_empty());
    let main = &response.judgements[1];
    assert_eq!(main.judgement, hook::Judgement::Refuse as i32);
    assert!(!main.reason.trim().is_empty());
    assert!(main.reason.contains("refs/heads/main"));

    harness
        .verifier
        .insert("ci-global-write", identity("ci", &["repo:write"]));
    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("ci-global-write"),
        hook::Access::Write,
    )
    .await?;
    let response = pre_receive(
        &harness,
        &repo.storage_key,
        context,
        vec![
            ref_command("refs/heads/feature/add", Some(&old), Some(&new), false),
            ref_command("refs/heads/main", Some(&old), Some(&new), false),
        ],
    )
    .await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32
    );
    assert_eq!(
        response.judgements[1].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(
        response.judgements[1]
            .reason
            .contains("Could not find the action `contents:write`")
    );
    assert!(!response.judgements[1].reason.is_empty());

    Ok(())
}

#[tokio::test]
async fn force_push_and_delete_require_dedicated_bindings() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:maintainer",
        Action::ContentsWrite,
        None,
    )?;

    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let commands = || {
        vec![
            ref_command("refs/heads/main", Some(&old), Some(&new), false),
            ref_command("refs/heads/main", Some(&old), Some(&new), true),
            ref_command("refs/heads/old", Some(&old), None, false),
        ]
    };

    let response = pre_receive(&harness, &repo.storage_key, context.clone(), commands()).await?;
    assert_eq!(response.judgements.len(), 3);
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32
    );
    assert_eq!(
        response.judgements[1].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(!response.judgements[1].reason.is_empty());
    assert_eq!(
        response.judgements[2].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(!response.judgements[2].reason.is_empty());

    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:maintainer",
        Action::RefForce,
        None,
    )?;
    let response = pre_receive(&harness, &repo.storage_key, context.clone(), commands()).await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32
    );
    assert_eq!(
        response.judgements[1].judgement,
        hook::Judgement::Allow as i32
    );
    assert_eq!(
        response.judgements[2].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(!response.judgements[2].reason.is_empty());

    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:maintainer",
        Action::RefDelete,
        None,
    )?;
    let response = pre_receive(&harness, &repo.storage_key, context.clone(), commands()).await?;
    for judgement in &response.judgements {
        assert_eq!(judgement.judgement, hook::Judgement::Allow as i32);
        assert!(judgement.reason.is_empty());
    }

    let (_scope_org, scope_repo) =
        make_simple_repo(&harness.store, "scope", VisibilityPreset::Private)?;
    for action in [Action::ContentsWrite, Action::RefForce, Action::RefDelete] {
        add_binding(
            &harness.store,
            &org,
            Some(&scope_repo),
            "user:bob",
            action,
            None,
        )?;
    }
    let bob_context = authorize_context(
        &harness,
        "/acme/scope",
        Some("bob-write"),
        hook::Access::Write,
    )
    .await?;
    let response = pre_receive(&harness, &scope_repo.storage_key, bob_context, commands()).await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32
    );
    assert_eq!(
        response.judgements[1].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(!response.judgements[1].reason.is_empty());
    assert_eq!(
        response.judgements[2].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(!response.judgements[2].reason.is_empty());

    Ok(())
}

#[tokio::test]
async fn expired_context_refuses_commands() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::ContentsWrite,
        None,
    )?;

    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("expired"),
        hook::Access::Write,
    )
    .await?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let response = pre_receive(
        &harness,
        &repo.storage_key,
        context,
        vec![ref_command(
            "refs/heads/main",
            Some(&old),
            Some(&new),
            false,
        )],
    )
    .await?;
    assert_eq!(response.judgements.len(), 1);
    let judgement = &response.judgements[0];
    assert_eq!(judgement.judgement, hook::Judgement::Refuse as i32);
    assert!(judgement.reason.contains("expired"));
    assert!(!judgement.reason.is_empty());

    Ok(())
}

#[tokio::test]
async fn delegated_agent_requires_bindings_for_agent_and_delegator() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:agent-7",
        Action::ContentsWrite,
        None,
    )?;

    let only_agent = authorize(
        &harness,
        "/acme/widget",
        Some("delegated-agent"),
        hook::Access::Write,
    )
    .await?;
    assert_eq!(denied(&only_agent)?.denial, hook::Denial::Forbidden as i32);

    let alice_binding = add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::ContentsWrite,
        None,
    )?;
    let both = authorize(
        &harness,
        "/acme/widget",
        Some("delegated-agent"),
        hook::Access::Write,
    )
    .await?;
    let grant = granted(&both)?;
    assert_eq!(grant.actor, "agent-7");
    let context = grant.context.clone();

    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let allowed = pre_receive(
        &harness,
        &repo.storage_key,
        context.clone(),
        vec![ref_command(
            "refs/heads/main",
            Some(&old),
            Some(&new),
            false,
        )],
    )
    .await?;
    assert_eq!(
        allowed.judgements[0].judgement,
        hook::Judgement::Allow as i32
    );

    assert!(
        harness
            .store
            .delete_binding(org.id, Some(repo.id), alice_binding.id)?
    );
    let refused = pre_receive(
        &harness,
        &repo.storage_key,
        context,
        vec![ref_command(
            "refs/heads/main",
            Some(&old),
            Some(&new),
            false,
        )],
    )
    .await?;
    assert_eq!(
        refused.judgements[0].judgement,
        hook::Judgement::Refuse as i32
    );
    assert!(refused.judgements[0].reason.contains("delegator"));
    assert!(!refused.judgements[0].reason.is_empty());

    Ok(())
}

#[tokio::test]
async fn visible_refs_filters_by_binding_ref_pattern() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:bob",
        Action::ContentsRead,
        Some("refs/heads/feature/*"),
    )?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:bob",
        Action::ContentsWrite,
        Some("refs/heads/feature/*"),
    )?;

    let refnames = [
        "refs/heads/main",
        "refs/heads/feature/login",
        "refs/tags/v1.0.0",
    ];
    let expected = vec!["refs/heads/feature/login".to_string()];

    let read_context = authorize_context(
        &harness,
        "/acme/widget",
        Some("bob-write"),
        hook::Access::Read,
    )
    .await?;
    let read_visible = visible_refs(
        &harness,
        &repo.storage_key,
        read_context,
        hook::Access::Read,
        &refnames,
    )
    .await?;
    assert_eq!(read_visible.refnames, expected);

    let write_context = authorize_context(
        &harness,
        "/acme/widget",
        Some("bob-write"),
        hook::Access::Write,
    )
    .await?;
    let write_visible = visible_refs(
        &harness,
        &repo.storage_key,
        write_context,
        hook::Access::Write,
        &refnames,
    )
    .await?;
    assert_eq!(write_visible.refnames, expected);

    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:ci",
        Action::ContentsWrite,
        Some("refs/heads/feature/*"),
    )?;
    let ci_context = authorize_context(
        &harness,
        "/acme/widget",
        Some("ci-branch"),
        hook::Access::Write,
    )
    .await?;
    let ci_write = visible_refs(
        &harness,
        &repo.storage_key,
        ci_context.clone(),
        hook::Access::Write,
        &refnames,
    )
    .await?;
    assert_eq!(ci_write.refnames, expected);
    let ci_read = visible_refs(
        &harness,
        &repo.storage_key,
        ci_context,
        hook::Access::Read,
        &refnames,
    )
    .await?;
    assert!(ci_read.refnames.is_empty());

    let missing_context = authorize_context(
        &harness,
        "/acme/widget",
        Some("bob-write"),
        hook::Access::Read,
    )
    .await?;
    let missing = visible_refs(
        &harness,
        "repo-missing",
        missing_context,
        hook::Access::Read,
        &refnames,
    )
    .await?;
    assert!(missing.refnames.is_empty());

    Ok(())
}

#[tokio::test]
async fn immutable_releases_refuse_updating_or_deleting_published_tag_refs() -> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    common::grant_repo_owner(&harness.store, &org, &repo, "user:maintainer")?;
    harness.store.set_repo_immutable_releases(repo.id, true)?;
    harness.store.create_release(
        repo.id,
        "v1.0.0",
        "Published release",
        "",
        false,
        false,
        &"3".repeat(40),
        "alice",
        "Alice",
        1_700_000_000,
    )?;
    harness.store.create_release(
        repo.id,
        "v2.0.0",
        "Draft release",
        "",
        true,
        false,
        &"4".repeat(40),
        "alice",
        "Alice",
        1_700_000_001,
    )?;
    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let commands = vec![
        ref_command("refs/tags/v1.0.0", Some(&old), Some(&new), false),
        ref_command("refs/tags/v1.0.0", Some(&old), Some(&new), true),
        ref_command("refs/tags/v1.0.0", Some(&old), None, false),
        ref_command("refs/tags/v2.0.0", Some(&old), Some(&new), false),
        ref_command("refs/tags/v2.0.0", Some(&old), None, false),
        ref_command("refs/tags/v9.0.0", None, Some(&new), false),
        ref_command("refs/heads/main", Some(&old), Some(&new), false),
    ];
    let response = pre_receive(
        &harness,
        &repo.storage_key,
        context.clone(),
        commands.clone(),
    )
    .await?;
    assert_eq!(response.judgements.len(), commands.len());
    for index in 0..3 {
        let judgement = &response.judgements[index];
        assert_eq!(
            judgement.judgement,
            hook::Judgement::Refuse as i32,
            "published tag update/delete must be refused at index {index}"
        );
        assert!(
            judgement.reason.contains("immutable"),
            "{}",
            judgement.reason
        );
        assert!(judgement.reason.contains("v1.0.0"), "{}", judgement.reason);
    }
    for index in 3..commands.len() {
        let judgement = &response.judgements[index];
        assert_eq!(
            judgement.judgement,
            hook::Judgement::Allow as i32,
            "draft tags, new tags and branches must remain allowed at index {index}: {}",
            judgement.reason
        );
    }

    harness.store.set_repo_immutable_releases(repo.id, false)?;
    let response = pre_receive(&harness, &repo.storage_key, context, commands).await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32
    );
    assert_eq!(
        response.judgements[2].judgement,
        hook::Judgement::Allow as i32
    );
    Ok(())
}

#[tokio::test]
async fn immutable_releases_lock_nested_special_tags_even_for_privileged_owners_and_rules_still_apply()
-> Result<()> {
    let harness = Harness::new()?;
    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    grant_repo_owner(&harness.store, &org, &repo, "user:maintainer")?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:maintainer",
        Action::RuleManage,
        None,
    )?;
    add_binding(
        &harness.store,
        &org,
        None,
        "user:maintainer",
        Action::OrgManage,
        None,
    )?;
    harness.store.set_repo_immutable_releases(repo.id, true)?;
    harness.store.set_repo_rules(
        repo.id,
        &[RuleSpec {
            name: "rules-only-lock".to_string(),
            enforcement: RuleEnforcement::Active,
            tag_patterns: vec!["rules-only/*".to_string()],
            restrict_updates: true,
            restrict_deletions: true,
            ..RuleSpec::default()
        }],
    )?;

    harness.backend.set_refs(
        vec![
            RefView {
                name: "refs/heads/main".to_string(),
                object_id: "1".repeat(40),
                updated_at: Some(1_700_000_000),
            },
            RefView {
                name: "refs/tags/release/v1.0+rc#1".to_string(),
                object_id: "3".repeat(40),
                updated_at: Some(1_700_000_001),
            },
            RefView {
                name: "refs/tags/releases/v2.0.0".to_string(),
                object_id: "4".repeat(40),
                updated_at: Some(1_700_000_002),
            },
            RefView {
                name: "refs/tags/rules-only/blocked".to_string(),
                object_id: "5".repeat(40),
                updated_at: Some(1_700_000_003),
            },
        ],
        "refs/heads/main",
    );
    harness.store.create_release(
        repo.id,
        "release/v1.0+rc#1",
        "Published special tag",
        "",
        false,
        true,
        &"3".repeat(40),
        "alice",
        "Alice",
        1_700_000_000,
    )?;
    harness.store.create_release(
        repo.id,
        "releases/v2.0.0",
        "Draft nested tag",
        "",
        true,
        false,
        &"4".repeat(40),
        "alice",
        "Alice",
        1_700_000_001,
    )?;

    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("maintainer"),
        hook::Access::Write,
    )
    .await?;
    let old = "a".repeat(40);
    let new = "b".repeat(40);
    let generated = "c".repeat(40);
    let commands = vec![
        // Locked by the published release on a nested tag with special chars.
        ref_command("refs/tags/release/v1.0+rc#1", Some(&old), Some(&new), false),
        ref_command("refs/tags/release/v1.0+rc#1", Some(&old), Some(&new), true),
        ref_command("refs/tags/release/v1.0+rc#1", Some(&old), None, false),
        // Draft releases remain mutable even on nested tags.
        ref_command("refs/tags/releases/v2.0.0", Some(&old), Some(&new), false),
        ref_command("refs/tags/releases/v2.0.0", Some(&old), None, false),
        // New tags are allowed.
        ref_command("refs/tags/release/v1.0+rc#2", None, Some(&generated), false),
        // Rules still apply to non-release tags and cannot be bypassed.
        ref_command(
            "refs/tags/rules-only/blocked",
            Some(&old),
            Some(&new),
            false,
        ),
        ref_command("refs/tags/rules-only/blocked", Some(&old), None, false),
        ref_command("refs/heads/main", Some(&old), Some(&new), false),
    ];
    let response = pre_receive(
        &harness,
        &repo.storage_key,
        context.clone(),
        commands.clone(),
    )
    .await?;
    assert_eq!(response.judgements.len(), commands.len());
    for index in 0..3 {
        let judgement = &response.judgements[index];
        assert_eq!(
            judgement.judgement,
            hook::Judgement::Refuse as i32,
            "published nested tag action {index} must be refused: {}",
            judgement.reason
        );
        assert!(
            judgement.reason.contains("immutable"),
            "{}",
            judgement.reason
        );
        assert!(
            judgement.reason.contains("refs/tags/release/v1.0+rc#1"),
            "{}",
            judgement.reason
        );
        assert!(
            judgement.reason.contains("release/v1.0+rc#1"),
            "{}",
            judgement.reason
        );
    }
    for index in 3..6 {
        assert_eq!(
            response.judgements[index].judgement,
            hook::Judgement::Allow as i32,
            "draft/new tag action {index} should be allowed: {}",
            response.judgements[index].reason
        );
    }
    for index in 6..8 {
        let judgement = &response.judgements[index];
        assert_eq!(
            judgement.judgement,
            hook::Judgement::Refuse as i32,
            "rule action {index} must be refused: {}",
            judgement.reason
        );
        assert!(
            judgement.reason.contains("rules-only-lock"),
            "{}",
            judgement.reason
        );
        assert!(
            judgement.reason.contains("refs/tags/rules-only/blocked"),
            "{}",
            judgement.reason
        );
    }
    assert_eq!(
        response.judgements[8].judgement,
        hook::Judgement::Allow as i32,
        "{}",
        response.judgements[8].reason
    );

    // Even an owner with rule:manage cannot bypass a rule, and disabling
    // immutability unlocks the previously published tag while rules remain.
    harness.store.set_repo_immutable_releases(repo.id, false)?;
    let response = pre_receive(&harness, &repo.storage_key, context, commands).await?;
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32,
        "{}",
        response.judgements[0].reason
    );
    assert_eq!(
        response.judgements[2].judgement,
        hook::Judgement::Allow as i32,
        "{}",
        response.judgements[2].reason
    );
    for index in 6..8 {
        assert_eq!(
            response.judgements[index].judgement,
            hook::Judgement::Refuse as i32,
            "rules must continue to refuse at index {index}"
        );
    }
    Ok(())
}
