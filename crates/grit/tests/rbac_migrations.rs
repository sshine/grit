mod common;

use std::sync::Arc;

use anyhow::{Result, anyhow};
use common::{Harness, make_simple_repo};
use grit::config_files::{self, CURRENT_SCHEMA_VERSION, ROOT_CONFIG_FILE, ROOT_ORG};
use grit::enroute::CommitIdentity;
use grit::model::{Action, VisibilityPreset};
use grit::store::{BootstrapBinding, BootstrapConfig, Store};

fn old_owner_actions() -> Vec<&'static str> {
    vec![
        "org:read",
        "org:manage",
        "repo:create",
        "repo:manage",
        "contents:read",
        "contents:write",
        "ref:force",
        "ref:delete",
    ]
}

#[tokio::test]
async fn startup_role_migration_upgrades_old_preset_bundles_and_bumps_schema_version() -> Result<()>
{
    let harness = Harness::new()?;
    let mut bindings = old_owner_actions()
        .into_iter()
        .map(|action| BootstrapBinding {
            org: "acme".to_string(),
            repo: None,
            subject: "user:alice".to_string(),
            action: action.to_string(),
            ref_pattern: None,
        })
        .collect::<Vec<_>>();
    for action in ["contents:read", "contents:write"] {
        bindings.push(BootstrapBinding {
            org: "acme".to_string(),
            repo: None,
            subject: "user:bob".to_string(),
            action: action.to_string(),
            ref_pattern: None,
        });
    }
    let bootstrap = BootstrapConfig {
        orgs: vec!["acme".to_string()],
        bindings,
    };
    harness.state.gitops.initialize(Some(&bootstrap)).await?;

    let org = harness
        .store
        .find_org("acme")?
        .ok_or_else(|| anyhow!("acme missing"))?;
    let org_actions = |subject: &str| -> Result<Vec<String>> {
        let mut actions = harness
            .store
            .list_bindings_for_org(org.id)?
            .into_iter()
            .filter(|binding| binding.subject == subject && binding.repo_id.is_none())
            .map(|binding| binding.action)
            .collect::<Vec<_>>();
        actions.sort();
        Ok(actions)
    };
    assert!(!org_actions("user:alice")?.contains(&"release:read".to_string()));
    assert!(!org_actions("user:bob")?.contains(&"release:write".to_string()));

    // Simulate a configuration written by a version before RBAC migrations.
    let root_org = harness
        .store
        .find_org(ROOT_ORG)?
        .ok_or_else(|| anyhow!("root org missing"))?;
    let root_repo = harness
        .store
        .find_repo(ROOT_ORG, config_files::CONFIG_REPO)?
        .ok_or_else(|| anyhow!("root config repo missing"))?;
    let (head, mut root_files) = harness.state.gitops.load_files(&root_repo).await?;
    let mut root_config = config_files::parse_root_config(
        root_files
            .get(ROOT_CONFIG_FILE)
            .ok_or_else(|| anyhow!("root config.toml missing"))?,
    )
    .map_err(|error| anyhow!(error))?;
    root_config.schema_version = 0;
    root_files.insert(
        ROOT_CONFIG_FILE.to_string(),
        config_files::render_root_config(&root_config).map_err(|error| anyhow!(error))?,
    );
    harness
        .state
        .gitops
        .commit_tree(
            &root_org,
            &root_repo,
            head.as_deref(),
            &root_files,
            false,
            "Simulate pre-migration config",
            &CommitIdentity {
                name: "test".to_string(),
                email: "test@example.test".to_string(),
            },
        )
        .await?;

    harness.state.gitops.initialize(None).await?;
    let alice = org_actions("user:alice")?;
    assert!(alice.contains(&"release:read".to_string()));
    assert!(alice.contains(&"release:write".to_string()));
    assert!(alice.contains(&"rule:manage".to_string()));
    assert!(alice.contains(&"runner:exec".to_string()));
    assert!(alice.contains(&"runner:manage".to_string()));
    let bob = org_actions("user:bob")?;
    assert!(bob.contains(&"release:read".to_string()));
    assert!(bob.contains(&"release:write".to_string()));
    assert!(bob.contains(&"runner:exec".to_string()));
    assert!(!bob.contains(&"runner:manage".to_string()));
    assert!(alice.contains(&"org:manage".to_string()));

    let (_, root_files) = harness.state.gitops.load_files(&root_repo).await?;
    let root_config = config_files::parse_root_config(
        root_files
            .get(ROOT_CONFIG_FILE)
            .ok_or_else(|| anyhow!("root config.toml missing"))?,
    )
    .map_err(|error| anyhow!(error))?;
    assert_eq!(root_config.schema_version, CURRENT_SCHEMA_VERSION);

    // A second startup is a no-op.
    let org_config_repo = harness
        .store
        .find_repo("acme", config_files::CONFIG_REPO)?
        .ok_or_else(|| anyhow!("acme config missing"))?;
    let org_commits = harness.backend.commits(&org_config_repo.storage_key).len();
    let root_commits = harness.backend.commits(&root_repo.storage_key).len();
    harness.state.gitops.initialize(None).await?;
    assert_eq!(
        harness.backend.commits(&org_config_repo.storage_key).len(),
        org_commits
    );
    assert_eq!(
        harness.backend.commits(&root_repo.storage_key).len(),
        root_commits
    );
    Ok(())
}

#[tokio::test]
async fn startup_reconciles_stale_visibility_preset_bindings() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let db_path = directory.path().join("grit.db");
    let store = Arc::new(Store::open(&db_path)?);
    let harness = Harness::from_store(store.clone())?;
    let (org, repo) = make_simple_repo(&store, "widget", VisibilityPreset::Public)?;
    let preset_before = store
        .list_bindings_for_repo(org.id, repo.id)?
        .into_iter()
        .filter(|binding| {
            binding.origin == "preset:public"
                && binding.action == "release:read"
                && binding.subject == "anonymous"
        })
        .count();
    assert_eq!(preset_before, 1);

    let connection = rusqlite::Connection::open(&db_path)?;
    connection.execute(
        "DELETE FROM bindings
         WHERE org_id = ?1 AND repo_id = ?2 AND origin = 'preset:public'
           AND action = 'release:read' AND subject = 'anonymous'",
        rusqlite::params![org.id, repo.id],
    )?;
    drop(connection);
    assert!(
        !store
            .list_bindings_for_repo(org.id, repo.id)?
            .iter()
            .any(|binding| {
                binding.origin == "preset:public"
                    && binding.action == "release:read"
                    && binding.subject == "anonymous"
            })
    );

    // Startup reprojects `_config` and heals the materialized preset rows.
    harness.state.gitops.initialize(None).await?;
    let bindings = store.list_bindings_for_repo(org.id, repo.id)?;
    assert!(bindings.iter().any(|binding| {
        binding.origin == "preset:public"
            && binding.action == "release:read"
            && binding.subject == "anonymous"
    }));
    assert!(bindings.iter().any(|binding| {
        binding.origin == "preset:public"
            && binding.action == "release:read"
            && binding.subject == "authenticated"
    }));
    assert!(bindings.iter().any(|binding| {
        binding.origin == "preset:public" && binding.action == Action::ContentsRead.as_str()
    }));
    Ok(())
}
