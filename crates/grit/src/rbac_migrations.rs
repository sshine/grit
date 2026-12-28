//! Versioned migrations for persisted RBAC role-preset bindings.
//!
//! Visibility presets are derived from repositories and reconciled
//! automatically when `_config` is projected. Role presets, however, are
//! materialized as explicit action bindings in `_config` files. When a role
//! preset gains or loses actions, existing binding bundles that still match
//! the old preset snapshot must be upgraded. Each change appends a
//! `RolePresetMigration` here; startup applies them in order when the root
//! `schema_version` is behind `config_files::CURRENT_SCHEMA_VERSION`.

use std::collections::BTreeMap;

use crate::config_files::{self, BindingSpec, ORG_FILE, ROOT_ORG_TEMPLATE_FILE};
use crate::model::Action;

pub struct RolePresetMigration {
    /// Stable human-readable migration identifier.
    pub id: &'static str,
    /// Role preset being changed.
    pub role: &'static str,
    /// Exact action bundle the preset had before this migration.
    pub from: &'static [Action],
    /// Exact action bundle the preset has after this migration.
    pub to: &'static [Action],
}

const OLD_READER: &[Action] = &[Action::ContentsRead];
const NEW_READER: &[Action] = &[Action::ContentsRead, Action::ReleaseRead];

const OLD_WRITER: &[Action] = &[Action::ContentsRead, Action::ContentsWrite];
const NEW_WRITER: &[Action] = &[
    Action::ContentsRead,
    Action::ContentsWrite,
    Action::ReleaseRead,
    Action::ReleaseWrite,
];

const OLD_MAINTAINER: &[Action] = &[
    Action::ContentsRead,
    Action::ContentsWrite,
    Action::RefForce,
    Action::RefDelete,
    Action::RepoManage,
];
const NEW_MAINTAINER: &[Action] = &[
    Action::ContentsRead,
    Action::ContentsWrite,
    Action::RefForce,
    Action::RefDelete,
    Action::RepoManage,
    Action::ReleaseRead,
    Action::ReleaseWrite,
];

const OLD_OWNER: &[Action] = &[
    Action::OrgRead,
    Action::OrgManage,
    Action::RepoCreate,
    Action::RepoManage,
    Action::ContentsRead,
    Action::ContentsWrite,
    Action::RefForce,
    Action::RefDelete,
];
const NEW_OWNER: &[Action] = &[
    Action::OrgRead,
    Action::OrgManage,
    Action::RepoCreate,
    Action::RepoManage,
    Action::ContentsRead,
    Action::ContentsWrite,
    Action::RefForce,
    Action::RefDelete,
    Action::ReleaseRead,
    Action::ReleaseWrite,
];

const RULES_MAINTAINER: &[Action] = &[
    Action::ContentsRead,
    Action::ContentsWrite,
    Action::RefForce,
    Action::RefDelete,
    Action::RepoManage,
    Action::ReleaseRead,
    Action::ReleaseWrite,
    Action::RuleManage,
];
const RULES_OWNER: &[Action] = &[
    Action::OrgRead,
    Action::OrgManage,
    Action::RepoCreate,
    Action::RepoManage,
    Action::ContentsRead,
    Action::ContentsWrite,
    Action::RefForce,
    Action::RefDelete,
    Action::ReleaseRead,
    Action::ReleaseWrite,
    Action::RuleManage,
];

const RUNNER_WRITER: &[Action] = &[
    Action::ContentsRead,
    Action::ContentsWrite,
    Action::ReleaseRead,
    Action::ReleaseWrite,
    Action::RunnerExec,
];
const RUNNER_MAINTAINER: &[Action] = &[
    Action::ContentsRead,
    Action::ContentsWrite,
    Action::RefForce,
    Action::RefDelete,
    Action::RepoManage,
    Action::ReleaseRead,
    Action::ReleaseWrite,
    Action::RuleManage,
    Action::RunnerExec,
];
const RUNNER_OWNER: &[Action] = &[
    Action::OrgRead,
    Action::OrgManage,
    Action::RepoCreate,
    Action::RepoManage,
    Action::ContentsRead,
    Action::ContentsWrite,
    Action::RefForce,
    Action::RefDelete,
    Action::ReleaseRead,
    Action::ReleaseWrite,
    Action::RuleManage,
    Action::RunnerExec,
    Action::RunnerManage,
];

/// Ordered role-preset migrations. Append new entries; never edit old ones.
pub const ROLE_PRESET_MIGRATIONS: &[RolePresetMigration] = &[
    RolePresetMigration {
        id: "2026-12-release-actions-reader",
        role: "reader",
        from: OLD_READER,
        to: NEW_READER,
    },
    RolePresetMigration {
        id: "2026-12-release-actions-writer",
        role: "writer",
        from: OLD_WRITER,
        to: NEW_WRITER,
    },
    RolePresetMigration {
        id: "2026-12-release-actions-maintainer",
        role: "maintainer",
        from: OLD_MAINTAINER,
        to: NEW_MAINTAINER,
    },
    RolePresetMigration {
        id: "2026-12-release-actions-owner",
        role: "owner",
        from: OLD_OWNER,
        to: NEW_OWNER,
    },
    RolePresetMigration {
        id: "2026-12-rules-maintainer",
        role: "maintainer",
        from: NEW_MAINTAINER,
        to: RULES_MAINTAINER,
    },
    RolePresetMigration {
        id: "2026-12-rules-owner",
        role: "owner",
        from: NEW_OWNER,
        to: RULES_OWNER,
    },
    RolePresetMigration {
        id: "2026-12-runner-actions-writer",
        role: "writer",
        from: NEW_WRITER,
        to: RUNNER_WRITER,
    },
    RolePresetMigration {
        id: "2026-12-runner-actions-maintainer",
        role: "maintainer",
        from: RULES_MAINTAINER,
        to: RUNNER_MAINTAINER,
    },
    RolePresetMigration {
        id: "2026-12-runner-actions-owner",
        role: "owner",
        from: RULES_OWNER,
        to: RUNNER_OWNER,
    },
];

fn sorted_actions(actions: &[Action]) -> Vec<String> {
    let mut values = actions
        .iter()
        .map(|action| action.as_str().to_string())
        .collect::<Vec<_>>();
    values.sort();
    values.dedup();
    values
}

fn actions_match(actions: &[String], snapshot: &[Action]) -> bool {
    sorted_actions(snapshot) == actions
}

/// Upgrade binding bundles that exactly match an old role preset snapshot.
/// Bindings with extra manual actions are intentionally left untouched.
pub fn migrate_bindings(bindings: &mut Vec<BindingSpec>) -> bool {
    let mut keys = bindings
        .iter()
        .map(|binding| (binding.subject.clone(), binding.ref_pattern.clone()))
        .collect::<Vec<_>>();
    keys.sort();
    keys.dedup();
    let mut changed = false;
    for (subject, ref_pattern) in keys {
        let mut actions = bindings
            .iter()
            .filter(|binding| binding.subject == subject && binding.ref_pattern == ref_pattern)
            .map(|binding| binding.action.clone())
            .collect::<Vec<_>>();
        actions.sort();
        actions.dedup();
        let original = actions.clone();
        for migration in ROLE_PRESET_MIGRATIONS {
            if actions_match(&actions, migration.from) {
                actions = sorted_actions(migration.to);
            }
        }
        if actions == original {
            continue;
        }
        changed = true;
        bindings
            .retain(|binding| !(binding.subject == subject && binding.ref_pattern == ref_pattern));
        for action in actions {
            bindings.push(BindingSpec {
                subject: subject.clone(),
                action,
                ref_pattern: ref_pattern.clone(),
            });
        }
    }
    if changed {
        bindings.sort_by(|a, b| {
            (&a.subject, &a.action, &a.ref_pattern).cmp(&(&b.subject, &b.action, &b.ref_pattern))
        });
    }
    changed
}

/// Apply role-preset migrations to an organisation config tree (or the root
/// org template). Returns true when any file content changed.
pub fn migrate_org_config_files(files: &mut BTreeMap<String, String>) -> Result<bool, String> {
    let mut changed = false;
    if let Some(text) = files.get(ORG_FILE).cloned() {
        let mut org = config_files::parse_org_file(&text)?;
        if migrate_bindings(&mut org.bindings) {
            files.insert(ORG_FILE.to_string(), config_files::render_org_file(&org)?);
            changed = true;
        }
    }
    if let Some(text) = files.get(ROOT_ORG_TEMPLATE_FILE).cloned() {
        let mut template = config_files::parse_org_file(&text)
            .map_err(|error| error.replace(ORG_FILE, ROOT_ORG_TEMPLATE_FILE))?;
        if migrate_bindings(&mut template.bindings) {
            files.insert(
                ROOT_ORG_TEMPLATE_FILE.to_string(),
                config_files::render_org_file(&template)?,
            );
            changed = true;
        }
    }
    let repo_paths = files
        .keys()
        .filter(|path| path.starts_with("repos/") && path.ends_with(".toml"))
        .cloned()
        .collect::<Vec<_>>();
    for path in repo_paths {
        let Some(text) = files.get(&path).cloned() else {
            continue;
        };
        let mut repo = config_files::parse_repo_file(&path, &text)?;
        if migrate_bindings(&mut repo.bindings) {
            files.insert(path.clone(), config_files::render_repo_file(&repo)?);
            changed = true;
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_files::repo_file_path;
    use crate::model::role_actions;

    fn set(actions: &[Action]) -> Vec<String> {
        sorted_actions(actions)
    }

    #[test]
    fn latest_role_migrations_match_current_role_presets() {
        for role in ["reader", "writer", "maintainer", "owner"] {
            let current = role_actions(role).expect("known role preset");
            let latest = ROLE_PRESET_MIGRATIONS
                .iter()
                .rev()
                .find(|migration| migration.role == role)
                .unwrap_or_else(|| panic!("missing role migration for {role}"));
            assert_eq!(
                set(latest.to),
                set(current),
                "latest migration for `{role}` is stale; append a new RolePresetMigration"
            );
        }
    }

    #[test]
    fn migrates_old_bundles_in_org_repo_and_template_files() {
        let old_bindings = |subject: &str, actions: &[Action]| {
            actions
                .iter()
                .map(|action| {
                    format!(
                        "\n[[binding]]\nsubject = \"{subject}\"\naction = \"{}\"\n",
                        action.as_str()
                    )
                })
                .collect::<String>()
        };
        let org_toml = format!(
            "[org]\ndescription = \"Acme\"{}\n{}\n{}\n{}\n{}",
            old_bindings("user:owner", OLD_OWNER),
            old_bindings("user:maintainer", OLD_MAINTAINER),
            old_bindings("user:writer", OLD_WRITER),
            old_bindings("user:reader", OLD_READER),
            old_bindings("user:manual", &[Action::ContentsRead, Action::OrgRead]),
        );
        let repo_toml = format!(
            "[repo]\nstorage_key = \"repo-1\"\nvisibility = \"private\"\n{}",
            old_bindings("group:devs", OLD_WRITER)
        );
        let template_toml = format!(
            "[org]\ndescription = \"\"\n{}",
            old_bindings("user:template-owner", OLD_OWNER)
        );
        let mut files = BTreeMap::from([
            (ORG_FILE.to_string(), org_toml),
            (repo_file_path("widget"), repo_toml),
            (ROOT_ORG_TEMPLATE_FILE.to_string(), template_toml),
        ]);
        assert!(migrate_org_config_files(&mut files).expect("migrate files"));
        let org = config_files::parse_org_file(files.get(ORG_FILE).expect("org file"))
            .expect("parse org");
        let has_bundle = |subject: &str, actions: &[Action]| {
            let mut actual = org
                .bindings
                .iter()
                .filter(|binding| binding.subject == subject)
                .map(|binding| binding.action.as_str().to_string())
                .collect::<Vec<_>>();
            actual.sort();
            actual.dedup();
            actual == set(actions)
        };
        assert!(has_bundle("user:owner", RUNNER_OWNER));
        assert!(has_bundle("user:maintainer", RUNNER_MAINTAINER));
        assert!(has_bundle("user:writer", RUNNER_WRITER));
        assert!(has_bundle("user:reader", NEW_READER));
        assert!(has_bundle(
            "user:manual",
            &[Action::ContentsRead, Action::OrgRead]
        ));
        let repo = config_files::parse_repo_file(
            &repo_file_path("widget"),
            files.get(&repo_file_path("widget")).expect("repo file"),
        )
        .expect("parse repo");
        let actual = repo
            .bindings
            .iter()
            .filter(|binding| binding.subject == "group:devs")
            .map(|binding| binding.action.clone())
            .collect::<Vec<_>>();
        assert_eq!(actual, {
            let mut expected = sorted_actions(RUNNER_WRITER);
            expected.sort();
            expected
        });
        let template =
            config_files::parse_org_file(files.get(ROOT_ORG_TEMPLATE_FILE).expect("template file"))
                .expect("parse template");
        let actual = template
            .bindings
            .iter()
            .filter(|binding| binding.subject == "user:template-owner")
            .map(|binding| binding.action.clone())
            .collect::<Vec<_>>();
        assert_eq!(actual, {
            let mut expected = sorted_actions(RUNNER_OWNER);
            expected.sort();
            expected
        });

        // Migrations are idempotent: once upgraded, a second pass is a no-op.
        assert!(!migrate_org_config_files(&mut files).expect("second migration pass"));
    }
}
