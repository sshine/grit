use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use grit::actions::{
    ActionContent, ActionId, ActionManifest, ActionRegistry, ActionRelease, ActionRuns, AliasKind,
    DeprecatedInfo, Diagnostic, InMemoryRegistry, InputSpec, InputType, ManifestStep, OutputSpec,
    PinEntry, PinFile, PolicyStatus, ResolvePolicy, Resolver, Severity, builtin_registry,
    plan_workflow, render_plan_human, validate_pin_file,
};

fn empty_manifest(name: &str, runs: ActionRuns) -> ActionManifest {
    ActionManifest {
        name: name.to_string(),
        description: None,
        inputs: BTreeMap::new(),
        outputs: BTreeMap::new(),
        runs,
        privileged: false,
        archived: false,
        deprecated: None,
    }
}

fn builtin_content(name: &str) -> ActionContent {
    ActionContent::from_manifest(empty_manifest(name, ActionRuns::builtin(name)))
}

fn composite_content(name: &str, steps: Vec<ManifestStep>) -> ActionContent {
    ActionContent::from_manifest(empty_manifest(name, ActionRuns::composite(steps)))
}

fn publish(
    registry: &mut InMemoryRegistry,
    action: &str,
    version: &str,
    tag: &str,
    content: ActionContent,
) -> ActionRelease {
    let action_id = ActionId::parse(action).expect("action id");
    let version_value = grit::actions::SemVer::parse(version).expect("SemVer");
    let digest = registry
        .publish(action_id.clone(), version_value.clone(), tag, content)
        .expect("publish release");
    ActionRelease {
        action: action_id,
        version: version_value,
        tag: tag.to_string(),
        digest,
    }
}

fn pin_for(reference: &str, release: &ActionRelease, dependencies: &[&str]) -> PinEntry {
    PinEntry::from_release(
        reference,
        release,
        dependencies
            .iter()
            .map(|dependency| (*dependency).to_string())
            .collect(),
    )
}

fn assert_has_code(diagnostics: &impl AsRef<[Diagnostic]>, code: &str) {
    let diagnostics = diagnostics.as_ref();
    assert!(
        diagnostics.iter().any(|diagnostic| diagnostic.code == code),
        "expected `{code}` in {:?}",
        diagnostics
            .iter()
            .map(|diagnostic| (&diagnostic.code, diagnostic.severity))
            .collect::<Vec<_>>()
    );
}

fn workflow_with_checkout() -> &'static str {
    r#"name: Check
on:
  workflow_dispatch:
jobs:
  check:
    runs-on: nixos
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Run checks
        run: nix flake check
"#
}

fn run_grit(cwd: &Path, args: &[&str]) -> Result<std::process::Output> {
    Command::new(env!("CARGO_BIN_EXE_grit"))
        .current_dir(cwd)
        .args(args)
        .output()
        .context("run grit")
}

#[test]
fn semver_shorthand_resolves_highest_compatible_deterministically() -> Result<()> {
    let mut registry = InMemoryRegistry::new();
    publish(
        &mut registry,
        "acme/tool",
        "1.2.0",
        "v1.2.0",
        builtin_content("tool"),
    );
    publish(
        &mut registry,
        "acme/tool",
        "1.2.3",
        "v1.2.3",
        builtin_content("tool"),
    );
    publish(
        &mut registry,
        "acme/tool",
        "1.3.0",
        "v1.3.0",
        builtin_content("tool"),
    );
    publish(
        &mut registry,
        "acme/tool",
        "2.0.0",
        "v2.0.0",
        builtin_content("tool"),
    );
    publish(
        &mut registry,
        "acme/tool",
        "1.4.0-rc.1",
        "v1.4.0-rc.1",
        builtin_content("tool"),
    );
    let resolver = Resolver::new(&registry);

    let major = resolver.resolve_str("acme/tool@v1")?;
    assert_eq!(major.version.to_string(), "1.3.0");
    assert_eq!(major.tag, "v1.3.0");
    assert_eq!(major.declared_version.kind_label(), "major float");
    assert!(!major.pinned);
    assert_has_code(&major.diagnostics, "resolve::unpinned");

    let minor = resolver.resolve_str("acme/tool@v1.2")?;
    assert_eq!(minor.version.to_string(), "1.2.3");
    assert_eq!(minor.tag, "v1.2.3");

    let exact = resolver.resolve_str("acme/tool@v1.2.3")?;
    assert_eq!(exact.version.to_string(), "1.2.3");
    assert_eq!(exact.digest, major.digest);

    let next_major = resolver.resolve_str("acme/tool@v2")?;
    assert_eq!(next_major.version.to_string(), "2.0.0");

    // Repeated resolution is deterministic.
    assert_eq!(resolver.resolve_str("acme/tool@v1")?, major);

    let duplicate = Resolver::new(&registry).resolve_str("acme/tool@v1")?;
    assert_eq!(duplicate.version, major.version);
    assert_eq!(duplicate.tag, major.tag);
    assert_eq!(duplicate.digest, major.digest);
    Ok(())
}

#[test]
fn builtin_checkout_catalog_and_compatibility_alias() -> Result<()> {
    let registry = builtin_registry();
    let resolver = Resolver::new(&registry);

    let major = resolver.resolve_str("actions/checkout@v4")?;
    assert_eq!(major.version.to_string(), "4.2.0");
    assert_eq!(major.tag, "v4.2.0");
    assert_eq!(major.action.to_string(), "actions/checkout");
    assert!(!major.privileged);
    assert!(!major.manifest.privileged);
    assert_eq!(
        major.manifest.inputs["fetch-depth"].input_type,
        InputType::Number
    );
    assert_eq!(
        major.manifest.outputs["commit"].output_type,
        InputType::String
    );

    let minor = resolver.resolve_str("actions/checkout@v4.1")?;
    assert_eq!(minor.version.to_string(), "4.1.2");
    assert_eq!(minor.tag, "v4.1.2");
    let exact = resolver.resolve_str("actions/checkout@v4.1.2")?;
    assert_eq!(exact.version.to_string(), "4.1.2");

    // Legacy `grit/checkout@v1` maps to the built-in actions namespace with an
    // informational compatibility warning.
    let legacy = resolver.resolve_str("grit/checkout@v1")?;
    assert_eq!(legacy.action.to_string(), "actions/checkout");
    assert_eq!(legacy.version.to_string(), "1.0.0");
    assert_eq!(legacy.tag, "v1.0.0");
    let alias_warning = legacy
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "action::compatibility-alias")
        .expect("compatibility warning");
    assert_eq!(alias_warning.severity, Severity::Info);
    ensure!(
        legacy
            .policy_checks
            .iter()
            .any(|check| check.policy == "rename" && check.status == PolicyStatus::Advisory)
    );

    let missing = resolver.resolve_str("actions/checkout@v3").unwrap_err();
    assert_has_code(&missing, "resolve::unresolved-version");
    Ok(())
}

#[test]
fn builtin_default_catalog_resolves_standard_and_specialized_actions() -> Result<()> {
    let registry = builtin_registry();
    let resolver = Resolver::new(&registry);

    for reference in [
        "actions/upload-artifact@v4",
        "actions/download-artifact@v4",
        "actions/rust-cache@v1",
        "actions/setup-nix@v1",
        "actions/release@v1",
        "actions/gh-release@v1",
    ] {
        let resolved = resolver.resolve_str(reference)?;
        assert!(
            resolved.manifest.runs.builtin.is_some() || !resolved.manifest.runs.steps.is_empty(),
            "{reference} has an empty run definition"
        );
    }
    let upload = resolver.resolve_str("actions/upload-artifact@v4")?;
    assert_eq!(upload.action.to_string(), "actions/upload-artifact");
    assert_eq!(
        upload.manifest.outputs["artifact-digest"].output_type,
        InputType::String
    );
    assert!(upload.manifest.inputs["path"].required);
    let setup_nix = resolver.resolve_str("actions/setup-nix@v1")?;
    assert_eq!(
        setup_nix.manifest.inputs["install"].input_type,
        InputType::Boolean
    );
    let release = resolver.resolve_str("actions/release@v1")?;
    assert_eq!(
        release.manifest.inputs["files"].input_type,
        InputType::String
    );
    assert!(release.manifest.inputs.contains_key("body-path"));
    let gh_release = resolver.resolve_str("actions/gh-release@v1")?;
    assert!(gh_release.manifest.inputs.contains_key("body_path"));
    assert!(gh_release.manifest.inputs.contains_key("append_body"));
    Ok(())
}

#[test]
fn pin_validation_checks_triple_binding_and_detects_drift() -> Result<()> {
    let mut registry = InMemoryRegistry::new();
    let release = publish(
        &mut registry,
        "acme/tool",
        "1.2.3",
        "v1.2.3",
        builtin_content("tool"),
    );
    let pin = PinFile::new(vec![pin_for("acme/tool@v1.2", &release, &[])]);
    let policy = ResolvePolicy::default();

    let report = validate_pin_file(&registry, &pin, &policy);
    assert!(!report.has_errors(), "{:?}", report.diagnostics);
    assert_eq!(report.pins_validated, 1);

    let resolver = Resolver::new(&registry).with_pins(Some(&pin));
    let resolved = resolver.resolve_str("acme/tool@v1.2")?;
    assert_eq!(resolved.version.to_string(), "1.2.3");
    assert!(resolved.pinned);

    // Digest drift: pin records a different valid-looking hash.
    let mut wrong_digest = pin.clone();
    wrong_digest.pins[0].digest = format!("sha256:{}", "0".repeat(64));
    let report = validate_pin_file(&registry, &wrong_digest, &policy);
    assert!(report.has_errors());
    assert_has_code(&report.diagnostics, "pin::digest-mismatch");
    let error = Resolver::new(&registry)
        .with_pins(Some(&wrong_digest))
        .resolve_str("acme/tool@v1.2")
        .unwrap_err();
    assert_has_code(&error, "pin::digest-mismatch");

    // Tag drift: pin records a tag that is not bound to the version.
    let mut wrong_tag = pin.clone();
    wrong_tag.pins[0].tag = "v9.9.9".to_string();
    let report = validate_pin_file(&registry, &wrong_tag, &policy);
    assert!(report.has_errors());
    assert_has_code(&report.diagnostics, "pin::tag-mismatch");
    assert_has_code(&report.diagnostics, "pin::tag-not-found");

    // Declared shorthand does not accept the pinned version.
    let mut wrong_constraint = pin.clone();
    wrong_constraint.pins[0].reference = "acme/tool@v2".to_string();
    let report = validate_pin_file(&registry, &wrong_constraint, &policy);
    assert!(report.has_errors());
    assert_has_code(&report.diagnostics, "pin::version-constraint");

    // Retagging: same Git tag now points to a different version.
    let mut retagged = InMemoryRegistry::new();
    publish(
        &mut retagged,
        "acme/tool",
        "1.2.4",
        "v1.2.3",
        builtin_content("tool"),
    );
    let report = validate_pin_file(&retagged, &pin, &policy);
    assert!(report.has_errors());
    assert_has_code(&report.diagnostics, "pin::tag-mismatch");
    assert_has_code(&report.diagnostics, "pin::version-not-found");

    // Retagging to a different tag for the same version.
    let mut moved_tag = InMemoryRegistry::new();
    publish(
        &mut moved_tag,
        "acme/tool",
        "1.2.3",
        "v1.2.4",
        builtin_content("tool"),
    );
    let report = validate_pin_file(&moved_tag, &pin, &policy);
    assert!(report.has_errors());
    assert_has_code(&report.diagnostics, "pin::tag-mismatch");
    Ok(())
}

#[test]
fn blocklist_hard_fails_pins_fast_forward_and_renamed_forks() -> Result<()> {
    let mut registry = InMemoryRegistry::new();
    let release = publish(
        &mut registry,
        "acme/tool",
        "1.0.0",
        "v1.0.0",
        builtin_content("tool"),
    );
    let new_id = ActionId::parse("acme/renamed").unwrap();
    let old_id = ActionId::parse("acme/old").unwrap();
    registry.set_alias(grit::actions::ActionAlias {
        from: old_id,
        to: new_id.clone(),
        kind: AliasKind::Rename,
    });
    // Publish the renamed target with the same payload so the old ref resolves.
    registry
        .publish(
            new_id,
            release.version.clone(),
            &release.tag,
            builtin_content("tool"),
        )
        .map_err(|message| anyhow::anyhow!(message))?;
    let resolved = Resolver::new(&registry).resolve_str("acme/old@v1")?;
    assert_eq!(resolved.action.to_string(), "acme/renamed");
    let rename = resolved
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "action::renamed")
        .expect("rename warning");
    assert_eq!(rename.severity, Severity::High);

    let digest = resolved.digest.clone();
    let pin = PinFile::new(vec![pin_for(
        "acme/old@v1",
        &ActionRelease {
            action: ActionId::parse("acme/renamed").unwrap(),
            version: resolved.version.clone(),
            tag: resolved.tag.clone(),
            digest: digest.clone(),
        },
        &[],
    )]);

    // Policy blocklist.
    let mut policy = ResolvePolicy::default();
    policy.blocked_digests.insert(digest.clone());
    let error = Resolver::new(&registry)
        .with_policy(policy.clone())
        .resolve_str("acme/old@v1")
        .unwrap_err();
    assert_has_code(&error, "action::blocked-hash");
    let report = validate_pin_file(&registry, &pin, &policy);
    assert!(report.has_errors());
    assert_has_code(&report.diagnostics, "action::blocked-hash");

    // Registry-level revocation.
    registry
        .block_hash(digest)
        .map_err(|message| anyhow::anyhow!(message))?;
    let error = Resolver::new(&registry)
        .resolve_str("acme/renamed@v1")
        .unwrap_err();
    assert_has_code(&error, "action::blocked-hash");
    let error = Resolver::new(&registry)
        .with_policy(ResolvePolicy::default())
        .resolve_str("acme/old@v1")
        .unwrap_err();
    assert_has_code(&error, "action::blocked-hash");
    Ok(())
}

#[test]
fn warnings_cover_rename_archived_deprecated_and_sort_by_severity() -> Result<()> {
    let mut registry = InMemoryRegistry::new();
    let manifest = ActionManifest {
        name: "legacy".to_string(),
        description: None,
        inputs: BTreeMap::new(),
        outputs: BTreeMap::new(),
        runs: ActionRuns::builtin("legacy"),
        privileged: false,
        archived: true,
        deprecated: Some(DeprecatedInfo {
            message: Some("legacy is deprecated".to_string()),
            replacement: Some("acme/modern@v2".to_string()),
            migration: Some("replace inputs.old with inputs.new".to_string()),
        }),
    };
    let mut content = ActionContent::from_manifest(manifest);
    content.files.insert("legacy".to_string(), "1".to_string());
    let release = publish(&mut registry, "acme/legacy", "1.0.0", "v1.0.0", content);
    registry.set_alias(grit::actions::ActionAlias {
        from: ActionId::parse("acme/old").unwrap(),
        to: ActionId::parse("acme/legacy").unwrap(),
        kind: AliasKind::Rename,
    });

    let resolved = Resolver::new(&registry).resolve_str("acme/old@v1")?;
    assert_eq!(resolved.action.to_string(), "acme/legacy");
    assert_eq!(resolved.version, release.version);
    let codes: Vec<&str> = resolved
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect();
    assert!(codes.contains(&"action::renamed"), "{codes:?}");
    assert!(codes.contains(&"action::archived"), "{codes:?}");
    assert!(codes.contains(&"action::deprecated"), "{codes:?}");
    assert!(codes.contains(&"resolve::unpinned"), "{codes:?}");
    // Sorted by descending severity.
    let severities: Vec<Severity> = resolved
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.severity)
        .collect();
    let mut sorted = severities.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(severities, sorted);
    assert_eq!(severities[0], Severity::High);
    let deprecated = resolved
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "action::deprecated")
        .unwrap();
    let help = deprecated.help.as_deref().unwrap_or("");
    assert!(help.contains("acme/modern@v2"), "{help}");
    assert!(help.contains("inputs.old"), "{help}");
    assert_eq!(deprecated.severity, Severity::Medium);
    let archived = resolved
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "action::archived")
        .unwrap();
    assert_eq!(archived.severity, Severity::Medium);
    Ok(())
}

#[test]
fn composite_closure_is_validated_expanded_and_checked_for_missing_and_cycles() -> Result<()> {
    let mut registry = InMemoryRegistry::new();
    let tool_manifest = ActionManifest {
        name: "tool".to_string(),
        description: None,
        inputs: BTreeMap::from([(
            "name".to_string(),
            InputSpec {
                input_type: InputType::String,
                required: true,
                default: None,
                description: None,
            },
        )]),
        outputs: BTreeMap::from([(
            "result".to_string(),
            OutputSpec {
                output_type: InputType::String,
                description: Some("Tool result".to_string()),
            },
        )]),
        runs: ActionRuns::builtin("tool"),
        privileged: false,
        archived: false,
        deprecated: None,
    };
    let tool_release = publish(
        &mut registry,
        "acme/tool",
        "1.0.0",
        "v1.0.0",
        ActionContent::from_manifest(tool_manifest),
    );
    let bundle_manifest = ActionManifest {
        name: "bundle".to_string(),
        description: None,
        inputs: BTreeMap::from([(
            "name".to_string(),
            InputSpec {
                input_type: InputType::String,
                required: true,
                default: None,
                description: None,
            },
        )]),
        outputs: BTreeMap::new(),
        runs: ActionRuns::composite(vec![ManifestStep {
            name: Some("Run tool".to_string()),
            uses: Some("acme/tool@v1".to_string()),
            with: BTreeMap::from([("name".to_string(), "${{ inputs.name }}".to_string())]),
            ..ManifestStep::default()
        }]),
        privileged: false,
        archived: false,
        deprecated: None,
    };
    let bundle_release = publish(
        &mut registry,
        "acme/bundle",
        "1.0.0",
        "v1.0.0",
        ActionContent::from_manifest(bundle_manifest),
    );
    let pin = PinFile::new(vec![
        pin_for("acme/bundle@v1", &bundle_release, &["acme/tool@v1"]),
        pin_for("acme/tool@v1", &tool_release, &[]),
    ]);
    let policy = ResolvePolicy::default();

    let report = validate_pin_file(&registry, &pin, &policy);
    assert!(!report.has_errors(), "{:?}", report.diagnostics);
    assert_eq!(report.pins_validated, 2);

    let workflow = r#"on: workflow_dispatch
jobs:
  test:
    runs-on: nixos
    steps:
      - uses: acme/bundle@v1
        with:
          name: world
"#;
    let plan = plan_workflow(&registry, Some(&pin), &policy, "ci.yml", workflow, None)
        .map_err(|diagnostic| anyhow::anyhow!(diagnostic.message))?;
    assert!(!plan.has_errors(), "{:?}", plan.diagnostics);
    let resolved = plan.jobs[0].steps[0].resolved.as_ref().unwrap();
    assert_eq!(resolved.dependencies.len(), 1);
    assert_eq!(
        resolved.dependencies[0].action.action.to_string(),
        "acme/tool"
    );
    let rendered = render_plan_human(&plan);
    assert!(rendered.contains("dependencies:"), "{rendered}");
    assert!(rendered.contains("acme/tool@v1"), "{rendered}");
    assert!(rendered.contains("outputs: result: string"), "{rendered}");

    // Missing closure entry.
    let missing = PinFile::new(vec![pin_for(
        "acme/bundle@v1",
        &bundle_release,
        &["acme/tool@v1"],
    )]);
    let report = validate_pin_file(&registry, &missing, &policy);
    assert!(report.has_errors());
    assert_has_code(&report.diagnostics, "pin::closure-missing");
    let plan_missing = plan_workflow(&registry, Some(&missing), &policy, "ci.yml", workflow, None)
        .map_err(|diagnostic| anyhow::anyhow!(diagnostic.message))?;
    assert!(plan_missing.has_errors());

    // Pin dependency metadata does not match the composite manifest.
    let mismatch = PinFile::new(vec![
        pin_for("acme/bundle@v1", &bundle_release, &[]),
        pin_for("acme/tool@v1", &tool_release, &[]),
    ]);
    let report = validate_pin_file(&registry, &mismatch, &policy);
    assert!(report.has_errors());
    assert_has_code(&report.diagnostics, "pin::closure-mismatch");

    // Cycle between composite actions.
    let mut cyclic = InMemoryRegistry::new();
    let a = publish(
        &mut cyclic,
        "acme/a",
        "1.0.0",
        "v1.0.0",
        composite_content(
            "a",
            vec![ManifestStep {
                uses: Some("acme/b@v1".to_string()),
                ..ManifestStep::default()
            }],
        ),
    );
    let b = publish(
        &mut cyclic,
        "acme/b",
        "1.0.0",
        "v1.0.0",
        composite_content(
            "b",
            vec![ManifestStep {
                uses: Some("acme/a@v1".to_string()),
                ..ManifestStep::default()
            }],
        ),
    );
    let cyclic_pin = PinFile::new(vec![
        pin_for("acme/a@v1", &a, &["acme/b@v1"]),
        pin_for("acme/b@v1", &b, &["acme/a@v1"]),
    ]);
    let report = validate_pin_file(&cyclic, &cyclic_pin, &policy);
    assert!(report.has_errors());
    assert_has_code(&report.diagnostics, "pin::closure-cycle");
    let error = Resolver::new(&cyclic)
        .with_pins(Some(&cyclic_pin))
        .resolve_str("acme/a@v1")
        .unwrap_err();
    assert_has_code(&error, "action::dependency-cycle");
    Ok(())
}

#[test]
fn plan_validates_typed_inputs_outputs_and_job_filtering() -> Result<()> {
    let mut registry = InMemoryRegistry::new();
    let manifest = ActionManifest {
        name: "tool".to_string(),
        description: Some("Typed tool".to_string()),
        inputs: BTreeMap::from([
            (
                "count".to_string(),
                InputSpec {
                    input_type: InputType::Number,
                    required: true,
                    default: None,
                    description: None,
                },
            ),
            (
                "enabled".to_string(),
                InputSpec {
                    input_type: InputType::Boolean,
                    required: false,
                    default: Some(serde_json::json!(true)),
                    description: None,
                },
            ),
            (
                "name".to_string(),
                InputSpec {
                    input_type: InputType::String,
                    required: true,
                    default: None,
                    description: None,
                },
            ),
        ]),
        outputs: BTreeMap::from([(
            "result".to_string(),
            OutputSpec {
                output_type: InputType::String,
                description: Some("Result".to_string()),
            },
        )]),
        runs: ActionRuns::builtin("tool"),
        privileged: true,
        archived: false,
        deprecated: None,
    };
    let release = publish(
        &mut registry,
        "acme/tool",
        "1.0.0",
        "v1.0.0",
        ActionContent::from_manifest(manifest),
    );
    let pin = PinFile::new(vec![pin_for("acme/tool@v1", &release, &[])]);
    let policy = ResolvePolicy::default();
    let workflow = r#"name: Typed
on: workflow_dispatch
jobs:
  b_invalid:
    runs-on: nixos
    steps:
      - uses: acme/tool@v1
        with:
          count: nope
          extra: true
  a_valid:
    runs-on: nixos
    steps:
      - uses: acme/tool@v1
        with:
          count: 2
          enabled: "false"
          name: ok
      - name: shell step
        run: echo hi
"#;

    let plan = plan_workflow(&registry, Some(&pin), &policy, "typed.yml", workflow, None)
        .map_err(|diagnostic| anyhow::anyhow!(diagnostic.message))?;
    // Jobs are deterministically sorted even though `b_invalid` precedes `a_valid`.
    let job_names: Vec<&str> = plan.jobs.iter().map(|job| job.job.as_str()).collect();
    assert_eq!(job_names, vec!["a_valid", "b_invalid"]);
    let valid = &plan.jobs[0];
    assert!(!valid.steps[0].diagnostics.iter().any(Diagnostic::is_error));
    let resolved = valid.steps[0].resolved.as_ref().unwrap();
    assert!(resolved.privileged);
    assert_eq!(
        resolved.manifest.outputs["result"].output_type,
        InputType::String
    );
    assert!(plan.has_errors());
    let invalid = &plan.jobs[1];
    assert!(invalid.steps[0].resolved.is_some());
    let codes: Vec<&str> = invalid.steps[0]
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect();
    assert!(codes.contains(&"plan::input::type-mismatch"), "{codes:?}");
    assert!(
        codes.contains(&"plan::input::missing-required"),
        "{codes:?}"
    );
    assert!(codes.contains(&"plan::input::unknown"), "{codes:?}");
    let rendered = render_plan_human(&plan);
    assert!(rendered.contains("privileged: true"), "{rendered}");
    assert!(rendered.contains("outputs: result: string"), "{rendered}");
    assert!(rendered.contains("Result: failed"), "{rendered}");

    // Valid job-only plan succeeds.
    let only_valid = plan_workflow(
        &registry,
        Some(&pin),
        &policy,
        "typed.yml",
        workflow,
        Some("a_valid"),
    )
    .map_err(|diagnostic| anyhow::anyhow!(diagnostic.message))?;
    assert!(!only_valid.has_errors());
    assert_eq!(only_valid.jobs.len(), 1);
    assert_eq!(only_valid.jobs[0].job, "a_valid");

    let unknown_job = plan_workflow(
        &registry,
        Some(&pin),
        &policy,
        "typed.yml",
        workflow,
        Some("missing"),
    )
    .unwrap_err();
    assert_eq!(unknown_job.code, "plan::unknown-job");
    Ok(())
}

#[test]
fn staleness_direct_transitive_and_fast_forward_policy() -> Result<()> {
    let mut registry = InMemoryRegistry::new();
    let old = publish(
        &mut registry,
        "acme/lib",
        "1.2.0",
        "v1.2.0",
        builtin_content("lib"),
    );
    let latest = publish(
        &mut registry,
        "acme/lib",
        "1.3.0",
        "v1.3.0",
        builtin_content("lib"),
    );
    let bundle = publish(
        &mut registry,
        "acme/bundle",
        "1.0.0",
        "v1.0.0",
        composite_content(
            "bundle",
            vec![ManifestStep {
                uses: Some("acme/lib@v1".to_string()),
                ..ManifestStep::default()
            }],
        ),
    );
    let pin = PinFile::new(vec![
        pin_for("acme/lib@v1", &old, &[]),
        pin_for("acme/bundle@v1", &bundle, &["acme/lib@v1"]),
    ]);
    let policy = ResolvePolicy::default();

    // Direct staleness (standalone lib pin) is Medium.
    let direct_report = validate_pin_file(
        &registry,
        &PinFile::new(vec![pin_for("acme/lib@v1", &old, &[])]),
        &policy,
    );
    let direct = direct_report
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "action::stale-direct")
        .expect("direct stale warning");
    assert_eq!(direct.severity, Severity::Medium);

    // Transitive staleness in the closure is Low so it does not drown direct noise.
    let closure_report = validate_pin_file(&registry, &pin, &policy);
    let transitive = closure_report
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "action::stale-transitive")
        .expect("transitive stale warning");
    assert_eq!(transitive.severity, Severity::Low);

    let resolver = Resolver::new(&registry).with_pins(Some(&pin));
    let direct_resolved = resolver.resolve_str("acme/lib@v1")?;
    assert_eq!(direct_resolved.version.to_string(), "1.2.0");
    let stale = direct_resolved
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "action::stale-direct")
        .unwrap();
    assert_eq!(stale.severity, Severity::Medium);

    let bundle_resolved = resolver.resolve_str("acme/bundle@v1")?;
    assert_eq!(bundle_resolved.dependencies.len(), 1);
    let nested = &bundle_resolved.dependencies[0].action;
    assert_eq!(nested.version.to_string(), "1.2.0");
    let nested_stale = nested
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "action::stale-transitive")
        .expect("nested transitive stale warning");
    assert_eq!(nested_stale.severity, Severity::Low);

    // Fast-forward policy resolves to the latest compatible version and reports
    // the new tag/hash while keeping the pin advisory status.
    let mut ff_policy = ResolvePolicy::default();
    ff_policy.fast_forward.insert("acme/lib".to_string());
    let ff = Resolver::new(&registry)
        .with_pins(Some(&pin))
        .with_policy(ff_policy.clone())
        .resolve_str("acme/lib@v1")?;
    assert_eq!(ff.version, latest.version);
    assert_eq!(ff.tag, "v1.3.0");
    assert_eq!(ff.digest, latest.digest);
    assert_has_code(&ff.diagnostics, "action::fast-forward");
    ensure!(
        ff.policy_checks
            .iter()
            .any(|check| check.policy == "pin" && check.status == PolicyStatus::FastForward)
    );
    let bundle_ff = Resolver::new(&registry)
        .with_pins(Some(&pin))
        .with_policy(ff_policy)
        .resolve_str("acme/bundle@v1")?;
    assert_eq!(bundle_ff.dependencies[0].action.version, latest.version);

    // Blocked fast-forward target hash also hard-fails.
    let mut blocked_ff = ResolvePolicy::default();
    blocked_ff.fast_forward.insert("acme/lib".to_string());
    blocked_ff.blocked_digests.insert(latest.digest.clone());
    let error = Resolver::new(&registry)
        .with_pins(Some(&pin))
        .with_policy(blocked_ff)
        .resolve_str("acme/lib@v1")
        .unwrap_err();
    assert_has_code(&error, "action::blocked-hash");
    Ok(())
}

#[test]
fn cli_validate_and_plan_work_on_fixtures_with_exit_codes() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let workflow_dir = root.join(".grit/workflows");
    std::fs::create_dir_all(&workflow_dir)?;
    std::fs::write(workflow_dir.join("ci.yml"), workflow_with_checkout())?;

    let registry = builtin_registry();
    let checkout = ActionId::parse("actions/checkout").unwrap();
    let release = registry
        .releases(&checkout)
        .into_iter()
        .find(|release| release.version.to_string() == "4.1.2")
        .expect("builtin 4.1.2");
    let pin_path = root.join(".grit/actions.pin");
    PinFile::new(vec![pin_for("actions/checkout@v4", &release, &[])])
        .write(&pin_path)
        .map_err(|message| anyhow::anyhow!(message))?;

    // validate: valid pin with stale advisory warning exits zero.
    let output = run_grit(
        root,
        &["actions", "validate", "--pin", pin_path.to_str().unwrap()],
    )?;
    ensure!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(stdout.contains("is valid (1 pin(s)"), "{stdout}");
    ensure!(
        stdout.contains("warning(medium)[action::stale-direct]"),
        "{stdout}"
    );

    // validate with tampered digest fails nonzero.
    let bad_pin_path = root.join(".grit/bad.pin");
    let mut bad_pin = PinFile::new(vec![pin_for("actions/checkout@v4", &release, &[])]);
    bad_pin.pins[0].digest = format!("sha256:{}", "f".repeat(64));
    bad_pin
        .write(&bad_pin_path)
        .map_err(|message| anyhow::anyhow!(message))?;
    let output = run_grit(
        root,
        &[
            "actions",
            "validate",
            "--pin",
            bad_pin_path.to_str().unwrap(),
        ],
    )?;
    ensure!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(stderr.contains("pin::digest-mismatch"), "{stderr}");

    // validate --format json fails nonzero with structured diagnostics.
    let output = run_grit(
        root,
        &[
            "actions",
            "validate",
            "--pin",
            bad_pin_path.to_str().unwrap(),
            "--format",
            "json",
        ],
    )?;
    ensure!(!output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    ensure!(json["pins_validated"] == 1);
    ensure!(json["diagnostics"].as_array().is_some());

    // plan with explicit pin: tree shows declared version, resolved hash and per-policy status.
    let output = run_grit(
        root,
        &[
            "actions",
            "plan",
            workflow_dir.join("ci.yml").to_str().unwrap(),
            "--pin",
            pin_path.to_str().unwrap(),
        ],
    )?;
    ensure!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(
        stdout.contains("Step 1: uses actions/checkout@v4"),
        "{stdout}"
    );
    ensure!(stdout.contains("declared: v4 (major float)"), "{stdout}");
    ensure!(stdout.contains("resolved: 4.1.2 (tag v4.1.2)"), "{stdout}");
    ensure!(stdout.contains(&release.digest), "{stdout}");
    ensure!(stdout.contains("pin: pass — pinned 4.1.2"), "{stdout}");
    ensure!(stdout.contains("policy:"), "{stdout}");
    ensure!(stdout.contains("action::stale-direct"), "{stdout}");
    ensure!(stdout.contains("Result: ok"), "{stdout}");

    // plan --job restricts output.
    let output = run_grit(
        root,
        &[
            "actions",
            "plan",
            workflow_dir.join("ci.yml").to_str().unwrap(),
            "--job",
            "check",
            "--pin",
            pin_path.to_str().unwrap(),
            "--format",
            "json",
        ],
    )?;
    ensure!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    ensure!(json["jobs"].as_array().map(Vec::len) == Some(1));
    ensure!(json["jobs"][0]["job"] == "check");

    // plan without a pin file uses the built-in registry and emits an unpinned advisory warning.
    std::fs::remove_file(&pin_path)?;
    let output = run_grit(
        root,
        &[
            "actions",
            "plan",
            workflow_dir.join("ci.yml").to_str().unwrap(),
        ],
    )?;
    ensure!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(stdout.contains("resolve::unpinned"), "{stdout}");
    ensure!(stdout.contains("Result: ok"), "{stdout}");

    // validate with default pin path reports a missing file nonzero.
    let output = run_grit(root, &["actions", "validate"])?;
    ensure!(!output.status.success());

    // plan fails nonzero on a typed input mismatch and missing required input.
    let bad_workflow = root.join("bad.yml");
    std::fs::write(
        &bad_workflow,
        r#"on: workflow_dispatch
jobs:
  build:
    runs-on: nixos
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: nope
"#,
    )?;
    let output = run_grit(root, &["actions", "plan", bad_workflow.to_str().unwrap()])?;
    ensure!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(stdout.contains("plan::input::type-mismatch"), "{stdout}");
    ensure!(stdout.contains("Result: failed"), "{stdout}");

    // Unknown job fails nonzero.
    let output = run_grit(
        root,
        &[
            "actions",
            "plan",
            workflow_dir.join("ci.yml").to_str().unwrap(),
            "--job",
            "nope",
        ],
    )?;
    ensure!(!output.status.success());
    Ok(())
}
