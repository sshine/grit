//! Grit Actions core: manifests, action references, pin files, the
//! content-addressed registry interface, resolver, validation and dry-run
//! planning.
//!
//! Canonical vocabulary (see `docs/domain-model.md`): a **Grit Action** is a
//! reusable workflow step referenced by an **action reference**
//! (`org/repo[/path]@version`) and declared by an **action manifest**. The
//! **action pin file** (`.grit/actions.pin`) binds declared versions to Git
//! tags and content digests; the **action registry** stores content by digest.
//! Do not confuse a Grit Action with an authorization **action** such as
//! `contents:read`.

pub mod diagnostics;
pub mod manifest;
pub mod pin;
pub mod plan;
pub mod reference;
pub mod registry;
pub mod resolver;

pub use diagnostics::{Diagnostic, PolicyCheck, PolicyStatus, Severity, sort_diagnostics};
pub use manifest::{
    ACTION_MANIFEST_FILE, ActionManifest, ActionRuns, DeprecatedInfo, InputError, InputSpec,
    InputType, ManifestStep, OutputSpec, RunsKind, validate_inputs,
};
pub use pin::{
    ACTION_PIN_FILE, PIN_FORMAT_VERSION, PinEntry, PinFile, PinValidationReport, validate_pin_file,
};
pub use plan::{PlanJobReport, PlanReport, PlanStepReport, plan_workflow, render_plan_human};
pub use reference::{ActionId, ActionRef, ActionRefError, SemVer, VersionReq};
pub use registry::{
    ActionAlias, ActionContent, ActionRegistry, ActionRelease, AliasKind, BUILTIN_CHECKOUT,
    BUILTIN_ORG, InMemoryRegistry, builtin_registry, compatibility_alias, validate_digest_format,
};
pub use resolver::{ResolveError, ResolvePolicy, ResolvedAction, ResolvedDependency, Resolver};
