//! Grit CI: workflow format, GitHub/Forgejo translation, job-token permission
//! derivation and the runner protocol.
//!
//! Canonical vocabulary (see `docs/domain-model.md`): a **workflow** describes
//! **jobs** made of **steps**; a **runner definition** matches jobs by labels;
//! an execution is a **workflow run**; a job receives a **job token** whose
//! grants are Whittle capability strings derived from Grit **actions** (not
//! "capabilities"). The YAML key `capabilities:` is only the explicit escape
//! hatch for cross-repository Whittle capability grants.

pub mod actions;
pub mod artifacts;
pub mod local;
pub mod output_files;
pub mod permissions;
pub mod protocol;
pub mod release_action;
pub mod store;
pub mod translate;
pub mod trigger;
pub mod workflow;

pub use actions::{
    ActionCapabilityContext, ActionInput, ActionManifest, ActionOrigin, ActionOutput, ActionRef,
    ActionResolutionPolicy, ActionRuns, ActionSource, ActionValueType, BuiltinActionDoc,
    CANONICAL_CACHE, CANONICAL_CHECKOUT, CANONICAL_DOWNLOAD_ARTIFACT, CANONICAL_ECHO,
    CANONICAL_GH_RELEASE, CANONICAL_NIX_CACHE, CANONICAL_RELEASE, CANONICAL_RUST_CACHE,
    CANONICAL_SETUP_NIX, CANONICAL_UPLOAD_ARTIFACT, CompositeStep, ResolvedAction,
    attenuate_capabilities, builtin_action, builtin_action_doc, builtin_action_docs,
    builtin_manifests, canonicalize_action_reference, canonicalize_uses,
    derive_action_capabilities, parse_action_manifest, resolve_action,
    validate_action_capabilities,
};
pub use artifacts::{
    ArtifactActionOutcome, ArtifactList, ArtifactRecord, ArtifactTransport, HttpArtifactTransport,
    RUNNER_ARTIFACT_ARCHIVE_PATH, RUNNER_ARTIFACTS_PATH, download_artifact, upload_artifact,
    validate_artifact_name,
};
pub use output_files::{parse_key_value_file, parse_key_value_text};
pub use permissions::{
    ALLOWED_ACTIONS, DELEGATION_CAPABILITY, Grant, GrantTarget, JobCapabilityInput,
    PermissionsSpec, RepoRef, default_permissions, derive_job_capabilities, is_known_action,
    is_ref_scoped_action, parse_grant_element, parse_permissions_value,
};
pub use protocol::{
    CancelSignal, ClaimRequest, ClaimResponse, JobAssignment, JobReport, JobStatus,
    LocalClaimResponse, LocalRunnerSpec, LogStream, RUNNER_CANCEL_PATH, RUNNER_CLAIM_PATH,
    RUNNER_REGISTER_PATH, RUNNER_REPORT_PATH, RUNNER_WORK_PATH, ReportEvent, ResolvedStep,
    RunStatus, RunnerRegistration, Status, StepStatus, WORK_PATH, resolve_steps,
    resolve_workflow_steps, substitute_matrix,
};
pub use release_action::{ReleaseActionOutcome, run_release};
pub use store::{
    CreateRunInput, JobDetail, JobRecord, LaunchableJob, LogLine, NewJob, RunDetail, RunFilters,
    RunRecord, RunningJobState, StepRecord, StoredJobSpec, TerminalJob, append_log,
    artifact_storage_names_for_org, artifact_storage_names_for_repo, assignment_for_job,
    cancel_run, claim_queued_job, clear_k8s_job_name, create_run, find_artifact, finish_job,
    get_job, get_job_detail, get_job_spec, get_run, get_run_by_id, get_run_detail,
    get_run_detail_with_logs, jobs_to_cancel, latest_ci_status, launchable_jobs, list_artifacts,
    list_job_logs, list_job_steps, list_jobs_needing_cancel, list_run_jobs, list_runs,
    mark_blocked_dependents, mark_job_running, mark_job_timed_out, mark_step_finished,
    mark_step_started, put_artifact, running_jobs, terminal_jobs, unix_now,
};
pub use translate::{DiscoveredWorkflow, WorkflowDialect, discover_workflows, translate_workflow};
pub use trigger::{
    create_run_for_workflow, create_run_for_workflow_with_actions,
    filter_capabilities_for_identity, read_action_files, read_workflow_files, rerun_run,
    trigger_manual, trigger_push,
};
pub use workflow::{
    JobSpec, PushFilter, StepSpec, Triggers, Workflow, WorkflowError, expand_matrix, glob_match,
    is_builtin_cache, is_builtin_checkout, is_builtin_nix_cache, is_safe_identifier,
    parse_workflow, parse_workflow_value,
};
