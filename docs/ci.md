# Grit CI

Grit CI runs workflows as Kubernetes `batch/v1` Jobs. Workflows close to
GitHub/Forgejo Actions are supported and translated into Grit's model; the
canonical format is Grit's own `.grit/workflows/` and adds cross-repository
job-token capabilities and explicit `[[runner]]` definitions out of tree in
`_root/_config/config.toml`.

Workflows are discovered with a configurable directory preference:
`_root/_config/config.toml` sets the default with `[ci] workflows = "grit"`,
organisation `defaults.toml` may set `[repo] workflows`, and
`repos/<name>.toml` may override it per repository. Values are `grit` (only
`.grit/workflows/`, the default), `github` (prefer `.grit/workflows/`, fall
back to `.github/workflows/`), `forgejo` (prefer `.grit/workflows/`, fall back
to `.forgejo/workflows/`), or `either` (prefer `.grit/workflows/`, otherwise
use whichever of `.github/workflows/` and `.forgejo/workflows/` is present, and
neither when both exist). The repository Actions tab shows a cached count of
valid workflows in the selected directory; the count is recalculated when a
push to the default branch touches any workflow directory and is invalidated
when the preference changes.

The model is deliberately small: a **workflow** declares triggers, jobs and
steps; a **workflow run** is one trigger occurrence for a commit and ref; a
**job** is one entry under `jobs:` scheduled onto a **runner definition** by its
`runs-on` labels; a **step** is a **CI action** or a shell command. Grit CI
actions are vendored with Grit or resolved from the triggering repository; Grit
never fetches actions over the network. See
[CI actions](#ci-actions) below and `docs/domain-model.md` for the entity
vocabulary.

## Grit Actions policy

The **action policy** controls which **CI action** references workflow steps
may resolve and whether floating pins may fast-forward. It is configured in
`_config`:

- root `_root/_config/config.toml` `[actions]` sets the instance default;
- organisation `defaults.toml` `[repo.actions]` sets the organisation default;
- repository `repos/<name>.toml` `[repo.actions]` sets a per-repository
  override (inherited through `extends`).

The default is **built-ins only** (`mode = "builtins"`) with **strict**
fast-forward (`fast_forward = "strict"`), so existing workflows using the
curated `actions/*` built-ins keep working while custom CI actions are denied
until explicitly enabled. Policy modes are `builtins`, `all` (any custom CI
action in this Grit instance) and `allowlist` (namespace/action entries in
`allow`, such as `acme/*`, `acme/actions` or `acme/actions/deploy`, without
`@version`). The fast-forward policy can be set to `advisory` at organisation
or repository level, with per-action overrides in
`[[actions.fast_forward_override]]` to keep sensitive actions strict. The
settings wizard exposes these fields with radio mode selection, allowlist
autocomplete rows, a fast-forward select and per-action override rows, or
disabled controls for read-only callers.

See [config-repos.md](config-repos.md#file-layout-and-toml-schema) for the TOML
schema, precedence and validation diagnostics. The effective policy is
projected through `_config` and SQLite for the resolver and runner to enforce
before executing a step.

## Components

- **Grit server** stores workflow runs, jobs, steps and logs in SQLite; renders
  the workflow pages; receives push/manual triggers and serves the runner
  protocol. It is a resource server for both ZITADEL (human) and Whittle
  (workload/job) tokens.
- **`grit-ci` daemon** is a separate process deployed beside Grit. It reads
  queued jobs, matches them against `[[runner]]` definitions, asks Whittle for
  a short-lived job token for the job's stored capability list, creates a
  `batch/v1` Job, and deletes it when a run is cancelled or times out.
- **`grit-runner`** runs inside each Job. It claims its assigned job from Grit
  with the job token (including vendored action manifests and per-step
  attenuated capabilities), performs checkout and runs shell and CI action
  steps in the runner image (infra/runners-compatible), streams logs/status
  back to Grit and exits. The
  Job's init container copies a relocatable runner payload (binary, dynamic
  loader and libraries) into a shared volume so the runner works inside an
  infra/runners image built from a different Nix store. If a job step runs an
  unmodified runner image entrypoint, runner definitions still control image,
  pull policy, privileges, resources, capacity, timeout and environment.
- **Local runner** is `grit ci runner start`. It authenticates with the stored
  OIDC login, registers with Grit, long-polls for jobs matching its labels and
  executes each step in a Podman container built from the matching runner
  definition. It streams logs and step/job status to the runner report API,
  polls for cancellation, and cleans up containers and its temporary checkout.
  Local runners require `runner:manage` and execute one job at a time.
- **Whittle** is the stand-alone token service that signs and attenuates the
  job tokens. Grit registers its capability schema with Whittle at startup;
  job tokens carry Grit capabilities such as
  `grit:repo:acme/widget:contents:read?ref=refs/heads/main` and
  `delegation:token:*:delegate`. The job can delegate a subset to sub-agents
  by calling Whittle's OAuth token-exchange endpoint. No PATs are used.

## Job tokens

A job token's default capabilities are read-only (`contents:read`) for the
triggering ref and the repository's default branch. A workflow or job
`permissions:` block replaces the default and may name additional same-repo
actions or explicit capability strings for cross-repository access, e.g.
`repo:acme/other:contents:read@refs/heads/main`. Requested capabilities are
intersected with what the triggering actor may do before being stored on the
job. Jobs may delegate a subset when their token includes
`delegation:token:*:delegate`; dropping that capability makes the child token
terminal.

The runner injects the token into the job as `GRIT_TOKEN` and configures Git's
credential helper/askpass to use it, so both the Grit API and Git use the same
short-lived token. The `grit-ci` daemon revokes the job token when the job
finishes or is cancelled.

### Per-action action tokens

A CI action does not share the full job token. At run creation the server
derives an **action token** for each referenced action by resolving the action
manifest's `permissions:` in the same repository/ref context as the job and
intersecting the result with the job's capabilities. An action manifest with no
`permissions:` grants the action no capabilities, and the delegation capability
`delegation:token:*:delegate` is never included in an action token. The
attenuated capability list travels in the job assignment
(`JobAssignment.actions[ref].capabilities` and
`ResolvedStep.action_capabilities`) alongside `JobAssignment.capabilities`.

Before executing an action the runner validates that its action capabilities
are a subset of the job capabilities and in the denied privileged case rejects
the step. To obtain the token, the runner exchanges the job token at Whittle's
`POST /oauth/token` endpoint with the action's narrowed `scope` and passes the
returned token as `GRIT_TOKEN` to the action's child processes (removing
`GRIT_RUNNER_JOB_TOKEN`). The job token needs the delegation capability for this
exchange; the action token is terminal (no delegation). The runner reads the
Whittle base URL from `GRIT_WHITTLE_URL`; the `grit-ci` daemon injects it into
job containers. If the action needs narrower capabilities and no Whittle URL is
configured, the runner fails closed with a clear diagnostic rather than leaking
the full job token. Reporting to Grit continues to use the original job token.

## CI actions

A step may use a CI action with `uses: org/repo[/path]@ref` instead of `run:`.
References are validated at parse/translation time; malformed references,
local paths (`./...`), Docker actions (`docker://...`), remote URLs and unknown
built-in names fail with a clear diagnostic. Compatible GitHub/Forgejo
references are mapped to vendored built-ins:

- `actions/checkout@*` and `grit/checkout@*` canonicalize to
  `grit/checkout@v1`;
- `actions/echo@v1` (major version 1 shorthand) and `grit/echo@v1` resolve to
  the built-in composite action `grit/echo@v1`;
- unknown names in the `actions/` or `grit/` namespaces are rejected rather
  than fetched from a marketplace.

Built-in actions are embedded in the Grit binary and upgraded only with Grit.
They include the native checkout action and the composite `echo` example.
Custom actions must live in the triggering repository at the triggering commit
and provide an `action.yml`/`action.yaml` manifest at `action.yml` (repository
root), `<path>/action.yml` for `org/repo/<path>@ref`, or
`.grit/actions/<path>/action.yml`. Cross-repository custom action resolution is
not fetched over the network and currently fails with a diagnostic instructing
the author to vendor the action in the triggering repository.

### Action manifest format

```yaml
name: Greet
description: Print a greeting and expose it as an output.
inputs:
  who:
    description: Who to greet.
    type: string
    required: true
  uppercase:
    type: boolean
    default: false
outputs:
  greeting:
    description: The greeting that was printed.
    type: string
    value: ${{ steps.say.outputs.greeting }}
permissions:
  contents: read
privileged: false
runs:
  using: composite
  steps:
    - id: say
      name: Say hello
      shell: sh
      working-directory: sub
      env:
        WHO: ${{ inputs.who }}
      run: |
        printf 'greeting=hello-%s\n' "$WHO" >> "$GRIT_OUTPUT"
```

Manifest rules:

- Inputs and outputs are typed as `string`, `number` or `boolean`; defaults
  are validated, required inputs must be supplied, and unknown inputs are
  rejected at run creation. Runtime expressions (`${{ ... }}`) are type-checked
  after interpolation.
- `runs.using` is `composite` (steps of `run:` or nested `uses:`) or `builtin`
  (embedded Grit actions only; custom manifests may not declare `builtin`).
  JavaScript (`node*`) and Docker runtimes are rejected.
- Composite steps support `run`, `uses`, `with`, `env`, `if`, `shell`,
  `working-directory` and `continue-on-error`, in order. Step outputs written
  to `GRIT_OUTPUT` (also exported as `GITHUB_OUTPUT`) as `key=value` or
  `key<<DELIMITER` blocks are mapped into `steps.<id>.outputs.<key>` and action
  `outputs:` expressions. Each input is also exported to composite processes as
  `INPUT_<NAME>`.
- Nested `uses:` resolve from the vendored action catalog in the assignment;
  cycles and nesting beyond depth 16 are rejected. A failed composite step
  aborts the action unless `continue-on-error: true`, in which case subsequent
  steps follow normal `success()`/`always()`/`failure()` condition semantics;
  like job steps, any failure makes the action step fail so the workflow can
  see it and apply the top-level `continue-on-error`.
- `permissions:` declares the Grit actions the CI action needs; it is the upper
  bound for its **action token**.
- `privileged:` defaults to `false`. A manifest with `privileged: true` is
  rejected at resolution and again by the runner unless policy explicitly opts
  in (`ActionResolutionPolicy::allow_privileged_actions` /
  `JobAssignment.allow_privileged_actions`).

## Workflow example

```yaml
name: Rust CI
on:
  push:
    branches: [main]
    tags: ["v*"]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  build:
    runs-on: nixos
    permissions:
      contents: write
      capabilities:
        - repo:acme/shared:contents:read@refs/heads/main
    steps:
      - uses: actions/checkout@v4
      - uses: actions/echo@v1
        with:
          message: Building ${{ github.ref_name }}
      - name: Check, test and build
        run: nix flake check
```

`workflow_dispatch` can be called from the UI, API or CLI by a caller with the
`runner:exec` action. `runner:exec` also guards cancel and rerun.
`runner:manage` manages runner definitions and runner-level CI operations.

## Grit Actions pin file and planner

The Grit Actions core provides offline pinning and dry-run planning for CI
actions (`org/repo[/path]@version`): typed action manifests (`action.toml`),
SemVer shorthand (`@v4`, `@v4.1`, `@v4.1.2`), built-in `actions/*`
compatibility (including `actions/checkout`), the content-addressed registry,
the `.grit/actions.pin` triple-binding pin file, resolution policies and
warnings, and the offline `grit actions validate` / `grit actions plan` tools
are documented in [docs/actions.md](actions.md). The resolver API in
`crates/grit/src/actions/` is intended to be shared by planning and runtime
execution so both validate the same pin bindings, closure, blocklist and
policy statuses; the current G2 runtime still resolves embedded/repository
`action.yml` CI actions in `crates/grit/src/ci/actions.rs`, and unifying that
execution path with the pin resolver is follow-up integration.

## Runner definitions

`_root/_config/config.toml` may define `[[runner]]` entries. Labels in a
runner definition match `runs-on:` labels. The image is the job container image;
`:latest` is pulled according to `pull_policy` (default `Always`), which is how
`runs-on: nixos` tracks the latest runner image from the registry.

```toml
[[runner]]
name = "nixos"
labels = ["nixos"]
image = "cr.shine.town/infra/runners/nixos:latest"
pull_policy = "Always"
privileged = true
cpu_request = "500m"
memory_request = "1Gi"
cpu_limit = "2"
memory_limit = "1Gi"
capacity = 1
timeout_seconds = 10800
env = [{ name = "CARGO_BUILD_JOBS", value = "2" }]
```

## Runner protocol

The wire types live in `crates/grit/src/ci/protocol.rs` and are JSON over the
Grit HTTP API:

- a local runner registers and long-polls with its OIDC access token:
  - `POST /api/v1/runner/register` validates the registration and requires
    `runner:manage`;
  - `POST /api/v1/runner/work?wait_seconds=<n>` atomically claims the oldest
    ready queued job whose `runs-on` labels are accepted by the runner and
    matched by a `[[runner]]` definition, issues a job token through Whittle,
    and returns a `LocalClaimResponse` with the job assignment and runner
    definition subset (image, pull policy, privilege, limits, timeout and
    environment). With `wait_seconds > 0` the request long-polls until work
    arrives or the (maximum 30 second) wait expires.
- a Kubernetes/in-job runner claims its assigned job with
  `POST /api/v1/runner/claim` using the job token;
- runner streams step transitions and log lines with
  `POST /api/v1/runner/report`;
- runner polls `GET /api/v1/runner/status` for cancellation.

The job token subject identifies the job (`job:<run>/<job>`); Grit verifies the
Whittle signature, audience, capability and revocation before accepting
runner reports. Local runner `work` requires Grit's Whittle client to be
configured so it can issue job tokens.

Claim responses include the resolved job spec with vendored action manifests
(`actions`), the job's granted (`capabilities`), and `allow_privileged_actions`,
plus per-step `action_capabilities`. The runner verifies that each action's
attenuated capabilities are a subset of the job token and refuses to run an
action whose requested capabilities are wider or which is privileged without
opt-in. Runner reporting and cancellation continue to authenticate with the
job token; only CI action child processes receive the exchanged action token.

## Storage

SQLite tables `workflow_runs`, `workflow_jobs`, `workflow_steps` and
`workflow_logs` mirror the UI model. Logs are retained with the run; deleting a
repository cascades to runs and logs.

## Deployment

Whittle has its own chart (`charts/whittle`); deploy it in the same namespace.
Its bootstrap service named `grit` must have the same client secret that the
Grit chart reads from `whittle.existingSecret`/`whittle.clientSecret`. Set
`whittle.issuer` to the public Whittle URL and point the Grit chart's
`whittle.url` at the in-cluster Service URL; Grit registers its capability
schema at startup and retries briefly while Whittle comes up. Set
`ci.enabled=true` on the Grit chart to add the `grit-ci` sidecar and its
namespace-scoped `batch/jobs` RBAC; `ci.rbac.create` creates the dedicated
ServiceAccount used only by that sidecar. Grit's container keeps no
Kubernetes API token mount.

## Local runner

A local runner uses the same stored OIDC login as other `grit` CLI commands
and requires `runner:manage`. It matches jobs by accepted labels, finds the
corresponding `[[runner]]` definition on the server, receives a short-lived job
token for each assigned job, and executes each step in a Podman container:

```
grit --server https://grit.example login --issuer ... --client-id ... --audience ...
grit --server https://grit.example ci runner start \
  --name laptop --label nixos --label linux --cpu 8
grit ci runner status --name laptop
grit ci runner stop --name laptop
```

- `--label` may be repeated or comma-separated (default `local`); `--name`
  defaults to `$HOSTNAME`, `--capacity` defaults to 1 and `--cpu` is an
  optional declared capability shown in status/registration. This milestone
  executes one job at a time per local runner, so `--capacity` above 1 is only
  declared for now.
- `start` is foreground by default. `--background` re-execs the runner detached,
  writes a mode-0600 state file and mode-0600 log under
  `$GRIT_RUNNER_STATE_DIR` (else `$XDG_STATE_HOME/grit/runners`, else
  `$HOME/.local/state/grit/runners`) and prints how to check status, follow logs
  and stop it. `status` prints JSON state (including whether the pid is alive);
  `stop` sends SIGTERM and removes the state file.
- `GRIT_RUNNER_NAME`, `GRIT_RUNNER_LABELS`, `GRIT_RUNNER_CAPACITY` and
  `GRIT_RUNNER_CPU` provide environment equivalents; `--issuer` selects a
  stored login session. The global `--server`/`GRIT_SERVER` selects Grit.
- Each `run:` step is launched with `podman run --rm --name ... --pull <policy>
  --workdir /workspace[/<working-directory>] --volume <temp>:/workspace:rw`,
  `--privileged` only when the runner definition sets `privileged = true`,
  optional `--cpus`/`--memory` from the runner definition limits, and merged
  runner/job/step environment plus `GRIT_TOKEN`, `GRIT_SERVER`,
  `GRIT_RUNNER_JOB_ID`, `GRIT_RUNNER_JOB_TOKEN` and git askpass settings.
  `actions/checkout` (and `grit/checkout`) checks out on the host into the
  temporary workspace using its attenuated action token. `uses:` CI action
  steps resolve vendored manifests from the assignment just like the cluster
  runner; composite action steps also run in Podman containers, receive
  `INPUT_*`/`GRIT_OUTPUT`/`GITHUB_OUTPUT`, enforce `privileged` opt-in, and
  obtain per-action action tokens from Whittle through
  `LocalRunnerSpec.whittle_url` (or `GRIT_WHITTLE_URL`) and fail closed if
  exchange is needed but unavailable. Output is streamed to
  `/api/v1/runner/report`, the runner polls `/api/v1/runner/status` for
  cancellation, and cancellation removes the container with `podman rm -f`
  and deletes the temporary workspace.

## CLI

```
grit ci list --org acme --repo widget [--status failure] [--branch main]
grit ci run --org acme --repo widget [--workflow ci.yml] [--git-ref v1.0.0]
grit ci view --org acme --repo widget <run>
grit ci logs --org acme --repo widget <run> [--job <id>]
grit ci cancel --org acme --repo widget <run>
grit ci rerun --org acme --repo widget <run>
grit ci runner start [--name <name>] [--label <label>]... [--capacity 1] [--cpu <n>] [--background]
grit ci runner status [--name <name>]
grit ci runner stop [--name <name>]
grit actions validate [--pin .grit/actions.pin] [--format human|json]
grit actions plan [WORKFLOW] [--job JOB] [--pin FILE] [--format human|json]
```

`grit actions validate` checks the pin file's version/tag/digest triple
bindings, blocklist and composite closure. `grit actions plan` dry-runs a raw
workflow file (or one job) through the shared action resolver, validates typed
inputs/outputs, prints the execution graph with declared versions, resolved
hashes, per-policy statuses and severity-sorted warnings, and exits nonzero on
hard failures. Both exit zero when only advisory warnings remain. See
[docs/actions.md](actions.md).

## Deferred ideas

See `docs/wishlist.md` for distributed tracing/audit, Kubernetes ServiceAccount
OIDC bootstrap identities, ZITADEL subject-token exchange at Whittle, sender
binding, the revocation security-audit item, per-action filesystem/network
sandboxing, cross-repository action resolution/pinning, allow-list settings
wiring for privileged opt-in, local runner concurrency and worker-pool
auto-scaling.
