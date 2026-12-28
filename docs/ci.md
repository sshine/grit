# Grit CI

Grit CI runs workflows from a repository's `.grit/workflows/` directory as
Kubernetes `batch/v1` Jobs. Workflows close to GitHub/Forgejo Actions are
supported: when a repository has no `.grit/workflows/` files, Grit translates
`.forgejo/workflows/` and then `.github/workflows/` files. The canonical format
is Grit's own and adds cross-repository job-token capabilities and explicit
`[[runner]]` definitions out of tree in `_root/_config/config.toml`.

Workflows are discovered with a configurable directory preference:
`_root/_config/config.toml` sets the default with `[ci] workflows = "grit"`,
organisation `defaults.toml` may set `[repo] workflows`, and
`repos/<name>.toml` may override it per repository. Values are `grit` (only
`.grit/workflows/`, the default), `github` (fall back to `.github/workflows/`),
`forgejo` (fall back to `.forgejo/workflows/`), or `either` (fall back to
whichever of `.github/workflows/` and `.forgejo/workflows/` is present, and
neither when both exist). The repository Actions tab shows a cached count of
valid workflows in the selected directory; the count is recalculated when a
push touches any workflow directory and is invalidated when the preference
changes.

The model is deliberately small: a **workflow** declares triggers, jobs and
steps; a **workflow run** is one trigger occurrence for a commit and ref; a
**job** is one entry under `jobs:` scheduled onto a **runner definition** by its
`runs-on` labels; a **step** is a built-in action or a shell command.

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
  with the job token, performs checkout and runs steps in the runner image
  (infra/runners-compatible), streams logs/status back to Grit and exits. The
  Job's init container copies a relocatable runner payload (binary, dynamic
  loader and libraries) into a shared volume so the runner works inside an
  infra/runners image built from a different Nix store. If a job step runs an
  unmodified runner image entrypoint, runner definitions still control image,
  pull policy, privileges, resources, capacity, timeout and environment.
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
      - name: Check, test and build
        run: nix flake check
```

`workflow_dispatch` can be called from the UI, API or CLI by a caller with the
`runner:exec` action. `runner:exec` also guards cancel and rerun.
`runner:manage` manages runner definitions and runner-level CI operations.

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

- runner claims its assigned job with `POST /api/v1/runner/claim` using the job
  token;
- runner streams step transitions and log lines with
  `POST /api/v1/runner/report`;
- runner polls `GET /api/v1/runner/status` for cancellation.

The job token subject identifies the job (`job:<run>/<job>`); Grit verifies the
Whittle signature, audience, capability and revocation before accepting
runner reports.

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

## CLI

```
grit ci list --org acme --repo widget [--status failure] [--branch main]
grit ci run --org acme --repo widget [--workflow ci.yml] [--git-ref v1.0.0]
grit ci view --org acme --repo widget <run>
grit ci logs --org acme --repo widget <run> [--job <id>]
grit ci cancel --org acme --repo widget <run>
grit ci rerun --org acme --repo widget <run>
```

## Deferred ideas

See `docs/wishlist.md` for distributed tracing/audit, Kubernetes ServiceAccount
OIDC bootstrap identities, ZITADEL subject-token exchange at Whittle, sender
binding and the revocation security-audit item.
