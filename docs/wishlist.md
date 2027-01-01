# Rule wishlist

Grit's rules feature (`rule` entities with targets and restrictions, managed
with `rule:manage`) currently covers force-push protection, creation, update
and deletion restrictions, branch-name regex allowlists and commit-metadata
regex allowlists. This wishlist records deferred rule kinds and requirements,
with implementation notes from the Enroute investigation. Terminology follows
[`domain-model.md`](domain-model.md): each named object is a **rule**, it
applies to refs via **targets**, and the action to manage rules is
`rule:manage`.

## Organization overview metrics

The forge landing page shows organisation cards with accessible repository
count, public repository count and visible release count. Further aggregate
metrics are deferred until they can be served from cheap scoped aggregates:

- **Contributor counts and commit totals** — require walking commit history
  beyond the current bounded first-page summaries; cache per-repository totals
  when they are computed.
- **Repository storage size** — requires aggregating object or pack sizes for
  each repository through the backend.
- **CI run activity** — stored workflow runs can be aggregated per organisation,
  but counts must respect repository access and filters; defer until the page
  can issue one scoped aggregate query.
- **Organisation-wide language distribution** — can aggregate existing
  `repo_languages` rows, but should show how many repositories have been scanned
  and reuse the bounded scan queue rather than triggering scans for every
  repository on the landing page.

## Require linear history

Reject pushes to targeted refs that introduce merge commits.

- Enroute's `pre_receive_mode = objects` is already enabled, so Grit can inspect
  the pushed objects during `pre_receive`.
- Enroute `ListCommits` exposes all `parent_commit_ids`, but currently walks
  first parents only. Detecting a merge commit reliably needs a full commit-graph
  walk or an Enroute range/multi-parent extension.
- The check must inspect merge commits in the **newly pushed range** only, not
  pre-existing history, and allow deletes/non-target updates according to the
  rule's targets.

## Require merge queue

Requires a pull-request/merge-queue feature that Grit does not have yet.

- Enroute's merge-queue pattern is an application-owned queue using
  `UpdateRefs` compare-and-swap plus `IsAncestor` to verify the queued tip is
  based on the current target ref.
- `UpdateRefs` bypasses `pre_receive`, so the application (Grit) must own queue
  ordering, validation and CAS retries; a rule cannot rely on hooks alone.
- This is out of scope until pull requests and a merge queue exist.

## Require signed commits

Reject pushes containing commits without a verified signature.

- Enroute does not currently parse, expose or verify Git commit signatures.
- Implementing this needs an Enroute extension (or a Grit-side parser over
  exposed commit objects) plus a model for accepted keys/signers and whether
  verification failures are diagnostics or rejects.

## Deferred rule kinds depending on out-of-scope features

These GitHub-like requirements depend on features Grit does not currently have.
They remain future rule candidates once the underlying features exist; Enroute
currently exposes git refs, objects and commits only, so none of the underlying
review, deployment, commit status, scan or coverage data exists in Grit or
Enroute yet:

- **Pull request before merging** — needs pull requests (not a Grit feature;
  currently out of scope).
- **Copilot review** — needs pull requests, reviews and an external review
  integration.
- **Deployments to succeed** — needs deployments/environments tracking.
- **Status checks** — needs CI integrations/commit status APIs.
- **Code scanning**, **code quality** and **minimum coverage** — need scan/CI
  results and coverage data attached to commits.

## Deliberately deferred policy features

- **Bypass lists** — deliberately not implemented now. Any future bypass must be
  explicit policy data (subjects, actions and ref patterns) rather than an
  implicit admin/owner exception, consistent with the RBAC model. Enroute's
  `pre_receive` has no bypass path: Grit evaluates rules after authorization, so
  a bypass could be checked in Grit without Enroute changes. `UpdateRefs`
  bypasses `pre_receive`, so queue operations must apply bypass semantics
  themselves.
- **Configurable branch protection** — broader per-branch protection settings
  are future work; start with small, composable rule kinds and targets rather
  than a large protection schema. Existing rules already evaluate per-ref
  commands in `pre_receive` with `pre_receive_mode = objects` and inspect
  introduced commits through `ListCommits`, so more composable checks need no
  Enroute extension; checks needing new repository data would.

## Grit Actions deferred features

Grit Actions core (action references, `.grit/actions.pin`, resolver, registry
and `grit actions validate`/`plan`) is in place alongside the CI action
execution in G2; these related features are deferred:

- **First-class matrix syntax** — A matrix understood by the scheduler rather
  than only sequential runner-side expansion. Simon does not use matrix builds;
  keep this on the wishlist rather than implementing it now.
- **Nix peer-to-peer cache backend research** — Research nix-p2p as a cache
  backend for the cache/Nix cache actions.
- **Custom action SDK and server-side action registry** — The core defines the
  `ActionRegistry` interface and shared content-addressed built-in registry;
  exposing custom repository actions through the Grit server, the SDK for
  writing custom actions, and persisting/resolving pins for cross-repository
  custom actions remain follow-up work. Per-action sandboxing, observability
  and per-action token issuance are tracked under
  [CI actions deferred work](#ci-actions-deferred-work) below.

## Grit Actions policy follow-ups

- **Live action inventory autocomplete in settings** — the allowlist and
  fast-forward override editors currently autocomplete static built-in
  namespace/action suggestions; a follow-up can populate suggestions from the
  actions actually present in the instance's repositories and organisations.
- **Policy explanation and drift badges in the workflow UI** — surface
  advisory fast-forward changes, allowlist denials and per-action override
  effects in the run/plan view so operators can audit why an action resolved
  or was denied.
- **Per-workflow policy overrides** — policy is configured at root, org and
  repository scope; narrower per-workflow allowlists or fast-forward overrides
  remain future work if the organisation/repository scopes prove too coarse.

## Local runners and worker-pool scaling

Deferred work around running jobs outside the in-cluster Kubernetes runner:

- **Concurrent local jobs** — this milestone runs one job per local runner at
  a time and only declares `--capacity`/`--cpu`. Future work can enforce
  capacity, run multiple Podman job slots per runner, and map declared CPU
  capacity onto scheduler placement.
- **Local runner registry, heartbeats and early token revocation** —
  registration is validated and echoed but not persisted as a live inventory,
  and local runner job tokens expire by TTL rather than being revoked as soon
  as the job finishes. A runner table with heartbeats, stale-runner cleanup
  and revocation hooks would make local runners visible beside cluster
  runners.
- **Worker-pool Kubernetes scheduling and scale-from-zero** — the generic
  runner scheduling fields (`node_selector`, `affinity`, `tolerations`,
  `pod_labels`, `pod_annotations`) are implemented; remaining scale-from-zero
  autoscaler work and the distinct "waiting for worker" state are tracked in
  [CI worker pools and autoscaling](#ci-worker-pools-and-autoscaling) below.

## CI worker pools and autoscaling

Grit runner definitions expose generic Kubernetes scheduling fields
(`node_selector`, `affinity`, `tolerations`, `pod_labels` and
`pod_annotations`) so worker pools can be scheduled onto dedicated nodes, but
Grit does not provision or scale that capacity.

- **KEDA / cluster-autoscaler / generic cloud worker-pool integration** —
  implement autoscaling outside Grit, driven by pending runner Jobs or queue
  depth for scale-from-zero pools. Keep Grit's chart and config limited to the
  generic scheduling contract in `docs/ci.md`; do not hardcode a particular
  cloud or scaler.
- **Waiting-for-worker state** — surface a distinct "waiting for a
  worker/node" UI state when a job is matched to a scale-from-zero pool and no
  node exists yet, separate from the current queued "Waiting for a runner"
  notice and from active job execution. This is adjacent UI work that needs
  pool readiness signals from the external scaler.
- **Runner pool capacity and timeout tuning** — richer per-pool capacity,
  concurrency and timeout controls beyond the current per-runner definition
  fields can follow once pool autoscaling exists.

## Cache and Nix caching

Deferred work for the generic cache primitive and the built-in `nix-cache`
CI action beyond repository-scoped content-keyed archives:

- **Nix binary cache / p2p backend** — The current `nix-cache` action snapshots
  store paths through the generic cache API. It does not implement nix-p2p,
  Nix's substituter protocol, or integration with Attic/Cachix style binary
  caches; those remain separate research. The cache is a CI build cache, not a
  replacement for `cache.nixos.org` or a binary cache service.
- **Chunking, compression and deduplication** — Archives are stored whole per
  repository/scope/key and uploaded/downloaded in memory by the runner HTTP
  transport. Content-addressed chunk storage, compression and streaming
  large-archive transfer are future work; retention currently only enforces
  per-scope entry/byte/age bounds and LRU eviction.
- **Cache settings and UI** — Retention defaults are compiled in and can be
  tightened through the prune endpoint or action `prune` input. Per-organisation
  and per-repository retention configuration in `_config` and the Settings
  wizard is deferred (and would need typed settings projection and
  validation).
- **Cross-repository or organisation-shared caches** — Entries are isolated per
  repository and scope. Sharing a cache namespace across repositories would
  need explicit policy/authorization and should not weaken the default
  repository isolation.
- **Cache observability** — Per-action metrics and timings (including cache hit
  ratio and bytes saved/restored) belong to the deferred observability work
  recorded in the plan, not this iteration.

## Whittle and distributed authority

Deferred ideas for running workflows through Whittle and handing out authority
to jobs without weakening Grit's single authorization model:

- **ZITADEL subject-token exchange at Whittle** — Exchange a user's OIDC
  subject token at Whittle for a short-lived job token so workflow runs can act
  on behalf of the triggering user with narrowed scope and a delegator claim,
  instead of sharing long-lived service credentials.
- **Kubernetes ServiceAccount projected-token/OIDC bootstrap identity for
  runners and jobs** — Use projected ServiceAccount tokens as the bootstrap
  identity when the CI control plane starts a runner or job, then exchange
  them for a job-scoped token; keep the bootstrap credential separate from
  Grit actions and scopes.
- **Distributed trace IDs across the whole app for auditing** — Propagate a
  trace ID from HTTP/API requests through GitOps commits, workflow runs, jobs,
  Whittle calls and audit events so an action can be followed across
  components.
- **Security-audit review of revocation verification and caching** — Review how
  job tokens and bindings are revoked, how verification results are cached, and
  the cache lifetime and failure modes before treating caching as a
  performance lever.
- **Optional sender-bound tokens (DPoP/cnf)** — Support DPoP or confirmation
  (`cnf`) claims to bind a job token to the holder's key, as an optional
  hardening step beyond bearer tokens.
- **Poly-repo permission bundles as future sugar** — If repeated multi-repo
  role-preset grants become common, add a bundle expansion as a convenience
  over ordinary bindings; it must not become a second authorization concept.
  Keep explicit bindings and named actions as the canonical model.

## CI actions deferred work

- **Per-action filesystem and network sandboxing** — Token attenuation and the
  privileged opt-in flag are enforced now, but CI actions still run as ordinary
  steps in the job container without a per-action mount/user/net namespace or
  seccomp profile. Deferred beyond action token scoping and `privileged:
  false` enforcement.
- **Cross-repository custom action resolution and pinning** — Current execution
  resolves built-ins embedded in Grit and custom action manifests in the
  triggering repository at the triggering commit. Resolving `org/other@ref`
  from another repository on the same Grit instance, plus pin-file/triple
  binding validation for actions, depends on the G1 resolver integration and is
  intentionally not fetched over the network yet.
- **Action allow-list and privileged opt-in settings** — `ActionResolutionPolicy`
  and `JobAssignment.allow_privileged_actions` exist and default to built-ins
  only / privileged disabled; wiring the root/org/repo allow-list modes and
  privileged opt-in to `_config` settings and the settings wizard belongs to
  the settings/UI follow-up (G3).
- **Server-side per-action token issuance** — The server derives and passes
  attenuated capability lists; the runner exchanges the job token at Whittle to
  obtain the actual child token. Issuing and delivering per-action tokens
  centrally from the server or daemon (and persisting/revoking them
  individually) is deferred; cascading revocation of the job token already
  invalidates descendants.
- **Per-action observability and structured logs** — Timing, resource usage and
  structured per-action logs remain part of the later observability iteration.
- **GitHub runner-file and lifecycle compatibility** — `GITHUB_ENV` and
  `GITHUB_PATH`, action `pre`/`post` hooks, `GITHUB_STATE`/`STATE_*`, and
  automatic post-action cleanup remain deferred while full GitHub Actions
  compatibility is considered.
- **GitHub-hosted API actions** — `actions/github-script`, dependency review,
  Pages deployment and attestation actions need server-side APIs or a
  JavaScript runtime that Grit does not provide; the default catalog instead
  ships native release, artifact, Nix, Rust cache and cache actions.
- **Language-specific setup and container actions** — Toolchain installers
  beyond Nix (`setup-node`, `setup-python`, `setup-go`, `setup-java`,
  `setup-dotnet`, `setup-rust`, `setup-bun`, `setup-uv`) and Docker CLI
  wrappers were intentionally left out: Nix provides the toolchains, and
  container publishing can use a project-specific workflow.
