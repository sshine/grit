# Grit domain model

This glossary is the shared vocabulary for Grit's code, API, UI and docs. Use
these terms consistently; when a new kind of entity is introduced, extend this
document in the same change. If an API or UI label disagrees with this model,
prefer the canonical term below and treat the other word as a bug.

## Authorization vocabulary

- **action** — A single permission string in the form `<resource>:<verb>`, such
  as `contents:write`, `ref:force`, `release:write` or `rule:manage`. Actions
  are the only permissions; there is no admin role and no implicit ordering
  between actions. The current actions are `org:read`, `org:manage`,
  `repo:create`, `repo:manage`, `contents:read`, `contents:write`, `ref:force`,
  `ref:delete`, `release:read`, `release:write`, `rule:manage`, `runner:exec`
  and `runner:manage`. `runner:exec` dispatches, reruns and cancels workflow
  runs; `runner:manage` manages runner definitions.
- **binding** — A grant of one action to one subject, optionally scoped to a
  repository and/or a ref pattern. A binding is `subject + action + optional
  ref pattern` (plus its organisation/repository scope and origin).
- **subject** — The principal expression matched against validated OIDC token
  claims: `anonymous`, `authenticated`, `user:<sub>`/`sub:<sub>`,
  `group:<name>`, `org:<name>`, `role:<name>` or `client:<id>`.
- **ref pattern** — A glob (`*` matches any run including `/`, `?` matches one
  character) that narrows a binding or token scope to matching refs.
- **role preset** — A named bundle of actions: `reader`, `writer`,
  `maintainer` or `owner`. A role preset expands into ordinary bindings when
  applied; it is not a rank or bypass.
- **visibility preset** — A named bundle of bindings for repository visibility:
  `public`, `internal` or `private`. It expands into ordinary bindings with
  `preset:<name>` origin; authorization has no separate visibility check.
- **scope** — A token scope. Token scopes are global (`repo:read`,
  `repo:write`, `repo:maintain`, `repo:manage`, `repo:create`, `org:read`,
  `org:manage`, or an explicit action name such as `rule:manage`),
  organisation-specific (`org:<name>:read` or `org:<name>:manage`), or
  repository-specific (`repo:<org>/<repo>:<scope>[@<ref-pattern>]`). A scope
  **allows actions**; it is an upper bound intersected with bindings, never an
  additional grant.

## Forge entities

- **organisation** — A named namespace that owns repositories and
  organisation-level bindings. Its reserved configuration repository is
  `org/_config`. The synthetic `_root` organisation holds `_root/_config`.
- **repository** — A Git repository in an organisation, stored by Enroute under
  a stable `repo-<uuid>` storage key that is preserved across renames and
  cross-organisation **repository transfers**. A repository owns refs, releases,
  assets, rules and (when reserved) its `_config` configuration tree. Its
  configuration sets the visibility preset, default branch, description, archive
  state and the `immutable_releases` setting. A repository transfer moves the
  repository, its rules, settings and repository-scoped bindings to another
  organisation while organisation-scoped bindings stay with their organisations;
  the source and target `_config` repositories each record the move in a commit,
  and `config_from`/`extends` relationships are organisation-local so a
  referenced repository cannot be transferred while linked.
- **repository redirect** — The old `org/repo` path remembered after a repository
  transfer. It resolves old Git clone URLs to the moved repository with access
  checked at the target, and redirects old browser and API `GET` URLs to the
  repository's current path. A redirect follows the repository across later
  transfers, is overwritten when a new repository is created at the old path,
  and is removed when its repository is deleted.
- **repository activity** — A derived per-repository commit history counted from
  unique commits reachable from any branch tip (`refs/heads/*`), deduplicated in
  `repo_commits` and aggregated by UTC day in `repo_activity_daily`. Pushes enqueue
  a bounded background sync; reads render cached activity immediately. An
  **activity graph** adapts its time window to the repository age across
  24-hour, 3-day, 7-day, 30-day, 90-day, 180-day and 1-year boundaries (rolling
  to the last year for older repositories), and organisation pages combine the
  visible repositories' activity. An **activity heatmap** is the calendar view
  of organisation activity: one square per UTC day over the last year, shaded
  by commit count; organisation pages show it as a tab beside the activity
  graph, and hovering a day shows the total and per-repository commit counts for
  that day. `_root/_config/config.toml`'s
  `[activity] retain_force_pushed` setting controls whether commits discarded by
  a force push or branch deletion remain in the graph; it defaults to `false`.
- **language distribution** — A derived per-repository view of code lines by
  language for a commit snapshot, counted with the embedded `clocr` scanner and
  cached per repository commit in SQLite (`repo_languages`). Requests render the
  latest cached snapshot and enqueue one background scan per stale repository;
  the queue bounds how many scans run concurrently. It describes the distribution
  of tracked code, not test **coverage**; "coverage" in Grit means test coverage
  results.
- **repository sidebar component** — One of the configurable right-hand bar
  cards on repository pages: `about`, `clone`, `contributors`, `releases`,
  `languages`, `activity` or `command_line`. `_root/_config/config.toml` lists
  the visible components and their order in `display.repo_sidebar`; omitting a
  component hides it, and the list may be empty. The root settings wizard
  exposes this list as an ordered-list control.
- **repository tab** — One of the configurable repository header navigation
  links: `code`, `commits`, `branches`, `tags`, `actions`, `releases` or
  `settings`. `_root/_config/config.toml` lists the visible tabs and their
  order in `display.repo_tabs`; omitting a tab hides it, the default order puts
  commits, branches and tags immediately after code, and the root settings
  wizard exposes the list as an ordered-list control.
- **settings projection** — The typed view of a configuration model shared by
  the TOML schema and the server-rendered Settings wizard. Every model field is
  explicitly projected to a wizard control, `WizardPending` (temporarily
  code-only and visibly flagged), or `CodeOnly` (intentionally code-only), so
  adding a TOML field without accounting for the wizard is a compile error.
- **config repository (`_config`)** — The reserved, hidden repository
  `org/_config` that is the GitOps source of truth for an organisation's
  settings, bindings, rules and repository definitions (`org.toml`,
  `defaults.toml`, `repos/<name>.toml`, `rules/<name>.toml`); ordinary
  repositories in the organisation may serve as templates. SQLite is a
  rebuildable projection of it.
- **root config (`_root/_config`)** — The reserved, hidden instance
  configuration repository containing `config.toml`, `orgs.toml`,
  `org-template.toml` and `repo-defaults.toml`. It is the source of truth for
  instance settings, the organisation list and templates for new organisations.
- **template** — A configuration file in `_root/_config` used to seed a new
  organisation's `_config` repository (`org-template.toml` and
  `repo-defaults.toml`), or any ordinary repository selected when creating a
  new repository. A new organisation receives a **snapshot template copy**: a
  one-time copy that then evolves independently. When creating a repository from
  a repository template, configuration is either a snapshot **copy** of the
  template's resolved settings, bindings and rules, live configuration via
  `config_from` (**sync**), or absent (**none**); it may also copy the
  template's default-branch content into the new repository's initial commit
  (snapshot only; no history is copied). Underscore-prefixed template repository
  names are merely hidden like any other hidden repository; there is no magic
  `_template` name. A **synced config** (**`config_from`**) tracks another
  repository's resolved settings, bindings, rules and `immutable_releases`
  setting live in the same organisation rather than copying them; the child
  keeps its own `storage_key` and may not declare other settings, bindings or
  rules. Use `config_from` for that relationship, not "template".
- **validation diagnostic** — A structured error produced when validating
  `_config` files or a direct push, identifying the offending file/path, a
  stable code and what is invalid (for example malformed TOML, a removed
  settings section, a changed `storage_key` or a non-default-branch config
  push). Diagnostics are grouped into four progressive stages: layout, TOML
  syntax, schema and semantics. Surface these as diagnostics, not generic
  failures.
- **ref** — A Git reference owned by Enroute, named in full (`refs/...`).
  **Branches** are refs under `refs/heads/`; **tags** are refs under
  `refs/tags/`. Ref-scoped actions apply to refs; `ref:force` allows a
  non-fast-forward update and `ref:delete` allows deletion.
- **release** — Metadata attached to an existing Git tag in a repository:
  title, Markdown notes, draft/prerelease state, assets and publication state.
  When the repository setting `immutable_releases` is enabled, published
  releases cannot upload or delete assets, change their tag, be deleted or move
  back to draft, and Git updates or deletions of the matching tag ref are
  rejected; title, notes and prerelease state remain editable, and draft
  releases remain mutable.
- **asset** — A release asset: a named file with optional label, content type,
  size, SHA-256 digest and download count, stored beside SQLite. "Asset" always
  means a release asset here, not a Git object or static web asset.
- **rule** — A named, repository-scoped policy object stored in
  `rules/<repository>.toml` and enforced by `pre_receive`. Each rule has a
  unique name (1 to 100 characters), `enforcement` `active` or `disabled`
  (defaults to `disabled` when omitted; only active rules are enforced),
  **targets** selecting refs via `default_branch = true`, short-glob
  `branch_patterns` and `tag_patterns`, and full-ref-glob `exclude` patterns,
  and one or more restrictions: `block_force_push`, `restrict_creations`,
  `restrict_updates`, `restrict_deletions`, a `branch_name_patterns` full-match
  regex allowlist for newly created branch names, or full-match commit-metadata
  regex allowlists (`email` for both author and committer email addresses, and
  `message_subject`) under `[rule.commit_metadata]`. A rule needs at least one
  target and one restriction; branch-name and commit-metadata allowlists require
  a branch target, and an active rule's branch-name allowlist must accept the
  repository's default branch when the rule targets it; commit-metadata
  allowlists check commits introduced by branch pushes. The action that manages
  rules is `rule:manage`. Use **rule** consistently for this object.
- **runner** — A configured workflow execution target, described by a
  **runner definition** in `_root/_config/config.toml` under `[[runner]]`. A
  runner definition maps `runs-on` labels to the container image, pull policy,
  privilege setting, CPU/memory requests and limits, capacity, timeout and
  environment that the Grit CI daemon uses to create Kubernetes Jobs for
  matching jobs. It may also declare generic Kubernetes worker-pool scheduling
  fields—`node_selector`, `affinity`, `tolerations`, `pod_labels` and
  `pod_annotations`—rendered onto the job pod template without Grit knowing
  about a particular cluster or autoscaler. Use **runner** for the execution
  target and **runner definition** for its configuration entry. A **local
  runner** is a runner process started from a user's OIDC login that registers
  through the runner API, long-polls for matching jobs, receives a short-lived
  job token, and executes the job's steps in Podman containers; it requires
  `runner:manage` and runs one job at a time in this milestone.
- **workflow** — A YAML workflow definition stored in `.grit/workflows/*.yml`
  in a repository. `.forgejo/workflows/` and `.github/workflows/` are fallback
  locations whose GitHub/Forgejo-style workflow YAML is translated into Grit
  vocabulary. Use **workflow** for the definition, not
  "pipeline" or "CI config"; managing runner definitions uses `runner:manage`,
  and dispatching, rerunning or cancelling runs uses `runner:exec`.
- **workflow run** — One execution of a workflow, triggered by a push, a tag
  or a manual dispatch. A workflow run contains one or more **jobs**; it can be
  dispatched, rerun or cancelled with `runner:exec`.
- **job** — One unit of work in a workflow run, selected for a **runner** by its
  `runs-on` labels. Each job executes its **steps** in the runner's container
  and receives a **job token**.
- **step** — One shell command (`run:`) or **CI action** (`uses:`) inside a job,
  executed in order on the job's runner.
- **job token** — A short-lived Whittle-issued JWT scoped to one job, used by
  workflow steps to authenticate Grit and Enroute operations. The canonical
  term is **job token**, not "job capability token" or "CI token".
- **CI action** — A reusable, versioned workflow step implementation referenced
  by a step's `uses:` as `org/repo[/path]@ref`, for example
  `actions/checkout@v4` or `acme/shared-action@v1`. A CI action is defined by
  an **action manifest** (`action.yml` or `action.yaml`) with typed inputs and
  outputs, optional `permissions`, a `privileged` flag defaulting to `false`,
  and a `runs:` block that is either an embedded `builtin` or a `composite`
  sequence of steps. **Built-in CI actions** are vendored in lockstep with Grit
  and embedded in the binary from `crates/grit/actions/`; the `actions/` and
  `grit/` namespaces resolve to built-ins (with `actions/checkout@*` and
  `grit/checkout@*` canonicalized to `grit/checkout@v1`, and every
  `grit/<name>@*` accepted as an alias for `actions/<name>@*`). The `actions`
  organisation name is reserved and built-ins are upgraded only with Grit; they
  are documented as embedded Markdown at `/actions/<name>`, not stored as live
  repositories. Custom CI actions are resolved from manifests in the
  triggering repository at the triggering commit; Grit never fetches actions
  over the network. Use **CI action** (or **built-in action**, **composite
  action**, **action manifest**) for this entity, not bare "action", which in
  authorization means a permission string.
- **action token** — The attenuated token derived for one CI action step from
  the job token by intersecting the action manifest's `permissions:` with the
  job's capabilities. An action token is strictly narrower than the job token,
  never carries the delegation capability, and is passed to the action's
  process as `GRIT_TOKEN` for the duration of that action invocation. The
  canonical term is **action token**, not "action capability token".
- **privileged action** — A CI action whose manifest sets `privileged: true`.
  Privileged actions are disabled by default and are rejected when resolved or
  executed unless policy explicitly opts in.
- **action policy** — The `_config` configuration that decides which **CI
  action** references workflows may resolve and whether pinned versions may
  fast-forward (the Grit Actions policy). An action policy has a **policy
  mode** (`builtins` for the curated built-in CI actions shipped with Grit, the
  default; `all` for every custom CI action in this Grit instance; or
  `allowlist` for the entries in `allow`), an **allowlist** of namespace or
  action targets (`org`, `org/*`, `org/repo`, `org/repo/path`, never with
  `@version`), a **fast-forward policy** (`strict` by default, or `advisory`
  for allowed actions), and optional per-action **fast-forward overrides**
  (`[[actions.fast_forward_override]]`). The root policy lives in
  `_root/_config/config.toml` under `[actions]`; organisation `defaults.toml`
  and repository `repos/<name>.toml` may set `[repo.actions]` to override it.
  Precedence is repository → `extends` chain → organisation defaults → root
  `[actions]` → built-in default. Action policy is not an authorization action;
  it constrains CI action resolution and is managed through `_config` settings.
- **cache entry** — A repository-scoped, content-keyed archive stored beside
  SQLite and release assets, with metadata in the `cache_entries` table. Each
  entry has a logical `scope` (for example `default` or `nix-cache`), a
  printable `key`, a SHA-256 content hash, a size, creation and last-access
  timestamps and an access count. A repository and scope isolate entries from
  every other repository and scope; the same key in a different scope or
  repository is a different entry. Restores look up the exact key first and
  then the newest entry matching each newline-separated `restore-keys` prefix.
  Entries are bounded by a prune policy (entry count, total bytes, maximum age
  since last access) and least-recently-accessed entries are evicted first.
  The built-in `cache` and `nix-cache` CI actions read and write cache entries
  through the repository cache API. Use **cache entry** for these archives,
  not "cache asset" or "cache blob".
- **workflow artifact** — A named archive attached to one **workflow run** and
  stored beside cache entries, with metadata in the `workflow_artifacts`
  table. Artifacts pass files between jobs in the same run; they are not
  reusable caches and not release assets. The built-in `upload-artifact` and
  `download-artifact` CI actions create and restore workflow artifacts. Prefer
  **workflow artifact** over "artifact" when a release **asset** could be
  confused with it.

## Grit Actions core entities

The Grit Actions core (action references, `.grit/actions.pin`, the
content-addressed registry, resolver and offline `validate`/`plan` tools)
extends the **CI action** entity above with these offline resolution and
pinning terms. None of them is an authorization **action**.

- **Grit Action** — The Grit Actions core's name for a **CI action** as
  represented by registry content, a pin entry and a plan node. The core's
  typed manifest representation is `action.toml` (see **action manifest**
  below); workflow CI actions are currently declared with `action.yml` /
  `action.yaml` as described above. Prefer the canonical **CI action** term in
  prose and workflow documentation.
- **action reference** — `org/repo[/path]@version`, naming a CI action and a
  SemVer shorthand (`@v4` floats major, `@v4.1` floats minor, `@v4.1.2` is
  exact). The built-in `actions/*` and `grit/*` namespaces resolve to embedded
  built-in CI actions; the G1 core registry canonicalizes built-in content
  under `actions/` and treats `grit/checkout` as a compatibility alias, while
  the G2 CI runtime canonicalizes `actions/checkout@*` and `grit/checkout@*` to
  `grit/checkout@v1`. Unifying those built-in spellings is follow-up
  integration.
- **action manifest** — Typed declaration of a CI action's name, description,
  inputs, outputs, `runs` shape, privilege opt-in and lifecycle metadata.
  Runtime workflow CI actions use `action.yml`/`action.yaml`; the Grit Actions
  core registry's manifest representation is `action.toml`, which additionally
  carries `archived` and `deprecated` metadata with migration hints for the
  resolver and planner. Composite manifests list nested steps that reference
  other CI actions.
- **action pin file** — The TOML file `.grit/actions.pin` committing an action
  reference to the exact SemVer `version`, Git `tag` and `sha256` content
  `digest`. The three values form a triple binding validated against the
  registry. Pin entries for composite actions also record immediate
  `dependencies`, with every transitive dependency present as its own pin
  entry. Use **action pin file** (or **pin file**), not "lock file".
- **action registry** — The content-addressed store keyed by SHA-256 content
  digest that implements the resolver's `ActionRegistry` interface. It maps
  action identities to immutable releases (version, tag, digest), shares one
  payload per digest, records repository rename and built-in compatibility
  aliases, and can revoke a content hash in the blocklist so every resolution
  of that content fails, including renamed forks. Built-in CI actions are
  exposed through the shared built-in registry.

## Terms to avoid and their canonical replacements

| Avoid / casual term | Use |
|---|---|
| capability (for a permission string or scope grant) | **action** (for `contents:write`, `rule:manage`, etc.) or **scope** (for the token scope that allows actions) |
| capability (for a reusable workflow step implementation) | **CI action** |
| `ci:` actions such as `ci:run` or `ci:manage` | **`runner:` actions** (`runner:exec`, `runner:manage`) |
| job capability token, CI token | **job token** |
| action capability token, scoped action token | **action token** |
| workflow plugin, marketplace action | **CI action** (built-in or custom) |
| privileged plugin/action bypass | **privileged action** with explicit opt-in |
| pipeline, CI config | **workflow** |
| CI run, build | **workflow run** |
| ruleset, ref rule, ref guard | **rule** |
| permission bundle / role (as a stored set of actions) | **role preset** |
| visibility mode / visibility policy | **visibility preset** |
| parent_commit_ids walk etc. in user-facing docs | describe the **rule** and its **targets**; implementation detail belongs in `docs/wishlist.md` or code comments |
| token permission | **token scope** |
| code coverage / language coverage (for the GitHub-style language bar) | **language distribution** |
| GitHub Action | **CI action** (built-in or custom) |
| Grit Action (in prose) | **CI action**; **Grit Actions core** for the offline pin/resolver/planner subsystem |
| lock file (for CI actions) | **action pin file** (or **pin file**) |
| action hash, content hash | **content digest** (`sha256:...`) |
| whitelist (for allowed CI actions) | **allowlist** (with **allow** entries) |
| blacklist (for revoked CI actions) | **blocklist** |
| capability (for a CI action reference or action policy) | **CI action** or **action policy** (depending on meaning) |
| cache asset, cache blob, cache file (for a cached archive) | **cache entry** (the metadata and archive identified by repository, scope and key) |

Pull requests and merge requests are **not** a Grit feature currently; refer to
them only when describing deferred work in `docs/wishlist.md`. Likewise issues,
reviews, wikis, webhooks, a merge queue, commit status checks and a
package/container registry are out of scope or deferred, not existing entities.
Workflows, workflow runs, jobs, steps and runner definitions are the CI/Whittle
entities described above.

## Extending this model

When introducing a new kind of entity (for example a rule kind, a
merge-queue item or a deployment), add it to this glossary, state its
relationships to organisations, repositories, refs and subjects, and add any
retired synonym to the table above in the same change. Authorization changes
must also update `docs/rbac.md`; deferred rule requirements live in
`docs/wishlist.md`.
