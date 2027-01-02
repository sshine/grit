# Configuration repositories

Grit uses reserved, hidden `_config` repositories in Enroute as the source of
truth for organisations, repositories, visibility, archive state, RBAC bindings
and rules. SQLite is a rebuildable projection used by the hot policy and read
paths. Every API/CLI settings change becomes a commit in the relevant `_config`
repository, and a Git push to a `_config` repository is validated in
`pre_receive` and applied in `post_receive`.

## Reserved repositories

- `_root/_config` is the instance configuration repository. Its `orgs.toml`
  lists organisations, and its files are the templates copied into a new
  organisation's `_config` repository.
- Every organisation gets its own `org/_config` repository. `_config` is a
  reserved repository name and cannot be created through the repository API or
  renamed/deleted through it.
- All repository names beginning with `_` are **hidden**. hidden is orthogonal
  to `public`, `internal` and `private`: access is still decided by normal RBAC
  bindings and visibility presets. hidden repositories are omitted from normal
  listings and can be included with `show_hidden=true` (API/HTML) or
  `--show-hidden` (CLI). The instance setting `display.hide_underscore_repos`
  in `_root/_config/config.toml` defaults to `true`; when set to `false`,
  underscore repositories are shown by default.
- `_root` is likewise omitted from the default organisation listing.

## File layout and TOML schema

Root `_root/_config`:

```toml
# config.toml
schema_version = 1

[gitops]
allow_mutations = true

[display]
hide_underscore_repos = true
hide_unauthorized_pages = true
repo_sidebar = ["about", "clone", "contributors", "releases", "languages", "activity", "command_line"]
repo_tabs = ["code", "commits", "branches", "tags", "actions", "releases", "settings"]

[site]
title = "grit"
subtitle = "git forge"
description = "A minimal OIDC-first Git forge built on Enroute. Sign in to see private repositories."

[activity]
retain_force_pushed = false
```

`schema_version` records applied configuration/RBAC migrations; a missing value
is treated as `0` and startup upgrades older configurations (see
[rbac.md](rbac.md#changing-roles-and-presets-migration-pattern)).

The `[site]` values configure the header brand and the anonymous landing page
profile (title, subtitle and description). Missing `[site]` sections in older
root configs fall back to these defaults and are added to the root
`config.toml` on startup. The Helm defaults Job only manages `[gitops]` and
`display.hide_underscore_repos`; it preserves edited `[site]`, root settings
wizard fields, `display.hide_unauthorized_pages`, `display.repo_sidebar` and
`display.repo_tabs`.

`display.repo_sidebar` selects the right-hand bar components shown on
repository pages and their order. The components are `about`, `clone`,
`contributors`, `releases`, `languages`, `activity` and `command_line`; the default order
is `["about", "clone", "contributors", "releases", "languages", "activity", "command_line"]`.
Omitting a component hides it, and an empty list hides every component. Unknown
or duplicate component names are configuration validation errors. A component
whose data is empty (for example `languages` before any code is detected or
`contributors` with no commit authors) is still omitted naturally. The `clone`
component renders the repository clone URL and copy button under **Clone this
repository**.

`display.repo_tabs` selects the repository header tabs shown on repository
pages and their order. The tabs are `code`, `commits`, `branches`, `tags`,
`actions`, `releases` and `settings`; the default order is
`["code", "commits", "branches", "tags", "actions", "releases", "settings"]`.
Omitting a tab hides it, and an empty list hides every tab. Unknown or
duplicate tab names are configuration validation errors.

When `display.hide_unauthorized_pages` is `true` (the default), HTML pages the
caller is not allowed to read return `404 Not found`, matching GitHub's
approach of not revealing whether a private repository exists. Setting it to
`false` returns the actual `401`/`403` response with a pedagogical policy
message explaining which action is missing.

```toml
# config.toml
schema_version = 2

[ci]
# Default workflow directory: "grit" (.grit/workflows/ only), "github"
# (.github/workflows/ fallback), "forgejo" (.forgejo/workflows/ fallback) or
# "either" (one of github/forgejo if only one exists, neither if both do).
workflows = "grit"

[actions]
# Grit Actions policy: "builtins" (the default, curated actions shipped with
# Grit), "all" (also allow custom actions in this instance), or "allowlist".
mode = "builtins"
# Namespaces/actions allowed when mode = "allowlist". Entries are namespaces
# ("acme", "acme/*", "acme/actions") or actions without a version suffix
# ("acme/actions/deploy"); @v4 belongs in the workflow/pin file, not here.
allow = []
# "strict" keeps the exact pinned version/hash; "advisory" lets allowed
# actions resolve the latest compatible version and records the new hash.
fast_forward = "strict"

# Optional per-action/namespace fast-forward override.
[[actions.fast_forward_override]]
action = "actions/checkout"
policy = "advisory"
```

Grit Actions policy is configured at three scopes:

- **Root** (`_root/_config/config.toml`): the `[actions]` table is the
  instance-wide default. Missing `[actions]` or missing fields keep
  `mode = "builtins"` and `fast_forward = "strict"`.
- **Organisation** (`org/_config/defaults.toml`): `[repo.actions]` sets the
  organisation default for repositories without a more specific override.
- **Repository** (`org/_config/repos/<name>.toml`): `[repo.actions]` sets the
  repository policy, and `extends` chains inherit it like other repository
  settings. A `config_from` child cannot declare its own `[repo.actions]`; it
  follows its source's policy.

Precedence is repository `[repo.actions]` → `extends` chain → `defaults.toml`
`[repo.actions]` → root `[actions]` → built-in default (`builtins` only,
`strict` fast-forward). A `[repo.actions]` section replaces the inherited
policy as a whole; omitted fields inside that section take their defaults
(`mode = "builtins"`, `fast_forward = "strict"`, empty `allow` and
`fast_forward_override`). A repository snapshot copies the resolved action
policy into the new repository file; a `config_from` child follows its source
live.

The settings wizard on the instance, organisation and repository settings pages
renders the same fields: policy mode radio buttons, an ordered allowlist
editor with add/remove rows and autocomplete suggestions for namespace/action
names, a fast-forward policy select, and a per-action override list. Read-only
callers see disabled controls and the usual read-only banner. Saving uses the
same form/CAS commit path as the other `_config` fields.

Validation reports stable diagnostics including
`config::invalid-action-policy-mode`, `config::invalid-fast-forward-policy`,
`config::invalid-action-allow-entry`, `config::duplicate-action-allow-entry`,
`config::empty-action-allowlist`, `config::invalid-action-fast-forward-override`,
`config::duplicate-action-fast-forward-override` and
`config::config-from-conflict`. Allowlist/override targets reject `@version`
suffixes and empty or invalid path segments; `*` is only valid as the final
namespace segment (for example `acme/*`).

```toml
# repo-defaults.toml — initial defaults.toml for new organisations
[repo]
visibility = "internal"
default_branch = "main"
# archived = false
# immutable_releases = false
# workflows = "grit"
```

```toml
# org-template.toml — initial org.toml for new organisations
[org]
description = ""
```

```toml
# orgs.toml
orgs = ["grit", "acme"]
```

Organisation `org/_config`:

```toml
# org.toml
[org]
description = "Acme"

[[binding]]
subject = "user:alice"
action = "org:manage"
```

```toml
# defaults.toml — applied to every repository unless the repo overrides it
[repo]
visibility = "private"
default_branch = "main"
# archived = false
# immutable_releases = false
# workflows = "github"

# Optional org-wide Grit Actions policy override for repositories.
# [repo.actions]
# mode = "allowlist"
# allow = ["acme/*", "actions/*"]
# fast_forward = "strict"
```

```toml
# repos/<name>.toml — one file per repository
[repo]
description = ""
storage_key = "repo-..."   # stable Enroute key, maintained by Grit
extends = "base"           # optional: inherit settings and bindings from repos/base.toml
# config_from = "base"     # optional alternative: follow base's configuration live
visibility = "public"
default_branch = "main"
archived = false
immutable_releases = false
workflows = "github"      # optional override of the org/default workflow source

# Optional repository Grit Actions policy override.
# [repo.actions]
# mode = "builtins"
# fast_forward = "strict"

[[binding]]
subject = "group:devs"
action = "contents:read"
ref_pattern = "refs/heads/main"
```

```toml
# rules/<name>.toml — optional per-repository rules; one [[rule]] table per rule
[[rule]]
name = "protect-main"
enforcement = "active"        # active or disabled; defaults to disabled when omitted
default_branch = true         # target this repository's default branch
branch_patterns = ["release/*"]
tag_patterns = ["v*"]
exclude = ["refs/heads/release/next"]
block_force_push = true
restrict_creations = false
restrict_updates = false
restrict_deletions = true
branch_name_patterns = ["^main$", "^release/[0-9]+$"]

[rule.commit_metadata]
email = ["^.+@example\\.com$"]
message_subject = ["^(feat|fix): .+"]
```

Rules files are named `rules/<name>.toml` for an existing repository and must
contain at least one `[[rule]]` entry; delete the file (or use the rules API/CLI
clear operation) to remove rules. Each rule needs a unique name of 1 to 100
characters, `enforcement` `active` or `disabled` (defaults to `disabled` when
omitted), at least one target (`default_branch`, `branch_patterns` or
`tag_patterns`) and at least one restriction (`block_force_push`,
`restrict_creations`, `restrict_updates`, `restrict_deletions`,
`branch_name_patterns` or `[rule.commit_metadata]`). `branch_patterns` and
`tag_patterns` are short globs written without the `refs/heads/` or
`refs/tags/` prefix; `exclude` uses full ref globs starting with `refs/`.
`branch_name_patterns` and `[rule.commit_metadata]` are full-match Rust regex
allowlists that require a branch target and only apply to active rules. The
branch-name allowlist constrains newly created branch names and must accept the
repository's default branch when the active rule targets it.
`[rule.commit_metadata]` fields are `email` (shared by author and committer
email addresses) and `message_subject`, checked against commits introduced by
branch pushes.

Resolution order for repository settings is `repos/<name>.toml` → optional
`extends` chain (within the same organisation) → `defaults.toml`. Inherited
bindings are combined and deduplicated. `storage_key` is never inherited and is
preserved across repository renames; when a repository is first created by a
config push without one, Grit allocates it and records it in a follow-up
commit. Removing an entire settings section (for example emptying a repository
file or removing `[repo]`) is invalid. Deleting a repository is an API
operation, not a GitOps edit; setting `archived = true` is the GitOps way to
retire one.

### Templates and `config_from`

Any repository can act as a repository template. Selecting a template when
creating a repository supports two configuration modes and optional content
copy:

- **Configuration snapshot (`copy`)**: copies the template's resolved settings
  (including visibility, default branch, archived and `immutable_releases`),
  bindings and `rules/<template>.toml` into the new repository's own
  `repos/<name>.toml` and `rules/<name>.toml`. Later template edits do not
  affect the new repository.
- **Live configuration sync (`sync`)**: writes only
  `config_from = "<template>"` plus the new repository's own `storage_key` into
  `repos/<name>.toml`. A repository file with `config_from` may not declare any
  other settings fields (`description`, `extends`, `visibility`,
  `default_branch`, `archived`, `immutable_releases`) besides its own
  `storage_key`, `[[binding]]` entries, or its own `rules/<name>.toml`; Grit
  validates these conflicts. The child
  resolves the template's resolved settings, bindings, rules and immutable
  release setting, so template changes reconcile onto the child. Self
  references, cycles and unknown/dangling sources are rejected, and a repository
  referenced as a `config_from` source cannot be renamed or deleted until
  references are removed. Every child keeps its own `storage_key`, Git storage
  and content. `archived` is synced like every other setting.
- **Content snapshot (`content`)**: copies the template's default-branch tree
  into a single new initial commit in the new empty repository with the caller's
  identity and the message `Create repository from template <source>`. No
  history is copied. Regular, executable and symlink file modes are preserved;
  missing/empty template branches and blobs over the 8 MiB limit fail clearly
  without a partial copy. Using a template requires `contents:read` on the
  template and `repo:create` on the organisation; underscore-prefixed templates
  use the normal hidden repository rules (`show_hidden`/`--show-hidden`). API
  requests that select `copy` or `sync` while also sending explicit
  `description`, `visibility` or `default_branch` values are rejected.

### Repository transfer

An existing repository can be transferred to another organisation with
`POST /api/v1/orgs/{org}/repos/{repo}/transfer` and body `{"org":"target"}`, or
from the CLI with
`grit repo transfer --org <source> --name <repo> --to-org <target>`. The
response is the repository record now owned by the target organisation. The
transfer keeps the repository's stable Enroute `storage_key`, Git history,
refs/tags and contents, releases, rules, settings (description, visibility
default branch, archive state, `immutable_releases`, workflow source and Grit
Actions policy) and repository-scoped bindings. Organisation-scoped bindings
stay with their source and target organisations; they apply to the transferred
repository only through the target organisation's own bindings from then on.

The API requires `repo:manage` on the source repository and `repo:create` on
the target organisation, respects `gitops.allow_mutations` (including the
`X-Grit-Allow-Mutations: true` header and CLI `--allow-config-mutations`), and
records an audit event with action `repo:transfer` on the destination path. It
rejects the reserved `_config` repository, the reserved `_root` and `actions`
organisations, transfers within the same organisation (use rename), target name
conflicts, and any repository that is itself configured with `config_from` or
`extends` or that other repositories in the source organisation reference via
`config_from` or `extends`; inheritance is organisation-local and transfer must
not leave dangling references. Transfer snapshots the repository's resolved
settings and configuration bindings into the target
`repos/<name>.toml` with the same `storage_key`, and moves the source
`rules/<name>.toml` to the target `_config` unchanged.

Both `_config` repositories are validated before any commit. Grit commits the
target addition first and then the source removal with compare-and-swap; if the
source commit fails the target commit is rolled back with a compensating commit,
and if the SQLite projection update fails both configuration commits are rolled
back. The SQLite projection then moves the repository row and its
repository-scoped bindings in one transaction; Enroute storage is never deleted
or recreated.

The old `source-org/repo` path remains usable for Git operations such as cloning
existing remotes; the authorize hook resolves it to the moved repository and
evaluates access against the target organisation and repository. Browser URLs
under `/r/source-org/repo` and API `GET` paths under
`/api/v1/orgs/source-org/repos/repo` respond with `302 Found` pointing at the
repository's current path, preserving nested path segments and query strings.
Redirects point at the repository rather than a snapshot, so later transfers
redirect old paths to the latest location. Creating
a new repository at the old path overwrites the redirect, making old clone, web
and API URLs refer to the new repository; deleting a repository removes its
redirects so a deleted repository's old path is not resurrected.

## Local validation

`grit config validate [PATH]` validates a working tree without contacting the
server, so it can run in a pre-commit hook or CI. `PATH` defaults to `.` and may
be a root `_config` checkout, an organisation `_config` checkout, or specific
TOML files. The kind is auto-detected from the files; pass `--kind root` or
`--kind org` to override it. `--format json` emits the structured report.

Validation runs in four progressive stages and accumulates diagnostics across
the stages where the input can be parsed, with file/line/column locations,
source snippets and caret spans:

1. **Layout**: required files (four root files; `org.toml`, `defaults.toml` and
   `repos/_config.toml` for an organisation), unexpected `.toml` files, invalid
   paths, invalid `repos/` and `rules/` paths, and invalid organisation or
   repository names.
2. **TOML syntax**: parser diagnostics with source context.
3. **Schema**: missing sections/fields, wrong types and unknown fields with a
   nearest-field suggestion.
4. **Semantics**: actions, subjects, ref patterns, duplicate bindings, branch
   normalisation, repository inheritance cycles and unknown `extends` targets,
   `config_from` cycles/targets/conflicts, rule file validation (names,
   targets, restrictions, enforcement, globs, regexes, duplicate rule names,
   default-branch allowlist mismatches and unknown rule repositories),
   visibility presets, storage keys, reserved names, duplicate organisations
   and defaults.

Each diagnostic has a stable namespaced code such as `config::syntax`,
`config::unknown-field`, `config::unknown-action`, `config::duplicate-binding`,
`config::invalid-enforcement` or `config::template-cycle`. `--format json`
writes a pretty-printed report to stdout on success or failure and exits
nonzero when any error is present. The report contains `kind` (`root` or
`org`), `files_checked` and `diagnostics`; each diagnostic has `stage`
(`layout`, `syntax`, `schema` or `semantic`), `severity` (`error` or
`warning`), `code`, `message`, optional `location` (`file`, `line`, `column`,
`end_line`, `end_column`), optional source `context`, `help` and `related`
locations. In human mode, valid output goes to stdout, failures go to stderr,
and the command exits nonzero on any error. The exact same rendered human
report is used by `pre_receive` and API configuration write rejections on the
server.

## Release immutability

Setting `immutable_releases = true` in a repository file (or in `defaults.toml`,
through an `extends` base, or from a `config_from` source) locks every
published release in that repository. While enabled, published releases cannot
upload or delete assets, change their tag, move back to draft, or be deleted,
and Git pushes cannot update or delete the matching `refs/tags/<tag>` ref even
with `ref:force` or `ref:delete`. Title, notes and prerelease state remain
editable, and draft releases remain mutable. There is no bypass action;
disable the setting to make published releases mutable again.

## Permissions

Configuration operations reuse the normal policy engine:

- Reading a `_config` repository is allowed by normal `contents:read` bindings
  and visibility presets, by `org:manage` on the organisation, or by
  `repo:manage` on any repository in the organisation; for `_root/_config`,
  management rights on any organisation or repository in any organisation
  suffice.
- Editing `org.toml` and `defaults.toml` requires `org:manage`; editing files
  in `_root/_config` requires `org:manage` on at least one organisation.
- Editing `repos/<name>.toml` requires `org:manage` or `repo:manage` on that
  repository. A repository manager may therefore change their own repository's
  settings, but not another repository's or the organisation's.
- Editing `rules/<name>.toml` requires `org:manage` or `rule:manage` on that
  repository (or on the organisation's `_config` repository). It never grants
  edits to `repos/<name>.toml`.
- Pushing directly to Git uses the same write check in `authorize`; `pre_receive`
  additionally inspects each changed file against the caller's management
  rights and rejects invalid configuration with the same progressive
  validation report, deleted configuration files, changed storage keys,
  removed or renamed `config_from` sources and non-default-branch config
  pushes.
- Transferring a repository between organisations requires `repo:manage` on the
  source repository and `repo:create` on the target organisation, and is
  subject to `gitops.allow_mutations`; see
  [Repository transfer](#repository-transfer).

The Helm chart's `gitops.allowConfigMutations` default (normally `true`) is
stored in `_root/_config/config.toml` as `gitops.allow_mutations`. When it is
`false`, CLI/API settings mutations fail unless explicitly enabled for a request
(CLI: `grit --allow-config-mutations ...`; API: `X-Grit-Allow-Mutations: true`).
A direct Git push to `_config` is still allowed if the caller has the relevant
management rights.

## Seeding, commits and application

- On startup Grit ensures `_root/_config` (seeded from built-in defaults or
  `GRIT_DEFAULTS` when absent) and one `_config` repository per organisation
  exist. If an organisation's `_config` repository has no commits yet, Grit
  seeds it from the root templates (`org-template.toml` into `org.toml` and
  `repo-defaults.toml` into `defaults.toml`) and from existing bootstrap
  organisations, repositories and bindings. Existing `_config` repositories are
  never overwritten by bootstrap or Helm defaults.
- Each API/CLI mutation makes exactly one commit with compare-and-swap against
  the branch head. The commit author and committer come from the OIDC identity:
  the enriched profile full name when available, otherwise the
  `preferred_username`, then the email address, and finally the subject (with
  `<subject>@oidc.invalid` when no email claim is present). The reconciler then
  projects the new tree into SQLite and Enroute.
- Git pushes are validated using the pushed commit's objects (`pre_receive_mode
  = "objects"` in the Enroute config) and applied by the `post_receive` hook.
  `post_receive` is best-effort, so the config tree is still the durable desired
  state; restarting Grit reconstructs the projection from it.
- The Helm chart renders `gitops.allowConfigMutations` and
  `gitops.hideUnderscoreRepos` into a `defaults.toml` ConfigMap. A
  post-install/post-upgrade Job named with a checksum of that ConfigMap runs
  `grit config apply-defaults --server ... --key ... --file ...`. Leaving the
  values commented out in `values.yaml` keeps the defaults (`true`/`true`)
  without producing a new Job on redeploy; changing one produces a new Job that
  commits the new values into `_root/_config/config.toml`.
- When `auditIdentity.enabled` is set, the Job also passes `--audit-loki-url`,
  `--audit-namespace`, `--audit-deployment` and `--audit-wait-seconds`. The CLI
  queries Loki's `{job="kubernetes-audit"}` stream for the newest successful
  Deployment create/patch/update by a non-system user, strips the `oidc:`
  username prefix for the commit author/email, and sends the identity as signed
  `x-grit-deployer-name` / `x-grit-deployer-email` request headers. On the
  server, if the email matches a cached OIDC profile, the profile's full name
  replaces the header name for commit attribution. If Loki is unreachable or no
  event appears before the wait expires, the commit falls back to `helm`.

## Settings, web editor, and settings wizard

Every repository has a **Settings** tab at
`/r/{org}/{repo}/settings` with a left-hand settings sidebar.

- For ordinary repositories, the sidebar has **General** (the repository
  settings wizard for `repos/<repo>.toml`), **Rules**
  (`/r/{org}/{repo}/settings/rules`), and **Edit as code**
  (`/r/{org}/{repo}/settings/code?file=repos/<repo>.toml`).
- For organisation and root `_config` repositories, the sidebar has
  **Organisation settings** or **Instance settings**, **Rules**, and **Edit as
  code** (`?file=org.toml` or `?file=config.toml`). There is no separate Edit
  tab; the editor is a mode of the Settings surface.

The root `/settings` page has a left-hand sidebar with **Appearance** and a
**Configuration** group containing **Click in menus**
(`/r/_root/_config/settings`) and **Edit as code**
(`/r/_root/_config/settings/code?file=config.toml`). The header has an
explicit Settings button for signed-in callers; the account name is not a
link, and profile and organisation pages do not show their own Settings tabs.

The server-rendered wizard is built from the typed settings model through
`WizardProjection` controls, so every TOML field is explicitly projected. New
fields must specify a control or one of the deliberate markers:

- `WizardPending`: temporarily editable only as code; renders a visible notice
  and an **Edit as code** link to the focused file instead of silently hiding
  the field.
- `CodeOnly`: intentionally code-only (for example `schema_version`,
  `storage_key`, `extends` and `config_from`).

The organisation form edits `org.toml` and `defaults.toml` with the binding
editor; the instance form edits `config.toml`, including the ordered-list
controls for `display.repo_sidebar` and `display.repo_tabs`; the repository form edits
`repos/<repo>.toml`. All forms apply only submitted fields to the existing
parsed models, preserving fields untouched by the wizard, use `base_commit`
compare-and-swap, show validator diagnostics, and require configuration
mutations to be enabled. Read-only callers get disabled controls and a
read-only banner.

The code editor loads files and `can_edit`/`editable` flags from
`GET /api/v1/orgs/{org}/repos/_config/config` and saves through
`PUT /api/v1/orgs/{org}/repos/_config/config` with `base_commit`
compare-and-swap. Its route passes `data-initial-file` from the `file` query
parameter so Settings entry points focus `repos/<repo>.toml`, `config.toml`,
`org.toml`, or `defaults.toml`. It is editable when the caller may write the
selected file, greyed out when read-only, and denied by the page's normal
access check when the caller cannot read the repository at all. Read-only
repositories show a single top banner; the save bar is pinned to the viewport
with a count of unapplied changes, and leaving with unapplied changes triggers
a browser warning. The frontend source and rebuild instructions live in
`crates/grit-ui/`.

## Rules management

Repository rules are configured through `rules/<repo>.toml` and enforced by
`pre_receive`. In addition to editing the TOML in `_config`, rules can be
managed through:

- `GET /api/v1/orgs/{org}/repos/{repo}/rules` (readable with `contents:read`
  on the repository, `rule:manage` on the repository or its `_config`
  repository, or `org:manage`) returns `org`, `repo`, `base_commit`/`head`,
  `can_manage` and the `rules` list. `PUT` accepts `{base_commit, message?,
  rules}` and commits the rendered `rules/<repo>.toml` in one GitOps commit.
  An empty `rules` list removes the file. `rule:manage` edits only the rules
  file, not `repos/<repo>.toml`; validation failures return the same rendered
  progressive diagnostics as `grit config validate`. For a repository using
  `config_from`, `GET` returns the effective inherited rules from the source
  chain, reports the immediate source in the optional `config_from` field and
  `can_manage: false`, and `PUT` is rejected with
  `config::config-from-rules`.
- `grit rules list --org <org> --repo <repo>` prints the rules document as
  JSON. `grit rules set --org <org> --repo <repo> --file <rules.toml>` (or
  `--file -` for stdin, or `--clear`) validates a local `[[rule]]` file and
  commits it with `base_commit` CAS; an empty file or `rule = []` also removes
  the rules file, and `--message` sets the configuration commit message.
- The server-rendered rules page at `/r/{org}/{repo}/settings/rules`, listed
  in the repository Settings sidebar with a rule counter, with read-only
  rendering for callers without management rights and create/edit/delete forms
  using `base_commit` CAS. Rules live only under Settings, not as a top-level
  repository tab or `/rules` route. For a `config_from` child, the page shows
  the inherited rules read-only with a link to the source repository's Rules
  page instead of edit forms.
