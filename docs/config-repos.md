# Configuration repositories

Grit uses reserved, hidden `_config` repositories in Enroute as the source of
truth for organisations, repositories, visibility, archive state and RBAC
bindings. SQLite is a rebuildable projection used by the hot policy and read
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
- All repository names beginning with `_` are **hidden**. Hidden is orthogonal
  to `public`, `internal` and `private`: access is still decided by normal RBAC
  bindings and visibility presets. Hidden repositories are omitted from normal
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

[site]
title = "grit"
subtitle = "git forge"
description = "A minimal OIDC-first Git forge built on Enroute. Sign in to see private repositories."
```

`schema_version` records applied configuration/RBAC migrations; a missing value
is treated as `0` and startup upgrades older configurations (see
[rbac.md](rbac.md#changing-roles-and-presets-migration-pattern)).

The `[site]` values configure the header brand and the anonymous landing page
profile (title, subtitle and description). Missing `[site]` sections in older
root configs fall back to these defaults and are added to the root
`config.toml` on startup. The Helm defaults Job only manages `[gitops]` and
`display.hide_underscore_repos`; it preserves an edited `[site]` section and
`display.hide_unauthorized_pages`.

When `display.hide_unauthorized_pages` is `true` (the default), HTML pages the
caller is not allowed to read return `404 Not found`, matching GitHub's
approach of not revealing whether a private repository exists. Setting it to
`false` returns the actual `401`/`403` response with a pedagogical policy
message explaining which action is missing.

```toml
# org-template.toml — initial org.toml for new organisations
[org]
description = ""
```

```toml
# repo-defaults.toml — initial defaults.toml for new organisations
[repo]
visibility = "internal"
default_branch = "main"
# immutable_releases = false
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
# immutable_releases = false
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

[[binding]]
subject = "group:devs"
action = "contents:read"
ref_pattern = "refs/heads/main"
```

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
  other `[repo]` fields (`description`, `extends`, `visibility`,
  `default_branch`, `archived`, `immutable_releases`), `[[binding]]` entries, or
  its own `rules/<name>.toml`; Grit validates these conflicts. The child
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

## Local validation

`grit config validate [PATH]` validates a working tree without contacting the
server, so it can run in a pre-commit hook or CI. `PATH` defaults to `.` and may
be a root `_config` checkout, an organisation `_config` checkout, or specific
TOML files. The kind is auto-detected from the files; pass `--kind root` or
`--kind org` to override it. `--format json` emits the structured report.

Validation runs in four progressive stages and reports all independent errors
it can find, with file/line/column locations, source snippets and caret spans:

1. **Layout**: required files, unexpected `.toml` files and invalid
   organisation or repository names.
2. **TOML syntax**: parser diagnostics with source context.
3. **Schema**: missing sections/fields, wrong types and unknown fields with a
   nearest-field suggestion.
4. **Semantics**: actions, subjects, ref patterns, duplicate bindings, branch
   normalisation, repository inheritance cycles and unknown `extends` targets,
   `config_from` cycles/targets/conflicts, visibility presets, storage keys,
   reserved names and defaults.

Each diagnostic has a stable namespaced code such as `config::syntax`,
`config::unknown-field`, `config::unknown-action`, `config::duplicate-binding`
or `config::template-cycle`. The human report exits nonzero when any error is
present; the exact same rendered report is used by `pre_receive` and API
configuration write rejections on the server.

Setting `immutable_releases = true` in a repository file (or in `defaults.toml`,
or through an `extends` base) locks every published release in that
repository. While enabled, published releases cannot upload or delete assets,
change their tag, move back to draft, or be deleted, and Git pushes cannot
update or delete the matching `refs/tags/<tag>` ref even with `ref:force` or
`ref:delete`. Draft releases remain mutable. There is no bypass action;
disable the setting to make published releases mutable again.

## Permissions

Configuration operations reuse the normal policy engine:

- Reading a `_config` repository is allowed by normal `contents:read` bindings
  and visibility presets, or by having `org:manage`/`repo:manage` in the
  organisation (and, for `_root`, `org:manage` on any organisation).
- Editing `org.toml` and `defaults.toml` requires `org:manage`.
- Editing `repos/<name>.toml` requires `org:manage` or `repo:manage` on that
  repository. A repository manager may therefore change their own repository's
  settings, but not another repository's or the organisation's.
- Editing `rules/<name>.toml` requires `org:manage` or `rule:manage` on that
  repository (or on the organisation's `_config` repository). It never grants
  edits to `repos/<name>.toml`.
- Pushing directly to Git uses the same write check in `authorize`; `pre_receive`
  additionally inspects each changed file against the caller's management
  rights and rejects invalid TOML, deleted settings files, changed storage keys
  and non-default-branch config pushes.

The Helm chart's `gitops.allowConfigMutations` default (normally `true`) is
stored in `_root/_config/config.toml` as `gitops.allow_mutations`. When it is
`false`, CLI/API settings mutations fail unless explicitly enabled for a request
(CLI: `grit --allow-config-mutations ...`; API: `X-Grit-Allow-Mutations: true`).
A direct Git push to `_config` is still allowed if the caller has the relevant
management rights.

## Seeding, commits and application

- On startup Grit ensures `_root/_config` and one `_config` repository per
  organisation exist. If a repository has no commits yet, Grit seeds it from
  the root templates (`org.toml`/`defaults.toml`) and from existing bootstrap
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

## Web editor

`_config` repositories use the same repository header and tabs as regular
repositories, with an extra **Edit** tab after branches and tags. Callers who
may modify configuration land in the Leptos client-side editor at
`/r/{org}/_config`; callers without edit rights land in the regular repository
view instead. `?view=repo` explicitly opens the regular repository view and
`?view=edit` opens the editor (read-only when the caller cannot modify it).
`/r/{org}/_config/config` continues to open the editor directly.

The editor loads the files and `can_edit`/`editable` flags from
`GET /api/v1/orgs/{org}/repos/{repo}/config` and saves through
`PUT /api/v1/orgs/{org}/repos/{repo}/config` with `base_commit` compare-and-swap.
It is editable when the caller may write the selected file, greyed out when
read-only, and denied by the page's normal access check when the caller cannot
read the repository at all. Read-only repositories show a single top banner;
the save bar is pinned to the viewport with a count of unapplied changes, and
leaving with unapplied changes triggers a browser warning. The frontend source
and rebuild instructions live in `crates/grit-ui/`.

## Rules management

Repository rules are configured through `rules/<repo>.toml` and enforced by
`pre_receive`. In addition to editing the TOML in `_config`, rules can be
managed through:

- `GET /api/v1/orgs/{org}/repos/{repo}/rules` (readable with repository
  `contents:read` or `rule:manage`) returns `org`, `repo`, `base_commit`/`head`,
  `can_manage` and the `rules` list. `PUT` accepts `{base_commit, message?,
  rules}` and commits the rendered `rules/<repo>.toml` in one GitOps commit.
  An empty `rules` list removes the file. `rule:manage` edits only the rules
  file, not `repos/<repo>.toml`; validation failures return the same rendered
  progressive diagnostics as `grit config validate`.
- `grit rules list --org <org> --repo <repo>` and `grit rules set --org <org>
  --repo <repo> --file <rules.toml>` (or `--clear`).
- The server-rendered rules page at `/r/{org}/{repo}/rules`, linked from the
  repository tab bar, with read-only rendering for callers without
  `rule:manage` and create/edit/delete forms using `base_commit` CAS.
