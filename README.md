# Grit

Grit is a minimalist git forge with some enterprise features:

- OIDC-first: [ZITADEL][ZITADEL] authenticates humans, services and agents.
- Cloud-scale: [Enroute][Enroute] stores and serves git in S3 buckets over [Smart HTTP][SHTTP].
- Fine-grained RBAC with short-lived, scoped JWTs: Control exactly what privileges a contributor gets.
- GitOps-enforced: Change forge configuration via web, API, or git; it all propagates to a `_config` repo.
- Configurable rules for branches, like force-push protection, branch-name rules, and so on.
- CI workflows: GitHub/Forgejo-compatible YAML, Kubernetes `batch/v1` Jobs, and short-lived Whittle job tokens with attenuated delegation.
- Auditable: track all forge config changes, and attach every action with an identity

Grit's goal is to serve agentic software development, meaning:

- handle massive scale contributions by supporting new workflows (merge queues over merge requests)
- eliminate use of API keys for authentication, narrow access for sub-agents to least necessary
- don't become an "everything app": no issue trackers, wikis, review tools, metrics dashboards
- remain relevant for large corporate setups and individual coders: keep bootstrap overhead low

Grit uses SQLite for now.

[ZITADEL]: https://github.com/zitadel/zitadel
[Enroute]: https://enroute.sh/
[SHTTP]: https://git-scm.com/book/en/v2/Git-on-the-Server-Smart-HTTP

## Core model

```mermaid
flowchart LR
  client["Browser, CLI or git client"]
  zitadel["ZITADEL<br/>OIDC identity provider"]
  enroute["Enroute<br/>Git smart HTTP and private gRPC"]
  grit["Grit<br/>registry, RBAC, policy, API and HTML"]
  sqlite[("SQLite<br/>registry, releases and audit")]
  assets[("Release assets<br/>on disk")]

  client -->|"HTTPS: UI and API"| grit
  client -->|"OIDC login and tokens"| zitadel
  client -->|"HTTPS: git"| enroute
  grit -->|"OIDC discovery, JWKS and UserInfo"| zitadel
  enroute -->|"signed hook calls"| grit
  grit -->|"private gRPC"| enroute
  grit --> sqlite
  grit --> assets
```

- **ZITADEL** is the identity provider. Grit is an OIDC resource server: it validates access tokens and has no user directory of its own. There are no personal access tokens, passwords or SSH keys.
- **Enroute** stores git objects and refs and terminates git smart HTTP connections. Every repository is stored under a stable key `repo-<uuid>`; Grit maps the `org/repo` name to that key so renaming a repository never changes the storage key.
- **Grit** keeps the registry of organisations and repositories, RBAC bindings, policy evaluation, audit events in SQLite, release metadata in SQLite with release asset files in an `assets/` directory beside the database, the `/api/v1` JSON API, the HTML read view (the repository overview renders the root `README.md` and a languages distribution sidebar counted with `clocr`), and a private gRPC client to Enroute.
- **Scopes and bindings** combine by intersection. Token scopes cap what a call may do; policy bindings grant actions to subjects; ref patterns narrow both. Visibility presets expand into ordinary bindings rather than a separate visibility check.

Detailed references: [docs/architecture.md](docs/architecture.md), [docs/rbac.md](docs/rbac.md), [docs/config-repos.md](docs/config-repos.md), [docs/ci.md](docs/ci.md), [docs/whittle.md](docs/whittle.md) and [docs/domain-model.md](docs/domain-model.md). Deferred requirements are tracked in [docs/wishlist.md](docs/wishlist.md).

## Configuration repositories

Settings are managed GitOps-style through reserved `_config` repositories:

- `_root/_config` holds instance settings, organisation templates and the organisation list
- every organisation has its own `org/_config` repository containing `org.toml`, `defaults.toml`, one `repos/<name>.toml` per repository and optional `rules/<name>.toml` files.

The configuration format is Grit-specific TOML. See [docs/config-repos.md](docs/config-repos.md) for
the schema, templates, local validation, inheritance, rules and permissions. The `_config`
repositories in Enroute are the source of truth and SQLite is a rebuildable projection; API/CLI
mutations create one commit per operation and direct git pushes to `_config` are validated by hooks
and applied automatically.

Repository names starting with `_` are hidden from default listings and can be listed with
`show_hidden=true` or `--show-hidden`; `_root/_config/config.toml` can toggle that default and choose
which repository tabs and right-hand repository sidebar components appear and in what order through
`display.repo_tabs` (default: `code`, `commits`, `branches`, `tags`, `actions`, `releases`,
`settings`) and `display.repo_sidebar` (default: `about`, `clone`, `contributors`, `releases`,
`languages`, `command_line`; omission hides an item). The Helm chart defaults
`gitops.allowConfigMutations` and `gitops.hideUnderscoreRepos` to
`true` while leaving them commented out in `values.yaml`, and applies a changed value through a
checksum-named `apply-defaults` Job.

A web editor and a graphical wizard are available at `/r/{org}/_config` (and `/r/_root/_config`),
with read-only/greyed rendering for callers who can read but not write, a pinned save bar showing
unapplied changes, and a leave-page warning for unsaved edits.

## Releases

Releases attach Markdown notes, a title, draft/prerelease state and uploaded asset files to an
existing git tag. They are managed through the REST API and through `grit release create`, `list`,
`view`, `edit`, `upload`, `delete`, `delete-asset` and `download`.

Release creation requires the tag to already exist in git.

CLI argument `--generate-notes` (API parameter `generate_release_notes`) builds notes from commits
reachable from the tag back to the previous release. Assets are streamed to files beside SQLite
(`assets/` next to `GRIT_DATABASE`) with SHA-256 digests; uploads are bounded by
`GRIT_ASSET_MAX_BYTES` (default 256 MiB, chart value `grit.releaseAssetMaxBytes`). The HTML release
index at `/r/{org}/{repo}/releases` has anchored sections, a right-hand release TOC and search, plus
per-tag pages.

Full Changelog links to the date-grouped commits view for that tag. Maintainers with `repo:manage`
or `org:manage` also see PVC storage usage on release pages. Setting `immutable_releases = true` in
a repository's configuration (`repos/<name>.toml` or `defaults.toml`) locks published releases
against asset uploads/deletions, tag changes, deletion and moving back to draft, and rejects Git
updates or deletions of the matching tag ref. Title, notes and prerelease state remain editable,
and draft releases remain mutable.

## CI and Whittle

Grit CI runs workflows from `.grit/workflows/*.yml` as Kubernetes `batch/v1`
Jobs, translating `.forgejo/workflows/` then `.github/workflows/` when no
canonical workflow exists. A separate `grit-ci` daemon creates Jobs from the
`[[runner]]` definitions in `_root/_config/config.toml`; `grit-runner` executes
steps inside the Job. Job tokens are short-lived Whittle capability JWTs derived
from workflow `permissions` and intersected with the triggering actor, with no
PATs. Jobs receive read-only access to their trigger ref and default branch by
default and can request same-repo actions or explicit cross-repository
capabilities. `grit ci runner start` runs a local runner from a stored OIDC
login, long-polls for jobs matching its labels and executes their steps in
Podman containers using the matching `[[runner]]` definition; `--background`,
`grit ci runner status` and `grit ci runner stop` manage detached runners.
`grit ci wait` blocks on a workflow run (by id or the newest run for a workflow,
branch or commit), prints status transitions and optionally job logs with
`--follow-logs`, and exits `0`/`1`/`2`/`3` for success/failure/cancelled/timed
out so scripts and agents can wait for CI results.

Whittle is a standalone capability token service in `crates/whittle` with its
own Helm chart (`charts/whittle`). Grit dynamically registers its capability
schema with Whittle, accepts Whittle tokens as a resource server, and can
attenuate tokens through Whittle's RFC 8693 token-exchange endpoint. See
[docs/ci.md](docs/ci.md) and [docs/whittle.md](docs/whittle.md).

## Out of scope and later iterations

- Pull requests and merge requests are **not** a feature.
- A merge queue is a later feature where anyone with the right RBAC can enqueue a branch.
- Issues, reviews and wikis are out of scope.
- Grit CI already runs shell and composite-action workflows with a built-in `actions/` catalog (`checkout`, `echo`, generic and Nix caches, Rust cache, artifacts, `setup-nix` and release publishing), short-lived job tokens, Kubernetes and local Podman runners. Built-in actions are embedded in Grit and documented at `/actions` and `/actions/<name>`; the `actions` organisation name is reserved and built-ins are upgraded only by deploying Grit.
- CI secrets, full GitHub Actions compatibility (`GITHUB_ENV`/`GITHUB_PATH`, action `pre`/`post` hooks, reusable workflows and cross-run artifacts), status-check integration into rules, packages and a container registry, search, webhooks, the merge queue and a richer web UI belong to subsequent iterations.

Deferred rule requirements and their Enroute constraints are in [docs/wishlist.md](docs/wishlist.md).

## Architecture

- **Git transport:** clients speak git smart HTTP over HTTPS to Enroute. Enroute asks Grit four hook calls by signing protobuf `HookRequest` messages and posting them to `POST /api/enroute/hooks`: `authorize`, `visible_refs`, `pre_receive` and `post_receive`. The hook endpoint verifies the Ed25519 RFC 9421 signature over `@method`, `@authority`, `@path` and `content-digest` before decoding the request.
- **Hook key configuration:** Grit loads Ed25519 public keys in PEM form from the files named by `GRIT_HOOK_SIGNING_KEYS`. The signature timestamp must be within 300 seconds of the current time and the `keyid` must match a loaded key.
- **Private Enroute API:** Grit calls Enroute's gRPC API, configured by `GRIT_ENROUTE_URL`, to create and delete repositories, set default branches, list refs and objects, read blobs and diff commits. git clients never receive credentials or network access to the Enroute gRPC listener.
- **OIDC validation:** Grit validates the token issuer, audience, signature against JWKS (an explicit URL or JWKS discovery, cached for 300 seconds and refreshed on key mismatch), `exp` and `nbf` with 60 seconds of leeway, allowed algorithms (RS/PS/ES/EdDSA), `typ` values `jwt`, `at+jwt` or `application/at+jwt`, and required `exp`, `iss`, `aud`, `sub` claims. It reads scopes, `jti`, `client_id`/`azp`, org, groups and roles (claim names configurable for roles and groups), and the `act` claim for delegation. A delegated token must pass the binding check for both the actor and the delegator. Browser and CLI logins also request `profile email`; Grit enriches a validated identity from the OIDC UserInfo endpoint (display name, preferred username, email and `picture`), caches it in SQLite for 15 minutes, downloads the avatar into SQLite and serves it from `/ui/avatar/{key}` with an initials fallback.
- **Git authentication:** git clients send the OIDC access token as the Basic auth password (the username is ignored), which is what `grit git-credential` supplies to git. API clients may use `Authorization: Bearer <token>`. Basic auth carries nothing but the OIDC JWT.
- **Authorization:** the same policy engine checks API requests and hook decisions. For non-anonymous callers, all of these must hold: the token scope allows the action on that resource/ref, a binding for the subject allows the action/ref, and if an `act` delegator is present, a binding for the delegator also allows it.

See [docs/architecture.md](docs/architecture.md) for request flows and Enroute details.

## RBAC summary

Actions are the only permissions: `org:read`, `org:manage`, `repo:create`, `repo:manage`, `contents:read`, `contents:write`, `ref:force`, `ref:delete`, `release:read`, `release:write`, `rule:manage`, `runner:exec` and `runner:manage`. Role presets are bundles of those actions and carry no rank or bypass. There is no admin role.

| Preset | Actions |
|---|---|
| `reader` | `contents:read`, `release:read` |
| `writer` | `contents:read`, `contents:write`, `release:read`, `release:write`, `runner:exec` |
| `maintainer` | `contents:read`, `contents:write`, `ref:force`, `ref:delete`, `repo:manage`, `release:read`, `release:write`, `rule:manage`, `runner:exec` |
| `owner` | all thirteen actions |

### Permission overview

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 600}}}%%
flowchart TB
  actions["Actions (13)<br/>org:read · org:manage · repo:create · repo:manage<br/>contents:read · contents:write · ref:force · ref:delete<br/>release:read · release:write · rule:manage<br/>runner:exec · runner:manage"]

  subgraph RolePresets["Role presets — each step adds actions"]
    direction LR
    reader["reader<br/>contents:read · release:read"]
    writer["writer<br/>+ contents:write · release:write · runner:exec"]
    maintainer["maintainer<br/>+ ref:force · ref:delete · repo:manage · rule:manage"]
    owner["owner<br/>all 13 actions<br/>+ org:read · org:manage · repo:create · runner:manage"]
    reader --> writer --> maintainer --> owner
  end

  subgraph VisibilityPresets["Visibility presets — bindings added to the repository"]
    direction LR
    vis_public["public<br/>anonymous + authenticated"] --> vis_read["contents:read · release:read"]
    vis_internal["internal<br/>authenticated"] --> vis_read
    vis_private["private"] -. no preset bindings .-> vis_none["no bindings"]
  end

  subgraph TokenScopes["Token scopes — upper bounds on top of bindings"]
    direction TB
    global_repo["Global repository scopes<br/>repo:read = contents:read · release:read<br/>repo:write = repo:read + contents:write · release:write · runner:exec<br/>repo:maintain = repo:write + ref:force · ref:delete · rule:manage<br/>repo:manage = repo:manage · contents:read · release:read · rule:manage<br/>repo:create = repo:create"]
    global_org["Global organisation scopes<br/>org:read = org:read<br/>org:manage = org:manage · runner:manage"]
    named_org["Organisation-specific scopes<br/>org:NAME:read = org:read for that org<br/>org:NAME:manage = org:manage · runner:manage for that org"]
    repo_scope["Repository-specific scope<br/>repo:ORG/REPO:SCOPE[@PATTERN]<br/>same scope grammar, limited to one repository and optional ref pattern"]
    explicit_action["Explicit action scope<br/>one named action, e.g. ref:force or runner:exec"]
    global_repo ~~~ global_org ~~~ named_org ~~~ repo_scope ~~~ explicit_action
  end

  actions ~~~ RolePresets
  RolePresets ~~~ VisibilityPresets
  RolePresets ~~~ TokenScopes
```

An explicit action scope such as `rule:manage` is also accepted as a global or repository-specific scope; `org:<name>:read` and `org:<name>:manage` are the organisation-specific scopes. See [docs/domain-model.md](docs/domain-model.md) for the vocabulary and [docs/rbac.md](docs/rbac.md) for the complete rules.

- **Bindings** attach an action to a subject, optionally scoped to one repository and optionally to a ref pattern. Organisation bindings (`repo: null`) apply to every repository in the organisation; repository listings return both scopes.
- **Subject grammar:** `anonymous`, `authenticated`, `user:<sub>` (or `sub:<sub>`), `group:<name>`, `org:<name>`, `role:<name>`, `client:<id>`. Subjects match claims in the validated token.
- **Ref patterns:** `*` matches any run of characters including `/`; `?` matches one character. Ref patterns apply to ref-scoped actions only.
- **Force and delete:** a normal push needs `contents:write`; a force push needs both `contents:write` and `ref:force`; deleting a ref needs `ref:delete`.
- **Visibility presets:** `public` adds `anonymous` and `authenticated` `contents:read` and `release:read` bindings, `internal` adds `authenticated` `contents:read` and `release:read` bindings, and `private` adds none. Changing visibility replaces only bindings created by the previous preset.
- **Bootstrap:** `GRIT_BOOTSTRAP` points at a JSON file of initial organisations and bindings applied idempotently at startup. It fails loudly if a referenced organisation or repository is missing.

Token scopes are checked as an upper bound and intersected with bindings:

| Scope | Grants |
|---|---|
| `repo:read` | `contents:read`, `release:read` on any repository |
| `repo:write` | `contents:read`, `contents:write`, `release:read`, `release:write` (not force or delete) |
| `repo:maintain` | `contents:read`, `contents:write`, `ref:force`, `ref:delete`, `release:read`, `release:write`, `rule:manage` |
| `repo:manage` | `repo:manage`, `contents:read`, `release:read`, `rule:manage` |
| `repo:create` | `repo:create` |
| `org:read` | `org:read` |
| `org:manage` | `org:manage` |
| `repo:<org>/<repo>:<scope>[@<ref-pattern>]` | one repository; `<scope>` is `read`, `write`, `maintain`, `manage`, or an action name such as `contents:read`, `contents:write`, `ref:force`, `ref:delete`, `release:read`, `release:write` or `rule:manage` |
| `org:<name>:read` or `org:<name>:manage` | org read or manage for the named organisation |

`write` does not imply force or delete: a token with only `repo:write` or `contents:write` cannot force-push or delete a ref even when the binding allows it.

See [docs/rbac.md](docs/rbac.md) for the full rules, grammar and bootstrap example.

## API summary

All API routes live under `/api/v1` except health, hooks and HTML. Responses are JSON unless noted. Authentication is optional on read routes for public data and required on management and write routes.

| Method and path | Purpose |
|---|---|
| `GET /healthz` | Liveness response `{"status":"ok"}` |
| `GET /api/v1/openapi.json` | Public OpenAPI 3.1 document for the JSON API |
| `GET /api/v1/me` | Validated identity claims, or `{"authenticated":false}` |
| `GET/POST /api/v1/orgs` | List readable organisations or create an organisation |
| `PATCH/DELETE /api/v1/orgs/{org}` | Rename an organisation or delete an empty one |
| `GET/POST /api/v1/orgs/{org}/bindings` | List or add organisation bindings |
| `DELETE /api/v1/orgs/{org}/bindings/{id}` | Delete an organisation binding |
| `GET/POST /api/v1/orgs/{org}/repos` | List or create repositories |
| `GET/PATCH/DELETE /api/v1/orgs/{org}/repos/{repo}` | Read, rename/set default branch, or delete a repository |
| `PUT /api/v1/orgs/{org}/repos/{repo}/visibility` | Set visibility preset |
| `POST /api/v1/orgs/{org}/repos/{repo}/transfer` | Transfer repository to another organisation (body `{"org":"target"}`) |
| `GET/POST /api/v1/orgs/{org}/repos/{repo}/bindings` | List or add repository bindings (includes inherited org bindings) |
| `DELETE /api/v1/orgs/{org}/repos/{repo}/bindings/{id}` | Delete a repository binding |
| `GET .../repos/{repo}/refs` | Visible refs and default branch |
| `GET .../repos/{repo}/commits?ref=&limit=&path=` | Commits; `limit` defaults to 50 and caps at 200 |
| `GET .../repos/{repo}/tree?ref=&path=&depth=` | Tree entries; `depth` defaults to 1 |
| `GET .../repos/{repo}/blob?ref=&path=` | Raw blob bytes (up to 8 MiB) |
| `GET .../repos/{repo}/diff?commit=` | File changes for a commit |
| `GET/POST .../repos/{repo}/releases` | List visible releases or create a release for an existing tag |
| `GET .../repos/{repo}/releases/{latest,tags/{tag},{id}}` | Read latest, by-tag or by-id release |
| `PATCH/DELETE .../repos/{repo}/releases/{id}` | Edit a release or delete it (optional `cleanup_tag=true`) |
| `POST .../repos/{repo}/releases/generate-notes` | Generate Markdown notes from commits |
| `GET .../repos/{repo}/releases/{id}/assets` | List release assets |
| `POST .../repos/{repo}/releases/{id}/assets?name=&label=` | Upload raw asset bytes (default 256 MiB limit) |
| `GET .../repos/{repo}/releases/{id}/assets/{asset_id}` | Read release asset metadata |
| `GET .../repos/{repo}/releases/{id}/assets/{asset_id}/download` | Stream raw asset bytes and count download |
| `DELETE .../repos/{repo}/releases/{id}/assets/{asset_id}` | Delete a release asset |
| `GET/PUT .../repos/{repo}/config` | Read or commit a `_config` repository document with `base_commit` CAS |
| `GET/PUT .../repos/{repo}/rules` | Read or replace repository rules in `rules/<repo>.toml` with `base_commit` CAS |
| `POST /api/enroute/hooks` | Signed protobuf hook calls from Enroute |
| `POST /internal/defaults` | Signed Helm defaults update from the chart Job |
| `GET /` | GitHub-style profile/repositories page of readable repositories |
| `GET /settings` | Root settings page: Appearance and Configuration sidebar (Click in menus / Edit as code) |
| `GET /r/{org}/{repo}?ref=&path=` | GitHub-style repository page and directory/file view |
| `GET /new` | Server-rendered new repository form for signed-in callers |
| `GET /new/org` | Server-rendered new organisation form for callers with `org:manage` |
| `GET/POST /r/{org}/{repo}/settings` | Repository Settings wizard (repository fields or org/root config wizard) |
| `GET/POST /r/{org}/{repo}/settings/rules` | Repository Rules section in Settings: rule list and create/edit/delete forms with `base_commit` CAS |
| `GET /r/{org}/{repo}/settings/code?file=` | Settings code editor focused on the selected `_config` file |
| `GET /r/{org}/{repo}/commits?ref=&page=` | Paginated commits page |
| `GET /r/{org}/{repo}/commit/{commit}` | Commit message and rendered diff page |
| `GET /r/{org}/{repo}/branches` | Branches overview |
| `GET /r/{org}/{repo}/tags` | Tags overview |
| `GET /r/{org}/{repo}/releases` | Releases page with sections, right-hand TOC, search and storage usage |
| `GET /r/{org}/{repo}/releases/{tag}` | Dedicated release page with the same release section |
| `GET /ui/site.css`, `GET /ui/site.js` | Shared GitHub-like site styles and small interaction helpers |
| `GET /ui/logo/{16,32,64,128,256,512,1024}.png` | Grit logo resizes with transparent background |

`GET /api/v1/openapi.json` is unauthenticated metadata describing the public JSON API routes; it intentionally excludes the internal Enroute hook endpoint and the HTML routes. Repository HTML pages include a Command line section with explicit `--server`, issuer, client ID and audience login examples for read-write and read-only access, plus git and API commands for that repository. Request bodies for creation and bindings:

- Create organisation: `{"name":"beta","description":"","visibility":"internal","default_branch":"main"}` (`description`, `visibility` and `default_branch` optional; requires `org:manage` on an existing organisation).
- Create repository: `{"name":"widget","description":"","visibility":"private","default_branch":"main"}` (`description`, `visibility` and `default_branch` optional; descriptions are limited to 350 characters; default branch defaults to `main` and is stored as `refs/heads/main`). Optional template selection: `"template":{"repo":"source","config":"copy","content":false}` where `config` is `copy` (default snapshot), `sync` (write `config_from`) or `none`, and `content` copies the template's default-branch tree into one initial commit. When `config` is `copy` or `sync`, omit `description`, `visibility` and `default_branch` because the template supplies configuration; requires `repo:create` on the organisation and `contents:read` on the template.
- Patch repository: `{"name":"new-name","description":"","default_branch":"main","archived":false}` (all optional; descriptions are limited to 350 characters).
- Transfer repository: `{"org":"target"}` moves the repository, its rules, settings and repository-scoped bindings to the target organisation while keeping its `storage_key`; requires `repo:manage` on the source repository and `repo:create` on the target organisation. See [docs/config-repos.md](docs/config-repos.md#repository-transfer).
- Visibility: `{"preset":"public"}` where preset is `public`, `internal` or `private`.
- Binding: `{"subject":"user:<sub>","action":"contents:write","ref_pattern":"refs/heads/feature/*"}` (`ref_pattern` optional).
- Rules update: `{"base_commit":"<head>","message":"optional","rules":[{...}]}`; `rules` entries follow the `RuleSpec` schema (see [docs/config-repos.md](docs/config-repos.md#file-layout-and-toml-schema)), and an empty list removes `rules/<repo>.toml`.
- Creation returns `201`; deletion returns `204`; errors are `{"error":"..."}` with `400`, `401`, `403`, `404`, `409`, `413`, `500` or `502` as appropriate.

## CLI summary

The `grit` binary provides server and client commands:

- `grit serve` starts the HTTP service. Configuration is read from these environment variables:
  - `GRIT_BIND` — listen address
  - `GRIT_DATABASE` — SQLite database path
  - `GRIT_PUBLIC_URL` — public base URL of the forge
  - `GRIT_HOOK_ENDPOINT_URL` — URL Enroute calls for hooks; its authority and path are the signed values
  - `GRIT_HOOK_SIGNING_KEYS` — PEM public key file(s) for verifying Enroute hook signatures
  - `GRIT_OIDC_ISSUER` — expected OIDC issuer
  - `GRIT_OIDC_AUDIENCE` — expected token audience
  - `GRIT_OIDC_JWKS_URL` — optional JWKS URL; discovery under the issuer is used when unset
  - `GRIT_OIDC_ROLES_CLAIM` — token claim carrying roles
  - `GRIT_OIDC_GROUPS_CLAIM` — token claim carrying groups
  - `GRIT_ENROUTE_URL` — private Enroute gRPC endpoint
  - `GRIT_BOOTSTRAP` — optional path to the bootstrap JSON file
  - `GRIT_DEFAULTS` — optional path to a root `defaults.toml` used to seed `_root/_config/config.toml` when it does not exist yet
  - `GRIT_ASSET_MAX_BYTES` — maximum size of a single release asset upload in bytes (default 256 MiB; Helm value `grit.releaseAssetMaxBytes`)
- `grit --allow-config-mutations <command>` explicitly enables configuration mutations for one request when `gitops.allow_mutations` is `false`.
- `grit config apply-defaults --server <url> --key signing-key.pem --file defaults.toml` sends a signed defaults update to `POST /internal/defaults`; the Helm chart runs this from its apply-defaults Job. With `--audit-loki-url <loki>` (or `GRIT_AUDIT_LOKI_URL`), it first queries the exported `job="kubernetes-audit"` logs for the authenticated deployer of `--audit-deployment` in `--audit-namespace` and sends that identity as signed commit attribution headers; otherwise it falls back to `helm`.
- `grit config validate [PATH]` validates a local root or organisation `_config` checkout through four progressive stages (layout, TOML syntax, schema and semantics) with file/line/column diagnostics; `--kind root|org` overrides auto-detection and `--format json` emits the structured report. See [docs/config-repos.md](docs/config-repos.md#local-validation).
- `grit actions validate [--pin .grit/actions.pin] [--format human|json]` validates Grit Actions pin triple bindings (version/tag/content digest), blocklist and composite closure offline; advisory warnings exit zero and hard failures exit nonzero. `grit actions plan [WORKFLOW] [--job JOB] [--pin FILE] [--format human|json]` dry-runs a workflow or job through the shared action resolver, validates typed inputs/outputs and prints the execution graph tree with declared versions, resolved hashes, per-policy statuses and severity-sorted warnings. See [docs/actions.md](docs/actions.md).
- `grit repo list --org <org> --show-hidden` includes hidden underscore-prefixed repositories such as `_config`. `grit repo transfer --org <source> --name <repo> --to-org <target>` transfers a repository between organisations.
- `grit rules list --org <org> --repo <repo>` prints the repository's rules document as JSON. `grit rules set --org <org> --repo <repo> --file <rules.toml>` validates a local `[[rule]]` file and commits it with `base_commit` CAS; an empty file (`rule = []`) or `--clear` removes the rules file. `--message` sets the configuration commit message.
- `grit login` runs OIDC login as a ZITADEL public client using PKCE on loopback port 18090 or `--device` for headless machines. It talks to ZITADEL directly and stores its own access and refresh tokens locally; no token files or helper scripts are distributed between users.
- `grit token` gets the current access token for scripts and git.
- `grit logout` removes stored tokens.
- `grit git-credential` implements a git credential helper using the stored OIDC access token as the Basic password. Configure it for the forge host, for example `git config --global credential.https://grit.example.com.helper '!grit git-credential'`. When no valid stored login exists, the helper answers `quit=1` so git fails immediately instead of opening a desktop askpass window. Grit and Enroute have no SSH transport; git only uses HTTPS. A desktop askpass window on a git HTTPS URL is git prompting for Basic-auth credentials, not an SSH connection.
- API client commands: `whoami`, `org` (including `org create`, `org rename` and `org delete`), `repo`, `config`, `bindings`, `rules` (`list`, `set`), `refs`, `commits`, `tree`, `blob`, `diff` and `release` (`create`, `list`, `view`, `edit`, `upload`, `delete`, `delete-asset` and `download`). `grit repo create` accepts `--template <repo>`, `--template-config copy|sync|none` and `--template-content` for repository templates.
- CI run commands: `grit ci list`, `run`, `view`, `logs`, `cancel`, `rerun` and `wait`. `grit ci wait --org <org> --repo <repo> [<run>] [--workflow <workflow>] [--branch <ref>] [--commit <sha>] [--interval <seconds>] [--timeout <seconds>] [--follow-logs]` blocks until all jobs are terminal, streams status transitions (and new job logs with `--follow-logs`), and exits `0` success/skipped, `1` failure, `2` cancelled or `3` timed out. See [docs/ci.md](docs/ci.md#cli).
- Local CI runner commands: `grit ci runner start --name <name> --label <label> [--background]` registers with Grit using the stored login and executes jobs in Podman containers; `grit ci runner status` reports recorded state and liveness, and `grit ci runner stop` terminates a running runner. State and logs live in a protected directory under `$GRIT_RUNNER_STATE_DIR`, `$XDG_STATE_HOME/grit/runners` or `$HOME/.local/state/grit/runners`.

Tokens are stored in a protected file with mode `0600`. The location is `$GRIT_TOKEN_STORE` when set, otherwise `$XDG_CONFIG_HOME/grit/tokens.json`, otherwise `$HOME/.config/grit/tokens.json`. This is a minimal protected file store, not an OS keychain yet.

## Example authentication

The files under `/tmp/grit-dev` are only for the local fake-OIDC stack. Production does not distribute token files or helpers. Each user authenticates directly with ZITADEL:

```bash
grit login --issuer https://zitadel.shine.town \
  --client-id 405366890651715540 \
  --audience 405366890651715540 \
  --scope 'org:read org:manage repo:create repo:manage repo:read repo:write repo:maintain'
```

Use `--device` on headless machines; interactive login uses loopback port `18090`. Then configure git:

```bash
git config --global credential.https://grit.shine.town.helper '!grit git-credential'
```

Create a repository and clone it:

```bash
grit repo create --org grit --name demo --visibility public
git clone https://grit.shine.town/grit/demo.git
```

ZITADEL does not emit custom OAuth scopes in its JWT access tokens, so Grit maps ZITADEL project roles in the access token to token scopes. The CLI translates `--scope repo:read` into the matching ZITADEL role scope, preserving the downscoped-token behavior.

## Bootstrap JSON

`GRIT_BOOTSTRAP` points at a JSON document:

```json
{
  "orgs": ["acme"],
  "bindings": [
    {
      "org": "acme",
      "repo": null,
      "subject": "user:<sub>",
      "action": "org:manage"
    }
  ]
}
```

- `orgs` are created if absent. `bindings` entries require `org`, `subject` and `action`; `repo` and `ref_pattern` are optional.
- An `org` that is not listed in `orgs` and does not already exist, or a `repo` that does not exist, causes startup to fail.
- Applying the same file again is idempotent: organisations are reused and existing bootstrap bindings are left in place.
- `repo: null` (or omitted) makes an organisation-level binding that applies to every repository in that organisation.

## Deployment

The Helm chart lives in `charts/grit/` in this repository. It is vendored into `~/Projects/kubenix-cluster/kubenix-cluster`; this repository is the source of truth, so the cluster copy is updated from here rather than maintained separately.

The chart renders Grit and Enroute, OIDC settings, bootstrap configuration, hook verification keys and persistent volume claims. Enroute's git listener is exposed behind TLS; its gRPC API stays cluster-private and Grit reaches it over the cluster network. Enroute is 0.x, so its storage and configuration contract may change, and its gRPC listener has no TLS or authentication of its own.

The default chart layout runs a single Enroute node and a single Grit instance with SQLite on a persistent volume. The chart renders a `defaults` ConfigMap from the commented-out `gitops` values (`allowConfigMutations` and `hideUnderscoreRepos`, both defaulting to `true`) and a checksum-named post-install/post-upgrade Job that applies changes through `grit config apply-defaults`; unchanged values do not produce a new Job on redeploy. Setting `auditIdentity.enabled` and `auditIdentity.lokiUrl` attributes the defaults commit to the authenticated user found in the exported Kubernetes API audit logs, falling back to `helm`.

## Development and verification

The repository uses a dendritic Nix flake: `flake.nix` declares the inputs and `nix/modules/*.nix` provides the systems, packages and devshell modules. Run the recipes from inside `nix develop`, which provides Rust, Cargo, Clippy, rustfmt, just, Helm and Nix tooling.

- `just build` / `cargo build --workspace` compiles the workspace.
- `just test` / `cargo test --workspace` runs tests.
- `just dev` runs `scripts/dev-local.sh`: it starts a local Enroute container, OIDC helper and Grit, writes a token store and helper, creates the public repository `acme/demo`, and prints the git clone, push and pull commands. It stays in the foreground until Ctrl-C.
- `just e2e` runs `scripts/e2e-local.sh`: it starts a real Enroute container and Grit on localhost, uses the Rust `dev_oidc` example for local OIDC/JWKS and hook keys, and checks HTTPS push, clone, API, HTML, scope enforcement and the CLI. It needs rootless Podman, curl and git, and uses local ports `18080`-`18082` and `15051`/`17400`. The example's keys and tokens are deterministic development credentials and are not for production. Rootless Podman is enabled in `~/Projects/nixos` through `modules/podman-rootless.nix`.
- `just run` / `cargo run -- serve` starts the server locally. Configure it with the `GRIT_*` environment variables listed above.
- `just fmt`, `just lint` and `just check` format, run Clippy and run the format/lint/test sequence.
- `just release` builds the `x86_64-linux` and `aarch64-linux` CLI archives, the packaged Helm chart and the container image archive, tags the commit as `v<version>`, pushes the tag, and creates the release on `grit.shine.town` with those assets. It fails early if a release for that version already exists.
- `just helm-lint` / `helm lint charts/grit` checks the chart.
- The configuration editor frontend lives in the standalone `crates/grit-ui/` Cargo workspace; its committed `dist/` bundle is copied to `crates/grit/assets/` and embedded by the server. Rebuild instructions are in `crates/grit-ui/README.md`.
- `nix build .#grit-image` builds the x86_64 OCI image archive with `pkgs.dockerTools`, suitable for loading into rootless Podman and pushing to a registry. `nix build .#grit-image-aarch64-linux` builds the cross-compiled aarch64 image archive.
- Registry publishing uses the zot registry at `cr.shine.town`. Sign in at `https://cr.shine.town` with ZITADEL, create an API key, and store it in the system keyring with `just zot-seed` (`secretspec set ZOT_API_KEY --provider keyring`). `just zot-auth` logs skopeo in using that key, and `just push [tag]` builds the image and pushes `:latest`, the optional version tag, and the short git sha to `cr.shine.town/sshine/grit`. The Kubernetes deployment tracks `:latest` with Keel force + match-tag, so no semantic version tag is required.
- `just flake-check` / `nix flake check` evaluates the flake.

## Known limits

- The general HTML view is still deliberately crude; the API and CLI are the primary interface, apart from the unified Settings wizard and the Leptos code editor for focused configuration files.
- There is no external Terraform/OpenTofu provider yet; the GitOps configuration repositories and TOML schema are the built-in interface.
- There are no issues, pull requests, reviews or wikis. Releases support the lean GitHub-style core without discussions, reactions, immutable release attestations or generated source archives.
- Release assets are streamed to disk beside SQLite and default to a 256 MiB per-asset upload limit; there is no resumable upload or object storage backend yet.
- There is no package or container registry, search, webhooks, merge queue or rich web UI yet; CI secrets and full GitHub Actions compatibility remain deferred. Workflow artifacts are limited to the same workflow run, and release/cache builds do not yet cover every GitHub action input or lifecycle hook.
- `visible_refs` hides ref names, not objects. A caller who already knows a hidden object id can still fetch it; use a separate repository when secrecy must cover object ids.
- SQLite supports a single Grit instance, and the Helm chart defaults to a single Enroute node.
- Audit events are written to SQLite; there is no audit UI or export.
- Public read is represented by the `anonymous` read binding from the public visibility preset. The preset can be changed to `internal` or `private`, or the binding can be replaced with any other subject policy to require authentication.
- The CLI token store is a `0600` file, not an OS keychain yet.
- API blob reads are capped at 8 MiB.
