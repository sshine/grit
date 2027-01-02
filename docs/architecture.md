# Architecture

Grit is split into three parties:

- **ZITADEL** issues OIDC access tokens for humans, services and agents. Grit validates those tokens and never issues credentials.
- **Enroute** stores Git objects and refs and terminates Git smart HTTP connections over HTTPS. Grit talks to Enroute's gRPC API on a private network; Git clients only talk to Enroute's Git listener.
- **Whittle** (a separate crate and Helm chart, not a ZITADEL replacement) issues short-lived, attenuable capability JWTs for workflows and agents. Grit registers its capability schema with Whittle, like `grit:repo:<org>/<repo>:<action>?ref=<pattern>`, and accepts Whittle tokens as a resource server. ZITADEL still authenticates humans; Whittle tokens carry job/sub-agent authority and can be delegated to a strict subset via RFC 8693 token exchange.
- **Grit** owns the registry of organisations and repositories, RBAC bindings, policy evaluation, audit records, the HTTP JSON API, the HTML read view and the hook endpoint.

The Enroute protocol definitions are vendored under `proto/enroute/` with `proto/ENROUTE-LICENSE`, and `crates/grit/build.rs` compiles them for the tonic client and hook messages.

## Storage split

Enroute stores each repository under an opaque key. Grit creates that key as `repo-<uuid>` when it creates the repository and stores the same value in the `repos.storage_key` column. The GitOps configuration tree in the hidden `_config` repositories is the durable source of truth for repository names, organisation names, settings such as visibility and bindings, and rules; Grit projects it into SQLite, and `repos.storage_key` keeps the Enroute key stable across renames. Renaming a repository changes its `org/repo` path in Grit while the Enroute key remains unchanged. Deleting a repository deletes the Enroute repository, its Grit row and its repository configuration.

SQLite tables in Grit:

- `orgs` — organisation id and unique name.
- `repos` — organisation, name, unique `storage_key`, description, visibility preset, default branch, archived flag, `immutable_releases` setting and JSON rules projection.
- `repo_redirects` — old organisation id and repository name recorded on transfer, pointing at the repository's stable id. Clone hooks resolve these aliases and web/API `GET` paths redirect to the repository's current location until a new repository reuses the old path.
- `bindings` — organisation id, optional repository id, subject, action, optional ref pattern, origin (`manual`, `bootstrap` or `preset:<name>`). Organisation rows have a null repository id and are inherited by every repository in the organisation.
- `releases` — release id, repository id, tag name, title, body, draft/prerelease flags, resolved target commit, author subject/name and timestamps.
- `release_assets` — release id, name, label, content type, size, SHA-256, internal storage file name, download count and timestamps. Asset bytes live in an `assets/` directory beside the SQLite database (`GRIT_DATABASE` parent) and are streamed on upload/download; deleting a repository, release or asset removes its files.
- `audit_events` — issuer, subject, client id, scopes, `jti`, delegator, resource, action, refname, decision and reason.
- `workflow_runs`, `workflow_jobs`, `workflow_steps` and `workflow_logs` — CI workflow runs, their jobs/steps and streamed log lines. Job rows retain the job-token `jti` so the `grit-ci` daemon can revoke short-lived Whittle tokens when jobs finish or are cancelled.
- `repo_languages` — latest cached language distribution per repository with the scanned commit id, JSON counts and code-line percentages. Reads render this cache immediately and refresh stale snapshots through a background per-repository `clocr` scan queue with bounded concurrency.
- `repo_commits` — unique commits per repository with their commit timestamp, deduplicating commits pushed again or seen on multiple branches. `repo_activity_daily` stores per-day commit totals for fast graph queries and combined organisation graphs; `repos.last_pushed_at` stores the latest observed push time for sorting.
- Root `[activity]` settings live in `_root/_config/config.toml`. `retain_force_pushed` defaults to `false`; when false, force pushes and branch deletions recompute repository activity from the branches that currently exist, and when true previously counted commits stay in the graph.

## Whittle and capability tokens

Grit's OIDC verifier handles ZITADEL tokens. When `GRIT_WHITTLE_URL` is configured, Grit wraps it in a layered verifier that also validates Whittle-issued capability JWTs against Whittle's JWKS and checks revocation through `/oauth/introspect`. Whittle capabilities are represented in an `Identity`'s `scopes` with a `cap:` prefix so the existing token-scope plumbing carries them without changing the Identity wire shape. `Policy::evaluate` recognizes capability tokens and requires a matching capability for the requested action, resource and ref; bindings and ZITADEL scopes do not apply to them. Git hooks use the same verifier, so a job token with `contents:write` on a ref can push with no PAT.

Grit registers its capability schema with Whittle at startup (`PUT /api/v1/services/{name}/schema`). The `grit-ci` daemon issues job tokens through `POST /api/v1/issue` with the job's stored capabilities intersected with the triggering actor, injects the token into the prepared Job, and revokes it by `jti` after completion. See [ci.md](ci.md) and [whittle.md](whittle.md).

## CI execution

Push hooks on non-config repositories read `.grit/workflows/` (falling back to `.forgejo/` and `.github/`) at the pushed commit and create workflow runs for matching workflows. Manual dispatch, rerun and cancel go through the `runner:exec` action. The `grit-ci` daemon polls queued jobs, enforces runner-definition labels/capacity/timeouts, creates `batch/v1` Jobs and deletes them on cancellation. Each Job runs `grit-runner`, which claims its assignment from Grit using the job token, executes built-in checkout and shell steps, streams logs and reports step/job statuses; job tokens authorize both the Grit API and Git.

Enroute stores Git objects and refs. Grit requests `RepositoryService` create/delete/set-default-branch, `RefService` list refs, and `ObjectService` list commits, list tree, get object and diff commit. Blob reads are capped at 8 MiB.

## Configuration, rules and templates

Every organisation and the synthetic `_root` organisation have a reserved hidden `_config` repository that is the GitOps source of truth for settings, bindings, repository definitions and rules; SQLite is a rebuildable projection. API, CLI and web mutations commit one tree per operation with `base_commit` compare-and-swap. Direct pushes are validated in `pre_receive` by the progressive configuration validator (layout, TOML syntax, schema and semantics), with per-file edit-right checks, and applied in `post_receive` by reconciling the tree into SQLite and Enroute.

Repository settings resolve `repos/<name>.toml` through an `extends` chain to `defaults.toml`; `config_from` instead tracks another repository's resolved settings, bindings, rules and `immutable_releases` setting live. Creating a repository from a template supports snapshot configuration plus rules (`copy`), live configuration via `config_from` (`sync`), or no configuration (`none`), with optional content copy of the template's default-branch tree into one initial commit and no history. Rules live in `rules/<name>.toml`, are projected into `repos.rules_json`, and active rules are evaluated in `pre_receive` for matching refs: force-push, creation/update/deletion restrictions, branch-name allowlists on new branches and commit-metadata allowlists on introduced commits. Published release immutability is a repository setting (`immutable_releases`): when enabled, published release mutations and matching tag ref updates or deletions are refused, including in `pre_receive`.

## Authentication

Grit validates every supplied JWT before policy evaluation:

1. Read the JWT header and allow only RS256/384/512, PS256/384/512, ES256/384 and EdDSA; reject other algorithms, including symmetric ones.
2. If `typ` is present, accept only `jwt`, `at+jwt` or `application/at+jwt`.
3. Fetch JWKS from `GRIT_OIDC_JWKS_URL`, or from the issuer's `/.well-known/openid-configuration` `jwks_uri` when the variable is unset. Cache keys for 300 seconds and refresh once on a key mismatch.
4. Match the signing key by `kid` (or the single key when no `kid` is present), then validate signature, issuer, audience, `exp` and `nbf` with 60 seconds of leeway, and require `exp`, `iss`, `aud` and `sub`.
5. Extract scopes (`scope` as a space-separated string or a list), `jti`, `client_id` or `azp`, org (`org` or `org_id`), groups and roles (using `GRIT_OIDC_GROUPS_CLAIM` and `GRIT_OIDC_ROLES_CLAIM` when the standard claims are empty), and the `act` claim when present.

`act` may be a subject string or an object with `sub`, optional `org`/`org_id`, `groups` and `roles`. When present, the delegator is an additional subject that policy must authorize separately.

There are no personal access tokens, passwords or SSH keys. Git uses HTTP Basic auth only as a carrier for the OIDC access token in the password field; the username is ignored. `grit git-credential` supplies that header from the stored access token, and API clients use `Authorization: Bearer <token>`. A request without a token is treated as anonymous.

## Authorization and audit

`Policy::evaluate` combines:

- token scopes allowing the action, checked for non-anonymous identities;
- at least one subject binding allowing the action and ref pattern;
- when `act` is present, an additional delegator binding allowing the same action and ref pattern.

Every policy decision writes an `audit_events` row with the identity fields, resource, action, refname, allow/deny decision and denial reason. Audit rows are stored in SQLite; there is no audit UI or export command yet.

Details of actions, subjects, visibility presets, ref patterns and token scopes are in [rbac.md](rbac.md).

## HTTP request flow

An API or HTML request arrives at Grit:

1. Grit extracts a Bearer token or the password from Basic auth, then validates it with the OIDC verifier. Missing credentials produce an anonymous identity.
2. Route handlers look up the organisation and repository in SQLite.
3. `evaluate_access` writes an audit row and returns allow or deny. Denials for anonymous callers become `401` with a `WWW-Authenticate: Bearer` challenge; denials for authenticated callers become `403`.
4. On a write to repository metadata, Grit updates SQLite and calls the matching Enroute gRPC method. On a repository create, Grit allocates `repo-<uuid>` and rolls back the SQLite row if Enroute creation fails.
5. Read handlers resolve `ref` (default branch, `HEAD`, full `refs/...`, or a short branch/tag name), check `contents:read` for that ref where the route is ref-aware, and return JSON, raw blob bytes or HTML.
6. Release routes check `release:read`/`release:write` against `refs/tags/<tag>`. Creating a release requires the tag to already exist; tag deletion for `cleanup_tag=true` uses Enroute `RefService.UpdateRefs`. Asset uploads stream the raw request body to an atomic temporary file under `assets/` beside SQLite while hashing SHA-256, enforce `GRIT_ASSET_MAX_BYTES` (default 256 MiB), then insert the metadata row. Downloads stream files and increment their download count.

Revision resolution: an omitted `ref` or `HEAD` uses the repository default branch; a value beginning with `refs/` is used directly; another value is matched against `refs/tags/<value>`, `refs/heads/<value>` and the literal value, so a tag wins over a branch with the same short name as in Git. Unknown strings are passed to Enroute as a revision. Because there is no ref name to match against, ref-patterned bindings count as a possible grant at repository level for that read.

`GET /api/v1/orgs/{org}/repos/{repo}/refs` lists refs from Enroute and filters each ref through the policy engine, returning only refs the caller may read.

## Git request flow and hooks

Git clients reach Enroute's HTTPS Git listener, not Grit. Enroute sends each hook call as one HTTP `POST /api/enroute/hooks` with an `application/x-protobuf` body containing `enroute.hook.v1alpha1.HookRequest` and a protobuf `HookResponse` comes back.

### Hook signature verification

Enroute signs hook requests with Ed25519 using RFC 9421 HTTP message signatures. Grit loads public keys from PEM files named by `GRIT_HOOK_SIGNING_KEYS`; each key's `keyid` is the URL-safe base64 SHA-256 thumbprint of its JWK.

Grit requires a signature input covering exactly `("@method" "@authority" "@path" "content-digest")`, a `created` timestamp within 300 seconds of now, a known `keyid`, a `content-digest` matching the SHA-256 of the body, and a valid Ed25519 signature. `GRIT_HOOK_ENDPOINT_URL` supplies the authority and path values Grit checks; they must match what Enroute signs. Any failure is `401`.

### Hook calls

- **`authorize`** runs once per Git request. Grit extracts and validates the credential from the request headers (anonymous when absent), reads `Access` (`read` or `write`), strips a leading `/` and trailing `.git` from `repo_path`, and splits it into `org/repo`. Unknown orgs, repositories or unspecified access return `DENIAL_NOT_FOUND`. Anonymous write returns `DENIAL_UNAUTHORIZED` with a `WWW-Authenticate: Basic realm="grit"` challenge and help text. Read checks `contents:read`; write checks `contents:write` at the repository level with no ref yet. On success Grit returns the Enroute `RepoKey` (`repo-<uuid>`), the actor string and a serialized `Identity` as the hook `context`.
- **`visible_refs`** receives the serialized context from `authorize`, the repository key, `Access` and the candidate ref names. It checks `contents:read` or `contents:write` for each ref name and returns only the visible subset. This filters advertised ref names, not objects.
- **`pre_receive`** receives each ref command with the original context. Grit refuses all commands when the token has expired since `authorize` (clients refresh and retry). Per command: a delete (no new object id) needs `ref:delete`; a force update (`force` true) needs both `contents:write` and `ref:force`; any other create or update needs `contents:write`. After authorization, Grit also refuses updates or deletions of a published release's tag ref when the repository has `immutable_releases`, enforces matching active rules, and validates `_config` changes with the progressive configuration validator and per-file edit-right checks. Every command gets an allow or refuse judgement with a reason.
- **`post_receive`** accepts the completed push commands, applies `_config` repository pushes into SQLite and Enroute, and returns informational messages. It cannot refuse a push that has already finished.

Enroute's default branch and ref storage remain in Enroute; Grit does not hold Git objects. A push is admitted only after both the request-level `authorize` check and the per-ref `pre_receive` check pass.

## Deployment shape

`charts/grit/` renders Grit, Enroute, OIDC and bootstrap configuration, hook public keys and persistent volume claims. The chart is developed here and vendored into `~/Projects/kubenix-cluster/kubenix-cluster`; there is one source of truth, this repository. Enroute's Git listener is published behind TLS, while its gRPC API and Grit's hook endpoint communicate inside the cluster. Enroute's 0.x storage and configuration contract may change, and its gRPC listener has no TLS or authentication, so it must remain cluster-private. The chart defaults to one Enroute node and one Grit instance backed by SQLite on a persistent volume.
