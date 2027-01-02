# RBAC and token scopes

Grit has one permission vocabulary: actions. Role presets and visibility presets are bundles of actions (or bindings, for visibility) and expand into ordinary bindings. See [`domain-model.md`](domain-model.md) for the shared vocabulary. Every decision also requires the caller's token scope to allow the action; scopes are an upper bound and bindings can narrow them, never widen them.

## Actions

| Action | Applies to | Meaning |
|---|---|---|
| `org:read` | organisation | List or read an organisation |
| `org:manage` | organisation | Manage organisation bindings |
| `repo:create` | organisation | Create a repository in the organisation |
| `repo:manage` | repository | Rename, transfer out of, change default branch, delete a repository, change visibility, manage repository bindings |
| `contents:read` | repository/ref | Read refs, commits, trees, blobs, diffs, Git fetch/advertise |
| `contents:write` | repository/ref | Create or update refs, accept pushes and receive-pack advertisements |
| `ref:force` | repository/ref | Allow a non-fast-forward update (also requires `contents:write`) |
| `ref:delete` | repository/ref | Delete a ref |
| `release:read` | repository/ref | Read releases, release assets and release pages |
| `release:write` | repository/ref | Create, edit or delete releases and upload/delete assets |
| `rule:manage` | repository | Create, edit, delete and replace rules, including their targets |
| `runner:exec` | repository | Dispatch, rerun and cancel workflow runs |
| `runner:manage` | runner definitions | Manage runner definitions, labels and job resources |

There is no admin role or implicit ordering between actions. A binding for `repo:manage` does not grant `contents:read`; grant each action or preset you intend.

## Role presets

Presets are named bundles for writing bindings. The API and bootstrap store individual action rows, so a preset is applied by adding its actions as bindings.

| Preset | Actions |
|---|---|
| `reader` | `contents:read`, `release:read` |
| `writer` | `contents:read`, `contents:write`, `release:read`, `release:write`, `runner:exec` |
| `maintainer` | `contents:read`, `contents:write`, `ref:force`, `ref:delete`, `repo:manage`, `release:read`, `release:write`, `rule:manage`, `runner:exec` |
| `owner` | all thirteen actions |

`writer` does not include `ref:force`, `ref:delete`, `repo:manage` or `rule:manage`. Force-pushing needs both `contents:write` and `ref:force`; deleting a ref needs `ref:delete`. Deleting a release's Git tag with `cleanup_tag=true` additionally needs `ref:delete`. `rule:manage` is in `maintainer` and `owner`. `writer` and `maintainer` can dispatch, rerun and cancel workflow runs with `runner:exec`; only `owner` has `runner:manage` for runner definitions.

## Bindings

A binding has an organisation, an optional repository, a subject, one action, an optional ref pattern and an origin (`manual`, `bootstrap`, `preset:<visibility>`).

- Organisation bindings have `repo: null`. They are returned by repository binding listings and apply to every repository in the organisation.
- Repository bindings apply to one repository.
- A unique index on organisation, repository, subject, action, ref pattern and origin prevents exact duplicates; adding a duplicate returns `409`.
- Organisation bindings are listed and changed with `/api/v1/orgs/{org}/bindings` and require `org:manage`.
- Repository bindings are listed and changed with `/api/v1/orgs/{org}/repos/{repo}/bindings` and require `repo:manage`.
- `ref_pattern` is accepted only for ref-scoped actions (`contents:read`, `contents:write`, `ref:force`, `ref:delete`, `release:read`, `release:write`). Supplying one for an organisation or repository action is rejected with `400`.

Binding request body:

```json
{
  "subject": "group:platform",
  "action": "contents:write",
  "ref_pattern": "refs/heads/feature/*"
}
```

## Subjects

Subjects are matched against claims in the validated OIDC token. Grit does not keep its own user list.

| Subject | Matches |
|---|---|
| `anonymous` | A request with no token |
| `authenticated` | Any request with a valid token |
| `user:<sub>` or `sub:<sub>` | Token `sub` equals `<sub>` |
| `group:<name>` | Group list from the token contains `<name>` |
| `org:<name>` | Token org claim (or `org_id`) equals `<name>` |
| `role:<name>` | Role list from the token contains `<name>` |
| `client:<id>` | Token `client_id` or `azp` equals `<id>` |

For a delegated token with an `act` claim, the same action must also be allowed for the delegator using `user`/`group`/`org`/`role` subjects; a delegator cannot match `client` and an `anonymous` binding does not match a delegator.

## Ref patterns

Ref patterns match full ref names such as `refs/heads/main` and `refs/tags/v1`:

- `*` matches any run of characters, including `/`.
- `?` matches exactly one character.

A binding or scope with no ref pattern applies to all refs. A pattern restricts the action to refs that match. When a request does not name a ref (for example repository listing, `authorize` at request level, or blob reads by raw commit id), a ref-scoped binding or scope with a pattern still counts as a possible grant; the exact ref is checked again during `visible_refs` and `pre_receive` and during ref-aware reads. `list_refs` and HTML ref lists filter each ref name individually.

Ref-scoped checks include:

- `authorize` checks the repository-level action without a ref name; anonymous write is refused before this.
- `visible_refs` checks every candidate ref with its exact name.
- `pre_receive` checks each command: delete needs `ref:delete`; force needs `contents:write` plus `ref:force`; other updates/creates need `contents:write`.
- `GET .../refs`, commits, tree, blob and HTML reads resolve a ref when one is supplied and check `contents:read` for that ref. Diff checks repository-level `contents:read` because it takes a commit id rather than a ref.
- Release reads and writes check `release:read`/`release:write` against `refs/tags/<tag>` for the release tag. Draft releases are only visible to callers with `release:write` on that tag. Tag cleanup on delete also checks `ref:delete` against the tag.

## Visibility presets

Visibility is stored as a preset on the repository and expanded into bindings with origin `preset:<preset>`:

| Preset | Bindings added |
|---|---|
| `public` | `anonymous` → `contents:read`, `anonymous` → `release:read`, `authenticated` → `contents:read`, `authenticated` → `release:read` |
| `internal` | `authenticated` → `contents:read`, `authenticated` → `release:read` |
| `private` | none |

`PUT /api/v1/orgs/{org}/repos/{repo}/visibility` with `{"preset":"public"|"internal"|"private"}` requires `repo:manage`. Changing the preset removes bindings with origin `preset:*` for that repository and inserts the new ones; manual and bootstrap bindings are unchanged. Public read is therefore policy data that can be replaced with any other binding, such as requiring authentication or a group.

## Repository transfer

`POST /api/v1/orgs/{org}/repos/{repo}/transfer` with `{"org":"target"}` (CLI:
`grit repo transfer --org <org> --name <repo> --to-org <target>`) moves a
repository to another organisation. It requires both `repo:manage` on the
source repository and `repo:create` on the target organisation, plus token
scopes allowing those actions. Repository-scoped bindings and the repository's
visibility preset bindings move with the repository; organisation-scoped
bindings remain with their organisations. The reserved `_config` repository and
`_root`/`actions` organisations are rejected, and the target organisation must
not already contain a repository with the same name.

## Changing roles and presets (migration pattern)

Role and visibility preset changes must not leave existing `_config`
repositories or the SQLite projection stale.

- **Visibility presets are reconciled declaratively.** `visibility_bindings`
  is the desired state. Whenever `apply_org_files` projects a repository, it
  compares the materialized `preset:*` bindings with the current preset
  definition and re-materializes them if any action was added, removed, or
  changed. Adding an action to `public` or `internal` therefore reaches existing
  repositories on the next startup or config projection without a one-off
  migration.
- **Role presets use ordered, versioned config migrations.**
  `_root/_config/config.toml` carries `schema_version` (missing means `0`) and
  `crates/grit/src/config_files.rs` defines `CURRENT_SCHEMA_VERSION`. When the
  root schema version is behind, startup runs `GitOps::migrate_rbac` before
  serving. It rewrites explicit binding bundles whose action set exactly equals
  an old role snapshot in `org.toml`, `repos/*.toml`, and
  `_root/_config/org-template.toml`, commits each changed `_config` repository
  with the system author, and finally advances `schema_version` in the root
  config. Advancing the root version last makes an interrupted migration
  resumable; already-migrated files are idempotent no-ops. Bindings with extra
  manual actions are not touched.

When adding or modifying a role preset:

1. Update `Action`, `role_actions`, token-scope mappings, and docs as needed in
   `model.rs`, `policy.rs`, and this document.
2. Append a `RolePresetMigration` entry to `ROLE_PRESET_MIGRATIONS` in
   `crates/grit/src/rbac_migrations.rs` with the exact old (`from`) and new
   (`to`) action bundles. Never edit an existing entry. Increment
   `CURRENT_SCHEMA_VERSION` when the migration set changes.
3. Add or update tests in `rbac_migrations.rs` and
   `tests/rbac_migrations.rs`. The unit test asserts that the latest migration
   for every role matches `role_actions`, so changing a role preset without a
   migration fails the test suite.

The release actions are a worked example: reader gained `release:read`;
writer, maintainer, and owner gained `release:read` and `release:write`;
visibility presets gained `release:read`; and `2026-12-release-actions-*`
migrations upgrade existing persisted bundles. The `rule:manage` action was
added to `maintainer` and `owner`; the `2026-12-rules-maintainer` and
`2026-12-rules-owner` migrations upgrade existing persisted bundles that
exactly match the previous maintainer/owner action sets.

The runner actions follow the same pattern: `runner:exec` was added to
`writer`, `maintainer` and `owner`; `runner:manage` was added to `owner`; the
`2026-12-runner-actions-writer`, `2026-12-runner-actions-maintainer` and
`2026-12-runner-actions-owner` migrations upgrade existing persisted bundles
that exactly match the previous writer/maintainer/owner action sets, and
`CURRENT_SCHEMA_VERSION` advanced to `3`.

## Token scope grammar

A non-anonymous token must carry a scope that allows the requested action. If no scope matches, the request is denied even when a binding would allow it. Anonymous requests skip the scope check and rely on bindings only.

### Global scopes

| Scope | Actions allowed |
|---|---|
| `repo:read` | `contents:read`, `release:read` |
| `repo:write` | `contents:read`, `contents:write`, `release:read`, `release:write`, `runner:exec` |
| `repo:maintain` | `contents:read`, `contents:write`, `ref:force`, `ref:delete`, `release:read`, `release:write`, `rule:manage`, `runner:exec` |
| `repo:manage` | `repo:manage`, `contents:read`, `release:read`, `rule:manage` |
| `repo:create` | `repo:create` |
| `org:read` | `org:read` |
| `org:manage` | `org:manage`, `runner:manage` |

Global repository scopes apply to any organisation and repository. `repo:write` does not allow force-push or delete; those need `repo:maintain` or a scope naming `ref:force`/`ref:delete`. An explicit action name such as `rule:manage`, `runner:exec`, `runner:manage` or `contents:write` is also a valid global scope that allows only that action. `runner:manage` is an organisation/instance-level grant: it is allowed by `org:manage` and by an explicit `runner:manage` scope, not by `repo:manage`.

### Repository-specific scopes

```
repo:<org>/<repo>:<scope>[@<ref-pattern>]
```

`<scope>` is one of:

| Scope | Actions allowed |
|---|---|
| `read` or `contents:read` | `contents:read`, `release:read` |
| `write` or `contents:write` | `contents:read`, `contents:write`, `release:read`, `release:write`, `runner:exec` |
| `maintain` | `contents:read`, `contents:write`, `ref:force`, `ref:delete`, `release:read`, `release:write`, `rule:manage`, `runner:exec` |
| `manage` | `repo:manage`, `contents:read`, `release:read`, `rule:manage` |
| `ref:force` | `ref:force` |
| `ref:delete` | `ref:delete` |
| `release:read` / `release:write` | the named release action |
| `rule:manage`, `runner:exec`, `runner:manage` (or any other action name) | the named action |

The optional `@<ref-pattern>` uses the same `*`/`?` matching and restricts the scope to that ref pattern. Both the token scope pattern and any binding ref pattern must match the ref, so the effective refs are the intersection. `contents:write` alone does not grant `ref:force` or `ref:delete`; a force push with explicit actions needs both `contents:write` and `ref:force` (or `write` plus `ref:force`), and a delete needs `ref:delete`.

Examples:

- `repo:acme/widget:contents:write@refs/heads/feature/*` allows normal pushes to feature branches only.
- `repo:acme/widget:contents:write repo:acme/widget:ref:force@refs/heads/feature/*` allows force-pushing feature branches but nothing on `main`.
- `repo:acme/widget:read` allows reads in `acme/widget` only.
- `repo:acme/widget:rule:manage` allows managing rules in `acme/widget` only.

### Organisation-specific scopes

```
org:<name>:read
org:<name>:manage
```

These allow `org:read` or `org:manage` only when the requested organisation name matches `<name>`; `org:<name>:manage` also allows `runner:manage` for that organisation. `org:read` and `org:manage` without a name are the global forms.

## Whittle capability tokens

Workloads such as CI jobs and delegated sub-agents authenticate with
short-lived Whittle-issued capability JWTs rather than ZITADEL tokens. Grit is
a resource server for these tokens too: it validates the issuer, audience,
signature, expiry and revocation status (through Whittle introspection), then
matches the token's capabilities against the requested action, resource and
ref.

A capability has the canonical string form
`<namespace>:<resource_type>:<resource_path>:<action>[?<constraints>]`; Grit's
namespace is `grit`, resource types are `org` and `repo` (with `org` the parent
of `repo`), actions are the Grit actions listed above and the `ref` glob
constraint narrows ref-scoped actions. Examples:

- `grit:repo:acme/widget:contents:read?ref=refs/heads/main`
- `grit:repo:acme/widget:contents:write?ref=refs/heads/feature/*`
- `grit:org:acme:runner:exec`
- `delegation:token:*:delegate` (built-in capability allowing a token holder to
  attenuate the token further)

Grit registers this capability schema with Whittle dynamically. Unlike ZITADEL
tokens, capability tokens do not require bindings or ZITADEL scopes: the
capability list is already an attenuated grant (bindings and scopes are only
used to decide what the triggering actor may put into a job token). Delegation
can only narrow a token (same action, contained resource/ref and constraints;
TTL at most the parent's TTL), so the enforcement check is direct capability
containment. Dropping `delegation:token:*:delegate` makes a token terminal.
See [whittle.md](whittle.md) and [ci.md](ci.md).

## Evaluation summary

For an API request or hook decision on an action, organisation, optional repository and optional ref:

1. If the identity is not anonymous, at least one token scope must allow the action on that organisation/repository/ref.
2. At least one binding for the applicable organisation/repository must name a matching subject, action and ref pattern.
3. If the token has an `act` delegator, at least one additional matching binding must allow the delegator the same action and ref pattern.
4. The result is written to `audit_events` with the identity, resource, action, refname, decision and denial reason.

For a Whittle capability token, the evaluation instead requires at least one
capability in the token to grant the action on that organisation/repository/ref
(step 1-3 of the ordinary evaluation are skipped); the decision is still
written to `audit_events`.

## Bootstrap JSON

Startup applies the file named by `GRIT_BOOTSTRAP`:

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

Fields:

- `orgs` — list of organisation names to create if missing.
- `bindings[].org` — required organisation name; must exist in `orgs` or already in the database.
- `bindings[].repo` — optional repository name; when present the repository must already exist in that organisation.
- `bindings[].subject` — required subject in the grammar above.
- `bindings[].action` — required action name.
- `bindings[].ref_pattern` — optional ref pattern.

The bootstrap step fails loudly on unknown `org` or `repo`, unknown subject/action or malformed JSON, and startup does not continue. It is idempotent: missing organisations are created and bindings are inserted with `INSERT OR IGNORE` under origin `bootstrap`, so repeated startups leave existing rows untouched.

A typical initial setup grants an owner `org:manage`, `org:read`, `repo:create` and repository actions, and grants readers or writers a repository binding or visibility preset.
