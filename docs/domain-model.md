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
  `ref:delete`, `release:read`, `release:write` and `rule:manage`.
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
  `org:manage`, or an explicit action name such as `rule:manage`) or
  repository-specific (`repo:<org>/<repo>:<scope>[@<ref-pattern>]`). A scope
  **allows actions**; it is an upper bound intersected with bindings, never an
  additional grant.

## Forge entities

- **organisation** — A named namespace that owns repositories and
  organisation-level bindings. Its reserved configuration repository is
  `org/_config`. The synthetic `_root` organisation holds `_root/_config`.
- **repository** — A Git repository in an organisation, stored by Enroute under
  a stable `repo-<uuid>` storage key. A repository owns refs, releases, assets,
  rules and (when reserved) its `_config` configuration tree.
- **config repository (`_config`)** — The reserved, hidden repository
  `org/_config` that is the GitOps source of truth for an organisation's
  settings, templates and bindings (`org.toml`, `defaults.toml`,
  `repos/<name>.toml`). SQLite is a rebuildable projection of it.
- **root config (`_root/_config`)** — The reserved, hidden instance
  configuration repository containing `config.toml`, `orgs.toml`,
  `org-template.toml` and `repo-defaults.toml`. It is the source of truth for
  instance settings, the organisation list and templates for new organisations.
- **template** — A configuration file in `_root/_config` used to seed a new
  organisation's `_config` repository (`org-template.toml` and
  `repo-defaults.toml`), or any ordinary repository selected when creating a
  new repository. A new organisation or a template-selected repository receives
  a **snapshot template copy**: a one-time copy that then evolves
  independently. A repository template may optionally also copy the template's
  default-branch content into the new repository's initial commit (no history
  is copied). Underscore-prefixed template repository names are merely hidden
  like any other hidden repository; there is no magic `_template` name. A
  **synced config** (**`config_from`**) refers to configuration inherited or
  tracked live from another repository in the same organisation rather than
  copied; use `config_from` for that relationship, not "template".
- **validation diagnostic** — A structured error produced when validating
  `_config` files or a direct push, identifying the offending file/path and
  what is invalid (for example malformed TOML, a removed settings section, a
  changed `storage_key` or a non-default-branch config push). Surface these as
  diagnostics, not generic failures.
- **ref** — A Git reference owned by Enroute, named in full (`refs/...`).
  **Branches** are refs under `refs/heads/`; **tags** are refs under
  `refs/tags/`. Ref-scoped actions apply to refs; `ref:force` allows a
  non-fast-forward update and `ref:delete` allows deletion.
- **release** — Metadata attached to an existing Git tag in a repository:
  title, Markdown notes, draft/prerelease state and assets.
- **asset** — A release asset: a named file with optional label, content type,
  size, SHA-256 digest and download count, stored beside SQLite. "Asset" always
  means a release asset here, not a Git object or static web asset.
- **rule** — A named, repository-scoped policy object that constrains refs.
  Each rule has **targets** selecting the refs it applies to (for example
  branch/tag names or ref patterns) and enforces one requirement. The action
  that manages rules is `rule:manage`. Rules are the GitHub-rulesets-like
  feature; each named object is a **rule**, never a "ruleset", "ref rule" or
  "ref guard".

## Terms to avoid and their canonical replacements

| Avoid / casual term | Use |
|---|---|
| capability (for a permission string or scope grant) | **action** (for `contents:write`, `rule:manage`, etc.) or **scope** (for the token scope that allows actions) |
| ruleset, ref rule, ref guard | **rule** |
| permission bundle / role (as a stored set of actions) | **role preset** |
| visibility mode / visibility policy | **visibility preset** |
| parent_commit_ids walk etc. in user-facing docs | describe the **rule** and its **targets**; implementation detail belongs in `docs/wishlist.md` or code comments |
| token permission | **token scope** |

Pull requests and merge requests are **not** a Grit feature currently; refer to
them only when describing deferred work in `docs/wishlist.md`. Likewise issues,
reviews, wikis, webhooks, a merge queue, CI/status checks and a package/container
registry are out of scope or deferred, not existing entities.

## Extending this model

When introducing a new kind of entity (for example a rule kind, a
merge-queue item or a deployment), add it to this glossary, state its
relationships to organisations, repositories, refs and subjects, and add any
retired synonym to the table above in the same change. Authorization changes
must also update `docs/rbac.md`; deferred rule requirements live in
`docs/wishlist.md`.
