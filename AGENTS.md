# grit

## Domain model and vocabulary

Read and follow [`docs/domain-model.md`](docs/domain-model.md) when writing
code, API/UI labels, commit messages or docs. Use its canonical terms: actions
(not capabilities) for permission strings, scopes for token scopes, bindings
for subject + action + optional ref pattern, role presets, visibility presets,
and rules (not rulesets/ref rules/ref guards) with targets and restrictions.

If a session uses a casual word that maps to an established term (for example
"capability", "ruleset", "PR" or "asset" for a non-release file), casually point
out the canonical term from `docs/domain-model.md` and continue with it. When
introducing a new kind of entity, extend `docs/domain-model.md` (definition,
relationships and any term to avoid) in the same change; update
`docs/rbac.md` for authorization changes and `docs/wishlist.md` for deferred
features.

When adding or changing a role preset or action, append
`RolePresetMigration` entries and bump `CURRENT_SCHEMA_VERSION`; update
`docs/rbac.md` and migrations tests.

## Deploying

When asked to deploy, deploy the container image, not individual crates. Bump the
patch version of the workspace package (`[workspace.package].version` in
`Cargo.toml`) unless explicitly told to bump major/minor or to a specific version.
The `grit` crate inherits it; keep `charts/grit/Chart.yaml` (`version` and
`appVersion`) and `nix/modules/packages.nix` (`grit` version and `grit-image`
`tag`) on the same version.

Build and push the image to `cr.shine.town/sshine/grit` with `just push <version>`
(`just zot-auth` logs skopeo in from the `ZOT_API_KEY` keyring secret). Commit and
push to `origin/main`. If the chart changed, vendor it into kubenix-cluster and
deploy `apps/grit.nix`.
