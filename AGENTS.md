# grit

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
