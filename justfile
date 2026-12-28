# Run recipes from inside `nix develop` (or a shell with Rust, just and helm).

# List available recipes.
default:
    @just --list

# Compile the workspace.
[group('build')]
build:
    cargo build --workspace

# Run the server locally.
[group('run')]
run:
    cargo run -- serve

# Run unit and integration tests.
[group('test')]
test:
    cargo test --workspace

# Run the local end-to-end check (needs rootless Podman for the Enroute container).
[group('test')]
e2e:
    bash scripts/e2e-local.sh

# Run a local Enroute/OIDC/grit stack for manual pushing and pulling.
[group('run')]
dev:
    bash scripts/dev-local.sh

# Format all Rust code in place.
[group('quality')]
fmt:
    cargo fmt --all

# Run Clippy on all workspace targets with warnings denied.
[group('quality')]
lint:
    cargo clippy --workspace --all-targets -- -D warnings

# Cheap pre-commit check: format, lint and test.
[group('quality')]
check: fmt lint test

# Check the Nix flake.
[group('quality')]
flake-check:
    nix flake check

# Lint the in-repo Helm chart.
[group('deploy')]
helm-lint:
    helm lint charts/grit
    helm lint charts/whittle

# Build the CLI for x86_64-linux and aarch64-linux, the Helm chart and the
# container image archive, tag the commit, and publish a Grit release.
[group('release')]
release:
    bash scripts/release.sh

# Store the zot API key in the system keyring.
[group('registry')]
zot-seed:
    secretspec set ZOT_API_KEY --provider keyring

# Log skopeo in to cr.shine.town with the keyring-backed zot API key.
[group('registry')]
zot-auth user="simon@simonshine.dk":
    #!/usr/bin/env bash
    set -euo pipefail
    secretspec get ZOT_API_KEY --provider keyring \
      | skopeo login cr.shine.town --username "{{user}}" --password-stdin

# Build grit's image and push it to cr.shine.town.
# The deployment tracks :latest, which Keel watches by digest; the optional
# version tag and short git sha are pushed alongside it for pinning.
[group('registry')]
push tag="": zot-auth
    #!/usr/bin/env bash
    set -euo pipefail
    nix build .#grit-image
    tags=(latest)
    if [ -n "{{tag}}" ]; then
      tags+=("{{tag}}")
    fi
    if sha=$(git rev-parse --short HEAD 2>/dev/null); then
      tags+=("$sha")
    fi
    for t in "${tags[@]}"; do
      echo "pushing cr.shine.town/sshine/grit:$t"
      skopeo copy --insecure-policy \
        docker-archive:result \
        "docker://cr.shine.town/sshine/grit:$t"
    done
