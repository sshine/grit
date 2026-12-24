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
