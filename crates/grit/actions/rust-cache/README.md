# Rust Cache

Restore and save Cargo registry, git and `target` caches through `actions/cache`, using a key derived from Cargo lockfiles, manifests, toolchain files and the runner platform.

## Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `key` | string | empty | Optional extra key prefix mixed into the derived key. |
| `workspaces` | string | `.` | Newline-separated workspace roots whose `Cargo.lock`, `Cargo.toml` and toolchain files feed the key. |
| `path` | string | `target`, Cargo registry/git paths | Newline-separated paths to cache relative to the workspace. |
| `cache-on-failure` | boolean | `false` | Accepted for compatibility; Grit saves caches at the end of successful jobs. |

## Outputs

| Output | Description |
|---|---|
| `cache-hit` | Whether the exact derived cache key was restored. |
| `cache-key` | Derived primary cache key. |

## Key derivation

The action fingerprints `Cargo.lock`, `Cargo.toml`, `rust-toolchain` and `rust-toolchain.toml` under the listed workspaces and builds a key of the form:

```text
rust-[<key>-]<os>-<arch>-<16 hex digest>
```

The default restore prefix is `rust-<os>-<arch>-`, so a changed lockfile restores the newest compatible Cargo cache as a starting point and saves a new entry for the new key.

## Example

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: actions/rust-cache@v1
    with:
      key: extra
  - run: cargo test --locked
```
