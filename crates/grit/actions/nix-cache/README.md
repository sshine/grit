# Nix Cache

Restore and save the Nix store through Grit's generic cache primitive, deriving the cache key from `flake.lock` and optionally pruning old lock states. It is the Nix-specific companion to `actions/cache`.

## Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `key` | string | derived from `flake.lock` | Override the derived cache key. |
| `restore-keys` | string | `nix-<system>-` when derived | Newline-separated key prefixes. Empty when `key` is explicit and no prefixes are given. |
| `path` | string | `/nix/store` | Newline-separated Nix store paths to archive. |
| `flake-lock` | string | `flake.lock` | Lock file read from the workspace to derive the key. |
| `system` | string | runner system | Nix system string included in the key, for example `x86_64-linux`. |
| `scope` | string | `nix-cache` | Cache scope namespace. |
| `prune` | string | `keep=5` | Client-side prune policy after save: `off`, or comma-separated `keep=N`, `max-age=DAYS` and `max-bytes=N`. |

## Key derivation

The derived key is `nix-<system>-<first 32 hex characters of the SHA-256>` over the canonical JSON of the whole lock file (recursively sorted object keys). A formatting-only change keeps the key; changing an input revision or nar hash produces a new key. The default restore-key prefix falls back to the previous store archive for the same system.

## Save and restore behavior

Save exports the configured store paths with a deterministic `tar` archive plus `nix-store --dump-db`, then uploads the bundle through the repository cache. Restore unpacks the bundle, extracts the store archive into `/` and loads the Nix database with `nix-store --load-db`. The runner needs write access to `/nix` and the Nix tools on `PATH`.

After saving, `prune` is posted to the cache prune endpoint. Entries are bounded by the parsed policy; the default keeps the five newest lock states in the `nix-cache` scope.

## Example

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: actions/nix-cache@v1
    with:
      system: x86_64-linux
      prune: keep=3, max-age=7d
  - run: nix flake check
```
