# Cache

Restore and save files in Grit's repository-scoped cache using an exact key, optional restore-key prefixes and a logical scope. Archives are deterministic, bounded by the cache retention policy, and saved at the end of a successful job.

## Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `key` | string | required | Exact cache key to restore and save. |
| `path` | string | required | Newline-separated files or directories to archive. Relative paths resolve inside the workspace. |
| `restore-keys` | string | empty | Newline-separated key prefixes tried in order when the exact key misses. |
| `scope` | string | `default` | Logical cache scope namespace. |
| `fail-on-cache-miss` | boolean | `false` | Fail the step when neither the exact key nor any restore-key prefix matches. |

## Outputs

| Output | Description |
|---|---|
| `cache-hit` | `true` only when the exact primary key was restored; `false` on a miss or a restore-key match. |

## Permissions

Cache HTTP calls authenticate with the job token and are scoped to the job's repository.

## Example

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: actions/cache@v4
    id: cache
    with:
      key: Linux-rust-${{ github.sha }}
      path: |
        target
      restore-keys: |
        Linux-rust-
  - run: cargo test
```

## Notes

Restoring tries the exact key first, then each `restore-keys` prefix in order. A prefix hit restores the newest matching entry but reports `cache-hit=false`. A save for the same scope and key replaces the previous entry; saves happen only after a successful job and failures to pack or upload are logged without failing the job.
