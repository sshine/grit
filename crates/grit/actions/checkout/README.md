# Checkout

Check out the triggering repository at the workflow commit. This is the built-in replacement for `actions/checkout`; it runs inside the job against the runner workspace and never fetches action code from a marketplace.

## Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `ref` | string | triggering ref | Git ref to check out. |
| `path` | string | `.` | Relative path under the workspace to place the repository. |
| `fetch-depth` | number | `1` | Number of commits to fetch; `0` fetches full history. |

## Outputs

| Output | Description |
|---|---|
| `ref` | Full ref that was checked out. |
| `commit` | Commit SHA that was checked out. |

## Permissions

The action requests `contents:read` on the triggering repository.

## Example

```yaml
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - run: git log --oneline -5
```
