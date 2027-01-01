# Upload Artifact

Package files from the workspace as a workflow artifact. Artifacts pass files between jobs in the same workflow run and are retained with the run; they are not reusable caches.

## Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `name` | string | `artifact` | Artifact name within the workflow run. |
| `path` | string | required | Newline-separated files, directories or simple glob patterns to upload. |
| `if-no-files-found` | string | `warn` | What to do when the path matches no files: `warn`, `error` or `ignore`. |
| `overwrite` | boolean | `false` | Replace an existing artifact with the same name in this run. |
| `retention-days` | number | none | Accepted for GitHub workflow compatibility; artifacts follow the workflow run lifetime. |
| `include-hidden-files` | boolean | `false` | Accepted for compatibility; hidden files are always packed. |
| `compression-level` | number | `6` | Accepted for compatibility; Grit archives are deterministic and uncompressed. |

## Outputs

| Output | Description |
|---|---|
| `artifact-id` | Server-assigned artifact identifier. |
| `artifact-url` | Runner API path for downloading the artifact. |
| `artifact-digest` | SHA-256 digest of the packed archive. |

## Permissions

The action requests `contents:read`; the runner's job token talks directly to the run-scoped artifact endpoints.

## Example

```yaml
steps:
  - run: mkdir -p dist && echo binary > dist/app
  - uses: actions/upload-artifact@v4
    with:
      name: app
      path: dist/*
```

A second upload with the same name in the same run is rejected unless `overwrite: true` is set. A missing path produces a warning, an error, or is ignored according to `if-no-files-found`.
