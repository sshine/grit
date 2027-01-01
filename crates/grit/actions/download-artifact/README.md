# Download Artifact

Download workflow artifacts from the same workflow run and unpack them into the workspace. Jobs in the same run can consume artifacts produced by earlier jobs.

## Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `name` | string | none | Exact artifact name to download. Omit to download all matching artifacts. |
| `pattern` | string | none | Glob pattern matched against artifact names when `name` is omitted. |
| `path` | string | `.` | Destination directory relative to the workspace. |
| `merge-multiple` | boolean | `false` | Extract multiple artifacts directly into the destination instead of per-artifact subdirectories. |

## Outputs

| Output | Description |
|---|---|
| `download-path` | Destination directory that received the artifacts. |

## Behavior

When downloading several artifacts without `merge-multiple`, each artifact is unpacked into `path/<artifact-name>`. With `merge-multiple: true`, or when selecting a single artifact, the files are unpacked directly into `path`. Downloading an unknown artifact or pattern match fails the step.

## Permissions

The action requests `contents:read`; artifact downloads are limited to the job's workflow run.

## Example

```yaml
jobs:
  build:
    runs-on: nixos
    steps:
      - run: mkdir -p dist && echo binary > dist/app
      - uses: actions/upload-artifact@v4
        with:
          name: app
          path: dist/app
  package:
    runs-on: nixos
    needs: build
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: app
          path: dist
      - run: ls -l dist
```
