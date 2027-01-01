# GitHub-style Release

Create or update a Grit release for an existing Git tag and upload workspace files as release assets. Inputs and outputs follow the naming of `softprops/action-gh-release`, with Grit-specific compatibility notes.

## Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `token` | string | empty | Accepted for compatibility; Grit uses the job token. |
| `tag_name` | string | triggering tag | Tag name for the release. |
| `name` | string | tag name | Release title. |
| `body` | string | empty | Markdown release notes. |
| `body_path` | string | empty | File containing release notes; used when `body` is empty. |
| `draft` | boolean | `false` | Create an unpublished draft. |
| `prerelease` | boolean | `false` | Mark the release as a pre-release. |
| `generate_release_notes` | boolean | `false` | Generate notes from commits when creating a release. |
| `files` | string | empty | Newline-separated files, directories or simple glob patterns to upload as release assets. |
| `overwrite_files` | boolean | `false` | Replace existing release assets with the same file name. |
| `fail_on_unmatched_files` | boolean | `false` | Fail when `files` is set but matches no files. |
| `append_body` | boolean | `false` | Append `body` or `body_path` contents to existing release notes when updating a release. |
| `make_latest` | string | empty | Accepted for compatibility; Grit tracks the latest published non-prerelease release automatically. |
| `preserve_order` | boolean | `false` | Preserve the order of `files` paths and matched files instead of sorting asset paths. |
| `target_commitish` | string | empty | Accepted for compatibility; Grit releases attach to the existing tag's commit. |

## Outputs

| Output | Description |
|---|---|
| `url` | HTML path of the release. |
| `id` | Release identifier. |
| `tag_name` | Tag name of the release. |
| `upload_url` | API prefix for uploading additional release assets. |
| `body` | Release notes stored on the release. |
| `assets` | Newline-separated asset names uploaded by this step. |

## Permissions

The action declares `release:write` and `contents:read`. The workflow job must grant `release:write` on the tag ref. Updating an existing release with `append_body: true` adds a blank line and the new notes to the existing body; otherwise a non-empty body replaces the notes.

## Example

```yaml
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
  release: write
jobs:
  publish:
    runs-on: nixos
    steps:
      - uses: actions/checkout@v4
      - run: nix build .#release && mkdir -p dist && cp result/bin/* dist/
      - uses: actions/gh-release@v1
        with:
          files: |
            dist/*
          append_body: true
          body: |
            Built by Grit CI.
```

See also `actions/release` for the GitHub-shaped hyphenated variant.
