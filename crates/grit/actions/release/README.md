# Release

Create or update a Grit release for an existing Git tag and optionally upload workspace files as release assets. This variant uses GitHub-shaped hyphenated input and output names.

## Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `tag` | string | triggering tag | Tag name for the release. |
| `name` | string | tag name | Release title. |
| `body` | string | empty | Markdown release notes. |
| `body-path` | string | empty | File containing release notes; used when `body` is empty. |
| `draft` | boolean | `false` | Create an unpublished draft. |
| `prerelease` | boolean | `false` | Mark the release as a pre-release. |
| `generate-release-notes` | boolean | `false` | Generate notes from commits when creating a release. |
| `files` | string | empty | Newline-separated files, directories or simple glob patterns to upload as release assets. |
| `overwrite-files` | boolean | `false` | Replace existing release assets with the same file name. |
| `fail-on-unmatched-files` | boolean | `false` | Fail when `files` is set but matches no files. |

## Outputs

| Output | Description |
|---|---|
| `id` | Release identifier. |
| `tag` | Tag name of the release. |
| `url` | HTML path of the release. |
| `upload-url` | API prefix for uploading additional release assets. |
| `body` | Release notes stored on the release. |
| `assets` | Newline-separated asset names uploaded by this step. |

## Permissions

The action declares `release:write` and `contents:read`. The workflow job must grant `release:write` on the tag ref. The tag must already exist in Git; Grit attaches the release to the tag's commit. If a release already exists for the tag, the action updates it.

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
      - uses: actions/release@v1
        with:
          files: dist/*
          body: |
            Built by Grit CI.
```

See also `actions/gh-release`, which follows the shorter underscore-friendly `softprops/action-gh-release` naming and adds `append-body` and asset-order options.
