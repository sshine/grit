# Grit Actions

The Grit Actions core defines the offline action model, resolution, pinning
and dry-run planning for **CI actions** (`uses: org/repo[/path]@version`).
Actions are vendored into the Grit instance rather than fetched from a public
marketplace at runtime, and their resolved content is identified by a SHA-256
digest. The core types and resolver live in `crates/grit/src/actions/`.

Terminology follows [docs/domain-model.md](domain-model.md): a **CI action** is
a reusable workflow step, not an authorization **action** such as
`contents:read`. An **action reference** is `org/repo[/path]@version`; an
**action manifest** declares the typed interface and implementation shape; the
**action pin file** records the exact version, Git tag and content digest; the
**action registry** stores content by digest. This document calls a CI action
represented in the core a **Grit Action**.

The G2 workflow runtime currently resolves embedded and repository-local
`action.yml`/`action.yaml` CI actions in `crates/grit/src/ci/actions.rs`; this
core uses its typed registry manifest encoding `action.toml` and the pin-file
resolver. Wiring the workflow runtime and its `action.yml` manifests onto this
resolver and pin file is follow-up integration. See
[docs/ci.md](ci.md#ci-actions) for the current runtime format.

## Action manifest (`action.toml`)

An action is stored in a repository root (`action.toml`) or in a sub-path
(`<path>/action.toml`). It declares typed inputs and outputs, its `runs` shape,
privilege opt-in and lifecycle metadata. Privileged mode defaults to `false`
and is opt-in per action.

```toml
name = "checkout"
description = "Check out a repository at a ref"
privileged = false
archived = false

[inputs.ref]
type = "string"
required = false
description = "Git ref to check out; defaults to the workflow ref"

[inputs.path]
type = "string"
default = "."
description = "Relative path to check out into"

[inputs.fetch-depth]
type = "number"
default = 1
description = "Number of commits to fetch; 0 fetches full history"

[outputs.commit]
type = "string"
description = "Checked out commit SHA"

[runs]
using = "builtin"
builtin = "checkout"
```

Input and output names use letters, digits, `_` or `-`. Input types are
`string`, `boolean` (alias `bool`) and `number` (aliases `integer`, `float`).
A literal default must match its declared type; `required = true` with no
default means every invocation must supply the input. Workflow expressions such
as `${{ inputs.name }}` are accepted for any type because they are only
evaluated at runtime; `"true"`/`"false"` and numeric strings are accepted as
literal boolean/number values.

A composite action uses `runs.using = "composite"` and lists nested steps:

```toml
name = "bundle"
description = "Run checkout and a local tool"

[inputs.name]
type = "string"
required = true

[runs]
using = "composite"

[[runs.steps]]
name = "Check out"
uses = "actions/checkout@v4"

[[runs.steps]]
name = "Run tool"
uses = "acme/tools/run@v1"
with = { name = "${{ inputs.name }}" }
```

Each composite step sets exactly one of `run` or `uses`. Nested composite
dependencies are expanded recursively by the resolver and recorded in the pin
file's transitive closure.

Lifecycle metadata is optional:

```toml
archived = true

[deprecated]
message = "Use acme/setup@v2"
replacement = "acme/setup@v2"
migration = "replace inputs.old with inputs.new"
```

Archived and deprecated actions still resolve and execute, but the resolver
reports warnings with migration hints. `deprecated` must set at least one of
`message`, `replacement` or `migration`.

## Action references and SemVer shorthand

References have the form `org/repo[/path]@version`, for example
`acme/widget/tools/build@v2` or `actions/checkout@v4`.

| Version form | Meaning |
|---|---|
| `@v4` | floats within major version 4 (selects the highest non-prerelease 4.x release) |
| `@v4.1` | floats within minor version 4.1 (selects the highest non-prerelease 4.1.x release) |
| `@v4.1.2` | exact version (a prerelease must be spelled exactly) |

The leading `v` is optional when parsing, but canonical references and tags use
`v`. Floating requirements never select prerelease versions.

### Built-in `actions/` compatibility

Built-in actions live in the canonical `actions/` namespace and ship in lockstep
with Grit: deploying Grit deploys its built-ins, and upgrading them means
deploying a new Grit version. The `actions` organisation name is reserved and
cannot be created, renamed or deleted on an instance.

The built-in catalog is exposed by `builtin_registry()` and is generated from
the same embedded manifests under `crates/grit/actions/` that the runtime uses.
Each built-in also ships a `README.md` beside its `action.yml`; the UI embeds
those Markdown files at build time and serves `/actions` as the catalog index
and `/actions/<name>` as a repository-like documentation page. No built-in
action is stored as a live instance repository or overridden by repository
state. The catalog includes:

- `actions/checkout` (`1.0.0`, `4.0.0`, `4.1.0`, `4.1.2`, `4.2.0`);
- `actions/cache` (`1.0.0`, `4.0.0`, `4.1.0`, `4.2.0`) and
  `actions/nix-cache` (`1.0.0`);
- `actions/upload-artifact` and `actions/download-artifact` (`1.0.0`,
  `4.0.0`);
- Grit-native `actions/rust-cache`, `actions/setup-nix`, `actions/release`,
  `actions/gh-release` and `actions/echo` (`1.0.0`). `actions/release` uses
  hyphenated GitHub-shaped inputs; `actions/gh-release` follows
  `softprops/action-gh-release` input and output naming with extra body and
  asset-order options.

Existing GitHub/Forgejo-style references such as `actions/checkout@v4` and
`actions/upload-artifact@v4` therefore keep resolving, while the specialized
Nix, Rust cache and release actions provide first-party equivalents for
Simon's common workflows.

Every `grit/<name>@v1` spelling is mapped through a compatibility alias to the
corresponding `actions/<name>` and resolves with an informational
`action::compatibility-alias` warning.

## Action pin file (`.grit/actions.pin`)

The pin file is TOML, versioned, and commits next to workflows at
`.grit/actions.pin`:

```toml
version = 1

[[pin]]
ref = "actions/checkout@v4"
action = "actions/checkout"
version = "4.1.2"
tag = "v4.1.2"
digest = "sha256:..."

[[pin]]
ref = "acme/bundle@v1"
action = "acme/bundle"
version = "1.0.0"
tag = "v1.0.0"
digest = "sha256:..."
dependencies = ["actions/checkout@v4"]
```

Each `[[pin]]` entry binds three values:

- the declared SemVer shorthand in `ref` and its exact resolved `version`;
- the immutable Git `tag` for that release;
- the content-addressed `digest` (`sha256:` followed by 64 lowercase hex
  characters) of the action manifest and files.

All three must agree with the action registry. `validate` and the resolver
detect a version whose tag moved, a tag that now points at a different version,
a digest mismatch, a missing content hash, and a declared shorthand that does
not accept the pinned version (retagging is caught before execution).

Composite actions list their immediate dependency references in `dependencies`;
every referenced dependency must itself have a `[[pin]]` entry so the complete
transitive closure is recorded. The validator checks that `dependencies` matches
the composite manifest, that every immediate dependency has a closure entry,
and that composite dependencies are acyclic. Duplicate pin entries, missing
entries when a pin file is present, and unsupported format versions are hard
failures.

## Registry and resolver

`ActionRegistry` is the content-addressed registry interface intended for both
the built-in catalog and server/runtime integration:

- `releases(action)` returns immutable releases (`version`, Git `tag`, `digest`);
- `content(digest)` returns the manifest and file payload addressed by a digest;
- `alias(action)` optionally maps renamed repositories and compatibility names;
- `is_blocked(digest)` revokes content hashes at the registry level.

`InMemoryRegistry` implements the interface, stores each content payload once
keyed by digest (shared across releases and workflows), rejects duplicate
version/tag bindings, and supports adding rename/compatibility aliases and hash
blocklist entries. `builtin_registry()` loads the built-in catalog.

`Resolver` performs deterministic resolution using the same path for CLI plans
and runtime integration:

1. Follow rename/compatibility aliases (`Rename` emits a high-severity
   warning; `Compatibility` emits an informational warning).
2. With a pin file, require the requested reference's pin entry, validate the
   version/tag/digest triple binding and the content hash, and enforce the
   composite `dependencies` metadata. Without a pin file, resolve the highest
   compatible registry release and emit an `resolve::unpinned` advisory warning.
3. Hard-fail on any blocked content digest (instance policy or registry
   revocation), including renamed forks and fast-forward targets.
4. Compare the pinned version with the highest compatible release for a
   floating reference. Strict mode keeps the pin and warns; actions or
   namespaces matched by `ResolvePolicy.fast_forward` select the latest
   compatible release and report the new tag and hash as a fast-forward.
5. Emit archived/deprecated warnings with migration hints.
6. Recursively resolve composite dependencies in manifest step order, detecting
   dependency cycles and validating nested closure entries.

Diagnostics are sorted deterministically: errors first, then warnings by
descending severity, code, reference and message.

| Severity | Typical diagnostics |
|---|---|
| `error` (hard failure) | pin mismatch/drift, missing pin/closure, invalid ref/manifest, blocklisted hash, dependency cycle |
| `high` | `action::renamed` |
| `medium` | `action::archived`, `action::deprecated`, `action::stale-direct`, `resolve::unpinned` |
| `low` | `action::stale-transitive`, `action::fast-forward` |
| `info` | `action::compatibility-alias` |

Direct staleness is deliberately louder than transitive staleness so closure
noise does not drown out warnings about actions the workflow calls directly.

`ResolvePolicy` currently has `blocked_digests` and `fast_forward` (action ids
or namespace prefixes such as `actions/` or `actions/checkout`). Grit's action
allow-list and fast-forward settings will project onto this policy; the CLI
currently uses the secure default (strict pins, no fast-forward).

## CLI

```
grit actions validate [--pin .grit/actions.pin] [--format human|json]
grit actions plan [WORKFLOW] [--job JOB] [--pin FILE] [--format human|json]
```

`grit actions validate` validates the pin file's schema, triple bindings,
blocklist and closure without contacting a server. It exits zero when every
pin is valid (advisory warnings are printed but do not fail) and nonzero on any
hard failure. `--format json` prints the structured report.

`grit actions plan` parses a raw workflow YAML file (or the sole file in
`.grit/workflows/` when no path is given), optionally restricted with `--job`.
It resolves every `uses:` through the action pin file when one is present (or
`.grit/actions.pin` next to the working directory; pass `--pin` explicitly to
choose another path), recursively expands composite actions, validates typed
inputs at every level, and prints an execution graph tree with the declared
version shorthand, exact resolved version and tag, content digest, privilege
flag, declared outputs, per-policy status checks (`pin`, `version`,
`blocklist`, `lifecycle`, `staleness`, `rename`, `privileged`), and warnings
sorted by severity. It exits nonzero on hard failures such as a pin mismatch,
missing closure, unresolved action, missing required input or input type
mismatch, and exits zero when only advisory warnings remain.

Example plan output:

```
Job: check
  Step 1: uses actions/checkout@v4
    action: actions/checkout (requested actions/checkout@v4)
    declared: v4 (major float)
    resolved: 4.1.2 (tag v4.1.2)
    digest: sha256:...
    privileged: false
    pinned: yes
    outputs: commit: string
    policy:
      pin: pass — pinned 4.1.2 tag `v4.1.2` digest `sha256:...`
      ...
Diagnostics:
  warning(medium)[action::stale-direct] actions/checkout@v4: ...
Result: ok (0 error(s), 1 warning(s))
```

## Integration notes

The G2 workflow/runtime execution path resolves embedded/repository
`action.yml` CI actions in `ci::actions`; the core `builtin_registry()` now
converts those same embedded manifests into `action.toml`-style payloads so
planning and runtime stay aligned for built-ins. Integration should still move
runtime resolution onto `Resolver` with the active `ResolvePolicy` and
`PinFile` so plan output and real runs share pin, blocklist and closure checks.
Settings (G3) should populate `ResolvePolicy` from the organisation/repository
action policy settings. The server-side registry implementation is expected to
use the same `ActionRegistry` trait and content-addressed payloads, and custom
`action.yml` and `action.toml` manifest encodings should be unified.

Per-action filesystem/network namespace sandboxing, per-action observability,
custom action SDK/registry exposure and matrix builds are deferred; see
[docs/wishlist.md](wishlist.md).
