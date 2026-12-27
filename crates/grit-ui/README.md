# grit-ui

Standalone Leptos 0.8 client-side-rendered frontend for Grit's web
config-repository editor.

## Server integration

The server page at `/r/{org}/{repo}/settings/code` (optionally with
`?file=repos/<repo>.toml` or `?file=org.toml`) should contain:

```html
<link rel="stylesheet" href="/ui/editor.css">

<div id="grit-config-app" data-org="acme" data-repo="_config" data-initial-file="repos/widget.toml"></div>
<script type="module" src="/ui/app.js"></script>
```

Serve the committed files in `dist/` at `/ui/`:

- `dist/app.js`
- `dist/app_bg.wasm`
- `dist/editor.css`

The app mounts into `#grit-config-app`, reads `data-org` and `data-repo`, and
uses same-origin `fetch` requests with `credentials: same-origin`:

- `GET /api/v1/orgs/{org}/repos/{repo}/config`
- `PUT /api/v1/orgs/{org}/repos/{repo}/config` with
  `{ "base_commit": "<head>", "message": "Update grit configuration", "files": [...] }`

Only changed, editable files are included in the PUT body. Responses and errors
are expected to be JSON (`{ "error": "..." }` for non-2xx responses); 401, 403,
404, network, and parse errors are shown in the page.

The editor tracks dirty files against the loaded contents, shows a sticky bottom
bar with the unapplied-change count and Save button, renders read-only files and
repositories with clear notices, and registers a `beforeunload` warning while
there are unapplied changes.

## Rebuild

This crate is its own Cargo workspace (`[workspace]` in `Cargo.toml`) so it can
be built independently of the root Grit workspace. The dependency set is pinned
for offline builds; `wasm-bindgen-cli` must be the matching `0.2.130` release.

```sh
nix develop .
cd crates/grit-ui

cargo build --target wasm32-unknown-unknown --release --offline

/nix/store/pg31dsb8kzbbc5mhqg7k6nszsnvdz0k9-wasm-bindgen-cli-0.2.130/bin/wasm-bindgen \
  --target web --out-dir dist --out-name app \
  target/wasm32-unknown-unknown/release/grit_ui.wasm

cp src/styles.css dist/editor.css

cat >> dist/app.js <<'EOF'

// Auto-start the application when this module is loaded by the server page.
__wbg_init().catch((error) => {
    console.error("grit-ui: failed to initialize WebAssembly module", error);
});
EOF
```

The generated `dist/app.js` is an ES module whose default export still needs to
be initialized; the appended auto-start block lets the server page load it with
a plain `<script type="module" src="/ui/app.js"></script>` tag. The generated
`*.d.ts` files are not needed by the server.
