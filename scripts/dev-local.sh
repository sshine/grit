#!/usr/bin/env bash
# Run a local development stack: real Enroute container, local OIDC/JWKS
# helper, grit server, and a token store for the grit CLI. Stays in the
# foreground until Ctrl-C. Needs rootless podman, curl and git.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="${GRIT_DEV_DIR:-${TMPDIR:-/tmp}/grit-dev}"
GIT_PORT=18080
ENROUTE_API_PORT=15051
ENROUTE_INTERNAL_PORT=17400
GRIT_PORT=18081
OIDC_PORT=18082
ENROUTE_VERSION="${ENROUTE_VERSION:-0.4.2}"
CONTAINER="grit-dev-enroute"

GRIT="$ROOT/target/debug/grit"
OIDC="$ROOT/target/debug/examples/dev_oidc"

podman rm -f "$CONTAINER" >/dev/null 2>&1 || true
rm -rf "$DIR"
mkdir -p "$DIR/enroute-data"

enroute_pid=""
oidc_pid=""
grit_pid=""
cleanup() {
    trap - EXIT INT TERM
    podman rm -f "$CONTAINER" >/dev/null 2>&1 || true
    [ -n "$grit_pid" ] && kill "$grit_pid" 2>/dev/null || true
    [ -n "$oidc_pid" ] && kill "$oidc_pid" 2>/dev/null || true
    [ -n "$enroute_pid" ] && kill "$enroute_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for command in podman curl git; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "missing required command: $command" >&2
        exit 1
    fi
done

echo "==> building grit and the local OIDC helper"
cargo build --manifest-path "$ROOT/Cargo.toml" -p grit --bin grit --example dev_oidc

echo "==> preparing local keys, bootstrap policy and Enroute config"
"$OIDC" hook-keys --dir "$DIR" >/dev/null

cat >"$DIR/bootstrap.json" <<'JSON'
{
  "orgs": ["acme"],
  "bindings": [
    {"org": "acme", "subject": "user:alice", "action": "org:read"},
    {"org": "acme", "subject": "user:alice", "action": "org:manage"},
    {"org": "acme", "subject": "user:alice", "action": "repo:create"},
    {"org": "acme", "subject": "user:alice", "action": "repo:manage"},
    {"org": "acme", "subject": "user:alice", "action": "contents:read"},
    {"org": "acme", "subject": "user:alice", "action": "contents:write"},
    {"org": "acme", "subject": "user:alice", "action": "ref:force"},
    {"org": "acme", "subject": "user:alice", "action": "ref:delete"},
    {"org": "acme", "subject": "user:alice", "action": "release:read"},
    {"org": "acme", "subject": "user:alice", "action": "release:write"}
  ]
}
JSON

cat >"$DIR/enroute.toml" <<EOF
[bucket]
uri = "file:///data/bucket"

[node]
role = "both"
data_dir = "/data"
internal_listen = "127.0.0.1:${ENROUTE_INTERNAL_PORT}"

[listen]
git = "127.0.0.1:${GIT_PORT}"
api = "127.0.0.1:${ENROUTE_API_PORT}"

[hooks]
enabled = ["authorize", "visible_refs", "pre_receive", "post_receive"]
pre_receive_mode = "objects"
endpoint_url = "http://127.0.0.1:${GRIT_PORT}/api/enroute/hooks"
signing_key = "\${ENROUTE_HOOK_SIGNING_KEY}"

[git]
create_on_push = false
EOF

# Git consults GIT_ASKPASS/SSH_ASKPASS for HTTPS Basic-auth prompts too.
# Point them at a failing script so this helper never opens a desktop popup.
cat >"$DIR/askpass-none" <<'SH'
#!/bin/sh
exit 1
SH
chmod +x "$DIR/askpass-none"
export GIT_ASKPASS="$DIR/askpass-none"
export SSH_ASKPASS="$DIR/askpass-none"
export GIT_TERMINAL_PROMPT=0

echo "==> starting Enroute ($ENROUTE_VERSION) and the local OIDC helper"
podman run --rm --name "$CONTAINER" --network host \
    -v "$DIR/enroute.toml:/etc/enroute/enroute.toml:ro" \
    -v "$DIR/enroute-data:/data" \
    -e ENROUTE_HOOK_SIGNING_KEY="$(cat "$DIR/hook-private.pem")" \
    "ghcr.io/enroute-sh/enroute:$ENROUTE_VERSION" \
    --config file:///etc/enroute/enroute.toml >"$DIR/enroute.log" 2>&1 &
enroute_pid=$!

"$OIDC" serve >"$DIR/oidc.log" 2>&1 &
oidc_pid=$!

echo "==> starting grit"
GRIT_BIND="127.0.0.1:${GRIT_PORT}" \
GRIT_DATABASE="$DIR/grit.db" \
GRIT_PUBLIC_URL="http://127.0.0.1:${GRIT_PORT}" \
GRIT_HOOK_ENDPOINT_URL="http://127.0.0.1:${GRIT_PORT}/api/enroute/hooks" \
GRIT_HOOK_SIGNING_KEYS="$DIR/hook-public.pem" \
GRIT_OIDC_ISSUER="http://127.0.0.1:${OIDC_PORT}" \
GRIT_OIDC_AUDIENCE=grit \
GRIT_OIDC_JWKS_URL="http://127.0.0.1:${OIDC_PORT}/jwks" \
GRIT_ENROUTE_URL="http://127.0.0.1:${ENROUTE_API_PORT}" \
GRIT_BOOTSTRAP="$DIR/bootstrap.json" \
"$GRIT" serve >"$DIR/grit.log" 2>&1 &
grit_pid=$!

ready=0
for _ in $(seq 1 120); do
    if curl -fsS "http://127.0.0.1:${GRIT_PORT}/healthz" >/dev/null 2>&1 \
        && curl -fsS "http://127.0.0.1:${OIDC_PORT}/jwks" >/dev/null 2>&1 \
        && (echo >"/dev/tcp/127.0.0.1/${ENROUTE_API_PORT}") >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    echo "services did not become ready" >&2
    tail -30 "$DIR/enroute.log" >&2 || true
    tail -30 "$DIR/grit.log" >&2 || true
    exit 1
fi

"$OIDC" token-store --path "$DIR/tokens.json" \
    --scope "org:read org:manage repo:create repo:manage repo:read repo:write repo:maintain" >/dev/null

cat >"$DIR/git-credential" <<EOF
#!/bin/sh
exec env GRIT_TOKEN_STORE="$DIR/tokens.json" "$GRIT" git-credential "\$@"
EOF
chmod +x "$DIR/git-credential"

GRIT_TOKEN_STORE="$DIR/tokens.json" GRIT_SERVER="http://127.0.0.1:${GRIT_PORT}" \
    "$GRIT" repo create --org acme --name demo --visibility public >/dev/null

echo
echo "Local grit is running. Press Ctrl-C to stop it."
echo
echo "  API / HTML:  http://127.0.0.1:${GRIT_PORT}"
echo "  Git HTTPS:   http://127.0.0.1:${GIT_PORT}/acme/demo.git"
echo "  CLI env:"
echo "    export GRIT_SERVER=http://127.0.0.1:${GRIT_PORT}"
echo "    export GRIT_TOKEN_STORE=$DIR/tokens.json"
echo "  Logs:        $DIR/enroute.log $DIR/oidc.log $DIR/grit.log"
echo
echo "Try push and pull:"
echo "    git clone http://127.0.0.1:${GIT_PORT}/acme/demo.git $DIR/clone"
echo "    cd $DIR/clone"
echo "    git config --local credential.helper '!$DIR/git-credential'"
echo "    printf 'hello\\n' > hello.txt && git add hello.txt && git commit -m test"
echo "    git push"
echo "    git clone http://127.0.0.1:${GIT_PORT}/acme/demo.git $DIR/clone2"
echo
echo "CLI example:"
echo "    GRIT_SERVER=http://127.0.0.1:${GRIT_PORT} GRIT_TOKEN_STORE=$DIR/tokens.json $GRIT repo list --org acme"
echo

wait "$grit_pid"
