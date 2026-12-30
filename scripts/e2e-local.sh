#!/usr/bin/env bash
# Local end-to-end check: real Enroute container, local OIDC/JWKS helper, grit
# server, Git push/clone over HTTP, and the grit CLI. Needs rootless podman, curl and git.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="${GRIT_E2E_DIR:-${TMPDIR:-/tmp}/grit-e2e}"
GIT_PORT=18080
ENROUTE_API_PORT=15051
ENROUTE_INTERNAL_PORT=17400
GRIT_PORT=18081
OIDC_PORT=18082
ENROUTE_VERSION="${ENROUTE_VERSION:-0.4.2}"
CONTAINER="grit-e2e-enroute"

GRIT="$ROOT/target/debug/grit"
OIDC="$ROOT/target/debug/examples/dev_oidc"

podman rm -f "$CONTAINER" >/dev/null 2>&1 || true
rm -rf "$DIR"
mkdir -p "$DIR/enroute-data" "$DIR/work" "$DIR/clone"

# Git also consults GIT_ASKPASS/SSH_ASKPASS for HTTPS Basic-auth prompts.
# Negative auth checks must fail immediately, not open a desktop askpass window.
cat >"$DIR/askpass-none" <<'SH'
#!/bin/sh
exit 1
SH
chmod +x "$DIR/askpass-none"
export GIT_ASKPASS="$DIR/askpass-none"
export SSH_ASKPASS="$DIR/askpass-none"
export GIT_TERMINAL_PROMPT=0

expect_grit_output() {
    local pattern="$1"
    shift
    local output
    output="$(GRIT_TOKEN_STORE="$DIR/tokens.json" \
        GRIT_SERVER="http://127.0.0.1:${GRIT_PORT}" \
        "$GRIT" "$@")"
    grep -qF -- "$pattern" <<<"$output"
}

enroute_pid=""
oidc_pid=""
grit_pid=""
cleanup() {
    podman rm -f "$CONTAINER" >/dev/null 2>&1 || true
    [ -n "$grit_pid" ] && kill "$grit_pid" 2>/dev/null || true
    [ -n "$oidc_pid" ] && kill "$oidc_pid" 2>/dev/null || true
    [ -n "$enroute_pid" ] && kill "$enroute_pid" 2>/dev/null || true
}
trap cleanup EXIT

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

TOKEN="$("$OIDC" token)"

echo "==> creating a public repository through the API"
curl -fsS -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -X POST "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos" \
    -d '{"name":"widget","visibility":"public"}' >/dev/null

echo "==> pushing a commit over Git HTTPS"
cd "$DIR/work"
git init -q -b main
git config user.name "Alice"
git config user.email "alice@example.com"
printf 'hello grit\n' >README.md
git add README.md
git commit -qm "initial commit"
git push "http://oauth2:${TOKEN}@127.0.0.1:${GIT_PORT}/acme/widget.git" main >/dev/null

echo "==> checking the read API, raw blob and HTML"
curl -fsS "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/widget/refs" | grep 'refs/heads/main' >/dev/null
curl -fsS "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/widget/tree?ref=main" | grep 'README.md' >/dev/null
[ "$(curl -fsS "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/widget/blob?ref=main&path=README.md")" = "hello grit" ]
curl -fsS "http://127.0.0.1:${GRIT_PORT}/r/acme/widget" | grep 'README.md' >/dev/null

echo "==> cloning the public repository anonymously"
git clone -q "http://127.0.0.1:${GIT_PORT}/acme/widget.git" "$DIR/clone"
grep -q "hello grit" "$DIR/clone/README.md"

echo "==> checking token scope and ref-policy enforcement"
READ_ONLY="$("$OIDC" token --scope repo:read)"
printf 'second\n' >>README.md
git add README.md
git commit -qm "second"
if git push "http://oauth2:${READ_ONLY}@127.0.0.1:${GIT_PORT}/acme/widget.git" main >/dev/null 2>&1; then
    echo "read-only token was allowed to push" >&2
    exit 1
fi
curl -fsS -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -X PUT "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/widget/visibility" \
    -d '{"preset":"private"}' >/dev/null
if git clone -q "http://127.0.0.1:${GIT_PORT}/acme/widget.git" "$DIR/private-clone" >/dev/null 2>&1; then
    echo "anonymous clone of a private repository succeeded" >&2
    exit 1
fi
status="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/widget")"
[ "$status" = "401" ] || { echo "expected 401 for private anonymous read, got $status" >&2; exit 1; }
git push "http://oauth2:${TOKEN}@127.0.0.1:${GIT_PORT}/acme/widget.git" main >/dev/null

echo "==> checking the CLI as an API client and Git credential helper"
"$OIDC" token-store --path "$DIR/tokens.json" \
    --scope "org:read org:manage repo:create repo:manage repo:read repo:write repo:maintain" >/dev/null
expect_grit_output '"subject": "alice"' whoami
expect_grit_output '"name": "widget"' repo list --org acme
expect_grit_output 'second' blob --org acme --repo widget --path README.md
printf 'protocol=http\nhost=127.0.0.1:%s\n\n' "$GIT_PORT" \
    | GRIT_TOKEN_STORE="$DIR/tokens.json" "$GRIT" git-credential get | grep '^username=oauth2$' >/dev/null
printf 'protocol=http\nhost=127.0.0.1:%s\n\n' "$GIT_PORT" \
    | GRIT_TOKEN_STORE="$DIR/no-session.json" "$GRIT" git-credential get 2>/dev/null | grep '^quit=1$' >/dev/null

echo "==> checking hidden _config repository visibility through the CLI"
if expect_grit_output '"name": "_config"' repo list --org acme; then
    echo "hidden _config repo appeared in default listing" >&2
    exit 1
fi
expect_grit_output '"name": "_config"' repo list --org acme --show-hidden

echo "==> rejecting unauthenticated and read-only access to creation pages"
new_anonymous="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${GRIT_PORT}/new")"
[ "$new_anonymous" = "401" ] || { echo "expected 401 for anonymous /new, got $new_anonymous" >&2; exit 1; }
org_anonymous="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${GRIT_PORT}/new/org")"
[ "$org_anonymous" = "401" ] || { echo "expected 401 for anonymous /new/org, got $org_anonymous" >&2; exit 1; }
new_reader="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $READ_ONLY" "http://127.0.0.1:${GRIT_PORT}/new")"
[ "$new_reader" = "403" ] || { echo "expected 403 for read-only /new, got $new_reader" >&2; exit 1; }
org_reader="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $READ_ONLY" "http://127.0.0.1:${GRIT_PORT}/new/org")"
[ "$org_reader" = "403" ] || { echo "expected 403 for read-only /new/org, got $org_reader" >&2; exit 1; }

echo "==> creating a repository through the /new HTML form"
curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/new?org=acme" | grep 'Create a new repository' >/dev/null
form_repo_meta="$(curl -sS -o "$DIR/form-repo-response.html" -w '%{http_code} %{redirect_url}' \
    -H "Authorization: Bearer $TOKEN" \
    -X POST "http://127.0.0.1:${GRIT_PORT}/new" \
    --data-urlencode org=acme \
    --data-urlencode name=formrepo \
    --data-urlencode 'description=Created through the form' \
    --data-urlencode visibility=public \
    --data-urlencode default_branch=trunk)"
[ "$form_repo_meta" = "302 http://127.0.0.1:${GRIT_PORT}/r/acme/formrepo" ] || {
    echo "unexpected /new form response: $form_repo_meta" >&2
    exit 1
}
form_repo_json="$(curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/formrepo")"
echo "$form_repo_json" | grep '"description"[[:space:]]*:[[:space:]]*"Created through the form"' >/dev/null
echo "$form_repo_json" | grep '"visibility"[[:space:]]*:[[:space:]]*"public"' >/dev/null
echo "$form_repo_json" | grep '"default_branch"[[:space:]]*:[[:space:]]*"refs/heads/trunk"' >/dev/null
mkdir -p "$DIR/formrepo-work"
cd "$DIR/formrepo-work"
git init -q -b trunk
git config user.name "Alice"
git config user.email "alice@example.com"
printf 'created through the form\n' >README.md
git add README.md
git commit -qm "initial commit in form-created repository"
git push -q "http://oauth2:${TOKEN}@127.0.0.1:${GIT_PORT}/acme/formrepo.git" trunk
curl -fsS "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/formrepo/tree?ref=refs/heads/trunk" \
    | grep 'README.md' >/dev/null

echo "==> creating an organisation through the /new/org HTML form"
curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/new/org" | grep 'Create a new organization' >/dev/null
org_meta="$(curl -sS -o "$DIR/new-org-response.html" -w '%{http_code} %{redirect_url}' \
    -H "Authorization: Bearer $TOKEN" \
    -X POST "http://127.0.0.1:${GRIT_PORT}/new/org" \
    --data-urlencode name=beta \
    --data-urlencode 'description=Beta organisation' \
    --data-urlencode visibility=internal \
    --data-urlencode default_branch=develop)"
[ "$org_meta" = "302 http://127.0.0.1:${GRIT_PORT}/r/beta/_config/settings" ] || {
    echo "unexpected /new/org form response: $org_meta" >&2
    exit 1
}
orgs_json="$(curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs?show_hidden=true")"
echo "$orgs_json" | grep '"name"[[:space:]]*:[[:space:]]*"beta"' >/dev/null
root_config_json="$(curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/_root/repos/_config/config")"
echo "$root_config_json" | grep '"path"[[:space:]]*:[[:space:]]*"orgs.toml"' >/dev/null
echo "$root_config_json" | grep 'beta' >/dev/null
beta_config_json="$(curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/beta/repos/_config/config")"
echo "$beta_config_json" | grep 'Beta organisation' >/dev/null
echo "$beta_config_json" | grep 'user:alice' >/dev/null
echo "$beta_config_json" | grep 'org:manage' >/dev/null
echo "$beta_config_json" | grep 'repo:create' >/dev/null
echo "$beta_config_json" | grep 'refs/heads/develop' >/dev/null
GRIT_TOKEN_STORE="$DIR/tokens.json" GRIT_SERVER="http://127.0.0.1:${GRIT_PORT}" \
    "$GRIT" repo create --org beta --name first --visibility internal >/dev/null
expect_grit_output '"name": "first"' repo list --org beta

echo "==> pushing a config repository change and verifying it applies"
rm -rf "$DIR/config-clone"
git clone -q "http://oauth2:${TOKEN}@127.0.0.1:${GIT_PORT}/acme/_config.git" "$DIR/config-clone"
[ -f "$DIR/config-clone/repos/widget.toml" ]
sed -i 's/visibility = "private"/visibility = "public"/' "$DIR/config-clone/repos/widget.toml"
cd "$DIR/config-clone"
git config user.name "Alice"
git config user.email "alice@example.com"
git add repos/widget.toml
git commit -qm "Make widget public via config push"
git push -q "http://oauth2:${TOKEN}@127.0.0.1:${GIT_PORT}/acme/_config.git" main
expect_grit_output '"visibility": "public"' repo show --org acme --name widget

echo "==> applying signed Helm defaults"
cat >"$DIR/defaults.toml" <<'TOML'
[gitops]
allow_mutations = true

[display]
hide_underscore_repos = false
TOML
"$GRIT" config apply-defaults --server "http://127.0.0.1:${GRIT_PORT}" \
    --key "$DIR/hook-private.pem" --file "$DIR/defaults.toml"
expect_grit_output '"name": "_config"' repo list --org acme

echo "==> checking rules API, validation diagnostics, HTML and CLI"
rules_json="$(curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/widget/rules")"
echo "$rules_json" | grep '"rules"' >/dev/null
rules_base="$(printf '%s' "$rules_json" | sed -n 's/.*"base_commit":"\([^"]*\)".*/\1/p')"
[ -n "$rules_base" ] || { echo "rules response missing base_commit" >&2; exit 1; }
invalid_rules_status="$(curl -sS -o "$DIR/rules-invalid.json" -w '%{http_code}' \
    -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -X PUT "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/widget/rules" \
    -d "{\"base_commit\":\"${rules_base}\",\"rules\":[{\"name\":\"broken\",\"enforcement\":\"active\",\"default_branch\":true}]}")"
[ "$invalid_rules_status" = "400" ] || {
    echo "expected 400 for invalid rules update, got $invalid_rules_status" >&2
    exit 1
}
grep -q 'config::missing-rule-restriction' "$DIR/rules-invalid.json"
grep -q 'rules/widget.toml' "$DIR/rules-invalid.json"
valid_rules_json="$(curl -fsS -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -X PUT "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/widget/rules" \
    -d "{\"base_commit\":\"${rules_base}\",\"message\":\"e2e rules update\",\"rules\":[{\"name\":\"protect-main\",\"enforcement\":\"active\",\"default_branch\":true,\"block_force_push\":true,\"restrict_deletions\":true}]}")"
echo "$valid_rules_json" | grep '"name":"protect-main"' >/dev/null
curl -fsS "http://127.0.0.1:${GRIT_PORT}/r/acme/widget" | grep 'href="/r/acme/widget/settings"' >/dev/null
curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/r/acme/widget/settings" \
    | grep 'href="/r/acme/widget/settings/rules"' >/dev/null
curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/r/acme/widget/settings" \
    | grep 'name="repo.description"' >/dev/null
curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/r/acme/widget/settings/code" \
    | grep 'data-initial-file="repos/widget.toml"' >/dev/null
curl -fsS "http://127.0.0.1:${GRIT_PORT}/r/acme/widget/settings/rules" | grep 'protect-main' >/dev/null
curl -fsS "http://127.0.0.1:${GRIT_PORT}/r/acme/widget/settings/rules" | grep 'rules/widget.toml' >/dev/null
curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/settings" | grep 'Click in menus' >/dev/null
curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/r/_root/_config/settings" \
    | grep 'name="display.repo_sidebar__order"' >/dev/null
curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/r/_root/_config/settings" \
    | grep 'name="display.repo_tabs__order"' >/dev/null
curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/new?org=acme" | grep 'name="template_repo"' >/dev/null
expect_grit_output '"name": "protect-main"' rules list --org acme --repo widget
cat >"$DIR/cli-rules.toml" <<'TOML'
[[rule]]
name = "cli-rule"
enforcement = "active"
default_branch = true
restrict_updates = true
TOML
expect_grit_output '"name": "cli-rule"' \
    rules set --org acme --repo widget --file "$DIR/cli-rules.toml" \
    --message "e2e CLI rules update"
expect_grit_output '"rules": []' rules set --org acme --repo widget --clear

echo "==> creating repository templates with copy and sync configuration and content"
curl -fsS -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -X POST "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos" \
    -d '{"name":"template","description":"Service template","visibility":"internal"}' >/dev/null
mkdir -p "$DIR/template-work"
cd "$DIR/template-work"
git init -q -b main
git config user.name "Alice"
git config user.email "alice@example.com"
printf 'template content\n' >README.md
git add README.md
git commit -qm "initial template content"
git push -q "http://oauth2:${TOKEN}@127.0.0.1:${GIT_PORT}/acme/template.git" main
rm -rf "$DIR/template-config"
git clone -q "http://oauth2:${TOKEN}@127.0.0.1:${GIT_PORT}/acme/_config.git" "$DIR/template-config"
sed -i '/^\[repo\]/a immutable_releases = true' "$DIR/template-config/repos/template.toml"
cd "$DIR/template-config"
git config user.name "Alice"
git config user.email "alice@example.com"
git add repos/template.toml
git commit -qm "Make template releases immutable"
git push -q "http://oauth2:${TOKEN}@127.0.0.1:${GIT_PORT}/acme/_config.git" main
template_rules_json="$(curl -fsS -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/template/rules")"
template_rules_base="$(printf '%s' "$template_rules_json" \
    | sed -n 's/.*"base_commit":"\([^"]*\)".*/\1/p')"
[ -n "$template_rules_base" ] || { echo "template rules missing base_commit" >&2; exit 1; }
curl -fsS -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -X PUT "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/template/rules" \
    -d "{\"base_commit\":\"${template_rules_base}\",\"message\":\"Add template rule\",\"rules\":[{\"name\":\"protect-main\",\"enforcement\":\"active\",\"default_branch\":true,\"block_force_push\":true,\"restrict_deletions\":true}]}" \
    | grep '"name":"protect-main"' >/dev/null
curl -fsS -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -X POST "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos" \
    -d '{"name":"from-template-copy","template":{"repo":"template","config":"copy","content":true}}' \
    >"$DIR/from-template-copy.json"
grep -qE '"immutable_releases"[[:space:]]*:[[:space:]]*true' "$DIR/from-template-copy.json"
grep -q '"name":"protect-main"' "$DIR/from-template-copy.json"
[ "$(curl -fsS -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/from-template-copy/blob?ref=main&path=README.md")" = "template content" ]
curl -fsS -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    -X POST "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos" \
    -d '{"name":"from-template-sync","template":{"repo":"template","config":"sync","content":true}}' \
    >"$DIR/from-template-sync.json"
grep -qE '"immutable_releases"[[:space:]]*:[[:space:]]*true' "$DIR/from-template-sync.json"
grep -q '"name":"protect-main"' "$DIR/from-template-sync.json"
[ "$(curl -fsS -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:${GRIT_PORT}/api/v1/orgs/acme/repos/from-template-sync/blob?ref=main&path=README.md")" = "template content" ]
rm -rf "$DIR/feature-config"
git clone -q "http://oauth2:${TOKEN}@127.0.0.1:${GIT_PORT}/acme/_config.git" "$DIR/feature-config"
grep -q 'immutable_releases = true' "$DIR/feature-config/repos/from-template-copy.toml"
if grep -q 'config_from' "$DIR/feature-config/repos/from-template-copy.toml"; then
    echo "copied template config unexpectedly uses config_from" >&2
    exit 1
fi
[ -f "$DIR/feature-config/rules/from-template-copy.toml" ]
grep -q 'config_from = "template"' "$DIR/feature-config/repos/from-template-sync.toml"
grep -q 'storage_key = ' "$DIR/feature-config/repos/from-template-sync.toml"
if grep -qE '^(description|visibility|immutable_releases|\[\[binding\]\])' "$DIR/feature-config/repos/from-template-sync.toml"; then
    echo "synced template config unexpectedly overrides inherited fields" >&2
    exit 1
fi
if [ -f "$DIR/feature-config/rules/from-template-sync.toml" ]; then
    echo "synced template unexpectedly has its own rules file" >&2
    exit 1
fi

echo "==> validating local configuration copies with grit config validate"
valid_validate_output="$("$GRIT" config validate "$DIR/feature-config")"
grep -q 'Configuration is valid (org)' <<<"$valid_validate_output"
rm -rf "$DIR/validate-invalid"
cp -R "$DIR/feature-config" "$DIR/validate-invalid"
cat >"$DIR/validate-invalid/rules/from-template-sync.toml" <<'TOML'
[[rule]]
name = "invalid-on-sync"
enforcement = "active"
default_branch = true
TOML
sed -i 's/immutable_releases = true/immutable_releases = "yes"/' \
    "$DIR/validate-invalid/repos/from-template-copy.toml"
if "$GRIT" config validate "$DIR/validate-invalid" >"$DIR/validate.out" 2>"$DIR/validate.err"; then
    echo "invalid local configuration unexpectedly validated" >&2
    exit 1
fi
grep -q 'Configuration validation failed (org)' "$DIR/validate.err"
grep -q 'error\[config::config-from-rules\]' "$DIR/validate.err"
grep -q 'error\[config::missing-rule-restriction\]' "$DIR/validate.err"
grep -q 'error\[config::wrong-type\]' "$DIR/validate.err"
grep -q 'rules/from-template-sync.toml' "$DIR/validate.err"

echo "local end-to-end check passed"
