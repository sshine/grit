# Whittle

Whittle is a stand-alone capability token issuance and attenuation service
(library + binary). A resource service registers a capability schema
dynamically, issues root capability tokens for subjects (the service mediates
authorization), and token holders can exchange a token for a strictly narrower
child token for delegation. Tokens are Ed25519-signed JWTs with persisted
lineage and cascading revocation.

Whittle has no dependency on the `grit` crate and contains no Grit-specific
logic. Grit is just one possible service namespace using it.

## Capability model

### Grammar

Canonical string form:

```text
<namespace>:<resource_type>:<resource_path>:<action>[?<query>]
```

- The first three fields contain no `:`. `action` may contain `:` (for example
  `contents:read`), so parsing splits off the first three colons and then
  splits the remainder at the first `?`.
- Query constraints are `key=percent-encoded-value` joined by `&`, sorted by
  key in canonical form.
- `%`, `?`, `&`, `=`, whitespace and control characters are percent-encoded
  (`&` and `=` are encoded in constraint values; `?` is encoded everywhere so
  it cannot be confused with the query delimiter). `/`, `*`, `@`, `-`, `_` and
  `.` may stay literal so examples stay readable.

A parsed capability is:

```text
Capability {
  namespace,
  resource_type,
  resource,
  action,
  constraints: BTreeMap<String, String>,
}
```

Examples:

```text
grit:repo:acme/widget:contents:read?ref=refs/heads/main
grit:org:acme:contents:read
grit:repo:acme/*:contents:read?ref=refs/heads/*
delegation:token:*:delegate
```

`delegation:token:*:delegate` is the built-in delegation capability. A token
may call the token-exchange endpoint only if it carries that capability; a
child token may drop it to become terminal (unable to delegate further). The
`delegation` namespace is reserved for this exact capability, and the capability
name does not mention the service ("whittle") that implements it.

### Service schemas

A service registers its schema with `PUT /api/v1/services/{name}/schema`:

```json
{
  "namespace": "grit",
  "resource_types": [
    { "name": "org" },
    { "name": "repo", "parent": "org" }
  ],
  "actions": ["contents:read", "contents:write", "ref:force"],
  "constraints": [
    { "name": "ref", "kind": "glob" },
    { "name": "ticket", "kind": "string" }
  ]
}
```

A service may issue capabilities only in its own namespace, plus the exact
built-in delegation capability. Issuance validates the resource type, action,
resource path (non-empty) and constraint names against the registered schema.
If no schema is registered, only the built-in delegation capability may be
issued.

### Attenuation (subset) semantics

A child capability is allowed only if it is contained in some parent capability.
The check is conservative and sound: if containment cannot be proven, the
request is rejected with a descriptive error.

- **Namespace** must be identical.
- **Action** must be identical; there is no implicit ordering between actions.
- **Resource**
  - If the resource types are equal, the child resource glob must be contained
    in the parent resource glob.
  - If the child resource type is a descendant of the parent resource type in
    the registered hierarchy, the child resource must be contained in the
    parent resource pattern with `/<suffix>` prefix semantics. For example,
    parent `grit:org:acme:contents:read` contains
    `grit:repo:acme/widget:contents:read`, but not
    `grit:repo:acme-other/widget:contents:read`.
- **Constraints**
  - Every constraint on the parent must be present on the child. A child may
    never drop a parent constraint.
  - A `glob` constraint uses glob containment; a `string` constraint requires
    exact equality.
  - A child may add constraints (only schema-known names), and an
    unconstrained parent accepts any child constraints.
- **Glob language**: `*` matches any run of characters including `/`, `?`
  matches exactly one character. Containment is decided exactly by exploring
  the product of determinized NFA state sets over the literal alphabet plus one
  "other character" representative. Unit tests cover `refs/heads/*` containing
  `refs/heads/main`, rejecting `refs/tags/*`, and `v?` containment.

The built-in delegation capability is valid only in its exact form; no other
capability in the `delegation` namespace is accepted. The optional overview UI
uses a browser session, not a capability token, and does not widen this rule.

## Tokens

Tokens are compact JWTs signed with EdDSA (Ed25519). The JWT header carries
`alg: EdDSA`, `typ: JWT` and a stable `kid` (an RFC 7638 JWK thumbprint).

Claims:

| Claim | Meaning |
|---|---|
| `iss` | Configured issuer URL (`WHITTLE_ISSUER`) |
| `sub` | Original subject |
| `aud` | Array of strings; a single string is accepted on input and serialized as an array; required on root issuance |
| `iat`, `exp` | Unix timestamps in seconds |
| `jti` | UUID v4 token id; primary key in the lineage table |
| `scope` | Space-separated canonical capability strings |
| `capabilities` | JSON array of canonical capability **strings** (chosen over structured objects so the wire form matches `scope` and is unambiguous) |
| `parent_jti` | Parent token id, omitted for roots |
| `root_jti` | Root token id (equals `jti` for roots) |
| `depth` | `0` for roots, `parent.depth + 1` for children |
| `issued_by` | Issuing service name (for exchanges: authenticated client service if present, otherwise inherited from the parent) |
| `trace_id` | Optional trace id accepted at root issuance and inherited by children |
| `act` | Optional actor object `{ "sub": ..., "jti": ... }` |

Expiry and depth rules:

- Requested TTL defaults to 900 seconds. It is clamped to
  `WHITTLE_MAX_TTL_SECONDS` (default 86400) and, for children, clamped to the
  parent token's `exp` so a child can never outlive its parent.
- Depth is capped by `WHITTLE_MAX_DEPTH` (default 16).
- A child audience must be a subset of its parent audience. If the exchange
  request omits audience, the parent audience is inherited; attempting to add
  an audience is rejected.
- A child preserves `sub`, `root_jti`, `trace_id`, and sets `parent_jti` to the
  parent `jti`.

### Key management

- The signing key is a PKCS#8 PEM Ed25519 private key at `--key-file`
  (`WHITTLE_KEY_FILE`, default `whittle-key.pem`). It is generated if absent
  and written with mode `0600` on Unix. The private key is never logged or
  included in HTTP responses.
- The JWKS endpoint publishes the public key as an OKP/Ed25519 JWK with `kid`
  and `alg: EdDSA`, compatible with `jsonwebtoken::jwk::JwkSet` and
  `DecodingKey::from_jwk`, including Grit's `OidcVerifier` key-lookup logic.
- Tokens are verified for signature, `iss`, `exp`, `nbf`, and issuer; then
  revocation and lineage state are checked in SQLite.

## Running

```text
whittle serve [OPTIONS]
```

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--bind` | `WHITTLE_BIND` | `127.0.0.1:8080` | Listen address |
| `--database` | `WHITTLE_DATABASE` | `whittle.db` | SQLite database path |
| `--issuer` | `WHITTLE_ISSUER` | `http://127.0.0.1:8080` | Issuer URL used in claims, discovery and JWKS URLs |
| `--key-file` | `WHITTLE_KEY_FILE` | `whittle-key.pem` | PKCS#8 PEM signing key |
| `--admin-token` | `WHITTLE_ADMIN_TOKEN` | unset | Enables the admin API; disabled when unset |
| `--bootstrap` | `WHITTLE_BOOTSTRAP` | unset | Bootstrap services JSON file |
| `--log` | `WHITTLE_LOG` | `info` | Tracing/env-filter directive |
| `--max-ttl-seconds` | `WHITTLE_MAX_TTL_SECONDS` | `86400` | Maximum token TTL |
| `--max-depth` | `WHITTLE_MAX_DEPTH` | `16` | Maximum delegation depth |

`--version` prints the binary version.

### OIDC-protected overview UI

Whittle can serve a read-only browser overview of registered services,
configured schemas, issued JWTs, token lineage and revocations. The UI is
disabled unless all four OIDC settings below are supplied. When enabled,
`/`, `/services`, `/services/{name}`, `/capabilities`, `/tokens`,
`/tokens/{jti}`, `/revocations` and `/logout` require a browser session.
`/login` and `/auth/callback` are the only anonymous UI routes.

| Flag | Environment | Meaning |
|---|---|---|
| `--oidc-issuer` | `WHITTLE_OIDC_ISSUER` | OIDC issuer, e.g. `https://zitadel.shine.town` |
| `--oidc-client-id` | `WHITTLE_OIDC_CLIENT_ID` | Confidential OIDC client id |
| `--oidc-client-secret` | `WHITTLE_OIDC_CLIENT_SECRET` | OIDC client secret |
| `--oidc-redirect-url` | `WHITTLE_OIDC_REDIRECT_URL` | Public callback URL, e.g. `https://whittle.shine.town/auth/callback` |
| `--oidc-groups-claim` | `WHITTLE_OIDC_GROUPS_CLAIM` | ID-token claim with group names (default `groups`) |
| `--oidc-allowed-groups` | `WHITTLE_OIDC_ALLOWED_GROUPS` | Comma-separated allowed groups; empty allows any authenticated user |

The browser login is Authorization Code with PKCE. Whittle validates the ID
token signature against the provider JWKS and checks issuer, audience, expiry,
nonce and the configured group claim. The browser receives only an opaque
`HttpOnly`, `Secure`, `SameSite=Lax` session cookie; session and short-lived
login state are stored in SQLite, keyed by a hash of the cookie value. No
provider access or refresh token is retained. A denied group never receives a
Whittle session. Browser sessions are separate from service authentication
and from Whittle capability tokens.

The overview shows **Active JWTs right now** alongside **Total issued JWTs**.
Active means persisted tokens with `revoked_at IS NULL` and `expires_at > now`,
the same definition as `whittle_tokens_active`. Total includes root and
exchanged child tokens, including expired and revoked tokens. The remaining
counts partition the total: revoked tokens and unrevoked expired tokens.

The UI is read-only: it never issues, attenuates or revokes tokens and never
renders client secrets, secret hashes, admin tokens or signing material. HTML
responses are `no-store` with a restrictive Content Security Policy. The
configured `issuer` continues to be the Whittle token issuer; adding a public
UI hostname does not change existing tokens' `iss`.

### Bootstrap services

```json
{
  "services": [
    { "name": "grit", "namespace": "grit", "client_secret": "..." }
  ]
}
```

Bootstrap is idempotent: existing services are updated (including secret when
provided and namespace when changed). `namespace` defaults to `name`. A new
service must provide `client_secret`; an existing service keeps its stored
secret when the bootstrap entry omits it. Namespace and service names must be
unique; the `delegation` namespace is reserved.

For deployments that keep a single generated secret in a Kubernetes Secret,
`WHITTLE_BOOTSTRAP_SERVICE_SECRET`, `WHITTLE_BOOTSTRAP_SERVICE_NAME` (default
`grit`) and `WHITTLE_BOOTSTRAP_SERVICE_NAMESPACE` (default `name`) bootstrap
one service from environment variables without a JSON file. The Whittle chart
exposes this as `bootstrap.service.existingSecret` and
`bootstrap.service.secretKey`.

## HTTP API

### Authentication

- **Service auth** uses HTTP Basic (`client_id` = service name,
  `client_secret`) or, on form-encoded OAuth endpoints, `client_id` and
  `client_secret` form fields (`client_secret_post`). Secrets are stored as
  SHA-256 hashes and compared in constant time.
- **Admin auth** uses `Authorization: Bearer <admin-token>` compared in
  constant time. If no admin token is configured, admin endpoints are refused
  (`403`).

### Admin API

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/v1/services` | JSON `{name, namespace?, client_secret?}`. Creates a service. A generated secret is returned once in `client_secret`; a supplied secret is not echoed. `409` on name/namespace conflict. |
| `DELETE` | `/api/v1/services/{name}` | Deletes a service and its namespace schema. `204` or `404`. |
| `GET` | `/api/v1/services/{name}/schema` | Authenticated as that service or admin. Returns its schema or `404`. |

### Service API

| Method | Path | Description |
|---|---|---|
| `PUT` | `/api/v1/services/{name}/schema` | Authenticated as that service. Validates and stores the schema, returns it. Invalid schema, unknown parent, cycles or namespace mismatch return `400`; another service's credentials return `403`. |
| `POST` | `/api/v1/issue` | Authenticated service. JSON `{subject, capabilities: [string], audience, ttl_seconds?, trace_id?, actor?}`. Requested capabilities must be in the caller's namespace (validated against its schema) or the exact built-in delegation capability. Returns `{access_token, token_type: "Bearer", expires_in, jti, scope}`. |
| `GET` | `/api/v1/revocations?since=<unix_seconds>` | Authenticated service. Returns `[{jti, root_jti, revoked_at}]` for all revoked tokens with `revoked_at >= since` (inclusive; default `since=0`), including cascaded descendants. |
| `POST` | `/api/v1/revocations` | Authenticated service JSON `{jti}`. Revokes that token and all descendants by id, for issuers that do not retain the token string. |

`actor` on root issuance is an optional subject string recorded as
`act: {"sub": actor}`.

### OAuth / OIDC compatibility

- `GET /.well-known/openid-configuration`
- `GET /.well-known/oauth-authorization-server`

Both return `issuer`, `jwks_uri`, `token_endpoint`, `introspection_endpoint`,
`revocation_endpoint`, `grant_types_supported` containing
`urn:ietf:params:oauth:grant-type:token-exchange`,
`token_endpoint_auth_methods_supported` containing `client_secret_basic` and
`client_secret_post`, and `response_types_supported: []`. All URLs are derived
from the configured issuer.

Assessment: RFC 8693 is a good fit for the exchange request/response shape
(`subject_token`, `scope`, `audience`, `actor_token`, `issued_token_type`) and
keeps the endpoint usable by ordinary OAuth clients. It is not by itself
expressive enough for capability attenuation: `scope` is an unstructured
string and the RFC defines no attenuation, lineage, TTL-inheritance or
revocation semantics. Whittle therefore uses the RFC 8693 transport and
response fields, carries canonical structured capabilities in `scope` (and the
`capabilities` claim) and enforces those additional rules itself. Whittle is
not an OAuth authorization server. The optional browser overview is an OIDC
relying party whose human login remains with ZITADEL.

- `GET /jwks` and `GET /oauth/jwks` return the public JWK Set.
- `GET /healthz` returns `200` with `{"status":"ok"}`.
- `GET /metrics` returns Prometheus text exposition (see below).

#### Token exchange: `POST /oauth/token`

`application/x-www-form-urlencoded`, supporting RFC 8693 with
`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`:

| Parameter | Notes |
|---|---|
| `subject_token` | Required JWT to attenuate. Must be valid, unexpired, unrevoked and carry `delegation:token:*:delegate`. |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token` (also accepts `urn:ietf:params:oauth:token-type:jwt` and `jwt`). |
| `scope` | Required, non-empty, space-separated canonical capabilities. Each must be contained in some parent capability. |
| `audience` / `resource` | Optional whitespace-separated audience values; must be a subset of the parent audience. Omitted means inherit. |
| `requested_token_type` | Optional; must be `urn:ietf:params:oauth:token-type:access_token` if present. |
| `actor_token` | Optional JWT; verified as an active token and recorded in `act` (`sub` and source `jti`). If absent, the parent's `act` is preserved. |
| `ttl_seconds` | Optional extension, default 900; clamped to max TTL and parent expiry. |
| `client_id` / `client_secret` | Optional client auth; if supplied (form or Basic) it must authenticate. If omitted, the subject token holder delegates on its own behalf. |

Response:

```json
{
  "access_token": "...",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "..."
}
```

`grant_type=client_credentials` and other grants are not implemented
(`unsupported_grant_type`). Errors are OAuth JSON
`{"error": "...", "error_description": "..."}` with `400` for request/token/
scope/audience failures and `401` for client authentication failures.

Dropping the delegation capability from `scope` produces a terminal token; any
later exchange using it fails because the delegation capability is required.

#### Attenuated workflow action tokens

Grit uses this same exchange endpoint for CI actions. A job token issued by
Whittle carries the job's Grit capabilities plus the delegation capability.
Before running a CI action, the Grit runner exchanges the job token with a
`scope` containing only that action's attenuated capabilities (the manifest's
`permissions:` intersected with the job token). The returned token is a child
token in the lineage, terminal (it has no delegation capability), expires no
later than the job token, and is the only token exposed to the action's process
as `GRIT_TOKEN`. Runner reporting and cancellation continue to use the job
token; revoking the job token cascades to all action tokens. The exchange is
done as the subject-token holder without client authentication; Grit's server
does not need to issue per-action tokens itself for this path.

#### Introspection: `POST /oauth/introspect`

Form-encoded with `token` and required service client authentication (Basic or
form credentials). Returns `200` JSON.

Inactive/malformed/expired/revoked tokens return:

```json
{ "active": false }
```

Active tokens return:

```json
{
  "active": true,
  "scope": "...",
  "sub": "...",
  "aud": ["grit"],
  "iss": "http://127.0.0.1:8080",
  "exp": 0,
  "iat": 0,
  "jti": "...",
  "capabilities": ["..."],
  "parent_jti": null,
  "root_jti": "...",
  "depth": 0,
  "issued_by": "grit",
  "trace_id": null,
  "act": null
}
```

`aud` is always a JSON array of strings, including for a single audience.
Client authentication errors return `401` OAuth JSON.

#### Revocation: `POST /oauth/revoke`

Form-encoded with `token`. Authentication is either:

- a registered service via Basic/form credentials, allowed to revoke a token
  it issued (`issued_by`) or any token carrying a capability in the service's
  namespace; or
- `Authorization: Bearer <token>` where the bearer revokes itself (the form
  `token` must match the bearer if supplied).

Revoking a token cascades to all descendants via a recursive SQL update.
Unknown or already-revoked tokens return `200` with an empty body (RFC 7009);
a known token outside the service's authority returns `403 access_denied`.

## Persistence

SQLite via `rusqlite` with WAL and foreign keys enabled. Public `Store` methods
support file-backed or in-memory databases for library and test use.

Tables:

- `services(name PK, namespace UNIQUE, secret_hash, created_at)`
- `schemas(namespace PK, schema_json, updated_at)`
- `tokens(jti PK, parent_jti -> tokens.jti, root_jti, subject, audience_json,
  capabilities_json, scope, issued_by, depth, issued_at, expires_at,
  revoked_at, trace_id, act_json)`

Indexes cover `parent_jti` and `revoked_at`. Revocation uses
`WITH RECURSIVE descendants ... UPDATE tokens SET revoked_at = ...`. Token state
persists across process restarts and the signing key reloads from disk with the
same `kid`.

## Metrics

`GET /metrics` serves Prometheus text format
(`Content-Type: text/plain; version=0.0.4; charset=utf-8`) with:

- `whittle_issued_total`
- `whittle_exchanges_total`
- `whittle_exchange_denied_total`
- `whittle_introspections_total{active="true|false"}`
- `whittle_revocations_total` (newly revoked tokens, including cascaded descendants)
- `whittle_tokens_active` (queried from SQLite: unrevoked and unexpired)
- `whittle_http_requests_total{endpoint="...",status="..."}` (matched route template and status)

## Library API

`crates/whittle` exports the core `Whittle` service, `Store`, `KeyPair`,
`Capability`, `Schema`, `Claims`, request/response types, and `build_router`
together with `AppState` for Axum. `Store` and `Whittle` can be used directly
without HTTP. Tests use `tower::ServiceExt::oneshot` against the router and
`jsonwebtoken` with the fetched JWKS to verify tokens as a relying party would.

## Security properties

- **Authority only shrinks**: every exchange validates each requested
  capability against the schema and proves containment in a parent capability
  for action, resource (including resource-type hierarchy), and constraints.
  Audience, expiry and depth are also monotonically constraining.
- **Delegation is explicit and removable**: exchange requires the built-in
  delegation capability; dropping it creates a terminal token.
- **Non-repudiation and lineage**: all tokens are persisted with parent and
  root ids; revocation cascades to descendants.
- **Private key hygiene**: generated PKCS#8 keys use mode `0600` and are never
  logged or returned; service secrets are stored hashed and compared in
  constant time; admin tokens are compared in constant time.
- **Token verification at every use**: exchange and introspection verify the
  EdDSA signature, `iss`, `exp`/`nbf`, issuer, `kid`, `scope`/`capabilities`
  consistency, and then consult SQLite for revocation and expiry.
- **Explicit key trust**: consumers fetch the public JWKS from the configured
  issuer; key rotation is not automatic in this version.

## Deferred ideas

These are intentionally not implemented:

- **ZITADEL subject-token exchange**: using ZITADEL subject tokens as a
  subject-token source for exchange.
- **Kubernetes ServiceAccount projected-token/OIDC bootstrap identity**: using
  projected ServiceAccount tokens as workload bootstrap identity for Whittle.
- **Distributed trace IDs propagated end-to-end for audit**: Whittle accepts
  `trace_id` on root issuance and propagates it into child tokens now, but does
  not inject/extract trace context over HTTP or export tracing spans end to end.
- **Security-audit review of revocation verification/caching**: evaluating
  resource-service caching of introspection/revocation feeds and auditing
  revocation verification.
- **Optional sender-bound tokens (`cnf`/DPoP)**: DPoP proof verification and
  `cnf` claim binding of tokens to a client key.
