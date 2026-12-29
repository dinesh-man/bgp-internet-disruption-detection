# API

An HTTP API for the incidents the platform detects and the evidence behind them. Reading is public; evidence exports need a token. Reports state what BGP shows, never a cause.

- **Contract:** OpenAPI 3.0, written by hand in modules under [`api/`](../api/) (one folder per resource: `incidents/`, `evidence/`, `statistics/`, `exports/`, plus `shared/`), each matching a package in `internal/api/`; it is the single source of truth. Layout: [api/README.md](../api/README.md).
- **Interactive docs:** Swagger UI at <http://localhost:8000/docs> (`make up`), served from the binary.
- **Machine-readable contract:** `GET /openapi.yaml` and `GET /openapi.json`.

## Endpoints

| Endpoint | What it returns |
|---|---|
| `GET /v1/incidents` | Incidents, newest first, filtered by `status`, `kind`, `country`, `asn`, `since`, `until`; cursor-paginated |
| `GET /v1/incidents/{id}` | One incident with every prefix that took part (its own times, peer counts, RPKI result, how it ended) and, for a country incident, its member network incidents |
| `GET /v1/incidents/{id}/evidence` | The evidence document: rules, measurements, timeline and SHA-256 content hash |
| `GET /v1/incidents/{id}/verification` | Recomputes the evidence hash and compares it with the hashes stored in MongoDB and PostgreSQL |
| `GET /v1/statistics/countries?window=24h` | Incidents per country and kind within `1h`, `24h`, `7d` or `30d`; recomputed at most every 30 seconds |
| `POST /v1/exports` | Starts building an evidence bundle for a time range and filters; `202 Accepted` at once. Scope `exports:create` |
| `GET /v1/exports`, `GET /v1/exports/{id}` | The caller's own exports and their status. Scope `exports:read` |
| `GET /v1/exports/{id}/download` | The bundle: gzip-compressed newline-delimited JSON. Scope `exports:read` |

## Contract first

```
api/openapi.yaml + modules ──make api-generate──► api/openapi.gen.yaml   one file (Redocly bundle), embedded in the server
                                                    ├─► internal/api/contract/      Go request/response types (oapi-codegen, models only)
                                                    └─► api/typescript/schema.d.ts  TypeScript types for user interfaces (openapi-typescript)
```

- **The contract drives routing:** handlers are bound to contract operations by `operationId` (`rt.Handle("ListIncidents", h.ListIncidents)` — operationIds are PascalCase and name the handler method exactly); method and path come from the contract, so they are not repeated in Go. The API refuses to start if a contract operation has no handler, a handler names an unknown operation, or a protected operation has no token verifier configured.
- **Runtime validation:** every request is validated against its operation (types, patterns, ranges, enums) before the handler runs, with the same rules Swagger shows.
- **Response validation in tests:** an end-to-end test drives every operation — success, conditional and error responses — through the full stack and validates each response (status, headers, body) against the contract.
- **CI:** the `api` job lints the contract (Redocly) and regenerates the bundle, the Go types and the TypeScript types; it fails if anything differs from what is committed.

To change the API: edit the module's files under `api/`, run `make dev-api-generate`, implement the change in `internal/api/<module>/`, and commit everything together ([api/README.md](../api/README.md)).

## Structure

One Go package per resource, named like its contract module, with one file per layer:

| Layer | File | Does | Never does |
|---|---|---|---|
| Handler | `handler.go` | Standard `func(w http.ResponseWriter, r *http.Request)`: reads the (already validated) parameters, calls the service, maps the result to the contract's types, writes JSON with an `ETag`, or a problem | Business rules, SQL |
| Service | `service.go` | Business rules: page size, cursors bound to filters, `since` before `until`, no-evidence vs not-found, evidence verification, statistics cache | HTTP, SQL |
| Repository | `repository.go` | Data access with parameterised queries (pgx, MongoDB driver) | Rules, HTTP |
| Model | `model.go` | The module's domain types | — |

- **One direction:** handler → service → repository. Each layer declares the interface it needs from the next (`service.go` declares `Repository`, `handler.go` declares `service`), and `internal/api/app.go` wires the implementations. Modules never import each other.
- **Errors:** services return `shared` error kinds (`ErrNotFound`, `ErrInvalid`, `ErrConflict`, `ErrGone`, `ErrLimit`, `ErrUnavailable`), usually as a `shared.Error` with a problem type; handlers turn any error into a problem with `shared.WriteError`.
- **Background work** belongs to its module: `exports/worker.go` builds exports, using the module's repository.
- **Testable per layer:** handlers with a fake service, services with a fake repository, repositories against the real databases (integration tests), and the whole stack against the contract.

## Request pipeline

```
request
 → global (once per request):  request ID → recover → headers (security, CORS, preflight)
 → ServeMux: one route match   (unknown path: 404; wrong method: 405 with Allow)
 → per route, assembled at start-up with only what that route needs:
      telemetry   metrics and log, the route label bound at registration
      deadline    REQUEST_TIMEOUT for the request's work, and a write deadline after it
                  (not on operations marked x-streaming, such as downloads: they bound each write)
      access      authenticate + authorize — only on operations the contract protects
      validate    contract validation; the operation is already known, no second routing
 → handler(w, r)
```

Measured overhead of the whole chain with a handler that does nothing (Go benchmark, `internal/api/router`): **4.7 µs per request on a public route**, **58 µs on a protected route**, of which about 50 µs is the ECDSA signature check. The database work behind a request takes 0.1–1 ms.

## Authentication and permissions

Reading is public. Exports (and, later, webhooks) require a bearer token issued by the identity provider, Keycloak (OpenID Connect, realm `bgp`). Tokens are required in every environment, local development included; there is no switch that turns the check off.

**No passwords, no client secrets.**

| Who | How they get a token | What Keycloak stores |
|---|---|---|
| People | Sign in with a **passkey** (fingerprint, face, phone or security key; WebAuthn): authorization code with PKCE, e.g. Swagger UI's **Authorize** button | Only the passkey's public key |
| Scripts and partner systems | **Client credentials with a signed key** (`private_key_jwt`, RFC 7523): the client signs a one-minute, single-use assertion with its private key and exchanges it for a token | Only the client's certificate (public key) |

The platform keeps no users table: a token's `sub` (a random, stable ID) is all the API stores, as the owner of an export. Names, e-mail addresses and credentials stay in Keycloak.

**Permissions are scopes, declared per operation in the contract** (`security`), read by the router at start-up:

| Scope | Operations | Roles that grant it |
|---|---|---|
| `exports:create` | `CreateExport` | `researcher`, `integrator`, `admin` |
| `exports:read` | `ListExports`, `GetExport`, `DownloadExport` | `researcher`, `integrator`, `admin` |
| `webhooks:manage` | (webhooks, next) | `integrator`, `admin` |

Roles are bundles of scopes, assigned in Keycloak; a token carries only the scopes of its holder's roles, in its `scope` claim, and the API only ever checks scopes — so roles can be renamed or regrouped without touching the API.

**Checked before the handler, verified locally:** the signature with Keycloak's public keys (discovered once and cached), issuer, audience `bgp-api` and expiry; no request calls Keycloak. A missing or invalid token gets `401` with `WWW-Authenticate: Bearer`; a valid token without a required scope gets `403` naming it — before the request is validated or reaches the handler. Responses to authenticated requests carry `Cache-Control: private` and `Vary: Authorization`.

**Locally** (`make up` starts Keycloak at <http://localhost:8180> and Mailpit, which catches e-mail, at <http://localhost:8025>):

```bash
# a script's token (client bgp-scripts: role integrator; CLIENT=bgp-research-scripts: role researcher)
curl -s -X POST localhost:8000/v1/exports -H "Authorization: Bearer $(make -s token)" \
  -H 'Content-Type: application/json' -d '{"since":"2026-12-01T00:00:00Z","until":"2026-12-28T00:00:00Z"}'

# a person: e-mail the demo user "researcher" a one-time link to register a passkey,
# open it from Mailpit, then sign in with Swagger UI's Authorize button
make passkey-invite
```

**Onboarding today is by invitation** (self-registration is off):

1. An administrator creates the user in Keycloak — e-mail address and role, no password — and sends the invitation (`make passkey-invite NAME=…` locally; the admin console or API in production).
2. The person opens the e-mailed link (single-use, valid 24 hours) and registers a passkey: Touch ID or Windows Hello, a phone through a QR code, or a security key.
3. From then on they sign in with the passkey. Registering a second one (e.g. phone and laptop) from Keycloak's account page is recommended; passkeys synced by iCloud Keychain or Google Password Manager follow the person to new devices.
4. **Lost every passkey:** an administrator re-sends the invitation after confirming who they are — there is no "forgot password" link to abuse. **Leaving:** the administrator disables the user; sign-ins stop at once and issued tokens expire within 5 minutes.

Keycloak's event log records sign-ins, enrolments and failures (90 days). Self-registration with approval and sign-in with GitHub are [future work](../README.md#future-work).

`make up` creates the scripts clients' signing key once (`make keycloak-key`, into the git-ignored `deploy/keycloak/dev/`); Keycloak receives only its certificate. The realm — scopes, roles, clients, the passkey login flow and the demo user — is configured in [`deploy/helm/bgp/files/realm-bgp.json`](../deploy/helm/bgp/files/realm-bgp.json), imported when Keycloak starts with an empty database.

## Exports

An export is a downloadable bundle of incidents with their evidence documents, for journalists and researchers who need the raw record of a period.

```bash
TOKEN=$(make -s token)
curl -si -X POST localhost:8000/v1/exports -H "Authorization: Bearer $TOKEN" -H 'Idempotency-Key: egypt-jan-2027' \
  -H 'Content-Type: application/json' -d '{"since":"2027-01-01T00:00:00Z","until":"2027-02-01T00:00:00Z","countries":["EG"]}'
# HTTP/1.1 202 Accepted   Location: http://localhost:8000/v1/exports/8b14…   {"status":"queued",…}
curl -s localhost:8000/v1/exports/8b14… -H "Authorization: Bearer $TOKEN"          # {"status":"succeeded","download_url":…}
curl -s localhost:8000/v1/exports/8b14…/download -H "Authorization: Bearer $TOKEN" | gunzip | head -2
```

- **Asynchronous:** `POST` answers `202` at once; workers in the API build the export. They are woken by PostgreSQL `NOTIFY` when an export is queued, claim it with `FOR UPDATE SKIP LOCKED` (so replicas never build the same export twice) and hold a lease they renew while building; an export whose worker died is claimed again when its lease runs out, and fails after 3 attempts.
- **Idempotent:** with an `Idempotency-Key`, repeating a request returns the export the first one created (even when the caller is at the limit below); reusing the key for a different request is rejected (`idempotency-conflict`).
- **Own exports only:** callers see only exports they created; someone else's export answers `404`, so its existence is not revealed.
- **Limits:** at most 366 days per export and 3 queued or running exports per caller (`too-many-exports`).
- **Format** (`bgp-evidence-export/v1`), newline-delimited JSON, gzip-compressed: a `manifest` line (export, request, when it was built), one `incident` line per incident (the incident as in `GET /v1/incidents`, and its evidence document with its content hash, or `null` if it has none), and an `end` line with the number of incidents — so a truncated download is recognisable.
- **Storage:** results are kept in MongoDB as chunks of about 4 MB (documents may not exceed 16 MB) and deleted by a TTL index after 7 days (`export-expired` afterwards). A year of incidents (~500 so far) is about 2 MB uncompressed, 250 KB compressed, built in 50 ms.

## Pagination

Lists use **cursor (keyset) pagination**. A page ends with `next_cursor` (also in a `Link: <…>; rel="next"` header); pass it as `cursor` to get the next page, with the same filters:

```bash
curl -s 'http://localhost:8000/v1/incidents?country=EG&limit=50'
# {"items":[…],"next_cursor":"v1.eyJ0Ijox…"}
curl -s 'http://localhost:8000/v1/incidents?country=EG&limit=50&cursor=v1.eyJ0Ijox…'
```

The cursor is the position after the last item — its start time and ID, the sort key — so the next page continues *strictly after it*:

- **Consistent:** incidents that arrive meanwhile don't shift pages, so nothing is skipped or repeated (with `OFFSET`, a new incident pushes the last item of a page onto the next one).
- **Fast at any depth:** the query reads straight from an index in sort order. Measured on a year of incidents (70,000): **0.06 ms** for any page, against 4.7 ms for `OFFSET 30000` and 10 ms for `OFFSET 69000`.
- **Bound to its filters:** a cursor carries a fingerprint of the filters it was issued for; using it with other filters is rejected (`invalid-cursor`) rather than returning a confusing page.
- **Opaque:** clients must not build or parse cursors; the format may change.

## Conditional requests

Responses carry a strong `ETag` (a hash of the representation). Send it back in `If-None-Match`; if nothing changed, the answer is `304 Not Modified` with no body:

```bash
curl -si 'http://localhost:8000/v1/incidents/3f1a…' | grep -i etag      # ETag: "1d17adca…"
curl -si -H 'If-None-Match: "1d17adca…"' 'http://localhost:8000/v1/incidents/3f1a…'   # HTTP/1.1 304 Not Modified
```

Country statistics also send `Cache-Control: public, max-age=30`; verification sends `no-store`, as it is meant to run every time.

## Using it from a user interface

[`api/typescript/schema.d.ts`](../api/typescript/schema.d.ts) holds the request and response types, generated from the contract. With a typed client such as `openapi-fetch`, paths, parameters and responses are checked by the TypeScript compiler:

```ts
import createClient from "openapi-fetch";
import type { paths } from "./schema";

const api = createClient<paths>({ baseUrl: "https://api.example.org" });
const { data, error } = await api.GET("/v1/incidents", { params: { query: { country: "EG", limit: 50 } } });
// data?.items[0].peak_prefixes is a number; a misspelt parameter does not compile
```

Browsers can call the API from the origins in `CORS_ORIGINS` (default: any); `ETag`, `Link` and `X-Request-ID` are exposed to scripts.

## Errors

Errors use RFC 9457 problem details (`application/problem+json`). `type` links to the sections below; `request_id` is also in the `X-Request-ID` header — quote it when reporting a problem.

```json
{"type": "https://github.com/dinesh-man/bgp-internet-disruption-detection/blob/main/docs/api.md#invalid-parameter",
 "title": "Invalid parameter", "status": 400, "detail": "limit: number must be at most 200",
 "instance": "/v1/incidents", "request_id": "3879c13a0bab16cfe2e5bb3e"}
```

### invalid-parameter
`400`: a parameter does not match the contract (type, pattern, range or allowed values), or the combination is invalid (`since` not before `until`). `detail` names the parameter.

### invalid-cursor
`400`: the cursor is malformed, or was issued for different filters. Start again from the first page.

### not-found
`404`: no incident or export with this ID (exports: none of the caller's), or no such endpoint.

### no-evidence
`404`: the incident exists but has no evidence document — it closed before evidence was recorded (December 2026, Step 5b), or its evidence expired (one year after it closed).

### method-not-allowed
`405`: the path exists, but not for this method; the `Allow` header lists the methods it supports.

### unauthorized
`401`: the operation requires a bearer token, and none was sent or it is invalid or expired.

### forbidden
`403`: the token is valid but lacks a scope the operation requires; `detail` names it.

### idempotency-conflict
`409`: the `Idempotency-Key` was already used, by the same caller, for a different request. Use a new key.

### too-many-exports
`429`: the caller already has the maximum number of exports queued or running (3). Try again when one has finished.

### export-not-ready
`409`: the export has not succeeded (it is queued, running or failed); see its status.

### export-expired
`410`: the export's result was deleted after it expired. Start a new export.

### timeout
`503`: the request did not finish within its deadline (`REQUEST_TIMEOUT`, 5 seconds by default). Retry later.

### internal-error
`500`: an unexpected error. Details are logged with the request ID, never returned.

## Operations

| Setting | Default | Meaning |
|---|---|---|
| `LISTEN_ADDR` | `:8000` | The public API |
| `HTTP_ADDR` | `:8080` | Health (`/livez`, `/readyz`: PostgreSQL and MongoDB reachable) and metrics; never exposed publicly |
| `PUBLIC_BASE_URL` | `http://localhost:8000` | Absolute base of `Link` headers |
| `CORS_ORIGINS` | `*` | Origins allowed to call the API from a browser |
| `REQUEST_TIMEOUT` | `5s` | Deadline for each request's database work |
| `STATS_TTL` | `30s` | How long country statistics are reused |
| `OIDC_ISSUER`, `OIDC_AUDIENCE` | — | Token issuer (the realm URL in tokens) and audience (`bgp-api`); required, as the contract protects operations |
| `OIDC_DISCOVERY_URL` | `OIDC_ISSUER` | Where the API reaches Keycloak, if not at the issuer URL (locally `http://keycloak:8080/realms/bgp`, while tokens name `http://localhost:8180/realms/bgp`) |
| `EXPORTS_DATABASE` | `exports` | MongoDB database of export results |
| `EXPORT_TTL` | `168h` | How long a result can be downloaded |
| `EXPORT_MAX_RANGE` | `8784h` (366 days) | Longest time range of one export |
| `EXPORT_MAX_PENDING` | `3` | Queued or running exports per caller |
| `EXPORT_WORKERS` | `2` | Exports built at once by one API process |
| `EXPORT_LEASE` | `2m` | A running export not renewed for this long is claimed again |

Metrics: `api_requests_total` and `api_request_duration_seconds` by route pattern (not raw path, which would create a series per incident), `api_stats_cache_total` (hits and misses), `api_evidence_verification_failures_total`. Export workers log every export built or failed, with its ID and duration.

Rate limiting belongs at the network edge (the ingress in front of the API), not in the application.
