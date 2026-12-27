# API

A small, public, read-only HTTP API for the incidents the platform detects and the evidence behind them. Reports state what BGP shows, never a cause.

- **Contract:** OpenAPI 3.0, written by hand in modules under [`api/`](../api/) (one folder per resource: `incidents/`, `evidence/`, `statistics/`, plus `shared/`), each matching a file in `internal/api/`; it is the single source of truth. Layout: [api/README.md](../api/README.md).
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
- **Errors:** services return `shared` error kinds (`ErrNotFound`, `ErrInvalid`, `ErrUnavailable`), usually as a `shared.Error` with a problem type; handlers turn any error into a problem with `shared.WriteError`.
- **Testable per layer:** handlers with a fake service, services with a fake repository, repositories against the real databases (integration tests), and the whole stack against the contract.

## Request pipeline

```
request
 → global (once per request):  request ID → recover → headers (security, CORS, preflight)
 → ServeMux: one route match   (unknown path: 404; wrong method: 405 with Allow)
 → per route, assembled at start-up with only what that route needs:
      telemetry   metrics and log, the route label bound at registration
      deadline    REQUEST_TIMEOUT for the request's work
      access      authenticate + authorize — only on operations the contract protects
      validate    contract validation; the operation is already known, no second routing
 → handler(w, r)
```

Measured overhead of the whole chain with a handler that does nothing (Go benchmark, `internal/api/router`): **4.7 µs per request on a public route**, **58 µs on a protected route**, of which about 50 µs is the ECDSA signature check. The database work behind a request takes 0.1–1 ms.

## Authentication and permissions

Reading is public. Operations that change things (Step 7b: exports, webhooks) require a bearer token issued by the identity provider (Keycloak, OpenID Connect):

- **Permissions are declared per operation in the contract**, under `security`, as OAuth 2.0 scopes (e.g. `exports:create`). The router reads them at start-up. Roles in Keycloak are bundles of scopes, assigned to users; the API only ever checks scopes.
- **Tokens are verified locally:** signature with the provider's public keys (fetched once through discovery and cached; fetched again only for a key not seen before), issuer, audience and expiry. No request calls the provider.
- **One step before the handler:** a missing or invalid token gets `401` with `WWW-Authenticate: Bearer`; a token without a required scope gets `403` naming the missing scopes. The caller's identity (`sub`) and scopes are available to the handler for ownership checks.
- **Configuration:** `OIDC_ISSUER` and `OIDC_AUDIENCE`. While no operation is protected they are optional; once one is, the API refuses to start without them.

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
`404`: no incident with this ID, or no such endpoint.

### no-evidence
`404`: the incident exists but has no evidence document — it closed before evidence was recorded (December 2026, Step 5b), or its evidence expired (one year after it closed).

### method-not-allowed
`405`: the path exists, but not for this method; the `Allow` header lists the methods it supports.

### unauthorized
`401`: the operation requires a bearer token, and none was sent or it is invalid or expired.

### forbidden
`403`: the token is valid but lacks a scope the operation requires; `detail` names it.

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
| `OIDC_ISSUER`, `OIDC_AUDIENCE` | — | Token issuer (Keycloak realm URL) and audience; required once an operation is protected |

Metrics: `api_requests_total` and `api_request_duration_seconds` by route pattern (not raw path, which would create a series per incident), `api_stats_cache_total` (hits and misses), `api_evidence_verification_failures_total`.

Rate limiting belongs at the network edge (the ingress in front of the API), not in the application.
