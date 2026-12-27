# API contract

The contract is written by hand in small files: one folder per resource the API serves, plus the rarely changing common parts in `shared/`. Each folder has a Go package of the same name in `internal/api/`:

```
api/                                         internal/api/
├── openapi.yaml       index: info, tags,    ├── app.go         wiring: repositories → services → handlers → router
│                      which module owns     │
│                      each path             │
├── openapi.gen.yaml   GENERATED bundle      │
├── incidents/   ◄───────────────────────────┤── incidents/     handler.go · service.go · repository.go · model.go
├── evidence/    ◄───────────────────────────┤── evidence/      handler.go · service.go · repository.go · model.go
├── statistics/  ◄───────────────────────────┤── statistics/    handler.go · service.go · repository.go · model.go
├── exports/     ◄───────────────────────────┤── exports/       the same four files + worker.go (builds exports)
└── shared/      ◄───────────────────────────┤── shared/        errors, problem details, JSON/ETag, query parsing, pagination,
      problem details, networks, ETag,       │                  the evidence document's representation
      If-None-Match, cursor, limit,          ├── router/        binds handlers to contract operations; per-route chains
      common error responses, the            ├── middleware/    request ID, recover, headers, telemetry, deadline, access, validate
      security scheme (security.yaml)        ├── auth/          bearer-token verification (OIDC/JWKS), principal and scopes
                                             ├── contract/      GENERATED: request/response types (DTOs)
                                             └── docs/          Swagger UI
```

| In each module folder | What it holds |
|---|---|
| `paths.yaml` | The module's operations; each top-level key is one path, referenced from `openapi.yaml` |
| `schemas.yaml` | The module's request and response types |
| `parameters.yaml`, `responses.yaml` | Parameters and responses specific to the module |

**Security:** an operation that needs a token lists its scopes, e.g. `security: [{keycloak: [exports:create]}]`; the scheme is defined once in `shared/security.yaml` and its scopes are explained in [docs/api.md](../docs/api.md#authentication-and-permissions). Operations without `security` are public. An operation whose response may take long (a download, a stream) is marked `x-streaming: true`: the router then gives it no request deadline, and the handler bounds each write itself.

**Naming:** every operation's `operationId` is PascalCase and is exactly the name of its Go handler method — `operationId: ListIncidents` is served by `incidents.Handler.ListIncidents` — so one search finds both.

Modules reference each other and `shared/` with relative `$ref`s, for example `$ref: "../shared/responses.yaml#/BadRequest"`. Evidence belongs to an incident, so the evidence module uses the incidents module's incident ID parameter and not-found response.

## Generated files (do not edit)

`make dev-api-generate` bundles the modules into [`openapi.gen.yaml`](openapi.gen.yaml), then generates from that bundle:

| Output | Tool | For |
|---|---|---|
| `openapi.gen.yaml` | Redocly CLI | One-file contract: embedded in the server (routing, validation, `/openapi.yaml`, Swagger UI) |
| `internal/api/contract/contract.gen.go` | oapi-codegen (models only) | Go request/response types used by the handlers |
| `typescript/schema.d.ts` | openapi-typescript | TypeScript types for user interfaces |

`make dev-api-lint` lints the modular contract. CI regenerates all three outputs and fails if any differs from what is committed.

## Adding an endpoint

1. Add the operation (with a PascalCase `operationId`) to the module's `paths.yaml`, its types to `schemas.yaml`, and reference the path from `openapi.yaml`; reuse `shared/` for errors, ETags and pagination. A protected operation lists its scopes under `security`.
2. Run `make dev-api-generate`.
3. Implement it in `internal/api/<module>/`: repository method → service method → `handler.go` method with the standard `func(w http.ResponseWriter, r *http.Request)` signature.
4. Bind it in `internal/api/app.go`: `rt.Handle("<OperationId>", h.<OperationId>)` — the method has the operation's name. The API refuses to start while any contract operation has no handler, or a handler has no operation.

Usage, pagination, caching, errors and the request pipeline: [docs/api.md](../docs/api.md).
