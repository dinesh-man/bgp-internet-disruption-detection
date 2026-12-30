# Security

Security is treated as a design requirement in every component, not as a later phase.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's [private vulnerability reporting](https://github.com/dinesh-man/bgp-internet-disruption-detection/security/advisories/new) rather than in a public issue. Include steps to reproduce and the affected component. Reports are acknowledged as soon as possible.

## Controls in place

### Containers

| Control | Implementation |
|---|---|
| Non-root | Distroless `nonroot` base image, `USER 65532:65532`; compose also sets `user: "65532:65532"` |
| Minimal attack surface | Static Go binary on distroless: no shell, no package manager |
| Read-only filesystem | `read_only: true` |
| No Linux capabilities | `cap_drop: [ALL]` |
| No privilege escalation | `security_opt: [no-new-privileges:true]` |
| Resource limits | CPU and memory limits per service |
| Pinned base images | Go toolchain by version; runtime image by digest |

In Kubernetes ([deploy/helm](deploy/helm/README.md)) the same rules apply through each pod's security context: `runAsNonRoot` with the images' own users, `readOnlyRootFilesystem` (except Kafka's image, used only locally and in staging, which writes its configuration at start-up), `allowPrivilegeEscalation: false`, all capabilities dropped and `seccompProfile: RuntimeDefault`. The local namespace enforces the Pod Security "restricted" level, so a pod that weakens this is refused. Network policies deny everything by default and allow only the connections the platform makes; only the ingestor, detector, refdata and Routinator may reach the internet. They need a network plugin that enforces them (Calico, Cilium, the managed clusters' defaults); Docker Desktop's Kubernetes does not. CI renders the chart and checks it against Kubernetes schemas and these rules (kube-linter), and fails if Compose and the chart would give any service a different environment.

### Code

| Control | Implementation |
|---|---|
| Untrusted input | External feeds are size-limited (1 MiB per RIS Live message, 128 MiB per downloaded file, 64 KiB per line), only required fields are parsed, parsers are fuzz-tested; malformed live messages are counted and skipped, malformed reference files are rejected as a whole |
| Download integrity | Registry files are verified against the MD5 files the registries publish and against their own record-count summaries before use. RIS snapshots are written under a temporary name, checked against the announced length and renamed only when complete; stalled downloads are aborted; the MRT parser rejects malformed records and is fuzz-tested |
| Writable storage | Service root filesystems stay read-only; the only writable path is `/var/cache/app`, mounted as a volume where a service needs a cache (the detector's snapshots) |
| HTTP hardening | Read-header, read, write and idle timeouts; maximum header size |
| Errors and logs | Errors are wrapped with context; no secrets or credentials in logs |
| Configuration | Environment variables only; no secrets in the repository |
| Static analysis | `gosec` and other linters via golangci-lint |

### Databases

| Control | Implementation |
|---|---|
| Least privilege | One login per service, plus a separate `migrator` login that alone owns the database and applies schema changes (as a deployment step, not at service start-up). Service logins can only read and write rows: `refdata` may select, insert and delete in the `refdata` schema but cannot create, alter or drop tables; `normalizer` belongs to the read-only `refdata_reader` role; `detector` may only select, insert and update its checkpoints; `correlator` may read reference data and read and write rows in the `incidents` schema only; `api` may only read the `incidents` schema, and select, insert and update (not delete) in its own `api` schema; `keycloak` owns only its own database, `keycloak`. Services never use the superuser. Integration tests verify these denials |
| No public access | `CONNECT` is revoked from `PUBLIC`; only the service roles may connect |
| Credentials | Passwords come from environment variables (local development values are clearly marked and overridable; Kubernetes Secrets in production) and are never logged — connection errors omit the URL |
| Local monitoring | Prometheus and Grafana run in Compose for local use only, as non-root users with read-only filesystems and dropped capabilities. Grafana lets anyone on the machine view dashboards; changing settings needs its admin login (a local default, overridable). In production the cluster's own monitoring collects the metrics |
| PostgreSQL container | Runs as the image's non-root `postgres` user with a read-only filesystem, all capabilities dropped and `no-new-privileges` |

### Third-party services

| Control | Implementation |
|---|---|
| RPKI validation | Delegated to Routinator (NLnet Labs), a dedicated, widely deployed validator, rather than implemented in this codebase; image pinned by digest |
| Routinator container | Runs as the image's non-root user with a read-only filesystem, all capabilities dropped and `no-new-privileges`; writable only on its cache volume and `/tmp`; serves HTTP inside the compose network only (no published port) |
| Validator unavailable | The detector never blocks on RPKI: until validated data is available, origins are reported as RPKI `UNKNOWN`; a failed refresh keeps the previous data |
| MongoDB container | Runs as the image's non-root `mongodb` user with a read-only filesystem (data on a volume, `/tmp` in memory), all capabilities dropped and `no-new-privileges`; authentication on; image pinned by digest |
| MongoDB users | The root login is used only by the idempotent `mongo-init` setup job; the correlator has its own user with `readWrite` on the evidence databases only (`evidence`, `evidence_replay`, and `evidence_test` locally), the API one with `read` on them and `readWrite` only on the export databases (`exports`, `exports_test`); connection errors omit the URI |
| Evidence integrity | Documents are validated by a JSON schema, and each carries a SHA-256 content hash that is also stored with the incident in PostgreSQL, so tampering or drift between the two stores is detectable |

### Identity (Keycloak)

| Control | Implementation |
|---|---|
| No passwords | People sign in with passkeys (WebAuthn, user verification required); the realm's login flow has no password step, the password grant is disabled and self-registration is off. Keycloak stores only the passkeys' public keys. A user enrols through a one-time link (valid 24 hours) sent by e-mail — caught by Mailpit locally, never delivered |
| No client secrets | Scripts and partner systems authenticate with a signed key (`private_key_jwt`): one-minute, single-use assertions signed with their private key; Keycloak stores only the certificate. Integration tests verify that a client secret, a foreign key, a replayed assertion and the password grant are all refused |
| Minimal tokens | Access tokens (5 minutes) carry `sub`, the audience `bgp-api` and the holder's scopes — no name, e-mail address or role list. Roles are bundles of scopes; a token carries only the scopes its holder's roles grant |
| No personal data in the platform | No users table: the API stores only the token's `sub` (a random ID) as the owner of what a caller creates |
| Brute force | Keycloak's brute-force detection is on for the realm |
| Audit | Keycloak's event log records sign-ins and their failures, token requests by scripts, passkey enrolments and removals, invitation links used, lockouts, and administrators' changes (without their content), kept for 90 days |
| Container | Built with its configuration baked in (`kc.sh build`) so it runs with a read-only filesystem (data and temporary files in memory), as the image's non-root user, all capabilities dropped and `no-new-privileges`; image pinned by digest; its own PostgreSQL database and login |
| Keycloak's own administrator | The master realm's bootstrap administrator exists for the admin console and for `make passkey-invite` only; local credentials are clearly marked and overridable, never a user of the platform. HTTP is enabled locally only; production terminates TLS in front of Keycloak |
| Local keys | The local scripts clients' private key is generated on the developer's machine into a git-ignored directory; only the certificate is given to Keycloak |

### API

| Control | Implementation |
|---|---|
| Cannot alter pipeline data | The API's PostgreSQL login only reads the `incidents` schema and its MongoDB user only reads the evidence databases (integration tests verify the denials), so the API cannot alter what the pipeline produced; it writes only its own data (exports) |
| Ownership | What a caller creates (exports) belongs to the token's subject; every query is scoped to it, and someone else's export answers 404, so its existence is not revealed |
| Tokens everywhere | Protected operations require a token in every environment, local development included; there is no switch that disables the check |
| Abuse limits | Request bodies are capped at 1 MiB; exports at 366 days and 3 queued or running per caller; idempotency keys make retries safe without duplicate work; downloads disconnect a client that stalls for 30 seconds |
| Input validation | Every request is validated against its operation in the OpenAPI contract (types, patterns, ranges, enums) before reaching a handler; cursors are opaque, bound to their filters and decoded defensively; IDs must match the incident ID pattern |
| Authentication and authorization | Permissions are declared per operation in the contract (OAuth 2.0 scopes) and enforced by the router before validation and the handler: bearer tokens (OpenID Connect, Keycloak) verified locally — signature against the provider's cached keys, issuer, audience, expiry — then the operation's scopes checked; 401/403 as problem details. The API refuses to start if a protected operation has no verifier configured, or a handler and the contract disagree. Responses to authenticated requests are `Cache-Control: private` with `Vary: Authorization`. Reads stay public |
| Queries | Parameterised SQL only; filters are fixed columns, never caller-supplied SQL; every request has a deadline (`REQUEST_TIMEOUT`) |
| Errors | RFC 9457 problem details with a request ID; internal errors are logged, never returned |
| Browser security | CORS limited to `CORS_ORIGINS`; `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy: default-src 'none'` on API responses; Swagger UI is served from the binary (no CDN) under a policy that allows only its own scripts and connections to itself and the identity provider; its sign-in is a public client using PKCE, so no secret is ever in the browser |
| Exposure | Health and metrics on a separate internal port; incoming `X-Request-ID` values are accepted only if well-formed |
| Rate limiting | At the network edge (ingress), not in the application |

### Historical replays

| Control | Implementation |
|---|---|
| Live data isolation | Replays use their own topics (`replay.*`), consumer groups, PostgreSQL database (`bgp_replay`) and MongoDB database (`evidence_replay`). With `REPLAY=true` every service refuses to start unless each of those names is a replay one; for connection URLs only the database name counts, and the error never echoes the URL (it may hold a password) |
| Archive downloads | Only from the RIPE RIS archive over HTTPS; files are downloaded completely (resumable, stall timeout) before parsing; the MRT update parser is fuzz-tested, and malformed BGP messages inside a well-formed file (seen in live data) are skipped and counted instead of stopping the file |
| Resource limits | The replay job pauses while the replay normalizer is behind, and replay topics have size caps, so a replay cannot fill the broker's disk |

### Supply chain

| Control | Implementation |
|---|---|
| Known vulnerabilities in code and dependencies | `govulncheck` in CI and `make check` |
| Known vulnerabilities in images | Trivy scan in CI; the build fails on HIGH or CRITICAL findings in our images, and on such findings that have a fix in the Keycloak image (built from the official one) |
| Dependency hygiene | Third-party and base images are pinned by digest, the Go toolchain by version. Our own images are published by release version, built from those pinned bases and scanned with Trivy before publishing; each GitHub Release lists the component versions it contains. We use the newest release that has been public for at least seven days — a fresh release is when a compromised or broken version is most often caught — unless a newer patch release fixes known vulnerabilities in what we run (Keycloak 26.8.4, adopted at four days old, removed eleven HIGH findings of 26.8.3) |
| CI actions | Third-party GitHub Actions pinned to full commit SHAs; only the release workflow may publish packages and create releases |

## Planned

| Area | Control | When |
|---|---|---|
| Kafka | TLS, SASL authentication, per-service ACLs | Next, in the Kubernetes deployment |
| Identity in production | Final login domain decided before users enrol (passkeys are bound to it); HTTPS; a mail service with SPF/DKIM for invitations; Keycloak's admin console not public and its administrators signing in with passkeys; no bootstrap password | Production deployment |
| Onboarding | Self-registration with approval: an account has no permissions until an administrator grants a role | When demand grows |
| Identity | Sign in with GitHub as an alternative to passkeys (identity brokering) | Later |
| Webhooks | HMAC-signed deliveries, SSRF protection (private and internal addresses refused, also at connection time), signing secrets encrypted at rest | With the webhook notifier |
