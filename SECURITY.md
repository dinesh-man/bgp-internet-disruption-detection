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

In Kubernetes the same rules apply through the pod security context: `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, all capabilities dropped, `seccompProfile: RuntimeDefault`, the Pod Security "restricted" level, and NetworkPolicies.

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
| Least privilege | One login per service, plus a separate `migrator` login that alone owns the database and applies schema changes (as a deployment step, not at service start-up). Service logins can only read and write rows: `refdata` may select, insert and delete in the `refdata` schema but cannot create, alter or drop tables; `normalizer` belongs to the read-only `refdata_reader` role; `detector` may only select, insert and update its checkpoints; `correlator` may read reference data and read and write rows in the `incidents` schema only. Services never use the superuser. Integration tests verify these denials |
| No public access | `CONNECT` is revoked from `PUBLIC`; only the service roles may connect |
| Credentials | Passwords come from environment variables (local development values are clearly marked and overridable; Kubernetes Secrets in production) and are never logged — connection errors omit the URL |
| PostgreSQL container | Runs as the image's non-root `postgres` user with a read-only filesystem, all capabilities dropped and `no-new-privileges` |

### Third-party services

| Control | Implementation |
|---|---|
| RPKI validation | Delegated to Routinator (NLnet Labs), a dedicated, widely deployed validator, rather than implemented in this codebase; image pinned by digest |
| Routinator container | Runs as the image's non-root user with a read-only filesystem, all capabilities dropped and `no-new-privileges`; writable only on its cache volume and `/tmp`; serves HTTP inside the compose network only (no published port) |
| Validator unavailable | The detector never blocks on RPKI: until validated data is available, origins are reported as RPKI `UNKNOWN`; a failed refresh keeps the previous data |
| MongoDB container | Runs as the image's non-root `mongodb` user with a read-only filesystem (data on a volume, `/tmp` in memory), all capabilities dropped and `no-new-privileges`; authentication on; image pinned by digest |
| MongoDB users | The root login is used only by the idempotent `mongo-init` setup job; the correlator has its own user with `readWrite` on the evidence databases only (`evidence`, `evidence_replay`, and `evidence_test` locally); connection errors omit the URI |
| Evidence integrity | Documents are validated by a JSON schema, and each carries a SHA-256 content hash that is also stored with the incident in PostgreSQL, so tampering or drift between the two stores is detectable |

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
| Known vulnerabilities in images | Trivy scan in CI; the build fails on HIGH or CRITICAL findings |
| Dependency hygiene | Versions pinned; new releases adopted only after they have been public for at least seven days |
| CI actions | Third-party GitHub Actions pinned to full commit SHAs |

## Planned

| Area | Control | When |
|---|---|---|
| Kafka | TLS, SASL authentication, per-service ACLs | Kubernetes deployment (Step 8) |
| Databases | Per-service logins for incidents and API data (reference data is already in place, see above) | correlator and API steps |
| API | OAuth 2.0 / JWT, role-based access control, rate limiting | API step |
