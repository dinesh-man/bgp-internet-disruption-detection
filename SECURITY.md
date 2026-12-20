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
| Untrusted input | External feeds are size-limited (1 MiB per RIS Live message), only required fields are parsed, parsers are fuzz-tested, malformed input is counted and skipped |
| HTTP hardening | Read-header, read, write and idle timeouts; maximum header size |
| Errors and logs | Errors are wrapped with context; no secrets or credentials in logs |
| Configuration | Environment variables only; no secrets in the repository |
| Static analysis | `gosec` and other linters via golangci-lint |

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
| Databases | One database user per service, owning only its schema; read-only roles for readers | refdata and correlator steps |
| API | OAuth 2.0 / JWT, role-based access control, rate limiting | API step |
