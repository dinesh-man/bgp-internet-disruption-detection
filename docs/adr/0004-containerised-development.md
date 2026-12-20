# ADR-0004: Containerised development environment

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

The project needs a Go toolchain, golangci-lint, buf and protoc-gen-go, plus Kafka, PostgreSQL, MongoDB and Routinator. Installing these on a developer laptop drifts over time, pollutes the host and makes "works on my machine" problems likely. CI must use the same tool versions as local development.

## Decision

All development runs in containers defined in [`deploy/compose.yaml`](../../deploy/compose.yaml):

- A **`dev` service** built from the `dev` stage of [`deploy/Dockerfile`](../../deploy/Dockerfile): pinned Go toolchain plus pinned golangci-lint, buf, protoc-gen-go and govulncheck. The repository is bind-mounted; Go module, build and lint caches live in named volumes.
- **Infrastructure services** (Kafka now; PostgreSQL, MongoDB and Routinator as components need them) on the same compose network, so integration tests reach them by service name (e.g. `kafka:9092`).
- The Makefile runs Go targets inside the dev container from the host with `make dev-<target>`.

The only host requirements are Docker and git. Tool versions are pinned in the Dockerfile and in CI and updated deliberately (releases at least seven days old).

## Alternatives considered

| Option | Why not |
|---|---|
| Tools installed on the host | Version drift, host pollution, inconsistent with CI |
| VS Code Dev Containers only | Ties the workflow to one editor; compose works from any terminal and in CI |
| Nix / asdf | Powerful, but another toolchain to learn and maintain for a single-language project |

## Consequences

- **Positive:** reproducible tooling; clean host; one command to start; easy to discard and rebuild.
- **Negative / trade-offs:** first image build takes a few minutes; bind-mount file I/O on macOS is slower than native (mitigated by cache volumes).
- **Follow-ups:** keep CI tool versions in sync with the Dockerfile when upgrading.
