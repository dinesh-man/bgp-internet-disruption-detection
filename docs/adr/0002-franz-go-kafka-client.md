# ADR-0002: Use franz-go as the Kafka client

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

Every component produces to or consumes from Kafka. The client must support high-throughput asynchronous production, consumer groups with cooperative rebalancing, manual offset commits (commit only after output is durable), offset lookup by timestamp (replay a time window), idempotent producers and, later, transactions. Images should be small static binaries built without native dependencies.

## Decision

Use [`github.com/twmb/franz-go`](https://github.com/twmb/franz-go), a pure-Go Kafka client, wrapped by a thin shared package in `internal/platform/kafka` for client construction, instrumentation and header propagation. Each component keeps its own processing and commit logic.

## Alternatives considered

| Option | Why not |
|---|---|
| `confluent-kafka-go` (librdkafka) | Mature, but requires cgo and a native library → larger images, cross-compilation friction, harder debugging |
| `segmentio/kafka-go` | Pure Go and simple, but fewer advanced features (cooperative rebalancing, transactions) and a slower release cadence |
| `IBM/sarama` | Pure Go, but a more complex API with historically more consumer-group pitfalls |

## Consequences

- **Positive:** static `CGO_ENABLED=0` builds and distroless images; full protocol feature set; good performance; idiomatic Go API.
- **Negative / trade-offs:** smaller community than librdkafka-based clients; the team must understand its batching and commit options well.
- **Follow-ups:** pin a release at least seven days old when it is first added (Step 1).
