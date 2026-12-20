# ADR-0001: Use Kafka as the event backbone instead of direct database writes

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

- RIS Live is a continuous push stream. A 20-second sample measured **≈2,400 messages/s and ≈1.6 MB/s** — roughly 200 million messages and 140 GB of JSON per day ([measurement](../measurements/2026-12-18-ris-live-sample.md)).
- RIS Live **disconnects clients that read too slowly**. Whatever reads the WebSocket must never wait on downstream work such as parsing, enrichment, detection or database writes.
- Several independent processing stages consume the same data at different speeds and fail independently (normalisation, stateful detection, correlation and storage).
- Reproducibility is a core requirement: the same input must produce the same incident report, and detection rules must be re-run against recent data after a fix.
- Detection needs per-key ordering (per peer, per prefix, per network).

## Decision

Use **Apache Kafka (KRaft mode)** between every pipeline stage. The ingestor only reads the WebSocket and publishes unchanged messages to `routing.raw`; every later stage is a Kafka consumer group that scales by partitions. Retention is 24 hours on high-volume topics, which also covers the 8-hour MRT snapshot interval used to rebuild detector state on restart.

### Where scaling happens: one ingestor, many consumers

A WebSocket subscription behaves like a broadcast: every connected client receives its own full copy of the stream, and there is no mechanism that splits messages between clients. Several ingestor replicas on the full feed would therefore publish every message several times — more duplicates, not more throughput. One process is also more than enough: parsing a message's envelope costs ~1.8 µs, over 100× headroom at today's 2,500–4,500 messages/s.

So the **ingestor runs as a single replica**, and horizontal scaling starts at Kafka: in a consumer group each partition is assigned to exactly one pod, so adding normalizer, detector or correlator pods splits the work without duplicates. Availability relies on fast restarts; reconnect gaps are measured and can be backfilled from RIPE's MRT archives.

If requirements change, ingestion can scale without redesigning the pipeline:

| Need | Option | How it works |
|---|---|---|
| More throughput | Shard by collector | Each replica subscribes to a disjoint set of route collectors (RIS Live `host` filter); replicas receive different messages |
| Shorter gaps on pod failure | Active–passive | Two replicas; a Kubernetes Lease elects one leader, the standby takes over within seconds |
| No gaps on pod failure | Active–active + de-duplication | Two full-feed replicas; the normalizer drops duplicates using a deterministic event ID |

## Alternatives considered

| Option | Why not |
|---|---|
| Write directly from the ingestor to PostgreSQL/MongoDB | Couples the WebSocket reader to database latency → disconnections and data loss; storing ~140 GB/day of raw JSON is unnecessary; no replay or fan-out |
| In-process Go channels in a single binary | No durability across restarts, no independent scaling or failure isolation, no replay |
| Redis Streams | Memory-bound retention for this volume; weaker partitioned consumer-group model and ecosystem for replay |
| NATS JetStream | Viable, but Kafka's partition-keyed ordering, consumer-group rebalancing, offset-by-timestamp lookup and tooling (KEDA lag scaler) fit this workload more directly |
| Managed cloud queue (SQS / Pub/Sub) | No ordered replay of a time window by default; ties local development to a cloud provider |

## Consequences

- **Positive:** the ingestor stays fast and simple; stages scale and fail independently; any stage can be replayed from an offset or a timestamp; consumer lag is a clear, measurable health and autoscaling signal.
- **Negative / trade-offs:** an extra stateful system to operate; at-least-once delivery requires idempotent consumers; ordering must be designed per topic through keys ([kafka-topics.md](../kafka-topics.md)).
- **Follow-ups:** set partition counts from the 24-hour measurement in Step 1; document consumer commit strategy per component.
