# Kafka topics

Topics are named after the pipeline stage that produces them, so the flow reads in order: `routing.raw` → `routing.normalized` → `routing.anomalies`. Topics are created explicitly (auto-creation is disabled) with the partition count and retention below.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 400}}}%%
flowchart LR
    ING["ingestor"] --> T1[["routing.raw"]]
    T1 --> NOR["normalizer"]
    NOR --> T2[["routing.normalized"]]
    T2 --> DET["detector"]
    DET --> T3[["routing.anomalies"]]
    T3 --> COR["correlator"]
    NOR -.->|invalid records| T4[["routing.dlq"]]

    classDef kafka fill:#fff4e5,stroke:#e8590c,stroke-width:2px,color:#000
    class T1,T2,T3,T4 kafka
    linkStyle default stroke:#1c7ed6,stroke-width:2px
```

| Topic | Producer | Consumers | Key | Value | Retention | Status |
|---|---|---|---|---|---|---|
| `routing.raw` | ingestor | normalizer | collector + peer (e.g. `rrc13.ripe.net\|195.208.208.147`) | Original RIS Live JSON message, unchanged | 24 h | **Live** |
| `routing.normalized` | normalizer | detector | prefix (canonical form); peer state: written to every partition | Protobuf `routing.v1.RoutingEvent` ([contract](../proto/routing/v1/routing_event.proto)) — one route change per prefix, labelled with origin network and registered country, or one peer session change | 24 h | **Live** |
| `routing.dlq` | normalizer (and later others) | operators / reprocessing | original key | Original bytes + error headers | 7 days | **Live** |
| `routing.anomalies` | detector | correlator | origin ASN | Protobuf `routing.v1.Anomaly` ([contract](../proto/routing/v1/anomaly.proto)) — start or end of a visibility loss, origin change or sub-prefix origin for one prefix, with evidence; keyed by the affected (expected) origin | 7 days | **Live** |
| `routing.network-sizes` | detector | correlator | `<asn>/<detector partition>`, placed in the partition of `<asn>` | Protobuf `routing.v1.NetworkSize` ([contract](../proto/routing/v1/network_size.proto)) — how many prefixes a network normally originates, per detector partition | **Compacted**: latest value per key, kept indefinitely | **Live** |
| `incidents.events` | correlator (transactional outbox) | api (live stream), notifier | incident ID | Protobuf `incident.v1.IncidentEvent` | 7 days | Future work |

### `routing.network-sizes`: a table on a topic

Most topics carry **events** — every record matters, and old ones expire. Network sizes are a **table**: only the latest count per network matters, and a restarted correlator must be able to read all current values. That is what Kafka's **log compaction** is for: the topic keeps (at least) the latest record per key forever and deletes older ones.

- It cannot share a topic with anomalies: a topic has one cleanup policy, and compacting `routing.anomalies` would delete anomaly events that share a key (the network).
- Each detector instance only sees the prefixes of its own partitions, so it publishes a *partial* count per network; the key `<asn>/<detector partition>` keeps one latest count per network and partition, and the correlator sums them. Counts from snapshots more than 24 hours older than the newest are ignored.
- Records are placed in the partition of the key `<asn>` — the same partition as that network's anomalies (**co-partitioning**, the layout Kafka Streams uses to join a stream with a table). The table is small (~150,000 records), so each correlator instance currently reads all of it.

## Partitions and retention per environment

Retention is a topic setting, defined where topics are created — never in service code — so the same images run everywhere.

| Topic | Partitions | Local (compose `kafka-init`; the chart's `values-local.yaml`) | Production (the chart's `values.yaml`) |
|---|---|---|---|
| `routing.raw` | 6 | `retention.bytes` 256 MiB per partition (≈1.5 GiB total), `retention.ms` 6 h, `segment.bytes` 64 MiB | `retention.ms` 24 h, no size cap; broker disk sized from measured rate × 24 h × replication factor + headroom; alerts on disk usage and consumer lag |
| `routing.normalized` | 6 | Same as `routing.raw` | Same as `routing.raw` |
| `routing.dlq` | 1 | `retention.bytes` 64 MiB, `retention.ms` 7 days, `segment.bytes` 16 MiB | `retention.ms` 7 days; alert on any growth |
| `routing.anomalies` | 6 | `retention.bytes` 64 MiB per partition, `retention.ms` 7 days, `segment.bytes` 16 MiB | `retention.ms` 7 days (low volume) |
| `routing.network-sizes` | 6 (same as `routing.anomalies`) | `cleanup.policy=compact`, `segment.ms` 1 h (segments must roll before they can be compacted), `segment.bytes` 16 MiB | Same |
| `replay.raw`, `replay.normalized`, `replay.dlq`, `replay.anomalies`, `replay.network-sizes` | 1 each | Historical replays only ([validation](validation.md)): same formats as their `routing.*` counterparts. One partition so every run sees the same order. `retention.ms=-1` (records carry historical timestamps, which time-based retention would delete at once) with size caps of 4 GiB, 6 GiB, 64 MiB and 64 MiB; `replay.network-sizes` compacted | Not deployed; replays run on demand |

**Measured density:** `routing.normalized` takes about 0.6 MB/s on disk (≈65 bytes per event after compression), so the local 1.5 GiB cap holds under an hour and production needs about 50 GiB per day per replica. The detector does not rely on long retention: it restarts from its own checkpoints ([architecture](architecture.md#the-detector)).

Six partitions comfortably exceed today's rate (2,500–4,500 raw messages/s, about 2.3 prefixes each, so roughly 10,000 normalized events/s) and allow up to six instances of each consumer. At a size cap Kafka deletes the oldest segment; producers are never blocked. Usage can briefly exceed a cap by up to one segment per partition because deletion runs periodically (every 60 s locally) and removes whole segments.

## Why these keys

| Topic | Key | Guarantee it provides |
|---|---|---|
| `routing.raw` | collector + peer | All messages from one peer stay in order — needed because an announcement followed by a withdrawal must not be reordered |
| `routing.normalized` | prefix | All changes for one prefix go to the same detector instance, which owns that prefix's state |
| `routing.anomalies` | origin ASN | All anomalies for one network reach the same correlator instance, which aggregates them into one incident |
| `incidents.events` | incident ID | Updates for one incident are delivered in order |

Re-keying between stages is safe because each normalizer instance processes one peer's messages sequentially, so per-(peer, prefix) order is preserved into `routing.normalized`.

**Prefixes are keyed in canonical form.** RIS Live sometimes writes the same prefix differently (for example uncompressed IPv6, `2001:db8:0:0:0:0:0:0/32` instead of `2001:db8::/32`; about 8% of prefixes in a 200,000-message sample). The normalizer rewrites every prefix canonically before using it as the key; otherwise one prefix would be spread across partitions and detector instances.

**Peer session changes are broadcast.** When a peer's BGP session goes down, all routes learned from it disappear at once — which must not be mistaken for a disruption. Each detector instance owns only some prefixes, so the normalizer writes every peer up/down event to **every partition** of `routing.normalized`. Each detector instance then sees it in order with that peer's route changes on its own partitions.

## Record headers

| Header | Set by | Meaning |
|---|---|---|
| `source` | ingestor | `rislive` or `mrt` (replay) |
| `received_at` | ingestor | When the platform received the message (RFC 3339, UTC) |
| `schema` | every producer | Message type and version: `rislive.message.v1` on `routing.raw`, `routing.v1.RoutingEvent` on `routing.normalized` |
| `traceparent` | every producer (future work) | W3C trace context for OpenTelemetry |
| `error`, `failed_stage` | DLQ producers | Why and where processing failed |
| `source_topic`, `source_partition`, `source_offset` | DLQ producers | Where the original record can be found again |

## Event envelope

Every Protobuf message on `routing.normalized` and later topics carries:

| Field | Meaning |
|---|---|
| `event_id` | Deterministic ID — a hash of source, collector, peer, event time, action, prefix and AS path — so re-delivered or replayed copies of the same observation share it and duplicates can be detected |
| `source` | `rislive` or `mrt` |
| `collector`, `peer`, `peer_asn` | Which observation point reported it |
| `event_time` | When the BGP message was observed by the collector |
| `received_time` | When the platform received it |
| `source_ref` | Where the original can be found again (archive file and position, or live receive metadata) |

The Kafka key is part of the topic contract above and is not duplicated in the payload.

## Delivery semantics

- **At-least-once.** Consumers process each poll as a batch: partitions in parallel, then wait until all output is acknowledged by Kafka, then commit the batch's offsets. A crash between output and commit causes re-processing, never loss. Rebalances are blocked while a batch is in progress, so partitions cannot move mid-batch.
- **Idempotent consumers.** Duplicate records (same `event_id`) have no additional effect.
- **Poison messages** go to `routing.dlq` with error headers instead of blocking a partition.
- **Restarts lose nothing.** Each consumer group stores its position (offset) in Kafka. A restarted or redeployed pod continues from the last committed offset; messages that arrived meanwhile wait in Kafka. At most a few records are processed twice, which idempotent consumers absorb.

## Changing a contract safely

Messages are Protobuf, where each field is identified on the wire by its **number**, not its name. Old messages stay in Kafka (up to 24 hours), pods are replaced gradually during a rollout, and a rollout can be rolled back — so for a while, old and new versions of producers, consumers and data coexist. These rules keep every combination correct:

| Rule | Why |
|---|---|
| **Add fields with a new number** | Old consumers skip unknown fields; new consumers read them. Nothing breaks |
| **Never reuse a number; reserve removed ones** (`reserved 10; reserved "origin_country";`) | A reused number would make old messages and old pods be read with the new meaning — silently wrong data. The compiler then refuses reuse |
| **Never change a field's number or type** | Same reason; a breaking change needs a new package version (`routing.v2`) |
| **Treat every field as optional** | An absent field reads as its zero value (`""`, `0`); code treats that as "unknown", never as an error |
| **Deploy consumers before producers** | By the time a producer writes a new field, every consumer understands it, so no message is read by a consumer that ignores it ("expand, then contract") |
| **Replay only when past data must be re-processed** | Normal deployments need no replay (offsets). Replay deliberately — reset the consumer group's offset (data up to 24 hours old) or replay RIPE's MRT archives (older) — only to apply new logic to data that arrived before the change, and only for the affected period |

`buf lint` and `buf breaking` run in CI and block changes that violate the compatibility rules.
