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
| `routing.normalized` | normalizer | detector | prefix | Protobuf `routing.v1.RouteUpdate` — one prefix per record, labelled with origin ASN, network name and country | 24 h | Step 3 |
| `routing.dlq` | normalizer (and later others) | operators / reprocessing | original key | Original bytes + error headers | 7 days | Step 3 |
| `routing.anomalies` | detector | correlator | origin ASN | Protobuf `routing.v1.Anomaly` with attached evidence | 7 days | Step 4 |
| `incidents.events` | api (transactional outbox) | notifier | incident ID | Protobuf `incident.v1.IncidentEvent` | 7 days | Step 7 |

## Partitions and retention per environment

Retention is a topic setting, defined where topics are created — never in service code — so the same images run everywhere.

| Topic | Partitions | Local (compose `kafka-init`) | Production (Helm topic definitions, Step 8) |
|---|---|---|---|
| `routing.raw` | 6 | `retention.bytes` 256 MiB per partition (≈1.5 GiB total), `retention.ms` 6 h, `segment.bytes` 64 MiB | `retention.ms` 24 h, no size cap; broker disk sized from measured rate × 24 h × replication factor + headroom; alerts on disk usage and consumer lag |

Six partitions comfortably exceed today's rate (2,500–4,500 msg/s, one producer) and allow up to six normalizer instances. At a size cap Kafka deletes the oldest segment; producers are never blocked. Usage can briefly exceed a cap by up to one segment per partition because deletion runs periodically (every 60 s locally) and removes whole segments.

## Why these keys

| Topic | Key | Guarantee it provides |
|---|---|---|
| `routing.raw` | collector + peer | All messages from one peer stay in order — needed because an announcement followed by a withdrawal must not be reordered |
| `routing.normalized` | prefix | All changes for one prefix go to the same detector instance, which owns that prefix's state |
| `routing.anomalies` | origin ASN | All anomalies for one network reach the same correlator instance, which aggregates them into one incident |
| `incidents.events` | incident ID | Updates for one incident are delivered in order |

Re-keying between stages is safe because each normalizer instance processes one peer's messages sequentially, so per-(peer, prefix) order is preserved into `routing.normalized`.

## Record headers

| Header | Set by | Meaning |
|---|---|---|
| `source` | ingestor | `rislive` or `mrt` (replay) |
| `received_at` | ingestor | When the platform received the message (RFC 3339, UTC) |
| `schema` | every producer | Message type and version: `rislive.message.v1` on `routing.raw`, e.g. `routing.v1.RouteUpdate` downstream |
| `traceparent` | every producer | W3C trace context for OpenTelemetry |
| `error`, `failed_stage` | DLQ producers | Why and where processing failed |

## Event envelope

Every Protobuf message on `routing.normalized` and later topics carries:

| Field | Meaning |
|---|---|
| `event_id` | Deterministic ID (derived from source reference) so duplicates can be detected |
| `source` | `rislive` or `mrt` |
| `collector`, `peer`, `peer_asn` | Which observation point reported it |
| `event_time` | When the BGP message was observed by the collector |
| `received_time` | When the platform received it |
| `source_ref` | Where the original can be found again (archive file and position, or live receive metadata) |

The Kafka key is part of the topic contract above and is not duplicated in the payload.

## Delivery semantics

- **At-least-once.** Consumers commit offsets only after their output is durably produced or stored.
- **Idempotent consumers.** Duplicate records (same `event_id`) have no additional effect.
- **Poison messages** go to `routing.dlq` with error headers instead of blocking a partition.
