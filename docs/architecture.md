# Architecture

This document describes the components, how data flows between them, who owns which data, and the engineering rules every component follows. Background: [concepts](concepts.md) · [data sources](data-sources.md) · [Kafka topics](kafka-topics.md) · [ADRs](adr/).

## 1. Context

```mermaid
flowchart LR
    subgraph External
        RIS[RIPE RIS Live]
        ARCH[RIPE MRT archives]
        RIR[RIR delegation files]
        ASN[AS names source]
        RPKI[RPKI repositories]
    end
    subgraph Platform["Platform · Go · Kafka · PostgreSQL · MongoDB"]
        P[Detection pipeline]
    end
    USERS[Researchers · journalists ·<br/>digital-rights investigators ·<br/>network operators]
    RIS --> P
    ARCH --> P
    RIR --> P
    ASN --> P
    RPKI -->|via Routinator| P
    P -->|incident reports, API, alerts| USERS
```

## 2. Pipeline

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 400}}}%%
flowchart LR
    RIS["RIS Live<br/>live stream"] --> ING["ingestor"]
    UPD["RIS MRT updates<br/>historical replay"] --> ING

    subgraph KAFKA["Apache Kafka"]
        T1[["routing.raw"]]
        T2[["routing.normalized"]]
        T3[["routing.anomalies"]]
    end

    ING --> T1
    T1 --> NOR["normalizer"]
    NOR --> T2
    T2 --> DET["detector"]
    DET --> T3
    T3 --> COR["correlator"]

    SNAP["RIS MRT snapshot<br/>bview"] -.-> DET
    RPKI["Routinator<br/>RPKI validation"] -.-> DET

    subgraph PG["PostgreSQL"]
        PGR["refdata schema<br/>countries · network names"]
        PGI["incidents schema<br/>incidents · timelines"]
    end

    subgraph MG["MongoDB"]
        MGE["evidence"]
    end

    RIR["RIR files<br/>AS names"] --> REF["refdata<br/>daily job"]
    REF --> PGR
    NOR -.->|lookup| PGR
    COR --> PGI
    COR --> MGE
    COR ~~~ PGR

    style KAFKA fill:#fff4e5,stroke:#e8590c,stroke-width:2px,color:#000
    style PG fill:#e7f5ff,stroke:#1971c2,stroke-width:2px,color:#000
    style MG fill:#ebfbee,stroke:#2f9e44,stroke-width:2px,color:#000
    classDef inner fill:#ffffff,stroke:#495057,color:#000
    class T1,T2,T3,PGR,PGI,MGE inner
    linkStyle default stroke:#1c7ed6,stroke-width:2px
    linkStyle 15 stroke:none
```

Solid arrows show the main data flow through Kafka; dotted arrows show lookups and startup data that deliberately bypass Kafka.

### Event flow through Kafka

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

**Planned (Step 7):** `api` reads incidents (PostgreSQL) and evidence (MongoDB) read-only and publishes incident changes to the `incidents.events` topic through a transactional outbox; `notifier` consumes that topic and delivers webhooks.

## 3. Components

Each component has one name used everywhere: `cmd/<name>` (program), `internal/<name>` (logic), container image and Kubernetes workload.

| Component | Runs as | Consumes | Produces | State | Scales by |
|---|---|---|---|---|---|
| **ingestor** | Deployment, 1 replica (live) · Job (replay) | RIS Live WebSocket or MRT update files | `routing.raw` | None | Single replica by design; if ever needed, shard by collector subscription ([ADR-0001](adr/0001-why-kafka.md#where-scaling-happens-one-ingestor-many-consumers)) |
| **refdata** | CronJob (daily) | RIR delegation files, AS names | Postgres schema `refdata` | None | — |
| **normalizer** | Deployment | `routing.raw`, reference data (read-only) | `routing.normalized`, `routing.dlq` | Reference data cached in memory | Kafka partitions |
| **detector** | Deployment (stateful) | `routing.normalized`, RIS snapshots, Routinator (RPKI) | `routing.anomalies` | Routing state in memory; checkpoints in Postgres schema `detector` | Kafka partitions |
| **correlator** | Deployment (stateful) | `routing.anomalies` | Postgres schema `incidents`, MongoDB evidence, reports | Per-network/country baselines | Kafka partitions |
| **api** *(planned)* | Deployment | Incidents and evidence (read-only) | REST, WebSocket; `incidents.events` via outbox | None | Replicas |
| **notifier** *(planned)* | Deployment | `incidents.events` | Webhook deliveries | Delivery attempts | Kafka partitions |

Third-party containers: Kafka (KRaft mode), PostgreSQL, MongoDB, Routinator.

### Why these boundaries

- **ingestor is tiny, stateless and runs as one pod** — RIS Live disconnects slow readers, so it only reads, stamps and publishes. A WebSocket subscription is a broadcast: every connected client receives every message, so extra replicas would add duplicates, not throughput. One process has over 100× headroom; horizontal scaling starts at Kafka, where consumer groups split partitions between pods ([ADR-0001](adr/0001-why-kafka.md#where-scaling-happens-one-ingestor-many-consumers)).
- **normalizer is separate** — parsing, splitting and enrichment scale independently without ever slowing the ingestor. It keeps the reference data (~47 MiB for ~460,000 entries) in memory, looks up each prefix's registered country by longest-prefix match ("the most specific registered block containing this prefix") and swaps in a new snapshot atomically when the refdata job loads new data, so lookups never wait for a lock or a database round-trip. On one CPU core it processes about 70,000 raw messages/s while catching up on a backlog — more than 15× the live rate.
- **detector holds large in-memory state** — for every prefix, which full-table peers see it now and which saw it in the baseline, stored as bitsets (one bit per peer). Each instance holds only the prefixes of the Kafka partitions it owns. It saves that state to PostgreSQL as checkpoints so restarts are fast; it never uses the database as an event log ([detector](#the-detector)).
- **`routing.anomalies` re-keys from prefix to network** — the detector must see every update for a prefix in one place, the correlator every anomaly for a network. A network's prefixes are spread across all partitions, so merging the two would make results depend on how many pods run; the topic is the re-shuffle between the two keys.
- **correlator is the only writer of incidents and evidence** — if a database is slow, only the correlator waits; detection keeps running.
- **refdata is a batch job** — reference data changes daily, so it is not a long-running service. It downloads all sources in parallel, validates everything, then replaces the data in one transaction; any failure leaves the previous data untouched ([data-sources.md](data-sources.md#how-a-load-works)).

## 4. Key design problems

| Problem | Approach | ADR |
|---|---|---|
| Never lose live data | Non-blocking ingestor with bounded buffer and asynchronous Kafka producer; reconnect gaps measured | [0001](adr/0001-why-kafka.md) |
| Ordering | `routing.raw` keyed by collector + peer (per-peer order); re-keyed by canonical prefix, then by origin ASN. Each stage preserves the order it needs | [kafka-topics.md](kafka-topics.md#why-these-keys) |
| Event time vs arrival time | Detection rules run on the BGP message timestamp (a per-partition watermark), so replaying the same events gives the same anomalies | [detector](#the-detector) |
| Starting state | Restart from the latest checkpoint (≤10 min old) and replay Kafka from its position; first start from the latest RIS snapshot plus Kafka from the snapshot time | [detector](#the-detector) |
| Memory footprint | Per-prefix peer bitsets counting only full-table peers, laid out as parallel arrays: ~1.56 M prefixes in a few hundred MB, split across pods | [detector](#the-detector) |
| Peer session resets | Peer up/down events (RIS `STATE` messages) are written to every partition of `routing.normalized`, so each detector instance can tell one peer going down from real visibility loss | [kafka-topics.md](kafka-topics.md#why-these-keys) |
| Duplicates and retries | At-least-once delivery, idempotent consumers, dead-letter topic | planned |
| Reproducibility | Reports record source files/offsets, rule versions and a content hash; replay must reproduce the hash | planned |

## 5. Data ownership

One PostgreSQL server and one MongoDB server, with **one schema per owner** and **exactly one writer per schema**. Readers use read-only database roles.

**Schema changes are a deployment step, not part of any service.** All PostgreSQL schemas, tables and grants live in one numbered sequence in [`migrations/`](../migrations/) and are applied by the one-shot `migrate` job (the goose CLI in a small image built from the same Dockerfile) before services start — a Helm pre-install/pre-upgrade Job in production. goose records the last applied version in `goose_db_version`: a new database gets every file, an existing one only the files numbered higher than its current version. Only the `migrator` login owns the database and may change the schema; service logins can read and write rows but cannot create, alter or drop anything. Logins and passwords are created by the idempotent one-shot `db-logins` step on every start ([deploy/postgres-logins.sh](../deploy/postgres-logins.sh) locally; provisioned by infrastructure in production), so adding a login never requires recreating the database.

| Data | Store | Owner (only writer) | Read-only readers |
|---|---|---|---|
| Reference data: `address_blocks`, `networks`, `load_runs` | Postgres `refdata` | refdata (login `refdata`) | normalizer (login `normalizer`, role `refdata_reader`) |
| Incidents, timelines | Postgres `incidents` | correlator | api, notifier |
| Evidence documents | MongoDB `evidence` | correlator | api |
| Users, roles, watchlists | Postgres `api` | api | notifier |
| Routing state | Memory | detector | — |
| Detector checkpoints (rebuildable) | Postgres `detector` (UNLOGGED table) | detector (login `detector`) | — |

## The detector

The detector keeps, for every prefix, a live picture of which peers can see it and through which origin network, and reports when most of them stop seeing it (visibility loss), when another network takes over a prefix (origin change), or when another network announces a piece of someone's block (sub-prefix origin).

**Measured on the real data** (all 23 active RIS collectors): one snapshot set is 3.4 GB compressed and is published every 8 hours (00:00, 08:00, 16:00 UTC); it lists 1.56 million prefixes and 455 million routes from 1,392 peers. Only **616 peers see (nearly) the full table**, and only they count for visibility — a peer that sees a few hundred prefixes would distort "seen by 310 of 320 peers".

**State.** Per prefix: a *baseline* bitset (which full-table peers saw it in the snapshot), a *now* bitset (which see it currently) and the origin AS; one shared bitset says which peers' sessions are up. Visibility is `count(now ∧ up) / count(baseline ∧ up)`, so peers or whole collectors going down never look like a disruption. Prefixes are placed in Kafka partitions with the same hash as the producer, and each instance keeps only its partitions' prefixes.

**Visibility-loss rule** (configurable). A prefix normally seen by at least 50 full-table peers that stays below 50% of its baseline for 60 seconds produces a `STARTED` anomaly; once back above 80% for 60 seconds, an `ENDED` anomaly with the same ID. The gap between the two thresholds stops a prefix hovering around one value from flapping. Anomalies carry the evidence (peer counts, times, snapshot time, thresholds, rule version, source offset) and are keyed by origin AS — the network affected.

**Origin rules** (configurable).
- *Expected origins:* each prefix's origin in the snapshot is expected; further origins already present in the snapshot (anycast, multi-homing) are known and never reported. Only unexpected origins are tracked, each with a small bitset of the peers using it, so the common single-origin case costs nothing extra.
- *Origin change:* for a prefix normally seen by at least 50 full-table peers (as for visibility — with fewer, its usual origin is not known reliably), an unexpected origin used by at least 10 full-table peers **and** at least 20% of the prefix's baseline peers for 60 seconds starts an `ORIGIN_CHANGE` anomaly; it ends once it falls below that for 60 seconds.
- *Sub-prefix origin:* a prefix that was not in the snapshot but falls inside a less specific snapshot prefix expects that prefix's origin. Another origin, used by at least 10 peers and 20% of the family's full-table peers for 60 seconds, starts a `SUBPREFIX_ORIGIN` anomaly. Only real, widely seen blocks count as covering prefixes — at least /8 for IPv4 and /16 for IPv6, seen by at least 50 full-table peers — because some peers announce huge aggregates such as `2000::/3` (seen in the live data), which would make every new prefix look like a piece of someone else's block. The covering prefix usually belongs to another partition, so every instance keeps a compact table of **all** snapshot prefixes with their origin and peer count, saved once per snapshot with the checkpoints (about 10 MB compressed).
- *Two legitimate cases are never reported:* (1) the new origin is **RPKI-valid** for the prefix — the address holder authorised it; (2) the **expected origin appears in the route's AS path** — the new origin is a customer reaching the Internet through it, which is how ISPs announce their customers' blocks. Every origin anomaly records both checks and the RPKI result (`VALID`, `INVALID`, `NOT_FOUND`, or `UNKNOWN` while the validator syncs); suppressed cases are counted in `detector_origin_suppressed_total`. Plain-language examples: [concepts](concepts.md#scenario-b--someone-else-announces-airtels-or-your-banks-addresses-a-hijack).
- *First live results:* in the first minutes after a rebuild, the two legitimate-case checks held back about 90% of unexpected origins (271 RPKI-valid, 15 customers vs 31 reported). Most remaining reports were pairs of AS numbers of the same organisation (for example AS9316 and AS9950, both DACOM); the detector deliberately holds no network names, so recognising such sibling networks is left to the correlator, which has the registered organisation names.
- *RPKI data:* the [Routinator](https://routinator.docs.nlnetlabs.nl/) container validates the signed RPKI data from the five registries (first sync measured at 17 minutes, ~600 MiB memory, 2.8 GB cache, 961,517 records). The detector reads its 30 MB CSV export line by line every 10 minutes (skipped when unchanged) into an in-memory table, and validates per RFC 6811.

**Starting and restarting.**
- *Checkpoints:* every 10 minutes, and when partitions are revoked or the service stops, each partition's state and Kafka position are saved, zstd-compressed, to an UNLOGGED PostgreSQL table — rebuildable data that does not need the write-ahead log. A restart loads the checkpoint and replays only the minutes since.
- *First start, or no usable checkpoint:* snapshots are downloaded in full to a cache volume (a streamed 400 MB download was seen to break mid-file), parsed twice in parallel (count each peer's routes to find full-table peers, then build the owned partitions), and Kafka is replayed from the snapshot time. If Kafka no longer holds everything since the snapshot — locally it keeps under an hour of `routing.normalized` — the partition is marked *warming up* and its anomalies say so.
- *New snapshot (every 8 h):* the state is rebuilt from it and Kafka replayed from its time, which also makes warming-up partitions exact; open anomalies keep their old baseline so a snapshot taken during an outage does not hide it.
- *Step 6 follow-up:* RIPE's 5-minute update files will fill the gap between snapshot and Kafka on a first start, removing the warm-up.

**Measured locally** (one instance owning all 6 partitions): 1.56 million prefixes from 617 full-table peers, about 260,000 per partition; heap 0.5–1 GiB; about 83 ns and no allocations per applied event. First start took 7 minutes including the snapshot download (RIPE serves about 3 MB/s and drops long transfers, so downloads resume with HTTP range requests). A checkpoint round is **about 11 MB** (1.8 MB per partition, zstd-compressed). Locally, loading the checkpoints took about a second; the detector then replays the events since the last save (none after a clean shutdown, up to the 10-minute interval after a crash) at about 240,000 events/s measured, so ten minutes of events take roughly 25 seconds. In Kubernetes, pod scheduling, image pull and the consumer-group rebalance come on top — expect a restart of roughly half a minute to a couple of minutes, independent of the snapshot.

## 6. Engineering rules

| Area | Rule |
|---|---|
| Communication | Components talk only through Kafka topics (or an explicitly defined API) |
| Imports | A component never imports another component's package — enforced by `depguard` in [.golangci.yml](../.golangci.yml) |
| Shared code | Only `internal/domain` (stable domain types) and `internal/platform` (plumbing) |
| Contracts | Versioned Protobuf messages in `proto/`; `buf lint` and `buf breaking` in CI ([ADR-0003](adr/0003-protobuf-without-schema-registry.md)) |
| Delivery | At-least-once; every consumer is idempotent |
| Ordering | Defined per topic by its message key ([kafka-topics.md](kafka-topics.md)) |
| Configuration | Environment variables, validated per component at startup |
| Lifecycle | Every component handles SIGTERM: stop intake, drain in-flight work, commit offsets, close connections |
| Observability | Structured logs (`slog`), Prometheus metrics, OpenTelemetry traces propagated through Kafka headers |
| Deployment | Every program builds into its own image and deploys independently |
| Data | Single writer per schema; no component writes another component's data |
| Security | Containers run non-root with a read-only filesystem, no Linux capabilities and no privilege escalation; untrusted input is size-limited, minimally parsed and fuzz-tested; HTTP servers set timeouts; dependencies and images are scanned in CI — see [SECURITY.md](../SECURITY.md) |

## 7. Repository layout

```
cmd/<component>/main.go     wiring only: config, dependencies, run, graceful shutdown
internal/<component>/       component logic; flat files, same name as in cmd/
internal/domain/            shared domain types (Prefix, ASN, RouteUpdate, Incident)
internal/platform/          shared plumbing: config, lifecycle, health, telemetry
internal/platform/kafka/    } separate packages only because they pull heavy
internal/platform/postgres/ } dependencies that not every component needs
internal/platform/mongo/    }
internal/platform/mrt/      }
proto/<name>/v1/            Kafka message contracts and generated Go code
migrations/                 PostgreSQL schema changes for the whole platform, one numbered sequence
e2e/                        cross-component end-to-end and replay tests
deploy/                     Dockerfile, compose.yaml, Helm chart
docs/                       this documentation
```

Subfolders inside a component exist only for `testdata/` (fixtures).

## 8. Testing

| Type | Location | Command |
|---|---|---|
| Unit, fuzz, benchmark | `*_test.go` next to the code | `make test` |
| Fixtures | `<package>/testdata/` | — |
| Integration (against the compose Kafka, PostgreSQL and MongoDB) | `<package>/integration_test.go`, build tag `integration` | `make up`, then `make dev-test-integration` (migrates the `bgp_test` database first) |
| End-to-end and historical replay | `e2e/` | added with the replay step |

Large MRT archives are never committed; tests record their source URLs and checksums.

## 9. Development and deployment

- **Development:** fully containerised — a dev container with the pinned Go toolchain, golangci-lint, buf, govulncheck and goose, plus infrastructure containers, all in [deploy/compose.yaml](../deploy/compose.yaml) ([ADR-0004](adr/0004-containerised-development.md)).
- **Images:** one multi-stage [Dockerfile](../deploy/Dockerfile); each program becomes its own small runtime image, and the `migrate` target packages the goose CLI with `migrations/`.
- **Start-up order:** PostgreSQL → `migrate` → services that use the database; Kafka → `kafka-init` (topics) → services that use Kafka.
- **Kubernetes (Step 8):** one Helm chart with a template per component; KEDA scales consumers on Kafka consumer lag.
