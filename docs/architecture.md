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

**Serving:** `api` reads incidents (PostgreSQL) and evidence (MongoDB) with read-only logins and serves them over a contract-first REST API ([api.md](api.md)). *Future work:* the correlator publishes incident changes to `incidents.events` through a transactional outbox; the API streams them to browsers (Server-Sent Events) and `notifier` delivers them as signed webhooks.

## 3. Components

Each component has one name used everywhere: `cmd/<name>` (program), `internal/<name>` (logic), container image and Kubernetes workload.

| Component | Runs as | Consumes | Produces | State | Scales by |
|---|---|---|---|---|---|
| **ingestor** | Deployment, 1 replica (live) · Job (replay) | RIS Live WebSocket or MRT update files | `routing.raw` | None | Single replica by design; if ever needed, shard by collector subscription ([ADR-0001](adr/0001-why-kafka.md#where-scaling-happens-one-ingestor-many-consumers)) |
| **refdata** | CronJob (daily) | RIR delegation files, AS names | Postgres schema `refdata` | None | — |
| **normalizer** | Deployment | `routing.raw`, reference data (read-only) | `routing.normalized`, `routing.dlq` | Reference data cached in memory | Kafka partitions |
| **detector** | StatefulSet (own snapshot cache per pod) | `routing.normalized`, RIS snapshots, Routinator (RPKI) | `routing.anomalies` | Routing state in memory; checkpoints in Postgres schema `detector` | Kafka partitions |
| **correlator** | Deployment (stateful) | `routing.anomalies`, `routing.network-sizes`, reference data (read-only) | Postgres schema `incidents` (with reports); MongoDB `evidence` ([ADR-0005](adr/0005-postgresql-incidents-mongodb-evidence.md)) | Open incidents in Postgres; network sizes and names in memory | Kafka partitions |
| **api** | Deployment | Incidents and evidence (read-only logins); tokens from Keycloak | REST API (OpenAPI contract, Swagger UI); evidence exports (Postgres `api`, MongoDB `exports`); *future:* SSE stream | Export jobs in Postgres | Replicas (export workers share the queue) |
| **notifier** *(planned)* | Deployment | `incidents.events` | Webhook deliveries | Delivery attempts | Kafka partitions |

Third-party containers: Kafka (KRaft mode), PostgreSQL, MongoDB, Routinator, Keycloak (identity), and Mailpit locally (catches e-mail).

### Why these boundaries

- **ingestor is tiny, stateless and runs as one pod** — RIS Live disconnects slow readers, so it only reads, stamps and publishes. A WebSocket subscription is a broadcast: every connected client receives every message, so extra replicas would add duplicates, not throughput. One process has over 100× headroom; horizontal scaling starts at Kafka, where consumer groups split partitions between pods ([ADR-0001](adr/0001-why-kafka.md#where-scaling-happens-one-ingestor-many-consumers)).
- **normalizer is separate** — parsing, splitting and enrichment scale independently without ever slowing the ingestor. It keeps the reference data (~47 MiB for ~460,000 entries) in memory, looks up each prefix's registered country by longest-prefix match ("the most specific registered block containing this prefix") and swaps in a new snapshot atomically when the refdata job loads new data, so lookups never wait for a lock or a database round-trip. On one CPU core it processes about 70,000 raw messages/s while catching up on a backlog — more than 15× the live rate.
- **detector holds large in-memory state** — for every prefix, which full-table peers see it now and which saw it in the baseline, stored as bitsets (one bit per peer). Each instance holds only the prefixes of the Kafka partitions it owns. It saves that state to PostgreSQL as checkpoints so restarts are fast; it never uses the database as an event log ([detector](#the-detector)).
- **`routing.anomalies` re-keys from prefix to network** — the detector must see every update for a prefix in one place, the correlator every anomaly for a network. A network's prefixes are spread across all partitions, so merging the two would make results depend on how many pods run; the topic is the re-shuffle between the two keys.
- **correlator is the only writer of incidents and evidence** — if a database is slow, only the correlator waits; detection keeps running ([correlator](#the-correlator)).
- **Network sizes travel over Kafka, not a shared table** — the detector knows each network's normal prefix count from the snapshot; it publishes it to the log-compacted `routing.network-sizes` topic instead of a table the correlator reads, keeping the rule that services communicate only through Kafka.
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
| Duplicates and retries | At-least-once delivery, idempotent consumers (deterministic event and anomaly IDs, upserts), dead-letter topic | [kafka-topics.md](kafka-topics.md#delivery-semantics) |
| Reproducibility | Reports record source offsets, rule versions and a content hash; rules apply at exact event times; replaying the same history reproduces every incident's hash — verified on Egypt 2011, YouTube 2008 and Facebook 2021 | [validation.md](validation.md) |

## 5. Data ownership

One PostgreSQL server and one MongoDB server, with **one schema per owner** and **exactly one writer per schema**. Readers use read-only database roles.

**Schema changes are a deployment step, not part of any service.** All PostgreSQL schemas, tables and grants live in one numbered sequence in [`migrations/`](../migrations/) and are applied by the one-shot `migrate` program ([`cmd/migrate`](../cmd/migrate/), the goose library with the migrations built in) before services start — a Job on every install and upgrade in Kubernetes, where services wait until their release's migrations are applied. goose records the last applied version in `goose_db_version`: a new database gets every file, an existing one only the files numbered higher than its current version. Only the `migrator` login owns the database and may change the schema; service logins can read and write rows but cannot create, alter or drop anything. Logins and passwords are created by the idempotent one-shot `db-logins` step on every start ([deploy/helm/bgp/files/postgres-logins.sh](../deploy/helm/bgp/files/postgres-logins.sh) locally; provisioned by infrastructure in production), so adding a login never requires recreating the database.

| Data | Store | Owner (only writer) | Read-only readers |
|---|---|---|---|
| Reference data: `address_blocks`, `networks`, `load_runs` | Postgres `refdata` | refdata (login `refdata`) | normalizer, correlator (role `refdata_reader`) |
| Incidents and their anomalies (timeline) | Postgres `incidents` | correlator (login `correlator`) | api, notifier |
| Evidence documents (one per incident, content hash, 1-year TTL) | MongoDB `evidence` | correlator (user `correlator`) | api |
| Network sizes (latest per network and detector partition) | Kafka `routing.network-sizes` (compacted) | detector | correlator |
| Export jobs (owner = token subject) | Postgres `api` | api (login `api`) | — |
| Export results (chunks, 7-day TTL) | MongoDB `exports` | api (user `api`) | — |
| Users, passkeys, clients, roles | Keycloak (its own Postgres database `keycloak`) | Keycloak | — (the API sees only tokens) |
| Routing state | Memory | detector | — |
| Detector checkpoints (rebuildable) | Postgres `detector` (UNLOGGED table) | detector (login `detector`) | — |

## The detector

The detector keeps, for every prefix, a live picture of which peers can see it and through which origin network, and reports when most of them stop seeing it (visibility loss), when another network takes over a prefix (origin change), or when another network announces a piece of someone's block (sub-prefix origin).

**Measured on the real data** (all 23 active RIS collectors): one snapshot set is 3.4 GB compressed and is published every 8 hours (00:00, 08:00, 16:00 UTC); it lists 1.56 million prefixes and 455 million routes from 1,392 peers. Only **616 peers see (nearly) the full table**, and only they count for visibility — a peer that sees a few hundred prefixes would distort "seen by 310 of 320 peers". A full-table peer sees at least 90% of the **10th-largest** table, not the largest: replaying February 2008 showed one peer exporting 488,957 IPv4 prefixes, twice everyone else's ~250,000, which left a single "full-table" peer and nothing detectable (today the choice changes 320 IPv4 full-table peers to 321).

**State.** Per prefix: a *baseline* bitset (which full-table peers saw it in the snapshot), a *now* bitset (which see it currently) and the origin AS; one shared bitset says which peers' sessions are up. Visibility is `count(now ∧ up) / count(baseline ∧ up)`, so peers or whole collectors going down never look like a disruption. Prefixes are placed in Kafka partitions with the same hash as the producer, and each instance keeps only its partitions' prefixes.

**Visibility-loss rule** (configurable). A prefix normally seen by at least 50 full-table peers that stays below 50% of its baseline for 60 seconds produces a `STARTED` anomaly; once back above 80% for 60 seconds, an `ENDED` anomaly with the same ID. The gap between the two thresholds stops a prefix hovering around one value from flapping. Anomalies carry the evidence (peer counts, times, snapshot time, thresholds, rule version, source offset) and are keyed by origin AS — the network affected.

**Exact rule timing.** Each 60-second hold ends at a scheduled moment (a min-heap of deadlines); before every event, the holds that ended by its time are applied at the exact second they ended, and ties are broken by prefix. Replays showed why: evaluating once per batch of Kafka records made the result depend on where batches happened to end — a prefix recovering after 62 seconds could, or could not, have produced an anomaly — and two runs of the same history differed. With several snapshot origins for a prefix (anycast, multi-homing) all are expected and the lowest AS number is the one reported, so nothing depends on the order snapshot files are read.

**Origin rules** (configurable).
- *Expected origins:* each prefix's origin in the snapshot is expected; further origins already present in the snapshot (anycast, multi-homing) are known and never reported. Only unexpected origins are tracked, each with a small bitset of the peers using it, so the common single-origin case costs nothing extra.
- *Origin change:* for a prefix normally seen by at least 50 full-table peers (as for visibility — with fewer, its usual origin is not known reliably), an unexpected origin used by at least 10 full-table peers **and** at least 20% of the prefix's baseline peers for 60 seconds starts an `ORIGIN_CHANGE` anomaly; it ends once it falls below that for 60 seconds.
- *Sub-prefix origin:* a prefix that was not in the snapshot but falls inside a less specific snapshot prefix expects that prefix's origin. Another origin, used by at least 10 peers and 20% of the family's full-table peers for 60 seconds, starts a `SUBPREFIX_ORIGIN` anomaly. Only real, widely seen blocks count as covering prefixes — at least /8 for IPv4 and /16 for IPv6, seen by at least 50 full-table peers — because some peers announce huge aggregates such as `2000::/3` (seen in the live data), which would make every new prefix look like a piece of someone else's block. The covering prefix usually belongs to another partition, so every instance keeps a compact table of **all** snapshot prefixes with their origin and peer count, saved once per snapshot with the checkpoints (about 10 MB compressed).
- *Two legitimate cases are never reported:* (1) the new origin is **RPKI-valid** for the prefix — the address holder authorised it; (2) the **expected origin appears in the route's AS path** — the new origin is a customer reaching the Internet through it, which is how ISPs announce their customers' blocks. Every origin anomaly records both checks and the RPKI result (`VALID`, `INVALID`, `NOT_FOUND`, or `UNKNOWN` while the validator syncs); suppressed cases are counted in `detector_origin_suppressed_total`. Plain-language examples: [concepts](concepts.md#scenario-b--someone-else-announces-airtels-or-your-banks-addresses-a-hijack).
- *First live results:* in the first minutes after a rebuild, the two legitimate-case checks held back about 90% of unexpected origins (271 RPKI-valid, 15 customers vs 31 reported). Most remaining reports were pairs of AS numbers of the same organisation (for example AS9316 and AS9950, both DACOM); the detector deliberately holds no network names, so recognising such sibling networks is left to the correlator, which has the registered organisation names.
- *RPKI data:* the [Routinator](https://routinator.docs.nlnetlabs.nl/) container validates the signed RPKI data from the five registries (first sync measured at 17 minutes, ~600 MiB memory, 2.8 GB cache, 961,517 records). The detector reads its 30 MB CSV export line by line every 10 minutes (skipped when unchanged) into an in-memory table, and validates per RFC 6811.

**Starting and restarting.**
- *Checkpoints:* every 10 minutes, and when partitions are revoked or the service stops, each partition's state and Kafka position are saved, zstd-compressed, to an UNLOGGED PostgreSQL table — rebuildable data that does not need the write-ahead log. A restart loads the checkpoint and replays only the minutes since.
- *First start, or no usable checkpoint:* snapshots are downloaded in full to a cache volume (a streamed 400 MB download was seen to break mid-file), parsed twice in parallel (count each peer's routes to find full-table peers, then build the owned partitions), and Kafka is replayed from the snapshot time. If Kafka no longer holds everything since the snapshot — locally it keeps under an hour of `routing.normalized` — the gap is filled from the RIS archive (below); only if that fails is the partition marked *warming up*, with its anomalies saying so.
- *New snapshot (every 8 h):* the state is rebuilt from it and Kafka replayed from its time, which also makes warming-up partitions exact; open anomalies keep their old baseline so a snapshot taken during an outage does not hide it.
- *The new normal:* keeping the old baseline also meant a prefix withdrawn **for good** stayed "lost" forever — 68 incidents were open with a median age of 23.5 hours, mostly renumbered or replaced prefixes. So an anomaly still open after **24 hours** whose situation the new snapshot confirms (the prefix is not announced, or the new origin is now the usual one) ends with resolution `NEW_NORMAL` instead of `RECOVERED`, and reports say so.
- *Filling the gap (no warm-up):* if Kafka no longer holds every change since the snapshot, the detector downloads RIPE's 5-minute update files from the snapshot time up to the time of each partition's oldest Kafka record (the normalizer stamps records with the observation time), applies them in time order and resumes Kafka there — exact from the first start. Kafka keeps deleting old records meanwhile, so it repeats until no gap is left; it waits for files RIPE has not published yet, deletes files once applied, and stays not-ready until done. If it fails, the partitions fall back to warming up. `GAP_FILL=false` turns it off; replays never need it. **Measured on the live feed** (a separate detector instance, so the live one was untouched): the 08:00 snapshot plus 6 hours of archive from all 23 collectors — 260 million routing events — took 34 minutes; Kafka meanwhile deleted another half hour of records, which a second round filled; a third round found nothing left, and all six partitions were exact and 2 seconds behind live.
- *Malformed messages:* the archive keeps what peers sent, including invalid BGP messages — filling a gap of the live data hit an attribute whose length ran 1,021 bytes past the end of its message, sent three times in one 5-minute file. Such messages are skipped (routers discard them or treat them as withdrawals, RFC 7606) instead of stopping the file.
- *Historical snapshots (replays):* `SNAPSHOT_TIME` selects the snapshot taken at that time instead of the latest; older archives name them by minute (most collectors' 16:00 snapshot of January 2011 is "15:59"), so the minute before and after are tried, and collectors that did not exist yet are skipped.

**Measured locally** (one instance owning all 6 partitions): 1.56 million prefixes from 617 full-table peers, about 260,000 per partition; heap 0.5–1 GiB; about 83 ns and no allocations per applied event. First start took 7 minutes including the snapshot download (RIPE serves about 3 MB/s and drops long transfers, so downloads resume with HTTP range requests). A checkpoint round is **about 11 MB** (1.8 MB per partition, zstd-compressed). Locally, loading the checkpoints took about a second; the detector then replays the events since the last save (none after a clean shutdown, up to the 10-minute interval after a crash) at about 240,000 events/s measured, so ten minutes of events take roughly 25 seconds. In Kubernetes, pod scheduling, image pull and the consumer-group rebalance come on top — expect a restart of roughly half a minute to a couple of minutes, independent of the snapshot.

**Network sizes.** After building partitions from a snapshot (and after loading them from checkpoints), the detector publishes how many judgeable prefixes each network originates in each of its partitions to `routing.network-sizes` ([kafka-topics.md](kafka-topics.md#routingnetwork-sizes-a-table-on-a-topic)).

## The correlator

The detector reports single prefixes — about 8,000 anomalies a day across 1,650 networks, most of them routine. The correlator turns them into a small number of incidents per network, adds names and countries, and writes plain-language reports.

**Measured on 24 hours of anomalies:** network sizes range from 1 prefix (27,508 networks) to 23,182 (Amazon). Share of the network lost at once separates disruptions from routine churn far better than a count: Amazon moving 178 of its 23,182 prefixes (1%) is normal, while AS9249 losing 74 of 107 (69%) or AS37637 losing all 36 is not.

**Incident rules** (configurable):
- *Visibility loss:* open when **at least 50% of a network's prefixes and at least 3 prefixes** are lost at the same time, or **at least 30 prefixes and 10%** (big networks); with no known size, at least 30 prefixes. About 180 incidents a day. The big-network threshold was 50 until the Facebook 2021 replay: Facebook withdrew 43 of its 330 prefixes (13%) — the ones serving its DNS — which took Facebook, Instagram and WhatsApp offline but stayed below 50; at 30, the live pipeline opens about 2% more incidents. Later anomalies of the network join the open incident. The incident **starts when the rule first held** — with the anomaly that crossed the threshold — not with the earliest anomaly still open: in the Egypt 2011 replay, 16 of Telecom Egypt's 826 prefixes had been missing since 16:58, five hours before the shutdown; they are part of the incident's evidence with their own times.
- *Possible hijack:* one incident per affected network and unexpected origin, grouping its origin-change and sub-prefix anomalies. **Sibling networks** — two AS numbers registered to the same organisation, such as AS9316/AS9950 (DACOM) or AS5006/AS7821 (Inteliquent) — are recognised from the reference data and ignored; networks without a registered organisation are never siblings.
- *Closing:* an incident closes **15 minutes** after its last prefix recovered; prefixes that fail again in that time rejoin it. Rules run on event time, with a watermark **per Kafka partition**, and quiet incidents close before each anomaly is applied, so neither another partition racing ahead nor where a batch ends can change the result.
- *Country visibility loss:* open when **at least 3 networks registered in one country start visibility incidents within 30 minutes of each other and together hold at least 10% of the country's normal prefixes**. Share again matters: within 30 minutes, up to 16 Brazilian networks routinely start incidents — 0.2% of Brazil's 9,192 networks — while on 22 December **8 of Chad's 17 networks** (Airtel Tchad, Millicom Chad, SAFITEL and five more) lost visibility within the same few seconds. Networks of the country whose incidents start later, while it is still active, join; it closes when all member incidents have closed. A country's networks are owned by different instances, so this runs once a minute over the network incidents in PostgreSQL (open or already closed, within two days of the latest one), under an advisory lock so only one instance does it at a time, with idempotent writes. The rule uses only the incidents' own times, never when the rollup runs, so a fast replay gives the same country incidents as the live pipeline.

**Inputs.** `routing.anomalies` is keyed by the affected network, so each instance owns every anomaly of its networks. Network sizes come from the compacted `routing.network-sizes` topic: it is small, so each instance reads all of it into memory at start-up (like a Kafka Streams GlobalKTable) and keeps following it; the co-partitioned layout would also allow reading only owned partitions. Names, organisations and countries come from `refdata.networks`, in memory, reloaded when the refdata job loads new data.

**Evidence** ([ADR-0005](adr/0005-postgresql-incidents-mongodb-evidence.md)). Each incident has one evidence document in MongoDB: the facts, every prefix with peer counts, RPKI result, resolution and timing, member networks for country incidents, a timeline (opened, prefix affected, prefix recovered or new normal, closed) and a **content hash** — SHA-256 over the facts and measurements in a canonical order, excluding names, report text and bookkeeping times — that is also stored on the incident row. Documents are validated by a JSON schema, updated in place as the incident evolves (timeline entries added with `$addToSet`, so retries never duplicate them) and expire through a TTL index one year after the incident closed. Incidents opened before evidence existed get their document written when their partition is next loaded.

**Reliability.** Each batch's changes — new and ended anomalies, incident updates and regenerated reports — are written to MongoDB (evidence) and then to PostgreSQL in one transaction before offsets are committed, both as idempotent upserts. Open state lives in the database: when a partition is assigned, its networks' open incidents and anomalies are loaded from there (verified: a restart reloaded 58 open incidents and opened none twice). Re-delivered and replayed anomalies are recognised by ID (2,375 in the first run) — ended IDs are remembered for 24 hours, so a detector replay cannot reopen them.

**Reports** say what BGP shows, never a cause, for example: *"AS9249 (VUTELECOM-AS01-VU-AP, VU) lost visibility of 74 of its 107 prefixes (69%) at peak, from 2026-12-23 03:22 UTC to 03:26 UTC (4m0s). Cause not established; BGP visibility alone does not prove that users lost connectivity."*

## The API

The API, built contract-first ([api.md](api.md)): reads are public, evidence exports need a token. The OpenAPI contract is hand-written in modules under `api/` — one folder per resource (incidents, evidence, statistics, exports) plus rarely changing `shared/` parts — and bundled into one file, embedded in the server. Each module is a Go package of the same name in `internal/api/` with one file per layer: `handler.go` (standard `net/http` handlers), `service.go` (rules), `repository.go` (PostgreSQL, MongoDB), `model.go`. One router binds the handlers to the contract's operations by `operationId` and assembles each route's middleware chain at start-up: telemetry, deadline, authentication and scope check (only on operations the contract protects), and contract validation — 4.7 µs of overhead per public request, 58 µs per protected one including the token's signature check. The API refuses to start if handlers and contract disagree. Request/response types (Go) and TypeScript types for a future user interface are generated from the contract, and CI fails if they are out of date.

- **Cannot change pipeline data:** a PostgreSQL login with `SELECT` on `incidents` and a MongoDB user with `read` on the evidence; it writes only its own data — export jobs (schema `api`) and their results (database `exports`).
- **Identity:** Keycloak, realm `bgp` ([api.md](api.md#authentication-and-permissions)). People sign in with passkeys, scripts with signed keys (`private_key_jwt`); there are no passwords and no client secrets, and the platform keeps no users table — the token's `sub` is the owner of an export. Tokens are verified locally; the API reaches Keycloak only for discovery and its public keys.
- **Exports:** `POST /v1/exports` answers `202`; workers in the API, woken by PostgreSQL `NOTIFY`, claim jobs with `FOR UPDATE SKIP LOCKED` under a renewed lease, write the result to MongoDB in chunks of about 4 MB with a 7-day TTL, and the download streams them as gzip-compressed newline-delimited JSON. A year of incidents builds in about 50 ms.
- **Cursor pagination** on `(started_at, id)`, with indexes in that order with and without the common filters (migration 00006). Measured on a year of incidents at the production rate (70,000 incidents, 1.33 million anomalies): any page in 0.06 ms, against 10 ms for `OFFSET 69000`; filtered lists, an incident with its prefixes, and per-country counts all under 0.4 ms; an evidence document 0.6 ms. At these costs no cache is needed in front of the databases: responses carry strong `ETag`s for `304 Not Modified`, and the one aggregate (incidents per country) is reused for 30 seconds in memory, with concurrent misses sharing one query (singleflight).
- **Evidence verification:** recomputes the content hash with the correlator's own code (`internal/evidence`) and compares it with the hashes stored in MongoDB and PostgreSQL. Checked live: all 212 incidents with evidence verified; the 215 that closed before evidence existed answer `no-evidence`.
- **Production basics:** RFC 9457 problem details, request IDs, route-pattern metrics, per-request deadlines, CORS for browser clients, a strict Content-Security-Policy (Swagger UI is served from the binary, no CDN), and health and metrics on a separate internal port. Rate limiting is left to the network edge.

## Replay and validation

Real past events, whose course is publicly documented, are replayed through the pipeline to check that it detects them, and twice to check that it reproduces the same evidence. Results: [validation.md](validation.md).

```
LIVE:    ingestor ──► routing.raw ──► normalizer ──► routing.normalized ──► detector ──► routing.anomalies ──► correlator ──► bgp / evidence
REPLAY:  replay job ─► replay.raw ──► normalizer ──► replay.normalized ──► detector ──► replay.anomalies ──► correlator ──► bgp_replay / evidence_replay
```

- **Same code, isolated data.** `make replay EVENT=<name>` starts a second copy of the normalizer, detector and correlator (the same images, compose profile `replay`) on the same Kafka broker, PostgreSQL and MongoDB servers but separate names: `replay.*` topics, `*-replay` consumer groups, database `bgp_replay` (created by the same migrations) and `evidence_replay`. With `REPLAY=true` each service refuses to start unless every topic, group and database is a replay one, so history can never be written into live data. Reference data is copied from `bgp` (today's registry: a documented limitation for old events), and RPKI is off — today's records would misjudge 2008 announcements — so origins are RPKI unknown.
- **The replay job** downloads the event window's 5-minute update files for every collector, merges them in time order and publishes them to `replay.raw` in the RIS Live format the ingestor produces, with the **historical time as the Kafka timestamp** (the normalizer also stamps its records with the observation time, so the detector's time-based offset lookup works for history). The detector starts from the historical snapshot (`SNAPSHOT_TIME`); the job waits until it is ready so start-up timing cannot change the results.
- **Backpressure.** Reading archive files is far faster than processing them, and the replay topics have size caps (time-based retention is off because the records are years old): the job pauses whenever the replay normalizer is more than 2 million records behind, so nothing is deleted before it is processed.
- **One partition per replay topic.** Kafka orders records only within a partition; with several, events of different peers interleave differently on each run. Replays use one partition per topic so every stage sees the same order every time; live keeps six for throughput, where partitions stay within seconds of each other.
- **The check.** `cmd/validate` waits until the replay pipeline has drained, compares the incidents with the event's expectations (kind, network or country, start within a tolerance of the documented time, scale) and, on a second run, compares every incident's evidence hash with the first.
- **What it found.** Replaying history exposed real problems, all fixed: the full-table definition broken by one oversized peer (2008); rules evaluated per batch instead of at exact times (non-reproducible results); incidents dated from an old unrelated anomaly (Egypt 2011); a big-network threshold that missed Facebook 2021; and the correlator's single watermark across partitions.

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
| Observability | Structured logs (`slog`); Prometheus metrics from every service, including each consumer's own Kafka lag; one Grafana dashboard and alert rules (`deploy/helm/bgp/files/observability/`), run locally by Prometheus and Grafana in Compose and given to a cluster's monitoring by the chart (`monitoring.enabled`); *future work:* OpenTelemetry traces propagated through Kafka headers |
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
deploy/                     Dockerfile, compose.yaml, Keycloak realm
docs/                       this documentation
```

Subfolders inside a component exist only for `testdata/` (fixtures).

## 8. Testing

| Type | Location | Command |
|---|---|---|
| Unit, fuzz, benchmark | `*_test.go` next to the code | `make test` |
| Fixtures | `<package>/testdata/` | — |
| Detection regression (every commit, in CI) | `validation/fixtures/<event>/`: small excerpts of real events; golden-file tests in `internal/detector` and `internal/correlator` | `make test`; after an intended change, `go test ./internal/detector ./internal/correlator -update` and review the diff |
| Integration (against the compose infrastructure) | `<package>/integration_test.go` (Keycloak: `keycloak_integration_test.go`), in three groups by build tag, below | `make up`, then `make dev-test-integration` for every group (migrates the `bgp_test` database first) |
| Historical replay and validation | `validation/events/`, `cmd/replay`, `cmd/validate` | `make replay EVENT=<name>` ([validation.md](validation.md)) |

Full MRT archives are never committed: the regression excerpts (2.7 MB in total) are cut from them with `cmd/excerpt`, and the replays download the archive files they need.

**Integration test groups.** Each test file's build line puts it in one group, so CI runs the critical group quickly without starting everything:

| Group | Build tags | Covers | Runs in CI |
|---|---|---|---|
| Database | `integration` | API repositories (incidents, evidence, statistics, exports and the export worker's job claiming), correlator store and country rollup, refdata loads, and the permissions each login must not have; PostgreSQL and MongoDB | Yes, job `integration`: the two databases start from the compose file (official images, nothing built), `make test-integration-db` runs only the packages with database tests (about 15 seconds), and any skipped test fails the job, so missing configuration cannot pass silently |
| Kafka | `integration && kafka` | ingestor, normalizer and detector against a real broker | No (`make dev-test-integration`) |
| Keycloak | `integration && keycloak` | The identity provider's rules: client secrets, foreign keys, replayed assertions and the password grant refused; no password field | No (`make dev-test-integration`) |

`go vet` and `golangci-lint` compile and lint all three groups on every commit, so the groups CI does not run still cannot break unnoticed. Coverage of the unit tests and of the database integration packages is written to each CI run's summary, per package (report only, no threshold).

**Detection regression.** CI runs no Kafka, so detection is checked in-process on excerpts of two real events, chained through reviewed golden files: the detector test builds from the excerpt's snapshots, applies its update files in time order and compares the anomalies with `anomalies.txt` (also saved as `anomalies.binpb`); the correlator test feeds that file to the correlator and compares the incidents and evidence hashes with `incidents.txt`, and checks the event's documented expectations (the YouTube hijack; Egypt's country incident and named networks) so a failure says what is missing. Both take well under a second. Changing the hold time from 60 to 90 seconds, for example, fails at the first differing anomaly. An excerpt keeps a sample of each relevant network's prefixes plus the 200 most widely seen prefixes, so full-table peers can still be recognised and the share-based rules behave as on the whole network.

## 9. Development and deployment

- **Development:** fully containerised — a dev container with the pinned Go toolchain, golangci-lint, buf, govulncheck, Helm and kubectl, plus infrastructure containers, all in [deploy/compose.yaml](../deploy/compose.yaml) ([ADR-0004](adr/0004-containerised-development.md)).
- **Images:** one multi-stage [Dockerfile](../deploy/Dockerfile); each program becomes its own small runtime image. Migrations are a program too: [`cmd/migrate`](../cmd/migrate/) carries `migrations/` built in, so each release's image knows exactly which schema it needs (`migrate up`, `migrate wait`, `migrate status`).
- **Start-up order (Compose):** PostgreSQL → `db-logins` → `migrate` → services that use the database; Kafka → `kafka-init` (topics) → services that use Kafka.
- **Kubernetes:** one Helm chart, [deploy/helm/bgp](../deploy/helm/bgp/), for every environment; only the values differ. Locally and in staging it also runs Kafka, PostgreSQL and MongoDB; in production those are managed services. Every pod waits in init containers for what it needs, so the first install settles without crash loops, and services wait until the database has every migration of their release. KEDA scales the normalizer and correlator on consumer lag; the detector is a StatefulSet with its own snapshot cache per pod. Pods meet the Pod Security "restricted" level, and network policies allow only the connections the platform makes. Details: [deploy/helm/README.md](../deploy/helm/README.md).
- **Releases:** a manually triggered workflow publishes versioned images and the chart to GitHub Container Registry. Only components whose code changed since the previous release are rebuilt, from each program's Go dependencies; the others keep the version of the release in which they last changed ([deploy/helm/README.md](../deploy/helm/README.md#releases)).
- **Compose and Kubernetes stay in step:** the same images and the same environment variables. CI renders the chart and fails if any service would get a different environment from Compose ([`cmd/driftcheck`](../cmd/driftcheck/)), besides linting it and validating it against Kubernetes schemas and security policies. No cluster runs in CI.
