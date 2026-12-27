# BGP Internet Disruption Detection

> An open-source, evidence-first Internet disruption detection platform. It processes the global BGP routing stream in real time to detect candidate disruptions — visibility loss, origin changes and RPKI-invalid announcements — for networks and countries, and turns them into explainable, reproducible incident reports that separate what the evidence establishes from what it does not.

[![ci](https://github.com/dinesh-man/bgp-internet-disruption-detection/actions/workflows/ci.yml/badge.svg)](https://github.com/dinesh-man/bgp-internet-disruption-detection/actions/workflows/ci.yml)

**Status:** the detection pipeline, the API and passwordless identity are complete and run locally with one command (`make up`), validated on real historical events; deployment to Kubernetes and the remaining features are listed under [Future work](#future-work).

---

## Why this exists

When an ISP, a region or a whole country suddenly loses Internet connectivity, people lose access to emergency information, payments, healthcare, education and each other. During conflicts and political crises, disruptions can also hide what is happening. Access Now's #KeepItOn coalition documented **at least 313 Internet shutdowns in 52 countries in 2025** — a new record ([source](https://www.accessnow.org/press-release/rising-and-resisting-in-the-darkness-internet-shutdowns-in-2025/)). Accidental routing failures matter too: in October 2021 a routing withdrawal took Facebook, Instagram and WhatsApp offline worldwide for about six hours ([Meta engineering report](https://engineering.fb.com/2021/10/05/networking-traffic/outage-details/)).

For an end user, a routing mistake, an infrastructure failure and a deliberate shutdown all look the same: *the Internet stopped working*. Telling them apart — quickly, independently and verifiably — requires evidence. That is the problem this project addresses:

> When connectivity suddenly drops for a network or a country, **what happened at the routing level, which networks are affected, since when, how confident are we, and what does the evidence *not* establish?**

New to BGP? Start with **[docs/concepts.md](docs/concepts.md)** — it explains everything using the example of a home user on an Airtel fibre connection.

## What it does

1. **Listens** to the live global BGP routing stream from RIPE NCC's Routing Information Service (≈2,400 messages/second measured).
2. **Keeps a live picture** of which networks can reach which address blocks, starting from a full routing snapshot.
3. **Detects** candidate disruptions: sudden visibility loss, unexpected origin changes (possible hijacks) and RPKI-invalid announcements.
4. **Correlates** them into incidents per network and per country, compared with normal behaviour.
5. **Reports** each incident with its evidence, the exact public data it was derived from, and an explicit evidence status:

| Evidence status | Meaning | Example |
|---|---|---|
| **Observed** | Seen directly in routing data | "400 prefixes withdrawn, seen by 298 of 310 peers" |
| **Assessed** | Derived using reference data | "Network registered in India; announcement is RPKI-invalid" |
| **Requires corroboration** | Needs non-routing evidence | "Whether traffic actually stopped" |
| **Not established** | Never claimed automatically | "Cause or intent, e.g. government-ordered" |

Every report is **reproducible**: anyone can replay the same public RIPE archive files and get the same result.

### What it deliberately does not do

- Prove intent or attribute a shutdown to an actor.
- Detect local outages (a cut fibre in one street) or blocking inside an ISP that leaves routes untouched — these are invisible to BGP and are stated as limitations.
- Mitigate routing incidents or replace official sources and established platforms.

## How it fits with existing tools

| Tool | What it does | Relationship to this project |
|---|---|---|
| [RIPE RIS](https://www.ripe.net/analyse/internet-measurements/routing-information-service-ris/) | Collects global routing data | Primary data source |
| [BGPalerter](https://github.com/nttgin/BGPalerter), [ARTEMIS](https://github.com/FORTH-ICS-INSPIRE/artemis) | Let network operators monitor *their own* prefixes | Not competing; hijack and RPKI checks are used here only as supporting evidence |
| [IODA](https://ioda.inetintel.cc.gatech.edu/) | Multi-signal outage detection and dashboards | Closest overlap; planned as an independent corroboration source |
| [Cloudflare Radar](https://radar.cloudflare.com/) | Traffic-based outage reporting | Optional future corroboration (CC BY-NC data licence) |
| [OONI](https://ooni.org/) | Website and app blocking measurements | Covers what BGP cannot see; future work |
| [Access Now #KeepItOn](https://www.accessnow.org/keepiton/) | Documents shutdowns and their impact | Historical labels for validation |

The focus here is routing-level reconstruction, evidence provenance and reproducibility — complementary to the platforms above, not a replacement for them.

## How it works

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

| Component | Program | Package | Role |
|---|---|---|---|
| ingestor | `cmd/ingestor` | `internal/ingestor` | Brings routing data in — live from RIS Live or historical MRT replay — and publishes it unchanged |
| refdata | `cmd/refdata` | `internal/refdata` | Daily job: country of registration and network names into PostgreSQL |
| normalizer | `cmd/normalizer` | `internal/normalizer` | Splits raw messages into one record per prefix, labels network and country |
| detector | `cmd/detector` | `internal/detector` | Live routing state; flags visibility loss, origin changes and RPKI-invalid routes |
| correlator | `cmd/correlator` | `internal/correlator` | Groups anomalies into incidents, stores evidence, writes reproducible reports |
| api | `cmd/api` | `internal/api` | Public read API, contract-first ([OpenAPI](api/README.md), Swagger UI, generated TypeScript types) |
| notifier *(planned)* | `cmd/notifier` | `internal/notifier` | Webhook delivery of incident updates |

Each program is built into its own container image and scales independently. Services communicate only through Kafka topics with versioned Protobuf contracts. Details: [docs/architecture.md](docs/architecture.md) · [docs/kafka-topics.md](docs/kafka-topics.md) · [docs/data-sources.md](docs/data-sources.md).

**Tech stack:** Go · Apache Kafka (KRaft) · PostgreSQL · MongoDB · Protobuf (buf) · OpenAPI · Keycloak (OpenID Connect, passkeys) · Docker · GitHub Actions. *Planned:* Kubernetes · Helm · KEDA · OpenTelemetry.

## Roadmap

- [x] **Step 0** — Repository foundation, documentation, CI, containerised development
- [x] **Step 1** — `ingestor`: RIS Live → Kafka, reconnects, backpressure, graceful shutdown, metrics, hardened container *(24-hour feed measurement pending)*
- [x] **Step 2** — `refdata`: country of registration for ~337,000 address blocks and names for ~124,000 networks, validated and loaded atomically into PostgreSQL
- [x] **Step 3** — `normalizer`: one enriched Protobuf event per prefix (origin network, registered country), canonical prefixes, peer-session events to every partition, dead-letter topic
- [x] **Step 4a** — `detector`: RIS snapshot bootstrap, per-prefix peer bitsets, peer up/down handling, visibility-loss anomalies, checkpoints in PostgreSQL
- [x] **Step 4b** — `detector`: origin changes and sub-prefix announcements by other networks, RPKI validation (Routinator), legitimate cases suppressed
- [x] **Step 5a** — `correlator`: network incidents (visibility loss, possible hijack), sibling networks recognised, network sizes over a compacted topic, incidents and reports in PostgreSQL
- [x] **Step 5b** — `correlator`: country incidents, evidence documents in MongoDB with content hash and expiry; long-open anomalies confirmed by a new snapshot end as the new normal
- [x] **Step 6a** — Historical replay and validation: real past events (Egypt 2011, YouTube 2008, Facebook 2021) replayed through an isolated copy of the pipeline and checked for detection and reproducibility (`make replay EVENT=…`, [results](docs/validation.md))
- [x] **Step 6b** — Detection regression tests on excerpts of real events in CI; the detector fills the gap before Kafka's oldest record from RIPE's 5-minute update files, so it is exact from its first start — *pipeline complete*
- [x] **Step 7a** — Public read API: contract-first OpenAPI with generated Go server and TypeScript types, Swagger UI, cursor pagination, conditional requests, evidence verification ([api.md](docs/api.md))
- [x] **Step 7b** — Passwordless identity with Keycloak (passkeys for people, signed keys for scripts; no passwords, no client secrets), per-endpoint scopes, asynchronous evidence exports

### Future work

- **Live updates:** a transactional outbox in the correlator publishing incident changes to `incidents.events`; a live Server-Sent Events stream for browsers, resumable from any point; a webhook notifier with HMAC-signed deliveries and SSRF protection
- **Kubernetes deployment:** Helm, KEDA autoscaling on consumer lag, OpenTelemetry tracing, Kafka TLS and ACLs
- **Onboarding at scale:** self-registration with approval (people sign up and register a passkey; an administrator grants a role); an admin page to invite users and assign roles
- **Sign in with GitHub** alongside passkeys (Keycloak identity brokering), later possibly institutional logins
- **Production identity setup:** the final login domain decided before users enrol (passkeys are bound to it), HTTPS, a mail service with SPF/DKIM, Keycloak's admin console private and its administrators on passkeys

## Repository layout

```
cmd/<component>/main.go     one program per component (wiring only)
internal/<component>/       that component's logic — same name as in cmd/
internal/domain/            shared domain types
internal/platform/          shared plumbing (config, lifecycle, telemetry, Kafka, databases)
proto/                      versioned Kafka message contracts
migrations/                 PostgreSQL schema changes, one numbered sequence for the whole platform
e2e/                        end-to-end pipeline tests
deploy/                     Dockerfile, compose stack, Keycloak realm
docs/                       concepts, data sources, architecture, ADRs, measurements
```

Folders appear as the components that need them are built.

## Development

Everything runs in containers; the only host requirements are **Docker** and **git**. The dev container bundles the pinned Go toolchain, golangci-lint, buf and govulncheck.

```bash
make dev-up            # build and start the dev container
make up                # build and start the stack: Kafka, PostgreSQL, MongoDB, Keycloak, migrations, services
make token             # an access token for a script (signed key, no secret): curl -H "Authorization: Bearer $(make -s token)" …
make passkey-invite    # e-mail the demo user "researcher" a passkey enrolment link (open it in Mailpit)
make logs              # follow pipeline service logs
make migrate           # apply pending database migrations (also runs on make up)
make migrate-status    # show applied and pending migrations
make refdata           # reload reference data now (also runs once on make up)
make dev-check         # run what CI runs: gofmt, vet, lint, govulncheck, race tests, build
make dev-test-integration   # integration tests against the running stack
make image SERVICE=ingestor # build one service's production image
make dev-shell         # open a shell inside the dev container
make help              # list all targets
```

Any Go target can be run from the host as `make dev-<target>` (for example `make dev-test`). **The API and its Swagger UI: <http://localhost:8000/docs>.** Keycloak (identity, realm `bgp`): <http://localhost:8180>; Mailpit, which catches the e-mail Keycloak sends (passkey enrolment links): <http://localhost:8025>. Tokens are required for protected operations locally too: scripts use `make token`; people register a passkey from the link `make passkey-invite` sends, then sign in with Swagger UI's **Authorize** button. Health and metrics: ingestor at <http://localhost:8081/metrics>, normalizer at <http://localhost:8082/metrics>, detector at <http://localhost:8083/metrics>, correlator at <http://localhost:8084/metrics>, api at <http://localhost:8085/metrics> (and `/readyz` on each). Incidents are in the `incidents` schema (DBeaver: `migrator` login); their evidence is in MongoDB on `localhost:27018`, database `evidence` (local root login `root` / `mongo-root-local-only`). The detector's first start downloads the RIS snapshots (~3.4 GB) into a cache volume and takes several minutes; later restarts resume from a checkpoint. After changing a `.proto` file, run `make dev-generate` and commit the generated code. PostgreSQL is reachable from the host on `localhost:5433` (database `bgp`); local passwords are development-only defaults in [deploy/compose.yaml](deploy/compose.yaml) and can be overridden in `deploy/.env`.

### Live feed and disk usage

The ingestor streams the full RIS Live feed whenever the stack is up — typically 2,500–4,500 messages per second (about 2 MB/s of JSON). To keep a laptop safe, **local Kafka topics are size-capped** by the one-shot `kafka-init` container:

| Topic | Local cap | What happens at the cap |
|---|---|---|
| `routing.raw` | 6 partitions × 256 MiB ≈ **1.5 GiB**, and at most 6 hours | Kafka deletes the oldest data; ingestion never stops |

With zstd compression the feed uses roughly 0.3 MB/s on disk, so the cap holds about the most recent 1.5 hours of data — plenty for building and testing the rest of the pipeline. Usage can briefly exceed the cap by up to one 64 MiB segment per partition, because Kafka deletes whole segments and checks once a minute.

- No switch is needed: leave it running. To pause ingestion anyway: `docker compose -f deploy/compose.yaml stop ingestor` (it flushes and exits cleanly).
- **Production is different by design:** retention is a topic setting, not code. In Kubernetes (future work) topics would be defined with time-based retention (24 hours, no size cap) and broker disks sized from the measured rate. The same ingestor image runs in both environments.

## Documentation

- [Concepts](docs/concepts.md) — BGP, networks, prefixes and RPKI, explained with an everyday example
- [Data sources](docs/data-sources.md) — each feed, what it answers and how it is consumed
- [Architecture](docs/architecture.md) — components, data ownership and engineering rules
- [Kafka topics](docs/kafka-topics.md) — topic contracts, keys, ordering and retention
- [Architecture Decision Records](docs/adr/) — why each major choice was made
- [Measurements](docs/measurements/) — measured feed rates and benchmarks
- [Security](SECURITY.md) — security controls and how to report a vulnerability

## Data attribution

Routing data is provided by the [RIPE NCC Routing Information Service](https://www.ripe.net/analyse/internet-measurements/routing-information-service-ris/). Reference data comes from the Regional Internet Registries and other sources listed in [docs/data-sources.md](docs/data-sources.md), each subject to its own terms of use.

## License

[Apache License 2.0](LICENSE)
