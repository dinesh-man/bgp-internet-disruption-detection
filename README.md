# BGP Internet Disruption Detection

**Making Internet disruptions visible, explainable, and verifiable.**

**BGP Internet Disruption Detection** is an open-source platform that monitors global BGP routing changes **in real time** to identify network outages, suspicious route announcements and possible Internet disruptions. It analyses how networks announce their IP address ranges, detects unusual changes, and combines routing evidence with reference data to build reproducible incident reports. Each report identifies what still needs to be verified through independent connectivity measurements.

**BGP (Border Gateway Protocol)** is the protocol that helps networks around the world find routes to one another across the Internet. When these routes are disrupted, misconfigured or maliciously manipulated, entire networks and Internet services can become unreachable.

***Each report explains what changed, when it happened, which networks were affected, the geographical scope of the disruption and what the available evidence can actually establish.***

In a [local run](docs/architecture.md#the-detector), one detector tracked **1.56 million IP address ranges** across 617 routing peers. [Historical validation](#historical-validation) included approximately **140 million routing messages** from the 2021 Facebook outage. Repeating all three scenarios reproduced **585 incident records** with matching evidence hashes.

New to BGP? **[docs/concepts.md](docs/concepts.md)** explains it with the example of a home user on an Airtel fibre connection.

[![ci](https://github.com/dinesh-man/bgp-internet-disruption-detection/actions/workflows/ci.yml/badge.svg)](https://github.com/dinesh-man/bgp-internet-disruption-detection/actions/workflows/ci.yml)

**Technology Stack:** Go · Apache Kafka · PostgreSQL · MongoDB · Protocol Buffers · OpenAPI · Keycloak · Docker · Kubernetes · Helm · Prometheus · Grafana · GitHub Actions

<details>
<summary>Explore how the platform uses each technology</summary>

| Category | Technologies | Purpose |
|---|---|---|
| Language | Go | Process routing updates concurrently and serve the REST API |
| Event streaming | Apache Kafka, Protocol Buffers | Exchange versioned events between services and preserve ordering within each partition |
| Data storage | PostgreSQL, MongoDB | Store incidents and detector checkpoints in PostgreSQL, and evidence documents and export chunks in MongoDB |
| API development | OpenAPI, Swagger UI, Go `net/http` | Define the API contract, validate requests and let readers try endpoints in the browser |
| Identity and access | Keycloak, OAuth 2.0, OpenID Connect, WebAuthn, JWT | Authenticate people with passkeys and scripts with signed assertions, then enforce permissions per endpoint |
| Containerisation | Docker, Docker Compose, Distroless | Run the full stack locally and package services in minimal container images |
| Orchestration | Kubernetes, Helm, KEDA | Deploy every environment from one chart, scale consumers on Kafka lag and enforce pod security and network policies |
| Observability | Prometheus, Grafana, structured logging | Track throughput, Kafka consumer lag and latency, alert on failures and diagnose them |
| CI and security | GitHub Actions, Trivy, govulncheck, golangci-lint | Run tests, lint Go code and scan dependencies and container images for vulnerabilities |
| Testing | Go testing, race detector, fuzz tests, integration tests | Detect data races, exercise parsers with unexpected input and verify behaviour against real databases |
| Networking | BGP, RPKI, MRT, RIPE RIS | Analyse live routing changes, validate route origins and replay historical incidents |

</details>

---

## Table of contents

| Section | What you'll find |
|---|---|
| [Why this project matters](#why-this-project-matters) | The real-world problem and motivation |
| [What it does](#what-it-does) | Detection capabilities and evidence classification |
| [Historical validation](#historical-validation) | Testing against documented Internet incidents |
| [How it works](#how-it-works) | Architecture, data flow and service responsibilities |
| [API](#api) | REST API, authentication and Swagger UI |
| [Local development](#local-development) | Run the complete stack using Docker Desktop |
| [Deployment](#deployment) | Kubernetes deployment with one Helm chart for every environment |
| [Existing tools](#existing-tools) | How this project relates to existing platforms |
| [Engineering and security](#engineering-and-security) | Testing, reliability and security practices |
| [Technical Documentation](#technical-documentation) | Architecture, API, data sources, ADRs and benchmarks |
| [Project structure](#project-structure) | Repository organisation |
| [Data attribution](#data-attribution) | External data sources and usage |
| [License](#license) | Apache License 2.0 |

---

## Why this project matters

When a service goes offline, a researcher or network operator needs to know whether the routes to it disappeared, changed unexpectedly or stayed intact. Each finding points to a different next step.

[Access Now](https://www.accessnow.org/press-release/rising-and-resisting-in-the-darkness-internet-shutdowns-in-2025/) documented **at least 313 Internet shutdowns in 52 countries in 2025**. The following incidents illustrate why routing evidence matters and where it falls short.

| Incident | What happened |
|---|---|
| [Softaculous, August 2026](https://www.kentik.com/blog/latest-bgp-hijack-targets-hosting-software-vendor/) | A forged routing path diverted traffic while still naming the expected network as the origin. [Virtualizor](https://www.virtualizor.com/blog/security-incident-bgp-hijacking/) reported that a small number of servers installed a malicious update. |
| [Iran, February to May 2026](https://blog.cloudflare.com/iran-internet-partially-restored-may-2026/) | Cloudflare measured traffic from Iran at well below 1% of normal. A traffic drop of that scale need not produce an equivalent change in advertised routes. |
| [Facebook, October 2021](https://engineering.fb.com/2021/10/05/networking-traffic/outage-details/) | A configuration change led to the withdrawal of routes to Facebook's DNS servers. The platform reproduced this loss of visibility in a historical replay. |

In its first six days of live monitoring (22 to 27 December 2026), the platform flagged **464 network visibility losses and 50 possible hijacks**. These are routing observations for investigation, not confirmed outages or attacks.

[↑ Back to top](#bgp-internet-disruption-detection)

## What it does

The platform starts with a snapshot of Internet routes and follows live updates from RIPE NCC's Routing Information Service. It tracks which networks advertise each IP address range, also called a *prefix*.

It flags sudden losses of visibility, announcements from unexpected networks and announcements that fail Resource Public Key Infrastructure (RPKI) checks. These checks tell us whether a network is authorised to originate a route, not whether the entire path is genuine.

The platform compares changes with each network's normal behaviour, groups related observations by network and country, and records the public data behind each finding.

### Example incident: Egypt, 27 January 2011

| Finding | Historical replay result |
|---|---|
| First sign of widespread routing loss | 22:13 UTC |
| Networks affected | 20 registered in Egypt |
| IP address ranges that lost visibility | 2,435 of 2,796 normally announced (87%) |
| Cause and impact on users | Not established by routing data alone |
| Repeatability | A second replay produced the same evidence hash |

<details>
<summary>Read an excerpt from the generated incident report</summary>

> *"20 networks registered in EG lost visibility at about the same time, their incidents beginning within 22m31s of each other, from 2011-01-27 22:13 UTC. Together they lost visibility of 2435 prefixes, 87% of the 2796 the country's networks normally announce. … Cause not established; BGP visibility alone does not prove that users lost connectivity."*

</details>

### How to read the evidence

| Evidence status | Meaning | Example |
|---|---|---|
| **Observed** | Seen directly in routing data | "400 prefixes withdrawn, seen by 298 of 310 peers" |
| **Assessed** | Derived using reference data | "Network registered in India; announcement is RPKI-invalid" |
| **Requires corroboration** | Needs evidence beyond routing | "Whether traffic actually stopped" |
| **Not established** | Never claimed automatically | "Cause or intent, e.g. government-ordered" |

**Detection limits:** Blocking inside an ISP can leave routes unchanged. A forged path that preserves the expected origin can evade origin checks. The platform does not infer intent or identify an attacker from BGP data.

[↑ Back to top](#bgp-internet-disruption-detection)

## Historical validation

The validation process replays public RIPE archives through an isolated copy of the pipeline and compares the findings with independently documented events. A second run checks that the same input produces identical incident records and SHA-256 evidence hashes.

| Event | Messages replayed | What the platform found | Records reproduced |
|---|---|---|---|
| Egypt shutdown, 27 Jan 2011 | 4.7 million | Visibility loss across 20 networks starting at 22:13 UTC, about a minute after the documented onset | 140/140 |
| YouTube hijack, 24 Feb 2008 | 4.3 million | An unexpected route announcement at 18:47:59 UTC, 14 seconds after the documented start, lasting 2 hours and 14 minutes | 51/51 |
| Facebook outage, 4 Oct 2021 | About 140 million | DNS routes began disappearing at 15:42 UTC. By 15:52, 43 prefixes had lost visibility. | 394/394 |

The three scenarios covered **about 149 million messages**. All **585 records** matched across runs. This measures reproducibility, not the proportion of real outages detected or the false alarm rate.

### What historical replay revealed

| Problem discovered | Engineering change |
|---|---|
| One unusually large routing table distorted the baseline in the YouTube replay. | Refined how the detector selects peers that report a full routing table. |
| Kafka batch boundaries changed the results between runs. | Scheduled rule evaluations by event time rather than batch arrival. |
| The detector saw Facebook's routes disappear, but the initial threshold suppressed the incident. | Recalibrated the threshold for large networks against a day of live data. |

See the [validation methodology and results](docs/validation.md) or [replay an incident locally](#replay-a-historical-incident).

[↑ Back to top](#bgp-internet-disruption-detection)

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

Solid arrows are the main data flow through Kafka; dotted arrows are lookups and start-up data that deliberately bypass it.

| Component | Role |
|---|---|
| **ingestor** | Brings routing data in, live from RIS Live or historical from MRT archives, and publishes it unchanged. It is tiny and non-blocking because RIS Live disconnects slow readers |
| **refdata** | Daily batch job loading the registered country of 337,000 address blocks and the names of 124,000 networks, validated and swapped in atomically |
| **normalizer** | Splits raw messages into one Protobuf event per prefix and labels it with origin network and registered country, using an in-memory longest-prefix-match table that is replaced without locks |
| **detector** | Holds the live routing state as per-prefix peer bitsets, checkpointed to PostgreSQL, and flags visibility loss, origin changes and RPKI-invalid routes |
| **correlator** | The only writer of incidents and evidence: groups anomalies into network and country incidents and writes hashed, reproducible reports |
| **api** | Serves incidents and evidence publicly and evidence exports to signed-in users |

Each service has an entry point in `cmd/`, its implementation in `internal/` and its own container image. The [Architecture Decision Records](docs/adr/) explain the choices behind the design.

| Problem | Approach |
|---|---|
| Limit data loss and recover gaps | A bounded buffer and asynchronous producer keep the ingestor responsive. The system measures reconnect gaps and uses archived RIPE updates to bridge gaps between a snapshot and Kafka's oldest available record. |
| Preserve ordering within partitions | Each stage keys events by the entity it tracks: first by peer, then by prefix, then by origin network. This brings related anomalies together for correlation. |
| Peer sessions resetting | Peer up and down events are written to every partition, so each detector instance can tell one peer going away from real loss of visibility |
| Reproducibility | Rules evaluate at exact event times with a watermark per partition; deterministic IDs and upserts make consumers idempotent under at-least-once delivery |
| Memory | The detector uses bitsets to track visibility across peers that report full routing tables. One instance tracking 1.56 million prefixes used 0.5 to 1 GiB of heap in a local run. |
| Data ownership | One schema per owner and exactly one writer per schema; schema changes are a deployment step run by a separate migrator login, never by a service |

Deeper reading: [docs/architecture.md](docs/architecture.md), [docs/kafka-topics.md](docs/kafka-topics.md), [docs/data-sources.md](docs/data-sources.md).

[↑ Back to top](#bgp-internet-disruption-detection)

## API

Researchers and network operators can investigate incidents through the REST API without creating an account. Authentication is required to create and retrieve personal evidence exports.

| Capability | Endpoint | Access |
|---|---|---|
| Search and inspect incidents | `GET /v1/incidents`, `GET /v1/incidents/{id}` | Public |
| Inspect measurements, rules and timelines | `GET /v1/incidents/{id}/evidence` | Public |
| Verify the integrity of stored evidence | `GET /v1/incidents/{id}/verification` | Public |
| Compare incident counts by country | `GET /v1/statistics/countries` | Public |
| Create, track and download exports | `POST /v1/exports`, `GET /v1/exports/{id}`, `GET /v1/exports/{id}/download` | Authenticated, own exports only |

### API request lifecycle

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 400}}}%%
flowchart LR
    CL["Browser or script"] -->|request| GL
    KC["Keycloak<br/>passkeys · signed keys"] -.->|access token| CL

    subgraph API["api"]
        GL["global middleware<br/>request ID · recover · headers"] --> MUX["router<br/>one route match"]
        MUX --> TD["telemetry · deadline"]
        TD --> AC["access<br/>token and scopes"]
        AC --> VA["validate<br/>OpenAPI contract"]
        VA --> HA["handler"]
        HA --> SV["service"]
        SV --> RE["repository"]
        WK["export worker"]
    end

    KC -.->|signing keys, cached| AC

    subgraph PG["PostgreSQL"]
        PGI["incidents<br/>read-only"]
        PGA["api schema<br/>export jobs"]
    end

    subgraph MG["MongoDB"]
        MGE["evidence<br/>read-only"]
        MGX["exports<br/>chunks · 7-day TTL"]
    end

    RE --> PGI
    RE --> MGE
    RE --> PGA
    PGA -.->|NOTIFY| WK
    WK --> MGX

    style API fill:#f3f0ff,stroke:#7048e8,stroke-width:2px,color:#000
    style PG fill:#e7f5ff,stroke:#1971c2,stroke-width:2px,color:#000
    style MG fill:#ebfbee,stroke:#2f9e44,stroke-width:2px,color:#000
    classDef inner fill:#ffffff,stroke:#495057,color:#000
    class GL,MUX,TD,AC,VA,HA,SV,RE,WK,PGI,PGA,MGE,MGX inner
    linkStyle default stroke:#1c7ed6,stroke-width:2px
```

Dotted arrows show work outside the main request path. Keycloak issues tokens and publishes the keys the API caches for verification. PostgreSQL `NOTIFY` wakes an export worker when a job enters the queue.

<details>
<summary>Explore API design decisions and benchmark results</summary>

**Contract validation.** The server embeds the OpenAPI specification, binds handlers by `operationId` and checks those bindings at startup. Middleware validates incoming requests. Integration tests check responses against the contract, and CI checks that generated Go and TypeScript types are current.

**Request overhead.** The router builds each middleware chain at startup. Public routes skip authentication. A Go benchmark measured 4.7 µs of middleware overhead for public requests and 58 µs for protected requests, mostly from signature verification.

**Passwordless authentication.** People sign in with passkeys. Scripts authenticate with signed assertions instead of shared client secrets. The API verifies tokens locally, checks the scopes declared in OpenAPI and uses the token subject to identify the export owner.

**Asynchronous exports.** `POST /v1/exports` returns `202 Accepted` and supports retries with an `Idempotency-Key`. Workers coordinate claims with `FOR UPDATE SKIP LOCKED` and renewable leases. If a worker stops renewing its lease, another can retry the job. MongoDB stores the results in chunks for seven days. A measured export of roughly 500 incidents took 50 ms to build and produced about 2 MB of NDJSON before compression.

**Pagination and caching.** In a separate benchmark with 70,000 incidents, indexed cursor queries on `(started_at, id)` took about 0.06 ms, compared with 10 ms for `OFFSET 69000`. These are database query times, not full HTTP response times. Strong ETags let clients reuse unchanged responses with `304 Not Modified`.

</details>

Usage, errors and settings: [docs/api.md](docs/api.md). Swagger UI is served from the binary at <http://localhost:8000/docs>.

[↑ Back to top](#bgp-internet-disruption-detection)

## Local development

### Quick start

Install Docker with Compose, Git and Make. The first detector startup downloads about **3.4 GB** of routing snapshots and takes several minutes. Later starts resume from a checkpoint. The stack connects to the live RIPE RIS feed, so it needs Internet access.

From the repository root, start the detection pipeline, API, Keycloak and monitoring:

```bash
make up
```

Once the API is ready, open [Swagger UI](http://localhost:8000/docs) and try `GET /v1/incidents`, or request the five most recent incidents without signing in:

```bash
curl -sS 'http://localhost:8000/v1/incidents?limit=5'
```

The JSON response contains an `items` array. It can be empty until the live pipeline detects an incident. To inspect a result, use its `id` in `GET /v1/incidents/{id}/evidence` in Swagger UI.

To watch the pipeline, open Grafana at [http://localhost:3000](http://localhost:3000), which starts on the platform dashboard, and Prometheus with its alert rules at [http://localhost:9090](http://localhost:9090).

### Replay a historical incident

To see a known event without waiting for live activity, leave the stack running and start the development container. Each replay clears the previous replay data, keeping live data separate.

```bash
make dev-up
make replay EVENT=egypt-2011
```

The validator checks for the loss of routing visibility across Egyptian networks around 22:13 UTC. Review the [recorded results](validation/results/egypt-2011.json) or repeat the replay to compare evidence hashes. Replay incidents do not appear in the live API.

### Development and testing

Run `make dev-up` first if the development container is not already running.

```bash
make dev-check              # Run formatting, vet, lint, vulnerability checks, race tests and build
make dev-test-integration   # Run integration tests against the stack
make token                  # Issue an access token for a script
make passkey-invite         # Send a demo passkey invitation to Mailpit
make logs                   # Follow service logs
make down                   # Stop the stack and keep its volumes
make help                   # List available commands
```

| What | Where |
|---|---|
| API and Swagger UI | <http://localhost:8000/docs> |
| Keycloak (realm `bgp`) | <http://localhost:8180> |
| Mailpit, which catches the e-mail Keycloak sends | <http://localhost:8025> |
| Grafana dashboard | [http://localhost:3000](http://localhost:3000) |
| Prometheus and alert rules | [http://localhost:9090](http://localhost:9090) |
| Metrics and readiness | ports 8081 to 8085 (`/metrics`, `/readyz`), one per service |
| PostgreSQL and MongoDB | `localhost:5433` (database `bgp`) and `localhost:27018` (database `evidence`) |

Local Kafka retention is capped at about 1.5 GiB to limit disk usage. Infrastructure passwords in [deploy/compose.yaml](deploy/compose.yaml) are for development only and can be overridden in `deploy/.env`.

[↑ Back to top](#bgp-internet-disruption-detection)

## Deployment

The platform deploys to Kubernetes with one Helm chart for every environment. Only the values file changes: locally and in staging the chart also runs Kafka, PostgreSQL and MongoDB, while production uses managed services. Every pod waits for what it needs before starting, services run only on the database schema their release expects, and pods meet the Pod Security "restricted" level. KEDA scales the Kafka consumers on their backlog.

To try it on your machine, enable Kubernetes (kubeadm) in Docker Desktop, stop Compose with `make down`, then run `make k8s-up`. The API, Keycloak and Mailpit keep the same addresses, and `make k8s-down` removes everything.

Releases are made with a button in GitHub Actions: only components whose code changed get a new image, and the images and the chart are published to GitHub Container Registry with the release version. The [deployment guide](deploy/helm/README.md) covers the chart, releases, the start-up order, production Secrets and the checks CI runs.

[↑ Back to top](#bgp-internet-disruption-detection)

## Existing tools

| Tool | What it does | Relationship to this project |
|---|---|---|
| [RIPE RIS](https://www.ripe.net/analyse/internet-measurements/routing-information-service-ris/) | Collects global routing data | Primary data source |
| [BGPalerter](https://github.com/nttgin/BGPalerter), [ARTEMIS](https://github.com/FORTH-ICS-INSPIRE/artemis) | Let network operators monitor *their own* prefixes | Not competing; hijack and RPKI checks are used here only as supporting evidence |
| [IODA](https://ioda.inetintel.cc.gatech.edu/) | Multi-signal outage detection and dashboards | Closest overlap; a natural source of independent corroboration |
| [Cloudflare Radar](https://radar.cloudflare.com/) | Traffic-based outage reporting | Possible corroboration (CC BY-NC data licence) |
| [OONI](https://ooni.org/) | Website and app blocking measurements | Covers what BGP cannot see |
| [Access Now #KeepItOn](https://www.accessnow.org/keepiton/) | Documents shutdowns and their impact | Historical labels for validation |

This project focuses on routing-level reconstruction, evidence provenance and reproducibility, and complements these platforms rather than replacing them.

[↑ Back to top](#bgp-internet-disruption-detection)

## Engineering and security

### Engineering practice

Unit tests isolate business rules. Integration tests exercise PostgreSQL and MongoDB with the same restricted permissions the services use, and CI runs them on every commit alongside a per-package coverage report. On every commit, regression tests compare detector and correlator output against recorded excerpts from the YouTube and Egypt replays.

Fuzz tests exercise parsers that handle untrusted routing data. CI runs the Go race detector and `golangci-lint`, then checks that generated Protobuf and OpenAPI code matches the committed files. Run the core Go checks locally with `make dev-check`.

### Observability

Every service exposes Prometheus metrics, and each Kafka consumer reports its own lag. Locally, Prometheus collects them and Grafana opens on a platform dashboard with one row per stage: health, ingestion from RIS Live, Kafka throughput and lag, normalizer, detector, correlator and API. Alert rules flag a service that is down, a lost RIS Live connection, stalled ingestion, growing lag, dead-letter records, API errors and stale RPKI data. In Kubernetes, the chart hands the same dashboard and rules to the cluster's own monitoring.

![Grafana dashboard: service health and ingestion from RIS Live](docs/images/grafana-health-ingest.png)

![Grafana dashboard: Kafka throughput and consumer lag, normalizer and detector](docs/images/grafana-kafka-detector.png)

### Security

The API can create export jobs but cannot modify the incidents or evidence it serves. Integration tests verify that the databases reject those writes. The Go services run as non-root users in distroless containers with read-only filesystems and Linux capabilities dropped.

CI runs `govulncheck` and scans runtime images with Trivy. High or critical findings fail the service image builds. For Keycloak, the gate applies to findings with an available fix. See [SECURITY.md](SECURITY.md) for dependency policies, image pinning and vulnerability reporting.

### Future work

Planned work includes Kafka encryption and per-service permissions, live incident notifications, a production deployment, self-registration with administrator approval and GitHub sign-in.

[↑ Back to top](#bgp-internet-disruption-detection)

## Technical Documentation

The following documents provide deeper technical details about the platform, its architecture, implementation decisions and validation methodology.

| Document | Description |
|---|---|
| [Concepts](docs/concepts.md) | BGP, autonomous systems, IP prefixes, routing and RPKI explained with practical examples |
| [Architecture](docs/architecture.md) | System architecture, service responsibilities, event flow, data ownership and processing design |
| [Data Sources](docs/data-sources.md) | External feeds, reference datasets, access methods, licences and usage limitations |
| [Kafka Topics](docs/kafka-topics.md) | Topic definitions, Protobuf contracts, partition keys, ordering, retention and consumer responsibilities |
| [API](docs/api.md) | REST endpoints, authentication, RBAC, pagination, exports and error handling |
| [Validation](docs/validation.md) | Historical incident replay methodology, detection results and reproducibility checks |
| [Architecture Decision Records](docs/adr/) | Key architectural decisions, alternatives considered and their rationale |
| [Measurements](docs/measurements/) | Live feed throughput and measurement methodology. See [detector benchmarks](docs/architecture.md#the-detector) for latency and memory usage. |
| [Kubernetes deployment](deploy/helm/README.md) | The Helm chart, local use on Docker Desktop, start-up order, production Secrets and checks |
| [Security](SECURITY.md) | Security controls and vulnerability reporting |

[↑ Back to top](#bgp-internet-disruption-detection)

## Project structure

```
bgp-internet-disruption-detection/
├── .github/      GitHub Actions workflows for builds, tests and security checks
├── api/          OpenAPI contract, resource schemas and generated TypeScript types
├── cmd/          Go entry points for services, background jobs and command-line tools
├── deploy/       Docker images, Compose stack, Helm chart and Keycloak configuration
├── docs/         Architecture, design decisions, API guides and performance measurements
├── internal/     Service logic, shared infrastructure, replay and validation code
├── migrations/   Versioned PostgreSQL schema changes
├── proto/        Protobuf definitions for routing events exchanged through Kafka
└── validation/   Historical incident scenarios, test fixtures and replay results
```

[↑ Back to top](#bgp-internet-disruption-detection)

## Data attribution

Routing data is provided by the [RIPE NCC Routing Information Service](https://www.ripe.net/analyse/internet-measurements/routing-information-service-ris/). Reference data comes from the Regional Internet Registries and other sources listed in [docs/data-sources.md](docs/data-sources.md), each subject to its own terms of use.

[↑ Back to top](#bgp-internet-disruption-detection)

## License

[Apache License 2.0](LICENSE)

[↑ Back to top](#bgp-internet-disruption-detection)
