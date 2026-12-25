# ADR-0005: PostgreSQL for incidents, MongoDB for evidence

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

The correlator produces two kinds of data with different shapes and access patterns:

- **Incidents** — the system of record: status changes, relational queries ("open incidents in country X", joins with reference data), and the country rollup that groups network incidents. These need transactions and strong consistency.
- **Evidence** — everything a report is based on: every prefix with its peer counts, RPKI result, snapshot time, rule version and source position, plus a timeline appended as the incident evolves (prefixes affected, recovering, failing again). One incident can have hundreds of prefixes; future evidence types (for example active measurements or outside reports) will add new shapes. Evidence is written incrementally, read as a whole, and only needed for a limited time.

PostgreSQL could store evidence too; there is no hard limit it cannot work around at our sizes. The question is which store fits the evidence workload better.

## Decision

- **PostgreSQL** (schema `incidents`) holds incidents, their prefix-level anomalies and country memberships — the system of record.
- **MongoDB 8** (database `evidence`, collection `incidents`) holds one **evidence document per incident**, keyed by the incident ID.
- Each evidence document has a **content hash** (SHA-256 over its facts and measurements in a canonical order — not names, report text or bookkeeping times); the same hash is stored on the incident row in PostgreSQL, so a report can be checked against its evidence and a replay of the same data must reproduce it.
- **Write order:** evidence first, then the PostgreSQL transaction, then the Kafka offset commit. Both writes are idempotent upserts — evidence fields are replaced with current values and timeline entries are added with `$addToSet` from deterministic entries — so a crash between them is repaired by repeating both.
- Documents expire automatically through a **TTL index** one year after the incident closed; incident rows in PostgreSQL are kept.

## Why MongoDB for evidence

| Need | PostgreSQL | MongoDB |
|---|---|---|
| Append as the incident evolves | A JSONB value is rewritten in full on every update — write amplification and dead row versions for VACUUM; or several child tables that make reading the whole evidence a multi-join query | Targeted updates inside the document (`$set` a field, `$addToSet` timeline entries); no VACUUM |
| Evolving shape (new evidence types) | A migration per new type, or loosely typed JSONB | Documents of different shapes are normal; a JSON-schema validator enforces the required fields |
| Read the whole evidence | Joins across child tables, or one large JSONB value | One document lookup |
| Retention | Partitioning plus a cleanup job | TTL index |
| Isolation | Large evidence reads and writes compete with incident transactions | Separate system, tuned and scaled on its own |

## Alternatives considered

| Option | Why not |
|---|---|
| Evidence as JSONB in PostgreSQL | Simplest operationally and transactional with the incident row, but append-heavy updates of large values rewrite the whole value, and evolving evidence types end up loosely typed or need migrations |
| Evidence in child tables in PostgreSQL | Strongly typed, but every new evidence type needs new tables, and reading one incident's evidence becomes a multi-join query |
| Object storage (files per incident) | Cheap for archives, but no partial updates, no queries and no TTL without extra tooling |

## Consequences

- **Positive:** each store does what it is good at; evidence can grow new kinds without migrations; retention is automatic; the content hash makes reports verifiable and reproducible.
- **Negative / trade-offs:** a second database to run, secure and back up; no transaction spans both, which idempotent writes, the write order and the shared hash compensate for; MongoDB users, the validator and indexes need their own setup step (`mongo-init`), like logins and migrations for PostgreSQL.
- **Follow-ups:** the API (Step 7) reads incidents from PostgreSQL and evidence from MongoDB with read-only users; production uses a replica set (and backups) instead of the single local node.
