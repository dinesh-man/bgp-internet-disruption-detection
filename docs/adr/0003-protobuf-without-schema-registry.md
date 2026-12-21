# ADR-0003: Protobuf contracts managed with buf, without a schema registry

- **Status:** Accepted
- **Date:** 2026-12-18

## Context

Components communicate only through Kafka, so message formats are the contracts between independently deployed services. Contracts must be typed, compact at high volume, and evolve without breaking running consumers. The project has one owner and a single repository.

## Decision

- `routing.raw` carries the **original RIS Live JSON**, unchanged, so the raw input stays faithful to the source.
- All later topics use **Protobuf** messages defined in `proto/<name>/v1/` at the repository root — contracts belong to no single service, since producer and consumer share them. Go code is generated with Google's official `protoc-gen-go` plugin, run by `buf generate` (`make generate`), and committed next to the `.proto` files so ordinary builds need no extra tools.
- Contracts are governed by [**buf**](https://buf.build/docs/): `buf lint` for style and `buf breaking` against `main` in CI to block incompatible changes. Breaking changes require a new package version (`v2`). The evolution rules — new numbers for new fields, reserved numbers for removed ones, consumers deployed before producers — are in [kafka-topics.md](../kafka-topics.md#changing-a-contract-safely).
- The message type is carried in a `schema` record header (see [kafka-topics.md](../kafka-topics.md)).
- **No schema registry** for now.

## Alternatives considered

| Option | Why not |
|---|---|
| JSON everywhere | Larger payloads at thousands of messages per second, field names repeated in every message, no compile-time types, weak compatibility guarantees |
| Avro + schema registry | Extra infrastructure to run; registry-based compatibility is not needed when all producers and consumers live in one repository and CI already checks compatibility |
| Protobuf + schema registry | Useful with many teams or external consumers; adds a service and runtime dependency without solving a current problem |

## Consequences

- **Positive:** typed, compact contracts; compatibility enforced before merge; no extra runtime dependency.
- **Negative / trade-offs:** external consumers would need the `.proto` files from this repository; no central runtime schema lookup.
- **Follow-ups:** revisit a schema registry if third parties consume the topics or contracts move to separate repositories.
