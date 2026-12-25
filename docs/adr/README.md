# Architecture Decision Records

Each ADR records one significant decision: the context, the decision, the alternatives considered and the consequences. New ADRs copy [0000-template.md](0000-template.md) and take the next number.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-why-kafka.md) | Kafka as the event backbone instead of direct database writes | Accepted |
| [0002](0002-franz-go-kafka-client.md) | franz-go as the Kafka client | Accepted |
| [0003](0003-protobuf-without-schema-registry.md) | Protobuf contracts managed with buf, without a schema registry | Accepted |
| [0004](0004-containerised-development.md) | Containerised development environment | Accepted |
| [0005](0005-postgresql-incidents-mongodb-evidence.md) | PostgreSQL for incidents, MongoDB for evidence | Accepted |
