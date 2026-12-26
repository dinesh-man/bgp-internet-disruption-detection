COMPOSE  := docker compose -f deploy/compose.yaml
SERVICES := ingestor refdata normalizer detector correlator
VERSION  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)

.DEFAULT_GOAL := help
.PHONY: help build test test-race test-integration vet fmt fmt-check lint vuln tidy check generate proto-lint \
	up down logs migrate migrate-status refdata replay replay-clean image dev-up dev-shell dev-down

help: ## Show available targets
	@grep -E '^[a-zA-Z_%-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "} {printf "  %-18s %s\n", $$1, $$2}'

# ---- Go targets: run inside the dev container (make dev-shell) or in CI ----

build: ## Build every program in cmd/ into bin/
	go build -o bin/ ./cmd/...

test: ## Run unit tests
	go test ./...

test-race: ## Run unit tests with the race detector
	go test -race ./...

test-integration: ## Migrate the test database, then run integration tests (make up first)
	goose -dir migrations postgres "$$POSTGRES_TEST_MIGRATOR_URL" up
	go test -race -count=1 -p 1 -tags integration ./... # -p 1: packages share the test database

vet: ## Run go vet
	go vet ./...

fmt: ## Format code
	gofmt -s -w .

fmt-check: ## Fail if any file is not gofmt-formatted
	@out="$$(gofmt -s -l .)"; if [ -n "$$out" ]; then echo "unformatted files:"; echo "$$out"; exit 1; fi

lint: ## Run golangci-lint
	golangci-lint run ./...

vuln: ## Check dependencies and code for known vulnerabilities
	govulncheck ./...

tidy: ## Tidy go.mod/go.sum
	go mod tidy

generate: ## Generate Go code from proto/ (commit the result)
	buf generate

proto-lint: ## Lint the Protobuf contracts
	buf lint

check: fmt-check vet lint vuln proto-lint test-race build ## Everything CI runs

# ---- Host targets: local stack, images and dev container ----

up: ## Build and start the local stack (Kafka, PostgreSQL, topics, logins, migrations, Routinator, pipeline services)
	$(COMPOSE) up -d --build kafka kafka-init postgres db-logins migrate mongo mongo-init routinator $(SERVICES)

down: ## Stop all containers (volumes are kept)
	$(COMPOSE) down

logs: ## Follow pipeline service logs
	$(COMPOSE) logs -f $(SERVICES)

migrate: ## Apply pending database migrations now
	$(COMPOSE) run --rm --build migrate

migrate-status: ## Show applied and pending database migrations
	$(COMPOSE) run --rm migrate status

refdata: ## Run the reference-data job now and show its output
	$(COMPOSE) run --rm --build refdata

REPLAY_DB := postgres://migrator:$${MIGRATOR_DB_PASSWORD:-migrator-local-only}@postgres:5432/bgp_replay?sslmode=disable

replay: ## Replay a historical event through an isolated pipeline and check it, e.g. make replay EVENT=egypt-2011 (make up first)
	@test -f validation/events/$(EVENT).env || { echo "usage: make replay EVENT=<name>; events: $$(ls validation/events | sed -n 's/\.env$$//p' | tr '\n' ' ')"; exit 1; }
	$(MAKE) replay-clean
	set -a && . validation/events/$(EVENT).env && set +a && \
		$(COMPOSE) --profile replay up -d --build normalizer-replay detector-replay correlator-replay && \
		$(COMPOSE) exec -T -e DETECTOR_URL=http://detector-replay:8080 -e CORRELATOR_URL=http://correlator-replay:8080 dev \
			go run ./cmd/validate -wait-ready && \
		$(COMPOSE) --profile replay run --rm --build replay
	$(COMPOSE) exec -T -e POSTGRES_REPLAY_URL="$(REPLAY_DB)" -e KAFKA_BROKERS=kafka:9092 \
		-e DETECTOR_METRICS_URL=http://detector-replay:8080/metrics dev \
		go run ./cmd/validate -event validation/events/$(EVENT).json -results validation/results/$(EVENT).json

replay-clean: ## Stop the replay services and delete replay data (live data is never touched)
	$(COMPOSE) --profile replay rm -sf normalizer-replay detector-replay correlator-replay replay
	$(COMPOSE) exec -T kafka sh -c '/opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka:9092 --delete --topic "replay\..*" 2>/dev/null; \
		/opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server kafka:9092 --delete --group normalizer-replay --group correlator-replay --group detector-replay >/dev/null 2>&1; \
		while /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka:9092 --list | grep -q "^replay\."; do sleep 1; done' || true
	$(COMPOSE) up kafka-init db-logins mongo-init >/dev/null
	$(COMPOSE) exec -T -e PGPASSWORD=$${MIGRATOR_DB_PASSWORD:-migrator-local-only} postgres psql -q -h localhost -U migrator -d bgp_replay \
		-c 'TRUNCATE incidents.country_members, incidents.anomalies, incidents.incidents, detector.checkpoints' 2>/dev/null || true
	$(COMPOSE) exec -T mongo mongosh --quiet -u root -p $${MONGO_ROOT_PASSWORD:-mongo-root-local-only} --authenticationDatabase admin \
		--eval 'db.getSiblingDB("evidence_replay").incidents.deleteMany({})' >/dev/null

image: ## Build an image, e.g. make image SERVICE=ingestor (SERVICE=migrate for migrations)
	@test -n "$(SERVICE)" || (echo "usage: make image SERVICE=<name>" && exit 1)
	docker build -f deploy/Dockerfile --target $(if $(filter migrate,$(SERVICE)),migrate,runtime) \
		--build-arg SERVICE=$(SERVICE) --build-arg VERSION=$(VERSION) \
		-t bgp-disruption/$(SERVICE):$(VERSION) .

dev-up: ## Build and start the dev container
	$(COMPOSE) up -d --build dev

dev-shell: ## Open a shell in the dev container
	$(COMPOSE) exec dev bash

dev-down: ## Stop the dev container
	$(COMPOSE) stop dev

dev-%: ## Run any Go target inside the dev container, e.g. make dev-test, make dev-check
	$(COMPOSE) exec dev make $*
