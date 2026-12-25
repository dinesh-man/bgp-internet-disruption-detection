COMPOSE  := docker compose -f deploy/compose.yaml
SERVICES := ingestor refdata normalizer detector correlator
VERSION  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)

.DEFAULT_GOAL := help
.PHONY: help build test test-race test-integration vet fmt fmt-check lint vuln tidy check generate proto-lint \
	up down logs migrate migrate-status refdata image dev-up dev-shell dev-down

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
