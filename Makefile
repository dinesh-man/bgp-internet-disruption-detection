COMPOSE := docker compose -f deploy/compose.yaml

.DEFAULT_GOAL := help
.PHONY: help build test test-race test-integration vet fmt fmt-check lint tidy check \
	up down logs dev-up dev-shell dev-down

help: ## Show available targets
	@grep -E '^[a-zA-Z_%-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "} {printf "  %-18s %s\n", $$1, $$2}'

# ---- Go targets: run inside the dev container (make dev-shell) or in CI ----

build: ## Build every program in cmd/ into bin/
	go build -o bin/ ./cmd/...

test: ## Run unit tests
	go test ./...

test-race: ## Run unit tests with the race detector
	go test -race ./...

test-integration: ## Run integration tests (needs Kafka/Postgres/Mongo containers)
	go test -race -tags integration ./...

vet: ## Run go vet
	go vet ./...

fmt: ## Format code
	gofmt -s -w .

fmt-check: ## Fail if any file is not gofmt-formatted
	@out="$$(gofmt -s -l .)"; if [ -n "$$out" ]; then echo "unformatted files:"; echo "$$out"; exit 1; fi

lint: ## Run golangci-lint
	golangci-lint run ./...

tidy: ## Tidy go.mod/go.sum
	go mod tidy

check: fmt-check vet lint test-race build ## Everything CI runs

# ---- Host targets: local infrastructure and dev container ----

up: ## Start local infrastructure (Kafka, ...)
	$(COMPOSE) up -d kafka

down: ## Stop all containers (volumes are kept)
	$(COMPOSE) down

logs: ## Follow infrastructure logs
	$(COMPOSE) logs -f kafka

dev-up: ## Build and start the dev container
	$(COMPOSE) up -d --build dev

dev-shell: ## Open a shell in the dev container
	$(COMPOSE) exec dev bash

dev-down: ## Stop the dev container
	$(COMPOSE) stop dev

dev-%: ## Run any Go target inside the dev container, e.g. make dev-test, make dev-check
	$(COMPOSE) exec dev make $*
