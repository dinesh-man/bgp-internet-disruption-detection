COMPOSE  := docker compose -f deploy/compose.yaml
SERVICES := ingestor
VERSION  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)

.DEFAULT_GOAL := help
.PHONY: help build test test-race test-integration vet fmt fmt-check lint vuln tidy check \
	up down logs image dev-up dev-shell dev-down

help: ## Show available targets
	@grep -E '^[a-zA-Z_%-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "} {printf "  %-18s %s\n", $$1, $$2}'

# ---- Go targets: run inside the dev container (make dev-shell) or in CI ----

build: ## Build every program in cmd/ into bin/
	go build -o bin/ ./cmd/...

test: ## Run unit tests
	go test ./...

test-race: ## Run unit tests with the race detector
	go test -race ./...

test-integration: ## Run integration tests against the compose infrastructure (make up first)
	go test -race -count=1 -tags integration ./...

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

check: fmt-check vet lint vuln test-race build ## Everything CI runs

# ---- Host targets: local stack, images and dev container ----

up: ## Build and start the local stack (Kafka, topic setup, pipeline services)
	$(COMPOSE) up -d --build kafka kafka-init $(SERVICES)

down: ## Stop all containers (volumes are kept)
	$(COMPOSE) down

logs: ## Follow pipeline service logs
	$(COMPOSE) logs -f $(SERVICES)

image: ## Build a service's runtime image, e.g. make image SERVICE=ingestor
	@test -n "$(SERVICE)" || (echo "usage: make image SERVICE=<name>" && exit 1)
	docker build -f deploy/Dockerfile --target runtime \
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
