COMPOSE  := docker compose -f deploy/compose.yaml
SERVICES := ingestor refdata normalizer detector correlator api
VERSION  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)

.DEFAULT_GOAL := help
.PHONY: help build test test-race test-integration test-integration-db coverage-report vet fmt fmt-check lint vuln tidy check generate proto-lint api-generate api-lint api-swagger-ui keycloak-key token passkey-invite \
	up down logs migrate migrate-status refdata replay replay-clean image dev-up dev-shell dev-down \
	chart-lint chart-drift chart-check observability-check k8s-check k8s-up k8s-status k8s-logs k8s-down

help: ## Show available targets
	@grep -E '^[a-zA-Z0-9_%-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "} {printf "  %-18s %s\n", $$1, $$2}'

# ---- Go targets: run inside the dev container (make dev-shell) or in CI ----

build: ## Build every program in cmd/ into bin/
	go build -o bin/ ./cmd/...

test: ## Run unit tests
	go test ./...

test-race: ## Run unit tests with the race detector (coverage in coverage.unit.out)
	go test -race -coverprofile=coverage.unit.out ./...

# Integration tests come in three groups, selected by build tags: database tests
# (tag integration; PostgreSQL and MongoDB, what CI runs), plus kafka and keycloak.
# -p 1: packages share the test database. TESTFLAGS can be overridden (CI does).
TESTFLAGS ?=
MIGRATE_TEST_DB = POSTGRES_URL="$$POSTGRES_TEST_MIGRATOR_URL" go run ./cmd/migrate up
# Packages with database integration tests, found by their build line, so the unit
# tests of every other package (run by test-race) are not repeated.
DB_TEST_PKGS = $(addprefix ./,$(sort $(dir $(shell grep -rlx '//go:build integration' --include='*_test.go' internal))))

test-integration: ## Migrate the test database, then run every integration test group (make up first)
	$(MIGRATE_TEST_DB)
	go test -race -count=1 -p 1 -tags integration,kafka,keycloak $(TESTFLAGS) ./...

test-integration-db: ## Migrate the test database, then run the database integration tests, as CI does (coverage in coverage.integration.out)
	$(MIGRATE_TEST_DB)
	go test -race -count=1 -p 1 -tags integration -coverprofile=coverage.integration.out $(TESTFLAGS) $(DB_TEST_PKGS)

coverage-report: ## Print coverage per package and in total as a Markdown table, e.g. make coverage-report PROFILE=coverage.unit.out
	@test -f "$(PROFILE)" || { echo "usage: make coverage-report PROFILE=<file> (written by make test-race or make test-integration-db)"; exit 1; }
	@echo "| Package | Coverage |"; echo "|---|---:|"
	@awk -v mod="$$(go list -m)/" 'NR > 1 { n[$$1] = $$2; if ($$3 > 0) hit[$$1] = 1 } \
		END { for (b in n) { p = b; sub(/:.*/, "", p); sub(/\/[^\/]*$$/, "", p); if (index(p, mod) == 1) p = substr(p, length(mod) + 1); \
			s[p] += n[b]; if (b in hit) c[p] += n[b] } \
		for (p in s) printf "| %s | %.1f%% |\n", p, s[p] ? 100 * c[p] / s[p] : 0 }' "$(PROFILE)" | sort
	@awk 'NR > 1 { n[$$1] = $$2; if ($$3 > 0) hit[$$1] = 1 } END { for (b in n) { t += n[b]; if (b in hit) c += n[b] } \
		printf "| **Total** | **%.1f%%** |\n", t ? 100 * c / t : 0 }' "$(PROFILE)"

# Kubernetes chart checks (pinned tools, static only: no cluster). CI runs them;
# locally use make chart-check, which also needs the host's docker for the drift check.
CHART      := deploy/helm/bgp
KUBECONFORM := go run github.com/yannh/kubeconform/cmd/kubeconform@v0.8.0 -strict -summary \
	-kubernetes-version 1.37.4 -schema-location default \
	-schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
KUBE_LINTER := go run golang.stackrox.io/kube-linter/cmd/kube-linter@v0.8.3

chart-lint: ## Lint the Helm chart, render it with each values file, validate schemas and policies (needs helm)
	helm lint --strict $(CHART) -f $(CHART)/values-local.yaml
	helm lint --strict $(CHART)
	mkdir -p bin
	helm template bgp $(CHART) --namespace bgp -f $(CHART)/values-local.yaml --set secrets.keycloak.scriptsCert=ci > bin/chart-local.yaml
	helm template bgp $(CHART) --namespace bgp > bin/chart-production.yaml
	helm template bgp $(CHART) --namespace bgp --set monitoring.enabled=true > bin/chart-monitoring.yaml
	$(KUBECONFORM) bin/chart-local.yaml bin/chart-production.yaml bin/chart-monitoring.yaml
	$(KUBE_LINTER) lint bin/chart-local.yaml bin/chart-production.yaml bin/chart-monitoring.yaml

chart-drift: ## Compare each service's environment in Compose and the chart (needs COMPOSE_JSON and chart-lint's output)
	@test -f "$(COMPOSE_JSON)" || { echo "usage: make chart-drift COMPOSE_JSON=<docker compose config --format json output>"; exit 1; }
	go run ./cmd/driftcheck $(COMPOSE_JSON) bin/chart-local.yaml

# API contract tooling (pinned): api/openapi.yaml is the source of truth.
OAPI_CODEGEN       := go run github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@v2.9.0
OPENAPI_TYPESCRIPT := npx --yes openapi-typescript@7.13.0
REDOCLY            := npx --yes @redocly/cli@2.97.0

api-generate: ## Bundle the modular contract (api/) and generate the Go server code and TypeScript types from it
	$(REDOCLY) bundle --config api/redocly.yaml api/openapi.yaml -o /tmp/openapi.bundled.yaml
	{ echo "# GENERATED by make api-generate from api/openapi.yaml and the module files it references. DO NOT EDIT."; \
	  cat /tmp/openapi.bundled.yaml; } > api/openapi.gen.yaml
	$(OAPI_CODEGEN) -config api/oapi-codegen.yaml api/openapi.gen.yaml
	$(OPENAPI_TYPESCRIPT) api/openapi.gen.yaml -o api/typescript/schema.d.ts

SWAGGER_UI_VERSION := 5.36.0

api-swagger-ui: ## Refresh the Swagger UI assets served at /docs (npm verifies the package's integrity hash)
	rm -rf /tmp/swagger-ui && mkdir -p /tmp/swagger-ui
	cd /tmp/swagger-ui && npm pack --silent swagger-ui-dist@$(SWAGGER_UI_VERSION) && tar xzf swagger-ui-dist-$(SWAGGER_UI_VERSION).tgz
	cp /tmp/swagger-ui/package/swagger-ui-bundle.js /tmp/swagger-ui/package/swagger-ui.css \
		/tmp/swagger-ui/package/oauth2-redirect.html /tmp/swagger-ui/package/oauth2-redirect.js \
		/tmp/swagger-ui/package/favicon-32x32.png /tmp/swagger-ui/package/LICENSE internal/api/docs/

api-lint: ## Lint the OpenAPI contract
	$(REDOCLY) lint --config api/redocly.yaml api/openapi.yaml

vet: ## Run go vet, integration tests included (so CI compiles the groups it does not run)
	go vet -tags integration,kafka,keycloak ./...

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

# Identity (Keycloak, realm "bgp"): no passwords and no client secrets. Scripts
# authenticate with a signed key; people register a passkey from an e-mailed link.
KEYCLOAK_KEY := deploy/keycloak/dev/keys.env
CLIENT ?= bgp-scripts
NAME   ?= researcher
DEVTOOL = $(COMPOSE) run --rm --no-deps -e KEYCLOAK_URL=http://keycloak:8080 \
	-e OIDC_TOKEN_URL=http://keycloak:8080/realms/bgp/protocol/openid-connect/token dev go run ./cmd/devtoken

up: $(KEYCLOAK_KEY) ## Build and start the local stack (Kafka, PostgreSQL, MongoDB, Keycloak, migrations, Routinator, Prometheus, Grafana, services)
	$(COMPOSE) up -d --build kafka kafka-init postgres db-logins migrate mongo mongo-init routinator mailpit keycloak prometheus grafana $(SERVICES)

$(KEYCLOAK_KEY):
	$(COMPOSE) run --rm --no-deps dev go run ./cmd/devtoken keygen

keycloak-key: $(KEYCLOAK_KEY) ## Create the local scripts clients' signing key (once; git-ignored; make up does it)

token: ## Print an access token for a scripts client, e.g. curl -H "Authorization: Bearer $$(make -s token)" (CLIENT=bgp-research-scripts for exports only)
	@$(DEVTOOL) token -client $(CLIENT) 2>/dev/null || $(DEVTOOL) token -client $(CLIENT)

passkey-invite: ## E-mail a user a passkey enrolment link, shown in Mailpit at http://localhost:8025 (NAME=researcher)
	@$(DEVTOOL) invite -user $(NAME)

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

# Image names: $(IMAGE_REPO)<service>:$(VERSION). Releases use ghcr.io/dinesh-man/bgp-.
IMAGE_REPO ?= bgp-disruption/
REVISION   ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)

image: ## Build an image, e.g. make image SERVICE=ingestor (migrate for the migrations, keycloak for Keycloak)
	@test -n "$(SERVICE)" || (echo "usage: make image SERVICE=<name>" && exit 1)
	docker build $(if $(filter keycloak,$(SERVICE)),deploy/keycloak,-f deploy/Dockerfile --target runtime --build-arg SERVICE=$(SERVICE) .) \
		--build-arg VERSION=$(VERSION) --build-arg REVISION=$(REVISION) \
		-t $(IMAGE_REPO)$(SERVICE):$(VERSION)

# ---- Kubernetes on Docker Desktop (Settings > Kubernetes > Enable, kubeadm) ----
# The production deployment, tried locally on demand: the chart deploy/helm/bgp with
# values-local.yaml (everything in the cluster). Compose and the cluster are used one
# at a time. helm and kubectl run in a throwaway dev container with the kubeconfig
# mounted read-only, so nothing is installed on the host.
K8S_NAMESPACE ?= bgp
K8S_CONTEXT   ?= docker-desktop
# Docker Desktop's API server, as reached from inside a container.
K8S_SERVER    ?= https://kubernetes.docker.internal:6443
KEDA_VERSION  := 2.21.2
K8S_RUN = $(COMPOSE) run --rm --no-deps -e KUBECACHEDIR=/tmp/kube-cache -v $(HOME)/.kube:/root/.kube:ro dev
KUBECTL = $(K8S_RUN) kubectl --context $(K8S_CONTEXT) --server $(K8S_SERVER)
HELM    = $(K8S_RUN) helm --kube-context $(K8S_CONTEXT) --kube-apiserver $(K8S_SERVER)

# Observability files, checked with the same Prometheus image the stack runs.
PROMETHEUS_IMAGE := prom/prometheus:v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c
OBSERVABILITY    := deploy/helm/bgp/files/observability

observability-check: ## Check the Prometheus configuration, the alert rules and the Grafana dashboard (host; needs docker and python3)
	docker run --rm --entrypoint promtool \
		-v $(CURDIR)/deploy/observability/prometheus.yml:/etc/prometheus/prometheus.yml:ro \
		-v $(CURDIR)/$(OBSERVABILITY)/alerts.yaml:/etc/prometheus/alerts.yaml:ro \
		$(PROMETHEUS_IMAGE) check config /etc/prometheus/prometheus.yml
	@python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); \
		bad=[p["title"] for p in d["panels"] for t in p.get("targets",[]) if t.get("datasource",{}).get("uid")!="$${datasource}"]; \
		sys.exit("dashboard panels not using the data-source variable: %s" % bad) if bad else print("dashboard: %d panels, all on the data-source variable" % sum(p["type"]!="row" for p in d["panels"]))' \
		$(OBSERVABILITY)/dashboard.json

chart-check: ## Run every chart check in the dev container, as CI does (static; no cluster needed)
	mkdir -p bin
	$(COMPOSE) config --format json > bin/compose.json
	$(COMPOSE) exec -T dev make chart-lint chart-drift COMPOSE_JSON=bin/compose.json

k8s-check:
	@test -f $(HOME)/.kube/config || { echo "no kubeconfig: enable Kubernetes in Docker Desktop (Settings > Kubernetes)"; exit 1; }
	@if $(COMPOSE) ps --status running --services 2>/dev/null | grep -qvxE '(dev)?'; then \
		echo "the Compose stack is running; stop it first (make down): both at once exceed Docker Desktop's memory"; exit 1; fi

k8s-up: k8s-check $(KEYCLOAK_KEY) ## Build the images and install the platform on Docker Desktop's Kubernetes (KEDA included)
	$(COMPOSE) build migrate keycloak $(SERVICES)
	$(HELM) upgrade --install keda keda --repo https://kedacore.github.io/charts --version $(KEDA_VERSION) \
		--namespace keda --create-namespace --wait
	@# Pod Security "restricted" is enforced: a pod that weakens the hardening is refused.
	-@$(KUBECTL) create namespace $(K8S_NAMESPACE) >/dev/null 2>&1
	$(KUBECTL) label namespace $(K8S_NAMESPACE) pod-security.kubernetes.io/enforce=restricted --overwrite
	$(HELM) upgrade --install bgp deploy/helm/bgp --namespace $(K8S_NAMESPACE) \
		-f deploy/helm/bgp/values-local.yaml \
		--set-string secrets.keycloak.scriptsCert="$$(sed -n 's/^BGP_SCRIPTS_CERT=//p' $(KEYCLOAK_KEY))"
	$(KUBECTL) -n $(K8S_NAMESPACE) wait --for=condition=Available deployment --all --timeout=15m
	@echo "waiting for the detector (its first start downloads about 3.5 GB of snapshots)"
	$(KUBECTL) -n $(K8S_NAMESPACE) rollout status statefulset/detector --timeout=30m
	@$(MAKE) -s k8s-status

k8s-status: ## Show the platform's pods, services, volumes and autoscalers on Docker Desktop's Kubernetes
	$(KUBECTL) -n $(K8S_NAMESPACE) get pods,services,pvc,cronjobs,hpa
	-@$(KUBECTL) -n $(K8S_NAMESPACE) get scaledobjects 2>/dev/null

k8s-logs: ## Follow a component's logs in Kubernetes, e.g. make k8s-logs C=detector
	@test -n "$(C)" || { echo "usage: make k8s-logs C=<component>"; exit 1; }
	$(KUBECTL) -n $(K8S_NAMESPACE) logs -f --tail=100 --all-containers --prefix -l app.kubernetes.io/name=$(C)

k8s-down: ## Uninstall the platform and KEDA (volumes are kept; K8S_PURGE=1 deletes them too)
	-$(HELM) uninstall bgp --namespace $(K8S_NAMESPACE) --wait
	-$(HELM) uninstall keda --namespace keda --wait
	@if [ "$(K8S_PURGE)" = "1" ]; then $(KUBECTL) delete namespace $(K8S_NAMESPACE) keda --ignore-not-found; fi

dev-up: ## Build and start the dev container
	$(COMPOSE) up -d --build dev

dev-shell: ## Open a shell in the dev container
	$(COMPOSE) exec dev bash

dev-down: ## Stop the dev container
	$(COMPOSE) stop dev

dev-%: ## Run any Go target inside the dev container, e.g. make dev-test, make dev-check
	$(COMPOSE) exec dev make $*
