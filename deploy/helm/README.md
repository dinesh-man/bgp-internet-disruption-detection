# Helm chart

[`bgp/`](bgp/) deploys the whole platform to Kubernetes. It is **one chart for every environment**: the same templates and images everywhere, with only the values file changing.

| Values file | Where | Kafka, PostgreSQL, MongoDB | Secrets |
|---|---|---|---|
| [`values-local.yaml`](bgp/values-local.yaml) | Docker Desktop's Kubernetes, staging | Run in the cluster (single-replica StatefulSets, the same images as Compose) | Created by the chart from development-only passwords |
| [`values.yaml`](bgp/values.yaml) | Production | Managed services; set their addresses | Provided by the operator (below) |

Compose stays the everyday development environment. Kubernetes is the production deployment, tried locally on demand and checked statically in CI.

## Running it locally

1. Docker Desktop → Settings → Kubernetes → Enable Kubernetes, choose **kubeadm** (its single node uses Docker's own images, so locally built images run without a registry), Apply & restart.
2. Stop Compose (`make down`): both at once exceed Docker Desktop's memory.
3. `make k8s-up`: builds the images, installs KEDA and the chart, and waits until everything is ready. The API (`http://localhost:8000/docs`), Keycloak (`http://localhost:8180`) and Mailpit (`http://localhost:8025`) keep their Compose addresses.
4. `make k8s-status`, `make k8s-logs C=detector`; `make k8s-down` uninstalls (volumes kept; `K8S_PURGE=1` deletes them too).

`helm` and `kubectl` run in a throwaway dev container with the kubeconfig mounted read-only, so nothing is installed on the host. The namespace enforces the Pod Security **restricted** level.

## How a release starts

Everything is created at once, and each pod waits, in init containers, for what it needs instead of crash-looping:

| Pod | Waits until |
|---|---|
| `db-logins`, `mongo-init`, `kafka-topics` Jobs | PostgreSQL, MongoDB or Kafka accept connections |
| `migrate` Job | The migrator's login exists |
| Services | The database has **every migration of their release** (`migrate wait`, run with the service's own login, which may only read the version table); their Kafka topics exist; the API also waits for its MongoDB login and for Keycloak |
| Keycloak | Its database login exists |

Jobs carry the release revision in their names, so every `helm upgrade` runs them again; new code therefore never starts against an old schema. An upgrade replaces only the workloads whose definition changed: changing Kafka's settings replaced only Kafka. Its clients exit when the broker is unreachable and Kubernetes restarts them, as Compose does, so they were back once Kafka was.

## What runs where

| Component | Kind | Scaling |
|---|---|---|
| ingestor | Deployment, `Recreate` | One replica by design: RIS Live is a broadcast ([ADR-0001](../../docs/adr/0001-why-kafka.md)) |
| normalizer, correlator | Deployment | KEDA on consumer lag, up to 6 (one per partition) |
| detector | StatefulSet, own cache volume per pod | KEDA available, off by default (each rebalance reloads checkpoints) |
| api | Deployment | CPU-based HorizontalPodAutoscaler in production |
| refdata | CronJob (daily) and a Job per release | — |
| routinator, keycloak | Deployment, `Recreate` | One replica |
| kafka, postgres, mongo, mailpit | StatefulSet / Deployment | Local and staging only |

Every pod runs as non-root with a read-only root filesystem (Kafka's image excepted: it writes its configuration at start-up), no Linux capabilities, no privilege escalation and the `RuntimeDefault` seccomp profile.

**Network policies:** default deny, then only the connections the platform makes, generated from one table in [`networkpolicies.yaml`](bgp/templates/networkpolicies.yaml) so a receiver's ingress rule and its senders' egress rules always agree. Only the ingestor, detector, refdata and Routinator reach the internet. They need a network plugin that enforces policies (Calico, Cilium; the default on the major managed clusters): **Docker Desktop's Kubernetes does not enforce them**, so locally they are validated but not active.

## Monitoring

Every Go service's pod carries the standard scrape annotations (`prometheus.io/scrape`, port 8080, `/metrics`). With `monitoring.enabled: true`, for clusters running the Prometheus Operator (kube-prometheus-stack or a managed equivalent), the chart also creates:

- a `PodMonitor` for the five services, labelling each series with `job` = component, as the local Prometheus does;
- a `PrometheusRule` with the platform's alert rules;
- a ConfigMap with the Grafana dashboard, labelled `grafana_dashboard: "1"` for Grafana's dashboard loader;
- a network policy letting the monitoring namespace (`networkPolicies.monitoringNamespace`) scrape port 8080.

Set `monitoring.labels` to the labels your Prometheus selects monitors and rules by (for kube-prometheus-stack, usually `release: <its release name>`). The rules and the dashboard are the same files the local Prometheus and Grafana use, in [`files/observability/`](bgp/files/observability/).

## Production Secrets

With `secrets.create: false`, create these Secrets in the release's namespace:

| Secret | Keys |
|---|---|
| `bgp-migrate` | `POSTGRES_URL` (the migrator login) |
| `bgp-refdata`, `bgp-normalizer`, `bgp-detector` | `POSTGRES_URL` (the component's own login) |
| `bgp-correlator`, `bgp-api` | `POSTGRES_URL`, `MONGO_URL` |
| `bgp-keycloak` | `KC_DB_USERNAME`, `KC_DB_PASSWORD`, `KC_BOOTSTRAP_ADMIN_USERNAME`, `KC_BOOTSTRAP_ADMIN_PASSWORD`, `BGP_SCRIPTS_CERT`, `WAIT_POSTGRES_URL` |

The logins and their permissions are those of [`files/postgres-logins.sh`](bgp/files/postgres-logins.sh) and [`files/mongo-init.js`](bgp/files/mongo-init.js), created by the provider in production.

## Releases

Releases are made by hand: **Actions → release → Run workflow**, choosing `patch`, `minor` or `major` (the first release is `0.1.0`). `dry_run` plans, builds and scans without publishing anything. A release runs only on `main` after CI has passed on that commit, and:

1. works out the next version and which components changed since the previous release ([`cmd/releaseplan`](../../cmd/releaseplan/), from each program's Go dependencies; `go.mod`, `go.sum` and the Dockerfile change every Go image; Keycloak by its folder);
2. builds and scans (Trivy) only the changed images, and publishes them as `ghcr.io/dinesh-man/bgp-<component>:<version>`;
3. publishes the chart as `oci://ghcr.io/dinesh-man/charts/bgp` with the same version, recording every component's image;
4. creates the tag and the GitHub Release, listing each component's version.

An unchanged component keeps the version of the release in which it last changed, so a release restarts only what changed and gaps such as `0.1.0` → `0.1.2` are normal. Preview a release locally with `go run ./cmd/releaseplan -bump patch` in the dev container.

Install a release:

```bash
helm install bgp oci://ghcr.io/dinesh-man/charts/bgp --version 0.1.0 \
  --namespace bgp --create-namespace -f your-values.yaml
```

## Checks

`make chart-check` and `make observability-check` (CI job `deploy`) run, without a cluster:

- `helm lint --strict` with each values file;
- schema validation of the rendered manifests, also rendered with `monitoring.enabled` (kubeconform, with KEDA's and the Prometheus Operator's CRDs);
- policy rules (kube-linter): non-root, read-only root, limits, probes, no `latest` images;
- `promtool` on the local Prometheus configuration and the alert rules, and a check that every dashboard panel uses the data-source variable, so the dashboard works with any Grafana;
- **drift check** ([`cmd/driftcheck`](../../cmd/driftcheck/)): every service must get the same environment, names and values, from Compose and from the chart with local values; the only exception is the scripts certificate, created per machine by `make keycloak-key`.
