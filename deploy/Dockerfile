# syntax=docker/dockerfile:1

# One Dockerfile for every image, used unchanged locally and in production.
#   docker build -f deploy/Dockerfile --target runtime --build-arg SERVICE=ingestor .
#   (migrate is a program like the others: --build-arg SERVICE=migrate)

ARG GO_VERSION=1.27.5
ARG DISTROLESS=gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

# ---- base: pinned Go toolchain -------------------------------------------------
FROM golang:${GO_VERSION} AS base
WORKDIR /src

# ---- node: JavaScript runtime for API tooling (TypeScript types, contract lint) ----
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS node

# ---- dev: toolchain plus project tooling; local development only, never shipped --
FROM base AS dev
ARG GOLANGCI_LINT_VERSION=v2.16.0
ARG BUF_VERSION=v1.76.0
ARG PROTOC_GEN_GO_VERSION=v1.36.12
ARG GOVULNCHECK_VERSION=v1.11.0
RUN go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${GOLANGCI_LINT_VERSION} \
 && go install github.com/bufbuild/buf/cmd/buf@${BUF_VERSION} \
 && go install google.golang.org/protobuf/cmd/protoc-gen-go@${PROTOC_GEN_GO_VERSION} \
 && go install golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION} \
 && rm -rf /root/.cache/go-build /go/pkg/mod
# Kubernetes tools (make k8s-*): official binaries, verified against pinned checksums.
ARG TARGETARCH
ARG HELM_VERSION=v4.3.3
ARG KUBECTL_VERSION=v1.37.4
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) helm_sha=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656; kubectl_sha=dbb78632a3ce9f64c5dbe98bf4200d3063ef67f806745cdf95caf0e1497f4ca8 ;; \
      arm64) helm_sha=4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637; kubectl_sha=266da77a984d697e61062c7e37ddfee81b95804913ea7e564a9188a04784d871 ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSLo /tmp/helm.tgz "https://get.helm.sh/helm-${HELM_VERSION}-linux-${TARGETARCH}.tar.gz"; \
    echo "${helm_sha}  /tmp/helm.tgz" | sha256sum -c -; \
    tar -xzf /tmp/helm.tgz -C /tmp "linux-${TARGETARCH}/helm"; \
    install -m 0755 "/tmp/linux-${TARGETARCH}/helm" /usr/local/bin/helm; \
    curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${TARGETARCH}/kubectl"; \
    echo "${kubectl_sha}  /usr/local/bin/kubectl" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/kubectl; \
    rm -rf /tmp/helm.tgz "/tmp/linux-${TARGETARCH}"
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
WORKDIR /workspace

# ---- build: static binary for one program --------------------------------------
FROM base AS build
ARG SERVICE
ARG VERSION=dev
RUN test -n "${SERVICE}" || (echo "build-arg SERVICE is required" >&2 && exit 1)
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/app ./cmd/${SERVICE} && \
    mkdir -p /out/cache

# ---- runtime: one program in distroless, no shell, non-root ---------------------
FROM ${DISTROLESS} AS runtime
ARG SERVICE
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/dinesh-man/bgp-internet-disruption-detection" \
      org.opencontainers.image.title="${SERVICE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/app /app
# The only writable path, for services that need a cache (mounted as a volume;
# the root filesystem stays read-only).
COPY --from=build --chown=65532:65532 /out/cache /var/cache/app
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/app"]
