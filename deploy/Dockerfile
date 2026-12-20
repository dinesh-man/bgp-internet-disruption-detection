# syntax=docker/dockerfile:1

ARG GO_VERSION=1.27.4

# Development image: Go toolchain plus the project's tooling, pinned.
# Used by the `dev` service in deploy/compose.yaml so nothing is installed on the host.
FROM golang:${GO_VERSION} AS dev
ARG GOLANGCI_LINT_VERSION=v2.16.0
ARG BUF_VERSION=v1.76.0
ARG PROTOC_GEN_GO_VERSION=v1.36.12
RUN go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${GOLANGCI_LINT_VERSION} \
 && go install github.com/bufbuild/buf/cmd/buf@${BUF_VERSION} \
 && go install google.golang.org/protobuf/cmd/protoc-gen-go@${PROTOC_GEN_GO_VERSION} \
 && rm -rf /root/.cache/go-build /go/pkg/mod
WORKDIR /workspace
