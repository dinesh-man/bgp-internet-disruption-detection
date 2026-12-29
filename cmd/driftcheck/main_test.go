package main

import (
	"strings"
	"testing"
)

const rendered = `
apiVersion: v1
kind: Secret
metadata: { name: bgp-api }
stringData:
  POSTGRES_URL: postgres://api:pw@postgres:5432/bgp
---
apiVersion: v1
kind: Secret
metadata: { name: bgp-keycloak }
stringData:
  BGP_SCRIPTS_CERT: local-cert
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: api }
spec:
  template:
    spec:
      initContainers:
        - name: wait-for-migrations
          env: [{ name: IGNORED, value: "1" }]
      containers:
        - name: api
          env:
            - { name: LOG_LEVEL, value: info }
          envFrom:
            - secretRef: { name: bgp-api }
---
apiVersion: batch/v1
kind: CronJob
metadata: { name: refdata }
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: refdata
              env: [{ name: LOG_LEVEL, value: info }]
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: keycloak }
spec:
  template:
    spec:
      containers:
        - name: keycloak
          env:
            - name: BGP_SCRIPTS_CERT
              valueFrom: { secretKeyRef: { name: bgp-keycloak, key: BGP_SCRIPTS_CERT } }
`

func TestChartEnvResolvesSecretsAndSkipsInitContainers(t *testing.T) {
	env, err := chartEnv(strings.NewReader(rendered))
	if err != nil {
		t.Fatal(err)
	}
	if got := env["api"]; len(got) != 2 || got["POSTGRES_URL"] != "postgres://api:pw@postgres:5432/bgp" || got["LOG_LEVEL"] != "info" {
		t.Fatalf("api env = %v", got)
	}
	if got := env["refdata"]["LOG_LEVEL"]; got != "info" {
		t.Fatalf("refdata (CronJob) LOG_LEVEL = %q", got)
	}
	if got := env["keycloak"]["BGP_SCRIPTS_CERT"]; got != "local-cert" {
		t.Fatalf("keycloak BGP_SCRIPTS_CERT = %q", got)
	}
}

func TestCompare(t *testing.T) {
	compose := map[string]map[string]string{
		"api":      {"LOG_LEVEL": "info", "POSTGRES_URL": "a", "ONLY_COMPOSE": "x"},
		"keycloak": {}, // no make keycloak-key on this machine (CI)
	}
	chart := map[string]map[string]string{
		"api":      {"LOG_LEVEL": "debug", "POSTGRES_URL": "a", "ONLY_CHART": "y"},
		"keycloak": {"BGP_SCRIPTS_CERT": "ci"},
	}
	got := strings.Join(compare(compose, chart), "\n")
	for _, want := range []string{
		`api: LOG_LEVEL is "info" in Compose but "debug" in the chart`,
		"api: ONLY_COMPOSE is set in Compose but not in the chart",
		"api: ONLY_CHART is set in the chart but not in Compose",
		"ingestor: not in Compose",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing problem %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "BGP_SCRIPTS_CERT") {
		t.Errorf("BGP_SCRIPTS_CERT is per machine and must not be compared:\n%s", got)
	}
}
