{{/* Labels of a component: bgp.labels (dict "root" $ "name" "ingestor") */}}
{{- define "bgp.labels" -}}
app.kubernetes.io/name: {{ .name }}
app.kubernetes.io/part-of: bgp
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/version: {{ include "bgp.tag" . | quote }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version | replace "+" "_" }}
{{- end }}

{{- define "bgp.selector" -}}
app.kubernetes.io/name: {{ .name }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
{{- end }}

{{/* Tag of a platform image: its own tag, else defaultTag, else the chart's appVersion. */}}
{{- define "bgp.tag" -}}
{{- $tags := .root.Values.image.tags | default dict -}}
{{- get $tags .name | default .root.Values.image.defaultTag | default .root.Chart.AppVersion -}}
{{- end }}

{{/* Platform image: bgp.image (dict "root" $ "name" "migrate") */}}
{{- define "bgp.image" -}}
image: {{ printf "%s%s:%s" .root.Values.image.repository .name (include "bgp.tag" .) | quote }}
imagePullPolicy: {{ .root.Values.image.pullPolicy }}
{{- end }}

{{/* Pod security settings; uid is the image's non-root user. */}}
{{- define "bgp.podSecurity" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: {{ .uid | default 65532 }}
  runAsGroup: {{ .gid | default .uid | default 65532 }}
  fsGroup: {{ .gid | default .uid | default 65532 }}
  seccompProfile:
    type: RuntimeDefault
{{- end }}

{{/* Container security settings, as in Compose: read-only root, no capabilities. */}}
{{- define "bgp.containerSecurity" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: {{ not .writableRoot }}
  capabilities:
    drop: [ALL]
{{- end }}

{{/* Small resources for init containers and setup Jobs. */}}
{{- define "bgp.smallResources" -}}
resources:
  requests: { cpu: 10m, memory: 32Mi }
  limits: { cpu: 500m, memory: 256Mi }
{{- end }}

{{/*
Init container: wait until the database has every migration of this release, with
the component's own login (it may only read the version table).
*/}}
{{- define "bgp.waitForMigrations" -}}
- name: wait-for-migrations
  {{- include "bgp.image" (dict "root" .root "name" "migrate") | nindent 2 }}
  args: [wait]
  envFrom:
    - secretRef:
        name: bgp-{{ .name }}
  {{- include "bgp.containerSecurity" . | nindent 2 }}
  {{- include "bgp.smallResources" . | nindent 2 }}
{{- end }}

{{/*
Init container: wait until the Kafka topics a component uses exist (the topics Job
creates them). Uses the Kafka image's tools with a small heap.
*/}}
{{- define "bgp.waitForTopics" -}}
- name: wait-for-topics
  image: {{ .root.Values.thirdParty.kafka | quote }}
  command: ["/bin/bash", "-c"]
  args:
    - |
      for t in {{ join " " .topics }}; do
        until /opt/kafka/bin/kafka-topics.sh --bootstrap-server "$KAFKA_BROKERS" --describe --topic "$t" >/dev/null 2>&1; do
          echo "waiting for topic $t"; sleep 3
        done
      done
  env:
    - { name: KAFKA_BROKERS, value: {{ .root.Values.kafka.brokers | quote }} }
    - { name: KAFKA_HEAP_OPTS, value: "-Xmx64m" }
    - { name: LOG_DIR, value: /tmp }
  volumeMounts:
    - { name: tmp, mountPath: /tmp }
  {{- include "bgp.containerSecurity" . | nindent 2 }}
  resources:
    requests: { cpu: 10m, memory: 64Mi }
    limits: { cpu: "1", memory: 256Mi }
{{- end }}

{{/*
Init container: wait until a login can connect to MongoDB (mongo-init creates the
users). bgp.waitForMongo (dict "root" $ "name" "api")
*/}}
{{- define "bgp.waitForMongo" -}}
- name: wait-for-mongo
  image: {{ .root.Values.thirdParty.mongo | quote }}
  command: ["/bin/sh", "-c"]
  args:
    - |
      until mongosh "$MONGO_URL" --quiet --eval 'db.runCommand({ ping: 1 }).ok' >/dev/null 2>&1; do
        echo "waiting for MongoDB"; sleep 3
      done
  env:
    - { name: HOME, value: /tmp }
    - name: MONGO_URL
      valueFrom:
        secretKeyRef: { name: bgp-{{ .name }}, key: MONGO_URL }
  volumeMounts:
    - { name: tmp, mountPath: /tmp }
  {{- include "bgp.containerSecurity" . | nindent 2 }}
  resources:
    requests: { cpu: 10m, memory: 64Mi }
    limits: { cpu: "1", memory: 256Mi }
{{- end }}

{{/* The non-secret environment every Go service gets. */}}
{{- define "bgp.commonEnv" -}}
- { name: LOG_LEVEL, value: {{ .root.Values.logLevel | quote }} }
- { name: GOMEMLIMIT, value: {{ .component.goMemLimit | quote }} }
{{- end }}

{{/* Probes of a Go service: health server on 8080. */}}
{{- define "bgp.goProbes" -}}
startupProbe:
  httpGet: { path: /livez, port: health }
  periodSeconds: 2
  failureThreshold: 30
readinessProbe:
  httpGet: { path: /readyz, port: health }
  periodSeconds: 10
  failureThreshold: 3
livenessProbe:
  httpGet: { path: /livez, port: health }
  periodSeconds: 20
  failureThreshold: 3
{{- end }}

{{/* Standard scrape annotations: where Prometheus finds a Go service's metrics. */}}
{{- define "bgp.scrapeAnnotations" -}}
prometheus.io/scrape: "true"
prometheus.io/port: "8080"
prometheus.io/path: /metrics
{{- end }}
