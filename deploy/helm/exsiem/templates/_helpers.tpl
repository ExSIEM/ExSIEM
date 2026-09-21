{{/*
Expand the name of the chart.
*/}}
{{- define "exsiem.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name (DNS-1123, ≤ 63 chars).
*/}}
{{- define "exsiem.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Chart name and version as used by the chart label.
*/}}
{{- define "exsiem.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "exsiem.labels" -}}
helm.sh/chart: {{ include "exsiem.chart" . }}
{{ include "exsiem.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "exsiem.selectorLabels" -}}
app.kubernetes.io/name: {{ include "exsiem.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Name of the ServiceAccount to use.
*/}}
{{- define "exsiem.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "exsiem.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
The Secret the pod reads its env from: the operator's existing one, or the
chart-managed one named after the release.
*/}}
{{- define "exsiem.secretName" -}}
{{- default (include "exsiem.fullname" .) .Values.secrets.existingSecret }}
{{- end }}

{{/*
Image reference. The tag defaults to the chart's appVersion, which tracks the
repo VERSION file.
*/}}
{{- define "exsiem.image" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}

{{/*
CLUSTER_LEADER_ELECTION: on when asked for, or whenever more than one pod can
exist — otherwise every pod runs every singleton engine
(docs/HA_AND_RECOVERY.md §3).
*/}}
{{- define "exsiem.leaderElection" -}}
{{- if or .Values.config.leaderElection .Values.autoscaling.enabled (gt (int .Values.replicaCount) 1) }}true{{- else }}false{{- end }}
{{- end }}

{{/*
The most pods this release can run at once: the fixed replica count, or the
autoscaler's ceiling when it is in charge.

Two things downstream need an AUTHORITATIVE answer rather than an inferred one,
and neither could get it before (audit 2.1339.0 L-05):

  · server/authReplayGuard.ts falls back to a PER-PROCESS one-time-artifact map
    when the shared replay store fails, and only when the process can prove it
    is alone. Omitted topology defaulted to "standalone, one node", so a chart
    install with config.clusterWorkers: "1" and replicaCount: 2 gave every pod
    the defaults that satisfy that proof — and during a replay-store outage the
    same TOTP code, SAML assertion id or OIDC jti could be accepted once PER POD.
  · server/db.ts divides the PostgreSQL connection ceiling by the declared node
    count (B39-P1-01). Undeclared, two pods each size their pools against the
    WHOLE 85% budget and jointly oversubscribe the server. docs/DEPLOYMENT.md
    already tells bare-metal operators to set DB_CLUSTER_NODE_COUNT on every
    node; the chart simply never did it for them.

The autoscaler's MAXIMUM is the honest number for both: a budget that only fits
at minReplicas is a budget that fails at the moment of scale-out. If the declared
topology cannot fit the database ceiling, production now refuses to start and
names the max_connections it needs — which is the failure the connection-budget
work chose over exhaustion under load.
*/}}
{{- define "exsiem.maxPods" -}}
{{- if .Values.autoscaling.enabled }}{{ max (int .Values.autoscaling.maxReplicas) 1 }}{{- else }}{{ max (int .Values.replicaCount) 1 }}{{- end }}
{{- end }}

{{/*
Data directory (persistence.mountPath without a trailing slash).
*/}}
{{- define "exsiem.dataDir" -}}
{{- .Values.persistence.mountPath | trimSuffix "/" }}
{{- end }}

{{/*
The ingest listener ports, as a list of {name, port, protocol} dicts, so the
Deployment and the ingest Service(s) cannot disagree about them.
*/}}
{{- define "exsiem.ingestPorts" -}}
{{- $ports := list }}
{{- if .Values.ingest.syslog.enabled }}
{{- $ports = append $ports (dict "name" "syslog-udp" "port" (int .Values.ingest.syslog.udpPort) "protocol" "UDP") }}
{{- $ports = append $ports (dict "name" "syslog-tcp" "port" (int .Values.ingest.syslog.tcpPort) "protocol" "TCP") }}
{{- end }}
{{- if .Values.ingest.netflow.enabled }}
{{- $ports = append $ports (dict "name" "netflow" "port" (int .Values.ingest.netflow.port) "protocol" "UDP") }}
{{- end }}
{{- if .Values.ingest.ipfix.enabled }}
{{- $ports = append $ports (dict "name" "ipfix" "port" (int .Values.ingest.ipfix.port) "protocol" "UDP") }}
{{- end }}
{{- if .Values.ingest.beats.enabled }}
{{- $ports = append $ports (dict "name" "beats" "port" (int .Values.ingest.beats.port) "protocol" "TCP") }}
{{- end }}
{{- if .Values.ingest.otlpGrpc.enabled }}
{{- $ports = append $ports (dict "name" "otlp-grpc" "port" (int .Values.ingest.otlpGrpc.port) "protocol" "TCP") }}
{{- end }}
{{- toJson $ports }}
{{- end }}

{{/*
One ingest Service. Called with (dict "root" $ "suffix" "-ingest" "ports" <list>).
*/}}
{{- define "exsiem.ingestService" -}}
{{- $root := .root }}
apiVersion: v1
kind: Service
metadata:
  name: {{ include "exsiem.fullname" $root }}{{ .suffix }}
  labels:
    {{- include "exsiem.labels" $root | nindent 4 }}
    app.kubernetes.io/component: ingest
  {{- with $root.Values.ingestService.annotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
spec:
  type: {{ $root.Values.ingestService.type }}
  {{- if ne $root.Values.ingestService.type "ClusterIP" }}
  {{- with $root.Values.ingestService.externalTrafficPolicy }}
  externalTrafficPolicy: {{ . }}
  {{- end }}
  {{- end }}
  {{- if eq $root.Values.ingestService.type "LoadBalancer" }}
  {{- with $root.Values.ingestService.loadBalancerIP }}
  loadBalancerIP: {{ . | quote }}
  {{- end }}
  {{- with $root.Values.ingestService.loadBalancerSourceRanges }}
  loadBalancerSourceRanges:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- end }}
  selector:
    {{- include "exsiem.selectorLabels" $root | nindent 4 }}
  ports:
    {{- range .ports }}
    - name: {{ .name }}
      port: {{ .port }}
      targetPort: {{ .name }}
      protocol: {{ .protocol }}
    {{- end }}
{{- end }}
