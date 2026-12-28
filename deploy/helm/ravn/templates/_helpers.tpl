{{/*
_helpers.tpl — shared template fragments for the Ravn agents chart.
*/}}

{{/*
Expand the chart name, capped at 63 chars (Kubernetes label value limit).
*/}}
{{- define "ravn.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Full release-scoped name, used for ClusterRole / ClusterRoleBinding names
where release isolation matters.
*/}}
{{- define "ravn.fullname" -}}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{/*
Chart version label value.
*/}}
{{- define "ravn.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Recommended labels — applied to every object managed by this chart.
Helm's standard label set; do not remove `helm.sh/chart` or `app.kubernetes.io/managed-by`.
*/}}
{{- define "ravn.labels" -}}
helm.sh/chart: {{ include "ravn.chart" . }}
app.kubernetes.io/name: {{ include "ravn.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: ravn
{{- end }}

{{/*
Selector labels — the minimal stable set used in matchLabels / Service selectors.
Never include version or chart here; those change across upgrades and would break
rolling updates.
*/}}
{{- define "ravn.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ravn.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Component-scoped selector labels.
Usage: {{ include "ravn.componentSelectorLabels" (list . "controller") }}
*/}}
{{- define "ravn.componentSelectorLabels" -}}
{{- $ctx := index . 0 -}}
{{- $component := index . 1 -}}
{{ include "ravn.selectorLabels" $ctx }}
app.kubernetes.io/component: {{ $component }}
{{- end }}

{{/*
The projected, audience-bound ServiceAccount token volume.
Mounts the kubelet-rotated token at <tokenMount>/token so both agents and (once
#146 ships) the executor can use it to authenticate to the control plane.
*/}}
{{- define "ravn.tokenVolume" -}}
- name: ravn-token
  projected:
    sources:
      - serviceAccountToken:
          path: token
          audience: {{ .Values.controlPlane.tokenAudience | quote }}
          expirationSeconds: 3600
{{- end }}

{{/*
Standard volume mount for the projected token.
*/}}
{{- define "ravn.tokenVolumeMount" -}}
- name: ravn-token
  mountPath: {{ .Values.controlPlane.tokenMount | quote }}
  readOnly: true
{{- end }}

{{/*
Common environment variables shared by controller, node-agent, and (once #146
ships) the executor.
*/}}
{{- define "ravn.commonEnv" -}}
- name: RAVN_INGEST_URL
  value: {{ include "ravn.ingestUrl" . | quote }}
- name: RAVN_SA_TOKEN_FILE
  value: {{ printf "%s/token" .Values.controlPlane.tokenMount | quote }}
- name: RAVN_CLUSTER
  value: {{ .Values.cluster | quote }}
- name: RAVN_LOG
  value: {{ .Values.logLevel | quote }}
- name: RAVN_BUFFER_PATH
  value: "/var/lib/ravn/outbox.db"
{{- end }}

{{/*
Where the agents send events: the in-cluster server when this release runs
it, otherwise controlPlane.ingestUrl.
*/}}
{{- define "ravn.ingestUrl" -}}
{{- if .Values.server.enabled -}}
{{- printf "http://ravn-server.%s.svc:8080/ingest" .Release.Namespace -}}
{{- else -}}
{{- .Values.controlPlane.ingestUrl -}}
{{- end -}}
{{- end }}

{{/*
"true" when the server and at least one agent run in this release, so the
server must accept the agents' tokens through TokenReview. Empty otherwise.
*/}}
{{- define "ravn.inClusterIngest" -}}
{{- if and .Values.server.enabled (or .Values.controller.enabled .Values.nodeAgent.enabled) -}}
true
{{- end -}}
{{- end }}

{{/*
RAVN_INGEST_ALLOW for the in-cluster agents: <sub>=<host>[,<host>];<sub>=*
The controller sends host=<cluster> (plus its enrolled id when the executor
runs); node-agents send their node names, so they get "*".
*/}}
{{- define "ravn.ingestAllow" -}}
{{- $sa := printf "system:serviceaccount:%s" .Release.Namespace -}}
{{- $entries := list -}}
{{- if .Values.controller.enabled -}}
{{- $hosts := .Values.cluster -}}
{{- if and .Values.executor.enabled .Values.clusterAgentId -}}
{{- $hosts = printf "%s,id:%s" $hosts .Values.clusterAgentId -}}
{{- end -}}
{{- $entries = append $entries (printf "%s:ravn-controller=%s" $sa $hosts) -}}
{{- end -}}
{{- if .Values.nodeAgent.enabled -}}
{{- $entries = append $entries (printf "%s:ravn-node-agent=*" $sa) -}}
{{- end -}}
{{- join ";" $entries -}}
{{- end }}

{{/*
Resolve the effective image for a component. Accepts a component-level image
override (e.g. .Values.executor.image); falls back to the top-level image.
Usage: {{ include "ravn.image" (list . .Values.executor.image) }}
*/}}
{{- define "ravn.image" -}}
{{- $ctx := index . 0 -}}
{{- $override := index . 1 -}}
{{- $repo := $override.repository | default $ctx.Values.image.repository -}}
{{- $tag  := $override.tag        | default $ctx.Values.image.tag | default $ctx.Chart.AppVersion -}}
{{- printf "%s:%s" $repo $tag }}
{{- end }}

{{/* The API backend and its policy exceptions must follow the same upstream. */}}
{{- define "ravn.localPortalUpstream" -}}
{{- if and .Values.portal.enabled .Values.server.enabled (eq .Values.portal.upstream "http://ravn-server:8080") -}}true{{- end -}}
{{- end -}}

{{/* An empty selector is safe only when another selector bounds the same peer. */}}
{{- define "ravn.validatePeers" -}}
{{- $field := index . 0 }}
{{- $peers := index . 1 }}
{{- if not (kindIs "slice" $peers) }}{{ fail (printf "%s requires a peer list" $field) }}{{ end }}
{{- range $peer := $peers }}
{{- $bounded := false }}
{{- if hasKey $peer "ipBlock" }}
{{- $cidr := $peer.ipBlock.cidr | default "" }}
{{- $bounded = and (eq (len $peer) 1) (regexMatch "^[^/]+/[1-9][0-9]*$" $cidr) }}
{{- else }}
{{- range $name, $selector := $peer }}
{{- if not (and (has $name (list "namespaceSelector" "podSelector")) (kindIs "map" $selector)) }}
{{- fail (printf "%s contains an invalid peer selector" $field) }}
{{- end }}
{{- if or $selector.matchLabels $selector.matchExpressions }}{{ $bounded = true }}{{ end }}
{{- end }}
{{- end }}
{{- if not $bounded }}{{ fail (printf "%s requires scoped peers" $field) }}{{ end }}
{{- end }}
{{- end }}

{{/* Native egress rules need explicit destinations and numeric destination ports. */}}
{{- define "ravn.validateEgress" -}}
{{- $field := index . 0 }}
{{- $rules := index . 1 }}
{{- if not (kindIs "slice" $rules) }}{{ fail (printf "%s requires a rule list" $field) }}{{ end }}
{{- range $rules }}
{{- if not (and .to .ports (kindIs "slice" .ports)) }}{{ fail (printf "%s requires to and ports lists" $field) }}{{ end }}
{{- include "ravn.validatePeers" (list $field .to) }}
{{- range .ports }}
{{- if not (and (has .protocol (list "TCP" "UDP" "SCTP")) (regexMatch "^[1-9][0-9]*$" (toJson .port)) (le (int .port) 65535)) }}
{{- fail (printf "%s requires an explicit protocol and a numeric port (1-65535)" $field) }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
