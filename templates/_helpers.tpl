{{- define "acs.fullname" -}}
{{- default (default .Release.Name .Values.nameOverride) .Values.fullnameOverride | trunc 45 | trimSuffix "-" -}}
{{- end -}}

{{- define "acs.centralName" -}}
{{- default (printf "%s-central" (include "acs.fullname" .)) .Values.central.name -}}
{{- end -}}

{{- define "acs.securedClusterName" -}}
{{- default (printf "%s-secured-cluster" (include "acs.fullname" .)) .Values.securedCluster.name -}}
{{- end -}}

{{- define "acs.clusterName" -}}
{{- required "securedCluster.clusterName or global.localClusterName is required" (coalesce .Values.securedCluster.clusterName .Values.global.localClusterName) -}}
{{- end -}}

{{- define "acs.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
app.kubernetes.io/name: acs
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- with .Values.global.pattern }}
app.kubernetes.io/part-of: {{ . | quote }}
{{- end }}
{{- end -}}

{{- define "acs.bootstrapEnabled" -}}
{{- if or .Values.oidc.enabled (and .Values.securedCluster.enabled (eq .Values.securedCluster.registration.mode "create")) -}}true{{- end -}}
{{- end -}}

{{- define "acs.serviceAccount" -}}
{{- default (printf "%s-bootstrap" (include "acs.fullname" .)) .Values.serviceAccount.name -}}
{{- end -}}

{{- define "acs.sensorEndpoint" -}}
{{- if .Values.securedCluster.centralEndpoint -}}
{{- .Values.securedCluster.centralEndpoint -}}
{{- else if and .Values.central.enabled .Values.central.exposure.route.enabled -}}
{{- if .Values.central.exposure.route.host -}}
{{- printf "%s:443" .Values.central.exposure.route.host -}}
{{- else -}}
{{- printf "central-%s.%s:443" .Release.Namespace (required "global.localClusterDomain is required to derive the sensor endpoint" .Values.global.localClusterDomain) -}}
{{- end -}}
{{- else -}}
{{- fail "securedCluster.centralEndpoint is required without a local Central passthrough route" -}}
{{- end -}}
{{- end -}}

{{- define "acs.uiHost" -}}
{{- if .Values.oidc.uiEndpoint -}}
{{- .Values.oidc.uiEndpoint -}}
{{- else if .Values.central.exposure.route.reencrypt.enabled -}}
{{- if .Values.central.exposure.route.reencrypt.host -}}
{{- .Values.central.exposure.route.reencrypt.host -}}
{{- else -}}
{{- printf "central-reencrypt-%s.%s" .Release.Namespace (required "global.localClusterDomain is required to derive the UI hostname" .Values.global.localClusterDomain) -}}
{{- end -}}
{{- else -}}
{{- if .Values.central.exposure.route.host -}}
{{- .Values.central.exposure.route.host -}}
{{- else -}}
{{- printf "central-%s.%s" .Release.Namespace (required "global.localClusterDomain is required to derive the UI hostname" .Values.global.localClusterDomain) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "acs.secretStore" -}}
{{- $store := .config.secretStoreRef -}}
{{- if not $store -}}{{- $store = .root.Values.global.secretStore -}}{{- end -}}
name: {{ required "An enabled ExternalSecret needs secretStoreRef.name or global.secretStore.name" $store.name | quote }}
kind: {{ default "ClusterSecretStore" $store.kind }}
{{- end -}}
