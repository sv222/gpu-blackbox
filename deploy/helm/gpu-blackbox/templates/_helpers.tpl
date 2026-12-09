{{- define "gpu-blackbox.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "gpu-blackbox.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "gpu-blackbox.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "gpu-blackbox.labels" -}}
helm.sh/chart: {{ include "gpu-blackbox.chart" . }}
{{ include "gpu-blackbox.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "gpu-blackbox.selectorLabels" -}}
app.kubernetes.io/name: {{ include "gpu-blackbox.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "gpu-blackbox.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "gpu-blackbox.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "gpu-blackbox.config" -}}
{{- if .Values.metrics.textfile.enabled -}}
metrics_textfile = {{ printf "%s/%s" (.Values.metrics.textfile.hostPath | trimSuffix "/") .Values.metrics.textfile.fileName | quote }}
{{ end -}}
{{ .Values.config }}
{{- end -}}
