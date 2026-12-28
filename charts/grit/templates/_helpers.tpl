{{- define "grit.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "grit.fullname" -}}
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

{{- define "grit.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "grit.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "grit.selectorLabels" -}}
app.kubernetes.io/name: {{ include "grit.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "grit.gritSelectorLabels" -}}
{{ include "grit.selectorLabels" . }}
app.kubernetes.io/component: grit
{{- end -}}

{{- define "grit.enrouteSelectorLabels" -}}
{{ include "grit.selectorLabels" . }}
app.kubernetes.io/component: enroute
{{- end -}}

{{- define "grit.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "grit.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "grit.image" -}}
{{- printf "%s:%s" .Values.grit.image.repository (default .Chart.AppVersion .Values.grit.image.tag) -}}
{{- end -}}

{{- define "grit.enrouteImage" -}}
{{- printf "%s:%s" .Values.enroute.image.repository (default "0.4.2" .Values.enroute.image.tag) -}}
{{- end -}}

{{- define "grit.hookKeysSecretName" -}}
{{- if .Values.hookKeys.existingSecret -}}
{{- .Values.hookKeys.existingSecret -}}
{{- else -}}
{{- printf "%s-hook-keys" (include "grit.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "grit.gritClaimName" -}}
{{- if .Values.grit.persistence.existingClaim -}}
{{- .Values.grit.persistence.existingClaim -}}
{{- else -}}
{{- printf "%s-data" (include "grit.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "grit.enrouteClaimName" -}}
{{- if .Values.enroute.persistence.existingClaim -}}
{{- .Values.enroute.persistence.existingClaim -}}
{{- else -}}
{{- printf "%s-enroute-data" (include "grit.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "grit.hookEndpointUrl" -}}
{{- if .Values.grit.hookEndpointUrl -}}
{{- .Values.grit.hookEndpointUrl -}}
{{- else -}}
{{- printf "http://%s.%s.svc.cluster.local/api/enroute/hooks" (include "grit.fullname" .) .Release.Namespace -}}
{{- end -}}
{{- end -}}

{{- define "grit.enrouteUrl" -}}
{{- if .Values.grit.enrouteUrl -}}
{{- .Values.grit.enrouteUrl -}}
{{- else -}}
{{- printf "http://enroute-api.%s.svc.cluster.local:%v" .Release.Namespace .Values.enroute.apiPort -}}
{{- end -}}
{{- end -}}

{{- define "grit.whittleSecretName" -}}
{{- if .Values.whittle.existingSecret -}}
{{- .Values.whittle.existingSecret -}}
{{- else -}}
{{- printf "%s-whittle" (include "grit.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "grit.whittleEnv" -}}
{{- if not (or .Values.whittle.createSecret .Values.whittle.existingSecret) -}}
{{- fail "whittle.existingSecret or whittle.createSecret=true is required when whittle.url is set" -}}
{{- end -}}
- name: GRIT_WHITTLE_URL
  value: {{ .Values.whittle.url | quote }}
- name: GRIT_WHITTLE_ISSUER
  value: {{ default .Values.whittle.url .Values.whittle.issuer | quote }}
- name: GRIT_WHITTLE_CLIENT_ID
  value: {{ .Values.whittle.clientId | quote }}
- name: GRIT_WHITTLE_AUDIENCE
  value: {{ .Values.whittle.audience | quote }}
- name: GRIT_WHITTLE_CLIENT_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ include "grit.whittleSecretName" . }}
      key: {{ .Values.whittle.clientSecretKey | quote }}
{{- end -}}

{{- define "grit.ciImage" -}}
{{- printf "%s:%s" .Values.ci.image.repository (default .Chart.AppVersion .Values.ci.image.tag) -}}
{{- end -}}

{{- define "grit.runnerImage" -}}
{{- printf "%s:%s" .Values.ci.runnerImage.repository (default .Chart.AppVersion .Values.ci.runnerImage.tag) -}}
{{- end -}}

{{- define "grit.ciServiceAccountName" -}}
{{- if .Values.ci.serviceAccountName -}}
{{- .Values.ci.serviceAccountName -}}
{{- else -}}
{{- printf "%s-ci" (include "grit.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "grit.runnerAffinityToml" -}}
{{- $body := toToml . -}}
{{- regexReplaceAll "(?m)^(\\s*)(\\[\\[?)" $body "${1}${2}runner.affinity." -}}
{{- end -}}
