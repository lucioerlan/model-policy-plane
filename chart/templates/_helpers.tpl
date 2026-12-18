{{- define "plane.labels" -}}
app.kubernetes.io/name: model-policy-plane
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "plane.security" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end }}
