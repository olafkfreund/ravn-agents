#!/usr/bin/env bash
set -euo pipefail

CHART_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../deploy/helm/ravn" && pwd)
render_dir=$(mktemp -d)
trap 'rm -rf -- "$render_dir"' EXIT

kubernetes_version=1.34.0
helm_args=(--kube-version "$kubernetes_version" --namespace ravn-system)
full_values=(
  --set namespace.create=true
  --set server.enabled=true
  --set portal.enabled=true
  --set executor.enabled=true
  --set executor.nodeCordon=true
  --set executor.nodeDrain=true
  --set metrics.serviceMonitor.enabled=true
  --set metrics.prometheusRule.enabled=true
  --set metrics.grafanaDashboard.enabled=true
  --set server.database.existingSecret=ravn-db
  --set server.auth.existingSecret=ravn-auth
  --set clusterAgentId=00000000-0000-4000-8000-000000000270
  --set executor.controlPlaneUrl=http://ravn-server:8080
)

check_profile() {
  local profile=$1
  shift
  local manifest="$render_dir/$profile.yaml"

  printf '\nChecking Helm profile %s\n' "$profile"
  helm lint "$CHART_DIR" "${helm_args[@]}" "$@"
  helm template ravn "$CHART_DIR" "${helm_args[@]}" "$@" > "$manifest"
  if ! grep -q '^kind: [[:alnum:]]' "$manifest"; then
    printf 'The %s profile rendered no Kubernetes resources\n' "$profile" >&2
    return 1
  fi
  if [[ $profile == full ]]; then
    for kind in ServiceMonitor PrometheusRule; do
      if ! grep -qx "kind: $kind" "$manifest"; then
        printf 'The full profile did not render a %s\n' "$kind" >&2
        return 1
      fi
    done
  fi
  # Schema downloads can fail transiently: retry those only, never a validation error (#311).
  mkdir -p "$render_dir/schemas"
  local attempt output status
  for attempt in 1 2 3; do
    status=0
    output=$(kubeconform_once "$manifest" 2>&1) || status=$?
    printf '%s\n' "$output"
    if ((status == 0)) || ! grep -q 'failed downloading schema' <<<"$output"; then
      return "$status"
    fi
    if ((attempt < 3)); then
      printf 'Schema download failed; retrying (%d of 3)\n' "$((attempt + 1))" >&2
      sleep 5
    fi
  done
  return "$status"
}

kubeconform_once() {
  kubeconform -strict -verbose -summary -kubernetes-version "$kubernetes_version" \
    -cache "$render_dir/schemas" \
    -schema-location 'https://raw.githubusercontent.com/yannh/kubernetes-json-schema/9e592d889a893482d023f542e28d6e24e3d7303f/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json' \
    -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/d373214d580a4891427df490c2d40f0c00a78b9a/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json' \
    "$1"
}

ruby "$CHART_DIR/../../../scripts/test-executor-node-rbac.rb"

check_profile default
check_profile full "${full_values[@]}"

promtool check rules "$CHART_DIR/rules/ravn-alerts.yaml"
