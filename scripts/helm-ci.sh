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

# Compare each named container so a correct image on a different workload cannot mask a regression.
check_image() {
  local manifest=$1 container=$2 expected=$3 actual
  actual=$(awk -v container="$container" '
    $1 == "-" && $2 == "name:" { name = $3 }
    $1 == "image:" && name == container { gsub(/"/, "", $2); print $2 }
  ' "$manifest")
  if [[ "$actual" != "$expected" ]]; then
    printf '%s: %s image was "%s", expected "%s"\n' "$manifest" "$container" "$actual" "$expected" >&2
    return 1
  fi
}

registry=ghcr.io/olafkfreund
version=$(helm show chart "$CHART_DIR" | awk '$1 == "appVersion:" {gsub(/"/, "", $2); print $2}')
for container in controller node-agent; do
  check_image "$render_dir/default.yaml" "$container" "$registry/ravn-k8s:$version"
done

cp -R "$CHART_DIR" "$render_dir/chart"
sed -i 's/^appVersion:.*/appVersion: "0.0.0-helm-ci"/' "$render_dir/chart/Chart.yaml"
helm template ravn "$render_dir/chart" "${helm_args[@]}" "${full_values[@]}" > "$render_dir/drift.yaml"
for profile in full drift; do
  tag=$version
  if [[ $profile == drift ]]; then tag=0.0.0-helm-ci; fi
  for container in controller node-agent executor; do
    check_image "$render_dir/$profile.yaml" "$container" "$registry/ravn-k8s:$tag"
  done
  for container in server portal; do
    check_image "$render_dir/$profile.yaml" "$container" "$registry/ravn-$container:$tag"
  done
done

mirror=mirror.example/ravn
overrides=(--set-string "image.repository=$mirror/k8s,image.tag=shared"
           --set-string "server.image.repository=$mirror/server,server.image.tag=backend"
           --set-string "portal.image.repository=$mirror/portal,portal.image.tag=frontend")
helm template ravn "$CHART_DIR" "${helm_args[@]}" "${full_values[@]}" "${overrides[@]}" \
  --set-string "executor.image.repository=$mirror/executor,executor.image.tag=worker" > "$render_dir/mirror.yaml"
for container in controller node-agent; do
  check_image "$render_dir/mirror.yaml" "$container" "$mirror/k8s:shared"
done
check_image "$render_dir/mirror.yaml" executor "$mirror/executor:worker"
check_image "$render_dir/mirror.yaml" server "$mirror/server:backend"
check_image "$render_dir/mirror.yaml" portal "$mirror/portal:frontend"

pinned=0.2.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
helm template ravn "$CHART_DIR" "${helm_args[@]}" "${full_values[@]}" --set-string "image.tag=$pinned" \
  --set-string "executor.image.repository=$mirror/executor" > "$render_dir/pinned.yaml"
check_image "$render_dir/pinned.yaml" controller "$registry/ravn-k8s:$pinned"
check_image "$render_dir/pinned.yaml" node-agent "$registry/ravn-k8s:$pinned"
check_image "$render_dir/pinned.yaml" executor "$mirror/executor:$pinned"

helm template ravn "$CHART_DIR" "${helm_args[@]}" "${full_values[@]}" --set-string executor.image.tag=worker \
  > "$render_dir/executor-tag.yaml"
check_image "$render_dir/executor-tag.yaml" executor "$registry/ravn-k8s:worker"

promtool check rules "$CHART_DIR/rules/ravn-alerts.yaml"
