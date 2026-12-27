#!/usr/bin/env bash
# End-to-end test for the Kubernetes controller (#60) and executor (#179).
#
# Spins up the control plane (Postgres + NATS + ravn-server) via docker compose,
# creates a k3d cluster *on the same docker network* (so in-cluster pods reach
# `nats` by name — no host networking), deploys the controller from the #59
# manifests, creates a crashlooping pod, and asserts a `kube_workload`
# CrashLoopBackOff/BackOff message reaches the control-plane API and lands in
# Postgres. Then deploys the executor from k8s/rbac/, approves the proposed
# remediation for a second crashlooping pod and asserts the pod is healed and
# the record reads succeeded.
#
# Self-contained and idempotent: it tears everything down on exit.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"

CLUSTER="${E2E_CLUSTER:-ravn-e2e}"
PROJECT="${E2E_PROJECT:-ravn}"
NETWORK="${PROJECT}_default"
IMAGE="${E2E_IMAGE:-ravn-k8s:e2e}"
API="${RAVN_API:-http://localhost:${E2E_API_PORT:-18090}}"
TIMEOUT="${E2E_TIMEOUT:-180}"
COMPOSE="docker compose -p ${PROJECT} -f docker-compose.yml -f scripts/e2e-k8s.compose.yml"
# One ID for the cluster: the controller reports with it, the executor pulls with it.
# The controller here publishes over NATS with the id the executor enrolls under,
# so the control plane trusts that id on NATS (RAVN_NATS_TRUSTED_IDS, #246). Over
# /ingest, RAVN_INGEST_ALLOW would need `id:<this id>` in the controller's entry.
AGENT_ID="$(cat /proc/sys/kernel/random/uuid)"

# Throwaway CA and tokens for this run. Exported before the trap: compose needs
# them to tear the stack down too.
E2E_PKI="$(mktemp -d)"
E2E_ADMIN_TOKEN="$(openssl rand -hex 24)"
E2E_ENROLL_TOKEN="$(openssl rand -hex 24)"
E2E_AGENT_ID="$AGENT_ID"
export E2E_PKI E2E_ADMIN_TOKEN E2E_ENROLL_TOKEN E2E_AGENT_ID

log() { echo "==> $*"; }
fail() { echo "FAIL: $*"; exit 1; }

# wait_for <what> <command...>: retry until the command succeeds.
wait_for() {
  local what="$1" deadline=$((SECONDS + TIMEOUT))
  shift
  until "$@"; do
    [ $SECONDS -lt $deadline ] || fail "$what (after ${TIMEOUT}s)"
    sleep 3
  done
}

# has_evidence <pod prefix> <check kind> <jq test on the item>: some event of
# such a pod carries a matching evidence item (#251).
has_evidence() {
  api "/api/events?source=kube_workload&limit=200" 2>/dev/null | jq -e --arg pod "$1" --arg kind "$2" \
    "any(.[] | select(.payload.name | startswith(\$pod)) | .payload.evidence[]?;
      .check.kind == \$kind and ($3))" >/dev/null
}

# api <path> [curl args...]: an authenticated control-plane request.
api() {
  local path="$1"
  shift
  curl -sf -H "Authorization: Bearer $E2E_ADMIN_TOKEN" "$@" "$API$path"
}

cluster_ready=""
cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    # Only once KUBECONFIG points at the test cluster, never the caller's.
    if [ -n "$cluster_ready" ]; then
      log "executor logs"
      kubectl -n ravn-system logs deploy/ravn-k8s-executor --tail=80 || true
      log "controller logs"
      kubectl -n ravn-system logs deploy/ravn-controller --tail=80 || true
    fi
    log "control plane logs"
    $COMPOSE logs --no-color --tail=80 control-plane || true
  fi
  log "cleanup"
  k3d cluster delete "$CLUSTER" >/dev/null 2>&1 || true
  $COMPOSE down -v >/dev/null 2>&1 || true
  rm -rf "$E2E_PKI"
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj "/CN=ravn-e2e-ca" -keyout "$E2E_PKI/ca.key" -out "$E2E_PKI/ca.crt" 2>/dev/null

log "build runtime image ($IMAGE)"
docker build -t "$IMAGE" .

log "bring up control plane (postgres + nats + control-plane)"
$COMPOSE up -d --build postgres nats control-plane

log "wait for the control plane to be healthy at $API"
deadline=$((SECONDS + TIMEOUT))
until curl -sf "$API/health" >/dev/null 2>&1; do
  [ $SECONDS -ge $deadline ] && {
    echo "FAIL: control plane never became healthy"
    $COMPOSE logs --no-color | tail -100
    exit 1
  }
  sleep 2
done
log "control plane healthy"

log "create k3d cluster '$CLUSTER' on docker network '$NETWORK'"
k3d cluster create "$CLUSTER" --network "$NETWORK" --wait --timeout 150s
export KUBECONFIG
KUBECONFIG="$(k3d kubeconfig write "$CLUSTER")"
cluster_ready=1

log "import controller image into the cluster"
k3d image import "$IMAGE" -c "$CLUSTER"

log "deploy namespace + RBAC (from the #59 manifests)"
kubectl apply -f deploy/k8s/00-namespace.yaml
kubectl apply -f deploy/k8s/10-rbac.yaml

log "deploy the controller (NATS transport to the in-network control plane)"
kubectl apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ravn-controller
  namespace: ravn-system
  labels:
    app.kubernetes.io/part-of: ravn
    app.kubernetes.io/component: controller
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/component: controller
  template:
    metadata:
      labels:
        app.kubernetes.io/part-of: ravn
        app.kubernetes.io/component: controller
    spec:
      serviceAccountName: ravn-controller
      # As shipped (deploy/k8s/20-controller.yaml): non-root, read-only root,
      # and the outbox on an emptyDir (#202).
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: controller
          image: ${IMAGE}
          imagePullPolicy: IfNotPresent
          command: ["ravn-controller"]
          env:
            - { name: NATS_URL, value: "nats://nats:4222" }
            - { name: RAVN_CLUSTER, value: "ravn-e2e" }
            - { name: RAVN_CONTROLLER_ID, value: "${AGENT_ID}" }
            - { name: RAVN_BUFFER_PATH, value: "/var/lib/ravn/outbox.db" }
            - { name: RAVN_LOG, value: "info" }
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: outbox
              mountPath: /var/lib/ravn
      volumes:
        - name: outbox
          emptyDir:
            sizeLimit: 128Mi
YAML

log "wait for the controller to roll out"
kubectl -n ravn-system rollout status deploy/ravn-controller --timeout=150s

log "create a crashlooping workload"
kubectl apply -f k8s/test-workloads.yaml

log "assert a kube_workload event reaches the control-plane API"
deadline=$((SECONDS + TIMEOUT))
until api "/api/events?limit=100" 2>/dev/null | grep -q '"source":"kube_workload"'; do
  [ $SECONDS -ge $deadline ] && {
    echo "FAIL: no kube_workload event reached the API within ${TIMEOUT}s"
    kubectl -n ravn-system logs deploy/ravn-controller --tail=80 || true
    exit 1
  }
  sleep 3
done
log "kube_workload event present in the API"

# Only now: an event in the API means the controller has opened its outbox. The
# rollout has no readiness probe and can finish before that.
log "assert the controller queues on its volume, not in memory"
controller_log="$(kubectl -n ravn-system logs deploy/ravn-controller)"
if grep -q 'outbox unavailable' <<<"$controller_log"; then
  fail "the controller could not open its outbox on the volume"
fi

log "assert it persisted in Postgres"
count="$($COMPOSE exec -T postgres psql -U ravn -d ravn -tAc \
  "select count(*) from events where source='kube_workload'")"
count="$(echo "$count" | tr -d '[:space:]')"
log "kube_workload rows in Postgres: ${count}"
[ "${count:-0}" -ge 1 ] || { echo "FAIL: no kube_workload rows in Postgres"; exit 1; }

log "assert a crasher event carries its evidence; without the grant the log is forbidden (#251)"
wait_for "no pod_status evidence for crasher" \
  has_evidence crasher pod_status '.output | test("restarts")'
wait_for "no forbidden previous_logs evidence for crasher" \
  has_evidence crasher previous_logs '(.ok | not) and (.output | test("pods/log"))'
log "grant pods/log (opt-in) and expect the previous log in a later event"
kubectl apply -f k8s/rbac/controller-pod-logs-rbac.yaml
wait_for "no previous_logs evidence with the crash output" \
  has_evidence crasher previous_logs '.ok and (.output | test("crashing"))'

log "deploy the executor (from the raw manifests, enrolling with its own ID)"
kubectl apply -f k8s/rbac/executor-rbac.yaml
kubectl -n ravn-system create secret generic ravn-executor-enroll \
  --from-literal=token="$E2E_ENROLL_TOKEN"
sed -e "s|ravn-k8s:latest|${IMAGE}|" \
  -e "s|REPLACE-WITH-CLUSTER-UUID|${AGENT_ID}|" \
  -e "s|http://REPLACE-WITH-CONTROL-PLANE:8080|http://control-plane:8080|" \
  k8s/rbac/executor-deployment.yaml | kubectl apply -f -
kubectl -n ravn-system rollout status deploy/ravn-k8s-executor --timeout=150s

log "assert the command route refuses an unauthenticated pull"
code="$(curl -s -o /dev/null -w '%{http_code}' "$API/agents/$AGENT_ID/commands")"
[ "$code" = 401 ] || fail "unauthenticated command pull returned $code, not 401"

log "create a workload that crashloops until its ConfigMap is fixed"
kubectl apply -f - <<'YAML'
apiVersion: v1
kind: ConfigMap
metadata:
  name: heal-mode
  namespace: ravn-test
data:
  mode: broken
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: heal-target
  namespace: ravn-test
spec:
  replicas: 1
  selector:
    matchLabels: { app: heal-target }
  template:
    metadata:
      labels: { app: heal-target }
    spec:
      volumes:
        - { name: state, emptyDir: {} }
      # Runs once per pod, so only a new pod picks up a fixed ConfigMap.
      initContainers:
        - name: mode
          image: busybox:1.36
          command: ["sh", "-c", "echo \"$MODE\" > /state/mode"]
          env:
            - name: MODE
              valueFrom:
                configMapKeyRef: { name: heal-mode, key: mode }
          volumeMounts:
            - { name: state, mountPath: /state }
      containers:
        - name: app
          image: busybox:1.36
          command: ["sh", "-c", "if [ \"$(cat /state/mode)\" = ok ]; then sleep 3600; else exit 1; fi"]
          volumeMounts:
            - { name: state, mountPath: /state }
YAML

heal_pods() { kubectl -n ravn-test get pods -l app=heal-target -o json; }

old_pod=""
crashlooping() {
  old_pod="$(heal_pods | jq -r 'first(.items[] | select(.status.containerStatuses[0]
    | .restartCount >= 3 and .state.waiting.reason == "CrashLoopBackOff") | .metadata.name) // empty')"
  [ -n "$old_pod" ]
}
wait_for "heal-target never reached CrashLoopBackOff" crashlooping
wait_for "no owner_rollout evidence naming heal-target" \
  has_evidence heal-target owner_rollout '.ok and (.output | startswith("deployment heal-target:"))'
log "$old_pod is crashlooping; fix the cause, then approve the remediation"
kubectl -n ravn-test patch configmap heal-mode --type merge -p '{"data":{"mode":"ok"}}'

remediation=""
proposed() {
  remediation="$(api /api/remediations | jq -r --arg pod "$old_pod" 'first(.[]
    | select(.proposal.params.pod == $pod and .decision.decision == "pending")
    | .proposal.id) // empty')"
  [ -n "$remediation" ]
}
wait_for "no pending remediation for $old_pod" proposed
api "/api/remediations/$remediation/approve" -X POST >/dev/null

result=""
reported() {
  result="$(api /api/remediations | jq -c --arg id "$remediation" \
    '.[] | select(.proposal.id == $id) | .result // empty')"
  [ -n "$result" ]
}
wait_for "the executor never reported a result" reported
[ "$(jq -r .status <<<"$result")" = succeeded ] || fail "remediation result: $result"

log "assert the replacement is healthy and the old pod is gone"
heal_pods | jq -e --arg old "$old_pod" 'any(.items[]; .metadata.name != $old
  and (.status.containerStatuses[0] | .ready and .restartCount == 0))' >/dev/null ||
  fail "no ready replacement pod"
old_gone() { ! kubectl -n ravn-test get pod "$old_pod" >/dev/null 2>&1; }
wait_for "$old_pod was not deleted" old_gone

log "PASS: K8s controller -> control plane -> Postgres, and the executor healed $old_pod"
