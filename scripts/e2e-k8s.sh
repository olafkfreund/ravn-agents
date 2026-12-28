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
# the record reads succeeded. A separate Helm release then checks TLS routes,
# authenticated ingest and NetworkPolicy enforcement with real pod connections.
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
E2E_WORK="$(mktemp -d)"
E2E_PKI="$E2E_WORK/pki"
E2E_TEMPLATES="$E2E_WORK/templates"
export KUBECONFIG="$E2E_WORK/kubeconfig"
mkdir -p "$E2E_PKI" "$E2E_TEMPLATES"
E2E_ALERT_TOKEN=""
cluster_args=()
executor_host=ravn-dev
controller_host=ravn-e2e
if [[ ${E2E_DRAIN:-0} == 1 ]]; then
  E2E_ALERT_TOKEN=$(openssl rand -hex 24)
  executor_host=$CLUSTER
  controller_host=$CLUSTER
  cp examples/remediation-templates/alert-node-{drain,uncordon}.toml "$E2E_TEMPLATES/"
  cluster_args=(--agents 1 --k3s-arg '--node-taint=ravn-drain-test=true:NoSchedule@agent:0')
fi
export E2E_TEMPLATES E2E_ALERT_TOKEN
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

forward_pid=""
cluster_created=""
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
  if [[ -n $forward_pid ]]; then kill "$forward_pid" 2>/dev/null || true; fi
  log "cleanup"
  if [[ -n $cluster_created ]]; then k3d cluster delete "$CLUSTER" || status=1; fi
  $COMPOSE down -v || status=1
  rm -rf "$E2E_WORK"
  exit "$status"
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -subj "/CN=ravn-e2e-ca" -keyout "$E2E_PKI/ca.key" -out "$E2E_PKI/ca.crt" 2>/dev/null

# Each synthetic Warning is scoped to one healthy test target. These templates
# exist only in the directory mounted by this Compose project.
cp templates/*.toml "$E2E_TEMPLATES/"
for name in recovery-applied recovery-competing relative-scale; do
  {
    cat <<TOML
id = "e2e-$name"
version = 1
title = "Exercise $name"
risk_tier = "guarded"
TOML
    if [[ $name != relative-scale ]]; then
      echo 'rollback = { previous_revision = { namespace = "{{ns}}", deployment = "{{app}}" } }'
    fi
    cat <<TOML
[match]
source = "kube_workload"
conditions = { "payload.reason" = "RavnRecoveryTest", "payload.namespace" = "ravn-test", "payload.object_kind" = "Deployment", "payload.name" = "$name" }
[parameters]
ns = { type = "string", from = "payload.namespace" }
app = { type = "string", from = "payload.name" }
[[steps]]
namespace = "{{ns}}"
deployment = "{{app}}"
TOML
    if [[ $name == relative-scale ]]; then
      printf '%s\n' 'capability = "scale_deployment"' 'replicas = 5'
    else
      cat <<'TOML'
capability = "restart_deployment"
[verify]
check = { capability = "deployment_state", namespace = "{{ns}}", deployment = "{{app}}" }
equals = "IntentionallyUnsatisfied"
timeout_s = 45
TOML
    fi
  } >"$E2E_TEMPLATES/e2e-$name.toml"
done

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
k3d cluster create "$CLUSTER" --network "$NETWORK" --wait --timeout 150s \
  --kubeconfig-update-default=false --kubeconfig-switch-context=false "${cluster_args[@]}"
cluster_created=1
k3d kubeconfig get "$CLUSTER" > "$KUBECONFIG"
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
            - { name: RAVN_CLUSTER, value: "${controller_host}" }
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
sed -e "s|value: \"ravn-dev\"|value: \"${executor_host}\"|" \
  -e "s|ravn-k8s:latest|${IMAGE}|" \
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

kwork() { kubectl -n ravn-test "$@"; }
executor_sa=system:serviceaccount:ravn-system:ravn-k8s-executor
check_permission() {
  local expected=$1 answer rc=0
  shift
  answer=$(kwork auth can-i --as="$executor_sa" "$@") || rc=$?
  [[ $answer == "$expected" && ( $rc == 0 || ( $rc == 1 && $expected == no ) ) ]] ||
    fail "executor permission $*: expected $expected, got $answer (exit $rc)"
  log "executor permission $*: $answer"
}
for verb in get patch; do
  check_permission yes "$verb" deployments.apps
  check_permission yes "$verb" deployments.apps --subresource=scale
done
for verb in get list; do check_permission yes "$verb" replicasets.apps; done
for resource in replicasets.apps horizontalpodautoscalers.autoscaling; do
  for verb in create patch update delete; do check_permission no "$verb" "$resource"; done
done
for verb in update delete; do check_permission no "$verb" deployments.apps; done

live_deployment() { kwork get deployment "$name" -o json; }
template_of() { jq -cS '.spec.template'; }
template_digest() { sha256sum | cut -d' ' -f1; }
owned_revision_ready() {
  local current
  current=$(live_deployment) || return 1
  uid=$(jq -er '.metadata.uid' <<<"$current") || return 1
  revision=$(jq -er '.metadata.annotations["deployment.kubernetes.io/revision"] | select(tonumber > 0)' <<<"$current") || return 1
  kwork get rs -o json | jq -e --arg uid "$uid" --arg rev "$revision" '
    [.items[] | select(.metadata.annotations["deployment.kubernetes.io/revision"] == $rev
      and any(.metadata.ownerReferences[]?; .controller == true and .uid == $uid))] | length == 1' >/dev/null
}
pending_test_proposal() {
  remediation=$(api /api/remediations | jq -er --arg id "$AGENT_ID" --arg tpl "e2e-$name" '
    first(.[] | select(.proposal.agent_id == $id and .proposal.template_id == $tpl
      and .decision.decision == "pending") | .proposal.id)') && [[ -n $remediation ]]
}
command_result() {
  record=$(api "/api/remediations/$remediation") &&
    jq -e --arg cmd "$command" '.command_id == $cmd and .result_status != null' <<<"$record" >/dev/null
}
forward_or_report() {
  forward=$(live_deployment | template_of) || return 1
  [[ $forward != "$original" ]] || command_result
}
assert_report() {
  local status=$1 disposition=$2
  wait_for "no executor result for $command" command_result
  log "command $command: $(jq -c '{result_status,detail,observed_state}' <<<"$record")"
  jq -e --arg s "$status" --arg d "$disposition" '.result_status == $s and (.detail | contains($d))' \
    <<<"$record" >/dev/null || fail "$command expected $status with $disposition"
  api "/api/remediations/$remediation/transitions" | jq -e --argjson r "$record" '
    [.[] | select(.kind == "result") | .detail | {command_id,status,detail,observed_state,finished_at}] ==
    [{command_id:$r.command_id, status:$r.result_status, detail:$r.detail,
      observed_state:$r.observed_state, finished_at:$r.finished_at}]' >/dev/null ||
    fail "result transition differs from the command result for $command"
}

for name in recovery-applied recovery-competing relative-scale; do
  replicas=1
  if [[ $name == relative-scale ]]; then replicas=2; fi
  kwork create deployment "$name" --image=busybox:1.36 --replicas="$replicas" -- sleep 3600
  kwork rollout status "deployment/$name" --timeout=150s
  if [[ $name == relative-scale ]]; then
    kwork autoscale deployment "$name" --name=traffic --min=2 --max=2
    kwork get hpa traffic -o json | jq -e --arg n "$name" '
      .spec.scaleTargetRef.name == $n and .spec.minReplicas == 2 and .spec.maxReplicas == 2' >/dev/null
  fi
  wait_for "no current owned ReplicaSet for $name" owned_revision_ready
  initial=$(live_deployment)
  original=$(template_of <<<"$initial")
  log "$name UID $uid pinned revision $revision original $(template_digest <<<"$original")"
  kwork create -f - <<YAML
apiVersion: v1
kind: Event
metadata: {name: e2e-$name, namespace: ravn-test}
type: Warning
reason: RavnRecoveryTest
involvedObject: {apiVersion: apps/v1, kind: Deployment, name: $name, namespace: ravn-test, uid: "$uid"}
source: {component: ravn-e2e}
message: Trigger the scoped recovery acceptance test
count: 1
YAML
  wait_for "no proposal for $name" pending_test_proposal
  preview=$(api "/api/remediations/$remediation/preview")
  jq -e --arg n "$name" '.steps | length == 1 and .[0].namespace == "ravn-test" and .[0].deployment == $n' \
    <<<"$preview" >/dev/null
  if [[ $name == relative-scale ]]; then
    jq -e '.steps[0].capability == "scale_deployment" and .steps[0].replicas == 5 and .rollback == "none"' <<<"$preview" >/dev/null
  else
    jq -e --arg n "$name" '.rollback == {previous_revision:{namespace:"ravn-test",deployment:$n}}
      and .steps[0].capability == "restart_deployment" and .verify.check.deployment == $n' <<<"$preview" >/dev/null
  fi
  command=$(api "/api/remediations/$remediation/approve" -X POST | jq -er 'select(.approved) | .command_id')
  log "approved $name as command $command"
  if [[ $name == relative-scale ]]; then
    assert_report failed "per-step limit 4 from 2"
    live_deployment | jq -e --argjson initial "$initial" '
      .spec.replicas == 2 and .metadata.generation == $initial.metadata.generation' >/dev/null ||
      fail "oversized scale changed the Deployment"
    continue
  fi
  wait_for "no forward restart or terminal result for $command" forward_or_report
  if [[ $name == recovery-competing ]]; then
    [[ $forward != "$original" ]] || fail "competing rollout requires an observed forward write"
    jq -e '.metadata.annotations["kubectl.kubernetes.io/restartedAt"]' <<<"$forward" >/dev/null
    expected=$(kwork patch deploy "$name" --type merge -o json \
      -p '{"spec":{"template":{"metadata":{"annotations":{"e2e-operator":"during-verify"}}}}}' | template_of)
    jq -e '.metadata.annotations["e2e-operator"] == "during-verify"' <<<"$expected" >/dev/null
    assert_report frozen "restore refused"
  else
    expected=$original
    assert_report failed "restore applied"
    [[ $forward != "$original" ]] || fail "did not observe the accepted forward restart"
  fi
  jq -e --arg uid "$uid" --arg target "ravn-test/$name" --arg rev "revision $revision" '
    .observed_state != null and (.detail | contains($uid) and contains($target) and contains($rev))' <<<"$record" >/dev/null
  final=$(live_deployment)
  [[ $(jq -r .metadata.uid <<<"$final") == "$uid" && $(template_of <<<"$final") == "$expected" ]] ||
    fail "unexpected final Deployment identity or template"
  log "$name forward $(template_digest <<<"$forward") final $(template_digest <<<"$expected")"
done

if [[ ${E2E_DRAIN:-0} == 1 ]]; then
  worker="k3d-${CLUSTER}-agent-0"
  server="k3d-${CLUSTER}-server-0"
  kt() { kubectl -n ravn-test "$@"; }
  can_evict() {
    local answer rc=0
    answer=$(kubectl auth can-i create pods --subresource=eviction -n ravn-test \
      --as=system:serviceaccount:ravn-system:ravn-k8s-executor) || rc=$?
    case "$rc/$answer" in
      0/yes|1/no) log "executor create pods/eviction: $answer";;
      *) fail "authorization probe failed (exit $rc, response '$answer')";;
    esac
    [[ $answer == "$1" ]]
  }
  kubectl -n ravn-system get pods -l app.kubernetes.io/name=ravn-k8s-executor -o json |
    jq -e --arg server "$server" '.items | length == 1 and all(.[];
      .spec.serviceAccountName == "ravn-k8s-executor" and .spec.nodeName == $server)' >/dev/null
  can_evict no || fail "executor unexpectedly authorized before optional RBAC"
  kubectl apply -f k8s/rbac/optional/executor-node-cordon.yaml
  can_evict no || fail "cordon grant allows eviction"
  if [[ ${E2E_DRAIN_WITHHOLD_GRANT:-0} == 1 ]]; then
    can_evict yes || fail "positive permission assertion denied with drain grant withheld"
  else
    kubectl apply -f k8s/rbac/optional/executor-node-drain.yaml
    wait_for "executor cannot create pods/eviction after grant" can_evict yes
  fi

  # Only the worker has this capacity label initially. Add it to the server
  # after cordon so a second replica can become Ready without a rollout.
  kubectl label node "$worker" ravn-drain-capacity=yes
  kt apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: drain-protected}
spec:
  replicas: 1
  selector: {matchLabels: {app: drain-protected}}
  template:
    metadata: {labels: {app: drain-protected}}
    spec:
      nodeSelector: {ravn-drain-capacity: "yes"}
      tolerations: [{key: ravn-drain-test, operator: Exists, effect: NoSchedule}]
      terminationGracePeriodSeconds: 1
      containers: [{name: app, image: "busybox:1.36", command: ["sleep", "3600"]}]
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata: {name: drain-protected}
spec:
  minAvailable: 1
  selector: {matchLabels: {app: drain-protected}}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: drain-daemon}
spec:
  selector: {matchLabels: {app: drain-daemon}}
  template:
    metadata: {labels: {app: drain-daemon}}
    spec:
      nodeSelector: {kubernetes.io/hostname: "$worker"}
      tolerations: [{key: ravn-drain-test, operator: Exists, effect: NoSchedule}]
      containers: [{name: daemon, image: "busybox:1.36", command: ["sleep", "3600"]}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: drain-local}
spec:
  replicas: 1
  selector: {matchLabels: {app: drain-local}}
  template:
    metadata: {labels: {app: drain-local}}
    spec:
      nodeSelector: {kubernetes.io/hostname: "$worker"}
      tolerations: [{key: ravn-drain-test, operator: Exists, effect: NoSchedule}]
      volumes: [{name: scratch, emptyDir: {}}]
      containers:
        - name: local
          image: busybox:1.36
          command: ["sleep", "3600"]
          volumeMounts: [{name: scratch, mountPath: /scratch}]
YAML
  for fixture in deploy/drain-protected ds/drain-daemon deploy/drain-local; do
    kt rollout status "$fixture" --timeout=150s
  done
  worker_uid() {
    kt get pods -l "app=$1" --field-selector "spec.nodeName=$worker" -o json |
      jq -er '.items | select(length == 1) | .[0] | select(.metadata.deletionTimestamp == null
        and any(.status.conditions[]?; .type == "Ready" and .status == "True")) | .metadata.uid'
  }
  protected=$(worker_uid drain-protected)
  daemon=$(worker_uid drain-daemon)
  local_uid=$(worker_uid drain-local)
  check_skips() {
    [[ $(worker_uid drain-daemon) == "$daemon" && $(worker_uid drain-local) == "$local_uid" ]]
  }
  uid_gone() {
    kt get pods -o json | jq -e --arg uid "$protected" 'all(.items[]; .metadata.uid != $uid)' >/dev/null
  }
  # shellcheck disable=SC2329 # Called through wait_for.
  pdb_observed() {
    kt get pdb drain-protected -o json | jq -e --argjson healthy "$1" --argjson allowed "$2" '
      .status.observedGeneration == .metadata.generation and .status.currentHealthy == $healthy
      and (.status.disruptionsAllowed | type == "number" and . >= $allowed)
      and ($allowed > 0 or .status.disruptionsAllowed == 0)' >/dev/null
  }
  kubectl cordon "$worker"
  wait_for "PDB never protected the original replica" pdb_observed 1 0

  # shellcheck disable=SC2329 # Called through wait_for.
  pending_alert_proposal() {
    local event_id
    event_id=$(api '/api/events?source=alert&limit=100' | jq -er --arg fp "$fingerprint" --arg agent "$AGENT_ID" \
      '.[] | select(.payload.fingerprint == $fp and .agent_id == $agent) | .id') || return 1
    remediation=$(api /api/remediations | jq -er --arg event "$event_id" --arg template "$template" --arg node "$worker" \
      '.[] | select(.proposal.event_id == $event and .proposal.template_id == $template and
      .proposal.params.node == $node and .decision.decision == "pending") | .proposal.id') || return 1
  }
  approve_node_alert() {
    local template=$1 alert=$2 fingerprint
    fingerprint=$(cat /proc/sys/kernel/random/uuid)
    jq -nc --arg name "$alert" --arg host "$CLUSTER" --arg node "$worker" --arg fp "$fingerprint" \
      '{fingerprint:$fp,labels:{alertname:$name,host:$host,node:$node,ravn_remediate:"true"}}' |
      curl -fsS -H "Authorization: Bearer $E2E_ALERT_TOKEN" -H 'Content-Type: application/json' \
        --data-binary @- "$API/webhooks/generic" >/dev/null
    wait_for "no fresh mapped $template proposal for $fingerprint" pending_alert_proposal
    api "/api/remediations/$remediation/approve" -X POST >/dev/null
    wait_for "no reported $template result for $remediation" reported
    log "$template $remediation result $result"
  }

  approve_node_alert alert-node-drain NodeDrainRequested
  jq -e '.status == "rejected" and (.detail | test("^evicted=0 skipped=[0-9]+ blocked=1 reason=eviction_429 retryable=true "))
    and (.detail | contains("disruption budget")) and (.detail | contains("pod=ravn-test/drain-protected-"))' <<<"$result" >/dev/null
  [[ $(worker_uid drain-protected) == "$protected" ]] || fail "PDB-protected pod changed"
  check_skips || fail "first drain disturbed a skipped pod"

  kubectl label node "$server" ravn-drain-capacity=yes
  kt scale deploy/drain-protected --replicas=2
  kt rollout status deploy/drain-protected --timeout=150s
  kt get pods -l app=drain-protected --field-selector "spec.nodeName=$server" -o json |
    jq -e 'any(.items[]; any(.status.conditions[]?; .type == "Ready" and .status == "True"))' >/dev/null
  wait_for "PDB never observed additional healthy capacity" pdb_observed 2 1
  approve_node_alert alert-node-drain NodeDrainRequested
  jq -e '.status == "succeeded" and (.detail | test("^evicted=[1-9][0-9]* skipped=[0-9]+ blocked=0 reason=complete"))
    and (.detail | test("skipped_daemonset=[1-9]")) and (.detail | test("skipped_empty_dir=[1-9]"))' <<<"$result" >/dev/null
  uid_gone || fail "evicted UID still present"
  check_skips || fail "second drain disturbed a skipped pod"
  kubectl get node "$worker" -o json | jq -e '.spec.unschedulable == true' >/dev/null

  approve_node_alert alert-node-uncordon NodeUncordonRequested
  jq -e '.status == "succeeded"' <<<"$result" >/dev/null
  kubectl get node "$worker" -o json | jq -e '(.spec.unschedulable // false) == false' >/dev/null
  uid_gone || fail "original UID present after uncordon"
  kubectl delete -f k8s/rbac/optional/executor-node-drain.yaml
  wait_for "eviction still authorized after revocation" can_evict no
  log "PASS: real PDB refusal, freshly approved drain, separate uncordon and grant revocation"
  exit 0
fi

log "prepare the chart acceptance namespace, images and throwaway Secrets"
ns=ravn-chart-e2e
release=ravn-network-e2e
tls_host=portal.e2e.test
kchart() { kubectl -n "$ns" "$@"; }
kubectl create namespace "$ns"
docker build -f docker/portal.Dockerfile -t ravn-portal:e2e .
k3d image import ravn-portal:e2e -c "$CLUSTER"
# IMAGE already contains both ravn-server and the Kubernetes agents.
image_repo=${IMAGE%:*}
image_tag=${IMAGE##*:}
if [[ ${IMAGE##*/} != *:* ]]; then image_repo=$IMAGE; image_tag=latest; fi

db_password=$(openssl rand -hex 24)
kchart create secret generic chart-db --from-literal=POSTGRES_PASSWORD="$db_password" \
  --from-literal=DATABASE_URL="postgres://postgres:$db_password@chart-db:5432/postgres"
kchart create secret generic chart-auth --from-literal=admin-token="$E2E_ADMIN_TOKEN"
kchart run chart-db --image=postgres:17-alpine --labels=app=chart-db --port=5432 \
  --overrides='{"spec":{"containers":[{"name":"chart-db","image":"postgres:17-alpine","env":[
    {"name":"POSTGRES_PASSWORD","valueFrom":{"secretKeyRef":{"name":"chart-db","key":"POSTGRES_PASSWORD"}}}]}]}}'
kchart expose pod chart-db --port=5432
kchart wait --for=condition=Ready pod/chart-db --timeout=120s
wait_for "chart Postgres never accepted TCP connections" kchart exec chart-db -- pg_isready -h 127.0.0.1

openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$tls_host" \
  -keyout "$E2E_PKI/portal.key" -out "$E2E_PKI/portal.csr" 2>/dev/null
openssl x509 -req -days 1 -in "$E2E_PKI/portal.csr" \
  -CA "$E2E_PKI/ca.crt" -CAkey "$E2E_PKI/ca.key" -CAcreateserial \
  -extfile <(echo "subjectAltName=DNS:$tls_host") -out "$E2E_PKI/portal.crt" 2>/dev/null
kchart create secret tls chart-tls --cert="$E2E_PKI/portal.crt" --key="$E2E_PKI/portal.key"

chart_args=(-n "$ns" --wait --timeout 5m
  --set-string "image.repository=$image_repo,image.tag=$image_tag"
  --set-string "server.image.repository=$image_repo,server.image.tag=$image_tag"
  --set "server.enabled=true,server.database.existingSecret=chart-db,server.auth.existingSecret=chart-auth"
  --set "portal.enabled=true,portal.image.repository=ravn-portal,portal.image.tag=e2e"
  --set-string "cluster=$release,controller.watchNamespace=$ns")
helm install "$release" deploy/helm/ravn "${chart_args[@]}"

# Identical clients in both namespaces, plus one pod selected by the release deny.
for probe_ns in "$ns" ravn-test; do
  kubectl -n "$probe_ns" run unrelated --image=curlimages/curl:8.12.1 --restart=Never --command -- sleep 3600
  kubectl -n "$probe_ns" wait --for=condition=Ready pod/unrelated --timeout=120s
done
for probe in scraper isolated; do
  labels=app=scraper
  if [[ $probe == isolated ]]; then labels="app.kubernetes.io/name=ravn,app.kubernetes.io/instance=$release"; fi
  kchart run "$probe" --image=curlimages/curl:8.12.1 --labels="$labels" --restart=Never --command -- sleep 3600
  kchart wait --for=condition=Ready "pod/$probe" --timeout=120s
done
server_ip=$(kchart get pods -l app.kubernetes.io/component=server -o jsonpath='{.items[0].status.podIP}')
server_http="http://$server_ip:8080"
# Reuse the independent HTTP listener from the raw manifest phase.
listener_ip=$(kubectl -n ravn-test get pod db -o jsonpath='{.status.podIP}')
listener_http="http://$listener_ip:8080/"
pod_curl() {
  local ns_arg=$1 pod=$2
  shift 2
  kubectl -n "$ns_arg" exec "$pod" -- curl --noproxy '*' --connect-timeout 3 --max-time 5 -s "$@"
}
for probe_ns in "$ns" ravn-test; do
  pod_curl "$probe_ns" unrelated -f "$server_http/ready" | jq -e '.ready' >/dev/null
done
pod_curl "$ns" isolated -f "$listener_http" >/dev/null
log "both switches off: unrelated pods reach the server and the selected pod reaches the test listener"

# The Service selector must match real running pods. Keep namespace and pod in one peer.
system_peer() {
  local selector
  selector=$(kubectl -n kube-system get service "$1" -o json | jq -ce '.spec.selector | select(length > 0)') || return 1
  kubectl -n kube-system get pods -o json | jq -e --argjson sel "$selector" \
    'any(.items[]; .status.phase == "Running" and (.metadata.labels | contains($sel)))' >/dev/null || return 1
  jq -cn --argjson sel "$selector" \
    '[{namespaceSelector:{matchLabels:{"kubernetes.io/metadata.name":"kube-system"}},podSelector:{matchLabels:$sel}}]'
}
dns_peers=$(system_peer kube-dns)
traefik_peers=$(system_peer traefik)
api_ip=$(kubectl -n default get svc kubernetes -o jsonpath='{.spec.clusterIP}')
api_address=$(kubectl -n default get endpoints kubernetes -o jsonpath='{.subsets[0].addresses[0].ip}')
api_port=$(kubectl -n default get endpoints kubernetes -o jsonpath='{.subsets[0].ports[0].port}')
cat > "$E2E_PKI/networking.yaml" <<YAML
ingress:
  enabled: true
  ingressClassName: traefik
  hosts: [$tls_host]
  tls: {secretName: chart-tls}
controller:
  podAnnotations: {phase: "isolated"} # Start a fresh Kubernetes watch under policy.
networkPolicy:
  enabled: true
  ingressControllerPeers: $traefik_peers
  dnsPeers: $dns_peers
  prometheusPeers:
    - podSelector: {matchLabels: {app: scraper}}
  postgresEgress:
    - to: [{podSelector: {matchLabels: {app: chart-db}}}]
      ports: [{protocol: TCP, port: 5432}]
  kubeApiEgress:
    - to: [{ipBlock: {cidr: "$api_ip/32"}}]
      ports: [{protocol: TCP, port: 443}]
    - to: [{ipBlock: {cidr: "$api_address/32"}}]
      ports: [{protocol: TCP, port: $api_port}]
YAML
helm upgrade "$release" deploy/helm/ravn "${chart_args[@]}" -f "$E2E_PKI/networking.yaml"
for workload in deploy/ravn-server deploy/ravn-portal deploy/ravn-controller ds/ravn-node-agent; do
  kchart rollout status "$workload" --timeout=150s
done

# A TCP timeout/refusal before connect counts. An HTTP error or a kubectl exec failure cannot pass.
denied() {
  local result rc=0
  result=$(pod_curl "$1" "$2" -o /dev/null -w '%{http_code} %{time_connect}' "$3" 2>/dev/null) || rc=$?
  [[ ( $rc == 7 || $rc == 28 ) && $result == '000 0.000000' ]]
}
ingress_isolated() {
  pod_curl "$ns" scraper -f "$server_http/metrics" | grep '^ravn_heartbeats_total ' >/dev/null &&
    pod_curl "$1" unrelated -f "$listener_http" >/dev/null &&
    denied "$1" unrelated "$server_http/ready"
}
egress_isolated() {
  pod_curl "$ns" unrelated -f "$listener_http" >/dev/null &&
    denied "$ns" isolated "$listener_http"
}
for probe_ns in "$ns" ravn-test; do
  wait_for "unrelated pod in $probe_ns can reach the server, or its positive control failed" ingress_isolated "$probe_ns"
done
wait_for "release egress to the test listener was not isolated" egress_isolated
log "selected scraper reaches metrics; unrelated pods and unlisted release egress are blocked"

# Forward only the controller's HTTPS port. The preceding pod probes use direct network connections.
kubectl -n kube-system port-forward --address 127.0.0.1 service/traefik :443 >"$E2E_PKI/forward.log" 2>&1 &
forward_pid=$!
wait_for "Traefik HTTPS forward never started" grep -q '^Forwarding from 127.0.0.1:' "$E2E_PKI/forward.log"
https_port=$(sed -nE 's/^Forwarding from 127\.0\.0\.1:([0-9]+) .*/\1/p' "$E2E_PKI/forward.log" | head -1)
https() {
  curl --noproxy '*' --cacert "$E2E_PKI/ca.crt" --resolve "$tls_host:$https_port:127.0.0.1" \
    --max-time 10 -s "https://$tls_host:$https_port$1" "${@:2}"
}
portal_served() { https / -f | grep '<title>Ravn' >/dev/null; }
wait_for "verified HTTPS did not serve the portal" portal_served
https /auth/config -f | jq -e '.tokenRequired == true' >/dev/null
https /openapi.json -f | jq -e '.paths["/api/events"].get' >/dev/null
[[ $(https /api/events -o /dev/null -w '%{http_code}') == 401 ]] || fail "expected unauthenticated 401"
auth_header="Authorization: Bearer $E2E_ADMIN_TOKEN"
[[ $(https /api/events -H "$auth_header" -o /dev/null -w '%{http_code}') == 200 ]] || fail "expected authenticated 200"

# Read only the upgrade headers, then close the stream. Keep the query credential out of logs and argv.
python3 - "$tls_host" "$https_port" <<'PY'
import base64, os, socket, ssl, sys
host, port = sys.argv[1:]
ctx = ssl.create_default_context(cafile=os.path.join(os.environ["E2E_PKI"], "ca.crt"))
with socket.create_connection(("127.0.0.1", int(port)), timeout=8) as sock, ctx.wrap_socket(sock, server_hostname=host) as ws:
    key = base64.b64encode(os.urandom(16)).decode()
    request = (f"GET /ws/events?access_token={os.environ['E2E_ADMIN_TOKEN']} HTTP/1.1\r\n"
               f"Host: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
    ws.sendall(request.encode())
    if ws.makefile("rb").readline(1024).split()[1:2] != [b"101"]:
        sys.exit("authenticated WebSocket upgrade did not return 101")
PY

workload="chart-fault-${AGENT_ID:0:8}"
kchart run "$workload" --image=busybox:1.36 --restart=Always --command -- sh -c 'exit 1'
fresh_event() {
  https '/api/events?source=kube_workload&limit=200' -f -H "$auth_header" |
    jq -e --arg pod "$workload" --arg ns "$ns" \
      'any(.[]; .source == "kube_workload" and .payload.name == $pod and .payload.namespace == $ns)' >/dev/null
}
wait_for "no fresh chart event for $workload via authenticated ingest" fresh_event
log "PASS: TLS portal, proxied auth config/OpenAPI, API 401/200, WebSocket 101 and fresh chart ingest for $workload"
