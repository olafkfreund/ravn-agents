#!/usr/bin/env bash
# Run docs/host-quickstart.md on a fresh Ubuntu CI runner (#195). The commands
# come from the doc, so a doc change that breaks them breaks CI.
set -euo pipefail
[ "${CI:-}" = true ] || { echo "CI only: installs ravnd as a system service on this host" >&2; exit 1; }
cd "$(dirname "$0")/.."
API=http://localhost:18090
COMPOSE=dist/docker-compose/docker-compose.quickstart.yml

# doc <heading> <n>: the n-th ```bash block under that heading.
doc() {
  local out
  out=$(awk -v h="$1" -v want="$2" '
    /^```/ { if (code) code = 0; else { code = 1; take = on && $0 == "```bash" && ++n == want }; next }
    !code && /^#/ { on = index($0, h) == 1; if (on) n = 0; next }
    code && take' docs/host-quickstart.md)
  [ -n "$out" ] || { echo "no bash block $2 under '$1'" >&2; return 1; }
  printf '%s\n' "$out"
}

wait_api() { # <path> <text>
  local body deadline=$((SECONDS + 120))
  until body=$(curl -sf --max-time 10 -H "Authorization: Bearer $RAVN_ADMIN_TOKEN" "$API$1") && grep -q "$2" <<<"$body"; do
    [ $SECONDS -lt $deadline ] || { echo "FAIL: '$2' not in $1" >&2; exit 1; }
    sleep 3
  done
}

# shellcheck disable=SC2154  # rc is assigned inside the trap string
trap 'rc=$?; if [ $rc -ne 0 ]; then docker compose -f "$COMPOSE" logs --no-color | tail -100 || true; sudo journalctl -u ravnd.service -n 50 --no-pager || true; fi; exit $rc' EXIT

b=$(doc "## Step 1" 1)
eval "$(sed '/^git clone /d' <<<"$b")"          # test this checkout
curl -sf --max-time 10 "$API/ready" | grep -q '"ready":true'   # /ready may answer 200 with ready=false
b=$(doc "### No published release" 1)           # Step 2 and the unit file
eval "$b"
cp dist/docker-compose/secrets/enroll-token.txt .
b=$(doc "## Step 3" 1)
eval "${b//CONTROL_PLANE_IP/localhost}"
b=$(doc "## Step 3" 2)
eval "$b"
b=$(doc "## Step 4" 1)
# No release yet: the doc's download reads a local tarball packed like
# release-static.yml. The copied unit is removed so a wrong tar line fails here.
d=$(mktemp -d)
tar -czf "$d/units.tar.gz" dist/systemd/ docs/host-quickstart.md
sudo rm /etc/systemd/system/ravnd.service
url=https://github.com/olafkfreund/ravn-agents/releases/latest/download/ravn-systemd-units.tar.gz
eval "${b/"$url"/file://$d/units.tar.gz}"
wait_api /api/agents '"host":'
b=$(doc "### 5b" 1)
eval "$b" || true    # /bin/false may not have failed yet; the next line asserts
wait_api /api/events 'unit failed: ravn-crasher'   # the failed-unit tap's title, not a journal line
echo "PASS: quickstart detected a failed unit"
