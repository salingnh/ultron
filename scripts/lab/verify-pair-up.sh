#!/usr/bin/env bash
# Start (or stop) the G2-B verification pair: httpd 2.4.49 with the reviewed Alias, its patched
# 2.4.51 twin, both on the *existing* lab network with the per-deployment canary mounted read-only.
#
# The pair is its own compose project (`aegis-verify-pair`), so this checkout creates and removes
# only those two containers and one named volume; the shared lab (`make lab-up`) is never touched.
# Readiness is a real HTTP probe from the lab network (the host cannot reach an internal network).
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
COMPOSE="$REPO_ROOT/deploy/lab/verify-pair/compose.yaml"
IMAGES="$REPO_ROOT/deploy/lab/images.env"
PROJECT=${AEGIS_VERIFY_PAIR_PROJECT:-aegis-verify-pair}
LAB_PROJECT=${AEGIS_LAB_PROJECT:-aegis-lab}
LAB_NETWORK="${LAB_PROJECT}-lab"
ACTION=${1:-up}

log() { printf '[verify-pair] %s\n' "$*"; }
die() {
  printf '[verify-pair] error: %s\n' "$*" >&2
  exit 1
}

command -v podman >/dev/null || die "podman is required"
command -v podman-compose >/dev/null || die "podman-compose is required (pip install --user podman-compose)"
[ -f "$IMAGES" ] || die "missing $IMAGES"
set -a
# shellcheck disable=SC1090
. "$IMAGES"
set +a
PASSIVE_IMAGE=${AEGIS_LAB_PASSIVE_IMAGE:?deploy/lab/images.env: AEGIS_LAB_PASSIVE_IMAGE missing}

probe() {
  podman run --rm -i --network "$LAB_NETWORK" "$PASSIVE_IMAGE" python3 - "$1" <<'PY'
import sys
import urllib.request

url = sys.argv[1]
code = urllib.request.urlopen(url, timeout=5).status
print(code)
PY
}

case $ACTION in
up)
  podman network exists "$LAB_NETWORK" || die "lab network $LAB_NETWORK is not up: run 'make lab-up' first"
  log "compose project $PROJECT: starting on $LAB_NETWORK (positive 10.114.53.31, twin 10.114.53.32)"
  AEGIS_LAB_PROJECT=$LAB_PROJECT podman-compose -p "$PROJECT" -f "$COMPOSE" up -d
  for _ in $(seq 1 60); do
    if [ "$(probe http://10.114.53.31/ 2>/dev/null || true)" = "200" ] &&
      [ "$(probe http://10.114.53.32/ 2>/dev/null || true)" = "200" ]; then
      log "the pair answers 200 on / from the lab network"
      exit 0
    fi
    sleep 1
  done
  die "the verification pair did not answer within 60s (see: podman logs aegis-verify-pair-positive)"
  ;;
down)
  AEGIS_LAB_PROJECT=$LAB_PROJECT podman-compose -p "$PROJECT" -f "$COMPOSE" down -v
  log "compose project $PROJECT removed (containers and the verify-static volume)"
  ;;
*)
  die "usage: $0 [up|down]"
  ;;
esac
