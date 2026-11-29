#!/usr/bin/env bash
# One command for the CVE test lab (G1.6 slice E): the known-vulnerable origins on this project's
# internal network and on the authorized lab network, plus the Cloudflare Tunnel only when asked.
#
# Idempotent. Publishing is explicit: the tunnel starts only with VULNLAB_TUNNEL=1 (or
# PROFILE=internet); a token file that merely exists never publishes the origins, and a requested
# tunnel without a token is an error rather than a silent lab-only run.
#
# The stack belongs to the checkout that created it (scripts/lib/stack.sh), and only one vulnlab
# stack may exist per host because the origins use fixed addresses on the shared lab network.
# It arms the podman `--timeout` on every container (VULNLAB_TTL_MINUTES, default 120), recreates the
# project if an existing container was created with a different TTL, and waits until every origin
# answers with the page the catalog documents - a container that is merely "up" is not ready.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

require_cmd podman "install rootless podman 5.x"
require_cmd podman-compose "install with: python3 -m pip install --user podman-compose"
require_cmd python3
load_images
load_env
load_ttl
resolve_tunnel_request
set_vulnlab_names
require_rootless
require_lab_network

# Ownership before any mutation: never recreate or remove another checkout's project.
require_vulnlab_stack_ownership
if tunnel_requested; then
  require_tunnel_slot
fi
require_no_other_vulnlab_stack

if tunnel_requested; then
  # Explicit intent must not downgrade silently: no/empty/loose token file is an error here.
  resolve_tunnel_token
  if ! tunnel_enabled; then
    die "publishing was requested but no token is usable: $(tunnel_state)"
  fi
fi

# The compose file cannot express --timeout (it is a podman run flag), so the compose hash does not
# change when the TTL does: rebuild explicitly instead of leaving a container with a stale/no TTL.
drifted=()
while IFS= read -r container; do
  [ -n "$container" ] || continue
  if [ "$(project_timeout "$container")" != "$VULNLAB_TTL_SECONDS" ]; then
    drifted+=("$container")
  fi
done < <(project_containers)
if ((${#drifted[@]} > 0)); then
  log "TTL drift on ${drifted[*]}: recreating the project so --timeout ${VULNLAB_TTL_SECONDS}s is armed"
  compose down --volumes --remove-orphans --timeout 20
fi

# Turning publishing off must actually unpublish: a cloudflared container left over from an earlier
# tunnel-enabled start is not part of a lab-only `compose up` and would keep forwarding traffic.
if ! tunnel_enabled && container_exists "$VULNLAB_TUNNEL_CONTAINER"; then
  log "tunnel: OFF - removing this project's cloudflared container so nothing stays published"
  podman rm -f -v "$VULNLAB_TUNNEL_CONTAINER" >/dev/null
fi

log "compose project $VULNLAB_PROJECT: starting $(tunnel_enabled && printf 'with the Cloudflare Tunnel' || printf 'lab-only')"
# Remote-managed tunnel: ingress lives in the Cloudflare dashboard, so nothing is rendered or
# mounted. `deploy/vulnlab/cloudflared/config.yml.template` is the documented mirror of the
# dashboard rules; the readiness check below proves it serves.
log "tunnel: $(tunnel_state)"
log "auto-stop armed: every container stops after ${VULNLAB_TTL_MINUTES} min (podman --timeout ${VULNLAB_TTL_SECONDS}s)"

compose_up
record_vulnlab_stack_identity

# A container podman still reports "running" but whose pid is gone (item 97) would never serve, and
# the readiness wait below would only time out. Fail now, naming the container.
while IFS= read -r container; do
  [ -n "$container" ] || continue
  ! container_dead_but_running "$container" || die "$(stack_ghost_line "$container")"
done < <(project_containers)

mkdir -p "$RUN_DIR"
log "waiting for every origin to serve its documented page (probe on $LAB_NETWORK)"
if ! python3 "$VULNLAB_SCRIPTS/check_live.py" --profile lab --wait 300 --json "$RUN_DIR/readiness.json"; then
  podman ps --filter "label=io.podman.compose.project=$VULNLAB_PROJECT" --format '  {{.Names}}  {{.Status}}' >&2
  die "the origins did not become ready; see the failures above and: make vulnlab-status"
fi

if tunnel_enabled; then
  log "waiting for the tunnel to serve the public hostnames (https from this machine)"
  if ! python3 "$VULNLAB_SCRIPTS/check_live.py" --profile internet --wait 180 \
    --json "$RUN_DIR/tunnel-readiness.json"; then
    die "the tunnel did not serve the public hostnames; see the failures above and: make vulnlab-status"
  fi
fi

"$VULNLAB_SCRIPTS/vulnlab-status.sh"
log "vulnlab is up - next: make vulnlab-check (disclosure) or make vulnlab-test PROFILE=lab"
