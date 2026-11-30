#!/usr/bin/env bash
# ExecStart of the G2.4 soak stack unit (scripts/soak/systemd/aegis-soak120.service, item 120).
#
# `make run-local` starts the six app processes as children of this shell; because systemd owns the
# cgroup (`KillMode=control-group`), they live exactly as long as this unit and are all gone when it
# restarts - which is what makes a restart a clean stop-then-start (`run-local` refuses a busy port).
# The containers are started by run-local detached from this session (scripts/lib/stack.sh, item 97)
# and therefore survive a unit restart; a host reboot recreates them because `dev-up` is idempotent.
#
# Memory ceilings: deploy/dev/compose.yaml declares none, and `podman update` is lost when a
# container is recreated, so they are re-applied on every start. A failed cap is reported by the
# watchdog/checks, never silently ignored here (the command's own error goes to the journal).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$HERE/../.." && pwd)
cd "$REPO_ROOT"

if [ ! -x .venv/bin/uvicorn ]; then
  printf '[soak] error: .venv is missing: run `make deps` in %s first\n' "$REPO_ROOT" >&2
  exit 1
fi

make --no-print-directory run-local

PROJECT=${AEGIS_DEV_PROJECT:-aegis-dev}
for pair in pg:3g neo4j:4g seaweedfs:2g temporal:2g; do
  name=${pair%%:*}
  limit=${pair##*:}
  container="$PROJECT-$name"
  if podman container exists "$container" >/dev/null 2>&1; then
    if ! podman update --memory "$limit" "$container" >/dev/null 2>&1; then
      printf '[soak] warn: could not cap %s at %s\n' "$container" "$limit" >&2
    fi
  fi
done

# Keep the cgroup (and every daemon in it) open until systemd stops or restarts the unit.
exec sleep infinity
