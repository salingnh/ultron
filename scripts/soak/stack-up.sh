#!/usr/bin/env bash
# ExecStart of the G2.4 soak stack unit (scripts/soak/systemd/aegis-soak120.service, item 120).
#
# `make run-local` starts the six app processes as children of this shell; because systemd owns the
# cgroup (`KillMode=control-group`), they live exactly as long as this unit and are all gone when it
# restarts - which is what makes a restart a clean stop-then-start (`run-local` refuses a busy port).
# The containers are started by run-local detached from this session (scripts/lib/stack.sh, item 97)
# and therefore survive a unit restart; a host reboot recreates them because `dev-up` is idempotent.
#
# Memory ceilings: the unit's own cgroup bounds the six app processes, but the four compose
# containers run in their own pod/units and compose declares no limit. `podman update --memory` on a
# container that belongs to a pod silently leaves `HostConfig.Memory` at 0 (measured on this host:
# exit 0, value unchanged), and `podman pod update` does not exist, so a per-container loop here
# would only *look* like a cap. A hard container cap needs a compose change (deploy/dev) - a
# separate item - so this script applies none and C13 records the host/container memory instead.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$HERE/../.." && pwd)
cd "$REPO_ROOT"

if [ ! -x .venv/bin/uvicorn ]; then
  printf '[soak] error: .venv is missing: run `make deps` in %s first\n' "$REPO_ROOT" >&2
  exit 1
fi

# The project name comes from this checkout's .env, exactly as run-local reads it. Never default it:
# a default of `aegis-dev` would point every project-scoped command at another checkout's stack.
if [ ! -f .env ]; then
  printf '[soak] error: .env is missing in %s: run make dev-up once\n' "$REPO_ROOT" >&2
  exit 1
fi
# shellcheck disable=SC1091
PROJECT=$(
  set -a
  # Only read the one value; sourcing .env would also import model settings the unit owns.
  sed -n 's/^AEGIS_DEV_PROJECT=//p' .env | head -n 1
)
if [ -z "$PROJECT" ]; then
  printf '[soak] error: .env does not set AEGIS_DEV_PROJECT (a task-named project is required)\n' >&2
  exit 1
fi
printf '[soak] project %s\n' "$PROJECT"

make --no-print-directory run-local

# Keep the cgroup (and every daemon in it) open until systemd stops or restarts the unit.
exec sleep infinity
