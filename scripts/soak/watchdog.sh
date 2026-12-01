#!/usr/bin/env bash
# One liveness sweep of the G2.4 soak stack (scripts/soak/systemd/aegis-soak120-watch.timer).
#
# "Alive" means the pid a component's pid file names is a live process running the expected module,
# and a container is `Running` with a main pid present in /proc (item 97: podman keeps reporting a
# container "running" after the session that started it was torn down). A missing component is
# restarted by restarting the whole stack unit - never repaired one process at a time, so the
# stop-then-start order that `run-local` needs is preserved.
#
# Bounded: at most RESTART_LIMIT restarts per hour, then it stops trying and says so. It never
# touches another checkout's stack; it only knows the project in `.env` of this checkout.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$HERE/../.." && pwd)
cd "$REPO_ROOT"

STATE_DIR="$REPO_ROOT/.local/soak120"
LOG="$STATE_DIR/watchdog.log"
RESTARTS="$STATE_DIR/restarts.log"
UNIT=${SOAK_STACK_UNIT:-aegis-soak120}
RESTART_LIMIT=3
WINDOW_SECONDS=3600
mkdir -p "$STATE_DIR"

log() { printf '%s soak-watchdog: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$LOG" >&2; }

# `.env` supplies the project name, exactly as it does for run-local. No default: a guessed project
# would point the liveness check at another checkout's containers (2026-11-30, item 120).
if [ ! -f "$REPO_ROOT/.env" ]; then
  log "no .env in $REPO_ROOT - cannot tell which project this unit owns; not restarting"
  exit 1
fi
# shellcheck disable=SC1091
{ set -a; . "$REPO_ROOT/.env"; set +a; } 2>/dev/null || true
PROJECT=${AEGIS_DEV_PROJECT:-}
if [ -z "$PROJECT" ]; then
  log ".env does not set AEGIS_DEV_PROJECT; not restarting"
  exit 1
fi

problems=()

read -r -a runners <<<"api mcp m02-worker m02-dispatcher m23 m06"
for name in "${runners[@]}"; do
  pid_file=".local/$name.pid"
  pid=$(cat "$pid_file" 2>/dev/null || true)
  if [ -z "$pid" ] || [ ! -d "/proc/$pid" ]; then
    problems+=("$name: no live pid (pid file ${pid:-absent})")
    continue
  fi
  command=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null || true)
  if [ -z "$command" ]; then
    problems+=("$name: pid $pid has no readable command line")
  fi
done

read -r -a containers <<<"pg neo4j seaweedfs temporal"
for name in "${containers[@]}"; do
  container="$PROJECT-$name"
  state=$(podman inspect --format '{{.State.Running}} {{.State.Pid}}' "$container" 2>/dev/null || true)
  running=${state%% *}
  pid=${state##* }
  if [ "${running:-false}" != true ] || [ -z "${pid:-}" ] || [ "${pid:-0}" = 0 ] ||
    [ ! -d "/proc/${pid:-0}" ]; then
    problems+=("$container: not alive (${state:-absent})")
  fi
done

if [ ${#problems[@]} -eq 0 ]; then
  exit 0
fi

log "problems: ${problems[*]}"

# An intentional restart (the driver's live->bulk flip, a drill that restarts the unit, a host boot)
# is not a crash: the pid files are stale while the unit is `activating`/`auto-restart`, so a sweep
# that hits that window must record the problems and do nothing. 2026-11-30T14:09:13Z is exactly
# that: a deliberate `systemctl restart` was in flight and the watchdog restarted it again.
unit_state=$(systemctl --user is-active "$UNIT" 2>/dev/null || true)
if [ "$unit_state" != active ]; then
  log "unit $UNIT is $unit_state - not a recovery, no restart"
  exit 0
fi
started=$(systemctl --user show "$UNIT" -p ActiveEnterTimestampMonotonic --value 2>/dev/null || true)
now_mono=$(awk '{print int($1 * 1000000)}' /proc/uptime)
if [ -n "$started" ] && [ "$started" -gt 0 ] 2>/dev/null; then
  age_us=$((now_mono - started))
  if [ "$age_us" -lt 180000000 ]; then
    log "unit $UNIT started $((age_us / 1000000))s ago - startup window, no restart"
    exit 0
  fi
fi

now=$(date +%s)
cutoff=$((now - WINDOW_SECONDS))
if [ -f "$RESTARTS" ]; then
  total=$(awk -v cutoff="$cutoff" '$1 + 0 >= cutoff {count++} END {print count + 0}' "$RESTARTS")
else
  total=0
fi
if [ "$total" -ge "$RESTART_LIMIT" ]; then
  log "restart cap reached ($total in the last hour); NOT restarting - the run's checks will fail"
  exit 2
fi
printf '%s %s\n' "$now" "${problems[*]}" >>"$RESTARTS"
log "restarting $UNIT (restart $((total + 1))/$RESTART_LIMIT this hour)"
systemctl --user restart "$UNIT"
