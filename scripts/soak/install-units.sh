#!/usr/bin/env bash
# Install the G2.4 soak units for this checkout into `systemd --user` (item 120).
#
# The unit files in `scripts/soak/systemd/` carry `@REPO@`; this script substitutes this checkout's
# path, drops them into `~/.config/systemd/user/` and reloads the user manager. It writes the run
# identity (`driver.env`) from --run-id/--mode/--hours and enables everything (but does not start
# anything: `systemctl --user start aegis-soak120 aegis-soak120-driver` is the deliberate step).
#
# Re-running is safe: it overwrites only these five unit files and driver.env. Units of another
# checkout are untouched - their ExecStart points at their own path, which is why the units are
# renamed only by the caller, never shared.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$HERE/../.." && pwd)
UNIT_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
RUN_ID=g24-pilot
MODE=pilot
HOURS=24

while [ $# -gt 0 ]; do
  case $1 in
  --run-id) RUN_ID=${2:?--run-id needs a value}; shift 2 ;;
  --mode) MODE=${2:?--mode needs a value}; shift 2 ;;
  --hours) HOURS=${2:?--hours needs a value}; shift 2 ;;
  --unit-dir) UNIT_DIR=${2:?--unit-dir needs a value}; shift 2 ;;
  -h | --help)
    sed -n '2,15p' "$0"
    exit 0
    ;;
  *)
    printf '[soak] error: unknown argument %s\n' "$1" >&2
    exit 2
    ;;
  esac
done

if ! command -v systemctl >/dev/null 2>&1 || ! systemctl --user show-environment >/dev/null 2>&1; then
  printf '[soak] error: no reachable systemd --user manager (needs XDG_RUNTIME_DIR and a running user manager)\n' >&2
  exit 1
fi

mkdir -p "$UNIT_DIR" "$REPO_ROOT/.local/soak120"
for unit in aegis-soak120.service aegis-soak120-driver.service aegis-soak120-watch.service \
  aegis-soak120-watch.timer; do
  sed "s|@REPO@|$REPO_ROOT|g" "$HERE/systemd/$unit" >"$UNIT_DIR/$unit"
  printf '[soak] installed %s\n' "$UNIT_DIR/$unit"
done

driver_env="$REPO_ROOT/.local/soak120/driver.env"
printf 'SOAK_RUN_ID=%s\nSOAK_MODE=%s\nSOAK_HOURS=%s\n' "$RUN_ID" "$MODE" "$HOURS" >"$driver_env"
chmod 644 "$driver_env"
printf '[soak] wrote %s (run %s, mode %s, %s h)\n' "$driver_env" "$RUN_ID" "$MODE" "$HOURS"

# The deployment settings a run flips live -> bulk. Kept out of `.env`, which is part of the stack
# configuration fingerprint (see the unit comment); edit this file, not `.env`, to change them.
model_env="$REPO_ROOT/.local/soak120/model.env"
if [ ! -f "$model_env" ]; then
  cat >"$model_env" <<'MODELENV'
# model deployment of the soak stack (unit EnvironmentFile; item 120).
# AEGIS_MODEL_NAME asks the gateway for one deployment, not the owner's routing group.
AEGIS_SESSION_LIVE_MODEL=1
AEGIS_MODEL_NAME=opencode-go
MODELENV
  chmod 644 "$model_env"
  printf '[soak] wrote %s\n' "$model_env"
fi

systemctl --user daemon-reload
systemctl --user enable aegis-soak120.service aegis-soak120-driver.service \
  aegis-soak120-watch.timer >/dev/null

cat <<EOF

[soak] enabled (not started). Start the pilot with:
  systemctl --user start aegis-soak120
  systemctl --user start aegis-soak120-watch.timer
  systemctl --user start aegis-soak120-driver
Watch it with:
  .venv/bin/python scripts/soak/g24.py status --run-id $RUN_ID
EOF
