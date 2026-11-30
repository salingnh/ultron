#!/usr/bin/env bash
# ExecStart of the G2.4 soak driver unit (scripts/soak/systemd/aegis-soak120-driver.service).
#
# The driver is not part of the stack unit: a driver crash must not restart the stack, and a stack
# restart must not lose the run's state (`scripts/soak/g24.py` keeps it in `.local/soak120/<run>/`
# and re-reads the counters from the database). The run identity comes from driver.env, written by
# `scripts/soak/install-units.sh` or by hand (KEY=VALUE, no secrets).
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$HERE/../.." && pwd)
cd "$REPO_ROOT"

: "${SOAK_RUN_ID:?driver.env must set SOAK_RUN_ID (see scripts/soak/systemd/driver.env.example)}"
MODE=${SOAK_MODE:-pilot}
HOURS=${SOAK_HOURS:-24}

exec .venv/bin/python scripts/soak/g24.py run \
  --run-id "$SOAK_RUN_ID" \
  --mode "$MODE" \
  --hours "$HOURS"
