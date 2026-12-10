#!/usr/bin/env bash
# Defensive regression for a trusted checkout. Uses local databases and browser fixtures.
set -euo pipefail

export AEGIS_CI_SUITE=local-verify
# The contract gate uses its PostgreSQL container name as a DNS label (63 characters max).
GITHUB_RUN_ID="ul-verify-$(cat /proc/sys/kernel/random/uuid)"
export GITHUB_RUN_ID
unset AEGIS_CI_JOB AEGIS_CI_VOLUME_LOG GITHUB_RUN_ATTEMPT
# shellcheck source=scripts/ci/lib.sh
. "$(dirname "$0")/lib.sh"
cd "$REPO_ROOT"

for command in git make podman python3 uv node npm google-chrome; do
  require_cmd "$command"
done
log "checkout: $(git rev-parse HEAD)"
if [[ -n $(git status --porcelain) ]]; then
  log "working tree has changes; results cover HEAD plus local changes"
fi
log "run: $CI_RUN"

PG=$(ci_container pg-api)
RUN_DIR=$(mktemp -d -t ultron-local-verify-XXXXXX)
export AEGIS_CI_VOLUME_LOG="$RUN_DIR/volumes"
: >"$AEGIS_CI_VOLUME_LOG"

cleanup() {
  local status=$?
  local remaining
  local -a filters=(--filter "label=$CI_SUITE_LABEL" --filter "label=$CI_RUN_LABEL")
  remove_container "$PG"
  if ! "$CI_DIR/cleanup.sh" ||
     ! check_job_volume_leaks "local verification" ||
     ! remaining=$(podman ps -aq --filter "label=$CI_JOB_LABEL" &&
                   podman volume ls -q "${filters[@]}" &&
                   podman network ls -q "${filters[@]}") ||
     [[ -n $remaining ]]; then
    log "cleanup failed for $CI_RUN"
    status=1
  fi
  rm -r -- "$RUN_DIR"
  exit "$status"
}
trap 'exit 130' INT
trap 'exit 143' TERM
trap cleanup EXIT

# Both existing targets have their own teardown and share a log path, so run them serially.
make -j1 ci-local
make -j1 deps lint codegen-check

PG_PASSWORD=$(random_password)
start_container "$PG" "$AEGIS_PG_IMAGE" \
  -e POSTGRES_PASSWORD="$PG_PASSWORD" -e POSTGRES_USER=aegis -e POSTGRES_DB=postgres \
  --tmpfs /var/lib/postgresql -p 127.0.0.1::5432
for _ in $(seq 1 60); do
  podman exec "$PG" pg_isready -h 127.0.0.1 -U aegis -d postgres >/dev/null 2>&1 && break
  sleep 1
done
podman exec "$PG" pg_isready -h 127.0.0.1 -U aegis -d postgres >/dev/null 2>&1 ||
  die "local API PostgreSQL did not become ready"
PG_ADDRESS=$(podman port "$PG" 5432/tcp)
[[ $PG_ADDRESS =~ ^127[.]0[.]0[.]1:[0-9]+$ ]] || die "expected a loopback PostgreSQL port"
export AEGIS_TEST_PG_DSN="postgresql://aegis:${PG_PASSWORD}@${PG_ADDRESS}/postgres"
export AEGIS_NO_SKIPS=1
api_tests=(
  tests/test_activity_api.py
  tests/test_campaign_api_conformance.py
  tests/test_campaign_idempotency.py
  tests/test_cors.py
  tests/test_findings_api.py
  tests/test_ingestion_db.py
  tests/test_migrations.py
  tests/test_operator_evidence_history.py
  tests/test_operator_tokens.py
  tests/test_reports_api.py
)
make test PYTEST_ARGS="${api_tests[*]}"
remove_container "$PG"
unset AEGIS_TEST_PG_DSN

(
  cd ui
  npm ci --no-audit --no-fund
  npm run codegen:check
  npm run typecheck
  npm run lint
  npm test
  npm run build
  unset PLAYWRIGHT_PORT AEGIS_TEST_OPERATOR_TOKEN VITE_BEARER_TOKEN VITE_BACKEND_TARGET
  unset AEGIS_E2E_THROWAWAY_DSN AEGIS_SCREENSHOT_CAMPAIGN_ID AEGIS_WATCH_CAMPAIGN_COMPLETE
  export VITE_USE_MOCK=true COPY_LEADER_SHOTS=false AEGIS_LEADER_SHOTS_DIR="$RUN_DIR/screenshots"
  npm run test:e2e -- --grep-invert 'Live update:'
)
log "local verification passed"
