#!/usr/bin/env bash
# Reproducible tlsx run against the authorized lab (MVP plug & play), compared to the committed
# fixture. The pinned image runs with the same sandbox flags as the other lab verification runs; the
# raw JSONL and the comparison stay in deploy/lab/.run/runs/ as evidence.
#
# Targets are the lab endpoints that answer TLS: nginx's 443 on web-legacy (a certificate from the
# throwaway lab CA). The list file is `host:port` (runtime.targetsFormat=host_port) and the tool reads
# the port from the line, so no `-p` is passed. A port without TLS writes no record at all - that is
# the honest result, and the comparison treats a missing expected certificate as a failure and an
# unexpected one as a failure too.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

require_cmd podman
require_cmd python3
load_images
require_lab_up
wait_services_ready 120 || die "the lab services are not accepting connections - run 'make lab-up' first"

run_dir=$(new_run_dir tlsx)
python3 - "$LAB_DIR/inventory.json" "$run_dir/targets.txt" <<'PY'
import json
import sys

inventory = json.load(open(sys.argv[1], encoding="utf-8"))
# The inventory records which services answer HTTPS in their fingerprint protocols; a service whose
# ports include 443 answers TLS there (the pinned nginx image serves the lab CA certificate).
targets = [
    f"{service['address']}:{port}"
    for service in inventory["services"]
    for port in service["ports"]
    if port == 443
]
with open(sys.argv[2], "w", encoding="utf-8") as handle:
    handle.write("\n".join(targets) + "\n")
print(" ".join(targets))
PY
cat >"$run_dir/command.txt" <<EOF
# aegis-lab tlsx run ($(date -u +%Y-%m-%dT%H:%M:%SZ))
image:    $AEGIS_LAB_TLSX_IMAGE
network:  $LAB_NETWORK (internal, no route off this host)
targets:  lab HTTPS endpoints as host:port (runtime.targetsFormat=host_port; tlsx reads the port
          from the list line, so no -p is passed)
args:     -l /in/targets.txt -j -silent -duc -o /out/result.jsonl -c 1 -timeout 10
limits:   --cap-drop ALL --security-opt no-new-privileges --read-only --pids-limit 256
          --memory 256m --cpus 0.25 --timeout 120 (tlsx manifest budget)
EOF

log "tlsx: running $AEGIS_LAB_TLSX_IMAGE against $(wc -l <"$run_dir/targets.txt") lab TLS endpoints"
if ! podman run --rm --name aegis-lab-tlsx-run --label "$RUN_LABEL" \
  --network "$LAB_NETWORK" \
  --cap-drop ALL --security-opt no-new-privileges \
  --read-only --tmpfs /tmp:size=16m \
  --pids-limit 256 --memory 256m --cpus 0.25 \
  --timeout 120 \
  --userns=keep-id --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$run_dir:/in:ro,z" -v "$run_dir/out:/out:Z" \
  "$AEGIS_LAB_TLSX_IMAGE" -l /in/targets.txt -j -silent -duc -o /out/result.jsonl \
  -c 1 -timeout 10 \
  >"$run_dir/stdout.jsonl" 2>"$run_dir/stderr.txt"; then
  tail -20 "$run_dir/stderr.txt" >&2 || true
  die "tlsx run failed (evidence: $run_dir)"
fi

sha256sum "$run_dir/out/result.jsonl" >"$run_dir/result.sha256"
python3 "$LAB_SCRIPTS/compare_results.py" tlsx \
  --expected "$FIXTURES_DIR/tlsx.expected.json" \
  --actual "$run_dir/out/result.jsonl" | tee "$run_dir/comparison.txt"

log "tlsx: raw $run_dir/out/result.jsonl ($(cat "$run_dir/result.sha256"))"
