"""Exercise lab-up using task-local files and stand-ins for Podman and the user unit."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PROJECT = "lab-reuse-test"
CONTAINERS = tuple(
    f"{PROJECT}-{service}"
    for service in ("dns", "passive", "web-legacy", "app", "ssh", "cache", "httpd")
)
PODMAN = """#!/usr/bin/env bash
set -eu
name=${@: -1}
case $1 in
  info) echo true ;;
  ps) ls "$STUB_STATE" ;;
  inspect)
    case $3 in
      *working_dir*) echo "$STUB_OWNER" ;;
      *config_files*) echo "$STUB_OWNER/compose.yaml" ;;
      *State.Running*) [[ -f "$STUB_STATE/$name" ]] && cat "$STUB_STATE/$name" ;;
      *State.Pid*) echo "$STUB_PID" ;;
      *) exit 2 ;;
    esac
    ;;
  start)
    shift
    printf 'start %s\n' "$*" >>"$STUB_TRACE"
    [[ "$STUB_SCENARIO" != start_failed ]] || exit 1
    for name; do echo true >"$STUB_STATE/$name"; done
    ;;
  *) exit 2 ;;
esac
"""
SYSTEMD_RUN = """#!/usr/bin/env bash
set -eu
[[ " $* " == *' --user '* && " $* " == *' KillMode=process '* ]]
echo detached >>"$STUB_TRACE"
while [[ $1 != -- ]]; do shift; done
shift
exec "$@"
"""


def _executable(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


@pytest.mark.parametrize("owner", ["other", "ours"])
@pytest.mark.parametrize(
    "state", ["running", "stopped", "missing", "absent", "start_failed", "ghost"]
)
def test_lab_startup(tmp_path: Path, owner: str, state: str) -> None:
    checkout = tmp_path / "checkout"
    shutil.copytree(REPO / "scripts/lab", checkout / "scripts/lab")
    shutil.copytree(REPO / "scripts/lib", checkout / "scripts/lib")
    lab = checkout / "deploy/lab"
    lab.mkdir(parents=True)
    for file in ("images.env", "compose.yaml"):
        shutil.copyfile(REPO / "deploy/lab" / file, lab / file)

    owner_lab = lab if owner == "ours" else tmp_path / "owner/deploy/lab"
    owner_ca = owner_lab / ".run/tls/ca.crt"
    owner_ca.parent.mkdir(parents=True)
    owner_ca.write_text("existing CA\n", encoding="utf-8")

    # Stand-ins for the readiness probes and fresh TLS generation. The state and
    # ownership checks, existing CA adoption, and detached launch wrapper run for real.
    with (checkout / "scripts/lab/lib.sh").open("a", encoding="utf-8") as lib:
        lib.write(
            '\ngenerate_lab_tls() { echo tls >>"$STUB_TRACE"; }\n'
            'wait_passive_healthy() { echo health >>"$STUB_TRACE"; }\n'
            "wait_dns_ready() { :; }\nwait_services_ready() { :; }\n"
        )
    _executable(checkout / "scripts/lab/lab-status.sh", "#!/usr/bin/env bash\nexit 0\n")

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _executable(bin_dir / "podman", PODMAN)
    _executable(bin_dir / "systemd-run", SYSTEMD_RUN)
    _executable(bin_dir / "systemctl", "#!/usr/bin/env bash\nexit 0\n")
    _executable(bin_dir / "podman-compose", '#!/usr/bin/env bash\necho compose >>"$STUB_TRACE"\n')
    containers = tmp_path / "containers"
    containers.mkdir()
    passive, service = CONTAINERS[1], CONTAINERS[-1]
    if state != "absent":
        for name in CONTAINERS:
            if state == "missing" and name == service:
                continue
            running = state not in ("stopped", "start_failed") or name not in (passive, service)
            (containers / name).write_text(f"{str(running).lower()}\n", encoding="utf-8")

    trace_path = tmp_path / "trace"
    trace_path.touch()
    result = subprocess.run(  # noqa: S603 - repository script with local command stubs
        [str(checkout / "scripts/lab/lab-up.sh")],
        cwd=checkout,
        env={
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "AEGIS_LAB_PROJECT": PROJECT,
            "XDG_RUNTIME_DIR": str(tmp_path),
            "STUB_PID": "2147483647" if state == "ghost" else str(os.getpid()),
            "STUB_SCENARIO": state,
            "STUB_OWNER": str(owner_lab),
            "STUB_STATE": str(containers),
            "STUB_TRACE": str(trace_path),
        },
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    trace = trace_path.read_text(encoding="utf-8").splitlines()
    if state == "missing":
        assert result.returncode != 0
        assert service in result.stderr
        assert trace == []
        return

    if state == "ghost":
        assert result.returncode != 0
        assert f"{CONTAINERS[0]}: DEAD" in result.stderr
        assert trace == []
        return
    if state == "start_failed":
        assert result.returncode != 0
        assert f"could not start lab containers: {passive} {service}" in result.stderr
        assert trace == ["detached", f"start {passive} {service}"]
        return

    assert result.returncode == 0, result.stdout + result.stderr
    if state == "absent":
        assert trace == ["tls", "detached", "compose", "health"]
        return

    if state == "stopped":
        assert trace == ["detached", f"start {passive} {service}", "health"]
    else:
        assert trace == ["health"]

    assert (lab / ".run/tls/ca.crt").read_text(encoding="utf-8") == "existing CA\n"
