"""M06 input staging: the files a tool reads, and the values that must never reach argv.

`tests/test_spec.py` covers the argv rule (OI-12). This suite covers the other half of the same
contract: `input.targets` is written to `/in/targets.txt` as the tool's own value (no `dns:`/`ip:`
prefix), and an integer `ports` array is written to `/in/ports.txt` one port per line - the form
the pinned `network.discover_services` manifest reads with `-ports-file`, because the rendering rule
forbids joining a list into a single argv element.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from aegis.m06_runner.job import JobRunner
from tests import m06_support


def _write(
    directory: Path, input_values: dict[str, Any], manifest_name: str = "manifest.naabu.yaml"
) -> None:
    # The pinned manifest decides the target rendering (`runtime.targetsFormat`); the default here
    # is the port scanner's, whose `canonical` format is the one this suite checks.
    manifest, _ = m06_support.manifest(manifest_name)
    JobRunner._write_inputs(  # noqa: SLF001 - the seam under test
        directory, input_values, manifest
    )


def test_targets_are_written_without_the_canonical_key_prefix(tmp_path: Path) -> None:
    _write(tmp_path, {"targets": ["dns:lab.aegis.test", "ip:10.114.53.211", "plain.example"]})

    assert (tmp_path / "targets.txt").read_text(encoding="utf-8") == (
        "lab.aegis.test\n10.114.53.211\nplain.example\n"
    )


def test_an_integer_port_array_becomes_one_port_per_line(tmp_path: Path) -> None:
    _write(tmp_path, {"targets": ["ip:10.114.53.211"], "ports": [22, 443, 8080]})

    assert (tmp_path / "ports.txt").read_text(encoding="utf-8") == "22\n443\n8080\n"


def test_no_ports_file_is_staged_without_an_integer_ports_input(tmp_path: Path) -> None:
    # A capability without a `ports` field must not get a file it never asked for, and a value that
    # is not an integer list is never coerced into one.
    for input_values in (
        {"targets": ["dns:lab.aegis.test"]},
        {"targets": ["dns:lab.aegis.test"], "ports": []},
        {"targets": ["dns:lab.aegis.test"], "ports": ["80", "443"]},
        {"targets": ["dns:lab.aegis.test"], "ports": [80, True]},
    ):
        directory = tmp_path / f"case-{len(list(tmp_path.iterdir()))}"
        directory.mkdir()
        _write(directory, input_values)
        assert not (directory / "ports.txt").exists(), input_values


def test_a_manifest_that_reads_paths_file_gets_a_per_job_probe_list(tmp_path: Path) -> None:
    # item 98: httpx reads `-path /in/paths.txt`, so M06 writes `/` plus one deliberately missing
    # path. The token is random per job, generated in the runner, so it never comes from the input.
    _write(
        tmp_path,
        {"targets": ["service:10.1.2.3:8080/tcp"], "ports": [8080]},
        manifest_name="manifest.httpx.yaml",
    )
    lines = (tmp_path / "paths.txt").read_text(encoding="utf-8").splitlines()
    assert lines[0] == "/"
    assert len(lines) == 2
    import re

    assert re.fullmatch(r"/aegis-nonexistent-[0-9a-f]{16}", lines[1]), lines[1]


def test_the_probe_path_is_random_per_job(tmp_path: Path) -> None:
    first = tmp_path / "a"
    second = tmp_path / "b"
    first.mkdir()
    second.mkdir()
    _write(
        first, {"targets": ["service:10.1.2.3:8080/tcp"], "ports": [8080]}, "manifest.httpx.yaml"
    )
    _write(
        second, {"targets": ["service:10.1.2.3:8080/tcp"], "ports": [8080]}, "manifest.httpx.yaml"
    )
    assert (first / "paths.txt").read_text() != (second / "paths.txt").read_text()


def test_no_paths_file_is_staged_for_a_manifest_that_does_not_read_one(tmp_path: Path) -> None:
    # naabu's argv never names `/in/paths.txt`, so it must not get the probe list.
    _write(tmp_path, {"targets": ["ip:10.114.53.211"], "ports": [80]})
    assert not (tmp_path / "paths.txt").exists()


def test_job_layout_sets_input_modes_independent_of_umask(tmp_path: Path) -> None:
    import os
    import stat

    from aegis.m06_runner.podman import JobLayout

    previous = os.umask(0o077)
    try:
        layout = JobLayout(tmp_path / "job-077").create()
        _write(layout.input, {"targets": ["dns:lab.aegis.test"], "ports": [80, 443]})
    finally:
        os.umask(previous)

    assert stat.S_IMODE(layout.input.stat().st_mode) == 0o755
    assert stat.S_IMODE((layout.input / "targets.txt").stat().st_mode) == 0o644
    assert stat.S_IMODE((layout.input / "ports.txt").stat().st_mode) == 0o644


def test_ipv6_targets_are_staged_only_when_the_deployment_has_a_route(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Item 169: no IPv6 route -> no IPv6 attempts; the coverage reports them unavailable."""
    targets = ["ip:104.21.92.182", "ip:2606:4700:3030::ac43:c517"]
    monkeypatch.setenv("AEGIS_M06_IPV6", "off")
    _write(tmp_path, {"targets": targets})
    assert (tmp_path / "targets.txt").read_text(encoding="utf-8") == "104.21.92.182\n"

    monkeypatch.setenv("AEGIS_M06_IPV6", "on")
    _write(tmp_path, {"targets": targets})
    assert (tmp_path / "targets.txt").read_text(encoding="utf-8") == (
        "104.21.92.182\n2606:4700:3030::ac43:c517\n"
    )

    # A service key is skipped the same way (`host_port` target rendering).
    monkeypatch.setenv("AEGIS_M06_IPV6", "off")
    _write(
        tmp_path,
        {"targets": ["service:[2606:4700:3030::ac43:c517]:443/tcp"]},
        manifest_name="manifest.httpx.yaml",
    )
    assert (tmp_path / "targets.txt").read_text(encoding="utf-8") == "\n"


def test_one_name_paired_with_two_services_is_written_once(tmp_path: Path) -> None:
    """Item 171: the tool probes a wire value once; two edges pair the name, not two scan lines."""
    service_a = "service:172.67.197.23:443/tcp"
    service_b = "service:104.21.92.182:443/tcp"
    name = "dns:vl-nginx.salingnh.com"
    _write(
        tmp_path,
        {
            "targets": [service_a, service_b],
            "ports": [443],
            "hosts": [
                {"service": service_a, "name": name},
                {"service": service_b, "name": name},
            ],
        },
        manifest_name="manifest.httpx.yaml",
    )
    assert (tmp_path / "targets.txt").read_text(encoding="utf-8") == "vl-nginx.salingnh.com:443\n"
