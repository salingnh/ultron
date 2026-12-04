"""tlsx parser rules (MVP plug & play): what the fixture cannot cover on its own.

The lab fixture proves the happy path with the bytes one real lab run wrote. These tests pin the
decisions that only appear on other inputs: the port is a JSON string in tlsx v1.2.2, the SANs are
normalised to the comparison form, an endpoint without TLS writes no record at all (and no
observation is invented), and a record that cannot be attributed to a target is a loud job error
instead of a quietly partial result.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from adapters.m08.tlsx import parser as tlsx

TASK = {
    "input": {
        "targets": ["service:10.1.2.3:443/tcp"],
        "ports": [443],
        "concurrency": 1,
        "timeout_seconds": 10,
    }
}


def _record(**overrides: object) -> dict[str, Any]:
    record: dict[str, Any] = {
        "timestamp": "2026-11-29T05:42:44.904835284Z",
        "host": "10.1.2.3",
        "ip": "10.1.2.3",
        "port": "443",
        "probe_status": True,
        "tls_version": "tls13",
        "cipher": "TLS_AES_128_GCM_SHA256",
        "mismatched": True,
        "not_before": "2026-11-26T18:45:44Z",
        "not_after": "2026-12-26T18:45:44Z",
        "subject_dn": "CN=web.lab.aegis.test",
        "subject_cn": "web.lab.aegis.test",
        "subject_an": ["web.lab.aegis.test"],
        "serial": "27:2C:AC:26",
        "issuer_dn": "CN=AEGIS lab CA (G0.4c\\, throwaway)",
        "issuer_cn": "AEGIS lab CA (G0.4c, throwaway)",
        "fingerprint_hash": {
            "md5": "9bd63e064e22e36f9e3e01a2109fe18c",
            "sha1": "86e37900cd5301fd694441fecbd2ef9362d82117",
            "sha256": "55663f7c11a68bcb13918960305eb5d898ce02f63db6e7aadeb73bd1c572efdb",
        },
        "tls_connection": "ctls",
        "sni": "10.1.2.3",
    }
    record.update(overrides)
    return record


def _write(directory: Path, records: list[dict[str, Any]]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "result.jsonl").write_text(
        "\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8"
    )
    return directory


def _by_predicate(parsed: dict[str, Any]) -> dict[str, Any]:
    return {
        observation["predicate"]: observation["value"] for observation in parsed["observations"]
    }


def test_a_record_becomes_a_certificate_and_a_session(tmp_path: Path) -> None:
    parsed = tlsx.parse(_write(tmp_path, [_record()]), TASK, [])
    assert parsed["assets"] == [] and parsed["relationships"] == [] and parsed["findings"] == []
    assert parsed["coverage_subjects"] == ["service:10.1.2.3:443/tcp"]
    values = _by_predicate(parsed)
    assert values["tls.certificate"] == {
        "subject_cn": "web.lab.aegis.test",
        "sans": ["web.lab.aegis.test"],
        "issuer": "AEGIS lab CA (G0.4c, throwaway)",
        "not_before": "2026-11-26T18:45:44Z",
        "not_after": "2026-12-26T18:45:44Z",
        "sha256": "55663f7c11a68bcb13918960305eb5d898ce02f63db6e7aadeb73bd1c572efdb",
    }
    assert values["tls.server"] == {"tls_version": "tls13", "cipher": "TLS_AES_128_GCM_SHA256"}
    assert {observation["subject"] for observation in parsed["observations"]} == {
        "service:10.1.2.3:443/tcp"
    }


def test_sans_are_normalised_to_the_comparison_form(tmp_path: Path) -> None:
    record = _record(
        subject_an=["WWW.Lab.Aegis.Test.", "www.lab.aegis.test", "api.lab.aegis.test."]
    )
    certificate = _by_predicate(tlsx.parse(_write(tmp_path, [record]), TASK, []))["tls.certificate"]
    assert certificate["sans"] == ["api.lab.aegis.test", "www.lab.aegis.test"]


def test_no_san_is_an_empty_list_not_a_missing_key(tmp_path: Path) -> None:
    certificate = _by_predicate(tlsx.parse(_write(tmp_path, [_record(subject_an=None)]), TASK, []))[
        "tls.certificate"
    ]
    assert certificate["sans"] == []


def test_an_integer_port_is_the_same_service(tmp_path: Path) -> None:
    parsed = tlsx.parse(_write(tmp_path, [_record(port=443)]), TASK, [])
    assert parsed["coverage_subjects"] == ["service:10.1.2.3:443/tcp"]


def test_ipv6_targets_keep_the_bracketed_key(tmp_path: Path) -> None:
    record = _record(host="2001:db8::10", ip="2001:db8::10")
    task = {"input": {"targets": ["service:[2001:db8::10]:443/tcp"], "ports": [443]}}
    parsed = tlsx.parse(_write(tmp_path, [record]), task, [])
    assert parsed["coverage_subjects"] == ["service:[2001:db8::10]:443/tcp"]


def test_a_port_without_tls_writes_no_record_and_no_observation(tmp_path: Path) -> None:
    parsed = tlsx.parse(_write(tmp_path, []), TASK, [])
    assert parsed["observations"] == []
    assert parsed["coverage_subjects"] == ["service:10.1.2.3:443/tcp"]


def test_a_record_for_an_untargeted_service_is_a_loud_error(tmp_path: Path) -> None:
    record = _record(host="10.9.9.9", ip="10.9.9.9")
    with pytest.raises(tlsx.ParserInputError, match="did not target"):
        tlsx.parse(_write(tmp_path, [record]), TASK, [])


def test_a_second_record_for_the_same_service_is_a_loud_error(tmp_path: Path) -> None:
    with pytest.raises(tlsx.ParserInputError, match="a second time"):
        tlsx.parse(_write(tmp_path, [_record(), _record()]), TASK, [])


@pytest.mark.parametrize(
    "overrides",
    [
        {"fingerprint_hash": {"md5": "9bd63e064e22e36f9e3e01a2109fe18c"}},
        {"fingerprint_hash": {"sha256": "not-a-fingerprint"}},
        {"not_before": None},
        {"not_after": "26/12/2026"},
        {"tls_version": "TLS1.3"},
        {"cipher": ""},
        {"ip": "not-an-ip"},
        {"port": "443/tcp"},
    ],
)
def test_a_record_the_pinned_tool_cannot_write_is_rejected(
    tmp_path: Path, overrides: dict[str, Any]
) -> None:
    with pytest.raises(tlsx.ParserInputError):
        tlsx.parse(_write(tmp_path, [_record(**overrides)]), TASK, [])


def test_a_missing_or_corrupt_output_file_is_a_loud_error(tmp_path: Path) -> None:
    with pytest.raises(tlsx.ParserInputError, match="missing"):
        tlsx.parse(tmp_path / "absent", TASK, [])
    (tmp_path / "result.jsonl").write_text('{"ip": "10.1.2.3",\n', encoding="utf-8")
    with pytest.raises(tlsx.ParserInputError, match="not JSON"):
        tlsx.parse(tmp_path, TASK, [])


def test_a_task_without_targets_is_a_loud_error(tmp_path: Path) -> None:
    with pytest.raises(tlsx.ParserInputError, match="input.targets"):
        tlsx.parse(_write(tmp_path, [_record()]), {"input": {}}, [])
