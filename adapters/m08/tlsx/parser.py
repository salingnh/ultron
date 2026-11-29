"""tlsx v1.2.2 parser: the tool's JSONL output -> TLS certificate/server observations (M08, MVP).

The core never imports a tool. M06 runs this function in the contained parser child named by the
pinned manifest (`parser.entrypoint: adapters.m08.tlsx.parser:parse`), so the module is stdlib-only
and has no clock, no network, no environment and no database access:

    parse(output_dir, task, evidence) -> ParsedResults

It reads what tlsx writes with `-l /in/targets.txt -j -silent -duc -o /out/result.jsonl`: one JSON
object per endpoint whose TLS handshake succeeded, with the certificate the server presented
(`subject_cn`, `subject_an`, `issuer_cn`/`issuer_dn`, `not_before`, `not_after`, `fingerprint_hash`)
and the negotiated session (`tls_version`, `cipher`). The collector (M06) stamps `observed_at` and
copies the task pins into `provenance`, so nothing here depends on when or where the job ran.

The task's targets are service keys (`service:<ip>:<port>/tcp`); the file M06 writes for this
manifest is `<ip>:<port>` (`runtime.targetsFormat: host_port`), and tlsx's `port` field carries the
port of the list line it read, so each record is attributed back to the service key the campaign
already knows. A record for a service this job did not target is a corrupt or swapped output file
and raises `ParserInputError`; nothing is attributed by guessing.

Mapping (the manifest's `emits` block: service / `tls.certificate`, `tls.server`):

  * `tls.certificate` - the certificate the endpoint presented, in the shape the predicate registry
    documents: `{subject_cn, sans[], issuer, not_before, not_after, sha256}`.
    `subject_cn`/`issuer` are the tool's own CN fields (issuer falls back to the issuer DN when
    the CN is absent); `sans` is `subject_an`, lowercased with the trailing dot removed,
    deduplicated and sorted (the DNS comparison form, never the raw order); `not_before`/`not_after`
    are normalised to `YYYY-MM-DDTHH:MM:SSZ` (the tool prints RFC 3339); `sha256` is the SHA-256
    fingerprint. A certificate without a fingerprint or validity window is not a certificate this
    pinned release writes, so it raises instead of recording a partial claim.
  * `tls.server` - the negotiated session: `{tls_version, cipher}` (`tls13`,
    `TLS_AES_128_GCM_SHA256`), lowercased version as the tool reports it.

Not emitted, on purpose: `subject_dn`/`issuer_dn` raw strings (the CN and the SANs are the
comparison form), `serial`, `tls_connection`, `sni` (the job's target is the identity),
`mismatched`/`expired`/`self_signed` flags (the tool judges them against the SNI it sent, which for
an IP target is not the name the certificate is for; a verification verdict belongs to M21), and
`timestamp` (observed_at is the collector's).

A line whose JSON is malformed, whose address/port is not a valid `service:` key part, that reports
a service this job did not target, or that has no certificate data raises `ParserInputError`: a
corrupt or swapped output file is a job error the runner quarantines, never a quietly partial
result.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = ["ParserInputError", "RESULT_FILE", "parse"]

RESULT_FILE = "result.jsonl"
#: `local_ref` of the raw file M06 stores and hands to the parser (collector evidence list).
RAW_REF = "raw"
TRANSPORT = "tcp"
CERTIFICATE_CONFIDENCE = 1.0
SERVER_CONFIDENCE = 0.9
#: tlsx prints a lowercase TLS version name (`tls12`, `tls13`); the session predicate keeps it.
TLS_VERSION = re.compile(r"^(ssl30|tls10|tls11|tls12|tls13)$")
#: Cipher suites are IANA names (`TLS_AES_128_GCM_SHA256`, `ECDHE-RSA-AES256-GCM-SHA384`).
CIPHER = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ParserInputError(ValueError):
    """The output does not have the shape this pinned tool version writes."""


def parse(output_dir: Path, task: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    """Map tlsx's JSONL to observations for the services it read a certificate from."""
    targets = sorted({_service_key(value) for value in _input_targets(task)})
    targets_set = set(targets)
    observations: list[dict[str, Any]] = []
    claimed: set[str] = set()
    for line_number, record in _records(Path(output_dir)):
        key = _record_key(record, line_number)
        if key not in targets_set:
            raise ParserInputError(
                f"{RESULT_FILE}:{line_number} reports {key!r}, which this job did not target"
            )
        if key in claimed:
            # One handshake per endpoint: a second record for the same service means the tool ran
            # with a different argv (several ports per line) or the file was concatenated.
            raise ParserInputError(
                f"{RESULT_FILE}:{line_number} reports {key!r} a second time; the pinned argv "
                "probes each target once"
            )
        claimed.add(key)
        observations.append(
            _observation(
                key, "tls.certificate", _certificate(record, line_number), CERTIFICATE_CONFIDENCE
            )
        )
        observations.append(
            _observation(key, "tls.server", _session(record, line_number), SERVER_CONFIDENCE)
        )
    return {
        "assets": [],
        "observations": observations,
        "relationships": [],
        "findings": [],
        "coverage_subjects": targets,
    }


def _observation(subject: str, predicate: str, value: Any, confidence: float) -> dict[str, Any]:
    return {
        "subject": subject,
        "predicate": predicate,
        "value": value,
        "confidence": confidence,
        "evidence_refs": [{"local_ref": RAW_REF}],
    }


def _records(directory: Path) -> Iterator[tuple[int, dict[str, Any]]]:
    """`(line number, object)` for every non-empty line of the tool's output file."""
    path = directory / RESULT_FILE
    if not path.is_file():
        raise ParserInputError(f"{RESULT_FILE} is missing: the tool wrote no result file")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        raise ParserInputError(f"{RESULT_FILE} is not UTF-8 text: {error}") from error
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            raise ParserInputError(
                f"{RESULT_FILE}:{line_number} is not JSON ({error.msg})"
            ) from error
        if not isinstance(record, dict):
            raise ParserInputError(f"{RESULT_FILE}:{line_number} is not a JSON object")
        yield line_number, record


def _record_key(record: dict[str, Any], line_number: int) -> str:
    raw_ip = record.get("ip")
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        raise ParserInputError(f"{RESULT_FILE}:{line_number} has no ip")
    port = _port(record.get("port"), line_number)
    return f"service:{_canonical_address(raw_ip, line_number)}:{port}/{TRANSPORT}"


def _port(value: Any, line_number: int) -> int:
    """tlsx writes the port as a JSON string (`"443"`); an integer of the same value is accepted."""
    if isinstance(value, str) and value.strip().isdigit():
        port = int(value.strip())
    elif isinstance(value, int) and not isinstance(value, bool):
        port = value
    else:
        raise ParserInputError(f"{RESULT_FILE}:{line_number} has an invalid port {value!r}")
    if not 1 <= port <= 65535:
        raise ParserInputError(f"{RESULT_FILE}:{line_number} has an invalid port {value!r}")
    return port


def _certificate(record: dict[str, Any], line_number: int) -> dict[str, Any]:
    value: dict[str, Any] = {}
    subject_cn = _text(record.get("subject_cn"))
    if subject_cn is not None:
        value["subject_cn"] = subject_cn
    value["sans"] = _sans(record.get("subject_an"))
    issuer = _text(record.get("issuer_cn")) or _text(record.get("issuer_dn"))
    if issuer is not None:
        value["issuer"] = issuer
    value["not_before"] = _timestamp(record.get("not_before"), line_number, "not_before")
    value["not_after"] = _timestamp(record.get("not_after"), line_number, "not_after")
    value["sha256"] = _fingerprint(record.get("fingerprint_hash"), line_number)
    return value


def _session(record: dict[str, Any], line_number: int) -> dict[str, Any]:
    version = _text(record.get("tls_version"))
    if version is None or TLS_VERSION.fullmatch(version.lower()) is None:
        raise ParserInputError(
            f"{RESULT_FILE}:{line_number} has no recognised TLS version "
            f"{record.get('tls_version')!r}"
        )
    cipher = _text(record.get("cipher"))
    if cipher is None or CIPHER.fullmatch(cipher) is None:
        raise ParserInputError(
            f"{RESULT_FILE}:{line_number} has no recognised cipher {record.get('cipher')!r}"
        )
    return {"tls_version": version.lower(), "cipher": cipher}


def _sans(raw: Any) -> list[str]:
    """Subject alternative names in comparison form: lowercase, no trailing dot, unique, sorted."""
    if not isinstance(raw, list):
        return []
    names: set[str] = set()
    for entry in raw:
        text = _text(entry)
        if text is not None:
            names.add(text.lower().rstrip("."))
    return sorted(names)


def _timestamp(raw: Any, line_number: int, field: str) -> str:
    text = _text(raw)
    if text is None:
        raise ParserInputError(f"{RESULT_FILE}:{line_number} has no certificate {field}")
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as error:
        raise ParserInputError(
            f"{RESULT_FILE}:{line_number} {field} {text!r} is not an RFC 3339 timestamp"
        ) from error
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fingerprint(raw: Any, line_number: int) -> str:
    digest = _text(raw.get("sha256")) if isinstance(raw, dict) else None
    if digest is None or SHA256.fullmatch(digest.lower()) is None:
        raise ParserInputError(f"{RESULT_FILE}:{line_number} has no certificate sha256 fingerprint")
    return digest.lower()


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def _canonical_address(value: str, line_number: int | None) -> str:
    where = "input target" if line_number is None else f"{RESULT_FILE}:{line_number}"
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as error:
        raise ParserInputError(f"{where}: {value!r} is not an IP address") from error
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return f"[{address}]" if isinstance(address, ipaddress.IPv6Address) else str(address)


def _input_targets(task: dict[str, Any]) -> list[str]:
    targets = (task.get("input") or {}).get("targets")
    if not isinstance(targets, list) or not targets:
        raise ParserInputError("the approved task carries no input.targets")
    return [str(value) for value in targets]


def _service_key(value: str) -> str:
    """`service:<ip>:<port>/<transport>` in canonical form, or a loud error."""
    text = value.strip().lower()
    if not text.startswith("service:"):
        raise ParserInputError(f"input target {value!r} is not a service canonical key")
    body = text[len("service:") :]
    host, _, tail = body.rpartition(":")
    port, _, transport = tail.partition("/")
    if not host or not port.isdigit() or transport not in {"tcp", "udp"}:
        raise ParserInputError(f"input target {value!r} is not service:<ip>:<port>/<transport>")
    canonical = _canonical_address(host.strip("[]"), None)
    return f"service:{canonical}:{int(port)}/{transport}"
