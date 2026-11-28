"""The reviewed E1 configuration verifier (G2-B): one probe per endpoint, no free-form input.

This module runs **inside** the `config-verify` image (stdlib only, no network beyond the signed
targets, no redirects, no proxy). It is the reviewed code path that replaces a Nuclei template for
configuration checks, because Nuclei's SSL templates cannot emit certificate or TLS values (design
§3.2.1) and an unauditable matcher name is not evidence.

Input, all of it deployment data or signed run data:

    --check <check id>        one of the E1 ids of the reviewed registry (M06 renders it from an
                              enum, never from operator text)
    --targets /in/targets.txt one `ip:port` per line, in the signed order: the finding's target
                              first, then its patched twin, then the benign control (lab); the
                              internet run has one line
    --out /out/result.json    the raw observation document (the adapter parser turns it into
                              `verification-result.v2` and M21 decides)

Probes (GET only, one connection each, bounded body):

    config.tls.certificate      1 handshake, reads the leaf (subject/issuer/notBefore/notAfter)
    config.tls.protocol         4 handshakes, one per TLS version, records which were accepted
    config.http.version-header  1 GET to `/`, reads Server / X-Powered-By
    config.http.directory-listing  1 GET to `/`, reads the index page's file names

The document records only what was seen: no expected value, no canary, no match flag. M21 holds the
expected value (the finding's product/version, the canary name hash) and decides.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import re
import socket
import ssl
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MAX_BODY = 64 * 1024
DEFAULT_TIMEOUT = 5.0
TLS_VERSIONS = (
    ("TLSv1", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)
ROLES = {1: ("positive",), 3: ("positive", "patched_twin", "benign")}
CHECKS = (
    "config.tls.certificate",
    "config.tls.protocol",
    "config.http.version-header",
    "config.http.directory-listing",
)


class ProbeError(RuntimeError):
    """The target could not be probed; the target is `answered: false`, not a negative."""


def _decode_cert(der: bytes) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as handle:
        handle.write(ssl.DER_cert_to_PEM_cert(der))
        path = handle.name
    try:
        # The stdlib exposes no public certificate decoder; `_test_decode_cert` is what it uses
        # for `getpeercert()` and is stable across the supported Pythons.
        decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
        if decode is None:
            raise ProbeError("this Python has no certificate decoder")
        decoded: dict[str, Any] = decode(path)
        return decoded
    finally:
        Path(path).unlink(missing_ok=True)


def _rdn(value: Any) -> str:
    """A certificate name as an RFC 4514 string (`CN=...,O=...`), the form the contract names."""
    if not value:
        return ""
    parts: list[str] = []
    for rdn in value:
        for key, item in rdn:
            parts.append(f"{key}={item}")
    return ",".join(parts)


def _not_after_epoch(text: str | None) -> float | None:
    if not text:
        return None
    try:
        return time.mktime(time.strptime(text, "%b %d %H:%M:%S %Y %Z"))
    except ValueError:
        return None


def tls_certificate(host: str, port: int, timeout: float) -> tuple[dict[str, Any], list[str]]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True) or b""
                info = _decode_cert(der) if der else {}
                subject = _rdn(info.get("subject"))
                issuer = _rdn(info.get("issuer"))
                not_after = info.get("notAfter")
                epoch = _not_after_epoch(not_after)
                observed = {
                    "negotiated_version": tls.version(),
                    "negotiated_cipher": (tls.cipher() or (None,))[0],
                    "subject": subject,
                    "issuer": issuer,
                    "not_before": info.get("notBefore"),
                    "not_after": not_after,
                    "not_after_epoch": epoch,
                    "expired": bool(epoch is not None and epoch < time.time()),
                    "self_signed": bool(subject) and subject == issuer,
                    "certificate_sha256": hashlib.sha256(der).hexdigest() if der else None,
                }
                return observed, ["certificate"]
    except (OSError, ssl.SSLError, ValueError) as error:
        raise ProbeError(f"tls handshake failed: {type(error).__name__}") from error


def tls_protocols(host: str, port: int, timeout: float) -> tuple[dict[str, Any], list[str]]:
    accepted: list[str] = []
    attempts: dict[str, str] = {}
    probes: list[str] = []
    for name, version in TLS_VERSIONS:
        probes.append(f"tls:{name}")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_ciphers("ALL:@SECLEVEL=0")
        context.minimum_version = version
        context.maximum_version = version
        try:
            with socket.create_connection((host, port), timeout) as raw:
                with context.wrap_socket(raw, server_hostname=host):
                    accepted.append(version.name.replace("TLSv1_1", "TLSv1.1"))
            attempts[name] = "accepted"
        except (OSError, ssl.SSLError, ValueError) as error:
            attempts[name] = f"refused: {type(error).__name__}"
    if not accepted:
        raise ProbeError("no TLS version was accepted")
    return {"accepted_versions": accepted, "attempts": attempts}, probes


def _http_get(host: str, port: int, path: str, timeout: float) -> dict[str, Any]:
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.request("GET", path, headers={"User-Agent": "aegis-config-verify/1"})
        response = connection.getresponse()
        body = response.read(MAX_BODY)
        return {
            "status": response.status,
            "headers": {key.lower(): value for key, value in response.getheaders()},
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "body": body.decode("utf-8", "replace"),
        }
    except (OSError, http.client.HTTPException) as error:
        raise ProbeError(f"http request failed: {type(error).__name__}") from error
    finally:
        connection.close()


def version_of(server: str | None) -> dict[str, Any]:
    if not server or not server.split():
        return {"product": None, "version": None}
    product, _, version = server.split()[0].partition("/")
    return {"product": product or None, "version": version or None}


def listing_files(body: str) -> list[str]:
    return re.findall(r'href="([^"?][^"]*)"', body)


def _probe(
    check: str, host: str, port: int, timeout: float
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if check == "config.tls.certificate":
        observed, labels = tls_certificate(host, port, timeout)
        return observed, [{"path": label, "tokens": []} for label in labels]
    if check == "config.tls.protocol":
        observed, labels = tls_protocols(host, port, timeout)
        return observed, [{"path": label, "tokens": []} for label in labels]
    if check == "config.http.version-header":
        response = _http_get(host, port, "/", timeout)
        observed = {
            "status": response["status"],
            "server": response["headers"].get("server"),
            "x_powered_by": response["headers"].get("x-powered-by"),
            **version_of(response["headers"].get("server")),
        }
        return observed, [
            {
                "path": "/",
                "status": response["status"],
                "body_sha256": response["body_sha256"],
                "tokens": [],
            }
        ]
    if check == "config.http.directory-listing":
        response = _http_get(host, port, "/", timeout)
        listing = "Index of /" in response["body"]
        files = listing_files(response["body"]) if listing else []
        observed = {
            "status": response["status"],
            "listing": listing,
            "files": [name for name in files if not name.startswith(("/", "..", "../"))][:500],
        }
        return observed, [
            {
                "path": "/",
                "status": response["status"],
                "body_sha256": response["body_sha256"],
                "tokens": [],
            }
        ]
    raise ProbeError(f"unknown check {check!r}")


def _targets(path: Path) -> list[tuple[str, int]]:
    values: list[tuple[str, int]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        host, _, port = line.rpartition(":")
        if not host or not port.isdigit():
            raise ProbeError(f"target {line!r} is not ip:port")
        values.append((host, int(port)))
    return values


def run(check: str, targets: Path, timeout: float) -> dict[str, Any]:
    values = _targets(targets)
    roles = ROLES.get(len(values))
    if roles is None:
        raise ProbeError(f"{len(values)} targets: a verification run has 1 or 3")
    document: dict[str, Any] = {
        "schema_version": "1.0",
        "check_id": check,
        "targets": [],
        "requests_sent": 0,
        "errors": [],
    }
    for role, (host, port) in zip(roles, values, strict=True):
        target: dict[str, Any] = {
            "role": role,
            "address": host,
            "port": port,
            "answered": False,
            "requests": [],
            "observed": {},
        }
        try:
            observed, requests = _probe(check, host, port, timeout)
            target["answered"] = True
            target["observed"] = observed
            target["requests"] = requests
            document["requests_sent"] += len(requests)
        except ProbeError as error:
            document["errors"].append({"code": "TOOL_UNAVAILABLE", "message": f"{role}: {error}"})
        document["targets"].append(target)
    return document


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="aegis E1 configuration verifier")
    parser.add_argument("--check", required=True, choices=CHECKS)
    parser.add_argument("--targets", default="/in/targets.txt")
    parser.add_argument("--out", default="/out/result.json")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    arguments = parser.parse_args(argv)
    try:
        document = run(arguments.check, Path(arguments.targets), arguments.timeout)
    except (OSError, ProbeError) as error:
        print(f"config-verify: {error}", file=sys.stderr)
        return 2
    out = Path(arguments.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
