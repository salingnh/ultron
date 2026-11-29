"""G1.6b parser rules: the mapping and CPE/technology decisions the fixtures cannot cover.

The lab fixture proves the happy path with real bytes. These tests pin the rules that only appear
on other inputs - both parsers are pure functions over the tool's JSONL, so a synthetic file is an
honest unit of the decision they make.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from adapters.m08.fingerprintx import parser as fingerprintx
from adapters.m08.httpx import parser as httpx

FINGERPRINT_TASK = {
    "input": {"targets": ["service:10.1.2.3:8080/tcp"], "ports": [8080], "timeout_ms": 2000}
}


def _write(directory: Path, records: list[dict[str, Any]]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "result.jsonl").write_text(
        "\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8"
    )
    return directory


def _record(**overrides: object) -> dict[str, Any]:
    record = {
        "ip": "10.1.2.3",
        "port": 8080,
        "protocol": "http",
        "transport": "tcp",
        "version": "nginx/1.29.8",
        "metadata": {"cpes": ["cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"]},
    }
    record.update(overrides)
    return record


def _observations(parsed: dict[str, Any], predicate: str) -> list[dict[str, Any]]:
    return [item for item in parsed["observations"] if item["predicate"] == predicate]


def test_fingerprintx_enriches_a_wildcard_cpe_with_the_version_it_read(tmp_path: Path) -> None:
    parsed = fingerprintx.parse(_write(tmp_path, [_record()]), FINGERPRINT_TASK, [])
    product = _observations(parsed, "service.product")[0]["value"]
    # The tool's own vendor/product wins; the version comes from the banner. A `*` CPE would feed
    # CVE matching a product it cannot pin, so it is never emitted as-is.
    assert product == {
        "product": "nginx",
        "version": "1.29.8",
        "cpe": "cpe:2.3:a:f5:nginx:1.29.8:*:*:*:*:*:*:*",
    }
    assert _observations(parsed, "service.banner")[0]["value"] == "nginx/1.29.8"
    assert _observations(parsed, "service.protocol")[0]["value"] == "http"


def test_fingerprintx_keeps_a_concrete_cpe_and_omits_a_versionless_one(tmp_path: Path) -> None:
    concrete = _record(
        protocol="ssh",
        version="SSH-2.0-OpenSSH_9.9p1",
        metadata={
            "banner": "SSH-2.0-OpenSSH_9.9p1",
            "cpes": ["cpe:2.3:a:openbsd:openssh:9.9p1:*:*:*:*:*:*:*"],
        },
    )
    parsed = fingerprintx.parse(_write(tmp_path / "a", [concrete]), FINGERPRINT_TASK, [])
    assert _observations(parsed, "service.product")[0]["value"] == {
        "product": "openssh",
        "version": "9.9p1",
        "cpe": "cpe:2.3:a:openbsd:openssh:9.9p1:*:*:*:*:*:*:*",
    }

    bare = _record(protocol="ssh", version=None, metadata={})
    parsed = fingerprintx.parse(_write(tmp_path / "b", [bare]), FINGERPRINT_TASK, [])
    assert _observations(parsed, "service.product") == []  # no product claim without evidence
    assert _observations(parsed, "service.banner") == []


def test_fingerprintx_refuses_a_record_for_a_service_the_job_did_not_target(tmp_path: Path) -> None:
    other = _record(ip="10.9.9.9")
    with pytest.raises(fingerprintx.ParserInputError, match="did not target"):
        fingerprintx.parse(_write(tmp_path, [other]), FINGERPRINT_TASK, [])


def test_fingerprintx_refuses_a_udp_record(tmp_path: Path) -> None:
    with pytest.raises(fingerprintx.ParserInputError, match="only scans TCP"):
        fingerprintx.parse(_write(tmp_path, [_record(transport="udp")]), FINGERPRINT_TASK, [])


HTTPX_TASK = {
    "input": {
        "targets": ["service:10.1.2.3:8080/tcp", "service:10.1.2.3:443/tcp"],
        "ports": [8080, 443],
        "concurrency": 4,
        "timeout_seconds": 10,
    }
}


def test_httpx_names_the_default_port_and_normalises_technology(tmp_path: Path) -> None:
    record = {
        "input": "10.1.2.3:443",
        "url": "https://10.1.2.3:443",
        "status_code": 200,
        "tech": ["Nginx:1.29.8", "jQuery", "nginx:1.29.8"],
        "header": {"Server": ["nginx/1.29.8"], "X-Long": ["x" * 600]},
        "tls": {
            "subject_cn": "10.1.2.3",
            "not_before": "2026-11-25T00:00:00+07:00",
            "not_after": "2026-12-25T00:00:00Z",
            "fingerprint_hash": {"sha256": "A" * 64},
        },
    }
    parsed = httpx.parse(_write(tmp_path, [record]), HTTPX_TASK, [])
    assert parsed["assets"][0]["canonical_key"] == "app:https://10.1.2.3:443"
    technology = _observations(parsed, "http.technology")[0]["value"]
    assert technology == ["nginx:1.29.8", "jquery"]
    headers = _observations(parsed, "http.headers")[0]["value"]
    assert headers["server"] == "nginx/1.29.8"
    assert len(headers["x-long"]) == 512  # the full value stays in the raw evidence file
    certificate = _observations(parsed, "tls.certificate")[0]["value"]
    assert certificate["not_before"] == "2026-11-24T17:00:00Z"  # normalised to UTC Z
    assert certificate["sha256"] == "a" * 64
    assert parsed["relationships"][0]["type"] == "SERVES"


def test_httpx_reads_a_product_the_response_prints(tmp_path: Path) -> None:
    """Tomcat's title and Jenkins' header are the origin's own claims, with versions."""
    tomcat = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080",
        "status_code": 200,
        "title": "Apache Tomcat/8.5.19",
        "header": {},
    }
    parsed = httpx.parse(_write(tmp_path / "tomcat", [tomcat]), HTTPX_TASK, [])
    product = _observations(parsed, "service.product")[0]["value"]
    assert product == {
        "product": "tomcat",
        "version": "8.5.19",
        "cpe": "cpe:2.3:a:apache:tomcat:8.5.19:*:*:*:*:*:*:*",
        "observed_on": "base",
    }

    jenkins = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080",
        "status_code": 403,
        "header": {"X-Jenkins": "2.138", "Server": "Jetty(9.4.z-SNAPSHOT)"},
    }
    parsed = httpx.parse(_write(tmp_path / "jenkins", [jenkins]), HTTPX_TASK, [])
    product = _observations(parsed, "service.product")[0]["value"]
    assert product == {
        "product": "jenkins",
        "version": "2.138",
        "cpe": "cpe:2.3:a:jenkins:jenkins:2.138:*:*:*:*:*:*:*",
        "observed_on": "base",
    }


def test_httpx_does_not_guess_a_product_from_an_unrelated_page(tmp_path: Path) -> None:
    plain = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080",
        "status_code": 200,
        "title": "Hello, my name is , I am  years old.",
        "header": {},
    }
    parsed = httpx.parse(_write(tmp_path, [plain]), HTTPX_TASK, [])
    assert _observations(parsed, "service.product") == []


def test_httpx_reads_the_version_tomcat_prints_in_its_error_page(tmp_path: Path) -> None:
    """The 404 body carries `Apache Tomcat/9.0.30`; the tool's own CPE names the product."""
    record = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080",
        "status_code": 404,
        "title": "HTTP Status 404 – Not Found",
        "header": {},
        "body": "<html><body><h3>Apache Tomcat/9.0.30</h3></body></html>",
        "cpe": [
            {
                "product": "tomcat",
                "vendor": "apache",
                "cpe": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
            }
        ],
    }
    parsed = httpx.parse(_write(tmp_path, [record]), HTTPX_TASK, [])
    product = _observations(parsed, "service.product")[0]["value"]
    assert product == {
        "product": "tomcat",
        "version": "9.0.30",
        "cpe": "cpe:2.3:a:apache:tomcat:9.0.30:*:*:*:*:*:*:*",
        "observed_on": "base",
    }
    # item 96/G1: the technology list carries the product the filled CPE named, because
    # `-tech-detect` itself has no Tomcat entry (it reported only the versionless CPE).
    technology = _observations(parsed, "http.technology")[0]["value"]
    assert technology == ["tomcat:9.0.30"]


def test_httpx_adds_only_the_cpe_product_the_response_filled(tmp_path: Path) -> None:
    """The Tomcat 8.5 page lists geode/tomcat/tomcat_jk CPEs; only the filled one is technology.

    The tool's `cpe` array is not a technology list: a blanket merge would invent `geode` and
    `tomcat_jk_connector` for a stock Tomcat page. Only the versionless CPE whose version the
    response printed (the title here) is added, with that version.
    """
    record = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080",
        "status_code": 200,
        "title": "Apache Tomcat/8.5.19",
        "header": {},
        "cpe": [
            {
                "product": "geode",
                "vendor": "apache",
                "cpe": "cpe:2.3:a:apache:geode:*:*:*:*:*:*:*:*",
            },
            {
                "product": "tomcat",
                "vendor": "apache",
                "cpe": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
            },
            {
                "product": "tomcat_jk_connector",
                "vendor": "apache",
                "cpe": "cpe:2.3:a:apache:tomcat_jk_connector:*:*:*:*:*:*:*:*",
            },
        ],
    }
    parsed = httpx.parse(_write(tmp_path, [record]), HTTPX_TASK, [])

    technology = _observations(parsed, "http.technology")[0]["value"]
    assert technology == ["tomcat:8.5.19"]
    assert _observations(parsed, "service.product")[0]["value"]["product"] == "tomcat"


def test_httpx_product_with_origin_tolerates_an_unmapped_technology(tmp_path: Path) -> None:
    """item 96/G1 review: an unmapped versioned technology beside a mapped one must not crash.

    `_product_with_origin` used to index the technology->CPE table for every `tech` entry, so a
    common real stack (a CSS/JS library the table does not map, next to a mapped server) raised
    KeyError. The mapped technology still gives the product, and because that is not a filled CPE
    the technology list stays exactly what the tool reported - no injected `<product>:<version>`.
    """
    # the reviewer's exact repro, on the named function: no KeyError, origin is not cpe_filled
    product, origin = httpx._product_with_origin({"tech": ["Bootstrap:4.1", "Nginx:1.18.0"]})
    assert origin != "cpe_filled"
    assert product == {
        "product": "nginx",
        "version": "1.18.0",
        "cpe": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
    }

    # through the full parser (no CPE in the record): no crash, no filled entry injected
    record = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080",
        "status_code": 200,
        "header": {},
        "tech": ["Bootstrap:4.1", "Nginx:1.18.0"],
    }
    parsed = httpx.parse(_write(tmp_path, [record]), HTTPX_TASK, [])
    technology = _observations(parsed, "http.technology")[0]["value"]
    assert technology == ["bootstrap:4.1", "nginx:1.18.0"]  # the tool's list, nothing injected
    assert _observations(parsed, "service.product")[0]["value"]["product"] == "nginx"


def test_httpx_reads_the_product_only_the_missing_path_response_discloses(
    tmp_path: Path,
) -> None:
    """Item 98: Spring answers `/` with a bare page but prints Tomcat on a forced 404.

    The base `/` response names no product; the deliberately missing path returns the Tomcat error
    page. The parser reads the product from the second response, records it on the service with
    `observed_on` set to `missing_path`, and keeps the application's own http.status at the
    base page's 200 (the 404 never overwrites it). Only one application asset is produced.
    """
    base = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080/",
        "path": "/",
        "status_code": 200,
        "tech": ["Java"],
        "header": {},
    }
    missing = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080/aegis-nonexistent-deadbeefcafef00d",
        "path": "/aegis-nonexistent-deadbeefcafef00d",
        "status_code": 404,
        "title": "HTTP Status 404 – Not Found",
        "body": "<html><body><h3>Apache Tomcat/8.5.77</h3></body></html>",
        "cpe": [
            {
                "product": "tomcat",
                "vendor": "apache",
                "cpe": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
            }
        ],
    }
    parsed = httpx.parse(_write(tmp_path, [base, missing]), HTTPX_TASK, [])
    assert [asset["canonical_key"] for asset in parsed["assets"]] == ["app:http://10.1.2.3:8080"]
    assert _observations(parsed, "http.status")[0]["value"] == 200  # base page, not the 404
    assert _observations(parsed, "http.technology")[0]["value"] == ["java"]
    product = _observations(parsed, "service.product")[0]["value"]
    assert product == {
        "product": "tomcat",
        "version": "8.5.77",
        "cpe": "cpe:2.3:a:apache:tomcat:8.5.77:*:*:*:*:*:*:*",
        "observed_on": "missing_path",
    }


def test_httpx_prefers_the_base_page_product_over_the_missing_path(tmp_path: Path) -> None:
    """When `/` already names the product, that response wins over the forced error page."""
    base = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080/",
        "path": "/",
        "status_code": 200,
        "title": "Apache Tomcat/9.0.30",
        "header": {},
    }
    missing = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080/aegis-nonexistent-0011223344556677",
        "path": "/aegis-nonexistent-0011223344556677",
        "status_code": 404,
        "body": "<html><body><h3>Apache Tomcat/9.0.30</h3></body></html>",
        "cpe": [
            {
                "product": "tomcat",
                "vendor": "apache",
                "cpe": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
            }
        ],
    }
    parsed = httpx.parse(_write(tmp_path, [base, missing]), HTTPX_TASK, [])
    product = _observations(parsed, "service.product")[0]["value"]
    assert product["observed_on"] == "base"
    assert product["version"] == "9.0.30"


def test_httpx_leaves_insufficient_signal_when_neither_response_discloses(
    tmp_path: Path,
) -> None:
    """A plain page and a bare 404 with no server marker stay a non-claim (no product)."""
    base = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080/",
        "path": "/",
        "status_code": 200,
        "title": "welcome",
        "header": {},
    }
    missing = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080/aegis-nonexistent-8899aabbccddeeff",
        "path": "/aegis-nonexistent-8899aabbccddeeff",
        "status_code": 404,
        "body": "<html><body>not found</body></html>",
    }
    parsed = httpx.parse(_write(tmp_path, [base, missing]), HTTPX_TASK, [])
    assert _observations(parsed, "service.product") == []
    assert _observations(parsed, "http.status")[0]["value"] == 200


def test_httpx_keeps_a_versionless_cpe_consistent_without_a_printed_version(
    tmp_path: Path,
) -> None:
    """A wildcard CPE with no version anywhere in the response is not a product claim."""
    record = {
        "input": "10.1.2.3:8080",
        "url": "http://10.1.2.3:8080",
        "status_code": 404,
        "title": "HTTP Status 404 – Not Found",
        "header": {},
        "body": "<html><body><h3>Apache Tomcat</h3></body></html>",
        "cpe": [
            {
                "product": "tomcat",
                "vendor": "apache",
                "cpe": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
            }
        ],
    }
    parsed = httpx.parse(_write(tmp_path, [record]), HTTPX_TASK, [])
    assert _observations(parsed, "service.product") == []


def test_httpx_refuses_a_result_that_names_another_input(tmp_path: Path) -> None:
    record = {"input": "10.9.9.9:8080", "url": "http://10.9.9.9:8080", "status_code": 200}
    with pytest.raises(httpx.ParserInputError, match="did not target"):
        httpx.parse(_write(tmp_path, [record]), HTTPX_TASK, [])


def test_fingerprintx_records_the_distro_package_a_banner_names(tmp_path: Path) -> None:
    """A distro revision is part of the package version, and the release when the banner names it.

    `OpenSSH_8.9p1 Ubuntu-3ubuntu0.18` is Ubuntu's backport of 8.9p1: the CPE version stays 8.9p1
    (that is the upstream product NVD knows), while `distro` records what to judge against the
    distro's fix data. An SSH banner does not name the Ubuntu release, so it stays null; Debian's
    `deb12` does name one.
    """
    ubuntu = _record(
        port=22,
        protocol="ssh",
        version="8.9p1",
        metadata={"banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18"},
    )
    task = {"input": {"targets": ["service:10.1.2.3:22/tcp"], "ports": [22], "timeout_ms": 2000}}
    parsed = fingerprintx.parse(_write(tmp_path / "ubuntu", [ubuntu]), task, [])
    product = _observations(parsed, "service.product")[0]["value"]
    assert product["version"] == "8.9p1"
    assert product["distro"] == {
        "id": "ubuntu",
        "release": None,
        "package": "openssh",
        "version": "8.9p1-3ubuntu0.18",
    }

    debian = _record(
        port=22,
        protocol="ssh",
        version="9.2p1",
        metadata={"banner": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"},
    )
    parsed = fingerprintx.parse(_write(tmp_path / "debian", [debian]), task, [])
    product = _observations(parsed, "service.product")[0]["value"]
    assert product["distro"] == {
        "id": "debian",
        "release": "12",
        "package": "openssh",
        "version": "9.2p1-2+deb12u3",
    }
