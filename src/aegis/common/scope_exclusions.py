"""Match a campaign's versioned exclusions without DNS or network I/O."""

from __future__ import annotations

import posixpath
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Network, ip_address, ip_network
from typing import Any
from urllib.parse import unquote, urlsplit

TARGET_EXCLUDED = "TARGET_EXCLUDED"
Network = IPv4Network | IPv6Network
_MAPPED = IPv6Network("::ffff:0:0/96")


def _network(value: str) -> Network:
    network = ip_network(value, strict=False)
    if isinstance(network, IPv6Network) and network.subnet_of(_MAPPED):
        return IPv4Network((int(network.network_address) & 0xFFFFFFFF, network.prefixlen - 96))
    return network


def _overlaps(target: Network, excluded: Network) -> bool:
    if target.version == excluded.version:
        return target.overlaps(excluded)
    # A wide IPv6 range can include mapped IPv4 endpoints too.
    v4, v6 = (target, excluded) if isinstance(target, IPv4Network) else (excluded, target)
    mapped = IPv6Network(
        (int(_MAPPED.network_address) + int(v4.network_address), 96 + v4.prefixlen)
    )
    return mapped.overlaps(v6)


def _host(value: str) -> str:
    try:
        address = ip_address(value)
    except ValueError:
        return value.encode("idna").decode("ascii").lower().rstrip(".")
    if isinstance(address, IPv4Address):
        return str(address)
    return str(address.ipv4_mapped or address)


def _path_forms(path: str) -> set[str]:
    """Compare the received path and a decoded, dot-segment-normalized spelling."""
    decoded = unquote(path).replace("\\", "/")
    normalized = posixpath.normpath("/" + decoded.lstrip("/"))
    if decoded.endswith("/") and normalized != "/":
        normalized += "/"
    return {path, decoded, normalized}


@dataclass(frozen=True, slots=True)
class ScopeExclusions:
    domains: frozenset[str] = frozenset()
    suffixes: frozenset[str] = frozenset()
    networks: tuple[Network, ...] = ()
    paths: tuple[tuple[str | None, frozenset[str]], ...] = ()

    @classmethod
    def from_policy(cls, policy: Mapping[str, Any]) -> ScopeExclusions:
        rules = policy.get("scope_exclusions") or {}
        domains: set[str] = set()
        suffixes: set[str] = set()
        networks: list[Network] = []
        for entry in rules.get("hosts", ()):
            if entry.startswith("*."):
                suffixes.add("." + _host(entry[2:]))
                continue
            try:
                networks.append(_network(entry))
            except ValueError:
                domains.add(_host(entry))
        paths = tuple(
            (_host(row["host"]) if "host" in row else None, frozenset(_path_forms(row["prefix"])))
            for row in rules.get("url_paths", ())
        )
        return cls(frozenset(domains), frozenset(suffixes), tuple(networks), paths)

    def excludes_host(self, value: str) -> bool:
        if self.networks:
            try:
                target = _network(value)
            except ValueError:
                pass
            else:
                return any(_overlaps(target, network) for network in self.networks)
        if not (self.domains or self.suffixes):
            return False
        host = _host(value)
        return host in self.domains or any(host.endswith(suffix) for suffix in self.suffixes)

    def excludes(self, value: str, *, kind: str | None = None) -> bool:
        if not (self.domains or self.suffixes or self.networks or self.paths):
            return False
        namespace, _, body = value.partition(":")
        url = body if namespace in {"url", "app"} else value
        if url.lower().startswith(("http://", "https://")):
            try:
                parts = urlsplit(url)
                if parts.hostname is None:
                    return True
                host = _host(parts.hostname)
            except ValueError, UnicodeError:
                return True
            if self.excludes_host(host):
                return True
            paths = _path_forms(parts.path or "/")
            return any(
                path.startswith(prefix)
                for rule_host, prefixes in self.paths
                if rule_host is None or host == rule_host
                for path in paths
                for prefix in prefixes
            )
        if namespace == "service":
            host_port = body.rsplit("/", 1)[0]
            return self.excludes_host(host_port.rpartition(":")[0].strip("[]"))
        if namespace in {"dns", "ip"}:
            return self.excludes_host(body)
        if kind in {"domain", "ip", "cidr"} or (kind is None and namespace == value):
            return self.excludes_host(value)
        if kind is None and ":" in value:
            # Planner callers can also hand us a bare IPv6 seed.
            return self.excludes_host(value) if self.networks else False
        return False
