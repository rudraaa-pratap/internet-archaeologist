"""Domain-blocking helpers shared by the egress proxy and browser route guard (Phase 9f).

Blocked domains are normalized hostnames (registrable domains or observed hostnames).
A host matches when it is equal to a blocked domain or is a subdomain of one, so
blocking ``example.com`` also blocks ``cdn.example.com`` without matching
``notexample.com``.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from urllib.parse import urlsplit


def normalize_blocked_domain(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    host = value.strip().lower().rstrip(".")
    if not host or any(ord(ch) <= 32 or ord(ch) == 127 for ch in host):
        return None
    if "@" in host or "/" in host or "?" in host or "#" in host:
        return None
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host


def normalize_blocked_domains(values: Iterable[object]) -> tuple[str, ...]:
    normalized = {
        host
        for value in values
        if (host := normalize_blocked_domain(value)) is not None
    }
    return tuple(sorted(normalized))


def host_matches_blocked_domains(host: object, blocked_domains: Iterable[str]) -> bool:
    normalized_host = normalize_blocked_domain(host)
    if normalized_host is None:
        return False
    for raw_domain in blocked_domains:
        domain = normalize_blocked_domain(raw_domain)
        if domain is None:
            continue
        if normalized_host == domain or normalized_host.endswith("." + domain):
            return True
    return False


def url_matches_blocked_domains(url: str, blocked_domains: Iterable[str]) -> bool:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return host_matches_blocked_domains(parsed.hostname, blocked_domains)
