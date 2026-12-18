"""Target URL safety policy: scheme, syntax, userinfo, obfuscated IP, and DNS/IP validation."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

from app.config import (
    ALLOWED_SCHEMES,
    FIXTURE_ALLOWED_HOSTS,
    FIXTURE_ALLOWED_PORT,
    is_dev_allow_localhost,
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True)
class UrlPolicyResult:
    """Outcome of validating a target URL."""

    allowed: bool
    code: str | None = None
    message: str | None = None
    resolved_ips: tuple[str, ...] = ()


def _is_ip_globally_routable(ip: IPAddress) -> bool:
    """Return True only if ip (and any IPv4-mapped address) is globally routable and non-multicast."""
    if not ip.is_global or ip.is_multicast:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        mapped = ip.ipv4_mapped
        if not mapped.is_global or mapped.is_multicast:
            return False
    return True


def _parse_ip_literal(host: str) -> IPAddress | None:
    """Parse canonical IPv4 or IPv6 literal, returning None if host is not a canonical IP literal."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_obfuscated_ipv4(host: str) -> bool:
    """Return True if host is accepted by inet_aton (e.g. 127.1, hex, octal, decimal) but not canonical IPv4."""
    try:
        socket.inet_aton(host)
    except OSError:
        return False
    try:
        ipaddress.IPv4Address(host)
        return False
    except ValueError:
        return True


def _extract_ip_from_addrinfo(sockaddr: tuple) -> IPAddress:
    """Parse IP address from a socket.getaddrinfo sockaddr tuple."""
    raw_ip = sockaddr[0]
    if "%" in raw_ip:
        raw_ip = raw_ip.split("%", 1)[0]
    return ipaddress.ip_address(raw_ip)


async def validate_target_url(
    url: str,
    *,
    allow_localhost: bool | None = None,
    allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
    allowed_port: int | None = None,
) -> UrlPolicyResult:
    """Validate that a target URL is well-formed, uses http/https, and resolves only to allowed IPs."""
    if not isinstance(url, str) or not url:
        return UrlPolicyResult(False, "INVALID_URL", "URL must be a non-empty string.")

    if url != url.strip() or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
        return UrlPolicyResult(False, "INVALID_URL", "URL must not contain whitespace or control characters.")

    try:
        parsed = urlparse(url)
    except ValueError as exc:
        return UrlPolicyResult(False, "INVALID_URL", f"Malformed URL: {exc}")

    if not parsed.scheme:
        return UrlPolicyResult(False, "INVALID_URL", "URL must include an http or https scheme.")

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return UrlPolicyResult(
            False,
            "BLOCKED_TARGET",
            f"URL scheme '{scheme}' is not allowed; only http and https are permitted.",
        )

    if not parsed.hostname:
        return UrlPolicyResult(False, "INVALID_URL", "URL must include a valid hostname.")

    if parsed.username is not None or parsed.password is not None:
        return UrlPolicyResult(
            False,
            "BLOCKED_TARGET",
            "URLs containing username or password credentials are not allowed.",
        )

    try:
        explicit_port = parsed.port
    except ValueError:
        return UrlPolicyResult(False, "INVALID_URL", "URL contains an invalid port.")

    if explicit_port is not None and not (1 <= explicit_port <= 65535):
        return UrlPolicyResult(False, "INVALID_URL", "URL port must be between 1 and 65535.")

    # Catch trailing empty colon in netloc such as http://example.com:
    netloc_host_part = parsed.netloc.rsplit("@", 1)[-1]
    if netloc_host_part.endswith(":") and not netloc_host_part.endswith("]"):
        return UrlPolicyResult(False, "INVALID_URL", "URL contains an empty port.")

    effective_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)

    hostname = parsed.hostname.lower().rstrip(".")
    if not hostname:
        return UrlPolicyResult(False, "INVALID_URL", "URL must include a valid hostname.")

    if "%" in hostname:
        return UrlPolicyResult(False, "BLOCKED_TARGET", "IPv6 zone identifiers are not allowed.")

    if _is_obfuscated_ipv4(hostname):
        return UrlPolicyResult(
            False,
            "BLOCKED_TARGET",
            "Non-canonical or obfuscated IPv4 hostnames are not allowed.",
        )

    dev_localhost = is_dev_allow_localhost() if allow_localhost is None else allow_localhost
    resolved_allowed_port = FIXTURE_ALLOWED_PORT if allowed_port is None else allowed_port
    allowed_host_set = {h.lower() for h in allowed_hosts}
    is_fixture_target = (
        dev_localhost and hostname in allowed_host_set and effective_port == resolved_allowed_port
    )

    literal_ip = _parse_ip_literal(hostname)
    if literal_ip is not None:
        if is_fixture_target:
            if literal_ip.is_loopback and literal_ip.ipv4_mapped is None if isinstance(literal_ip, ipaddress.IPv6Address) else literal_ip.is_loopback:
                return UrlPolicyResult(True, resolved_ips=(str(literal_ip),))
        if not _is_ip_globally_routable(literal_ip):
            return UrlPolicyResult(
                False,
                "BLOCKED_TARGET",
                f"Target IP '{literal_ip}' is not globally routable.",
            )
        return UrlPolicyResult(True, resolved_ips=(str(literal_ip),))

    try:
        infos = await asyncio.to_thread(
            socket.getaddrinfo,
            hostname,
            effective_port,
            proto=socket.IPPROTO_TCP,
        )
    except OSError:
        return UrlPolicyResult(
            False,
            "BLOCKED_TARGET",
            f"Could not resolve target hostname '{hostname}'.",
        )

    if not infos:
        return UrlPolicyResult(
            False,
            "BLOCKED_TARGET",
            f"No IP addresses resolved for hostname '{hostname}'.",
        )

    resolved: list[str] = []
    for info in infos:
        try:
            ip = _extract_ip_from_addrinfo(info[4])
        except ValueError:
            return UrlPolicyResult(False, "BLOCKED_TARGET", "Hostname resolved to an invalid IP address.")

        if is_fixture_target:
            is_plain_loopback = ip.is_loopback and not (
                isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
            )
            if not is_plain_loopback:
                return UrlPolicyResult(
                    False,
                    "BLOCKED_TARGET",
                    f"Fixture hostname '{hostname}' resolved to non-loopback IP '{ip}'.",
                )
        elif not _is_ip_globally_routable(ip):
            return UrlPolicyResult(
                False,
                "BLOCKED_TARGET",
                f"Hostname '{hostname}' resolved to non-global or multicast IP '{ip}'.",
            )
        if str(ip) not in resolved:
            resolved.append(str(ip))

    return UrlPolicyResult(True, resolved_ips=tuple(resolved))


async def is_safe_url(
    url: str,
    *,
    allow_localhost: bool | None = None,
    allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
    allowed_port: int | None = None,
) -> bool:
    """Boolean convenience wrapper around validate_target_url."""
    result = await validate_target_url(
        url,
        allow_localhost=allow_localhost,
        allowed_hosts=allowed_hosts,
        allowed_port=allowed_port,
    )
    return result.allowed
