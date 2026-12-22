"""Target URL safety policy: scheme, syntax, userinfo, obfuscated IP, and DNS/IP validation."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlparse

from app.config import (
    ALLOWED_SCHEMES,
    FIXTURE_ALLOWED_HOSTS,
    FIXTURE_ALLOWED_PORT,
    is_dev_allow_localhost,
    is_public_targets_enabled,
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
HostResolver = Callable[[str, int], Awaitable[Sequence[tuple]]]


@dataclass(frozen=True)
class UrlPolicyResult:
    """Outcome of validating a target URL."""

    allowed: bool
    code: str | None = None
    message: str | None = None
    resolved_ips: tuple[str, ...] = ()


@dataclass(frozen=True)
class HostPolicyResult:
    """Outcome of validating and resolving a hostname or IP literal."""

    allowed: bool
    code: str | None = None
    reason_code: str | None = None
    message: str | None = None
    resolved_ips: tuple[str, ...] = ()
    offending_ip: str | None = None
    is_fixture_target: bool = False


def _is_ip_globally_routable(ip: IPAddress) -> bool:
    """Return True only if ip (and any IPv4-mapped address) is globally routable and non-multicast."""
    if not ip.is_global or ip.is_multicast:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        mapped = ip.ipv4_mapped
        if not mapped.is_global or mapped.is_multicast:
            return False
    return True


def is_ip_allowed_for_target(
    ip: IPAddress,
    *,
    is_fixture_target: bool,
) -> tuple[bool, str | None, str | None]:
    """Check one IP address against the shared global/fixture IP policy.

    Returns ``(allowed, reason_code, message)``.
    """
    if is_fixture_target:
        is_plain_loopback = ip.is_loopback and not (
            isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
        )
        if not is_plain_loopback:
            return (
                False,
                "NON_LOOPBACK_FIXTURE_IP",
                f"Fixture target resolved to non-loopback IP '{ip}'.",
            )
        return True, None, None

    if not _is_ip_globally_routable(ip):
        return (
            False,
            "NON_GLOBAL_IP",
            f"Target IP '{ip}' is not globally routable or is multicast.",
        )
    return True, None, None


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


async def default_host_resolver(hostname: str, port: int) -> Sequence[tuple]:
    """Resolve hostname using socket.getaddrinfo in a worker thread."""
    return await asyncio.to_thread(
        socket.getaddrinfo,
        hostname,
        port,
        proto=socket.IPPROTO_TCP,
    )


async def resolve_and_validate_host(
    hostname: str,
    port: int,
    *,
    allow_localhost: bool | None = None,
    allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
    allowed_port: int | None = None,
    resolver: HostResolver | None = None,
) -> HostPolicyResult:
    """Validate a hostname/IP literal and perform a single DNS resolution if needed.

    This is the single shared IP-policy entrypoint used by both ``validate_target_url``
    and ``EgressProxy``.
    """
    normalized_host = hostname.lower().rstrip(".")
    if not normalized_host:
        return HostPolicyResult(
            False,
            code="INVALID_URL",
            reason_code="INVALID_TARGET",
            message="URL must include a valid hostname.",
        )

    if "%" in normalized_host:
        return HostPolicyResult(
            False,
            code="BLOCKED_TARGET",
            reason_code="INVALID_TARGET",
            message="IPv6 zone identifiers are not allowed.",
        )

    if _is_obfuscated_ipv4(normalized_host):
        return HostPolicyResult(
            False,
            code="BLOCKED_TARGET",
            reason_code="INVALID_TARGET",
            message="Non-canonical or obfuscated IPv4 hostnames are not allowed.",
        )

    dev_localhost = is_dev_allow_localhost() if allow_localhost is None else allow_localhost
    resolved_allowed_port = FIXTURE_ALLOWED_PORT if allowed_port is None else allowed_port
    allowed_host_set = {h.lower() for h in allowed_hosts}
    is_fixture_target = (
        dev_localhost and normalized_host in allowed_host_set and port == resolved_allowed_port
    )

    literal_ip = _parse_ip_literal(normalized_host)
    if literal_ip is not None:
        allowed_ip, reason_code, message = is_ip_allowed_for_target(
            literal_ip,
            is_fixture_target=is_fixture_target,
        )
        if not allowed_ip:
            return HostPolicyResult(
                False,
                code="BLOCKED_TARGET",
                reason_code=reason_code,
                message=message,
                offending_ip=str(literal_ip),
                is_fixture_target=is_fixture_target,
            )
        return HostPolicyResult(
            True,
            resolved_ips=(str(literal_ip),),
            is_fixture_target=is_fixture_target,
        )

    active_resolver = default_host_resolver if resolver is None else resolver
    try:
        infos = await active_resolver(normalized_host, port)
    except OSError:
        return HostPolicyResult(
            False,
            code="BLOCKED_TARGET",
            reason_code="DNS_RESOLUTION_FAILED",
            message=f"Could not resolve target hostname '{normalized_host}'.",
            is_fixture_target=is_fixture_target,
        )

    if not infos:
        return HostPolicyResult(
            False,
            code="BLOCKED_TARGET",
            reason_code="DNS_RESOLUTION_FAILED",
            message=f"No IP addresses resolved for hostname '{normalized_host}'.",
            is_fixture_target=is_fixture_target,
        )

    resolved: list[str] = []
    for info in infos:
        try:
            ip = _extract_ip_from_addrinfo(info[4])
        except (ValueError, IndexError, TypeError):
            return HostPolicyResult(
                False,
                code="BLOCKED_TARGET",
                reason_code="DNS_RESOLUTION_FAILED",
                message="Hostname resolved to an invalid IP address.",
                is_fixture_target=is_fixture_target,
            )

        allowed_ip, reason_code, message = is_ip_allowed_for_target(
            ip,
            is_fixture_target=is_fixture_target,
        )
        if not allowed_ip:
            return HostPolicyResult(
                False,
                code="BLOCKED_TARGET",
                reason_code=reason_code,
                message=message,
                offending_ip=str(ip),
                is_fixture_target=is_fixture_target,
            )
        if str(ip) not in resolved:
            resolved.append(str(ip))

    return HostPolicyResult(
        True,
        resolved_ips=tuple(resolved),
        is_fixture_target=is_fixture_target,
    )


async def validate_target_url(
    url: str,
    *,
    allow_localhost: bool | None = None,
    allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
    allowed_port: int | None = None,
    resolver: HostResolver | None = None,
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

    host_result = await resolve_and_validate_host(
        parsed.hostname,
        effective_port,
        allow_localhost=allow_localhost,
        allowed_hosts=allowed_hosts,
        allowed_port=allowed_port,
        resolver=resolver,
    )
    if not host_result.allowed:
        return UrlPolicyResult(
            False,
            host_result.code or "BLOCKED_TARGET",
            host_result.message,
        )
    return UrlPolicyResult(True, resolved_ips=host_result.resolved_ips)


async def validate_public_target_url(
    url: str,
    *,
    allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
    resolver: HostResolver | None = None,
) -> UrlPolicyResult:
    """Validate a public target URL when public-target scanning is explicitly enabled.

    Requires ``is_public_targets_enabled()`` (both env vars) and a full public URL
    policy pass with localhost/fixture permissions disabled. Fixture hostnames are
    never treated as public targets.
    """
    if not is_public_targets_enabled():
        return UrlPolicyResult(
            False,
            "BLOCKED_TARGET",
            "Public targets are disabled until explicitly enabled.",
        )
    try:
        parsed = urlparse(url) if isinstance(url, str) else None
    except ValueError:
        parsed = None
    if parsed is not None and parsed.hostname:
        hostname = parsed.hostname.lower().rstrip(".")
        allowed_host_set = {h.lower() for h in allowed_hosts}
        if hostname in allowed_host_set:
            return UrlPolicyResult(
                False,
                "BLOCKED_TARGET",
                f"Fixture hostname '{hostname}' is not a public target.",
            )
    return await validate_target_url(
        url,
        allow_localhost=False,
        allowed_hosts=allowed_hosts,
        allowed_port=None,
        resolver=resolver,
    )


async def is_safe_url(
    url: str,
    *,
    allow_localhost: bool | None = None,
    allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
    allowed_port: int | None = None,
    resolver: HostResolver | None = None,
) -> bool:
    """Boolean convenience wrapper around validate_target_url."""
    result = await validate_target_url(
        url,
        allow_localhost=allow_localhost,
        allowed_hosts=allowed_hosts,
        allowed_port=allowed_port,
        resolver=resolver,
    )
    return result.allowed
