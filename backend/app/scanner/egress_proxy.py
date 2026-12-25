"""Standalone asyncio local filtering IP-pinning HTTP/CONNECT egress proxy (Phase 3)."""

from __future__ import annotations

import argparse
import asyncio
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import ipaddress
import re
import signal
import socket
from urllib.parse import urlsplit

from app.config import (
    FIXTURE_ALLOWED_HOSTS,
    FIXTURE_ALLOWED_PORT,
    is_dev_allow_localhost,
)
from app.scanner import url_policy
from app.scanner.domain_block import (
    host_matches_blocked_domains,
    normalize_blocked_domains,
)

DEFAULT_MAX_HEADER_BYTES = 65_536
DEFAULT_CONNECT_TIMEOUT_S = 10.0
DEFAULT_CONNECT_TOTAL_TIMEOUT_S = 15.0
DEFAULT_IDLE_TIMEOUT_S = 30.0
DEFAULT_MAX_TUNNEL_LIFETIME_S = 120.0
DEFAULT_MAX_CONCURRENT_CONNECTIONS = 64
DEFAULT_MAX_HTTP_REQUEST_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_HTTP_RESPONSE_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_DECISION_LOG = 10_000

ALLOWED_HTTP_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"}
)
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)
_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_DIGITS_RE = re.compile(r"^[0-9]+$")


class BlockReason(str, Enum):
    """Fixed enum of proxy refusal/error reason codes (never contains request text)."""

    INVALID_REQUEST = "INVALID_REQUEST"
    HEADER_TOO_LARGE = "HEADER_TOO_LARGE"
    AMBIGUOUS_FRAMING = "AMBIGUOUS_FRAMING"
    UNSUPPORTED_TRANSFER_ENCODING = "UNSUPPORTED_TRANSFER_ENCODING"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    HOST_MISMATCH = "HOST_MISMATCH"
    WEBSOCKET_BLOCKED = "WEBSOCKET_BLOCKED"
    INVALID_TARGET = "INVALID_TARGET"
    CREDENTIALS_NOT_ALLOWED = "CREDENTIALS_NOT_ALLOWED"
    PORT_NOT_ALLOWED = "PORT_NOT_ALLOWED"
    DOMAIN_BLOCKED = "DOMAIN_BLOCKED"
    DNS_RESOLUTION_FAILED = "DNS_RESOLUTION_FAILED"
    NON_GLOBAL_IP = "NON_GLOBAL_IP"
    NON_LOOPBACK_FIXTURE_IP = "NON_LOOPBACK_FIXTURE_IP"
    CONNECTION_LIMIT_REACHED = "CONNECTION_LIMIT_REACHED"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    RESPONSE_TOO_LARGE = "RESPONSE_TOO_LARGE"
    UPSTREAM_CONNECT_FAILED = "UPSTREAM_CONNECT_FAILED"
    UPSTREAM_BAD_RESPONSE = "UPSTREAM_BAD_RESPONSE"


@dataclass(frozen=True)
class ProxyDecision:
    """In-memory audit entry for a proxy allow/block decision (no query/path/credentials)."""

    allowed: bool
    method: str
    host: str
    port: int | None
    resolved_ip: str | None
    reason: str
    timestamp: datetime


class _HeadTooLargeError(Exception):
    """Raised when incoming or upstream HTTP headers exceed max_header_bytes."""


class _InvalidHeadError(Exception):
    """Raised when HTTP head framing or syntax is malformed."""

    def __init__(self, reason: BlockReason = BlockReason.INVALID_REQUEST) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True)
class _ParsedTarget:
    host: str
    port: int
    origin_target: str | None = None


def _sanitize_host_for_log(raw: str) -> str:
    """Strip credentials, paths, query strings, and control characters for safe logging."""
    cleaned = raw.strip()
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    cleaned = cleaned.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in cleaned:
        cleaned = cleaned.rsplit("@", 1)[-1]
    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket != -1:
            cleaned = cleaned[1:end_bracket]
    elif ":" in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    cleaned = "".join(ch for ch in cleaned if 32 < ord(ch) < 127)
    return cleaned.lower().rstrip(".")[:255]


def _canonicalize_host(host: str) -> str:
    """Normalize hostname or IPv6 literal to canonical lowercase form."""
    normalized = host.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(normalized)
        return ip.compressed
    except ValueError:
        return normalized


def _parse_authority(
    authority: str,
    *,
    require_port: bool,
    default_port: int | None = None,
) -> tuple[str, int] | None:
    """Parse ``host[:port]`` or ``[ipv6][:port]`` returning ``(canonical_host, port)``."""
    if not authority or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in authority):
        return None
    if "@" in authority or "/" in authority or "?" in authority or "#" in authority:
        return None

    if authority.startswith("["):
        end_idx = authority.find("]")
        if end_idx == -1:
            return None
        host_raw = authority[1:end_idx]
        rest = authority[end_idx + 1 :]
        if not host_raw or "%" in host_raw:
            return None
        try:
            ip_obj = ipaddress.IPv6Address(host_raw)
        except ValueError:
            return None
        host_canon = ip_obj.compressed
        if not rest:
            if require_port or default_port is None:
                return None
            return host_canon, default_port
        if not rest.startswith(":"):
            return None
        port_str = rest[1:]
    else:
        if "]" in authority:
            return None
        if ":" in authority:
            host_raw, port_str = authority.split(":", 1)
            if ":" in port_str:
                return None
        else:
            if require_port or default_port is None:
                return None
            host_raw = authority
            port_str = ""
        if not host_raw or "%" in host_raw:
            return None
        host_canon = _canonicalize_host(host_raw)
        if not host_canon:
            return None
        if not port_str:
            if ":" in authority:
                return None
            assert default_port is not None
            return host_canon, default_port

    if not _DIGITS_RE.match(port_str):
        return None
    port = int(port_str)
    if not (1 <= port <= 65535):
        return None
    return host_canon, port


def _parse_connect_target(target: str) -> tuple[_ParsedTarget | None, BlockReason | None, str]:
    """Parse a CONNECT request target (must be ``host:port`` or ``[ipv6]:port``)."""
    safe_host = _sanitize_host_for_log(target)
    if "@" in target:
        return None, BlockReason.CREDENTIALS_NOT_ALLOWED, safe_host
    parsed = _parse_authority(target, require_port=True)
    if parsed is None:
        return None, BlockReason.INVALID_TARGET, safe_host
    host, port = parsed
    return _ParsedTarget(host=host, port=port), None, host


def _parse_http_absolute_target(target: str) -> tuple[_ParsedTarget | None, BlockReason | None, str]:
    """Parse a plain HTTP proxy absolute-URI target."""
    safe_host = _sanitize_host_for_log(target)
    if not target or any(ord(ch) <= 32 or ord(ch) == 127 for ch in target):
        return None, BlockReason.INVALID_TARGET, safe_host

    try:
        split = urlsplit(target)
    except ValueError:
        return None, BlockReason.INVALID_TARGET, safe_host

    scheme = split.scheme.lower()
    if scheme in {"ws", "wss"}:
        return None, BlockReason.WEBSOCKET_BLOCKED, safe_host
    if scheme != "http" or not split.netloc:
        return None, BlockReason.INVALID_TARGET, safe_host

    if "@" in split.netloc or split.username is not None or split.password is not None:
        return None, BlockReason.CREDENTIALS_NOT_ALLOWED, safe_host

    authority_parsed = _parse_authority(split.netloc, require_port=False, default_port=80)
    if authority_parsed is None:
        return None, BlockReason.INVALID_TARGET, safe_host

    host, port = authority_parsed
    path = split.path or "/"
    if not path.startswith("/"):
        return None, BlockReason.INVALID_TARGET, host
    origin_target = f"{path}?{split.query}" if split.query else path
    return _ParsedTarget(host=host, port=port, origin_target=origin_target), None, host


async def _read_http_head(
    reader: asyncio.StreamReader,
    *,
    max_header_bytes: int,
    idle_timeout_s: float,
) -> tuple[bytes, bytes]:
    """Read up to ``\\r\\n\\r\\n`` bounded by ``max_header_bytes`` and ``idle_timeout_s``."""
    buf = bytearray()
    while True:
        sep = buf.find(b"\r\n\r\n")
        if sep != -1:
            if sep > max_header_bytes:
                raise _HeadTooLargeError()
            return bytes(buf[:sep]), bytes(buf[sep + 4 :])

        if len(buf) > max_header_bytes:
            raise _HeadTooLargeError()

        chunk = await asyncio.wait_for(reader.read(4096), timeout=idle_timeout_s)
        if not chunk:
            if not buf:
                raise EOFError("Client closed connection before sending request.")
            raise _InvalidHeadError(BlockReason.INVALID_REQUEST)
        buf.extend(chunk)


def _parse_headers(lines: list[str]) -> list[tuple[str, str, str]]:
    """Parse HTTP header lines strictly, rejecting bare CR/LF, obs-fold, and bad names."""
    headers: list[tuple[str, str, str]] = []
    for line in lines:
        if "\r" in line or "\n" in line:
            raise _InvalidHeadError(BlockReason.INVALID_REQUEST)
        if not line or line[0] in {" ", "\t"} or ":" not in line:
            raise _InvalidHeadError(BlockReason.INVALID_REQUEST)
        name, raw_val = line.split(":", 1)
        if not _TOKEN_RE.match(name):
            raise _InvalidHeadError(BlockReason.INVALID_REQUEST)
        if any((ord(ch) < 32 and ch != "\t") or ord(ch) == 127 for ch in raw_val):
            raise _InvalidHeadError(BlockReason.INVALID_REQUEST)
        headers.append((name.lower(), name, raw_val.strip(" \t")))
    return headers


def _validate_framing_headers(
    headers: list[tuple[str, str, str]],
    *,
    is_connect: bool,
) -> tuple[int, BlockReason | None]:
    """Validate Content-Length and Transfer-Encoding headers against smuggling ambiguity."""
    cl_values = [val for lower, _, val in headers if lower == "content-length"]
    te_values = [val for lower, _, val in headers if lower == "transfer-encoding"]

    if cl_values and te_values:
        return 0, BlockReason.AMBIGUOUS_FRAMING
    if te_values:
        return 0, BlockReason.UNSUPPORTED_TRANSFER_ENCODING
    if is_connect and cl_values:
        return 0, BlockReason.AMBIGUOUS_FRAMING
    if len(cl_values) > 1:
        return 0, BlockReason.AMBIGUOUS_FRAMING
    if len(cl_values) == 1:
        raw_cl = cl_values[0]
        if not _DIGITS_RE.match(raw_cl):
            return 0, BlockReason.AMBIGUOUS_FRAMING
        return int(raw_cl), None
    return 0, None


def _parse_response_content_length(headers: list[tuple[str, str, str]]) -> int | None:
    """Extract single valid Content-Length from upstream response headers, or None."""
    cl_values = [val for lower, _, val in headers if lower == "content-length"]
    if len(cl_values) != 1:
        return None
    raw_cl = cl_values[0]
    if not _DIGITS_RE.match(raw_cl):
        return None
    return int(raw_cl)


def _reason_status_phrase(status_code: int) -> str:
    phrases = {
        400: "Bad Request",
        403: "Forbidden",
        413: "Content Too Large",
        431: "Request Header Fields Too Large",
        502: "Bad Gateway",
        503: "Service Unavailable",
    }
    return phrases.get(status_code, "Error")


async def _send_error_response(
    writer: asyncio.StreamWriter,
    status_code: int,
    reason: BlockReason,
) -> None:
    """Write a fixed-format HTTP error response with X-Proxy-Block-Reason and close."""
    phrase = _reason_status_phrase(status_code)
    body = f"{status_code} {phrase}: {reason.value}\n".encode("ascii")
    head = (
        f"HTTP/1.1 {status_code} {phrase}\r\n"
        f"X-Proxy-Block-Reason: {reason.value}\r\n"
        f"Content-Type: text/plain; charset=ascii\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    ).encode("ascii")
    try:
        writer.write(head + body)
        await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except OSError:
        pass


async def _connect_pinned_ip(
    ip_str: str,
    port: int,
    *,
    timeout_s: float,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Connect a TCP socket directly to a validated IP address without any DNS lookup."""
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address):
        family = socket.AF_INET6
        sockaddr: tuple = (ip_str, port, 0, 0)
    else:
        family = socket.AF_INET
        sockaddr = (ip_str, port)

    loop = asyncio.get_running_loop()
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setblocking(False)
    try:
        await asyncio.wait_for(loop.sock_connect(sock, sockaddr), timeout=timeout_s)
        return await asyncio.open_connection(sock=sock)
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


async def _connect_any_validated_ip(
    validated_ips: tuple[str, ...],
    port: int,
    *,
    per_address_timeout_s: float,
    total_timeout_s: float,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str]:
    """Try each already-validated IP in order without re-resolving, within an overall bound."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(0.0, total_timeout_s)
    last_error: Exception | None = None
    for ip_str in validated_ips:
        remaining = deadline - loop.time()
        if remaining <= 0:
            break
        attempt_timeout = min(max(0.001, per_address_timeout_s), remaining)
        try:
            reader, writer = await _connect_pinned_ip(
                ip_str,
                port,
                timeout_s=attempt_timeout,
            )
            return reader, writer, ip_str
        except (OSError, TimeoutError, asyncio.TimeoutError) as exc:
            last_error = exc
            continue
    if last_error is not None:
        raise last_error
    raise TimeoutError("Overall connection deadline exceeded before any address could be tried.")


class EgressProxy:
    """Local filtering IP-pinning HTTP/CONNECT egress proxy using asyncio only."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        allow_localhost: bool | None = None,
        allowed_hosts: tuple[str, ...] = FIXTURE_ALLOWED_HOSTS,
        allowed_port: int | None = None,
        allow_fixture_connect: bool = False,
        blocked_domains: tuple[str, ...] | list[str] = (),
        resolver: url_policy.HostResolver | None = None,
        max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES,
        connect_timeout_s: float = DEFAULT_CONNECT_TIMEOUT_S,
        connect_total_timeout_s: float = DEFAULT_CONNECT_TOTAL_TIMEOUT_S,
        idle_timeout_s: float = DEFAULT_IDLE_TIMEOUT_S,
        max_tunnel_lifetime_s: float = DEFAULT_MAX_TUNNEL_LIFETIME_S,
        max_concurrent_connections: int = DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        max_http_request_bytes: int = DEFAULT_MAX_HTTP_REQUEST_BYTES,
        max_http_response_bytes: int = DEFAULT_MAX_HTTP_RESPONSE_BYTES,
        max_decision_log: int = DEFAULT_MAX_DECISION_LOG,
    ) -> None:
        self._bind_host = host
        self._requested_port = port
        self._allow_localhost = allow_localhost
        self._allowed_hosts = tuple(h.lower() for h in allowed_hosts)
        self._allowed_port = allowed_port
        self._allow_fixture_connect = allow_fixture_connect
        self._blocked_domains = normalize_blocked_domains(blocked_domains)
        self._resolver = resolver

        self._max_header_bytes = max_header_bytes
        self._connect_timeout_s = connect_timeout_s
        self._connect_total_timeout_s = connect_total_timeout_s
        self._idle_timeout_s = idle_timeout_s
        self._max_tunnel_lifetime_s = max_tunnel_lifetime_s
        self._max_concurrent_connections = max_concurrent_connections
        self._max_http_request_bytes = max_http_request_bytes
        self._max_http_response_bytes = max_http_response_bytes

        self._server: asyncio.AbstractServer | None = None
        self._bound_port: int | None = None
        self._closing: bool = False
        self._active_tasks: set[asyncio.Task[None]] = set()
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._decisions: deque[ProxyDecision] = deque(maxlen=max_decision_log)

    @property
    def port(self) -> int | None:
        return self._bound_port

    @property
    def proxy_url(self) -> str:
        if self._bound_port is None:
            raise RuntimeError("EgressProxy is not running.")
        return f"http://{self._bind_host}:{self._bound_port}"

    @property
    def is_running(self) -> bool:
        return self._server is not None and self._server.is_serving()

    @property
    def active_connection_count(self) -> int:
        return len(self._active_tasks)

    @property
    def decisions(self) -> tuple[ProxyDecision, ...]:
        return tuple(self._decisions)

    @property
    def blocked_domains(self) -> tuple[str, ...]:
        return self._blocked_domains

    def clear_decisions(self) -> None:
        self._decisions.clear()

    async def __aenter__(self) -> "EgressProxy":
        await self.start()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.stop()

    async def start(self) -> int:
        """Start listening on ``127.0.0.1`` and return the bound port."""
        if self._server is not None:
            assert self._bound_port is not None
            return self._bound_port
        self._closing = False
        self._server = await asyncio.start_server(
            self._on_client_connected,
            host=self._bind_host,
            port=self._requested_port,
        )
        sockets = self._server.sockets or []
        if not sockets:
            await self.stop()
            raise RuntimeError("EgressProxy failed to bind a listening socket.")
        self._bound_port = int(sockets[0].getsockname()[1])
        return self._bound_port

    async def stop(self) -> None:
        """Stop accepting connections, close all open sockets, and await handler cleanup."""
        self._closing = True
        server = self._server
        self._server = None
        if server is not None:
            server.close()
            try:
                await server.wait_closed()
            except Exception:
                pass

        for writer in list(self._active_writers):
            self._close_writer_nowait(writer)

        tasks = [t for t in self._active_tasks if not t.done()]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

        for writer in list(self._active_writers):
            await self._close_writer(writer)

        self._active_tasks.clear()
        self._active_writers.clear()
        self._bound_port = None

    def _record_decision(
        self,
        *,
        allowed: bool,
        method: str,
        host: str,
        port: int | None,
        resolved_ip: str | None,
        reason: str,
    ) -> None:
        self._decisions.append(
            ProxyDecision(
                allowed=allowed,
                method=method,
                host=host,
                port=port,
                resolved_ip=resolved_ip,
                reason=reason,
                timestamp=datetime.now(timezone.utc),
            )
        )

    def _effective_allow_localhost(self) -> bool:
        return is_dev_allow_localhost() if self._allow_localhost is None else self._allow_localhost

    def _effective_allowed_port(self) -> int:
        return FIXTURE_ALLOWED_PORT if self._allowed_port is None else self._allowed_port

    def _is_port_allowed(self, *, method: str, host: str, port: int) -> bool:
        is_fixture_target = (
            self._effective_allow_localhost()
            and host in self._allowed_hosts
            and port == self._effective_allowed_port()
        )
        if method == "CONNECT":
            if is_fixture_target:
                return self._allow_fixture_connect
            return port == 443
        if is_fixture_target:
            return True
        return port == 80

    def _close_writer_nowait(self, writer: asyncio.StreamWriter) -> None:
        try:
            if not writer.is_closing():
                writer.close()
        except Exception:
            pass

    async def _close_writer(self, writer: asyncio.StreamWriter) -> None:
        self._active_writers.discard(writer)
        try:
            if not writer.is_closing():
                writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except Exception:
            pass

    def _on_client_connected(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if self._closing:
            self._close_writer_nowait(writer)
            return

        if len(self._active_tasks) >= self._max_concurrent_connections:
            task = asyncio.create_task(self._reject_connection_limit(reader, writer))
            self._track_task(task)
            return

        task = asyncio.create_task(self._handle_client(reader, writer))
        self._track_task(task)

    def _track_task(self, task: asyncio.Task[None]) -> None:
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def _reject_connection_limit(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self._active_writers.add(writer)
        try:
            self._record_decision(
                allowed=False,
                method="UNKNOWN",
                host="",
                port=None,
                resolved_ip=None,
                reason=BlockReason.CONNECTION_LIMIT_REACHED.value,
            )
            await _send_error_response(writer, 503, BlockReason.CONNECTION_LIMIT_REACHED)
            try:
                if writer.can_write_eof():
                    writer.write_eof()
                await asyncio.wait_for(reader.read(65536), timeout=0.05)
            except Exception:
                pass
        finally:
            await self._close_writer(writer)

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        self._active_writers.add(client_writer)
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            try:
                head_bytes, extra_body = await _read_http_head(
                    client_reader,
                    max_header_bytes=self._max_header_bytes,
                    idle_timeout_s=self._idle_timeout_s,
                )
            except _HeadTooLargeError:
                self._record_decision(
                    allowed=False,
                    method="UNKNOWN",
                    host="",
                    port=None,
                    resolved_ip=None,
                    reason=BlockReason.HEADER_TOO_LARGE.value,
                )
                await _send_error_response(client_writer, 431, BlockReason.HEADER_TOO_LARGE)
                return
            except _InvalidHeadError as exc:
                self._record_decision(
                    allowed=False,
                    method="UNKNOWN",
                    host="",
                    port=None,
                    resolved_ip=None,
                    reason=exc.reason.value,
                )
                await _send_error_response(client_writer, 400, exc.reason)
                return
            except (EOFError, TimeoutError, asyncio.TimeoutError, OSError):
                return

            head_text = head_bytes.decode("latin-1")
            lines = head_text.split("\r\n")
            request_line = lines[0]
            if "\r" in request_line or "\n" in request_line:
                self._record_decision(
                    allowed=False,
                    method="UNKNOWN",
                    host="",
                    port=None,
                    resolved_ip=None,
                    reason=BlockReason.INVALID_REQUEST.value,
                )
                await _send_error_response(client_writer, 400, BlockReason.INVALID_REQUEST)
                return

            parts = request_line.split(" ")
            if len(parts) != 3:
                self._record_decision(
                    allowed=False,
                    method="UNKNOWN",
                    host="",
                    port=None,
                    resolved_ip=None,
                    reason=BlockReason.INVALID_REQUEST.value,
                )
                await _send_error_response(client_writer, 400, BlockReason.INVALID_REQUEST)
                return

            method, raw_target, version = parts
            if version not in {"HTTP/1.1", "HTTP/1.0"} or not method.isalpha() or not method.isupper():
                self._record_decision(
                    allowed=False,
                    method="UNKNOWN",
                    host="",
                    port=None,
                    resolved_ip=None,
                    reason=BlockReason.INVALID_REQUEST.value,
                )
                await _send_error_response(client_writer, 400, BlockReason.INVALID_REQUEST)
                return

            try:
                headers = _parse_headers(lines[1:])
            except _InvalidHeadError as exc:
                self._record_decision(
                    allowed=False,
                    method=method,
                    host="",
                    port=None,
                    resolved_ip=None,
                    reason=exc.reason.value,
                )
                await _send_error_response(client_writer, 400, exc.reason)
                return

            is_connect = method == "CONNECT"
            if not is_connect and method not in ALLOWED_HTTP_METHODS:
                safe_host = _sanitize_host_for_log(raw_target)
                self._record_decision(
                    allowed=False,
                    method=method,
                    host=safe_host,
                    port=None,
                    resolved_ip=None,
                    reason=BlockReason.METHOD_NOT_ALLOWED.value,
                )
                await _send_error_response(client_writer, 403, BlockReason.METHOD_NOT_ALLOWED)
                return

            content_length, framing_err = _validate_framing_headers(headers, is_connect=is_connect)
            if framing_err is not None:
                safe_host = _sanitize_host_for_log(raw_target)
                self._record_decision(
                    allowed=False,
                    method=method,
                    host=safe_host,
                    port=None,
                    resolved_ip=None,
                    reason=framing_err.value,
                )
                await _send_error_response(client_writer, 400, framing_err)
                return

            for lower, _, val in headers:
                if lower == "upgrade" and "websocket" in val.lower():
                    safe_host = _sanitize_host_for_log(raw_target)
                    self._record_decision(
                        allowed=False,
                        method=method,
                        host=safe_host,
                        port=None,
                        resolved_ip=None,
                        reason=BlockReason.WEBSOCKET_BLOCKED.value,
                    )
                    await _send_error_response(client_writer, 403, BlockReason.WEBSOCKET_BLOCKED)
                    return

            if is_connect:
                parsed_target, parse_err, safe_host = _parse_connect_target(raw_target)
            else:
                parsed_target, parse_err, safe_host = _parse_http_absolute_target(raw_target)

            if parsed_target is None:
                assert parse_err is not None
                self._record_decision(
                    allowed=False,
                    method=method,
                    host=safe_host,
                    port=None,
                    resolved_ip=None,
                    reason=parse_err.value,
                )
                await _send_error_response(client_writer, 403, parse_err)
                return

            # Validate Host header consistency
            host_headers = [val for lower, _, val in headers if lower == "host"]
            if len(host_headers) > 1 or (version == "HTTP/1.1" and len(host_headers) == 0):
                self._record_decision(
                    allowed=False,
                    method=method,
                    host=parsed_target.host,
                    port=parsed_target.port,
                    resolved_ip=None,
                    reason=BlockReason.INVALID_REQUEST.value,
                )
                await _send_error_response(client_writer, 400, BlockReason.INVALID_REQUEST)
                return

            if host_headers:
                host_hdr_parsed = _parse_authority(
                    host_headers[0],
                    require_port=False,
                    default_port=parsed_target.port if is_connect else 80,
                )
                if (
                    host_hdr_parsed is None
                    or host_hdr_parsed[0] != parsed_target.host
                    or host_hdr_parsed[1] != parsed_target.port
                ):
                    self._record_decision(
                        allowed=False,
                        method=method,
                        host=parsed_target.host,
                        port=parsed_target.port,
                        resolved_ip=None,
                        reason=BlockReason.HOST_MISMATCH.value,
                    )
                    await _send_error_response(client_writer, 400, BlockReason.HOST_MISMATCH)
                    return

            if not is_connect:
                total_request_bytes = len(head_bytes) + 4 + content_length
                if total_request_bytes > self._max_http_request_bytes:
                    self._record_decision(
                        allowed=False,
                        method=method,
                        host=parsed_target.host,
                        port=parsed_target.port,
                        resolved_ip=None,
                        reason=BlockReason.PAYLOAD_TOO_LARGE.value,
                    )
                    await _send_error_response(client_writer, 413, BlockReason.PAYLOAD_TOO_LARGE)
                    return

            if host_matches_blocked_domains(parsed_target.host, self._blocked_domains):
                self._record_decision(
                    allowed=False,
                    method=method,
                    host=parsed_target.host,
                    port=parsed_target.port,
                    resolved_ip=None,
                    reason=BlockReason.DOMAIN_BLOCKED.value,
                )
                await _send_error_response(client_writer, 403, BlockReason.DOMAIN_BLOCKED)
                return

            if not self._is_port_allowed(
                method=method,
                host=parsed_target.host,
                port=parsed_target.port,
            ):
                self._record_decision(
                    allowed=False,
                    method=method,
                    host=parsed_target.host,
                    port=parsed_target.port,
                    resolved_ip=None,
                    reason=BlockReason.PORT_NOT_ALLOWED.value,
                )
                await _send_error_response(client_writer, 403, BlockReason.PORT_NOT_ALLOWED)
                return

            host_policy = await url_policy.resolve_and_validate_host(
                parsed_target.host,
                parsed_target.port,
                allow_localhost=self._allow_localhost,
                allowed_hosts=self._allowed_hosts,
                allowed_port=self._allowed_port,
                resolver=self._resolver,
            )
            if not host_policy.allowed or not host_policy.resolved_ips:
                reason = BlockReason(host_policy.reason_code or BlockReason.NON_GLOBAL_IP.value)
                self._record_decision(
                    allowed=False,
                    method=method,
                    host=parsed_target.host,
                    port=parsed_target.port,
                    resolved_ip=host_policy.offending_ip,
                    reason=reason.value,
                )
                await _send_error_response(client_writer, 403, reason)
                return

            try:
                upstream_reader, upstream_writer, pinned_ip = await _connect_any_validated_ip(
                    host_policy.resolved_ips,
                    parsed_target.port,
                    per_address_timeout_s=self._connect_timeout_s,
                    total_timeout_s=self._connect_total_timeout_s,
                )
            except (OSError, TimeoutError, asyncio.TimeoutError):
                self._record_decision(
                    allowed=False,
                    method=method,
                    host=parsed_target.host,
                    port=parsed_target.port,
                    resolved_ip=host_policy.resolved_ips[-1] if host_policy.resolved_ips else None,
                    reason=BlockReason.UPSTREAM_CONNECT_FAILED.value,
                )
                await _send_error_response(client_writer, 502, BlockReason.UPSTREAM_CONNECT_FAILED)
                return

            self._active_writers.add(upstream_writer)
            self._record_decision(
                allowed=True,
                method=method,
                host=parsed_target.host,
                port=parsed_target.port,
                resolved_ip=pinned_ip,
                reason="ALLOWED",
            )

            if is_connect:
                client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_writer.drain()
                if extra_body:
                    upstream_writer.write(extra_body)
                    await upstream_writer.drain()
                await self._relay_tunnel(
                    client_reader,
                    client_writer,
                    upstream_reader,
                    upstream_writer,
                )
            else:
                await self._forward_http(
                    method=method,
                    target=parsed_target,
                    headers=headers,
                    content_length=content_length,
                    extra_body=extra_body,
                    client_reader=client_reader,
                    client_writer=client_writer,
                    upstream_reader=upstream_reader,
                    upstream_writer=upstream_writer,
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        finally:
            if upstream_writer is not None:
                await self._close_writer(upstream_writer)
            await self._close_writer(client_writer)

    async def _forward_http(
        self,
        *,
        method: str,
        target: _ParsedTarget,
        headers: list[tuple[str, str, str]],
        content_length: int,
        extra_body: bytes,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> None:
        """Forward a single plain HTTP request and enforce the total response size cap."""
        assert target.origin_target is not None
        out_lines = [f"{method} {target.origin_target} HTTP/1.1"]
        for lower, orig_name, val in headers:
            if lower in _HOP_BY_HOP_HEADERS:
                continue
            out_lines.append(f"{orig_name}: {val}")
        out_lines.append("Connection: close")
        upstream_head = ("\r\n".join(out_lines) + "\r\n\r\n").encode("latin-1")
        upstream_writer.write(upstream_head)
        await upstream_writer.drain()

        remaining = content_length
        if remaining > 0 and extra_body:
            to_write = extra_body[:remaining]
            upstream_writer.write(to_write)
            await upstream_writer.drain()
            remaining -= len(to_write)

        while remaining > 0:
            chunk = await asyncio.wait_for(
                client_reader.read(min(65536, remaining)),
                timeout=self._idle_timeout_s,
            )
            if not chunk:
                return
            upstream_writer.write(chunk)
            await upstream_writer.drain()
            remaining -= len(chunk)

        try:
            resp_head_bytes, resp_extra = await _read_http_head(
                upstream_reader,
                max_header_bytes=self._max_header_bytes,
                idle_timeout_s=self._idle_timeout_s,
            )
        except _HeadTooLargeError:
            await _send_error_response(client_writer, 502, BlockReason.HEADER_TOO_LARGE)
            return
        except _InvalidHeadError:
            await _send_error_response(client_writer, 502, BlockReason.UPSTREAM_BAD_RESPONSE)
            return
        except (EOFError, TimeoutError, asyncio.TimeoutError, OSError):
            return

        resp_lines = resp_head_bytes.decode("latin-1").split("\r\n")
        if not resp_lines:
            await _send_error_response(client_writer, 502, BlockReason.UPSTREAM_BAD_RESPONSE)
            return
        try:
            resp_headers = _parse_headers(resp_lines[1:])
        except _InvalidHeadError:
            await _send_error_response(client_writer, 502, BlockReason.UPSTREAM_BAD_RESPONSE)
            return

        resp_cl = _parse_response_content_length(resp_headers)
        if method != "HEAD" and resp_cl is not None:
            if len(resp_head_bytes) + 4 + resp_cl > self._max_http_response_bytes:
                await _send_error_response(client_writer, 502, BlockReason.RESPONSE_TOO_LARGE)
                return

        if len(resp_head_bytes) + 4 + len(resp_extra) > self._max_http_response_bytes:
            await _send_error_response(client_writer, 502, BlockReason.RESPONSE_TOO_LARGE)
            return

        client_resp_lines = [resp_lines[0]]
        for lower, orig_name, val in resp_headers:
            if lower in {"connection", "proxy-connection", "keep-alive"}:
                continue
            client_resp_lines.append(f"{orig_name}: {val}")
        client_resp_lines.append("Connection: close")
        client_head = ("\r\n".join(client_resp_lines) + "\r\n\r\n").encode("latin-1")

        client_writer.write(client_head)
        total_resp_bytes = len(resp_head_bytes) + 4
        if method == "HEAD":
            await client_writer.drain()
            return

        body_sent = 0
        if resp_extra:
            if resp_cl is not None:
                resp_extra = resp_extra[: max(0, resp_cl)]
            client_writer.write(resp_extra)
            total_resp_bytes += len(resp_extra)
            body_sent += len(resp_extra)
        await client_writer.drain()

        if resp_cl is not None and body_sent >= resp_cl:
            return

        while True:
            max_read = 65536
            if resp_cl is not None:
                max_read = min(max_read, resp_cl - body_sent)
                if max_read <= 0:
                    break
            chunk = await asyncio.wait_for(
                upstream_reader.read(max_read),
                timeout=self._idle_timeout_s,
            )
            if not chunk:
                break
            if total_resp_bytes + len(chunk) > self._max_http_response_bytes:
                return
            client_writer.write(chunk)
            await client_writer.drain()
            total_resp_bytes += len(chunk)
            body_sent += len(chunk)

    async def _relay_tunnel(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> None:
        """Bidirectionally relay a CONNECT tunnel with idle and max-lifetime timeouts."""
        loop = asyncio.get_running_loop()
        last_activity = loop.time()

        async def _pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            nonlocal last_activity
            while True:
                try:
                    data = await asyncio.wait_for(src.read(65536), timeout=self._idle_timeout_s)
                except (TimeoutError, asyncio.TimeoutError):
                    if loop.time() - last_activity >= self._idle_timeout_s:
                        return
                    continue
                if not data:
                    try:
                        if dst.can_write_eof():
                            dst.write_eof()
                    except OSError:
                        pass
                    return
                last_activity = loop.time()
                dst.write(data)
                await dst.drain()

        pump_c2u = asyncio.create_task(_pump(client_reader, upstream_writer))
        pump_u2c = asyncio.create_task(_pump(upstream_reader, client_writer))
        try:
            await asyncio.wait_for(
                asyncio.gather(pump_c2u, pump_u2c, return_exceptions=True),
                timeout=self._max_tunnel_lifetime_s,
            )
        except (TimeoutError, asyncio.TimeoutError):
            pass
        finally:
            for t in (pump_c2u, pump_u2c):
                if not t.done():
                    t.cancel()
            await asyncio.gather(pump_c2u, pump_u2c, return_exceptions=True)


async def _run_cli(host: str, port: int) -> None:
    proxy = EgressProxy(host=host, port=port)
    bound_port = await proxy.start()
    print(
        f"EgressProxy listening on http://{host}:{bound_port} "
        f"(DEV_ALLOW_LOCALHOST={is_dev_allow_localhost()}, "
        f"FIXTURE_ALLOWED_PORT={FIXTURE_ALLOWED_PORT})",
        flush=True,
    )
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass
    try:
        await stop_event.wait()
    finally:
        await proxy.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run standalone local filtering EgressProxy.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8888, help="Bind port (default: 8888, 0 for ephemeral)")
    args = parser.parse_args()
    try:
        asyncio.run(_run_cli(args.host, args.port))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
