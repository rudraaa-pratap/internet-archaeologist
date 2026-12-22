"""Unit and local-socket tests for EgressProxy (no internet access)."""

from __future__ import annotations

import asyncio
from dataclasses import asdict
import socket

import pytest

from app.scanner.egress_proxy import (
    DEFAULT_MAX_DECISION_LOG,
    BlockReason,
    EgressProxy,
)


class RecordingTcpListener:
    """Minimal asyncio TCP listener that records incoming connections and optionally replies."""

    def __init__(self, *, host: str = "127.0.0.1", mode: str = "http_ok", body: bytes = b"ok") -> None:
        self.host = host
        self.mode = mode
        self.body = body
        self.connection_count = 0
        self.server: asyncio.AbstractServer | None = None
        self.port: int = 0
        self._writers: set[asyncio.StreamWriter] = set()

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, host=self.host, port=0)
        assert self.server.sockets
        self.port = int(self.server.sockets[0].getsockname()[1])
        return self.port

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
        for writer in list(self._writers):
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
        self._writers.clear()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connection_count += 1
        self._writers.add(writer)
        try:
            if self.mode == "http_ok":
                await reader.readuntil(b"\r\n\r\n")
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    + f"Content-Length: {len(self.body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + self.body
                )
                writer.write(resp)
                await writer.drain()
            elif self.mode == "http_stream_no_cl":
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                await writer.drain()
                writer.write(self.body)
                await writer.drain()
            elif self.mode == "echo":
                while True:
                    chunk = await reader.read(4096)
                    if not chunk:
                        break
                    writer.write(chunk)
                    await writer.drain()
            elif self.mode == "hold":
                await reader.read(4096)
                await asyncio.sleep(30)
        except Exception:
            pass
        finally:
            self._writers.discard(writer)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def _send_raw_proxy_request(
    proxy_port: int,
    raw_request: bytes,
    *,
    timeout_s: float = 3.0,
) -> tuple[int, dict[str, str], bytes]:
    """Send a raw HTTP request to the proxy and parse status, headers, and body."""
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    try:
        writer.write(raw_request)
        await writer.drain()
        raw_resp = await asyncio.wait_for(reader.read(), timeout=timeout_s)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

    head_bytes, _, body = raw_resp.partition(b"\r\n\r\n")
    lines = head_bytes.decode("latin-1").split("\r\n")
    status_line = lines[0]
    status_code = int(status_line.split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_code, headers, body


def _make_addrinfo(ips: list[str], port: int) -> list[tuple]:
    results = []
    for ip in ips:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
        results.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr))
    return results


# ---------------------------------------------------------------------------
# 1. SSRF & IP Policy Refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "target_host",
    [
        "169.254.169.254",
        "127.0.0.1",
        "[::1]",
        "10.0.0.1",
        "100.64.0.1",
        "[::ffff:127.0.0.1]",
        "127.1",
        "0x7f.0.0.1",
        "0177.0.0.1",
        "2130706433",
    ],
)
def test_refuses_non_global_and_obfuscated_ips_http_and_connect(target_host: str) -> None:
    async def _run() -> None:
        async with EgressProxy(allow_localhost=False) as proxy:
            assert proxy.port is not None

            # Plain HTTP on port 80
            req_http = (
                f"GET http://{target_host}/latest/meta-data/ HTTP/1.1\r\n"
                f"Host: {target_host}\r\n\r\n"
            ).encode("ascii")
            status_h, hdrs_h, _ = await _send_raw_proxy_request(proxy.port, req_http)
            assert status_h == 403
            assert hdrs_h.get("x-proxy-block-reason") in {r.value for r in BlockReason}

            # CONNECT on port 443
            req_conn = (
                f"CONNECT {target_host}:443 HTTP/1.1\r\n"
                f"Host: {target_host}:443\r\n\r\n"
            ).encode("ascii")
            status_c, hdrs_c, _ = await _send_raw_proxy_request(proxy.port, req_conn)
            assert status_c == 403
            assert hdrs_c.get("x-proxy-block-reason") in {r.value for r in BlockReason}

            assert len(proxy.decisions) == 2
            assert all(not d.allowed for d in proxy.decisions)

    asyncio.run(_run())


def test_refused_hostname_with_mixed_public_and_private_ips_makes_zero_connections() -> None:
    async def _run() -> None:
        listener = RecordingTcpListener(host="127.0.0.1", mode="hold")
        listen_port = await listener.start()

        async def mixed_resolver(host: str, port: int) -> list[tuple]:
            if host == "dual.example.com":
                return _make_addrinfo(["93.184.216.34", "10.0.0.5"], port)
            if host == "dual-loopback.example.com":
                return _make_addrinfo(["93.184.216.34", "127.0.0.1"], port)
            raise OSError("unexpected lookup")

        try:
            async with EgressProxy(allow_localhost=False, resolver=mixed_resolver) as proxy:
                assert proxy.port is not None
                for host in ("dual.example.com", "dual-loopback.example.com"):
                    req = (
                        f"GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n"
                    ).encode("ascii")
                    status, hdrs, _ = await _send_raw_proxy_request(proxy.port, req)
                    assert status == 403
                    assert hdrs["x-proxy-block-reason"] == BlockReason.NON_GLOBAL_IP.value

                    conn_req = (
                        f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"
                    ).encode("ascii")
                    c_status, c_hdrs, _ = await _send_raw_proxy_request(proxy.port, conn_req)
                    assert c_status == 403
                    assert c_hdrs["x-proxy-block-reason"] == BlockReason.NON_GLOBAL_IP.value

                # Also verify a refused request targeting the real listener's port makes ZERO connections
                blocked_local = (
                    f"GET http://127.0.0.1:{listen_port}/ HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{listen_port}\r\n\r\n"
                ).encode("ascii")
                b_status, _, _ = await _send_raw_proxy_request(proxy.port, blocked_local)
                assert b_status == 403
                assert listener.connection_count == 0
        finally:
            await listener.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. DNS Rebinding & IP Pinning (no patching of ip.is_global)
# ---------------------------------------------------------------------------


def test_dns_rebinding_resolves_once_and_pins_first_checked_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _run() -> None:
        v4_listener = RecordingTcpListener(host="127.0.0.1", mode="http_ok", body=b"pinned-v4")
        v4_port = await v4_listener.start()

        # Bind ::1 on the same port if available to prove a second lookup would hit a different listener
        v6_listener: RecordingTcpListener | None = None
        try:
            v6_sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            v6_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            v6_sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            v6_sock.bind(("::1", v4_port))
            v6_sock.listen(16)
            v6_sock.setblocking(False)
            v6_srv_holder = RecordingTcpListener(host="::1", mode="http_ok", body=b"rebound-v6")
            v6_srv_holder.server = await asyncio.start_server(v6_srv_holder._handle, sock=v6_sock)
            v6_srv_holder.port = v4_port
            v6_listener = v6_srv_holder
        except OSError:
            v6_listener = None

        resolver_calls = 0

        async def rebinding_resolver(host: str, port: int) -> list[tuple]:
            nonlocal resolver_calls
            resolver_calls += 1
            if resolver_calls == 1:
                return _make_addrinfo(["127.0.0.1"], port)
            # Second lookup returns a private IP (and would fail policy or point elsewhere)
            return _make_addrinfo(["10.0.0.1"], port)

        def fail_if_socket_getaddrinfo_called(*_args, **_kwargs):
            raise AssertionError("Proxy must connect to pinned IP without calling socket.getaddrinfo")

        monkeypatch.setattr(socket, "getaddrinfo", fail_if_socket_getaddrinfo_called)

        try:
            async with EgressProxy(
                allow_localhost=True,
                allowed_hosts=("localhost",),
                allowed_port=v4_port,
                resolver=rebinding_resolver,
            ) as proxy:
                assert proxy.port is not None
                req = (
                    f"GET http://localhost:{v4_port}/check HTTP/1.1\r\n"
                    f"Host: localhost:{v4_port}\r\n\r\n"
                ).encode("ascii")
                status, _, body = await _send_raw_proxy_request(proxy.port, req)
                assert status == 200
                assert body == b"pinned-v4"
                assert resolver_calls == 1
                assert v4_listener.connection_count == 1
                if v6_listener is not None:
                    assert v6_listener.connection_count == 0
                assert len(proxy.decisions) == 1
                assert proxy.decisions[0].allowed is True
                assert proxy.decisions[0].host == "localhost"
                assert proxy.decisions[0].resolved_ip == "127.0.0.1"
                assert proxy.decisions[0].reason == "ALLOWED"
        finally:
            await v4_listener.stop()
            if v6_listener is not None:
                await v6_listener.stop()

    asyncio.run(_run())


def test_proxy_connection_fallback_tries_each_validated_ip_without_reresolving() -> None:
    async def _run() -> None:
        listener = RecordingTcpListener(host="127.0.0.1", mode="http_ok", body=b"fallback-ok")
        listen_port = await listener.start()
        resolver_calls = 0

        async def fallback_resolver(host: str, port: int) -> list[tuple]:
            nonlocal resolver_calls
            resolver_calls += 1
            # 127.0.0.2 has no listener on this port -> connect fails, then 127.0.0.1 succeeds.
            return _make_addrinfo(["127.0.0.2", "127.0.0.1"], port)

        try:
            async with EgressProxy(
                allow_localhost=True,
                allowed_hosts=("fallback.test",),
                allowed_port=listen_port,
                resolver=fallback_resolver,
                connect_timeout_s=1.0,
                connect_total_timeout_s=2.0,
            ) as proxy:
                assert proxy.port is not None
                req = (
                    f"GET http://fallback.test:{listen_port}/ HTTP/1.1\r\n"
                    f"Host: fallback.test:{listen_port}\r\n\r\n"
                ).encode("ascii")
                status, _, body = await _send_raw_proxy_request(proxy.port, req)
                assert status == 200
                assert body == b"fallback-ok"
                assert resolver_calls == 1
                assert listener.connection_count == 1
                assert len(proxy.decisions) == 1
                assert proxy.decisions[0].allowed is True
                assert proxy.decisions[0].resolved_ip == "127.0.0.1"
        finally:
            await listener.stop()

    asyncio.run(_run())


def test_proxy_connection_fallback_bounds_per_address_and_total_attempts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.scanner.egress_proxy as egress_proxy_module

    async def _run() -> None:
        attempts: list[tuple[str, float]] = []

        async def fake_connect(ip_str: str, port: int, *, timeout_s: float):
            attempts.append((ip_str, timeout_s))
            await asyncio.sleep(timeout_s)
            raise TimeoutError("simulated connect timeout")

        monkeypatch.setattr(egress_proxy_module, "_connect_pinned_ip", fake_connect)

        async def resolver(host: str, port: int) -> list[tuple]:
            return _make_addrinfo(["127.0.0.2", "127.0.0.3", "127.0.0.4"], port)

        async with EgressProxy(
            allow_localhost=True,
            allowed_hosts=("timeout.test",),
            allowed_port=8001,
            resolver=resolver,
            connect_timeout_s=0.05,
            connect_total_timeout_s=0.12,
        ) as proxy:
            assert proxy.port is not None
            req = (
                b"GET http://timeout.test:8001/ HTTP/1.1\r\n"
                b"Host: timeout.test:8001\r\n\r\n"
            )
            status, hdrs, _ = await _send_raw_proxy_request(proxy.port, req)
            assert status == 502
            assert hdrs["x-proxy-block-reason"] == BlockReason.UPSTREAM_CONNECT_FAILED.value
            assert [ip for ip, _ in attempts] == ["127.0.0.2", "127.0.0.3", "127.0.0.4"]
            assert all(timeout <= 0.05 + 1e-6 for _, timeout in attempts)
            assert proxy.decisions[-1].allowed is False
            assert proxy.decisions[-1].reason == BlockReason.UPSTREAM_CONNECT_FAILED.value

    asyncio.run(_run())


def test_proxy_refused_request_never_attempts_fallback_connections() -> None:
    async def _run() -> None:
        listener = RecordingTcpListener(host="127.0.0.1", mode="http_ok", body=b"never")
        listen_port = await listener.start()

        async def resolver(host: str, port: int) -> list[tuple]:
            return _make_addrinfo(["127.0.0.1"], port)

        try:
            async with EgressProxy(allow_localhost=False, resolver=resolver) as proxy:
                assert proxy.port is not None
                req = (
                    f"GET http://blocked.test:{listen_port}/ HTTP/1.1\r\n"
                    f"Host: blocked.test:{listen_port}\r\n\r\n"
                ).encode("ascii")
                status, _, _ = await _send_raw_proxy_request(proxy.port, req)
                assert status == 403
                assert listener.connection_count == 0
                assert all(not d.allowed for d in proxy.decisions)
        finally:
            await listener.stop()

    asyncio.run(_run())


def test_fixture_hostname_resolving_to_private_ip_is_rejected_by_real_policy() -> None:
    async def _run() -> None:
        async def evil_local_resolver(host: str, port: int) -> list[tuple]:
            return _make_addrinfo(["10.0.0.99"], port)

        async with EgressProxy(
            allow_localhost=True,
            allowed_hosts=("localhost",),
            allowed_port=8001,
            resolver=evil_local_resolver,
        ) as proxy:
            assert proxy.port is not None
            req = b"GET http://localhost:8001/ HTTP/1.1\r\nHost: localhost:8001\r\n\r\n"
            status, hdrs, _ = await _send_raw_proxy_request(proxy.port, req)
            assert status == 403
            assert hdrs["x-proxy-block-reason"] == BlockReason.NON_LOOPBACK_FIXTURE_IP.value

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Port Policy & Fixture Mode
# ---------------------------------------------------------------------------


def test_public_port_policy_strict_80_http_and_443_connect() -> None:
    async def _run() -> None:
        async def never_called_resolver(host: str, port: int) -> list[tuple]:
            raise AssertionError("Resolver should not run for disallowed port")

        async with EgressProxy(allow_localhost=False, resolver=never_called_resolver) as proxy:
            assert proxy.port is not None

            for req in (
                b"GET http://example.com:443/ HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
                b"GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
                b"CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n",
                b"CONNECT example.com:8443 HTTP/1.1\r\nHost: example.com:8443\r\n\r\n",
            ):
                status, hdrs, _ = await _send_raw_proxy_request(proxy.port, req)
                assert status == 403
                assert hdrs["x-proxy-block-reason"] == BlockReason.PORT_NOT_ALLOWED.value

    asyncio.run(_run())


def test_fixture_mode_allows_fixture_http_and_refuses_other_local_port_and_connect() -> None:
    async def _run() -> None:
        allowed_listener = RecordingTcpListener(host="127.0.0.1", mode="http_ok", body=b"fixture-ok")
        other_listener = RecordingTcpListener(host="127.0.0.1", mode="http_ok", body=b"other-port")
        allowed_port = await allowed_listener.start()
        other_port = await other_listener.start()
        try:
            async with EgressProxy(
                allow_localhost=True,
                allowed_hosts=("127.0.0.1", "::1", "localhost"),
                allowed_port=allowed_port,
            ) as proxy:
                assert proxy.port is not None

                # Allowed fixture HTTP
                ok_req = (
                    f"GET http://127.0.0.1:{allowed_port}/page HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{allowed_port}\r\n\r\n"
                ).encode("ascii")
                status, _, body = await _send_raw_proxy_request(proxy.port, ok_req)
                assert status == 200
                assert body == b"fixture-ok"
                assert allowed_listener.connection_count == 1

                # Refused different local port
                bad_port_req = (
                    f"GET http://127.0.0.1:{other_port}/page HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{other_port}\r\n\r\n"
                ).encode("ascii")
                b_status, b_hdrs, _ = await _send_raw_proxy_request(proxy.port, bad_port_req)
                assert b_status == 403
                assert b_hdrs["x-proxy-block-reason"] == BlockReason.PORT_NOT_ALLOWED.value
                assert other_listener.connection_count == 0

                # Refused CONNECT to fixture port (fixture mode only allows plain HTTP by default)
                conn_req = (
                    f"CONNECT 127.0.0.1:{allowed_port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{allowed_port}\r\n\r\n"
                ).encode("ascii")
                c_status, c_hdrs, _ = await _send_raw_proxy_request(proxy.port, conn_req)
                assert c_status == 403
                assert c_hdrs["x-proxy-block-reason"] == BlockReason.PORT_NOT_ALLOWED.value
                assert allowed_listener.connection_count == 1
        finally:
            await allowed_listener.stop()
            await other_listener.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. Bracketed IPv6 Targets
# ---------------------------------------------------------------------------


def test_bracketed_ipv6_http_and_connect_targets() -> None:
    async def _run() -> None:
        try:
            v6_http = RecordingTcpListener(host="::1", mode="http_ok", body=b"v6-http")
            v6_port = await v6_http.start()
        except OSError:
            pytest.skip("IPv6 loopback ::1 unavailable in test environment")
            return

        v6_echo = RecordingTcpListener(host="::1", mode="echo")
        v6_echo_port = await v6_echo.start()
        try:
            # Allowed plain HTTP to [::1]:v6_port
            async with EgressProxy(
                allow_localhost=True,
                allowed_hosts=("::1",),
                allowed_port=v6_port,
            ) as proxy:
                assert proxy.port is not None
                req = (
                    f"GET http://[::1]:{v6_port}/v6 HTTP/1.1\r\n"
                    f"Host: [::1]:{v6_port}\r\n\r\n"
                ).encode("ascii")
                status, _, body = await _send_raw_proxy_request(proxy.port, req)
                assert status == 200
                assert body == b"v6-http"
                assert v6_http.connection_count == 1

            # Allowed CONNECT to [::1]:v6_echo_port when allow_fixture_connect=True
            async with EgressProxy(
                allow_localhost=True,
                allowed_hosts=("::1",),
                allowed_port=v6_echo_port,
                allow_fixture_connect=True,
            ) as proxy:
                assert proxy.port is not None
                reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
                try:
                    writer.write(
                        f"CONNECT [::1]:{v6_echo_port} HTTP/1.1\r\n"
                        f"Host: [::1]:{v6_echo_port}\r\n\r\n".encode("ascii")
                    )
                    await writer.drain()
                    resp_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
                    assert resp_head.startswith(b"HTTP/1.1 200 ")
                    writer.write(b"ping-v6")
                    await writer.drain()
                    echoed = await asyncio.wait_for(reader.readexactly(7), timeout=2.0)
                    assert echoed == b"ping-v6"
                finally:
                    writer.close()
                    await writer.wait_closed()
        finally:
            await v6_http.stop()
            await v6_echo.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 5. Smuggling / Framing / Methods / Host Mismatch / Header Injection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_req", "expected_status", "expected_reason"),
    [
        (
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
            b"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
            400,
            BlockReason.AMBIGUOUS_FRAMING,
        ),
        (
            b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
            b"Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
            400,
            BlockReason.AMBIGUOUS_FRAMING,
        ),
        (
            b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
            b"Content-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
            400,
            BlockReason.AMBIGUOUS_FRAMING,
        ),
        (
            b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            400,
            BlockReason.UNSUPPORTED_TRANSFER_ENCODING,
        ),
        (
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
            b"Content-Length: 0\r\n\r\n",
            400,
            BlockReason.AMBIGUOUS_FRAMING,
        ),
        (
            b"TRACE http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
            403,
            BlockReason.METHOD_NOT_ALLOWED,
        ),
        (
            b"GET http://example.com/ HTTP/1.1\r\nHost: evil.example.com\r\n\r\n",
            400,
            BlockReason.HOST_MISMATCH,
        ),
        (
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
            400,
            BlockReason.HOST_MISMATCH,
        ),
        (
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
            b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            403,
            BlockReason.WEBSOCKET_BLOCKED,
        ),
        (
            b"GET ws://example.com/ws HTTP/1.1\r\nHost: example.com\r\n\r\n",
            403,
            BlockReason.WEBSOCKET_BLOCKED,
        ),
    ],
)
def test_smuggling_methods_host_mismatch_and_websockets(
    raw_req: bytes,
    expected_status: int,
    expected_reason: BlockReason,
) -> None:
    async def _run() -> None:
        async with EgressProxy(allow_localhost=False) as proxy:
            assert proxy.port is not None
            status, hdrs, _ = await _send_raw_proxy_request(proxy.port, raw_req)
            assert status == expected_status
            assert hdrs.get("x-proxy-block-reason") == expected_reason.value

    asyncio.run(_run())


def test_crlf_in_hostname_cannot_inject_response_headers() -> None:
    async def _run() -> None:
        async with EgressProxy(allow_localhost=False) as proxy:
            assert proxy.port is not None
            for payload in (
                b"GET http://evil.com\nX-Injected: pwned/ HTTP/1.1\r\nHost: evil.com\r\n\r\n",
                b"GET http://evil.com%0d%0aX-Injected:pwned/ HTTP/1.1\r\nHost: evil.com\r\n\r\n",
                b"CONNECT evil.com\nX-Injected:pwned:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n",
            ):
                reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
                try:
                    writer.write(payload)
                    await writer.drain()
                    raw = await asyncio.wait_for(reader.read(), timeout=2.0)
                finally:
                    writer.close()
                    await writer.wait_closed()

                head, _, body = raw.partition(b"\r\n\r\n")
                head_str = head.decode("latin-1")
                assert "X-Injected" not in head_str
                assert "pwned" not in head_str
                assert "pwned" not in body.decode("latin-1")
                assert "X-Proxy-Block-Reason:" in head_str
                reason_line = [
                    line for line in head_str.split("\r\n") if line.startswith("X-Proxy-Block-Reason:")
                ][0]
                code = reason_line.split(":", 1)[1].strip()
                assert code in {r.value for r in BlockReason}

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 6. Decision Log Bounds & Sanitization
# ---------------------------------------------------------------------------


def test_decision_log_strips_queries_paths_credentials_and_caps_at_10000() -> None:
    async def _run() -> None:
        listener = RecordingTcpListener(host="127.0.0.1", mode="http_ok", body=b"ok")
        listen_port = await listener.start()
        try:
            async with EgressProxy(
                allow_localhost=True,
                allowed_hosts=("127.0.0.1",),
                allowed_port=listen_port,
            ) as proxy:
                assert proxy.port is not None
                assert DEFAULT_MAX_DECISION_LOG == 10_000

                # Allowed request with path and sensitive query string
                allowed_req = (
                    f"GET http://127.0.0.1:{listen_port}/secret/path?token=supersecret&key=123 HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{listen_port}\r\n\r\n"
                ).encode("ascii")
                status_ok, _, _ = await _send_raw_proxy_request(proxy.port, allowed_req)
                assert status_ok == 200

                # Blocked request with credentials, path, and query string
                blocked_req = (
                    b"GET http://alice:hunter2@example.com/admin/keys?auth=secret999 HTTP/1.1\r\n"
                    b"Host: example.com\r\n\r\n"
                )
                status_blk, _, _ = await _send_raw_proxy_request(proxy.port, blocked_req)
                assert status_blk == 403

                assert len(proxy.decisions) == 2
                for entry in proxy.decisions:
                    serialized = str(asdict(entry))
                    for forbidden in ("alice", "hunter2", "/secret/path", "/admin/keys", "supersecret", "secret999", "token=", "auth="):
                        assert forbidden not in serialized

                # Verify 10,000-entry deque eviction keeps only the last 10,000 entries
                proxy.clear_decisions()
                for idx in range(10_050):
                    proxy._record_decision(
                        allowed=False,
                        method="GET",
                        host=f"h{idx}.example.com",
                        port=80,
                        resolved_ip=None,
                        reason=BlockReason.PORT_NOT_ALLOWED.value,
                    )
                assert len(proxy.decisions) == 10_000
                assert proxy.decisions[0].host == "h50.example.com"
                assert proxy.decisions[-1].host == "h10049.example.com"
        finally:
            await listener.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 7. Safety Limits (Header Cap, Idle Timeout, Tunnel Lifetime, Size Caps, Conn Cap, Shutdown)
# ---------------------------------------------------------------------------


def test_oversized_header_and_http_request_response_size_caps() -> None:
    async def _run() -> None:
        large_listener = RecordingTcpListener(
            host="127.0.0.1",
            mode="http_ok",
            body=b"A" * 500,
        )
        stream_listener = RecordingTcpListener(
            host="127.0.0.1",
            mode="http_stream_no_cl",
            body=b"B" * 500,
        )
        p_large = await large_listener.start()
        p_stream = await stream_listener.start()
        try:
            async with EgressProxy(
                allow_localhost=True,
                allowed_hosts=("127.0.0.1",),
                allowed_port=p_large,
                max_header_bytes=256,
                max_http_request_bytes=200,
                max_http_response_bytes=150,
            ) as proxy:
                assert proxy.port is not None

                # Oversized request header -> 431
                big_hdr = b"X-Pad: " + (b"x" * 300) + b"\r\n"
                req_big_hdr = (
                    f"GET http://127.0.0.1:{p_large}/ HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{p_large}\r\n".encode("ascii")
                    + big_hdr
                    + b"\r\n"
                )
                s1, h1, _ = await _send_raw_proxy_request(proxy.port, req_big_hdr)
                assert s1 == 431
                assert h1["x-proxy-block-reason"] == BlockReason.HEADER_TOO_LARGE.value

                # Oversized request body (>200 bytes total) -> 413 without touching upstream
                req_big_body = (
                    f"POST http://127.0.0.1:{p_large}/upload HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{p_large}\r\n"
                    "Content-Length: 250\r\n\r\n"
                ).encode("ascii") + (b"z" * 250)
                s2, h2, _ = await _send_raw_proxy_request(proxy.port, req_big_body)
                assert s2 == 413
                assert h2["x-proxy-block-reason"] == BlockReason.PAYLOAD_TOO_LARGE.value
                assert large_listener.connection_count == 0

                # Oversized response with Content-Length -> 502 RESPONSE_TOO_LARGE
                req_ok = (
                    f"GET http://127.0.0.1:{p_large}/big HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{p_large}\r\n\r\n"
                ).encode("ascii")
                s3, h3, _ = await _send_raw_proxy_request(proxy.port, req_ok)
                assert s3 == 502
                assert h3["x-proxy-block-reason"] == BlockReason.RESPONSE_TOO_LARGE.value

            # Streaming response without Content-Length exceeding max_http_response_bytes is truncated/aborted
            async with EgressProxy(
                allow_localhost=True,
                allowed_hosts=("127.0.0.1",),
                allowed_port=p_stream,
                max_http_response_bytes=150,
            ) as proxy2:
                assert proxy2.port is not None
                req_stream = (
                    f"GET http://127.0.0.1:{p_stream}/stream HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{p_stream}\r\n\r\n"
                ).encode("ascii")
                _, _, body = await _send_raw_proxy_request(proxy2.port, req_stream)
                assert len(body) < 500
        finally:
            await large_listener.stop()
            await stream_listener.stop()

    asyncio.run(_run())


def test_idle_timeout_tunnel_lifetime_connection_cap_and_clean_shutdown() -> None:
    async def _run() -> None:
        echo_listener = RecordingTcpListener(host="127.0.0.1", mode="echo")
        echo_port = await echo_listener.start()
        try:
            # 1. Idle timeout closes stalled client
            async with EgressProxy(
                allow_localhost=True,
                allowed_hosts=("127.0.0.1",),
                allowed_port=echo_port,
                allow_fixture_connect=True,
                idle_timeout_s=0.15,
            ) as proxy:
                assert proxy.port is not None
                r_idle, w_idle = await asyncio.open_connection("127.0.0.1", proxy.port)
                w_idle.write(b"GET http://127.0.0.1")  # incomplete headers
                await w_idle.drain()
                eof = await asyncio.wait_for(r_idle.read(), timeout=1.0)
                assert eof == b""
                w_idle.close()
                await w_idle.wait_closed()

            # 2. Maximum tunnel lifetime terminates even an active CONNECT tunnel
            async with EgressProxy(
                allow_localhost=True,
                allowed_hosts=("127.0.0.1",),
                allowed_port=echo_port,
                allow_fixture_connect=True,
                idle_timeout_s=2.0,
                max_tunnel_lifetime_s=0.25,
            ) as proxy:
                assert proxy.port is not None
                r_tun, w_tun = await asyncio.open_connection("127.0.0.1", proxy.port)
                w_tun.write(
                    f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{echo_port}\r\n\r\n".encode("ascii")
                )
                await w_tun.drain()
                head = await asyncio.wait_for(r_tun.readuntil(b"\r\n\r\n"), timeout=1.0)
                assert head.startswith(b"HTTP/1.1 200 ")

                # Keep sending pings past 0.25s lifetime; tunnel must close
                closed = False
                for _ in range(10):
                    try:
                        w_tun.write(b"x")
                        await w_tun.drain()
                        chunk = await asyncio.wait_for(r_tun.read(1), timeout=0.5)
                        if not chunk:
                            closed = True
                            break
                        await asyncio.sleep(0.05)
                    except (OSError, EOFError, ConnectionError):
                        closed = True
                        break
                assert closed is True
                w_tun.close()
                await w_tun.wait_closed()

            # 3. Connection cap + clean shutdown while tunnels are open
            proxy_cap = EgressProxy(
                allow_localhost=True,
                allowed_hosts=("127.0.0.1",),
                allowed_port=echo_port,
                allow_fixture_connect=True,
                max_concurrent_connections=2,
                idle_timeout_s=5.0,
                max_tunnel_lifetime_s=10.0,
            )
            p_port = await proxy_cap.start()
            open_clients: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
            try:
                for _ in range(2):
                    r, w = await asyncio.open_connection("127.0.0.1", p_port)
                    w.write(
                        f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{echo_port}\r\n\r\n".encode("ascii")
                    )
                    await w.drain()
                    head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=1.0)
                    assert head.startswith(b"HTTP/1.1 200 ")
                    open_clients.append((r, w))

                # 3rd concurrent connection exceeds cap -> 503
                s3, h3, _ = await _send_raw_proxy_request(
                    p_port,
                    f"GET http://127.0.0.1:{echo_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode("ascii"),
                )
                assert s3 == 503
                assert h3["x-proxy-block-reason"] == BlockReason.CONNECTION_LIMIT_REACHED.value
            finally:
                # Stop proxy while the 2 tunnels are still open; verify clean shutdown
                await proxy_cap.stop()
                assert proxy_cap.is_running is False
                assert proxy_cap.port is None
                assert proxy_cap.active_connection_count == 0
                assert len(proxy_cap._active_writers) == 0

                for r, w in open_clients:
                    eof = await asyncio.wait_for(r.read(), timeout=1.0)
                    assert eof == b""
                    w.close()
                    await w.wait_closed()

                # Verify no proxy tasks remain in event loop
                remaining_proxy_tasks = [
                    t
                    for t in asyncio.all_tasks()
                    if t is not asyncio.current_task() and "_handle_client" in repr(t.get_coro())
                ]
                assert remaining_proxy_tasks == []
        finally:
            await echo_listener.stop()

    asyncio.run(_run())
