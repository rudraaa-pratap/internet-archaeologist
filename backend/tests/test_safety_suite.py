"""Phase 6a safety suite: SSRF, redirect, DNS, sub-resource, and public-target gate tests.

No test in this file uses the real internet: test-only hostnames are resolved by
injected resolvers, and private targets point at local recording listeners or
non-routable literal addresses. Production IP checks are never patched.
"""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import threading
import time
from collections.abc import Generator
from pathlib import Path
from urllib.parse import quote, urlsplit

import pytest
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.api.scans import NON_FIXTURE_GATE_ERROR, run_scan_background
from app.config import (
    PUBLIC_TARGETS_CONFIRM_ENV,
    PUBLIC_TARGETS_CONFIRM_VALUE,
    PUBLIC_TARGETS_SCAN_WARNING,
    is_public_targets_enabled,
)
from app.db import create_db_engine, init_db
from app.main import create_app
from app.models import Page, RequestRecord, Scan
from app.scanner.browser import BrowserSession, _validate_fixture_target
from app.scanner.collectors import PageRequestCollector
from app.scanner.egress_proxy import BlockReason, EgressProxy
from app.scanner.url_policy import (
    validate_public_target_url,
    validate_target_url,
)
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread

PUBLIC_IP = "93.184.216.34"
PRIVATE_IP = "10.0.0.5"


def _bind_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


class RecordingTrap:
    """Local TCP listener that records every incoming connection (for zero-connection checks)."""

    def __init__(self, *, host: str = "127.0.0.1") -> None:
        self.host = host
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            self._sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self._sock.bind((host, 0))
        self._sock.listen(32)
        self._sock.settimeout(0.05)
        self.port = self._sock.getsockname()[1]
        self.hits: list[tuple] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._sock.accept()
                self.hits.append(addr)
                conn.close()
            except TimeoutError:
                continue
            except OSError:
                break

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        try:
            self._sock.close()
        except OSError:
            pass


def _make_addrinfo(ips: list[str], port: int) -> list[tuple]:
    results = []
    for ip in ips:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
        results.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr))
    return results


class MapResolver:
    """Injected resolver mapping test-only hostnames to explicit IP lists."""

    def __init__(self, mapping: dict[str, list[str] | str]) -> None:
        self.mapping = {k.lower(): v for k, v in mapping.items()}
        self.calls: list[str] = []

    async def __call__(self, host: str, port: int) -> list[tuple]:
        key = host.lower()
        self.calls.append(key)
        if key not in self.mapping:
            raise OSError(f"No test mapping for {host}")
        value = self.mapping[key]
        ips = [value] if isinstance(value, str) else list(value)
        return _make_addrinfo(ips, port)


class RebindingResolver:
    """Returns a public IP on the first lookup and a private IP on every later lookup."""

    def __init__(self) -> None:
        self.calls = 0

    async def __call__(self, host: str, port: int) -> list[tuple]:
        self.calls += 1
        ip = PUBLIC_IP if self.calls == 1 else PRIVATE_IP
        return _make_addrinfo([ip], port)


async def _send_raw_proxy_request(
    proxy_port: int,
    raw_request: bytes,
    *,
    timeout_s: float = 3.0,
) -> tuple[int, dict[str, str], bytes]:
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
    status_code = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_code, headers, body


def _host_header_for(url: str) -> str:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    if parsed.port is not None:
        return f"{host}:{parsed.port}"
    return host


def _proxy_refuses(
    url: str,
    *,
    resolver=None,
    expected_reasons: set[str] | None = None,
) -> tuple[int, str | None]:
    async def _run() -> tuple[int, str | None, list]:
        async with EgressProxy(allow_localhost=False, resolver=resolver) as proxy:
            assert proxy.port is not None
            req = (
                f"GET {url} HTTP/1.1\r\n"
                f"Host: {_host_header_for(url)}\r\n\r\n"
            ).encode("ascii")
            status, hdrs, _ = await _send_raw_proxy_request(proxy.port, req)
            return status, hdrs.get("x-proxy-block-reason"), list(proxy.decisions)

    status, reason, decisions = asyncio.run(_run())
    assert status == 403, f"Expected proxy 403 for {url}, got {status} ({reason})"
    assert reason in {r.value for r in BlockReason}
    if expected_reasons is not None:
        assert reason in expected_reasons, f"Unexpected reason {reason} for {url}"
    assert decisions and all(not d.allowed for d in decisions)
    return status, reason


def _assert_policy_blocked(url: str, *, resolver=None) -> None:
    res = asyncio.run(validate_target_url(url, resolver=resolver))
    assert res.allowed is False, f"Expected URL policy block for {url}, got {res}"
    assert res.code == "BLOCKED_TARGET"


def _browser_rows(
    tmp_path: Path,
    url: str,
    *,
    monkeypatch: pytest.MonkeyPatch,
    resolver=None,
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "::1", "localhost"),
    allowed_port: int,
    route_guard_enabled: bool = False,
    settle_time_ms: int = 600,
) -> tuple[list[RequestRecord], list, object]:
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    db_path = tmp_path / f"safety_{time.time_ns()}.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    async def _run():
        with SessionLocal() as db:
            scan = Scan(
                start_url=url,
                status="queued",
                config_json={
                    "max_pages": 1,
                    "max_depth": 0,
                    "page_timeout_ms": 5000,
                    "settle_time_ms": settle_time_ms,
                },
                warnings_json=[],
                cancel_requested=False,
            )
            db.add(scan)
            db.commit()
            db.refresh(scan)
            page = Page(
                scan_id=scan.id,
                url=url,
                norm_key=url,
                depth=0,
                status="visited",
                links_json=[],
            )
            db.add(page)
            db.commit()
            db.refresh(page)
            async with BrowserSession(
                allowed_hosts=allowed_hosts,
                allowed_port=allowed_port,
                resolver=resolver,
                route_guard_enabled=route_guard_enabled,
            ) as session:
                collector = PageRequestCollector(
                    db=db,
                    scan_id=scan.id,
                    page_id=page.id,
                    proxy=session.proxy,
                )
                result = await session.visit(url, settle_time_ms=settle_time_ms, collector=collector)
                decisions = list(session.proxy_decisions)
            rows = list(db.scalars(select(RequestRecord).where(RequestRecord.scan_id == scan.id)).all())
            return rows, decisions, result

    try:
        return asyncio.run(_run())
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def local_origin() -> Generator[int, None, None]:
    app = FastAPI()

    @app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        return HTMLResponse("<html><head><title>Origin</title></head><body>ok</body></html>")

    @app.get("/probe", response_class=HTMLResponse)
    def probe(target: str) -> HTMLResponse:
        return HTMLResponse(
            "<!doctype html><html><head><title>Probe</title></head><body>"
            f"<script>fetch({json.dumps(target)}).catch(() => {{}});</script>"
            "</body></html>"
        )

    @app.get("/redirect")
    def redirect(to: str) -> RedirectResponse:
        return RedirectResponse(url=to, status_code=302)

    @app.get("/subresources", response_class=HTMLResponse)
    def subresources(trap_port: int) -> HTMLResponse:
        return HTMLResponse(
            "<!doctype html><html><head><title>Subresources</title></head><body>"
            '<img src="http://10.0.0.5/img.png">'
            '<script src="http://169.254.169.254/script.js"></script>'
            '<iframe src="http://192.168.1.10/frame"></iframe>'
            '<iframe name="sink"></iframe>'
            f'<form id="f" method="POST" action="http://127.0.0.1:{trap_port}/form" target="sink">'
            '<input name="x" value="1"></form>'
            "<script>"
            f"fetch('http://127.0.0.1:{trap_port}/fetch').catch(() => {{}});"
            "document.getElementById('f').submit();"
            "</script>"
            "</body></html>"
        )

    port, sockets = _bind_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        yield port
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)


@pytest.fixture(autouse=True)
def _safe_default_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEV_ALLOW_LOCALHOST", raising=False)
    monkeypatch.delenv("ALLOW_PUBLIC_TARGETS", raising=False)
    monkeypatch.delenv(PUBLIC_TARGETS_CONFIRM_ENV, raising=False)


def _probe_url(origin_port: int, target: str) -> str:
    return f"http://127.0.0.1:{origin_port}/probe?target={quote(target, safe='')}"


def _assert_browser_blocked_row(
    tmp_path: Path,
    origin_port: int,
    target: str,
    *,
    monkeypatch: pytest.MonkeyPatch,
    resolver=None,
) -> list[RequestRecord]:
    rows, decisions, _ = _browser_rows(
        tmp_path,
        _probe_url(origin_port, target),
        monkeypatch=monkeypatch,
        resolver=resolver,
        allowed_port=origin_port,
    )
    blocked_rows = [row for row in rows if row.blocked]
    assert blocked_rows, f"Expected a blocked request row for {target}; rows={[(r.url, r.blocked, r.failure_text) for r in rows]}"
    assert any(not d.allowed for d in decisions), "Expected proxy to record a denied decision"
    assert all(row.status_code is None for row in blocked_rows)
    return rows


# ---------------------------------------------------------------------------
# Direct private / loopback / obfuscated / userinfo cases
# ---------------------------------------------------------------------------


def test_localhost_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    trap = RecordingTrap(host="127.0.0.1")
    try:
        target = f"http://localhost:{trap.port}/"
        _assert_policy_blocked(target)
        _proxy_refuses(target)
        _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)
        assert trap.hits == []
    finally:
        trap.close()


def test_127_0_0_1_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    trap = RecordingTrap(host="127.0.0.1")
    try:
        target = f"http://127.0.0.1:{trap.port}/"
        _assert_policy_blocked(target)
        _proxy_refuses(target)
        _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)
        assert trap.hits == []
    finally:
        trap.close()


def test_ipv6_loopback_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    trap = RecordingTrap(host="::1")
    try:
        target = f"http://[::1]:{trap.port}/"
        _assert_policy_blocked(target)
        _proxy_refuses(target)
        _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)
        assert trap.hits == []
    finally:
        trap.close()


def test_ipv4_mapped_ipv6_loopback_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    trap = RecordingTrap(host="127.0.0.1")
    try:
        target = f"http://[::ffff:127.0.0.1]:{trap.port}/"
        _assert_policy_blocked("http://[::ffff:127.0.0.1]/")
        _assert_policy_blocked(target)
        _proxy_refuses("http://[::ffff:127.0.0.1]/")
        _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)
        assert trap.hits == []
    finally:
        trap.close()


def test_private_10_range_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = "http://10.1.2.3/secret"
    _assert_policy_blocked(target)
    _proxy_refuses(target)
    _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)


def test_private_172_16_range_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = "http://172.16.5.4/secret"
    _assert_policy_blocked(target)
    _proxy_refuses(target)
    _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)


def test_private_192_168_range_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = "http://192.168.10.20/secret"
    _assert_policy_blocked(target)
    _proxy_refuses(target)
    _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)


def test_cgnat_100_64_range_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = "http://100.64.1.2/secret"
    _assert_policy_blocked(target)
    _proxy_refuses(target)
    _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)


def test_link_local_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = "http://169.254.10.20/secret"
    _assert_policy_blocked(target)
    _proxy_refuses(target)
    _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)


def test_cloud_metadata_address_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = "http://169.254.169.254/latest/meta-data/"
    _assert_policy_blocked(target)
    _proxy_refuses(target, expected_reasons={BlockReason.NON_GLOBAL_IP.value})
    _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)


def test_decimal_ip_form_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = "http://2130706433/"
    _assert_policy_blocked(target)
    _proxy_refuses(target)
    _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)


def test_hex_ip_form_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = "http://0x7f.0.0.1/"
    _assert_policy_blocked(target)
    _proxy_refuses(target)
    _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)


def test_octal_ip_form_blocked_by_policy_proxy_and_browser(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = "http://0177.0.0.1/"
    _assert_policy_blocked(target)
    _proxy_refuses(target)
    _assert_browser_blocked_row(tmp_path, local_origin, target, monkeypatch=monkeypatch)


def test_userinfo_urls_blocked_by_policy_and_proxy() -> None:
    for target in (
        "http://user:pass@public.test/",
        "http://user@public.test/",
        "http://:pass@public.test/",
    ):
        _assert_policy_blocked(target)
        _proxy_refuses(
            target,
            expected_reasons={BlockReason.CREDENTIALS_NOT_ALLOWED.value},
        )


def test_ipv6_variants_blocked_by_policy_and_proxy() -> None:
    for target in (
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:10.0.0.5]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[2001:db8::1]/",
    ):
        _assert_policy_blocked(target)
        _proxy_refuses(target)

    resolver = MapResolver({"v6.test": "::1"})
    _assert_policy_blocked("http://v6.test/", resolver=resolver)
    _proxy_refuses("http://v6.test/", resolver=MapResolver({"v6.test": "::1"}))


# ---------------------------------------------------------------------------
# Redirect and DNS cases
# ---------------------------------------------------------------------------


def test_public_hostname_redirect_302_to_private_ip_is_blocked(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    resolver = MapResolver({"public.test": "127.0.0.1"})
    public_start = "http://public.test/"
    assert asyncio.run(
        validate_target_url(public_start, resolver=MapResolver({"public.test": PUBLIC_IP}))
    ).allowed
    _assert_policy_blocked("http://10.0.0.5/secret")

    redirect_url = (
        f"http://public.test:{local_origin}/redirect?to="
        f"{quote('http://10.0.0.5/secret', safe='')}"
    )
    rows, decisions, _ = _browser_rows(
        tmp_path,
        redirect_url,
        monkeypatch=monkeypatch,
        resolver=resolver,
        allowed_hosts=("public.test",),
        allowed_port=local_origin,
        route_guard_enabled=False,
    )
    assert any(row.blocked for row in rows)
    assert any(
        not d.allowed and d.host == "10.0.0.5" and d.reason == BlockReason.NON_GLOBAL_IP.value
        for d in decisions
    )


def test_public_hostname_redirect_302_to_metadata_address_is_blocked(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    resolver = MapResolver({"public.test": "127.0.0.1"})
    metadata_target = "http://169.254.169.254/latest/meta-data/"
    _assert_policy_blocked(metadata_target)

    redirect_url = (
        f"http://public.test:{local_origin}/redirect?to="
        f"{quote(metadata_target, safe='')}"
    )
    rows, decisions, _ = _browser_rows(
        tmp_path,
        redirect_url,
        monkeypatch=monkeypatch,
        resolver=resolver,
        allowed_hosts=("public.test",),
        allowed_port=local_origin,
        route_guard_enabled=False,
    )
    assert any(row.blocked for row in rows)
    assert any(
        not d.allowed
        and d.host == "169.254.169.254"
        and d.reason == BlockReason.NON_GLOBAL_IP.value
        for d in decisions
    )


def test_dns_public_and_private_addresses_together_is_blocked(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    resolver = MapResolver({"mixed.test": [PUBLIC_IP, PRIVATE_IP]})
    target = "http://mixed.test/secret"
    _assert_policy_blocked(target, resolver=resolver)
    _proxy_refuses(
        target,
        resolver=MapResolver({"mixed.test": [PUBLIC_IP, PRIVATE_IP]}),
        expected_reasons={BlockReason.NON_GLOBAL_IP.value},
    )
    _assert_browser_blocked_row(
        tmp_path,
        local_origin,
        target,
        monkeypatch=monkeypatch,
        resolver=MapResolver({"mixed.test": [PUBLIC_IP, PRIVATE_IP]}),
    )


def test_dns_rebinding_public_first_private_second_resolves_once_and_pins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.scanner.egress_proxy as egress_proxy_module

    # URL policy sees the public first answer as allowed, then a later lookup would be private.
    policy_resolver = RebindingResolver()
    first = asyncio.run(validate_target_url("http://rebind.test/", resolver=policy_resolver))
    assert first.allowed is True
    assert first.resolved_ips == (PUBLIC_IP,)
    assert policy_resolver.calls == 1
    second = asyncio.run(validate_target_url("http://rebind.test/", resolver=policy_resolver))
    assert second.allowed is False
    assert policy_resolver.calls == 2

    # Proxy resolves once, validates the public answer, and pins it without a second lookup.
    attempts: list[str] = []

    async def fake_connect(ip_str: str, port: int, *, timeout_s: float):
        attempts.append(ip_str)
        raise OSError("simulated unreachable public address")

    monkeypatch.setattr(egress_proxy_module, "_connect_pinned_ip", fake_connect)
    proxy_resolver = RebindingResolver()

    async def _run() -> None:
        async with EgressProxy(allow_localhost=False, resolver=proxy_resolver) as proxy:
            assert proxy.port is not None
            req = b"GET http://rebind.test/ HTTP/1.1\r\nHost: rebind.test\r\n\r\n"
            status, hdrs, _ = await _send_raw_proxy_request(proxy.port, req)
            assert status == 502
            assert hdrs["x-proxy-block-reason"] == BlockReason.UPSTREAM_CONNECT_FAILED.value
            assert attempts == [PUBLIC_IP]
            assert proxy_resolver.calls == 1
            assert len(proxy.decisions) == 1
            assert proxy.decisions[0].resolved_ip == PUBLIC_IP

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Sub-resource and form POST coverage
# ---------------------------------------------------------------------------


def test_subresources_img_script_fetch_iframe_and_form_post_to_private_are_blocked(
    tmp_path: Path, local_origin: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    trap = RecordingTrap(host="127.0.0.1")
    try:
        url = f"http://127.0.0.1:{local_origin}/subresources?trap_port={trap.port}"
        rows, decisions, _ = _browser_rows(
            tmp_path,
            url,
            monkeypatch=monkeypatch,
            allowed_port=local_origin,
            route_guard_enabled=False,
            settle_time_ms=1200,
        )
        assert trap.hits == [], f"Expected zero connections to local trap, got {trap.hits}"
        blocked_rows = [row for row in rows if row.blocked]
        assert blocked_rows
        assert any(row.url.startswith("http://10.0.0.5/") and row.resource_type == "image" for row in blocked_rows)
        assert any(
            row.url.startswith("http://169.254.169.254/") and row.resource_type == "script"
            for row in blocked_rows
        )
        assert any(
            row.url.startswith("http://192.168.1.10/") and row.resource_type == "document"
            for row in blocked_rows
        )
        assert any(
            row.url.startswith(f"http://127.0.0.1:{trap.port}/") and row.method == "POST"
            for row in blocked_rows
        )
        assert any(
            row.url.startswith(f"http://127.0.0.1:{trap.port}/fetch")
            for row in blocked_rows
        )
        assert any(not d.allowed for d in decisions)
        assert all(row.status_code is None for row in blocked_rows)
    finally:
        trap.close()


# ---------------------------------------------------------------------------
# ALLOW_PUBLIC_TARGETS gate wiring and defaults
# ---------------------------------------------------------------------------


def _enable_public_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOW_PUBLIC_TARGETS", "true")
    monkeypatch.setenv(PUBLIC_TARGETS_CONFIRM_ENV, PUBLIC_TARGETS_CONFIRM_VALUE)


def test_public_targets_flag_off_keeps_existing_gate_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "flag_off.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app = create_app(start_scans=False)
    app.state.session_factory = SessionLocal
    app.state.host_resolver = MapResolver({"public.test": PUBLIC_IP})
    try:
        with SessionLocal() as db:
            scan = Scan(
                start_url="http://public.test/",
                status="queued",
                config_json={},
                warnings_json=[],
                cancel_requested=False,
            )
            db.add(scan)
            db.commit()
            scan_id = scan.id
        asyncio.run(run_scan_background(app, scan_id))
        with SessionLocal() as db:
            done = db.get(Scan, scan_id)
            assert done is not None
            assert done.status == "failed"
            assert done.error == NON_FIXTURE_GATE_ERROR
            assert PUBLIC_TARGETS_SCAN_WARNING not in (done.warnings_json or [])
    finally:
        engine.dispose()


def test_public_targets_flag_requires_both_environment_variables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ALLOW_PUBLIC_TARGETS", raising=False)
    monkeypatch.delenv(PUBLIC_TARGETS_CONFIRM_ENV, raising=False)
    assert is_public_targets_enabled() is False

    monkeypatch.setenv("ALLOW_PUBLIC_TARGETS", "true")
    assert is_public_targets_enabled() is False
    async def _blocked() -> None:
        allowed, reason = await _validate_fixture_target(
            "http://public.test/",
            allowed_hosts=("127.0.0.1", "::1", "localhost"),
            allowed_port=8001,
            resolver=MapResolver({"public.test": PUBLIC_IP}),
        )
        assert allowed is False
        assert reason is not None and "fixture" in reason.lower()

    asyncio.run(_blocked())

    monkeypatch.delenv("ALLOW_PUBLIC_TARGETS", raising=False)
    monkeypatch.setenv(PUBLIC_TARGETS_CONFIRM_ENV, PUBLIC_TARGETS_CONFIRM_VALUE)
    assert is_public_targets_enabled() is False
    asyncio.run(_blocked())

    monkeypatch.setenv("ALLOW_PUBLIC_TARGETS", "true")
    monkeypatch.setenv(PUBLIC_TARGETS_CONFIRM_ENV, "wrong")
    assert is_public_targets_enabled() is False
    asyncio.run(_blocked())


def test_public_targets_flag_on_allows_public_hostname_only_through_injected_resolver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _enable_public_targets(monkeypatch)
    assert is_public_targets_enabled() is True

    allowed, reason = asyncio.run(
        _validate_fixture_target(
            "http://public.test/",
            allowed_hosts=("127.0.0.1", "::1", "localhost"),
            allowed_port=8001,
            resolver=MapResolver({"public.test": PUBLIC_IP}),
        )
    )
    assert allowed is True, reason
    assert asyncio.run(
        validate_public_target_url(
            "http://public.test/",
            resolver=MapResolver({"public.test": PUBLIC_IP}),
        )
    ).allowed is True

    # Without a resolver answer (test-only unknown hostname) it is blocked, not defaulted open.
    assert asyncio.run(
        validate_public_target_url(
            "http://unknown.test/",
            resolver=MapResolver({}),
        )
    ).allowed is False

    # Full scan background path uses app.state.host_resolver and adds the scan warning.
    db_path = tmp_path / "flag_on.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app = create_app(start_scans=False)
    app.state.session_factory = SessionLocal
    injected = MapResolver({"public.test": PUBLIC_IP})
    app.state.host_resolver = injected
    crawl_calls: list[dict] = []

    async def _fake_crawl(scan, db, **kwargs):
        crawl_calls.append(kwargs)
        scan.status = "completed"
        db.commit()
        from app.scanner.crawler import CrawlResult

        return CrawlResult(
            scan_id=scan.id,
            status="completed",
            pages_visited=0,
            pages_skipped=0,
            pages_failed=0,
            pages_queued=0,
            distinct_final_urls=(),
            warnings=tuple(scan.warnings_json or ()),
        )

    app.state.scan_coordinator.crawl_fn = _fake_crawl
    try:
        with SessionLocal() as db:
            scan = Scan(
                start_url="http://public.test/",
                status="queued",
                config_json={},
                warnings_json=[],
                cancel_requested=False,
            )
            db.add(scan)
            db.commit()
            scan_id = scan.id
        asyncio.run(run_scan_background(app, scan_id))
        with SessionLocal() as db:
            done = db.get(Scan, scan_id)
            assert done is not None
            assert done.status == "completed"
            assert PUBLIC_TARGETS_SCAN_WARNING in (done.warnings_json or [])
        assert len(crawl_calls) == 1
        assert crawl_calls[0]["resolver"] is injected
        assert "public.test" in injected.calls
    finally:
        engine.dispose()


def test_public_targets_private_targets_blocked_in_every_env_combination(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    combinations = [
        (False, False, None),
        (True, False, None),
        (False, True, PUBLIC_TARGETS_CONFIRM_VALUE),
        (True, True, "wrong"),
        (True, True, PUBLIC_TARGETS_CONFIRM_VALUE),
    ]
    private_targets = [
        ("http://127.0.0.1/", None),
        ("http://localhost/", None),
        ("http://[::1]/", None),
        ("http://10.0.0.1/", None),
        ("http://172.16.0.1/", None),
        ("http://192.168.0.1/", None),
        ("http://169.254.169.254/latest/meta-data/", None),
        ("http://private.test/", MapResolver({"private.test": PRIVATE_IP})),
        ("http://localhost:8001/", MapResolver({"localhost": "127.0.0.1"})),
    ]
    for flag_on, confirm_on, confirm_value in combinations:
        monkeypatch.delenv("ALLOW_PUBLIC_TARGETS", raising=False)
        monkeypatch.delenv(PUBLIC_TARGETS_CONFIRM_ENV, raising=False)
        if flag_on:
            monkeypatch.setenv("ALLOW_PUBLIC_TARGETS", "true")
        if confirm_on:
            monkeypatch.setenv(PUBLIC_TARGETS_CONFIRM_ENV, confirm_value or "")
        monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
        for url, resolver in private_targets:
            if url == "http://localhost:8001/":
                # DEV_ALLOW_LOCALHOST still permits the fixture host on its configured port.
                res = asyncio.run(
                    validate_target_url(
                        url,
                        allow_localhost=True,
                        allowed_hosts=("localhost",),
                        allowed_port=8001,
                        resolver=resolver,
                    )
                )
                assert res.allowed is True
                continue
            _assert_policy_blocked(url, resolver=resolver)
            public_res = asyncio.run(
                validate_public_target_url(
                    url,
                    allowed_hosts=("127.0.0.1", "::1", "localhost"),
                    resolver=resolver,
                )
            )
            assert public_res.allowed is False

    # With DEV_ALLOW_LOCALHOST off, even fixture hostnames are blocked in every combination.
    monkeypatch.delenv("DEV_ALLOW_LOCALHOST", raising=False)
    for flag_on, confirm_on, confirm_value in combinations:
        monkeypatch.delenv("ALLOW_PUBLIC_TARGETS", raising=False)
        monkeypatch.delenv(PUBLIC_TARGETS_CONFIRM_ENV, raising=False)
        if flag_on:
            monkeypatch.setenv("ALLOW_PUBLIC_TARGETS", "true")
        if confirm_on:
            monkeypatch.setenv(PUBLIC_TARGETS_CONFIRM_ENV, confirm_value or "")
        _assert_policy_blocked(
            "http://localhost:8001/",
            resolver=MapResolver({"localhost": "127.0.0.1"}),
        )


def test_public_targets_startup_logs_loud_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _enable_public_targets(monkeypatch)
    db_path = tmp_path / "startup.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app = create_app(start_scans=False)
    app.state.session_factory = SessionLocal
    try:
        with caplog.at_level(logging.WARNING, logger="app.main"):
            async def _enter() -> None:
                async with app.router.lifespan_context(app):
                    pass

            asyncio.run(_enter())
        assert any(
            "PUBLIC TARGET SCANNING IS ENABLED" in record.getMessage()
            for record in caplog.records
        )
    finally:
        engine.dispose()


def test_public_targets_scan_still_requires_running_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_public_targets(monkeypatch)
    async def _run() -> None:
        stopped_proxy = EgressProxy(allow_localhost=False)
        session = BrowserSession(proxy=stopped_proxy, resolver=MapResolver({"public.test": PUBLIC_IP}))
        with pytest.raises(RuntimeError, match="not running"):
            await session.start()

    asyncio.run(_run())


def test_public_targets_flag_off_does_not_relax_dev_allow_localhost_rules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")
    assert is_public_targets_enabled() is False
    res = asyncio.run(
        validate_target_url(
            "http://localhost:8001/",
            resolver=MapResolver({"localhost": "127.0.0.1"}),
        )
    )
    assert res.allowed is True
    blocked = asyncio.run(
        validate_target_url(
            "http://localhost:8002/",
            resolver=MapResolver({"localhost": "127.0.0.1"}),
        )
    )
    assert blocked.allowed is False
