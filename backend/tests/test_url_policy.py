"""Unit tests for target URL safety policy with mocked DNS (no internet access)."""

from __future__ import annotations

import asyncio
import socket

import pytest

from app.config import is_dev_allow_localhost
from app.scanner.url_policy import validate_target_url


def _fake_addrinfo_factory(mapping: dict[str, list[str]]):
    """Return a mock socket.getaddrinfo implementation backed by a static dict."""

    def _fake_getaddrinfo(host, port, *_args, **_kwargs):
        key = host.lower()
        if key not in mapping:
            raise socket.gaierror(f"Mock DNS failure for {host}")
        results = []
        for ip in mapping[key]:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sockaddr = (ip, port or 0, 0, 0) if family == socket.AF_INET6 else (ip, port or 0)
            results.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr))
        return results

    return _fake_getaddrinfo


@pytest.fixture
def mock_dns(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
    mapping: dict[str, list[str]] = {
        "example.com": ["93.184.216.34"],
        "localhost": ["127.0.0.1", "::1"],
        "dual.example.com": ["93.184.216.34", "10.0.0.5"],
        "dual-loopback.example.com": ["93.184.216.34", "127.0.0.1"],
        "evil-localhost.local": ["10.0.0.99"],
    }
    monkeypatch.setattr(socket, "getaddrinfo", _fake_addrinfo_factory(mapping))
    return mapping


def test_dev_allow_localhost_is_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DEV_ALLOW_LOCALHOST", raising=False)
    assert is_dev_allow_localhost() is False


def test_valid_public_url_allowed(mock_dns: dict[str, list[str]]) -> None:
    res = asyncio.run(validate_target_url("https://example.com/path?a=1"))
    assert res.allowed is True
    assert res.code is None
    assert res.resolved_ips == ("93.184.216.34",)


@pytest.mark.parametrize(
    ("url", "expected_code"),
    [
        ("file:///etc/passwd", "BLOCKED_TARGET"),
        ("ftp://example.com/file", "BLOCKED_TARGET"),
        ("javascript:alert(1)", "BLOCKED_TARGET"),
        ("http://localhost/", "BLOCKED_TARGET"),
        ("http://localhost:8001/", "BLOCKED_TARGET"),
        ("http://127.0.0.1/", "BLOCKED_TARGET"),
        ("http://127.0.0.1:8001/", "BLOCKED_TARGET"),
        ("http://[::1]/", "BLOCKED_TARGET"),
        ("http://[::1]:8001/", "BLOCKED_TARGET"),
        ("http://[::ffff:127.0.0.1]/", "BLOCKED_TARGET"),
        ("http://10.0.0.1/", "BLOCKED_TARGET"),
        ("http://10.255.255.254/", "BLOCKED_TARGET"),
        ("http://100.64.0.1/", "BLOCKED_TARGET"),
        ("http://169.254.169.254/latest/meta-data/", "BLOCKED_TARGET"),
        ("http://127.1/", "BLOCKED_TARGET"),
        ("http://0x7f.0.0.1/", "BLOCKED_TARGET"),
        ("http://0177.0.0.1/", "BLOCKED_TARGET"),
        ("http://2130706433/", "BLOCKED_TARGET"),
        ("http://user@example.com/", "BLOCKED_TARGET"),
        ("http://:password@example.com/", "BLOCKED_TARGET"),
        ("http://user:password@example.com/", "BLOCKED_TARGET"),
        ("http://dual.example.com/", "BLOCKED_TARGET"),
        ("http://dual-loopback.example.com/", "BLOCKED_TARGET"),
        ("https://unresolvable.invalid/", "BLOCKED_TARGET"),
        ("", "INVALID_URL"),
        ("not-a-url", "INVALID_URL"),
        ("http://", "INVALID_URL"),
        ("http://[::1", "INVALID_URL"),
        ("http://example.com:99999/", "INVALID_URL"),
        ("http://example.com:0/", "INVALID_URL"),
        ("http://example.com:abc/", "INVALID_URL"),
        ("http://example.com:-1/", "INVALID_URL"),
        ("http://example.com:/", "INVALID_URL"),
        (" https://example.com/", "INVALID_URL"),
    ],
)
def test_blocked_and_invalid_urls_with_dev_localhost_off(
    mock_dns: dict[str, list[str]],
    monkeypatch: pytest.MonkeyPatch,
    url: str,
    expected_code: str,
) -> None:
    monkeypatch.delenv("DEV_ALLOW_LOCALHOST", raising=False)
    res = asyncio.run(validate_target_url(url))
    assert res.allowed is False
    assert res.code == expected_code


def test_dev_allow_localhost_allows_only_fixture_hosts_and_port(
    mock_dns: dict[str, list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEV_ALLOW_LOCALHOST", "true")

    # Allowed strictly on FIXTURE_ALLOWED_PORT (8001)
    for ok_url in (
        "http://127.0.0.1:8001/",
        "http://[::1]:8001/",
        "http://localhost:8001/",
    ):
        res = asyncio.run(validate_target_url(ok_url))
        assert res.allowed is True, f"Expected {ok_url} to be allowed, got {res}"

    # Wrong port on allowed hosts must still be blocked
    for wrong_port_url in (
        "http://127.0.0.1/",
        "http://127.0.0.1:8002/",
        "http://[::1]/",
        "http://[::1]:8002/",
        "http://localhost/",
        "http://localhost:8002/",
    ):
        res = asyncio.run(validate_target_url(wrong_port_url))
        assert res.allowed is False
        assert res.code == "BLOCKED_TARGET"

    # Other private/mapped/obfuscated targets even on port 8001 must remain blocked
    for blocked_url in (
        "http://10.0.0.1:8001/",
        "http://100.64.0.1:8001/",
        "http://169.254.169.254:8001/",
        "http://[::ffff:127.0.0.1]:8001/",
        "http://127.1:8001/",
        "http://0x7f.0.0.1:8001/",
        "http://0177.0.0.1:8001/",
        "http://2130706433:8001/",
        "http://user@127.0.0.1:8001/",
        "http://:pass@localhost:8001/",
        "file:///etc/passwd",
    ):
        res = asyncio.run(validate_target_url(blocked_url))
        assert res.allowed is False
        assert res.code == "BLOCKED_TARGET"

    # Even with DEV_ALLOW_LOCALHOST=true, if localhost resolves to a non-loopback IP it is blocked
    mock_dns["localhost"] = ["10.0.0.5"]
    res = asyncio.run(validate_target_url("http://localhost:8001/"))
    assert res.allowed is False
    assert res.code == "BLOCKED_TARGET"
