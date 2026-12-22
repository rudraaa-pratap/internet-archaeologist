"""Phase 6c tests: Docker packaging, non-root runtime, egress firewall, frontend serving."""

from __future__ import annotations

import importlib.util
import ipaddress
import os
import socket
import subprocess
from collections.abc import Generator
from pathlib import Path

import pytest
import requests
from sqlalchemy.orm import Session, sessionmaker

from app.config import is_chromium_container_mode_enabled
from app.container_egress import (
    CHAIN_NAME,
    EgressFirewallError,
    IPV4_BLOCKED_CIDRS,
    IPV6_BLOCKED_CIDRS,
    apply_egress_firewall,
    build_ipv4_egress_rules,
    build_ipv6_egress_rules,
)
from app.db import create_db_engine, get_db, init_db
from app.main import create_app
from app.scanner.browser import CHROMIUM_LAUNCH_ARGS, BrowserSession
from tests.conftest import start_uvicorn_in_thread, stop_uvicorn_in_thread

REPO_ROOT = Path(__file__).resolve().parents[2]


def _bind_single_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(128)
    sock.setblocking(False)
    return port, [sock]


def _rule_has_cidr(rule: list[str], cidr: str) -> bool:
    return "-d" in rule and rule[rule.index("-d") + 1] == cidr


def test_container_egress_firewall_rules_block_private_metadata_and_non_public_ranges() -> None:
    v4_rules = build_ipv4_egress_rules()
    v6_rules = build_ipv6_egress_rules()

    for rules in (v4_rules, v6_rules):
        assert rules[0][4:] == ["-o", "lo", "-j", "ACCEPT"]
        assert any(
            "-m" in rule
            and rule[rule.index("-m") + 1] == "conntrack"
            and "--ctstate" in rule
            and rule[rule.index("--ctstate") + 1] == "ESTABLISHED,RELATED"
            for rule in rules
        )
        assert rules[-1][-4:-1] == ["-j", "REJECT", "--reject-with"]
        assert rules[-1][-1].startswith("icmp")
        public_accept_index = next(
            index
            for index, rule in enumerate(rules)
            if "-p" in rule
            and rule[rule.index("-p") + 1] == "tcp"
            and "--dports" in rule
            and rule[rule.index("--dports") + 1] == "80,443"
            and "-j" in rule
            and rule[rule.index("-j") + 1] == "ACCEPT"
        )
        # Private/metadata CIDR rejects must be evaluated before public port allows.
        cidr_indices = [
            index
            for index, rule in enumerate(rules)
            if "-d" in rule and "REJECT" in rule
        ]
        assert cidr_indices and max(cidr_indices) < public_accept_index
        assert sum(
            1
            for rule in rules
            if "-p" in rule
            and rule[rule.index("-p") + 1] in {"tcp", "udp"}
            and "--dport" in rule
            and rule[rule.index("--dport") + 1] == "53"
        ) == 2

    for cidr in IPV4_BLOCKED_CIDRS:
        assert any(_rule_has_cidr(rule, cidr) and "REJECT" in rule for rule in v4_rules)
    for cidr in IPV6_BLOCKED_CIDRS:
        assert any(_rule_has_cidr(rule, cidr) and "REJECT" in rule for rule in v6_rules)

    blocked_v4 = [ipaddress.ip_network(cidr) for cidr in IPV4_BLOCKED_CIDRS]
    for address in (
        "127.0.0.1",
        "10.0.0.5",
        "172.17.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "224.0.0.1",
        "255.255.255.255",
    ):
        ip = ipaddress.ip_address(address)
        assert any(ip in network for network in blocked_v4), address

    blocked_v6 = [ipaddress.ip_network(cidr) for cidr in IPV6_BLOCKED_CIDRS]
    for address in (
        "::1",
        "::ffff:10.0.0.5",
        "64:ff9b::a00:5",
        "fe80::1",
        "fc00::1",
        "ff02::1",
        "2001:db8::1",
    ):
        ip = ipaddress.ip_address(address)
        assert any(ip in network for network in blocked_v6), address


def test_apply_egress_firewall_installs_v4_and_v6_and_fails_closed() -> None:
    calls: list[list[str]] = []

    def fake_runner(argv: list[str], **_kwargs):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    apply_egress_firewall(runner=fake_runner, ipv6_required=True)
    assert calls[0] == ["iptables", "-w", "-N", CHAIN_NAME]
    assert ["iptables", "-w", "-I", "OUTPUT", "1", "-j", CHAIN_NAME] in calls
    assert ["ip6tables", "-w", "-N", CHAIN_NAME] in calls
    assert ["ip6tables", "-w", "-I", "OUTPUT", "1", "-j", CHAIN_NAME] in calls
    assert calls[-1] == ["ip6tables", "-w", "-I", "OUTPUT", "1", "-j", CHAIN_NAME]

    v4_only: list[list[str]] = []

    def v4_runner(argv: list[str], **_kwargs):
        v4_only.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    apply_egress_firewall(runner=v4_runner, ipv6_required=False)
    assert not any(call[0] == "ip6tables" for call in v4_only)

    def failing_runner(argv: list[str], **_kwargs):
        if argv[0] == "iptables" and "-d" in argv and argv[argv.index("-d") + 1] == "169.254.0.0/16":
            return subprocess.CompletedProcess(argv, 1, "", "permission denied")
        return subprocess.CompletedProcess(argv, 0, "", "")

    with pytest.raises(EgressFirewallError, match="169.254.0.0/16"):
        apply_egress_firewall(runner=failing_runner, ipv6_required=True)


def test_container_browser_mode_adds_container_flags_only_when_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SCANNER_CHROMIUM_CONTAINER_MODE", raising=False)
    assert is_chromium_container_mode_enabled() is False
    normal = BrowserSession()
    assert "--no-sandbox" not in normal.launch_args
    assert "--disable-dev-shm-usage" not in normal.launch_args
    for flag in CHROMIUM_LAUNCH_ARGS:
        assert flag in normal.launch_args

    monkeypatch.setenv("SCANNER_CHROMIUM_CONTAINER_MODE", "true")
    assert is_chromium_container_mode_enabled() is True
    container = BrowserSession()
    assert "--no-sandbox" in container.launch_args
    assert "--disable-dev-shm-usage" in container.launch_args
    for flag in CHROMIUM_LAUNCH_ARGS:
        assert flag in container.launch_args


def test_dockerfile_compose_and_entrypoint_hardening_contract() -> None:
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    entrypoint = (REPO_ROOT / "docker" / "entrypoint.py").read_text(encoding="utf-8")
    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")

    assert "FROM node:24.12.0-bookworm-slim AS frontend-build" in dockerfile
    assert "RUN npm ci" in dockerfile
    assert "RUN npm run build" in dockerfile
    assert "FROM python:3.11-slim-bookworm AS runtime" in dockerfile
    assert "python -m playwright install --with-deps chromium" in dockerfile
    assert "useradd --uid 10001 --gid scanner" in dockerfile
    assert "FRONTEND_DIST_DIR=/app/frontend-dist" in dockerfile
    assert "SCANNER_CHROMIUM_CONTAINER_MODE=true" in dockerfile
    assert 'ENTRYPOINT ["python", "/usr/local/bin/ia-entrypoint.py"]' in dockerfile
    assert "HEALTHCHECK" in dockerfile

    assert "cap_drop:" in compose and "- ALL" in compose
    assert "cap_add:" in compose and "- NET_ADMIN" in compose
    assert "- SETGID" in compose and "- SETUID" in compose
    assert "no-new-privileges:true" in compose
    assert "read_only: true" in compose
    assert "/tmp:size=512m,mode=1777" in compose
    assert '"127.0.0.1:8000:8000"' in compose
    assert 'ALLOW_PUBLIC_TARGETS: "${ALLOW_PUBLIC_TARGETS:-false}"' in compose
    assert 'CONFIRM_PUBLIC_TARGET_EGRESS: "${CONFIRM_PUBLIC_TARGET_EGRESS:-}"' in compose
    assert 'SCANNER_EGRESS_FIREWALL: "${SCANNER_EGRESS_FIREWALL:-strict}"' in compose
    assert "scanner-data:/data" in compose
    assert "privileged: true" not in compose
    assert "network_mode: host" not in compose
    assert "/var/run/docker.sock" not in compose
    assert "~/.ssh" not in compose

    for ignored in (".env", "backend/data", "frontend/node_modules", ".git", "*.db"):
        assert ignored in dockerignore

    assert "apply_egress_firewall" in entrypoint
    assert "os.setgid" in entrypoint and "os.setuid" in entrypoint
    assert "_apply_firewall()\n    _drop_privileges()" in entrypoint
    assert "Refusing to start without container egress firewall" in entrypoint
    assert "Refusing to disable the container egress firewall" in entrypoint
    assert "SCANNER_EGRESS_FIREWALL_ACTIVE" in entrypoint
    assert "RUN_FIXTURE_SITE" in entrypoint
    assert '"app.main:app"' in entrypoint


def _load_entrypoint_module():
    entrypoint_path = REPO_ROOT / "docker" / "entrypoint.py"
    spec = importlib.util.spec_from_file_location("docker_entrypoint", entrypoint_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_entrypoint_refuses_to_disable_firewall_when_public_targets_are_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _load_entrypoint_module()

    monkeypatch.setenv("SCANNER_EGRESS_FIREWALL", "off")
    monkeypatch.setenv("ALLOW_PUBLIC_TARGETS", "true")
    with pytest.raises(SystemExit, match="ALLOW_PUBLIC_TARGETS"):
        module._apply_firewall()

    monkeypatch.delenv("ALLOW_PUBLIC_TARGETS", raising=False)
    module._apply_firewall()  # off is allowed for local debugging without public targets


def test_entrypoint_strict_firewall_sets_active_marker_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _load_entrypoint_module()
    monkeypatch.setenv("SCANNER_EGRESS_FIREWALL", "strict")
    monkeypatch.delenv("SCANNER_EGRESS_FIREWALL_ACTIVE", raising=False)
    monkeypatch.setattr(module.os, "geteuid", lambda: 0)
    calls: list[bool] = []
    monkeypatch.setattr(module, "apply_egress_firewall", lambda: calls.append(True))

    module._apply_firewall()
    assert calls == [True]
    assert os.environ["SCANNER_EGRESS_FIREWALL_ACTIVE"] == "strict"

    def _fail() -> None:
        raise module.EgressFirewallError("firewall unavailable")

    monkeypatch.setattr(module, "apply_egress_firewall", _fail)
    with pytest.raises(SystemExit, match="Refusing to start without container egress firewall"):
        module._apply_firewall()


def test_frontend_dist_is_served_without_masking_api_404_envelope(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text("<!doctype html><div id='root'>dashboard</div>", encoding="utf-8")
    (assets_dir / "app.js").write_text("console.log('dashboard');", encoding="utf-8")
    monkeypatch.setenv("FRONTEND_DIST_DIR", str(dist_dir))

    db_path = tmp_path / "docker_frontend.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app = create_app(start_scans=False)
    app.state.session_factory = SessionLocal

    def _override_get_db() -> Generator[Session, None, None]:
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    port, sockets = _bind_single_loopback_ephemeral()
    server, thread = start_uvicorn_in_thread(app, sockets)
    try:
        base = f"http://127.0.0.1:{port}"
        index = requests.get(f"{base}/", timeout=2.0)
        assert index.status_code == 200
        assert "dashboard" in index.text
        asset = requests.get(f"{base}/assets/app.js", timeout=2.0)
        assert asset.status_code == 200
        assert "console.log" in asset.text
        missing_api = requests.get(f"{base}/api/scans/does-not-exist", timeout=2.0)
        assert missing_api.status_code == 404
        assert missing_api.json()["error"]["code"] == "SCAN_NOT_FOUND"
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
        engine.dispose()
