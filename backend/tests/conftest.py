"""Shared pytest helpers for running local servers without real internet access."""

from __future__ import annotations

import importlib.util
import socket
import sys
import threading
import time
from collections.abc import Generator
from pathlib import Path

import pytest
import requests
import uvicorn

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
BACKEND_ROOT = REPO_ROOT / "backend"
FIXTURE_SERVER_PATH = REPO_ROOT / "fixtures" / "test-site" / "server.py"

if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))


def _load_fixture_module():
    spec = importlib.util.spec_from_file_location("fixture_test_site_server", FIXTURE_SERVER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _bind_dual_loopback_ephemeral() -> tuple[int, list[socket.socket]]:
    """Bind the same ephemeral port on both 127.0.0.1 and ::1."""
    for _ in range(20):
        sock_v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock_v4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock_v4.bind(("127.0.0.1", 0))
        port = sock_v4.getsockname()[1]

        sock_v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock_v6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock_v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        try:
            sock_v6.bind(("::1", port))
        except OSError:
            sock_v4.close()
            sock_v6.close()
            continue

        sock_v4.listen(128)
        sock_v4.setblocking(False)
        sock_v6.listen(128)
        sock_v6.setblocking(False)
        return port, [sock_v4, sock_v6]
    raise RuntimeError("Could not allocate an ephemeral port on both 127.0.0.1 and ::1")


def start_uvicorn_in_thread(
    app, sockets: list[socket.socket]
) -> tuple[uvicorn.Server, threading.Thread]:
    """Start a uvicorn Server on pre-bound sockets in a daemon thread."""
    config = uvicorn.Config(app, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=lambda: server.run(sockets=sockets), daemon=True)
    thread.start()

    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        if not thread.is_alive():
            raise RuntimeError("Uvicorn test server exited before starting.")
        time.sleep(0.02)
    if not server.started:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError("Timed out waiting for Uvicorn test server to start.")
    return server, thread


def stop_uvicorn_in_thread(
    server: uvicorn.Server, thread: threading.Thread, sockets: list[socket.socket]
) -> None:
    server.should_exit = True
    thread.join(timeout=5.0)
    for sock in sockets:
        try:
            sock.close()
        except OSError:
            pass


@pytest.fixture
def fixture_server() -> Generator[tuple[str, int], None, None]:
    """Start and stop the local Phase 0 fixture server on an ephemeral loopback port."""
    mod = _load_fixture_module()
    port, sockets = _bind_dual_loopback_ephemeral()
    app = mod.create_fixture_app(default_port=port)
    server, thread = start_uvicorn_in_thread(app, sockets)
    base_url = f"http://127.0.0.1:{port}"
    # Sanity probe before yielding
    resp = requests.get(f"{base_url}/api/mock-data", timeout=2.0)
    assert resp.status_code == 200
    try:
        yield base_url, port
    finally:
        stop_uvicorn_in_thread(server, thread, sockets)
