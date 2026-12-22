#!/usr/bin/env python3
"""Container entrypoint: apply egress firewall as root, then drop to scanner user.

The image intentionally starts as root with only ``NET_ADMIN`` so iptables rules
can be installed in the container network namespace. It immediately drops all
privileges to the non-root ``scanner`` user before starting the fixture server
and uvicorn/Chromium. The firewall defaults to strict and fails closed if it
cannot be installed.
"""

from __future__ import annotations

import logging
import os
import pwd
import signal
import subprocess
import sys

from app.container_egress import EgressFirewallError, apply_egress_firewall

logger = logging.getLogger("internet_archaeologist.entrypoint")
logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

SCANNER_USER = os.environ.get("SCANNER_USER", "scanner")
APP_DIR = "/app"
FIXTURE_SERVER_PATH = "/app/fixtures/test-site/server.py"
UVICORN_HOST = "0.0.0.0"
UVICORN_PORT = "8000"


def _truthy(raw: str | None) -> bool:
    return (raw or "").strip().lower() in {"1", "true", "yes", "on"}


def _prepare_runtime_dirs() -> None:
    home = os.environ.get("HOME", "/tmp/ia-home")
    os.environ["HOME"] = home
    os.environ.setdefault("XDG_CACHE_HOME", os.path.join(home, ".cache"))
    os.environ.setdefault("XDG_CONFIG_HOME", os.path.join(home, ".config"))
    os.environ.setdefault("TMPDIR", "/tmp")
    for path in (
        home,
        os.environ["XDG_CACHE_HOME"],
        os.environ["XDG_CONFIG_HOME"],
    ):
        try:
            os.makedirs(path, exist_ok=True)
        except OSError as exc:
            raise SystemExit(f"Cannot prepare writable runtime directory {path}: {exc}") from exc
    data_dir = os.environ.get("IA_DATA_DIR", "/data")
    try:
        os.makedirs(data_dir, exist_ok=True)
    except OSError as exc:
        raise SystemExit(f"Cannot prepare writable data directory {data_dir}: {exc}") from exc
    if not os.access(data_dir, os.W_OK):
        raise SystemExit(
            f"Data directory {data_dir} is not writable by the scanner user; "
            "mount the scanner-data volume or fix its ownership."
        )


def _drop_privileges() -> None:
    try:
        pw = pwd.getpwnam(SCANNER_USER)
    except KeyError as exc:
        raise SystemExit(f"Scanner user '{SCANNER_USER}' does not exist.") from exc
    if os.geteuid() == 0:
        os.initgroups(SCANNER_USER, pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
    if os.geteuid() == 0 or os.getuid() == 0:
        raise SystemExit("Refusing to run the scanner as root.")
    _prepare_runtime_dirs()


def _public_targets_requested() -> bool:
    raw = os.environ.get("ALLOW_PUBLIC_TARGETS", "")
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _apply_firewall() -> None:
    mode = os.environ.get("SCANNER_EGRESS_FIREWALL", "strict").strip().lower()
    if mode in {"0", "false", "no", "off"}:
        if _public_targets_requested():
            raise SystemExit(
                "Refusing to disable the container egress firewall while "
                "ALLOW_PUBLIC_TARGETS is enabled."
            )
        logger.warning(
            "SCANNER_EGRESS_FIREWALL is disabled; container-level egress firewall rules "
            "are NOT active. Never disable this for public scanning."
        )
        return
    if mode not in {"1", "true", "yes", "on", "strict"}:
        raise SystemExit(
            "Invalid SCANNER_EGRESS_FIREWALL value; expected 'strict' or 'off'."
        )
    if os.geteuid() != 0:
        raise SystemExit(
            "Refusing to start: container egress firewall requires root entrypoint "
            "with NET_ADMIN. Do not override the container user; let the entrypoint "
            "drop privileges to the scanner user."
        )
    try:
        apply_egress_firewall()
    except EgressFirewallError as exc:
        raise SystemExit(f"Refusing to start without container egress firewall: {exc}") from exc
    os.environ["SCANNER_EGRESS_FIREWALL_ACTIVE"] = "strict"


def _terminate_process(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    except OSError:
        pass


def main() -> int:
    _apply_firewall()
    _drop_privileges()

    fixture_proc: subprocess.Popen[bytes] | None = None
    if _truthy(os.environ.get("RUN_FIXTURE_SITE")):
        fixture_proc = subprocess.Popen([sys.executable, FIXTURE_SERVER_PATH])

    uvicorn_proc = subprocess.Popen(
        [
            "uvicorn",
            "app.main:app",
            "--host",
            UVICORN_HOST,
            "--port",
            UVICORN_PORT,
        ],
        cwd=os.path.join(APP_DIR, "backend"),
    )

    def _forward_signal(signum: int, _frame: object) -> None:
        if uvicorn_proc.poll() is None:
            uvicorn_proc.send_signal(signum)

    signal.signal(signal.SIGTERM, _forward_signal)
    signal.signal(signal.SIGINT, _forward_signal)

    try:
        return uvicorn_proc.wait()
    finally:
        _terminate_process(uvicorn_proc)
        _terminate_process(fixture_proc)


if __name__ == "__main__":
    raise SystemExit(main())
