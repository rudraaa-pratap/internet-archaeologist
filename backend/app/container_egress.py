"""Container-level egress firewall rules for the Docker runtime (Phase 6c).

The container entrypoint runs as root with only ``NET_ADMIN`` and applies these
rules before dropping privileges to the non-root ``scanner`` user. The firewall
is defense-in-depth alongside ``url_policy`` and the IP-pinning ``EgressProxy``:
even if a process bypassed the application proxy, the kernel still rejects
private, loopback-on-non-lo, link-local, metadata, multicast, and reserved
destinations. Outbound traffic is limited to loopback (local proxy, fixture
server, Docker DNS), established connections, DNS, and public TCP 80/443.
"""

from __future__ import annotations

import logging
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

CHAIN_NAME = "IA_EGRESS"
IPTABLES_BIN = "iptables"
IP6TABLES_BIN = "ip6tables"
PROC_NET_IF_INET6 = Path("/proc/net/if_inet6")

# RFC 6890 / bogon IPv4 ranges that are not globally routable. 169.254.0.0/16
# includes cloud metadata 169.254.169.254; 100.64.0.0/10 includes some cloud
# metadata endpoints; RFC1918 and CGNAT cover Docker bridge/host networks.
IPV4_BLOCKED_CIDRS: tuple[str, ...] = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
)

# Non-global IPv6 ranges plus transition prefixes that can embed private IPv4.
IPV6_BLOCKED_CIDRS: tuple[str, ...] = (
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:2::/48",
    "2001:10::/28",
    "2001:20::/28",
    "2001:db8::/32",
    "2002::/16",
    "3fff::/20",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
)

ALLOWED_PUBLIC_TCP_PORTS: tuple[int, ...] = (80, 443)
ALLOWED_DNS_PORTS: tuple[int, ...] = (53,)

Runner = Callable[..., Any]


class EgressFirewallError(RuntimeError):
    """Raised when the container egress firewall cannot be installed."""


def _append_rules(
    binary: str,
    chain: str,
    blocked_cidrs: Sequence[str],
    *,
    reject_with: str,
) -> list[list[str]]:
    rules: list[list[str]] = [
        # Local proxy, fixture server, and Docker embedded DNS (127.0.0.11).
        [binary, "-w", "-A", chain, "-o", "lo", "-j", "ACCEPT"],
        [
            binary,
            "-w",
            "-A",
            chain,
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ],
    ]
    for cidr in blocked_cidrs:
        rules.append(
            [
                binary,
                "-w",
                "-A",
                chain,
                "-d",
                cidr,
                "-j",
                "REJECT",
                "--reject-with",
                reject_with,
            ]
        )
    rules.append(
        [
            binary,
            "-w",
            "-A",
            chain,
            "-p",
            "tcp",
            "-m",
            "multiport",
            "--dports",
            ",".join(str(port) for port in ALLOWED_PUBLIC_TCP_PORTS),
            "-j",
            "ACCEPT",
        ]
    )
    for dns_port in ALLOWED_DNS_PORTS:
        rules.append(
            [
                binary,
                "-w",
                "-A",
                chain,
                "-p",
                "udp",
                "--dport",
                str(dns_port),
                "-j",
                "ACCEPT",
            ]
        )
        rules.append(
            [
                binary,
                "-w",
                "-A",
                chain,
                "-p",
                "tcp",
                "--dport",
                str(dns_port),
                "-j",
                "ACCEPT",
            ]
        )
    rules.append(
        [binary, "-w", "-A", chain, "-j", "REJECT", "--reject-with", reject_with]
    )
    return rules


def build_ipv4_egress_rules(chain: str = CHAIN_NAME) -> list[list[str]]:
    """Return the IPv4 iptables rules (excluding chain creation/jump) in order."""
    return _append_rules(
        IPTABLES_BIN,
        chain,
        IPV4_BLOCKED_CIDRS,
        reject_with="icmp-admin-prohibited",
    )


def build_ipv6_egress_rules(chain: str = CHAIN_NAME) -> list[list[str]]:
    """Return the IPv6 ip6tables rules (excluding chain creation/jump) in order."""
    return _append_rules(
        IP6TABLES_BIN,
        chain,
        IPV6_BLOCKED_CIDRS,
        reject_with="icmp6-adm-prohibited",
    )


def _run_rule(
    argv: list[str],
    *,
    runner: Runner,
    check: bool = True,
) -> subprocess.CompletedProcess[Any]:
    result = runner(argv, capture_output=True, text=True, check=False)
    if check and result.returncode != 0:
        stderr = (result.stderr or "").strip()
        raise EgressFirewallError(
            f"Egress firewall command failed ({result.returncode}): "
            f"{' '.join(argv)}"
            + (f": {stderr}" if stderr else "")
        )
    return result


def _apply_chain(
    binary: str,
    chain: str,
    rules: Sequence[list[str]],
    *,
    runner: Runner,
) -> None:
    create = _run_rule([binary, "-w", "-N", chain], runner=runner, check=False)
    if create.returncode != 0:
        # Chain already exists (for example, entrypoint rerun): flush and repopulate.
        _run_rule([binary, "-w", "-F", chain], runner=runner)
    for rule in rules:
        _run_rule(rule, runner=runner)
    # Ensure exactly one jump at the top of OUTPUT.
    _run_rule([binary, "-w", "-D", "OUTPUT", "-j", chain], runner=runner, check=False)
    _run_rule([binary, "-w", "-I", "OUTPUT", "1", "-j", chain], runner=runner)


def detect_non_loopback_ipv6(proc_file: Path = PROC_NET_IF_INET6) -> bool:
    """Return True when the network namespace has a non-loopback IPv6 interface."""
    try:
        lines = proc_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    for line in lines:
        parts = line.split()
        if len(parts) >= 6 and parts[5] != "lo":
            return True
    return False


def apply_egress_firewall(
    *,
    runner: Runner = subprocess.run,
    ipv6_required: bool | None = None,
    chain: str = CHAIN_NAME,
    proc_file: Path = PROC_NET_IF_INET6,
) -> None:
    """Install the container egress firewall rules; raises on failure (fail closed)."""
    _apply_chain(IPTABLES_BIN, chain, build_ipv4_egress_rules(chain), runner=runner)
    require_ipv6 = detect_non_loopback_ipv6(proc_file) if ipv6_required is None else ipv6_required
    if require_ipv6:
        _apply_chain(IP6TABLES_BIN, chain, build_ipv6_egress_rules(chain), runner=runner)
    else:
        logger.info(
            "No non-loopback IPv6 interface detected; skipping ip6tables rules "
            "(IPv4 iptables rules still block private/link-local/metadata ranges)."
        )
