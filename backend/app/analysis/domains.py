"""Offline domain extraction and derived ``domains`` table builder (Phase 3 Part 4).

Domain rows are derived exclusively from stored ``requests`` rows and the scan's
``start_url``. They are rebuilt by deleting and re-inserting a scan's domain rows
in a single transaction so the build can be re-run safely.

``tldextract`` is always configured for offline use (``suffix_list_urls=()`` and
``cache_dir=None`` so it only uses its bundled snapshot and never fetches the
Public Suffix List). If that snapshot is unavailable or extraction fails or
attempts to touch the network, the build falls back to hostname-only behaviour
and returns a warning for the caller to attach to the scan.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from urllib.parse import urlsplit

from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from tldextract import TLDExtract

from app import config
from app.models import Domain, RequestRecord, Scan

SKIPPED_SCHEMES = ("data:", "blob:", "about:")
DOMAIN_FALLBACK_WARNING = (
    "Domain extraction fell back to hostname-only mode because the offline "
    "tldextract snapshot was missing or unavailable."
)


@dataclass(frozen=True)
class DomainBuildResult:
    hostnames: tuple[str, ...]
    fallback_used: bool
    warning: str | None = None


def _create_offline_extractor() -> TLDExtract:
    """Create an offline-only extractor and force-load its bundled snapshot."""
    extractor = TLDExtract(suffix_list_urls=(), cache_dir=None)
    # Force snapshot loading now so a missing snapshot fails before any host
    # extraction begins. With no suffix_list_urls and no cache_dir, tldextract
    # must never make a network request.
    extractor("example.com")
    return extractor


def _extract_hostname(url: str) -> str | None:
    if not isinstance(url, str):
        return None
    stripped = url.strip()
    if not stripped:
        return None
    lowered = stripped.lower()
    if lowered.startswith(SKIPPED_SCHEMES):
        return None
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        return None
    host = parsed.hostname
    if not host:
        return None
    normalized = host.lower().rstrip(".")
    return normalized or None


def _registrable_domain_for_host(extractor: TLDExtract, host: str) -> str:
    result = extractor(host)
    if hasattr(type(result), "top_domain_under_public_suffix"):
        registered = result.top_domain_under_public_suffix
    else:
        # Compatibility fallback for older tldextract versions.
        registered = getattr(result, "registered_domain", None)
    registered = (registered or "").strip().lower()
    return registered or host


def rebuild_domains_for_scan(db: Session, scan: Scan) -> DomainBuildResult:
    """Delete and re-insert this scan's ``domains`` rows in one transaction."""
    extractor: TLDExtract | None = None
    fallback_used = False
    warning: str | None = None
    try:
        extractor = _create_offline_extractor()
    except Exception:
        extractor = None
        fallback_used = True
        warning = DOMAIN_FALLBACK_WARNING

    url_rows = db.scalars(
        select(RequestRecord.url).where(RequestRecord.scan_id == scan.id)
    ).all()
    hostnames = sorted(
        {host for host in (_extract_hostname(url) for url in url_rows) if host is not None}
    )
    start_host = _extract_hostname(scan.start_url)

    hosts_to_resolve: list[str] = []
    if start_host is not None:
        hosts_to_resolve.append(start_host)
    for host in hostnames:
        if host not in hosts_to_resolve:
            hosts_to_resolve.append(host)

    resolved: dict[str, str] = {}
    if extractor is not None:
        try:
            for host in hosts_to_resolve:
                resolved[host] = _registrable_domain_for_host(extractor, host)
        except Exception:
            extractor = None
            resolved = {}

    if extractor is None:
        # Hostname-only fallback: registrable domain equals the hostname.
        resolved = {host: host for host in hosts_to_resolve}
        if hosts_to_resolve and not fallback_used:
            fallback_used = True
            warning = DOMAIN_FALLBACK_WARNING

    start_registrable = resolved.get(start_host) if start_host is not None else None
    rows: list[Domain] = []
    for host in hostnames:
        registrable = resolved.get(host, host)
        rows.append(
            Domain(
                scan_id=scan.id,
                hostname=host,
                registrable_domain=registrable,
                is_first_party=bool(start_registrable is not None and registrable == start_registrable),
            )
        )

    try:
        db.execute(delete(Domain).where(Domain.scan_id == scan.id))
        if rows:
            db.add_all(rows)
        db.commit()
    except Exception:
        db.rollback()
        raise

    return DomainBuildResult(
        hostnames=tuple(hostnames),
        fallback_used=fallback_used,
        warning=warning,
    )


def _rebuild_worker(engine, scan_id: str) -> DomainBuildResult | None | Exception:
    try:
        with Session(
            bind=engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        ) as session:
            scan = session.get(Scan, scan_id)
            if scan is None:
                return None
            return rebuild_domains_for_scan(session, scan)
    except Exception as exc:  # returned to the event loop thread
        return exc


async def build_domains_for_scan_bounded(
    engine,
    scan_id: str,
    *,
    timeout_s: float | None = None,
) -> DomainBuildResult | None:
    """Run the domain rebuild off the event loop, bounded by a timeout."""
    timeout = config.DOMAIN_BUILD_TIMEOUT_S if timeout_s is None else timeout_s
    result = await asyncio.wait_for(
        asyncio.to_thread(_rebuild_worker, engine, scan_id),
        timeout=timeout,
    )
    if isinstance(result, Exception):
        raise result
    return result


async def domain_build_warnings(
    engine,
    scan_id: str,
    *,
    timeout_s: float | None = None,
) -> list[str]:
    """Build domains and return scan warnings; never raises for build failures."""
    timeout = config.DOMAIN_BUILD_TIMEOUT_S if timeout_s is None else timeout_s
    try:
        result = await build_domains_for_scan_bounded(
            engine, scan_id, timeout_s=timeout
        )
    except TimeoutError:
        return [
            f"Domain build timed out after {timeout:g}s; domains may be missing or stale."
        ]
    except Exception as exc:
        return [f"Domain build failed: {type(exc).__name__}: {exc}"]
    if result is not None and result.fallback_used:
        return [result.warning or DOMAIN_FALLBACK_WARNING]
    return []
