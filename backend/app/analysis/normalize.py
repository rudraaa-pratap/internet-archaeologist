"""URL normalization, query-value redaction, origin scope checks, and link resolution.

IMPORTANT STORAGE vs. NAVIGATION BOUNDARY:
- ``normalize()`` and ``redact_url()`` produce values for **STORAGE and DEDUPLICATION only**.
- The crawler MUST navigate using the **real** (unredacted, un-normalized) URL returned by
  ``start_url`` or ``resolve_link()``.
- Only the redacted URL (via ``redact_url()``) and ``norm_key`` (via ``normalize()``) may ever be
  written to the database (``pages.url``, ``pages.norm_key``, ``pages.links_json``,
  ``requests.url``, and redirect URLs).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, quote_plus, unquote_plus, urljoin, urlsplit, urlunsplit

from app.config import ALLOWED_SCHEMES

REDACTED_PLACEHOLDER = "[REDACTED]"
SENSITIVE_QUERY_SUBSTRINGS: tuple[str, ...] = (
    "token",
    "key",
    "auth",
    "session",
    "password",
    "secret",
    "code",
    "signature",
)
_TRACKING_EXACT_PARAMS = frozenset({"fbclid", "gclid"})
_PERCENT_ESCAPE_RE = re.compile(r"%([0-9a-fA-F]{2})")
_MULTI_SLASH_RE = re.compile(r"/{2,}")

# RFC 3986 Section 2.3 unreserved characters: ALPHA / DIGIT / "-" / "." / "_" / "~"
_UNRESERVED_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


def _is_sensitive_key(key: str) -> bool:
    """Return True if a query parameter key matches any sensitive substring (case-insensitive)."""
    lowered = key.lower()
    return any(sub in lowered for sub in SENSITIVE_QUERY_SUBSTRINGS)


def _is_tracking_key(key: str) -> bool:
    """Return True if a query parameter is a tracking parameter stripped by normalize()."""
    lowered = key.lower()
    return lowered.startswith("utm_") or lowered in _TRACKING_EXACT_PARAMS


def _has_control_or_newline(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def _normalize_percent_encoding(text: str) -> str:
    """Normalize percent-encoding per RFC 3986: decode unreserved chars and uppercase hex."""

    def _replace(match: re.Match[str]) -> str:
        hex_digits = match.group(1)
        ch = chr(int(hex_digits, 16))
        if ch in _UNRESERVED_CHARS:
            return ch
        return f"%{hex_digits.upper()}"

    return _PERCENT_ESCAPE_RE.sub(_replace, text)


def _safe_port(parsed_netloc: str, parsed_port: int | None) -> int | None:
    """Validate explicit port and reject empty trailing colons."""
    netloc_host_part = parsed_netloc.rsplit("@", 1)[-1]
    if netloc_host_part.endswith(":") and not netloc_host_part.endswith("]"):
        raise ValueError("Empty port")
    if parsed_port is not None and not (1 <= parsed_port <= 65535):
        raise ValueError("Port out of range")
    return parsed_port


def _extract_origin(url: str) -> tuple[str, str, int] | None:
    """Return (scheme, lowercased_host, effective_port) or None if URL/port is malformed."""
    if not isinstance(url, str):
        return None
    stripped = url.strip()
    if not stripped or _has_control_or_newline(stripped):
        return None

    try:
        parsed = urlsplit(stripped)
        explicit_port = _safe_port(parsed.netloc, parsed.port)
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return None

    if not parsed.hostname:
        return None

    host = parsed.hostname.lower().rstrip(".")
    if not host:
        return None

    effective_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, effective_port)


def redact_url(url: str) -> str:
    """Redact sensitive query parameter values for STORAGE only (never for navigation).

    Replaces the value of any query parameter whose key contains (case-insensitively)
    ``token``, ``key``, ``auth``, ``session``, ``password``, ``secret``, ``code``, or
    ``signature`` with ``[REDACTED]``. Note that substring matching also redacts benign
    parameters such as ``keyword`` or ``zipcode``, which is accepted for the MVP.

    The original URL structure (host casing, ports, path, non-sensitive parameters,
    parameter order, and fragment if present) is otherwise preserved so evidence remains
    faithful while secrets are never persisted.
    """
    if not isinstance(url, str) or not url:
        return url

    try:
        parsed = urlsplit(url)
    except ValueError:
        return url

    if not parsed.query:
        return url

    redacted_parts: list[str] = []
    for item in parsed.query.split("&"):
        if "=" in item:
            raw_key, _raw_val = item.split("=", 1)
            decoded_key = unquote_plus(raw_key)
            if _is_sensitive_key(decoded_key):
                redacted_parts.append(f"{raw_key}={REDACTED_PLACEHOLDER}")
            else:
                redacted_parts.append(item)
        else:
            # Bare key with no '=' has no value to leak; preserve as-is.
            redacted_parts.append(item)

    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, "&".join(redacted_parts), parsed.fragment)
    )


def normalize(url: str) -> str:
    """Produce a canonical ``norm_key`` for STORAGE and DEDUPLICATION only.

    Never pass the returned ``norm_key`` to the browser for navigation; always navigate
    using the real URL and store ``redact_url(real_url)`` alongside ``normalize(real_url)``.

    Normalization rules:
    - Lowercase scheme and host; drop default ports (``:80`` for http, ``:443`` for https).
    - Strip ``#fragment`` and empty trailing ``?``.
    - Normalize percent-encoding (decode RFC 3986 unreserved chars, uppercase hex).
    - Collapse repeated slashes in the path and convert an empty path to ``"/"``, while
      preserving trailing slashes (``/foo/`` stays ``/foo/``).
    - Remove ``utm_*``, ``fbclid``, and ``gclid`` query parameters, redact sensitive query
      values (``[REDACTED]``), and sort remaining query parameters deterministically.
    """
    if not isinstance(url, str):
        raise ValueError("URL must be a string.")

    stripped = url.strip()
    if not stripped:
        raise ValueError("URL must not be empty.")

    parsed = urlsplit(stripped)
    scheme = parsed.scheme.lower()
    if not scheme or not parsed.hostname:
        raise ValueError(f"URL must include scheme and hostname: {url!r}")

    explicit_port = _safe_port(parsed.netloc, parsed.port)
    default_port = 443 if scheme == "https" else (80 if scheme == "http" else None)
    port = None if explicit_port == default_port else explicit_port

    host = parsed.hostname.lower().rstrip(".")
    if not host:
        raise ValueError(f"URL must include a valid hostname: {url!r}")

    host_part = f"[{host}]" if ":" in host else host
    netloc = f"{host_part}:{port}" if port is not None else host_part

    # Path: normalize percent-encoding, collapse '//', preserve trailing slash, empty -> '/'
    path = _normalize_percent_encoding(parsed.path)
    path = _MULTI_SLASH_RE.sub("/", path)
    if not path:
        path = "/"

    # Query: drop tracking params, redact sensitive values, canonicalize order.
    canonical_pairs: list[tuple[str, str, bool]] = []
    if parsed.query:
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            if _is_tracking_key(k):
                continue
            if _is_sensitive_key(k):
                canonical_pairs.append((k, REDACTED_PLACEHOLDER, True))
            else:
                canonical_pairs.append((k, v, False))

    canonical_pairs.sort(key=lambda item: (item[0], item[1]))
    query_parts: list[str] = []
    for k, v, is_redacted in canonical_pairs:
        enc_k = quote_plus(k)
        enc_v = REDACTED_PLACEHOLDER if is_redacted else quote_plus(v)
        query_parts.append(f"{enc_k}={enc_v}")

    return urlunsplit((scheme, netloc, path, "&".join(query_parts), ""))


def _extract_scan_scope(scan: Any) -> tuple[str | None, bool]:
    """Read (start_url, same_origin_only) from a Scan model, dict, or simple object."""
    if isinstance(scan, Mapping):
        start_url = scan.get("start_url")
        if "same_origin_only" in scan:
            return start_url, bool(scan["same_origin_only"])
        config = scan.get("config_json")
        if isinstance(config, Mapping):
            return start_url, bool(config.get("same_origin_only", True))
        return start_url, True

    start_url = getattr(scan, "start_url", None)
    if hasattr(scan, "same_origin_only"):
        return start_url, bool(getattr(scan, "same_origin_only"))
    config = getattr(scan, "config_json", None)
    if isinstance(config, Mapping):
        return start_url, bool(config.get("same_origin_only", True))
    return start_url, True


def in_scope(url: str, scan: Any) -> bool:
    """Return True if ``url`` is within ``scan``'s crawl scope; never crashes on bad URLs.

    When ``same_origin_only`` is true, enforces strict equality on ``(scheme, host, port)``
    with normalized default ports (80 for http, 443 for https). Malformed URLs, invalid
    ports, or non-HTTP(S) schemes always return ``False`` (out of scope).
    """
    url_origin = _extract_origin(url)
    if url_origin is None:
        return False

    start_url, same_origin_only = _extract_scan_scope(scan)
    if not same_origin_only:
        return True

    if not isinstance(start_url, str):
        return False
    start_origin = _extract_origin(start_url)
    if start_origin is None:
        return False

    return url_origin == start_origin


def resolve_link(base_url: str, href: str) -> str | None:
    """Resolve ``href`` against a page's final post-redirect ``base_url``.

    Returns the resolved real URL (with ``#fragment`` stripped) for navigation, or ``None``
    if the link should be ignored or rejected:
    - Empty/whitespace-only or fragment-only (``#...``) links
    - Non-HTTP(S) schemes (e.g. ``mailto:``, ``javascript:``, ``tel:``, ``data:``)
    - Links containing userinfo (``user:pass@`` or ``user@``)
    - Malformed URLs or invalid/out-of-range ports

    Note: The returned URL is unredacted so the crawler can navigate accurately; callers
    must pass it through ``redact_url()`` before storing in the database.
    """
    if not isinstance(base_url, str) or not isinstance(href, str):
        return None

    clean_href = href.strip()
    if not clean_href or clean_href.startswith("#") or _has_control_or_newline(clean_href):
        return None

    if _extract_origin(base_url) is None:
        return None

    try:
        href_parsed = urlsplit(clean_href)
    except ValueError:
        return None

    if href_parsed.scheme:
        if href_parsed.scheme.lower() not in ALLOWED_SCHEMES:
            return None
        if not href_parsed.hostname:
            return None

    try:
        resolved = urljoin(base_url.strip(), clean_href)
        parsed = urlsplit(resolved)
        _safe_port(parsed.netloc, parsed.port)
    except ValueError:
        return None

    if parsed.scheme.lower() not in ALLOWED_SCHEMES or not parsed.hostname:
        return None

    if parsed.username is not None or parsed.password is not None:
        return None

    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))
