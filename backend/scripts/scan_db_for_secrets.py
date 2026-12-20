#!/usr/bin/env python3
"""Scan a SQLite database for leaked secrets in columns and raw file bytes.

Usage:
    python scan_db_for_secrets.py <database.db> [SENTINEL ...]

Checks every table and column plus the raw ``.db`` file bytes for:
- each supplied sentinel value (if any),
- header-like secrets ("Bearer ", "Authorization", "Set-Cookie"), and
- unredacted sensitive URL query parameters (token=, session=, password=, ...).

Exits with code 0 when clean and code 1 when anything is found.
"""

from __future__ import annotations

import argparse
import re
import sqlite3
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

# Literal strings that should never appear anywhere in the database.
FORBIDDEN_LITERAL_PATTERNS: tuple[tuple[str, str], ...] = (
    ("Bearer header", "bearer "),
    ("Authorization header", "authorization"),
    ("Set-Cookie header", "set-cookie"),
)

REDACTED_VALUES = frozenset({"[REDACTED]", "%5BREDACTED%5D", "%5bredacted%5d"})
REDACTED_PREFIXES = ("[redacted]", "%5bredacted%5d")

# Sensitive query parameters from AGENTS.md; value must not be [REDACTED].
SENSITIVE_QUERY_RE = re.compile(
    r"(?i)(?:^|[?&;])(token|key|auth|session|password|secret|code|signature)=([^&\s#\"'<>]*)"
)


@dataclass(frozen=True)
class Finding:
    location: str
    kind: str
    detail: str


def _query_param_matches(text: str) -> list[tuple[int, str, str]]:
    """Return (match_index, param_name, raw_value) for unredacted sensitive params."""
    matches: list[tuple[int, str, str]] = []
    for match in SENSITIVE_QUERY_RE.finditer(text):
        name = match.group(1)
        value = match.group(2)
        if not value:
            continue
        lowered_value = value.lower()
        if value in REDACTED_VALUES or lowered_value.startswith(REDACTED_PREFIXES):
            continue
        matches.append((match.start(), name, value))
    return matches


def _scan_text_column(
    text: str,
    *,
    location: str,
    sentinels: Sequence[str],
    add_finding,
) -> None:
    for sentinel in sentinels:
        if sentinel in text:
            add_finding(Finding(location=location, kind="sentinel", detail=f"sentinel {sentinel!r}"))
    lowered = text.lower()
    for label, literal in FORBIDDEN_LITERAL_PATTERNS:
        if literal in lowered:
            add_finding(Finding(location=location, kind="pattern", detail=f"{label} ({literal!r})"))
    for _idx, name, value in _query_param_matches(text):
        add_finding(
            Finding(
                location=location,
                kind="unredacted_query",
                detail=f"unredacted query parameter {name}={value!r}",
            )
        )


def scan_db_for_secrets(
    db_path: str | Path,
    sentinels: Sequence[str] = (),
) -> list[Finding]:
    """Return all findings for a SQLite database file (columns + raw bytes)."""
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"Database file not found: {path}")

    clean_sentinels = [s for s in sentinels if isinstance(s, str) and s]
    findings: list[Finding] = []
    seen: set[Finding] = set()

    def add_finding(finding: Finding) -> None:
        if finding not in seen:
            seen.add(finding)
            findings.append(finding)

    # 1. Every table and every column.
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        table_rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
        ).fetchall()
        for (table_name,) in table_rows:
            quoted_table = '"' + str(table_name).replace('"', '""') + '"'
            column_rows = conn.execute(f"PRAGMA table_info({quoted_table})").fetchall()
            columns = [row[1] for row in column_rows]
            if not columns:
                continue
            for row_idx, row in enumerate(conn.execute(f"SELECT * FROM {quoted_table}")):
                for column_name, value in zip(columns, row):
                    if value is None:
                        continue
                    if isinstance(value, (bytes, bytearray)):
                        text = bytes(value).decode("utf-8", errors="ignore")
                    else:
                        text = str(value)
                    location = f"{table_name}.{column_name}[row {row_idx}]"
                    _scan_text_column(
                        text,
                        location=location,
                        sentinels=clean_sentinels,
                        add_finding=add_finding,
                    )
    finally:
        conn.close()

    # 2. Raw .db file bytes (catches deleted/free pages and appended data).
    raw_bytes = path.read_bytes()
    raw_text = raw_bytes.decode("latin-1")
    lowered_raw = raw_text.lower()
    file_label = path.name

    for sentinel in clean_sentinels:
        sentinel_bytes = sentinel.encode("utf-8")
        start = 0
        while True:
            offset = raw_bytes.find(sentinel_bytes, start)
            if offset < 0:
                break
            add_finding(
                Finding(
                    location=f"raw:{file_label}:byte {offset}",
                    kind="sentinel",
                    detail=f"sentinel {sentinel!r}",
                )
            )
            start = offset + 1

    for label, literal in FORBIDDEN_LITERAL_PATTERNS:
        start = 0
        while True:
            offset = lowered_raw.find(literal, start)
            if offset < 0:
                break
            add_finding(
                Finding(
                    location=f"raw:{file_label}:byte {offset}",
                    kind="pattern",
                    detail=f"{label} ({literal!r})",
                )
            )
            start = offset + 1

    for idx, name, value in _query_param_matches(raw_text):
        add_finding(
            Finding(
                location=f"raw:{file_label}:byte {idx}",
                kind="unredacted_query",
                detail=f"unredacted query parameter {name}={value!r}",
            )
        )

    return findings


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan a SQLite database for leaked secrets in columns and raw bytes."
    )
    parser.add_argument("db_path", help="Path to the SQLite .db file to scan")
    parser.add_argument(
        "sentinels",
        nargs="*",
        help="Additional sentinel values that must not appear anywhere in the database",
    )
    args = parser.parse_args(argv)

    try:
        findings = scan_db_for_secrets(args.db_path, args.sentinels)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except sqlite3.Error as exc:
        print(f"SQLite error while scanning: {exc}", file=sys.stderr)
        return 2

    if not findings:
        print(f"OK: no secrets or unredacted patterns found in {args.db_path}")
        return 0

    for finding in findings:
        print(
            f"FOUND [{finding.kind}] {finding.location}: {finding.detail}",
            file=sys.stdout,
        )
    print(f"{len(findings)} finding(s) in {args.db_path}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
