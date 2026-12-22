# Internet Archaeologist MVP — v0.6-mvp Release Notes

## Summary

Phases 0–6 of `guide.pdf` are implemented: a user can submit a URL, run a bounded isolated headless Chromium scan, and explore an evidence-backed page–domain–resource graph with a request table and evidence drawer.

Release tag: `v0.6-mvp`

## Included

- **Bounded scanner**: same-origin crawl with server-clamped `max_pages` (cap 50), `max_depth` (cap 3), page/scan timeouts, fresh Chromium context per scan, service workers blocked, WebSockets blocked, and `page.route` guard.
- **Safety**: URL policy (scheme, userinfo, DNS via `asyncio.to_thread`, global/multicast IP checks, IPv4-mapped IPv6 checks), local filtering IP-pinning egress proxy with redirect-hop validation and DNS-rebinding protection, sensitive query-parameter redaction, no cookies/auth headers/response bodies stored.
- **Network capture**: pages, links, requests, statuses, resource types, approximate timings, sizes when available, redirect chains, failures, blocked requests, and proxy/route-guard block reasons.
- **Graph & results APIs**: `pages`, `requests` (paginated/filterable), `graph` (`overview` / expanded domain views + filters), and full JSON `export` with scan config, environment, limitations, pages, requests, domains, and graph.
- **Dashboard**: React/TypeScript/Vite/Tailwind UI with scan form, 1.5s polling progress panel, cancel, Cytoscape graph, filters/search/node details, paginated/filterable request table, and evidence drawer. Scanned data is rendered as plain text only.
- **Responsible crawling & lifecycle**: per-host throttling, `robots.txt` check with visible warnings, identifying User-Agent, guaranteed browser/proxy cleanup, scan deletion, and 7-day retention cleanup.
- **Hardening & release**: adversarial safety suite, `DELETE /api/scans/{id}`, retention loop, environment metadata, Dockerfile (non-root `scanner` user, Playwright Chromium with its `libatomic1` runtime dependency, built frontend served by FastAPI), `docker-compose.yml` (read-only rootfs, dropped capabilities, named data volume, no host secrets), and fail-closed container egress firewall (`IA_EGRESS` iptables/ip6tables chain) installed before dropping privileges.

## Verification

Observed in the development environment:

- Backend: `../.venv/bin/pytest -q` → **291 passed**.
- Frontend: `npm test` → **93 passed** across 9 test files.
- Frontend build: `npm run build` → **passed**.
- Local end-to-end fixture scan (real fixture server + backend serving the built frontend, real Chromium, temporary database): **completed** with 5 pages, 27 requests, 7 overview nodes, 35 overview edges, 13 expanded `127.0.0.1` nodes; export environment populated (`browser_version` observed), export limitations present, scan delete verified, dashboard `index.html` served.
- Secrets scan: `../.venv/bin/python scripts/scan_db_for_secrets.py data/archaeologist.db` → **OK**.
- `docker-compose.yml` YAML parse → **ok**.
- `git diff --check` → clean.

Verified on a clean Docker host:

- `docker compose build` / `docker compose up` with the safe fixture-only defaults.
- Container runtime processes run as the non-root `scanner` user (uid/gid `10001`).
- `IA_EGRESS` IPv4/IPv6 firewall chain installed and metadata/private egress blocked.
- In-container fixture scan completed through the API and rendered in the dashboard.
- Authorized public-site scan completed with explicit `ALLOW_PUBLIC_TARGETS` opt-in.
- The README Phase 6c clean-machine checklist passed end to end.

The original development environment had no Docker/Podman installed, so the Docker runtime checks above were recorded from the clean Docker host rather than that machine.

**Public-target scanning remains off by default and requires both opt-in env vars plus authorization to scan the target.**

## Known Limitations

- Results are **observed only** from one isolated browser session; no response bodies, cookies, or auth headers are stored, and sensitive query values are redacted.
- Service workers and WebSockets are blocked; non-proxied UDP/WebRTC is mitigated by Chromium flags but not live-tested against STUN/TURN; browser background traffic is assumed to route through the proxy.
- `started_ms` / `duration_ms` are approximate event-arrival timings; `size_bytes` may be null.
- `wss://` tunnel contents are opaque to the proxy (destination IP is validated/pinned, page-level blocking is not a security boundary).
- Blocked-request correlation is by host/port within a visit window, so same-host concurrent blocks can share a match.
- `ALLOW_PUBLIC_TARGETS` requires both opt-in env vars and remains fixture-only by default; `DEV_ALLOW_LOCALHOST` is for local fixture development only.
- Single concurrent scan, SQLite storage, no user accounts/auth, no scan history list, no scheduled scans.
- Docker image runtime and `IA_EGRESS` firewall behavior were verified on a clean Docker host for `v0.6-mvp`; re-run the checklist after runtime, base-image, or firewall changes.

## What I'd Change Next

1. Run the README clean-machine Docker checklist on a Linux Docker host, verify the non-root process and `IA_EGRESS` chain in-container, and scan an authorized public site before enabling public targets.
2. For anything beyond local single-user use, add host/network-level egress allowlists and authentication/reverse-proxy controls in front of the scanner.
3. Consider post-MVP Phase 7 (technology fingerprinting, API clustering, tracker categories) and Phase 8+ only after collecting feedback from a real demo.

## Responsible Use

Scan only websites you own or have explicit permission to inspect. Do not bypass logins, CAPTCHAs, or rate limits. Results describe one browser session and do not reveal a site's private backend.
