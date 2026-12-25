# Internet Archaeologist (MVP)

An evidence-backed website investigation tool that launches an isolated headless browser, runs a bounded same-origin crawl, captures observed network requests, and builds an interactive page–domain–resource graph.

> **Scope note:** This project implements the MVP (Phases 0–6 of `guide.pdf`) plus post-MVP Phases 7 and 8. Phase 7 technology fingerprinting, API pattern clustering, third-party categories, and evidence UI plus Phase 8 performance findings, waterfall, and live SSE progress are implemented; Phase 9 scan history, comparison, captured-graph blast-radius estimate (9a–9e), and optional isolated replay blast-radius v2 (9f) are implemented below. See `RELEASE_NOTES.md` for release status, verification results, and remaining clean-machine Docker checks.
>
> **MVP release status:** Local fixture verification passes. Docker build/run and the clean-machine checklist still need to be executed on a Docker host; public-target scanning remains off by default and blocked until that checklist passes. See `RELEASE_NOTES.md`.

---

## MVP Boundary

### What the MVP Will Observe (Phases 0–6)
- Public or explicitly authorized HTTP/HTTPS pages reachable within bounded `max_pages` and `max_depth` limits.
- Page titles and rendered-DOM internal links (`<a href>`), including discovered-but-unvisited links.
- Browser-initiated network requests: URL (with sensitive query values redacted), method, resource type, HTTP status code, timing (`started_ms`, `duration_ms`), transferred size (when available), redirect chains, failures, and blocked requests.
- Registrable domains contacted (`first-party` vs. `third-party` relative to the start URL) and an observed-only `page`–`domain`–`resource` graph where every edge links back to stored evidence.

### What the Scanner Cannot Observe
- Private backend source code, databases, server-side business logic, or internal infrastructure.
- Content behind authentication, paywalls, CAPTCHAs, or rate limits (never bypassed).
- Data transmitted via blocked channels (service workers, WebSockets, non-proxied UDP/WebRTC) or unvisited paths beyond configured crawl depth/page limits.
- Full request/response bodies, cookies, or `Authorization` headers (explicitly dropped/never persisted).
- Historical comparison, the captured-graph blast-radius estimate, and the optional isolated replay blast-radius v2 (9f) are implemented in Phase 9 (9a–9f). The AI assistant (post-MVP Phase 10) is not implemented. Phase 7 technology fingerprinting, API pattern clustering, third-party categories, and their Observed/Inferred/Unknown evidence UI are implemented; see the Phase 7 section below. Phase 8a performance findings and waterfall APIs, 8b dashboard performance and waterfall UI, 8c live progress streaming/live overview graph snapshots, and 8d dashboard SSE live progress with live graph growth are implemented.

### Responsible Use
Scan only websites you own or have explicit permission to inspect. Do not attempt to bypass authentication, CAPTCHAs, or rate limits.

---

## Phase 0 Setup & Local Fixture Site

### 1. Create virtual environment & install pinned dependencies
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt
playwright install chromium
```

### 2. Run the local fixture site
The fixture site serves the primary origin on `127.0.0.1` and a simulated third-party domain on `localhost` (both `127.0.0.1` and `::1` are bound on port `8001`):
```bash
python fixtures/test-site/server.py
```
Open `http://127.0.0.1:8001/` in your browser to verify all pages, assets, the `/old-page` redirect, the `404` asset, and the mock JSON API (`/api/mock-data`).

### 3. Run the Playwright hello-world check
With the fixture server running:
```bash
python fixtures/hello_playwright.py
```

---

## Phase 1: Safe Input & Storage

### 1. Initialize the SQLite database
From `backend/`:
```bash
../.venv/bin/python -m app.db
```

### 2. Run the FastAPI server
From `backend/`:
```bash
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```
To test against the local fixture site on `127.0.0.1:8001` / `localhost:8001` / `[::1]:8001`, set `DEV_ALLOW_LOCALHOST=true` (never enable in production).

### 3. Run tests
From `backend/`:
```bash
../.venv/bin/pytest -v
```

---

## Phase 2: Browser Scanner (Fixture-Only Safety Gate)

- `POST /api/scans` starts a background crawl using an isolated headless Chromium context (`service_workers="block"`, no persistent profile, no stored cookies), `POST /api/scans/{id}/cancel` cancels queued/running scans, and `GET /api/scans/{id}/pages` returns paginated discovered pages.
- **Pre-Phase 3 safety gate:** Until the Phase 3 local filtering IP-pinning egress proxy (`backend/app/scanner/egress_proxy.py`) is implemented and all of its verification tests pass, the scanner only visits configured fixture hosts and port (`127.0.0.1`, `localhost`, `::1` on `FIXTURE_PORT`). Any valid non-fixture public URL submitted to `POST /api/scans` fails immediately without launching a browser with error `"Non-fixture targets are disabled until the egress proxy is implemented"`.

---

## Phase 3: Network Capture — Manual DevTools Comparison

You can compare the scanner's stored request rows for one fixture page against Chrome DevTools in your own browser:

1. Start the fixture server (`python fixtures/test-site/server.py`) and the API with the localhost dev gate enabled (from `backend/`):
   ```bash
   DEV_ALLOW_LOCALHOST=true ../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
2. Trigger a fixture scan and wait for it to finish (`status: "completed"`):
   ```bash
   curl -s -X POST http://127.0.0.1:8000/api/scans \
     -H 'Content-Type: application/json' \
     -d '{"url":"http://127.0.0.1:8001/","max_pages":20,"max_depth":2,"settle_time_ms":400}'
   curl -s http://127.0.0.1:8000/api/scans/<SCAN_ID>
   ```
3. Open Chrome/Chromium DevTools (**Network** tab), check **Disable cache** and **Preserve log**, open the same fixture page (for example `http://127.0.0.1:8001/about`), then hard-reload. Keep Preserve log on for `/old-page`: the 302 hop and `/redirect-target` 200 hop count as two requests. Chromium may also fetch `/favicon.ico` automatically; count or ignore it consistently.
4. Compare DevTools' list for that page to the stored rows for the same page (replace the page URL filter as needed, e.g. `%/about` or `%/old-page`):
   ```bash
   sqlite3 backend/data/archaeologist.db "
     SELECT r.method, r.url, r.resource_type, r.status_code, r.blocked, r.failed
     FROM requests r JOIN pages p ON p.id = r.page_id
     WHERE r.scan_id = '<SCAN_ID>' AND p.url LIKE '%/about'
     ORDER BY r.url;"
   ```
   The stored request counts, resource types, and statuses (including the `/static/missing.js` 404) should match the DevTools rows for that page visit, apart from any automatic browser extras such as `/favicon.ico`.




---

## Phase 4: Evidence-Backed Graph & Results APIs

Every scan builds its derived rows before the terminal status is committed: `domains` from stored requests, then `nodes` and deduplicated `edges` from stored pages/links/requests. Graph builds are offline (no browser and no new network traffic) and can be re-run; failures or timeouts are recorded as scan warnings and never mask the scan result or delay releasing the single scan slot.

### Results endpoints (from `backend/`)
Start the fixture server (`python fixtures/test-site/server.py`) and the API with the dev fixture gate:
```bash
DEV_ALLOW_LOCALHOST=true ../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Create a fixture scan, then query results (replace `<SCAN_ID>`):
```bash
SCAN_ID=$(curl -s -X POST http://127.0.0.1:8000/api/scans \
  -H 'Content-Type: application/json' \
  -d '{"url":"http://127.0.0.1:8001/","max_pages":20,"max_depth":2,"settle_time_ms":400}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["scan_id"])')

curl -s "http://127.0.0.1:8000/api/scans/$SCAN_ID/pages"
curl -s "http://127.0.0.1:8000/api/scans/$SCAN_ID/requests?limit=50&offset=0&resource_type=script&status_code=200"
curl -s "http://127.0.0.1:8000/api/scans/$SCAN_ID/graph"
curl -s "http://127.0.0.1:8000/api/scans/$SCAN_ID/graph?view=expanded&domain=127.0.0.1"
curl -s "http://127.0.0.1:8000/api/scans/$SCAN_ID/export" > "scan-$SCAN_ID.json"
```

- `GET /api/scans/{id}/requests` — paginated (`limit` default `100`, max `500`; `offset` default `0`) requests ordered by `id ASC`, each including `page_url` and `page_title`. Filters are ANDed: `domain` (matches hostname or registrable domain), `resource_type`, `status_code`, and `page_id`. Response shape: `{scan_id, total, limit, offset, items}`.
- `GET /api/scans/{id}/graph` — stored graph in `view=overview` (default) or `view=expanded&domain=<domain>`. Response shape: `{scan_id, status, view, domain, nodes, edges}`. Non-terminal scans return `200` with whatever graph is stored (often empty); unknown scans return `404 SCAN_NOT_FOUND`. Other errors are `400` with `INVALID_VIEW`, `DOMAIN_REQUIRED`, or `UNKNOWN_DOMAIN`.
- `GET /api/scans/{id}/export` — full JSON export: redacted scan metadata (`id`, `start_url`, status, timestamps, `elapsed_ms`, error, cancellation flag, warnings), stored `config`, `environment` (live scans record browser version, timestamp, and scanner identity; older/seeded scans may be `null`), a static human-readable `limitations` statement, all `pages`, `requests`, `domains`, and the complete `graph` (all nodes and edges). It never exposes cookies, auth headers, or unredacted sensitive query values.

### Graph vocabulary
- **Nodes** are unique per scan by `stable_key`:
  - `page` → `page:<norm_key>` for in-scope pages, with `{url, norm_key, depth, status}` metadata.
  - `domain` → `domain:<registrable_domain>` (hostname fallback, e.g. `127.0.0.1`/`localhost`), collapsing subdomains into one node with `{hostnames, is_first_party}` metadata.
  - `resource` → `resource:<normalized redacted URL>` for distinct non-document HTTP(S) request URLs (including blocked/failed requests), with `{norm_key, url, resource_types, hostname, registrable_domain, is_first_party}` metadata. `document` requests represent pages and are excluded from resource nodes/edges but still provide `DOMAIN_USED_BY_PAGE` evidence. `data:`, `blob:`, and `about:` URLs are skipped.
- **Edges** are deduplicated by `(source_id, target_id, relation)` with `metadata: {"count": N}`; every edge has exactly one evidence reference (`request_id` XOR `evidence_page_id`):
  - `PAGE_LINKS_TO` (page → page, evidence `evidence_page_id` from the source page's stored internal links)
  - `DOMAIN_USED_BY_PAGE` (page → domain, evidence `request_id`)
  - `PAGE_REQUESTED` (page → resource, evidence `request_id`)
  - `RESOURCE_HOSTED_ON` (resource → domain, evidence `request_id`)
- **Views & filters:**
  - `view=overview` returns page + domain nodes and only `PAGE_LINKS_TO` / `DOMAIN_USED_BY_PAGE` edges (fixture: 7 nodes vs. 27 requests).
  - `view=expanded&domain=<domain>` additionally returns resource nodes hosted on that domain (`domain` accepts the registrable domain or a hostname mapped to it) plus that domain's `PAGE_REQUESTED` / `RESOURCE_HOSTED_ON` edges.
  - `first_party=true|false` filters domain/resource nodes and incident edges by first-party status.
  - `resource_type=<type>` filters resource nodes (and incident edges) by observed resource type when `view=expanded`.

### Golden fixtures & checks
- `backend/tests/golden/fixture_requests.json` stores the deterministic id-free fixture request trace (pages with links, requests, domains).
- `backend/tests/golden/fixture_graph.json` stores the canonical golden graph (stable keys, relation, evidence kind, count; no ids, timings, or sizes; port replaced with `<PORT>`).
- Regenerate from `backend/` (dry-run by default; `--confirm` rewrites):
  ```bash
  ../.venv/bin/python scripts/regenerate_golden_trace.py --confirm
  ../.venv/bin/python scripts/regenerate_golden_graph.py --confirm
  ```
- Check a populated database for leaked secrets (the script exits `0` when clean):
  ```bash
  ../.venv/bin/python scripts/scan_db_for_secrets.py data/archaeologist.db
  ```

### Known limits
- Results are **observed only** from one browser session: no response bodies, cookies, or auth headers are stored, and sensitive query parameter values are redacted before persistence.
- Service workers and WebSockets are blocked; non-proxied UDP/WebRTC is mitigated but assumed. Browser background traffic and closed-popup/pages beyond `max_pages`/`max_depth` are not recorded.
- `started_ms`/`duration_ms` are approximate event-arrival timings and `size_bytes` may be `null`; blocked requests store `status_code: null`, `blocked: true`, and a fixed reason code.
- Public scanning remains disabled by default (`ALLOW_PUBLIC_TARGETS` off, fixture-only safety gate). The explicit opt-in env vars, full public URL policy, proxy enforcement, startup warning, and per-scan warning are wired in Phase 6a, and the Docker entrypoint installs strict container/network egress firewall rules in Phase 6c. The Phase 6c clean-machine Docker checklist has passed for `v0.6-mvp`; public targets still require explicit opt-in and authorization to scan the target.
- Scan deletion (`DELETE /api/scans/{id}`) and 7-day retention cleanup are implemented in Phase 6b. The React dashboard, Docker packaging, non-root runtime, and container egress firewall are implemented in Phases 5 and 6c.

---

## Phase 5: Frontend MVP

Parts 5a, 5b, 5c and 5d are implemented.

### Part 5a: Scan form and progress panel

The React + TypeScript + Vite + Tailwind frontend lives in `frontend/`. The Vite dev server proxies `/api` to `http://127.0.0.1:8000`, so the backend needs no CORS changes. The scanner remains fixture-only.

Dependencies are pinned to exact versions in `frontend/package.json`, with `frontend/package-lock.json` committed. The frontend was verified with Node `v24.12.0` and npm `11.6.2`.

#### Run the fixture site, backend and frontend together

Prerequisite: complete the one-time Python/venv and Playwright Chromium setup in Phase 0. If `backend/data/archaeologist.db` does not exist yet, initialize it once from `backend/`:

```bash
cd backend
../.venv/bin/python -m app.db
cd ..
```

Then use three terminals from the repository root:

1. **Fixture site** (primary `127.0.0.1:8001` and simulated third-party `localhost:8001`):
   ```bash
   .venv/bin/python fixtures/test-site/server.py
   ```
2. **Backend API** with the local fixture gate enabled:
   ```bash
   cd backend
   DEV_ALLOW_LOCALHOST=true ../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
3. **Frontend** (installs exact locked dependencies once, then starts Vite on port `5173`):
   ```bash
   cd frontend
   npm ci
   npm run dev
   ```

Open `http://localhost:5173` and scan the fixture URL `http://127.0.0.1:8001/`.

- `DEV_ALLOW_LOCALHOST=true` permits only the configured fixture hosts (`127.0.0.1`, `localhost`, `::1`) on the fixture port (`8001` by default). Never enable it in production.
- Public targets remain disabled by default (`ALLOW_PUBLIC_TARGETS` off). Submitting a valid public URL creates a scan that fails with `"Non-fixture targets are disabled until the egress proxy is implemented"`, shown in the progress panel; blocked/invalid targets return errors on the form. The explicit public-target opt-in is wired in Phase 6a and the Phase 6c Docker entrypoint installs the container egress firewall; keep Docker Compose defaults off and complete the Phase 6c clean-machine verification before enabling public targets.
- The form sends URL, max pages (server cap 50) and max depth (server cap 3). Out-of-range integers are sent to the server so the real clamping warnings are displayed in the progress panel.
- The progress panel originally polled `GET /api/scans/{id}` every 1.5 seconds (Phase 5a); as of Phase 8d it consumes the scan's SSE stream instead, stops at `completed`/`cancelled`/`failed` and on unmount, and shows a Connection problem state with Retry if the stream fails.

### Part 5b: Interactive graph view

The dashboard fetches `GET /api/scans/{id}/graph` only after the scan reaches a terminal status (`completed`, `cancelled`, or `failed`). The graph is rendered with the exact-pinned `cytoscape@3.35.1` dependency (no layout plugin).

- **Overview layout:** `view=overview` shows page and domain nodes in a built-in Cytoscape grid layout. Pages are blue rounded rectangles, domains are amber diamonds, and resources (in expanded view) are green rounded rectangles. Third-party nodes have a dashed red border.
- **Click to inspect:** tapping a node (or choosing a search result) opens the Selected node details panel with node metadata, counts, connected pages, and incident edges. Domain nodes include an **Expand domain** action that loads that domain's resource nodes and edges.
- **Search:** the client-side search box matches node labels, URLs, domains, and node types. Matches are highlighted and other nodes are dimmed; matching nodes are also listed as buttons for keyboard selection.
- **Filters:** the Party filter reloads the graph with `first_party=true|false`; the Resource type filter applies to resource nodes in expanded domain view. Changing view or domain resets the resource-type selection, and **Clear filters** resets party and resource-type filters. Loading, empty, and error states are shown in the graph panel, with **Retry graph** for failed graph requests.
- **Untrusted text:** scanned titles, URLs, domain names, and API errors are rendered as plain text only, with no HTML injection, clickable scanned URLs, HTML tooltips, or browser storage of scan data.

### Part 5c: Request table

After a scan reaches a terminal status, the dashboard loads captured requests from `GET /api/scans/{id}/requests` and visited pages from `GET /api/scans/{id}/pages` (for the page filter).

- **Table columns:** request ID, status (success codes, failures, blocked, unfinished, with plain-text failure detail and redirect source), method, resource type, URL, causing page (title and URL, plus page ID), start offset, duration, and size. Missing timings and sizes render as `—`.
- **Filters:** Domain, Resource type, Status code (validated as a whole number from 100 to 599), and Page (populated from the scan's pages). Filters are applied together with **Apply filters**, reset pagination to the first page, and can be reset with **Clear filters**. The page filter shows loading and reload states if pages cannot be loaded.
- **Pagination:** requests are requested in deterministic ascending ID order with page sizes of 25 (default), 50, or 100. The footer shows the visible range, total, and page number, with Previous/Next controls.
- **States:** the panel explains that requests appear after the scan stops while running, and shows empty states for scans with no requests or filters with no matches. Request errors render the shared error notice with **Retry requests**.
- **Untrusted text:** request URLs, page titles, failure text, and errors are rendered as plain text only, with no HTML injection, clickable scanned URLs, HTML tooltips, or browser storage.

### Part 5d: Evidence drawer

Selecting a request row (click, `Enter`/`Space`, or its request-ID button) or a graph edge (tapping an edge on the canvas, choosing an incident edge in node details, or choosing an edge from the request's evidence list) opens a right-hand evidence drawer. The drawer loads `GET /api/scans/{id}/export` once per scan and resolves evidence client-side without any new backend routes.

- **Request evidence:** shows the request's full observed fields (ID, status, method, resource type, status code, start offset, duration, size, failed/blocked flags, redirect source, failure detail, and URL), the page that caused it (ID, status, depth, title, and URL), and every graph edge that references the request with its relation, endpoints, and occurrence count. Each edge can be selected in place.
- **Edge evidence:** shows the edge's relation, count, source and target nodes, and its attached evidence: the sample request for `PAGE_REQUESTED`, `RESOURCE_HOSTED_ON`, and `DOMAIN_USED_BY_PAGE` edges, or the evidence page for `PAGE_LINKS_TO` edges. Cross-links navigate directly between edge and request evidence in the same drawer.
- **States and accessibility:** explains loading, export errors (with **Retry evidence**), and missing references. The drawer closes with **Close**, `Escape`, or the backdrop and restores focus to the previously focused control.
- **Untrusted text:** all request, page, node, and error values are rendered as plain text only, with no HTML injection, clickable scanned URLs, HTML tooltips, or browser storage.
- **Existing API only:** the current backend has no dedicated evidence lookup or single-request lookup route; the drawer uses the existing export payload (`pages`, `requests`, and all graph nodes/edges) and makes no backend or schema changes.

#### Frontend checks

```bash
cd frontend
npm test
npm run build
```

Backend tests remain green from `backend/`:

```bash
cd backend
../.venv/bin/pytest -q
```

#### Frontend scope and security

- 5a includes scaffolding, the typed API client for create/status/cancel, the scan form and the progress panel. 5b adds the Cytoscape graph view and graph API client. 5c adds the requests/pages API clients and the paginated, filterable request table. 5d adds request/edge selection and the evidence drawer backed by the existing scan export endpoint.
- The current backend has no dedicated evidence lookup or single-request lookup route; the drawer reads the existing `/export` response once per scan. See `AGENTS.md` Phase 5 notes.
- All scanned/backend text (titles, URLs, warnings, errors) is rendered as plain text only; scanned URLs are not clickable links and scan data is not stored in browser storage. The full rules are in `AGENTS.md` Section 3.

---

## Phase 6a: Safety Hardening

- The egress proxy now tries each DNS-validated IP address in order without re-resolving, with a per-address connect timeout and an overall connect deadline. Refused requests still make zero upstream connections.
- `backend/tests/test_safety_suite.py` covers loopback, private, link-local, cloud metadata, obfuscated IP, userinfo, redirect, DNS rebinding, IPv6, and sub-resource/form-POST SSRF cases through URL policy and the real browser/proxy path using injected test resolvers (no real internet).
- `ALLOW_PUBLIC_TARGETS` remains **off by default** in config, tests, README defaults, `Dockerfile`, and `docker-compose.yml`. Public targets are allowed only when both `ALLOW_PUBLIC_TARGETS` and `CONFIRM_PUBLIC_TARGET_EGRESS` are set, the URL passes the full public URL policy, and traffic still runs through the proxy; private/loopback targets and `DEV_ALLOW_LOCALHOST` fixture rules are never relaxed. Enabling it logs a startup warning and adds `"public targets enabled"` to every scan.
- **Release blocker / Phase 6c status:** the Phase 6c Docker entrypoint installs strict container egress firewall rules (fail closed) before dropping to the non-root scanner user. Public targets remain off by default and should not be exposed until the Phase 6c clean-machine Docker verification checklist has been run on the deployment host.
- Run the safety suite from `backend/`:
  ```bash
  ../.venv/bin/pytest -q tests/test_safety_suite.py
  ../.venv/bin/pytest -q
  ```

## Phase 6b: Responsible Crawling, Lifecycle & Retention

- **Per-host throttling:** page visits to the same host are spaced by `PER_HOST_DELAY_S` (`0.25s` by default) between visit starts, with cancellation and scan-budget awareness. Throttle sleeps are skipped when the remaining scan budget is too tight.
- **robots.txt warning:** the crawler fetches each origin's `/robots.txt` through the browser session (proxy + route guard, identifying User-Agent), caches the rules per origin, and skips disallowed pages with a visible warning stored in `scan.warnings_json` (`robots.txt disallowed <url>; page skipped.`). Missing `robots.txt` (404) allows crawling without a warning; fetch failures add a visible warning and continue. The robots body is transient and never stored.
- **Identifying User-Agent:** Chromium requests and the robots check use `SCANNER_USER_AGENT` (`InternetArchaeologist/0.1 ...`). Tests assert the header on fixture requests.
- **Cleanup guarantee:** `BrowserSession` closes pages, context, browser, Playwright, and its egress proxy in `finally` blocks on success, navigation error, timeout, and cancellation; existing browser/proxy/lifecycle tests verify no Chromium descendants or listening proxy ports remain.
- **Delete scan:** `DELETE /api/scans/{id}` returns `{"scan_id": "...", "deleted": true}` after deleting the scan and all child `pages`, `requests`, `domains`, `nodes`, `edges`, and `technology_detections` rows. Unknown scans return `404 SCAN_NOT_FOUND`; `queued`/`running` scans return `409 SCAN_ACTIVE` (cancel before deleting).
- **Retention:** expired scans older than `RETENTION_DAYS` (`7`) — measured from `finished_at` or `started_at` — are purged at startup and by an hourly background cleanup loop (`RETENTION_CLEANUP_INTERVAL_S`), deleting all associated rows.
- **Environment metadata:** live scans populate `scan.environment_json` with `browser`, `browser_version`, `scanner_user_agent`, `python_version`, and UTC `timestamp`, and `/export` passes it through. Seeded/legacy scans with `null` environment remain compatible.
- **Tests:** `backend/tests/test_hardening_6b.py` covers throttling, robots allow/disallow/missing warnings, User-Agent, environment capture/export, delete rules/cascade, and retention startup + periodic cleanup. Run it with:
  ```bash
  ../.venv/bin/pytest -q tests/test_hardening_6b.py
  ```
- Docker packaging, non-root container setup, container/network-level egress firewall rules, and the clean-machine verification checklist are implemented/documented in Phase 6c below. Public scanning remains off by default and should stay blocked until that checklist passes on the deployment host.

## Phase 6c: Docker Packaging, Non-Root Runtime & Container Egress Firewall

### What is included
- **`Dockerfile`** — multi-stage build: Node 24 builds the React frontend; Python 3.11 installs pinned backend requirements and Playwright Chromium, creates the non-root `scanner` user (uid/gid `10001`), and copies the built frontend to `/app/frontend-dist`. FastAPI serves the dashboard at `/` via `FRONTEND_DIST_DIR` without masking `/api` 404 envelopes.
- **`docker-compose.yml`** — one `app` service published only on `127.0.0.1:8000`, persisted SQLite database in the named `scanner-data:/data` volume, read-only root filesystem, writable `/tmp` tmpfs, `init: true`, `no-new-privileges:true`, `cap_drop: ALL` plus only `NET_ADMIN`, `SETGID`, and `SETUID`. No host secrets, `.env`, SSH keys, or Docker socket are mounted. Defaults keep `ALLOW_PUBLIC_TARGETS=false`.
- **`docker/entrypoint.py`** — starts as root only long enough to install the container egress firewall (`NET_ADMIN`), then drops all privileges to the non-root `scanner` user before starting the optional loopback fixture server and `uvicorn`/Chromium. If strict firewall installation fails, the container refuses to start (fail closed). `SCANNER_EGRESS_FIREWALL=off` exists for local debugging only and is refused when `ALLOW_PUBLIC_TARGETS` is enabled.
- **Container egress firewall (`backend/app/container_egress.py`)** — installs an IPv4 `iptables` (and IPv6 `ip6tables` when a non-loopback IPv6 interface exists) `OUTPUT` chain `IA_EGRESS`. It allows loopback (local proxy, fixture server, Docker embedded DNS), established/related connections, DNS port 53, and public TCP 80/443 only. It rejects private/RFC1918, CGNAT, non-loopback loopback, link-local/cloud metadata (`169.254.0.0/16`), multicast, reserved/documentation, and IPv6 transition/private ranges. This complements, and does not replace, `url_policy` and the IP-pinning `EgressProxy`.
- **Container Chromium mode** — `SCANNER_CHROMIUM_CONTAINER_MODE=true` adds `--no-sandbox` and `--disable-dev-shm-usage`; Chromium still runs as the non-root `scanner` user, with container isolation and the egress firewall as compensating controls.

### Run with Docker Compose (safe fixture-only defaults)
Prerequisites: Docker Engine with Compose v2 on a Linux host or Docker Desktop.

```bash
docker compose build
docker compose up -d
docker compose ps
```

Open `http://127.0.0.1:8000/` for the dashboard and scan the container-local fixture URL `http://127.0.0.1:8001/` (the fixture server binds loopback inside the container; it is not published to the host). Follow logs with `docker compose logs -f app`. Stop with `docker compose down` (the named scan database volume persists; use `docker compose down -v` to remove it).

### Clean-machine verification checklist
Run this on the machine where the container will be used. It is the required release check for public-target use. **This checklist passed on a clean Docker host for `v0.6-mvp`, including build/start, non-root scanner runtime, `IA_EGRESS` firewall enforcement, a fixture scan, and an authorized public-site scan. The original development environment had no Docker/Podman installed, so the runtime checks are recorded from that clean Docker host rather than the development machine.**

```bash
# 1. Build and start with safe defaults (fixture-only, strict egress firewall)
docker compose build
docker compose up -d
docker compose ps

# 2. Confirm the runtime processes run as the non-root scanner user (uid 10001)
docker compose exec --user scanner app id
docker top "$(docker compose ps -q app)"

# 3. Confirm the egress firewall chain is installed and blocks metadata/private targets
docker compose exec app iptables -S IA_EGRESS
docker compose exec app sh -c 'ip6tables -S IA_EGRESS 2>/dev/null || true'
docker compose exec app python -c "import socket; s=socket.socket(); s.settimeout(2); print('metadata connect_ex:', s.connect_ex(('169.254.169.254', 80)))"
# Expect a quick nonzero result (rejected), not a successful connection.

# 4. Verify a fixture scan succeeds through the API
SCAN_ID=$(curl -s -X POST http://127.0.0.1:8000/api/scans \
  -H 'Content-Type: application/json' \
  -d '{"url":"http://127.0.0.1:8001/","max_pages":20,"max_depth":2,"settle_time_ms":400}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["scan_id"])')
curl -s "http://127.0.0.1:8000/api/scans/$SCAN_ID"          # poll until status is "completed"
curl -s "http://127.0.0.1:8000/api/scans/$SCAN_ID/graph"
curl -s "http://127.0.0.1:8000/api/scans/$SCAN_ID/export" | python3 -m json.tool | head -40
```

Also confirm:
- `http://127.0.0.1:8000/` renders the dashboard from the same container and scanning the fixture shows pages, requests, graph nodes/edges, and export.
- `docker inspect "$(docker compose ps -q app)"` shows only the `scanner-data` volume mounted at `/data` and no host secrets or Docker socket.
- If the host has an IPv6 interface, `ip6tables -S IA_EGRESS` shows the IPv6 reject/allow chain as well.

### Optional public-target opt-in (only after the checklist passes)
Public scanning is **off by default** and should stay blocked until the clean-machine checklist above passes and you are authorized to scan the target. Only then, opt in explicitly with both env vars and disable the fixture gate/site:

```bash
DEV_ALLOW_LOCALHOST=false RUN_FIXTURE_SITE=false \
ALLOW_PUBLIC_TARGETS=true CONFIRM_PUBLIC_TARGET_EGRESS=I_ACCEPT_PUBLIC_EGRESS_RISK \
docker compose up -d --build
```

Scan only sites you own or have explicit permission to inspect (for example, your own site or the IANA documentation domain `https://example.com/`). Keep the port bound to `127.0.0.1`; the MVP has no authentication. For anything beyond local single-user use, also add host/network-level egress allowlists and access controls in front of the container. The app logs a loud startup warning and adds `"public targets enabled"` to every scan when this opt-in is active.

## Phase 6d: MVP Release Finalization

- **Release notes:** `RELEASE_NOTES.md` records the `v0.6-mvp` scope, verification results, known limitations, clean-machine Docker checks, and next steps.
- **Local release verification:** with the fixture server and backend serving the built frontend from `FRONTEND_DIST_DIR`, a real Chromium fixture scan completed with 5 pages, 27 requests, 7 overview nodes, 35 overview edges, and 13 expanded `127.0.0.1` nodes; export environment/limitations and scan deletion were verified.
- **Release tag:** `v0.6-mvp` is the MVP release tag.
- **Clean-machine verification:** the Docker build/start, non-root scanner runtime, `IA_EGRESS` firewall, fixture scan, and an authorized public-site scan passed on a clean Docker host.
- **Public scanning:** remains off by default and requires explicit opt-in plus authorization to scan the target.
- **What to change next:** see `RELEASE_NOTES.md` (host controls if exposing beyond localhost, then post-MVP phases; re-run the Docker checklist after runtime/base-image/firewall changes).

---

## Phase 7: Intelligence

Phase 7 is implemented in parts after the MVP. Parts 7a–7d are complete: backend rules, safe capture, derived persistence, results API/export, and the frontend labels and click-through evidence UI.

### Part 7a: Versioned rule catalogs and offline detectors
- `backend/app/analysis/intelligence/rules/technologies.v1.json` (catalog version `1.0.0`, 18 curated rules) matches script filenames, asset paths, allowlisted response headers, DOM markers, and domains. Each detection records the rule ID, catalog version, confidence, interpretation, and exact observed evidence (row IDs and matched pattern).
- `backend/app/analysis/intelligence/rules/categories.v1.json` (catalog version `1.0.0`, 8 curated categories) classifies observed third-party hostnames into analytics, advertising, tag manager, fonts, support, video, error monitoring, and social categories. Unmatched third-party domains are returned as `unknown` with a note that their purpose is not established by the scan.
- `cluster_api_requests()` groups observed `xhr`/`fetch` requests by host and normalized path pattern (numeric IDs → `{id}`, UUIDs → `{uuid}`, long hex segments → `{hex}`), preserves redacted sample URLs, and aggregates methods, statuses, content types, pages, request IDs, and timings.
- Catalog files are strict validated JSON; invalid catalogs raise `RuleCatalogError`. Detectors are pure, offline, deterministic, and make no network or database calls.

### Part 7b: Safe capture and derived persistence
- Added backwards-compatible SQLite migration support for `pages.dom_markers_json`, `requests.safe_headers_json`, and the derived `technology_detections` table.
- Only allowlisted response headers are retained: `cf-ray`, `content-type`, `server`, `x-aspnet-version`, `x-drupal-cache`, `x-generator`, `x-powered-by`, `x-shopify-stage`, and `x-vercel-id` (bounded values, max 4 distinct values per header).
- Only allowlisted DOM markers are retained: `meta_generator`, root attributes `data-reactroot`/`ng-version`, and globals `React`, `Vue`, `jQuery`, `__NEXT_DATA__`, `__NUXT__`, and `Shopify` (presence only).
- Cookies, `Authorization`, arbitrary headers, response bodies, form values, and unknown DOM data are never stored.
- Technology detections are rebuilt transactionally before a scan reaches a terminal status (and delete/retention cleanups remove them). Build failures or timeouts become scan warnings and never fail the scan.

### Part 7c: Intelligence results API and export
- `GET /api/scans/{id}/intelligence` returns:
  - `technology_catalog_versions` and stored `technologies` (`rule_id`, `rule_version`, `name`, `category`, `description`, `confidence`, `interpretation: "inferred"`, `evidence_total`, and bounded `evidence` with kind/page/request/field/observed value/matched pattern);
  - `api_patterns` clusters with interpretation `inferred`, request IDs, methods, page IDs, status counts, content types, redacted sample URLs, unique URL count, and duration aggregates;
  - `category_catalog_version`, matched `categories` with per-domain/page/request evidence and confidence, and `unclassified` third-party domains labeled `unknown` with an explanatory note.
- Non-terminal scans return `200` with empty arrays; unknown scans return `404 SCAN_NOT_FOUND`.
- `GET /api/scans/{id}/export` includes the same intelligence payload under `intelligence`, and the export `limitations` text distinguishes observed rows from inferred intelligence.

### Part 7d: Frontend intelligence labels and evidence UI
- Added hand-written API types and `getScanIntelligence` for `GET /api/scans/{id}/intelligence`.
- Added the **Intelligence** dashboard panel, which fetches only for terminal scans, supports loading/empty/error/retry states with abort cleanup, and displays:
  - inferred technologies with category, confidence, evidence count, rule ID/version, and catalog versions;
  - API pattern clusters with host, normalized path, methods, statuses, content types, contacting pages, and redacted original sample URLs (plus unique-URL count);
  - third-party categories with description, confidence, rule ID/version, domains, and contacting pages;
  - unclassified third-party domains labeled `Unknown` with their explanatory note.
- Introduced shared `Observed` / `Inferred` / `Unknown` badges across the graph, requests table, intelligence panel, and evidence drawer.
- Clicking a technology or category opens the existing evidence drawer with exact evidence and rule details:
  - technologies show rule ID/version, catalog versions, confidence, bounded evidence items (kind, field, observed value, matched pattern, page/request references), and request cross-navigation;
  - categories show rule ID/version, catalog version, confidence, contacting pages resolved to page titles/URLs from the export, per-domain evidence, matched domain, and request evidence with cross-navigation.
- All scanned/backend intelligence values render as plain text with no anchors, HTML, `title` attributes, or browser storage.

Run the Phase 7 backend tests from `backend/`:
```bash
../.venv/bin/pytest -q tests/test_intelligence_catalog.py tests/test_intelligence_technologies.py tests/test_intelligence_api_patterns.py tests/test_intelligence_categories.py tests/test_intelligence_capture.py tests/test_intelligence_builder.py tests/test_intelligence_api.py
```

Run the frontend tests and production build from `frontend/`:
```bash
npm test
npm run build
```

---

## Phase 8: Performance and live progress

### Part 8a: Performance model, findings API, and waterfall API (implemented)
- `backend/app/analysis/performance.py` derives page summaries and findings purely from stored `pages` and `requests` rows (no network, no schema change, no new dependencies).
- Metric definitions are returned by the API so their limits are explicit:
  - `started_ms`: approximate offset from the page visit start when the request event reached Python.
  - `duration_ms`: approximate elapsed time to `requestfinished`/`requestfailed`; `null` for unfinished requests.
  - `size_bytes`: Playwright-reported transferred response body plus response headers; `null` when unavailable.
  - `wait_ms` and `download_ms`: not exposed by the captured Playwright request events; reported as unavailable and never estimated.
  - `redirect_hops`: redirect links followed in a chain, derived from `redirected_from_id`.
- Findings thresholds live in `backend/app/config.py` and are echoed in responses: top 10 slowest requests (`PERF_SLOWEST_LIMIT`), long redirect chains of at least 2 hops (`PERF_LONG_REDIRECT_MIN_HOPS`), large assets at or above 256 KiB (`PERF_LARGE_ASSET_BYTES`), and pages with at least 20 requests (`PERF_HIGH_REQUEST_COUNT_PER_PAGE`). Failures are categorized as `blocked`, `failed`, `unfinished`, or `http_error`.
- `GET /api/scans/{id}/performance` returns `scan_id`, `status`, `available`, `metric_definitions`, `thresholds`, per-page summaries, and findings (`slowest_requests`, `failures`, `long_redirect_chains`, `large_assets`, `high_request_counts`). Non-terminal scans return `200` with empty pages/findings; unknown scans return `404 SCAN_NOT_FOUND`.
- `GET /api/scans/{id}/pages/{page_id}/waterfall` returns the page, its stored requests ordered by `started_ms` (nulls last, then request id), and `timeline_end_ms`. Unknown scans return `404 SCAN_NOT_FOUND`; pages not belonging to the scan return `404 PAGE_NOT_FOUND`.
- `GET /api/scans/{id}/export` now includes the same performance payload under `performance` and updated limitations describing approximate timings and unavailable wait/download phases.

Run the Phase 8a tests from `backend/`:
```bash
python3 -m pytest -q tests/test_performance.py
```

### Part 8b: Performance and waterfall UI (implemented)
- Added hand-written API types for performance findings, metric definitions, thresholds, page summaries, and page waterfalls, plus `getScanPerformance` and `getPageWaterfall` in `frontend/src/api/performance.ts`.
- Added the **Performance** dashboard panel:
  - fetches `GET /api/scans/{id}/performance` only for terminal scans with loading, empty/unavailable, error/retry, and abort cleanup states;
  - shows explicit metric definitions and availability, marking `wait_ms`/TTFB and `download_ms` as unavailable rather than estimated, plus the echoed thresholds;
  - shows per-page summaries with request/failure/blocked/unfinished/HTTP-error counts, total size, max duration, and an **Inspect** waterfall action;
  - lists slowest requests, categorized failures, long redirect chains, large assets, and high-request-count pages, with click-through to the existing request evidence drawer.
- Added the **Waterfall** dashboard panel:
  - waits for a terminal scan and a page selected from Performance;
  - fetches `GET /api/scans/{id}/pages/{page_id}/waterfall`, showing loading, empty, and error/retry states;
  - renders the page's stored requests in API order with status, method/type, redacted URL, timing bars derived from approximate start/duration, start/duration/size, and request evidence buttons;
  - uses `aria-hidden` decorative bars and renders all scanned/backend values as plain text with no anchors, HTML, `title` attributes, or browser storage.
- `DashboardPage` wires Performance and Waterfall panels into the shared evidence selection state and resets the selected waterfall page when the active scan changes. `PAGE_NOT_FOUND` maps to a readable error title.

Run the Phase 8b frontend tests and production build from `frontend/`:
```bash
npm test
npm run build
```

### Part 8c: Live progress SSE and live overview graph snapshots (implemented)
- `backend/app/live_events.py` adds an in-process, per-scan Server-Sent Events broker with a bounded sequence-numbered history (500 batches) and subscriber fan-out.
- Each batch is `{scan_id, seq, events}` where `seq` is a monotonically increasing per-scan integer and `events` contains:
  - `{"type": "scan_status", "data": <ScanStatusResponse>}`
  - `{"type": "graph", "data": <ScanGraphResponse overview>}` (pages + domains and their `PAGE_LINKS_TO` / `DOMAIN_USED_BY_PAGE` edges only)
- `GET /api/scans/{scan_id}/events` streams SSE frames with `id: <seq>`, `event: scan_batch`, and `data: <batch JSON>`. The response uses `text/event-stream`, `Cache-Control: no-cache`, and `X-Accel-Buffering: no`; a `: keep-alive` comment is emitted every `SSE_HEARTBEAT_INTERVAL_S` (15s) while idle.
- Reconnecting clients resume after their last sequence using the standard `Last-Event-ID` header or the `last_event_id` query parameter (query takes precedence). Missed batches are replayed from the bounded history; a client already caught up to a closed terminal channel receives no events and the stream closes immediately. Unknown scans return `404 SCAN_NOT_FOUND`. Legacy/seeded scans without a channel stream one current snapshot; terminal scans then close.
- The stream publishes the initial `queued` snapshot on scan creation, a `running` snapshot when the crawl starts, a refreshed snapshot after each page outcome commit in the crawler, and a final terminal snapshot (including completed graph) on completed, cancelled, and failed paths before closing the channel. Live refresh rebuilds domains and graph off the event loop (bounded by the existing build timeouts) and failures are logged without failing or delaying the scan; terminal snapshots are published only after the scan's derived data has been built.
- `rebuild_graph_for_scan` now synchronizes `nodes`/`edges` in place: existing stable keys and edge `(source, target, relation)` triples keep their row IDs across live snapshots while stale rows are deleted and new rows are inserted, so clients can merge graph updates without losing node/edge identity.
- Deleting a scan, retention purging, terminal close, client disconnect, and cancellation all unsubscribe/close affected channels. Existing `GET /api/scans/{id}` remains available for direct status checks and compatibility.
- Limits: the broker is in-memory and single-process only (not shared across workers or preserved across restarts), history is bounded to 500 batches per scan, and live graph payloads are the unfiltered overview graph; expanded-domain/resource graph views and filters continue to use `GET /api/scans/{id}/graph`. The frontend still polls in 8c; replacing polling with this stream is Part 8d.

Run the Phase 8c tests from `backend/`:
```bash
python3 -m pytest -q tests/test_live_progress.py
```

### Part 8d: SSE live progress and live overview graph in the dashboard (implemented)
- Replaced `useScanPolling` and the 1.5-second `GET /api/scans/{id}` polling loop with `useScanStream` (`frontend/src/components/useScanStream.ts`), which consumes `GET /api/scans/{scan_id}/events` from Phase 8c. The backend `GET /api/scans/{id}` route remains available for compatibility.
- Added a typed fetch-streaming SSE consumer in `frontend/src/api/scanEvents.ts`:
  - parses `event: scan_batch` frames across arbitrary chunk boundaries (LF or CRLF), handles multi-line `data:`, ignores `: keep-alive` comments and unknown event names, and validates every batch, event, status, graph, node, and edge payload with strict type guards (no `any`);
  - sends `Accept: text/event-stream` and resumes reconnects with `Last-Event-ID` from the last applied batch sequence;
  - maps non-OK envelopes, network failures, invalid payloads, and mid-stream read errors to the shared `ApiError` shape, and cancels the underlying reader on abort.
- `useScanStream` keeps the latest `scan_status` and live overview `graph` snapshots in memory:
  - applies only batches for the active scan whose `seq` is greater than the last applied sequence, and stops at terminal status;
  - preserves the last snapshot if the stream ends early or fails, then Retry reconnects from the last received sequence;
  - resets state and opens a fresh stream (without `Last-Event-ID`) when the active scan changes, and aborts on unmount. No polling and no browser storage.
- `GraphView` accepts an optional `liveGraph` snapshot and renders the unfiltered overview graph while the scan is queued/running. Live mode supports node/edge selection, search, and details but keeps filters, expanded-domain/resource views, and the Expand domain action terminal-only; terminal scans continue to fetch `GET /api/scans/{id}/graph` for filtering and expanded views.
- `GraphCanvas` now creates one Cytoscape instance per mounted canvas and updates it incrementally by element ID across snapshots: data and third-party classes are updated in place, new nodes/edges are added in a batched `cy.add`, stale elements are removed, and the grid layout re-runs only when elements are added. Selection and search highlighting survive updates, so the graph visibly grows as SSE batches arrive without destroying/recreating the canvas.
- `ProgressPanel` now receives `streamError` instead of `pollError`; `frontend/src/components/useScanPolling.ts` and `POLL_INTERVAL_MS` were removed (status helper functions remain in `polling.ts`). No new dependencies and no schema changes.
- Dashboard integration (`DashboardPage`) passes `stream.graph` to `GraphView` and feeds all existing panels from the streamed status. Scanned/backend values in the live graph and progress UI continue to render as plain text only.

Run the Phase 8d frontend tests and production build from `frontend/`:
```bash
npm test
npm run build
```

Phase 8d test files:
- `frontend/src/api/scanEvents.test.ts`: SSE chunking, CRLF/multi-line frames, heartbeat comments, `Last-Event-ID`, HTTP/network/invalid-payload/read-error mapping, abort cancellation.
- `frontend/src/components/useScanStream.test.tsx`: sequence ordering/dedup, foreign-scan filtering, terminal close, interrupted-stream retry with `Last-Event-ID`, network and `SCAN_NOT_FOUND` errors, scan-ID switches, and unmount abort.
- `frontend/src/App.test.tsx`: stream-based dashboard lifecycle, no polling, Retry resume, cancellation, failed gate scan rendering, and live overview graph snapshots appearing and growing while running.
- `frontend/src/graph/GraphView.test.tsx`: incremental live graph updates with Cytoscape identity preserved, layout only on element additions, selection/search retention, and terminal handoff to the graph API.

Verification recorded for this environment: `npm test` in `frontend/` passed 16 files / 148 tests, and `npm run build` passed (Vite reports the pre-existing chunk-size warning). No live manual browser smoke check was run for 8d in this environment.

---

## Phase 9: Time Machine and blast radius

### Part 9a: Environment metadata completion and scan history API (implemented)
- Environment metadata (`scanner/environment_json`, exported as `environment`) now includes a deployer-configured **`region`** label alongside `browser`, `browser_version`, `scanner_user_agent`, `python_version`, and UTC `timestamp`.
  - Set `SCANNER_REGION` in the server environment (trimmed, capped at 64 characters). Unset/blank defaults to `unspecified`. This is an operator-declared runtime label, not geolocation and never inferred from network observations.
  - Every scan created through `POST /api/scans` stores baseline environment metadata (`browser: null`, `browser_version: null`, region, time) immediately, so queued/cancelled/gate-failed scans still carry it. Once the browser launches, the crawler refreshes it with the actual `browser_version`. Seeded/legacy scans with `environment_json = null` remain readable.
- Added **`GET /api/scans`** (paginated scan history; no schema change):
  - Query params: `limit` (default `100`, max `500`), `offset` (default `0`); out-of-range values return `400 INVALID_CONFIG`.
  - Ordered newest-first (SQLite insertion order via `rowid`, since scans have no `created_at` column), with `total`, `limit`, `offset`, and items containing `scan_id`, redacted `start_url`, `status`, `started_at`, `finished_at`, `elapsed_ms`, `error`, `warnings_count`, stored `config` (passed through for legacy/minimal configs), aggregated `counters` (`pages_visited`, `requests_captured`, `domains`, `blocked_requests`, `failed_requests`), and stored `environment`.
  - Counters are aggregated with grouped SQL queries rather than per-scan status queries. `start_url` is redacted with the existing URL redaction rules before being returned.

Example:
```bash
curl -s "http://127.0.0.1:8000/api/scans?limit=20&offset=0" | python3 -m json.tool
```

Run the Phase 9a tests from `backend/`:
```bash
python3 -m pytest -q tests/test_phase9a_history.py
```

Phase 9a has no frontend changes; scan history UI and blast radius (9d–9e) are pending.

### Part 9b: Pure comparison engine (implemented)
- Added `backend/app/analysis/comparison.py`: a deterministic, offline comparison of two stored scans with no network or database calls (`build_scan_comparison(base, candidate)` over `ScanSnapshot` inputs).
- Entities use the graph's stable-key vocabulary:
  - pages: `page:<norm_key>` (in-scope page rows)
  - domains: `domain:<registrable_domain>` (hostname fallback when no domain row exists)
  - resources: `resource:<normalized redacted URL>` (non-document requests only)
- Each section reports sorted `added`, `removed`, and `retained` items; retained items include explicit attribute changes (with integer deltas where numeric):
  - pages: redacted URL, title, depth, status, request count, status mix, resource count/types
  - domains: hostnames, first-party flag, request count, status mix
  - resources: hostname, registrable domain, first-party flag, resource types, methods (uppercased), request count, status mix
- Status mixes count HTTP status codes plus exclusive `blocked`, `failed`, `unfinished`, and `unknown` buckets; `blocked`/`failed`/`unfinished` take precedence over HTTP status codes. Document requests count toward page request/status attributes but not resource keys. `data:`, `blob:`, `about:`, and malformed URLs are skipped for domain/resource aggregation while still counting toward page request totals.
- Comparability warnings (structured `code`, `field`, `message`) never suppress differences: `START_ORIGIN_MISMATCH` / `START_URL_MISMATCH`, per-field `CONFIG_MISMATCH`, `SCAN_NOT_COMPLETED`, per-field `ENVIRONMENT_MISMATCH` (or one warning when environment metadata is missing for one scan), `ROBOTS_EXCLUSION`, and `POSSIBLE_TRUNCATION` when visited pages reach `max_pages`. `comparable` is `True` only when no warnings were raised.
- Added a static `COMPARISON_LIMITATIONS` statement noting the comparison is derived from captured observations only and not evidence of site change, security, or privacy.
- Added `backend/tests/test_comparison.py` covering identical snapshots, known added/removed/retained differences, status mix precedence, request/document/resource accounting, redaction, URL normalization keys, input-order determinism, and every warning category.

Run the Phase 9b tests from `backend/`:
```bash
python3 -m pytest -q tests/test_comparison.py
```

### Part 9c: Comparison API, golden fixture, and Time Machine UI (implemented)
- Added `GET /api/scans/{scan_id}/compare?base_scan_id=<baseline_id>` in `backend/app/api/results.py` with Pydantic response models in `backend/app/schemas.py`.
  - Loads both snapshots (`Scan`, `Page`, `RequestRecord`, `Domain`) from SQLite and delegates to `build_scan_comparison(base, candidate)`.
  - Missing or blank `base_scan_id` returns `400 BASE_SCAN_REQUIRED`; missing baseline or candidate scan returns `404 SCAN_NOT_FOUND`.
- Added deterministic golden comparison fixture `backend/tests/golden/fixture_comparison.json` and regeneration helper `backend/scripts/regenerate_golden_comparison.py` (use `--confirm` to rewrite).
- Added Time Machine comparison UI (`frontend/src/api/comparison.ts`, `frontend/src/components/comparisonModel.ts`, `frontend/src/components/ComparisonPanel.tsx`) wired into `DashboardPage`:
  - Supports entering a baseline scan ID or loading recent stored scans from `GET /api/scans` on demand, swapping comparison direction, switching between Pages/Domains/Resources tabs, toggling unchanged retained items, and retrying errors.
  - Highlights comparability warnings (`comparable`, scope/config/environment/truncation/robots notices) alongside added/removed/changed items and attribute deltas, while rendering all scanned/backend values as plain text only with no browser storage.

Example:
```bash
curl -s "http://127.0.0.1:8000/api/scans/<candidate_id>/compare?base_scan_id=<base_id>" | python3 -m json.tool
```

Run the Phase 9c tests from `backend/` and `frontend/`:
```bash
python3 -m pytest -q tests/test_comparison_api.py
npm test
npm run build
```

### Part 9d: Scan history UI and dashboard scan switching (implemented)
- Added typed scan history & deletion API client in `frontend/src/api/history.ts` (`listScans` for `GET /api/scans`, `deleteScan` for `DELETE /api/scans/{id}`) plus `SCAN_ACTIVE` error mapping in `frontend/src/api/errors.ts` and `ScanDeleteResponse` in `frontend/src/types/api.ts`. Shared `listScans` with `frontend/src/api/comparison.ts`.
- Added `frontend/src/components/historyModel.ts` and `frontend/src/components/ScanHistoryPanel.tsx` wired into `DashboardPage`:
  - Loads paginated scan history on demand (`Load scan history`, configurable page sizes `10`/`25`/`50`, `Previous`/`Next`, `Refresh history`, and automatic refresh when already open and a scan is created or reaches terminal status).
  - Supports **Open scan** (loads any stored scan into the dashboard's live/terminal panels), **Compare with active** (wires the selected historical scan directly into `ComparisonPanel` as the baseline), and two-step confirmed **Delete** (disabled for `queued`/`running` scans, clearing the dashboard if the active scan was deleted).
  - Renders all scanned URLs, errors, and environment metadata as plain text only with no browser storage.

Run the Phase 9d frontend tests and production build from `frontend/`:
```bash
npm test
npm run build
```

### Part 9e: Captured-graph blast radius (implemented)
- Added `backend/app/analysis/blast_radius.py`: a pure, deterministic **captured-graph estimate** built from stored graph nodes/edges and requests. It performs a direct reverse traversal from one resolved domain:
  - Pages with a `DOMAIN_USED_BY_PAGE` edge to the domain node, plus pages with `PAGE_REQUESTED` edges to resources `RESOURCE_HOSTED_ON` that domain; each page reports its connection reasons, request count, exclusive status mix (`blocked`/`failed`/`unfinished`/`unknown` precedence), and graph edge evidence IDs.
  - Resources with a `RESOURCE_HOSTED_ON` edge to the domain node, including blocked/failed resources; each reports URL, hostname, resource types, first-party flag, request count, status mix, requesting page node IDs, and evidence IDs.
  - Request counts/status mixes include stored requests from in-scope pages; summary counts cover pages, resources, requests to the domain, blocked requests, and failed requests. No document requests become resources, matching the graph builder.
  - Explicitly labeled as an estimate with static limitations: it does not simulate blocking a domain and does not establish runtime dependency, failure, security, or privacy impact.
- Added `GET /api/scans/{scan_id}/blast-radius?domain=<registrable-or-hostname>` in `backend/app/api/results.py` with Pydantic response models in `backend/app/schemas.py`; no database schema changes or new dependencies.
  - Hostnames resolve to their observed registrable domain; missing/blank domain → `400 DOMAIN_REQUIRED`, unobserved domain → `400 UNKNOWN_DOMAIN`, unknown scan → `404 SCAN_NOT_FOUND`.
  - Non-terminal scans return `200` with the stored/empty partial graph state, matching `/graph`.
- Added deterministic golden fixture `backend/tests/golden/fixture_blast_radius.json` and `backend/scripts/regenerate_golden_blast_radius.py` (use `--confirm` to rewrite; scan/row IDs and the fixture port are canonicalized).
- Added frontend support:
  - `frontend/src/api/blastRadius.ts`, typed mirrors in `frontend/src/types/api.ts`, and pure helpers in `frontend/src/components/blastRadiusModel.ts`.
  - `frontend/src/components/BlastRadiusPanel.tsx` gated on terminal scan status and explicit domain submission, loading/empty/error/retry states, summary cards, connected pages/resources, plain-text limitations, and evidence buttons that open the existing evidence drawer.
  - Domain nodes in `NodeDetails` offer **Show blast radius**, wired through `GraphView` and `DashboardPage` so selecting a domain from the graph opens the estimate for that domain.
  - All scanned/backend values render as plain text only (no anchors, HTML, `title` attributes, or browser storage); in-flight fetches abort on unmount/domain change.

Example:
```bash
curl -s "http://127.0.0.1:8000/api/scans/<scan_id>/blast-radius?domain=localhost" | python3 -m json.tool
```

Regenerate the golden fixture from `backend/`:
```bash
python3 scripts/regenerate_golden_blast_radius.py            # verify/diff only
python3 scripts/regenerate_golden_blast_radius.py --confirm  # rewrite fixture
```

Run the Phase 9e tests from `backend/` and `frontend/`:
```bash
python3 -m pytest -q tests/test_blast_radius.py
npm test
npm run build
```

### Part 9f: Blast radius v2 — isolated domain-blocking replay (implemented)
- Added `POST /api/scans/{scan_id}/blast-radius/replay?domain=<registrable-or-hostname>` in `backend/app/api/results.py` with Pydantic request/response models in `backend/app/schemas.py`; no database schema changes or new dependencies.
  - Resolves the domain with the same rules as 9e (`400 DOMAIN_REQUIRED`, `400 UNKNOWN_DOMAIN`, `404 SCAN_NOT_FOUND`). Non-terminal baseline scans return `409 SCAN_ACTIVE`; an active scan or another replay returns `409 SCAN_ACTIVE` / `409 REPLAY_ALREADY_RUNNING` through the existing single-browser-slot coordinator. Unexpected runner failures return `500 REPLAY_FAILED`.
  - The endpoint never persists replay pages, requests, nodes, edges, warnings, or a new scan. Row counts and baseline scan state are unchanged after replay.
- Added shared subdomain-aware domain blocking in `backend/app/scanner/domain_block.py` (blocking `example.com` also blocks `cdn.example.com` but not `notexample.com`):
  - `EgressProxy` accepts `blocked_domains` and rejects matching HTTP and `CONNECT` requests before port checks, DNS resolution, or upstream connections with HTTP `403` and `x-proxy-block-reason: DOMAIN_BLOCKED`, recording a denied `DOMAIN_BLOCKED` decision with zero upstream connections and no resolved IP.
  - `BrowserSession` passes `blocked_domains` to its owned proxy and the `page.route` guard aborts matching requests with the same fixed block reason. `BlockReason.DOMAIN_BLOCKED` is part of the existing fixed block-reason vocabulary.
- Added bounded transient replay runner `backend/app/scanner/replay.py`:
  - Re-visits only stored baseline `visited` pages in ascending page order using a fresh `BrowserSession` / Chromium context / `EgressProxy` (all existing fixture-only/public-target gates, fresh-context isolation, and proxy routing remain in force). The selected domain plus its observed hostnames are blocked.
  - Clamps stored `page_timeout_ms`/`settle_time_ms` to server caps, caps pages at `MAX_PAGES_CAP`, enforces `SCAN_TOTAL_TIMEOUT_S`, `MAX_REQUESTS_PER_PAGE`, per-host throttling, and `robots.txt` checks (skipping the robots fetch only when the origin itself is the intentionally blocked host).
  - Skips baseline pages whose stored redacted URL contains `[REDACTED]` query values (original values are intentionally not retained), malformed/out-of-scope URLs, robots-disallowed pages, or pages beyond the cap/timeout, reporting explicit `skipped` outcomes and warnings.
  - Captures requests with `PageRequestCollector(persist=False)` (same event/proxy-correlation semantics, zero SQLite writes) and closes the browser context, browser, Playwright, and proxy in `finally`.
- Added pure comparison `backend/app/analysis/blast_radius_replay.py`:
  - Compares replay page outcomes, new/request errors, baseline resources that loaded in the baseline but were not requested/blocked/failed/unfinished/HTTP-error in replay, and allowlisted DOM marker changes for pages that rendered (`visited`/`http_error`). Resources already failing in the baseline are reported under errors, not missing resources.
  - Response includes `basis: "isolated_replay"`, summary counters, page outcomes, errors (`new_in_replay`), missing resources (`is_blocked_domain`, reason, replay outcome), DOM marker changes, replay warnings, and static limitations clearly labeling results as one controlled replay observation, not proof of production impact.
- Frontend updates:
  - `frontend/src/api/blastRadius.ts` adds `replayScanBlastRadius` (`POST`) with payload guards; `frontend/src/types/api.ts` mirrors the replay response; `frontend/src/api/errors.ts` maps `REPLAY_ALREADY_RUNNING` and `REPLAY_FAILED`; `frontend/src/components/blastRadiusModel.ts` adds replay label/detail helpers.
  - `BlastRadiusPanel` adds an explicit **Run isolated replay** action after the captured-graph estimate loads (never auto-run), loading status, abort on unmount/domain change, error/retry, and plain-text rendering of replay summary, warnings, page outcomes, missing resources, errors, DOM marker changes, and limitations. No replay results are stored in browser storage.

Example:
```bash
curl -s -X POST "http://127.0.0.1:8000/api/scans/<scan_id>/blast-radius/replay?domain=localhost" | python3 -m json.tool
```

Run the Phase 9f tests from `backend/` and `frontend/`:
```bash
python3 -m pytest -q tests/test_blast_radius_replay.py
npm test
npm run build
```

Phase 9 (9a–9f) is complete; the post-MVP AI assistant (Phase 10) remains out of scope.
