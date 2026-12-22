# AGENTS.md — Internet Archaeologist (MVP)

This repository builds the **Internet Archaeologist MVP** (Phases 0 to 6 of `guide.pdf`).
`guide.pdf` is the source of truth wherever `guide.pdf` and `blueprint.pdf` differ. `blueprint.pdf` is long-term context only.

---

## 1. MVP Scope & Exclusions

The MVP proves one vertical slice: a user can enter a URL, run a bounded browser scan, and explore an evidence-backed map of what the browser observed.

### Included in MVP (Phases 0–6)
- **URL input & bounded crawl**: visible page/depth limits, same-origin crawl (same scheme, host, and port) with headless Playwright (Chromium), fresh context per scan (no persistent profile, no stored cookies, service workers blocked).
- **Page & network capture**: page title, rendered-DOM internal links (`links_json`, including unvisited links), requests, HTTP status, resource type, start offset, duration, size (if available), redirect chain (`redirected_from_id`), failures, and blocked requests.
- **Observed-only graph**: `page` – `domain` – `resource` graph built from stored observations; domain-level overview by default, expandable per domain to reveal resources; deduplicated edges (`(source_id, target_id, relation)`) with occurrence `count` in `metadata_json`, every edge backed by `request_id` or `evidence_page_id`.
- **Dashboard UI**: scan form, polling progress panel (every 1–2s, no WebSockets/SSE), cancel button, Cytoscape.js interactive graph (select, search, basic filters for first-party/third-party and resource type), paginated/filterable request table, and evidence drawer.
- **Safety, privacy & release**: URL safety validation (scheme, userinfo, DNS via `asyncio.to_thread`, non-global/multicast IP rejection), local filtering IP-pinning egress proxy (checking every redirect hop before connecting and preventing DNS rebinding), per-request `page.route("**/*")` guard, WebSocket & service-worker blocking, cookie/auth-header dropping, sensitive query-param masking (`[REDACTED]`), no response-body storage, per-host throttling, `robots.txt` check as a visible warning, identifying User-Agent, scan deletion & 7-day retention, JSON export (with scan config, environment, and limitations), and non-root Docker setup with fail-closed container-level egress firewall rules.

### Excluded from MVP (Post-MVP / Phases 7–10)
- Technology fingerprinting catalogues & rule engine (Phase 7)
- API pattern clustering & third-party tracker categorization (Phase 7)
- `Observed` / `Inferred` / `Unknown` confidence taxonomy (MVP labels everything as observed; inferred labels arrive in Phase 7)
- Request waterfall UI & performance findings (Phase 8)
- Live WebSocket / SSE graph streaming (Phase 8)
- Historical scan comparison / Time Machine (Phase 9)
- Dependency blast radius / blocking simulation (Phase 9)
- AI investigation assistant (Phase 10)
- User accounts, teams, Redis, Celery, PostgreSQL, distributed workers, scheduled scans, screenshot/DOM diffing

---

## 2. Tech Stack, Data Model, API Routes & Repository Layout

### Tech Stack
- **Backend API**: Python 3.11+, FastAPI, Pydantic, Uvicorn (single process, background task)
- **Browser Scanner**: Playwright (async), headless Chromium, local filtering `asyncio` egress proxy
- **Analysis / Graph Builder**: Python, `tldextract`
- **Storage**: SQLite on disk via synchronous SQLAlchemy
- **Testing**: `pytest` + local deterministic fixture-only FastAPI app (`fixtures/test-site/`, primary on `127.0.0.1`, third-party on `localhost`)
- **Frontend**: React, TypeScript, Vite, Tailwind CSS, Cytoscape.js
- **Packaging**: Docker & `docker-compose.yml` (non-root browser user)

### Minimal Data Model (6 Tables)
Keep raw observations (`scans`, `pages`, `requests`) separate from derived data (`domains`, `nodes`, `edges`) so analysis can be re-run without re-scanning. Preserve original observed URLs alongside normalized keys, and redact sensitive query parameters before saving.

| Table | Fields | Notes |
| --- | --- | --- |
| `scans` | `id`, `start_url`, `status`, `started_at`, `finished_at`, `config_json`, `warnings_json`, `environment_json`, `cancel_requested`, `error` | `id`: UUID string; `status`: `queued`, `running`, `completed`, `cancelled`, `failed` |
| `pages` | `id`, `scan_id`, `url`, `norm_key`, `title`, `depth`, `status`, `visited_at`, `links_json` | `status`: `queued`, `visited`, `skipped`, `failed`; `links_json` stores redacted discovered links (including unvisited ones) |
| `requests` | `id`, `scan_id`, `page_id`, `url`, `method`, `resource_type`, `status_code`, `started_ms`, `duration_ms`, `size_bytes`, `failed`, `failure_text`, `blocked`, `redirected_from_id` | Redact sensitive query values before saving; never store cookies, auth headers, or response bodies |
| `domains` | `id`, `scan_id`, `hostname`, `registrable_domain`, `is_first_party` | Derived; fallback to `hostname` if `tldextract` yields no registrable domain |
| `nodes` | `id`, `scan_id`, `node_type`, `stable_key`, `label`, `metadata_json` | `node_type`: `page`, `domain`, `resource`; unique `(scan_id, stable_key)` |
| `edges` | `id`, `scan_id`, `source_id`, `target_id`, `relation`, `request_id`, `evidence_page_id`, `metadata_json` | `relation`: `PAGE_LINKS_TO`, `DOMAIN_USED_BY_PAGE`, `PAGE_REQUESTED`, `RESOURCE_HOSTED_ON`; **CHECK**: exactly one of `request_id` or `evidence_page_id` is non-null; deduplicated by `(scan_id, source_id, target_id, relation)` with `count` in `metadata_json` |

**Required Indexes (from day one):**
- `requests(scan_id, page_id)`, `requests(scan_id, resource_type)`, `requests(scan_id, status_code)`
- `nodes(scan_id, stable_key)` (unique)
- `edges(scan_id, source_id, target_id, relation)` (unique), `edges(scan_id, source_id)`, `edges(scan_id, target_id)`
- `pages(scan_id, norm_key)` (unique, prevents revisiting pages)

### MVP API Routes
- `POST /api/scans` — Validate URL & limits, create `queued` scan, return `scan_id` immediately; invalid/blocked targets return HTTP `400` with `{"error": {"code": "...", "message": "..."}}`
- `GET /api/scans/{id}` — Status, counters (pages visited, requests captured, domains), elapsed time, warnings
- `POST /api/scans/{id}/cancel` — Set `cancel_requested` (checked between pages)
- `DELETE /api/scans/{id}` — Delete scan and all associated rows
- `GET /api/scans/{id}/pages` — Paginated list of pages (`limit` default `100`, max `500`; `offset`) with status, depth, title
- `GET /api/scans/{id}/requests` — Paginated requests (`limit` default `100`, max `500`; `offset`); filter by domain, type, status, page
- `GET /api/scans/{id}/graph` — Nodes and edges JSON; query params for grouping (`overview` / `expanded`) and filters
- `GET /api/scans/{id}/export` — Full JSON export including scan config, environment, and limitations text

### Repository Layout
```text
internet-archaeologist/
  backend/
    app/
      main.py                 # FastAPI app, routers, built-frontend serving
      config.py               # hard server-side limits & retention
      container_egress.py     # container iptables/ip6tables egress firewall (Phase 6c)
      db.py                   # synchronous SQLAlchemy engine, session
      models.py               # 6 tables
      schemas.py              # Pydantic request/response models
      api/
        scans.py              # create, status, cancel, delete, export
        results.py            # pages, requests, graph
      scanner/
        url_policy.py         # scheme, DNS (asyncio.to_thread), IP checks
        egress_proxy.py       # local filtering IP-pinning proxy (Phase 3)
        crawler.py            # bounded BFS crawl
        browser.py            # Playwright launch, context & proxy setup
        collectors.py         # request/response/requestfinished/failed handlers
      analysis/
        normalize.py          # URL normalization, redaction
        graph_builder.py      # nodes and edges
    tests/
      test_url_policy.py
      test_normalize.py
      test_crawler_fixture.py
      test_graph_builder.py
  fixtures/
    test-site/                # static pages, assets, redirect, mock API (fixture-only FastAPI app)
  frontend/
    src/
      api/
      components/
      graph/
      pages/
      types/
  docker/
    entrypoint.py             # apply egress firewall, drop to non-root scanner, run app
  Dockerfile
  docker-compose.yml
  README.md
  RELEASE_NOTES.md
```

---

## 3. Hard Server-Side Limits & Safety Rules

### Hard Limits (`backend/app/config.py`)
Never trust limits sent by the frontend; clamp every numeric value on the server:
- `MAX_PAGES_CAP = 50`
- `MAX_DEPTH_CAP = 3`
- `PAGE_TIMEOUT_MS_CAP = 30000`
- `SCAN_TOTAL_TIMEOUT_S = 600`
- `MAX_REQUESTS_PER_PAGE = 500`
- `MAX_CONCURRENT_SCANS = 1`
- `RETENTION_DAYS = 7`
- `ALLOWED_SCHEMES = ("http", "https")`

### Safety & Operational Rules
1. **SSRF & URL Policy**: Allow only `http` and `https`. Reject URLs without a hostname, with malformed/out-of-range ports, or containing userinfo (`username` or `password`). Resolve DNS via `asyncio.to_thread` and reject any IP that is not globally routable (`not ip.is_global`) or is multicast (`ip.is_multicast`), including IPv4-mapped IPv6 addresses (`ip.ipv4_mapped`) resolving to non-global/multicast IPs. Re-validate on every redirect hop and sub-resource request before connecting.
2. **Localhost Dev Gate**: `DEV_ALLOW_LOCALHOST` defaults to `False` (never enabled in production) and, when `True`, permits **only** the configured fixture hosts and ports (`127.0.0.1` and `localhost` on the fixture port).
3. **Browser Isolation & Egress Proxy**: Block service workers (`service_workers="block"`) and WebSockets (`ws://`, `wss://`, HTTP `Upgrade: websocket`). Route all browser traffic through the local filtering IP-pinning egress proxy (see Section 5) and enforce container/network-level egress rules before exposing the scanner beyond local single-user use.
4. **No Secret or Body Persistence**: Drop `Cookie`, `Set-Cookie`, and `Authorization` headers completely. Replace values of query keys containing `token`, `key`, `auth`, `session`, `password`, `secret`, `code`, or `signature` with `[REDACTED]` before saving—including in `links_json` and redirect URLs. Never store response bodies.
5. **Bounded Browser Execution**: Never wait for `'networkidle'`; use page load + a bounded fixed `settle_time_ms` and hard `SCAN_TOTAL_TIMEOUT_S` / `PAGE_TIMEOUT_MS_CAP` timeouts. Always close Playwright contexts/browsers and the local egress proxy in a `finally` block.
6. **Responsible Crawling**: Respect `robots.txt` as a visible warning, apply per-host throttling, identify the tool via `User-Agent`, and never bypass logins, CAPTCHAs, or rate limits.

### Frontend Security Rules (all frontend code — mandatory)
1. **Scanned data is untrusted**: Page titles, URLs, warnings, error/failure text, labels, and metadata from scanned websites or backend observations must always be treated as untrusted text, including when they appear in an API error envelope.
2. **Plain text only**: Render untrusted values through React text children/nodes. Never use `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, or any API that parses untrusted strings as HTML.
3. **No HTML tooltips**: Never pass untrusted values into HTML `title` attributes or any tooltip mechanism that injects HTML.
4. **Scanned URLs are not links by default**: Show scanned URLs as plain text, not clickable anchors. Only add links if the user explicitly approves them in a later part; if approved, use `rel="noopener noreferrer"` and include a clear warning.
5. **No browser storage of scan data**: Never store scan data, API responses, or untrusted payloads in `localStorage`, `sessionStorage`, cookies, or IndexedDB. Keep scan state in memory.
6. **Typed unknown handling**: Do not use `any`. Parse `unknown` error payloads with type guards (centralized in `src/api/client.ts` and `src/api/errors.ts`) and keep backend validation authoritative; never silently clamp client-side.

---

## 4. Working Rules

- **One phase at a time**: Follow Phases 0 → 1 → 2 → 3 → 4 → 5 → 6 in strict order. Do not start Phase N+1 until Phase N's "Done when" criteria are met.
- **Stop after each phase**: Complete the current phase, report verification results, and wait for user approval before beginning the next phase.
- **Write tests**: Every new behavior requires unit/integration tests (including against `fixtures/test-site/` and golden traces where specified). Do not rely on live third-party sites as the test fixture.
- **Never claim something works without running it**: Only report tests, scripts, endpoints, or builds as working after executing them and directly observing the passing output.
- **Ask before adding a new dependency or changing the architecture**: Do not introduce extra packages (e.g., `aiosqlite`, Redis, Celery, Postgres, extra UI/backend libraries) or alter the approved 6-table schema, API surface, or layout in Section 2 & Section 5 without explicit user approval.
- **Do not overbuild early**: Follow each phase's boundaries (e.g., no main backend FastAPI app or React in Phase 0; no browser in Phase 1; polling instead of WebSockets/SSE in MVP).

---

## 5. Decisions

### Scope & Stack
- `guide.pdf` is authoritative; MVP covers Phases 0–6 only.
- Polling (`GET /api/scans/{id}` every 1–2s) is used for progress; no WebSockets or SSE in MVP.
- Backend uses Python 3.11+ with FastAPI and **synchronous SQLAlchemy** (`sqlite:///...`). Async DNS lookups run via `asyncio.to_thread` so the event loop is never blocked.
- The local fixture site (`fixtures/test-site/`) is served by a small **fixture-only FastAPI app** on `127.0.0.1` (primary origin) and `localhost` (simulated third-party domain), enabling static assets, HTTP redirects, 404s, and mock JSON API responses without editing `/etc/hosts`. (The main scanner FastAPI app is not started until Phase 1.)

### Schema & Graph Rules (6 Tables Preserved)
- `scans`: UUID string `id`, plus `warnings_json`, `environment_json`, and `cancel_requested`.
- `pages`: adds `links_json` to persist redacted discovered links (including links to unvisited/skipped pages) so `graph_builder.py` can run purely from stored rows.
- `requests`: adds `blocked` (boolean) and `redirected_from_id` (self-referential nullable FK to `requests.id`) to preserve redirect chains without merging rows.
- `edges`: has nullable `request_id` and nullable `evidence_page_id` with a `CHECK` constraint enforcing **exactly one** is non-null (`request_id` for `DOMAIN_USED_BY_PAGE`, `PAGE_REQUESTED`, `RESOURCE_HOSTED_ON`; `evidence_page_id` for `PAGE_LINKS_TO`).
- **Edge deduplication**: edges are deduplicated per `(scan_id, source_id, target_id, relation)` with an occurrence `count` stored in `edges.metadata_json` (plus sample/first evidence ID on the row).
- **Domain fallback & special URLs**: if `tldextract` yields no registrable domain (e.g., `localhost` or an IP address), use `hostname` as `registrable_domain`. Skip `data:`, `blob:`, and `about:` URLs when constructing graph nodes and edges.

### API & Retention
- Export route is `GET /api/scans/{id}/export`.
- Deletion route `DELETE /api/scans/{id}` removes a scan and all child rows; `RETENTION_DAYS = 7` governs automatic/scheduled cleanup of expired scans.
- Blocked or invalid targets return HTTP `400` with body `{"error": {"code": "...", "message": "..."}}`.
- Paginated endpoints (`/pages`, `/requests`) accept `limit` (default `100`, max `500`) and `offset`.

### Normalization & Redaction
- `same_origin` is strict equality on `(scheme, host, port)` (using normalized default ports 80/443 when comparing).
- `norm_key` lowercases the host, strips fragments, drops default ports, strips `utm_*`, `fbclid`, and `gclid` query parameters, and preserves remaining query parameters in a canonicalized form.
- Redaction replaces the value of any query parameter whose key contains (case-insensitively) `token`, `key`, `auth`, `session`, `password`, `secret`, `code`, or `signature` with `[REDACTED]`—applied to `requests.url`, `pages.url`, `pages.links_json`, and redirect URLs before persistence.
- Note: Substring-based redaction will also redact benign parameters such as `keyword` (contains `key`) and `zipcode` (contains `code`), which can merge pages in `norm_key` deduplication that differ only in those values; this is accepted for the MVP.

### Safety, Redirect Hops, DNS Rebinding & Code Bug Fixes
- **IP validation**: reject any resolved IP where `not ip.is_global or ip.is_multicast` (and for IPv6 addresses, also check `ip.ipv4_mapped` against the same rule). `DEV_ALLOW_LOCALHOST` defaults to `False` and, when enabled, permits only the configured fixture hosts and ports.
- **All documented code bugs must be fixed**:
  - `url_policy.py`: check both `p.username is not None or p.password is not None`; catch `ValueError` on `p.port`; use scheme-appropriate port fallback (`80`/`443`); run `socket.getaddrinfo` via `asyncio.to_thread`.
  - `crawler.py`: resolve extracted hrefs against the final post-redirect `page.url`; re-validate final redirected URLs against `in_scope`, `is_safe_url`, and `seen`; deduplicate before enqueuing and when popping; consume `max_pages` only for `visited` pages; enforce `SCAN_TOTAL_TIMEOUT_S`.
    - **Redirect rule (no schema change)**: When an in-scope page redirects to another in-scope URL (e.g., `/old-page` → `/redirect-target`), the `pages` row keeps the requested URL (`redact_url(requested_url)`) and requested `norm_key` with `status="visited"`, `title` and `links_json` come from the final page, and the final URL's `norm_key` is added to `seen` so it is never fetched again (if the final URL's `norm_key` was already visited, the duplicate redirect row is marked `status="skipped"`).
    - **Out-of-origin redirect limitation**: When a visited page redirects to an out-of-origin URL, checking `in_scope` on the final post-redirect URL happens *after* the browser has already made that request. This is only acceptable in Phase 2 because the strict fixture-only safety gate in `browser.py` is active until the Phase 3 local filtering IP-pinning egress proxy (`egress_proxy.py`) exists and passes all tests.
  - `collectors.py`: use `requestfinished` (and `requestfailed`) for final duration and transferred size; guard against out-of-order events; use a fresh Playwright `Page` per visited URL (or cleanly detach listeners); enforce `MAX_REQUESTS_PER_PAGE`; record `redirected_from_id`; correlate blocked requests from the route guard/proxy with `blocked=True`.
  - `graph_builder.py`: emit all 4 edge types (`PAGE_LINKS_TO`, `DOMAIN_USED_BY_PAGE`, `PAGE_REQUESTED`, `RESOURCE_HOSTED_ON`) and `resource` nodes; join `requests` with `pages`; skip `data:`/`blob:`/`about:`; deduplicate edges with `count` in `metadata_json`.
- **Redirect Hop, DNS Rebinding, Service Worker & WebSocket Architecture**:
  - *Why `page.route` alone is insufficient*: `page.route("**/*")` does not fire on intermediate or target hops of HTTP `3xx` redirects handled inside Chromium's network stack, does not intercept `ws://`/`wss://` WebSocket connections reliably, and does not prevent DNS rebinding (TOCTOU between Python DNS validation and Chromium's own DNS lookup).
  - *Phase 2 (Browser scanner)*: Launch every browser context with `service_workers="block"`, and block WebSocket creation/connections at the context level (combined with proxy enforcement in Phase 3) plus enforce `DEV_ALLOW_LOCALHOST` exact fixture host+port checks. Until the Phase 3 egress proxy is implemented **and all of its verification tests pass** (proving loopback and link-local traffic route through the proxy, redirect hops are validated before connecting, and DNS rebinding is prevented), `browser.py` and the Phase 2 background scan runner enforce a strict **fixture-only safety gate** that refuses any URL outside the configured fixture hosts and port (any valid non-fixture public URL submitted via `POST /api/scans` fails immediately without opening a browser with error `"Non-fixture targets are disabled until the egress proxy is implemented"`). Note on the Playwright `route()` redirect gap: Playwright's `context.route()` with `route.continue_()` does **not** fire for HTTP `3xx` redirect hops handled inside Chromium's network stack; inspecting `3xx` `Location` headers via `route.fetch(max_redirects=0)` catches a single-hop redirect before connecting, but multi-hop server redirects inside Chromium's stack still bypass `route()`, which is why the fixture-only gate must remain active until the Phase 3 egress proxy and its tests pass.
  - *Phase 3 (Network capture — `backend/app/scanner/egress_proxy.py`)*: Run an in-process `asyncio` local filtering egress proxy on `127.0.0.1:<ephemeral_port>` and configure Chromium's context `proxy` to route **all** traffic through it. **The proxy must be working before the crawler visits any non-fixture site.** Specifically:
    1. **No implicit loopback/link-local bypass & WebRTC leak prevention**: Chromium normally bypasses proxies for loopback/link-local addresses and can leak UDP via WebRTC. Launch Chromium with explicit bypass-override flags (e.g., `--proxy-bypass-list=<-loopback>`) so **all Chromium traffic, including loopback and link-local, goes through the proxy** (proven by a dedicated test), and prevent WebRTC from sending traffic outside the proxy (e.g., `--webrtc-ip-handling-policy=disable_non_proxied_udp` / `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`).
    2. **Every HTTP (`http://`) hop**: Chromium sends each request—including every `3xx` redirect hop—to the proxy as an explicit HTTP proxy request. Before dialing upstream, the proxy parses the target URL, checks `url_policy` (`scheme`, `port`, `DEV_ALLOW_LOCALHOST` fixture `(host, port)`), resolves DNS once via `asyncio.to_thread`, rejects non-global/multicast IPs, and **opens the TCP socket directly to the validated IP** (never re-resolving by hostname). Blocked hops receive HTTP `403` and are recorded as `blocked=True`.
    3. **HTTPS (`CONNECT host:port`)**: Before tunneling, the proxy validates the host/port (restricting to standard web ports or configured fixture ports), resolves DNS once, validates the IP, and **pins the TCP tunnel directly to the validated IP**—preventing DNS rebinding (TOCTOU). Any cross-origin HTTPS redirect forces a fresh `CONNECT` through the proxy, which re-validates and pins the new host before connecting.
    4. **WebSocket blocking at transport**: The proxy rejects `Upgrade: websocket` headers (on HTTP) and `ws:`/`wss:` or non-approved ports with `403` alongside `page.route` blocking `ws:`/`wss:` requests.
  - *Phase 3 Part 2 (Browser <-> Proxy wiring, current state)*:
    - Each `BrowserSession` starts its own `EgressProxy` before launching Chromium (refusing to launch if the proxy is not running), passes `proxy={"server": proxy.proxy_url}` plus `--proxy-bypass-list=<-loopback>`, `--webrtc-ip-handling-policy=disable_non_proxied_udp`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--disable-quic`, `--disable-background-networking`, and `--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`, keeps the `page.route` guard calling only `route.continue_()` or `route.abort()` (never `route.fetch()` or `route.fulfill()`), and stops the proxy only after closing context, browser, and Playwright.
    - **WebSocket & TLS tunnel boundary**: `wss://` tunnels cannot be inspected by the proxy (TLS payloads inside `CONNECT host:443` are opaque); for public targets the destination IP is still checked and pinned by the proxy before tunneling. WebSockets are blocked in the page (`route_web_socket` and `route`) for consistent capture and **not** as a security boundary.
    - **Traffic coverage (tested vs. assumed)**:
      - *Page & subresource requests*: **Covered & tested** (all fixture `127.0.0.1` and `localhost` requests appear in `proxy.decisions`; `DEV_ALLOW_LOCALHOST=false` causes proxy `403` refusal; stopping the proxy causes `ERR_PROXY_CONNECTION_FAILED` instead of direct fallback).
      - *HTTP redirects (`3xx`)*: **Covered & tested** (even with `page.route` disabled, a 302 redirect to a blocked local port receives proxy `403 PORT_NOT_ALLOWED` with zero TCP connections on the target port). Same-origin HTTPS redirects reuse an already IP-pinned `CONNECT` tunnel; cross-origin HTTPS redirects open a new checked `CONNECT`.
      - *`fetch` / XHR*: **Covered & tested** (page JS `fetch("http://169.254.169.254/...")` with `page.route` disabled is refused by the proxy with `NON_GLOBAL_IP` and zero connections).
      - *WebSockets*: **Covered & tested** for `ws://` (in-page `route_web_socket` blocks and logs in `blocked_requests`; with `page.route` disabled, Chromium issues `CONNECT`, which the proxy blocks on non-443/fixture/non-global targets with zero connections). `wss://` on public port `443` cannot be inspected inside TLS; destination IP is still checked/pinned.
      - *WebRTC*: **Mitigated, assumed** (`disable_non_proxied_udp` flags + `--disable-quic` verified in launch args; not tested against a live STUN/TURN server).
      - *Service workers*: **Blocked, assumed** (`service_workers="block"` set on context; not separately exercised with a SW registration script).
      - *DNS*: **Covered & tested** (`--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1` blocks Chromium non-proxy local resolution; proxy performs single `asyncio.to_thread` resolution and IP pinning; assumes Chromium honors the flag).
      - *Chromium background traffic*: **Mitigated, assumed** (`--disable-background-networking` + Playwright's headless shell flags; any Chromium HTTP/CONNECT traffic routes through the proxy; Phase 6c adds a container-level iptables/ip6tables `OUTPUT` egress firewall, unit-tested but not yet verified in a running Docker container in this environment).
    - **Fixture gate & `ALLOW_PUBLIC_TARGETS` (Phase 6a)**: `ALLOW_PUBLIC_TARGETS` is `False` by default and requires both `ALLOW_PUBLIC_TARGETS` and `CONFIRM_PUBLIC_TARGET_EGRESS=I_ACCEPT_PUBLIC_EGRESS_RISK` via `is_public_targets_enabled()`. When off, the fixture-only gate and `NON_FIXTURE_GATE_ERROR` behaviour are unchanged. When on, a public (globally routable) target is allowed only if it passes `url_policy.validate_public_target_url()` (full policy with localhost/fixture permissions disabled, fixture hostnames rejected), still launches through `BrowserSession` + `EgressProxy` (refusing to start without a running proxy), logs a loud startup warning, and adds the `"public targets enabled"` warning to every scan. The flag never relaxes private/loopback targets and never changes `DEV_ALLOW_LOCALHOST` fixture host/port rules. Tests inject a resolver and use test-only hostnames; the flag stays off in defaults, tests, and Docker Compose defaults. Phase 6c adds the container egress firewall; public use still requires the clean-machine Docker verification checklist to pass on the deployment host.
  - *Phase 3 Part 3 (Request capture & storage — `backend/app/scanner/collectors.py`)*:
    - **Keying & synchronous handlers**: `PageRequestCollector` attaches listeners for `request`, `response`, `requestfinished`, `requestfailed`, and `popup` per fresh Playwright `Page`, keyed by Playwright `Request` object identity (`id(req)` with a strong reference held until flush), never by URL. All event handlers are strictly synchronous (no `await` inside handlers, no DB calls inside handlers).
    - **Timing & size bounds**: `started_ms` and `duration_ms` are computed via `time.monotonic()` from the start of that page visit when events reach Python; they are approximate (not DevTools-precision). `req.sizes()` is called only during finalization (`flush_ready_batches()` / `finalize()`), bounded by `REQUEST_SIZES_PER_CALL_TIMEOUT_S` (`0.15s`) and `REQUEST_SIZES_TOTAL_TIMEOUT_S` (`1.5s`); any failure leaves `size_bytes` as `NULL` and never reads response bodies.
    - **URL sanitization & secret isolation**: `data:`, `blob:`, and `about:` URLs store only their scheme (`"data:"`, `"blob:"`, `"about:"`); `http`/`https` URLs pass through `redact_url()` and are capped at `MAX_STORED_URL_LENGTH` (`2048`). Cookies, `Authorization` headers, request/response headers, form values, and response bodies are never read or stored—the sole header exception is reading `resp.headers.get("x-proxy-block-reason")` on proxy error statuses (`400`, `403`, `413`, `431`, `502`, `503`).
    - **Blocked vs. failed vs. unfinished semantics**:
      - `"failed"` (`failed=True`) means the network or browser (or proxy upstream connect failure `UPSTREAM_CONNECT_FAILED` / `UPSTREAM_BAD_RESPONSE`) reported a failure (`status_code=NULL`).
      - Blocked requests (proxy refusals, `CONNECT` tunnel refusals, route-guard aborts) store `status_code=NULL` (never the proxy-generated `403`), `blocked=True`, `failed=False`, and only the fixed `BlockReason` / `ROUTE_GUARD_BLOCKED` code in `failure_text` (never response text). Genuine target responses (including origin `403` / `404`) keep their `status_code`.
      - Unfinished requests at the end of a page visit store `failed=False`, `duration_ms=NULL`, and `failure_text="UNFINISHED:<reason>"` (e.g. `UNFINISHED:timeout`, `UNFINISHED:cancelled`, `UNFINISHED:page_ended`).
    - **Proxy-block correlation & limits**: Plain HTTP proxy refusals read `x-proxy-block-reason` and cross-check it against `EgressProxy.decisions` (`allowed=False`, matching `(host, port, reason)` in the visit window) so a target server cannot spoof a proxy block. `CONNECT` tunnel refusals arrive as `requestfailed` without an HTTP response and are matched against denied `CONNECT` entries in `proxy.decisions` by `(host, port)` within the visit window (limit: `ProxyDecision` has no Playwright request ID, so concurrent `CONNECT` failures to the same blocked `host:port` share that `(host, port)` match). A route-guard abort that also triggers `requestfailed` updates the single keyed record and produces exactly one row.
    - **Redirect chains, batching & failure resilience**: Redirect hops (`req.redirected_from`) are stored as separate rows linked via `redirected_from_id` and never merged. Persistence uses multi-row bulk `INSERT ... RETURNING id` in topological waves (parents flushed before children), running in batches of `DEFAULT_REQUEST_BATCH_SIZE` (`50`) and always in `finally`. DB flush errors are caught, rolled back, logged, and added as a summary warning—never hiding original exceptions or blocking `page`/`context`/`browser`/`proxy` cleanup.
    - **Late events, caps & popups**: Closing a collector detaches listeners and sets `_closed=True` before `page.close()`, ignoring any late events from prior pages. `MAX_REQUESTS_PER_PAGE` (`500`) stops recording new requests once reached and emits one summary warning per page with the dropped count. Popups are closed immediately, counted, and emit one summary warning per page.
    - **Capture visibility boundary**: Service workers are blocked; WebSocket traffic, Chromium background traffic, and requests made inside closed popups are not recorded in `requests`.
  - *Phase 6 (Hardening & release)*: Verify all of the above with adversarial tests (redirect chains from public/fixture URLs to `127.0.0.1` / `169.254.169.254`, loopback/link-local proxy-routing proof, WebRTC non-proxied UDP prevention, DNS rebinding simulation, WebSocket/service-worker blocking) and pair with container/network-level egress firewall rules in Docker (implemented in Phase 6c via `backend/app/container_egress.py` + `docker/entrypoint.py`).

### Phase 4 Plan — Graph Builder & Results API (Parts 1–4)

- **Goal (`guide.pdf`)**: Turn stored observations into a small, readable graph where every edge points to evidence, and expose the results APIs.
- **Done when**: graph output for the fixture matches the golden graph file; every edge has a non-null evidence reference (`request_id` XOR `evidence_page_id`); the overview graph has far fewer nodes than requests (fixture: 7 overview nodes vs. 27 golden requests); `/requests`, `/graph` (`overview`/`expanded` + filters), and `/export` work on a finished fixture scan; all existing + new tests pass.
- **No schema changes and no new dependencies**; keep the 6 tables and `tldextract`/SQLAlchemy as-is. Frontend is Phase 5, delete/retention automation is Phase 6.

#### Part 4.1 — Graph builder core (`backend/app/analysis/graph_builder.py`) + unit tests
- Pure builder `build_graph_data(scan, pages, requests, domains)` plus `rebuild_graph_for_scan(db, scan)` (deletes the scan's edges then nodes and reinserts in one transaction; idempotent; rollback on failure) and async bounded `graph_build_warnings(engine, scan_id)` using a fresh `Session` via `asyncio.to_thread` + `asyncio.wait_for` with `config.GRAPH_BUILD_TIMEOUT_S` (warnings never raise). Persist nodes in deterministic order, then flush to get ids, then persist edges.
- **Nodes** (unique `stable_key`):
  - `page` → `page:<norm_key>`; label = title or URL; metadata `{url, norm_key, depth, status}`; only for in-scope `pages` rows (out-of-origin skipped link rows excluded).
  - `domain` → `domain:<registrable_domain>` (hostname fallback if `domains` row missing); label = registrable domain; metadata `{hostnames: sorted[...], is_first_party}`; created from request hosts, subdomains of the same registrable domain collapse into one node; start-URL registrable domain defines first-party.
  - `resource` → `resource:<normalized redacted URL>`; label = normalized redacted URL; metadata `{norm_key, url, resource_types: sorted[...], hostname, registrable_domain, is_first_party}`; one per distinct normalized non-document request URL.
  - Skip `data:`, `blob:`, `about:` and any non-http(s)/malformed URL. Include blocked/failed requests as observed resources. **Exclude `resource_type == "document"` requests from resource nodes/edges** (page nodes already represent documents; document requests still supply `DOMAIN_USED_BY_PAGE` evidence).
- **Edges** (deduplicated by `(source_id, target_id, relation)`, `metadata_json = {"count": N}`, sample/first evidence id kept on the row):
  - `PAGE_LINKS_TO` page → linked page: only internal links in `pages.links_json` resolving via `normalize()` to an existing in-scope page node; `evidence_page_id` = source page id, `request_id = NULL`.
  - `DOMAIN_USED_BY_PAGE` page → domain: every request by that page (including document/blocked/failed), `request_id` = sample request id, `evidence_page_id = NULL`.
  - `PAGE_REQUESTED` page → resource: non-document requests, `request_id` = sample request id.
  - `RESOURCE_HOSTED_ON` resource → domain: `request_id` = sample request id.
  - Iterate requests/pages in ascending id order so the lowest id is the deterministic sample evidence.

#### Part 4.2 — Wire graph build into scan lifecycle + golden graph
- Build domains **then** graph before the terminal status is committed (crawl finalization in `crawler.py`, plus `run_scan_background` cancelled-before-start, non-fixture gate failure, `CancelledError`, and generic-exception paths). Graph build failure/timeout appends a warning, never masks the original error, and never delays slot release.
- Add golden `backend/tests/golden/fixture_graph.json`: id-free canonical nodes/edges using stable keys, sorted, port replaced with `<PORT>`, no timings/sizes; derived from stored `backend/tests/golden/fixture_requests.json` trace (fixture: 5 pages + 2 domains = 7 overview nodes; 7 resource nodes total; expanded `127.0.0.1` reveals 6 resources, `localhost` reveals 1). Add `backend/scripts/regenerate_golden_graph.py` with the same `--confirm` guard as `regenerate_golden_trace.py`.
- Tests: golden match from stored trace, evidence integrity (every edge exactly one non-null evidence pointing to a matching row), live fixture scan has graph rows before `completed` is visible, cancelled/failed scans build partial graph, graph build failure/timeout warning + slot release.

#### Part 4.3 — Results APIs (`backend/app/schemas.py`, `backend/app/api/results.py`)
- `GET /api/scans/{id}/requests`: pagination `limit` default 100 max 500, `offset` default 0; filters ANDed: `domain` (hostname or registrable domain), `resource_type`, `status_code`, `page_id`; order `id ASC`; response `{scan_id,total,limit,offset,items}` with request fields plus `page_url` and `page_title`; unknown scan → 404 `SCAN_NOT_FOUND`.
- `GET /api/scans/{id}/graph`: `view=overview` (default; page + domain nodes, `PAGE_LINKS_TO` + `DOMAIN_USED_BY_PAGE` edges only) or `view=expanded&domain=<domain>` (overview plus that domain's resource nodes and `PAGE_REQUESTED`/`RESOURCE_HOSTED_ON` edges; domain accepts registrable domain, hostname mapped via domains table); filters `first_party=true|false` (domain nodes + incident edges) and `resource_type=<type>` (expanded resources/edges); response `{scan_id,status,view,domain,nodes,edges}` where nodes expose `id,node_type,stable_key,label,metadata` and edges expose `id,source_id,target_id,relation,request_id,evidence_page_id,metadata`; non-terminal scans return 200 with stored/empty nodes/edges; errors 404 `SCAN_NOT_FOUND`, 400 `INVALID_VIEW`, `DOMAIN_REQUIRED`, `UNKNOWN_DOMAIN`.
- Tests: pagination bounds/defaults, each/combined filter, deterministic order, unknown scan 404, overview excludes resources, expanded chosen domain only, filters, evidence non-null, overview matches golden, invalid view/domain errors.

#### Part 4.4 — Export API, docs, end-to-end verification & tag
- `GET /api/scans/{id}/export`: JSON with `scan` metadata (id, start_url, status, timestamps, elapsed_ms, error, cancel_requested, warnings), `config`, `environment` (`environment_json`; live scans populated in Phase 6b, older/seeded scans may be `null`), static `limitations` statement (observed-only single browser session, no bodies/cookies/auth headers, blocked channels, scan limits), `pages`, `requests`, `domains`, `graph` (all nodes/edges); unknown scan → 404; never exposes secrets.
- Wrap-up: README Phase 4 section (endpoints, graph vocabulary, filters, golden graph regeneration, limitations), export leak test, full `pytest -v`, secrets scanner, manual fixture scan demo curls, commit per part, tag `v0.4-graph-api` after approval.

#### Phase 4 decisions (approved defaults)
1. Domain node identity = registrable domain (hostname fallback, hostnames in metadata).
2. `document` requests excluded from resource nodes/edges; still give `DOMAIN_USED_BY_PAGE` evidence.
3. Query/filter names as above (`view`, `domain`, `first_party`, `resource_type`; requests `domain`, `resource_type`, `status_code`, `page_id`).
4. Export full JSON now; `environment_json` passed through (populated in Phase 6); limitations text included now.
5. Graph build failures/timeouts become scan warnings and never fail the scan itself.

### Phase 5 — Frontend MVP (Parts 5a–5d)

- **Goal (`guide.pdf`)**: A browser UI where a person can run a scan, watch progress, and investigate the graph, request table, and evidence drawer.
- **Part 5a — approved (commit `77d1649`)**:
  - `frontend/` scaffolded with React, TypeScript, Vite, and Tailwind CSS in the approved layout (`src/api`, `src/components`, `src/graph`, `src/pages`, `src/types`). Exact-pinned dependencies and `package-lock.json` are committed; no `^` ranges.
  - Vite dev proxy forwards `/api` to `http://127.0.0.1:8000`; no backend CORS changes.
  - Typed API client (`src/api/scans.ts`, `src/api/client.ts`, `src/api/errors.ts`) covers create, status, and cancel. Types are hand-written from `backend/app/schemas.py` and documented in `src/types/api.ts`; no OpenAPI generator dependency.
  - One `ApiError`/`apiFetch` layer parses the real `{"error":{"code","message"}}` envelope, maps network failures, and renders readable messages for `INVALID_URL`, `BLOCKED_TARGET`, `INVALID_CONFIG`, `SCAN_ALREADY_RUNNING`, `SCAN_NOT_FOUND`, and the fixture-gate failed-scan error.
  - Scan form (URL, max pages, max depth; shows server caps 50 pages and depth 3; submit disabled while active) and progress panel (1.5s chained-`setTimeout` polling, no overlapping requests, stops at terminal status/unmount, cancel with cancelling state, network “Connection problem” + Retry, create-response clamping warnings, warnings and `error` from status).
  - Frontend tests use approved exact-pinned `vitest`, `jsdom@29.0.0` (Node 24.12-compatible), `@testing-library/react`, `@testing-library/dom`, `@testing-library/user-event`, and `@testing-library/jest-dom`; they cover form validation, backend/gate errors, clamping warnings, non-overlapping polling, terminal/unmount stop, network retry, cancel, and untrusted-text rendering.
- **Part 5a decisions**:
  - Out-of-range integer inputs are sent to the server intentionally so the real clamping warnings can be shown; the form validates only URL presence and whole-number fields.
  - Polling uses a single in-flight request and schedules the next poll only after the current response/error resolves; a poll error pauses polling until Retry.
- **Part 5b — implemented (awaiting approval; 5c–5d not started)**:
  - Added exact-pinned `cytoscape@3.35.1` (bundled TypeScript declarations, no `@types/cytoscape` and no layout plugin).
  - `src/api/graph.ts` builds `GET /api/scans/{id}/graph` queries (`view`, `domain`, `first_party`, `resource_type`); `src/api/errors.ts` maps `INVALID_VIEW`, `DOMAIN_REQUIRED`, and `UNKNOWN_DOMAIN`.
  - `src/graph/graphModel.ts` contains pure helpers for safe display labels/types, search matching across labels/URLs/domains/node types, resource-type collection, Cytoscape element conversion with third-party classes, and node details/counts/connected pages/incident edges.
  - `src/graph/GraphCanvas.tsx` owns Cytoscape init/destroy, node-type colours and shapes, third-party/search/selected/dimmed classes, built-in `grid` layout (`cols: 4`, fit with labels), and tap handlers. Self-loop `PAGE_LINKS_TO` edges are excluded from connected-page lists.
  - `src/graph/NodeDetails.tsx` shows metadata, counts, connected pages, incident edges, and an **Expand domain** action for domain nodes.
  - `src/graph/GraphView.tsx` fetches only for terminal scan statuses with abort cleanup, exposes view/domain/party/resource-type controls, search with accessible matching-node buttons, Clear filters, Retry graph, loading/empty/error states, legend, and plain-text rendering. Changing view or domain resets resource-type selection; resource type applies only in expanded domain view.
  - `DashboardPage.tsx` mounts `<GraphView>` alongside `<ProgressPanel>` with distinct keys (`progress-…`, `graph-…`) and widens the page container to `max-w-5xl`.
  - Tests cover graph query/error mapping, pure graph helpers (`graphModel.test.ts`), and `GraphView` UI with mocked `cytoscape` (terminal gating, fetch URLs, node/background selection, details counts/connected pages, search highlighting, party/resource filters, expanded view/domain switching, expand-domain flow, empty/error/retry states, untrusted HTML plain-text rendering, and `cy.destroy()` on unmount). A local Playwright smoke check also verified real Cytoscape canvas rendering, interactions, filter requests, and zero console errors against the fixture site.
- **Part 5c — approved (commit `3d86c44`)**:
  - Extended `src/types/api.ts` with `CapturedRequest`, `ScanRequestsResponse`, `ScanPage`, and `ScanPagesResponse` mirrors of the backend schemas.
  - `src/api/requests.ts` builds `GET /api/scans/{id}/requests` queries (`limit`, `offset`, `domain`, `resource_type`, `status_code`, `page_id`), trimming and omitting blank values; `src/api/pages.ts` builds `GET /api/scans/{id}/pages` queries (`limit`, `offset`) for the page filter.
  - `src/components/requestTableModel.ts` contains pure helpers for status labels/tones/detail, page/title fallbacks, millisecond/byte formatting, page option labels, and pagination summaries.
  - `src/components/RequestTable.tsx` fetches only when the scan has a terminal status, loads pages for the page filter, resets pagination on filter/page-size changes, aborts in-flight fetches on cleanup, and shows loading, empty, filtered-empty, and error/retry states. Filters are validated client-side (status code 100–599) with the form marked `noValidate`; backend validation remains authoritative.
  - `DashboardPage.tsx` mounts `<RequestTable>` alongside `<GraphView>` and `<ProgressPanel>` with distinct keys (`requests-…`, `graph-…`, `progress-…`).
  - Tests cover request/page query building, pure request-table helpers, and `RequestTable` UI (terminal gating and abort cleanup, columns/statuses/redirects/failures, combined filters and keyed query params, status-code validation and clearing drafts, pagination and page-size changes, empty states, request errors with retry, page-filter load errors with reload, and untrusted values rendered as plain text with no anchors, HTML elements, or `title` attributes). App tests updated for the terminal requests/pages fetches. A local Playwright fixture smoke check verified 27 requests, 25-row pagination, second-page navigation, resource-type filtering, clearing, and zero console errors.
- **Part 5d — implemented (awaiting approval)**:
  - Added `src/api/export.ts` (`getScanExport`) and export/pages/domains/graph mirrors to `src/types/api.ts`; no backend routes, schema, or dependencies changed.
  - `src/components/evidenceModel.ts` resolves request evidence (request fields, causing page, referencing graph edges) and edge evidence (edge fields, source/target nodes, request or page evidence) purely from the scan export payload, with safe null handling for missing references.
  - `src/components/EvidenceDrawer.tsx` opens as a right-hand modal dialog, loads `GET /api/scans/{id}/export` once per scan, handles loading/error/retry and missing-evidence states, closes via Close/Escape/backdrop, and restores focus. Request and edge evidence cross-link in place. It renders all scanned/backend values as plain text with no anchors, HTML, `title` attributes, or storage.
  - `RequestTable.tsx` rows are selectable by click, `Enter`/`Space`, and an accessible request-ID button (keydown from nested controls is left to the control), with selected-row highlighting.
  - `GraphCanvas.tsx` selects edges on canvas tap and highlights the selected edge; `NodeDetails.tsx` incident edges are buttons; `GraphView.tsx` passes selected-edge state and selection callbacks.
  - `DashboardPage.tsx` holds the shared `EvidenceSelection` state, resets it when the active scan changes, and wires graph edge selection and request row selection to the drawer and cross-navigation.
  - Tests cover export request/error handling and `evidenceModel` resolution, `EvidenceDrawer` request/edge evidence, not-found/missing references, loading, export-error retry, close/Escape/backdrop/focus restoration, untrusted-text plain rendering, request-table selection/highlighting, graph edge selection/highlighting, and an App integration test opening the drawer from a request row (export fetched once and cached across close/reopen).
- **Backend gaps (do not add silently; ask first)**:
  - No evidence lookup route and no single-request/single-page-by-id route. Graph edges expose `request_id` XOR `evidence_page_id`; the 5d drawer uses `/export`, which contains all pages, requests, domains, and graph nodes/edges (and `/graph` + `/requests?page_id=` + `/pages` can be combined).
  - `/requests` filters only `domain`, `resource_type`, `status_code`, and `page_id` (no `blocked`, `failed`, `method`, `redirected_from_id`, or text search). `/pages` accepts only `limit`/`offset`. There is no scan list/history route. `DELETE /api/scans/{id}` and retention cleanup were added in Phase 6b; `export.environment` is populated for live scans in Phase 6b while seeded/legacy rows may remain `null`.

---

## 6. Known limits

- **Connection fallback across validated IPs**: the egress proxy resolves DNS once, validates every returned IP, and tries each validated address in order (never re-resolving) with a per-address connect timeout (`connect_timeout_s`) and an overall connect deadline (`connect_total_timeout_s`). If every validated address fails, the proxy returns `502 UPSTREAM_CONNECT_FAILED`; a refused request still makes zero upstream connections. A host whose all validated addresses are unreachable still fails, and connection attempts are sequential (not Happy Eyeballs).
- **Blocked-request matching by host and port**: blocked-request correlation matches proxy decisions by host and port, so a request can be mislabeled if an earlier request to the same host and port was denied in the same visit window.
- **Approximate timings**: `started_ms` and `duration_ms` are measured from when Playwright events reach Python and are approximate (not DevTools-precision); `size_bytes` may be `NULL` when unavailable.
- **Public scanning remains disabled by default**: `ALLOW_PUBLIC_TARGETS` is off in config, tests, and Docker Compose defaults. The 6a wiring allows public targets only when both env vars are set, the URL passes full `url_policy`, and traffic runs through the proxy. Phase 6c adds a fail-closed container egress firewall in the Docker entrypoint (`IA_EGRESS` iptables/ip6tables chain); public use still requires the clean-machine Docker verification checklist to pass on the deployment host, so treat it as release-blocked until that verification is recorded.

### Phase 6b responsible crawling, lifecycle, and retention

- **Config:** `PER_HOST_DELAY_S = 0.25`, `ROBOTS_CHECK_TIMEOUT_MS = 5000`, `RETENTION_DAYS = 7`, and `RETENTION_CLEANUP_INTERVAL_S = 3600.0` in `backend/app/config.py`.
- **Per-host throttling (`crawler.py`):** visits to the same hostname are spaced by `per_host_delay_s` between visit starts; waits are cancellation-aware via `cancel_event` and respect the total scan deadline. Tight remaining scan budgets skip the artificial delay so existing timeout bounds stay intact.
- **robots.txt (`crawler.py` + `browser.py`):** `BrowserSession.fetch_robots_txt()` fetches each origin's `/robots.txt` in a transient page through the proxy and route guard with `SCANNER_USER_AGENT`; body content is capped and never persisted. Rules are cached per origin with `RobotFileParser`; disallowed URLs are stored as `pages.status="skipped"` with a visible warning (`robots.txt disallowed <redacted url>; page skipped.`). Fetch failures append a visible warning and continue; missing `robots.txt` (non-200) allows crawling without a warning. The final post-redirect URL is also checked.
- **User-Agent:** Chromium context and robots requests use `SCANNER_USER_AGENT`; tests assert the header on fixture requests.
- **Cleanup guarantee:** existing browser/proxy/lifecycle tests already verify page/context/browser/Playwright/proxy shutdown on success, navigation failure, timeout, mid-visit cancel, mid-scan exception, and cross-thread cancel. No Chromium descendants or proxy listening ports remain.
- **Scan deletion (`api/scans.py` + `schemas.py`):** `DELETE /api/scans/{id}` returns `ScanDeleteResponse {scan_id, deleted}` and explicitly deletes child rows in FK-safe order (`edges`, `nodes`, `requests`, `pages`, `domains`, then `scans`). Unknown scans return `404 SCAN_NOT_FOUND`; `queued`/`running` scans return `409 SCAN_ACTIVE` (cancel before deleting).
- **Retention (`api/scans.py` + `main.py`):** `purge_expired_scans(app, now=None, retention_days=RETENTION_DAYS)` deletes scans whose `finished_at or started_at` is older than the cutoff and removes all associated rows. `main.py` lifespan runs a startup sweep and starts `_retention_cleanup_loop` every `RETENTION_CLEANUP_INTERVAL_S` (cancelled on shutdown).
- **Environment metadata (`browser.py` + `crawler.py` + `api/scans.py`):** `BrowserSession.browser_version` is captured after launch; `build_environment_metadata(browser_version)` returns `{browser, browser_version, scanner_user_agent, python_version, timestamp}` (UTC ISO-8601). Crawl sets it after browser start; background runner sets fallback metadata before gate/cancel/error paths. `/export` passes `environment_json` through, so seeded/legacy scans with `null` stay compatible.
- **Export limitations (`api/results.py`):** updated to mention robots.txt warnings, per-host throttling, and identifying User-Agent.
- **Tests (`backend/tests/test_hardening_6b.py`):** throttling timing, robots disallow warning + skipped row + UA assertion, missing robots no warning, environment capture on crawl, delete rules/cascade, retention purge with child rows, startup + periodic cleanup, and live scan `/export` environment/limitations.

### Phase 6c Docker packaging, non-root runtime, and container egress firewall

- **Files:** `Dockerfile` (multi-stage Node frontend build + Python 3.11 runtime with pinned requirements and Playwright Chromium), `docker-compose.yml`, `.dockerignore`, `docker/entrypoint.py`, and `backend/app/container_egress.py`.
- **Non-root runtime:** image creates `scanner` uid/gid `10001`. `docker/entrypoint.py` starts as root with only `NET_ADMIN`, `SETGID`, and `SETUID` (Compose drops all capabilities and adds only those) to install the firewall, then drops privileges (`initgroups`/`setgid`/`setuid`) before starting the optional loopback fixture server and `uvicorn`/Chromium. It refuses to run as root if the firewall is active and checks `/data` is writable after the drop. Compose uses a named `scanner-data:/data` volume, read-only root filesystem, `/tmp` tmpfs, `init: true`, `no-new-privileges:true`, and publishes only `127.0.0.1:8000`; no host secrets, `.env`, SSH keys, or Docker socket are mounted.
- **Container egress firewall (`container_egress.py`):** `OUTPUT` chain `IA_EGRESS` allows loopback (`lo`, covering the local proxy, fixture server, and Docker embedded DNS), `ESTABLISHED,RELATED`, DNS port 53, and public TCP 80/443; it rejects RFC1918, CGNAT, non-loopback loopback destinations, link-local/metadata (`169.254.0.0/16`), multicast, reserved/documentation ranges, and IPv6 private/transition equivalents. IPv6 rules are applied when a non-loopback IPv6 interface exists. Installation failure is fail-closed (container refuses to start). `SCANNER_EGRESS_FIREWALL=off` is local-debug only and refused when `ALLOW_PUBLIC_TARGETS` is enabled. The firewall is defense-in-depth alongside `url_policy` and the IP-pinning `EgressProxy`, not a replacement.
- **Frontend serving:** FastAPI mounts `FRONTEND_DIST_DIR` assets and serves `index.html` at `/` without masking `/api` 404 error envelopes. Compose sets `FRONTEND_DIST_DIR=/app/frontend-dist`.
- **Container Chromium mode:** `SCANNER_CHROMIUM_CONTAINER_MODE=true` adds `--no-sandbox` and `--disable-dev-shm-usage` to `BrowserSession` launch args (still non-root, isolated by container + firewall).
- **Tests (`backend/tests/test_hardening_6c.py`):** firewall CIDR/rule coverage (IPv4/IPv6 private, metadata, multicast, transition ranges), rule installation + fail-closed behavior via injected runner, entrypoint refusal to disable firewall with public targets, container-only Chromium flags, Dockerfile/Compose/entrypoint hardening contract, and built-frontend serving without masking API 404s.
- **Verification:** the original development environment had no Docker or Podman installed, so `docker build`/`docker compose up`, in-container fixture/public scans, and clean-machine verification were **not executed there**. The README clean-machine checklist was subsequently run on a Docker host for `v0.6-mvp` and passed: build/start, non-root `scanner` runtime, `IA_EGRESS` firewall enforcement, fixture scan, and an authorized public-site scan.

### Phase 6d MVP release finalization

- **Release notes:** `RELEASE_NOTES.md` documents `v0.6-mvp` scope, verification, known limitations, clean-machine Docker verification, and next steps.
- **Local end-to-end verification:** real fixture server + backend serving `frontend/dist` via `FRONTEND_DIST_DIR` + real Chromium completed a fixture scan with 5 pages, 27 requests, 7 overview nodes, 35 overview edges, and 13 expanded `127.0.0.1` nodes; export environment (`browser_version`) and limitations present; delete verified; dashboard root served.
- **Suite results recorded:** backend **291 passed**, frontend **93 passed** (9 files), `npm run build` passed, secrets scan OK, Compose YAML parse ok, `git diff --check` clean.
- **Release tag:** `v0.6-mvp`. Public scanning remains off by default and requires explicit opt-in plus authorization to scan the target.
- **Clean-machine Docker verification:** the README Phase 6c checklist passed on a Docker host, including build/start, non-root `scanner` runtime, `IA_EGRESS` firewall enforcement, fixture scan, and an authorized public-site scan.

### Phase 6a safety guarantees

**Tested (unit + proxy + real browser/proxy where applicable; no real internet in tests):**
- URL policy and proxy refuse localhost, `127.0.0.1`, `::1`, `::ffff:127.0.0.1` (and other IPv4-mapped IPv6), `10.x`, `172.16.x`, `192.168.x`, `100.64.x`, link-local, `169.254.169.254` metadata, decimal/hex/octal IPv4 forms, IPv6 variants, and userinfo URLs.
- Proxy blocks HTTP redirects (`302`) from a public-looking test hostname to private IPs and the metadata address, and blocks `img`, `script`, `fetch`, `iframe`, and form `POST` sub-resources aimed at private/loopback targets.
- Blocked browser requests are stored in `requests` with `blocked=True`, `status_code=NULL`, and a fixed block reason; local recording listeners record zero connections for blocked local cases.
- DNS returning both public and private addresses is rejected; DNS rebinding (public first lookup, private second) is resolved once and pinned without a second lookup.
- Proxy connection fallback tries validated IPs in order within per-address and overall bounds; refused requests make zero connections; fallback tests use local recording listeners.
- `ALLOW_PUBLIC_TARGETS` is off by default and with only one env var or wrong confirmation; both env vars allow a public-looking test hostname only through the injected resolver and still require a running proxy; private/loopback targets remain blocked in every flag combination; startup and every scan carry the public-target warning.

**Not tested / still assumed:**
- Chromium background traffic (mitigated by `--disable-background-networking` and proxy routing, not individually captured).
- `wss://` tunnels inside `CONNECT host:443` (TLS payloads are opaque; destination IP is checked/pinned, but tunnel contents and WebSocket handshake inside TLS are not inspected; page-level WebSocket blocking is not a security boundary).
- DNS-over-HTTPS / DNS-over-TLS performed inside the browser (relies on `--host-resolver-rules` and proxy routing assumptions; not directly tested).
- WebRTC/STUN/TURN non-proxied UDP (launch flags verified, no live STUN/TURN test) and service-worker registration (context flag set, not separately exercised).
- Container egress firewall rule construction/install logic is unit-tested with an injected command runner, and the clean-machine Docker checklist (build/start, non-root runtime, `IA_EGRESS` enforcement, fixture scan, authorized public-site scan) passed on a Docker host for `v0.6-mvp`. Live public-internet scanning is intentionally not used in the automated test suite.
