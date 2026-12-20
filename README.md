# Internet Archaeologist (MVP)

An evidence-backed website investigation tool that launches an isolated headless browser, runs a bounded same-origin crawl, captures observed network requests, and builds an interactive page–domain–resource graph.

> **Scope note:** This project is currently being built phase-by-phase (Phases 0–6 of `guide.pdf`).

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
- Technology fingerprinting, API pattern clustering, and performance waterfalls (post-MVP Phases 7–10).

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



