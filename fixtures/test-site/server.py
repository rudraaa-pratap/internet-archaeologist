"""Local deterministic fixture site for Phase 0 and integration tests.

Serves:
- Primary origin on 127.0.0.1 (IPv4)
- Simulated third-party domain on localhost (bound to both 127.0.0.1 and ::1)
"""

from __future__ import annotations

import argparse
import os
import socket
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DEFAULT_PORT = int(os.environ.get("FIXTURE_PORT", "8001"))


def create_fixture_app(default_port: int = DEFAULT_PORT) -> FastAPI:
    app = FastAPI(title="Internet Archaeologist Fixture Site", docs_url=None, redoc_url=None)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def render_page(title: str, heading: str, body_html: str, request: Request) -> HTMLResponse:
        port = request.url.port or default_port
        third_party_src = f"http://localhost:{port}/third-party/tracker.js"
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{title}</title>
  <link rel="stylesheet" href="/static/style.css" />
</head>
<body>
  <nav>
    <a href="/">Home</a>
    <a href="/about">About</a>
    <a href="/blog">Blog</a>
    <a href="/contact">Contact</a>
    <a href="/old-page">Legacy Page (Redirects)</a>
  </nav>
  <main>
    <h1>{heading}</h1>
    {body_html}
  </main>
  <script src="/static/app.js"></script>
  <script src="{third_party_src}"></script>
</body>
</html>
"""
        return HTMLResponse(content=html)

    @app.get("/", response_class=HTMLResponse)
    async def home(request: Request) -> HTMLResponse:
        body = """
        <p>Welcome to the Internet Archaeologist local test fixture.</p>
        <div class="card">
          <img src="/static/logo.svg" alt="Fixture Logo" width="64" height="64" />
          <img src="/static/banner.svg" alt="Fixture Banner" width="320" height="80" />
        </div>
        <div class="card">
          <strong>Mock API response:</strong>
          <pre id="mock-api-output">Loading...</pre>
        </div>
        <p>Visit our <a href="/old-page">Legacy Page</a> (HTTP 302 redirect) or explore <a href="/about">About</a>.</p>
        <script src="/static/missing.js"></script>
        """
        return render_page("Fixture Home — Internet Archaeologist", "Fixture Home", body, request)

    @app.get("/about", response_class=HTMLResponse)
    async def about(request: Request) -> HTMLResponse:
        body = """
        <p>About this deterministic fixture site used for crawler and capture testing.</p>
        <img src="/static/logo.svg" alt="Fixture Logo" width="64" height="64" />
        <p>Read posts on the <a href="/blog">Blog</a> or check the <a href="/old-page">Legacy Page</a>.</p>
        """
        return render_page("About — Fixture Site", "About", body, request)

    @app.get("/blog", response_class=HTMLResponse)
    async def blog(request: Request) -> HTMLResponse:
        body = """
        <article class="card">
          <h2>Observing Browser Requests</h2>
          <p>This page loads assets and links to <a href="/contact">Contact</a> and <a href="/">Home</a>.</p>
          <img src="/static/banner.svg" alt="Fixture Banner" width="320" height="80" />
        </article>
        """
        return render_page("Blog — Fixture Site", "Blog", body, request)

    @app.get("/contact", response_class=HTMLResponse)
    async def contact(request: Request) -> HTMLResponse:
        body = """
        <p>Contact page for fixture crawl depth testing.</p>
        <p>Return to <a href="/">Home</a> or read <a href="/about">About</a>.</p>
        """
        return render_page("Contact — Fixture Site", "Contact", body, request)

    @app.get("/old-page")
    async def old_page() -> RedirectResponse:
        return RedirectResponse(url="/redirect-target", status_code=302)

    @app.get("/redirect-target", response_class=HTMLResponse)
    async def redirect_target(request: Request) -> HTMLResponse:
        body = """
        <p>You arrived here via an HTTP 302 redirect from <code>/old-page</code>.</p>
        <p>Go back to <a href="/">Home</a> or <a href="/about">About</a>.</p>
        """
        return render_page("Redirect Target — Fixture Site", "Redirect Target", body, request)

    @app.get("/third-party/tracker.js")
    async def third_party_tracker() -> FileResponse:
        return FileResponse(
            path=STATIC_DIR / "tracker.js",
            media_type="application/javascript",
            headers={"Access-Control-Allow-Origin": "*"},
        )

    @app.get("/api/mock-data")
    async def mock_data() -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "items": ["artifact-1", "artifact-2"],
                "source": "fixture-api",
            }
        )

    return app


def bind_loopback_sockets(port: int) -> list[socket.socket]:
    """Bind strictly to loopback on both IPv4 (127.0.0.1) and IPv6 (::1)."""
    sockets: list[socket.socket] = []

    sock_v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock_v4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock_v4.bind(("127.0.0.1", port))
    sock_v4.listen(128)
    sock_v4.setblocking(False)
    sockets.append(sock_v4)

    sock_v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    sock_v6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock_v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock_v6.bind(("::1", port))
    sock_v6.listen(128)
    sock_v6.setblocking(False)
    sockets.append(sock_v6)

    return sockets


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the Phase 0 local fixture server.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Port to listen on (default: 8001)")
    args = parser.parse_args()

    app = create_fixture_app(default_port=args.port)
    sockets = bind_loopback_sockets(args.port)
    config = uvicorn.Config(app, log_level="info")
    server = uvicorn.Server(config)
    try:
        server.run(sockets=sockets)
    finally:
        for sock in sockets:
            sock.close()


if __name__ == "__main__":
    main()

