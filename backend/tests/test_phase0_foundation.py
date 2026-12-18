"""Repeatable Phase 0 verification tests against the local fixture site."""

from __future__ import annotations

import re

import requests
from playwright.sync_api import sync_playwright


def test_fixture_pages_links_assets_redirect_and_api(fixture_server: tuple[str, int]) -> None:
    base_url, port = fixture_server

    pages = {
        "/": "Fixture Home — Internet Archaeologist",
        "/about": "About — Fixture Site",
        "/blog": "Blog — Fixture Site",
        "/contact": "Contact — Fixture Site",
        "/redirect-target": "Redirect Target — Fixture Site",
    }

    discovered_links: set[str] = set()
    for path, expected_title in pages.items():
        resp = requests.get(f"{base_url}{path}", timeout=2.0)
        assert resp.status_code == 200
        assert f"<title>{expected_title}</title>" in resp.text
        for href in re.findall(r'href="(/[^"]*)"', resp.text):
            if not href.startswith("/static/"):
                discovered_links.add(href)

    # Every discovered page link must resolve cleanly
    assert discovered_links == {"/", "/about", "/blog", "/contact", "/old-page"}
    for href in discovered_links:
        resp = requests.get(f"{base_url}{href}", allow_redirects=True, timeout=2.0)
        assert resp.status_code == 200

    # Redirect behavior on /old-page
    redir = requests.get(f"{base_url}/old-page", allow_redirects=False, timeout=2.0)
    assert redir.status_code == 302
    assert redir.headers["location"] == "/redirect-target"

    # Static assets + intentional 404 asset
    for asset in ("/static/style.css", "/static/app.js", "/static/logo.svg", "/static/banner.svg"):
        asset_resp = requests.get(f"{base_url}{asset}", timeout=2.0)
        assert asset_resp.status_code == 200
    missing_resp = requests.get(f"{base_url}/static/missing.js", timeout=2.0)
    assert missing_resp.status_code == 404

    # Simulated third-party domain on localhost
    third_party = requests.get(f"http://localhost:{port}/third-party/tracker.js", timeout=2.0)
    assert third_party.status_code == 200
    assert third_party.headers.get("access-control-allow-origin") == "*"

    # Mock JSON API
    api_resp = requests.get(f"{base_url}/api/mock-data", timeout=2.0)
    assert api_resp.status_code == 200
    assert api_resp.json() == {
        "status": "ok",
        "items": ["artifact-1", "artifact-2"],
        "source": "fixture-api",
    }


def test_playwright_prints_fixture_home_title(fixture_server: tuple[str, int]) -> None:
    base_url, _ = fixture_server
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            page.goto(f"{base_url}/", wait_until="load")
            assert page.title() == "Fixture Home — Internet Archaeologist"
        finally:
            browser.close()
