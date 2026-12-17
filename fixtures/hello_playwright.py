"""Phase 0 Playwright hello-world script: opens the local fixture home page and prints its title."""

import os
from playwright.sync_api import sync_playwright

FIXTURE_URL = os.environ.get("FIXTURE_URL", "http://127.0.0.1:8001/")


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            page.goto(FIXTURE_URL, wait_until="load")
            print(page.title())
        finally:
            browser.close()


if __name__ == "__main__":
    main()

