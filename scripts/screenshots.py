"""Capture dashboard screenshots with Playwright.

Usage (with the API and a simulator poller running):

    pip install playwright && playwright install chromium
    python scripts/screenshots.py --base http://localhost:8000 --user admin --password ... \
        --out docs/screenshots
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

WIDTHS = {"desktop": (1440, 900), "mobile": (390, 844)}


def first_href(page: Page, pattern: str) -> str | None:
    for link in page.locator("a[href]").all():
        href = link.get_attribute("href") or ""
        if re.fullmatch(pattern, href):
            return href
    return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://localhost:8000")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=True)
    ap.add_argument("--out", default="docs/screenshots")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as p:
        browser = p.chromium.launch()
        for label, (w, h) in WIDTHS.items():
            ctx = browser.new_context(viewport={"width": w, "height": h}, device_scale_factor=2)
            page = ctx.new_page()
            errors: list[str] = []
            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
            page.goto(f"{args.base}/login")
            page.screenshot(path=str(out / f"login-{label}.png"))
            page.fill("input[name=username]", args.user)
            page.fill("input[name=password]", args.password)
            page.click("button[type=submit]")
            page.wait_for_url(f"{args.base}/")

            pages = {"overview": "/"}
            pages["incidents"] = "/incidents"
            pages["clients"] = "/clients"
            pages["routers"] = "/routers"
            page.goto(f"{args.base}/routers")
            router = first_href(page, r"/routers/\d+")
            if router:
                pages["router"] = router
                page.goto(args.base + router)
                iface = first_href(page, r"/interfaces/\d+")
                if iface:
                    pages["interface"] = iface
            page.goto(f"{args.base}/clients?status=degraded")
            client = first_href(page, r"/clients/\d+")
            if client:
                pages["client"] = client
            page.goto(f"{args.base}/incidents")
            incident = first_href(page, r"/incidents/\d+")
            if incident:
                pages["incident"] = incident
            pages["settings"] = "/admin"

            for name, path in pages.items():
                page.goto(args.base + path)
                page.wait_for_load_state("networkidle")
                page.wait_for_timeout(400)
                overflow = page.evaluate(
                    "document.documentElement.scrollWidth > document.documentElement.clientWidth"
                )
                if overflow:
                    print(f"[{label}] {name}: page scrolls horizontally")
                # Long lists (200 clients) are captured as one screen, everything else in full.
                page.screenshot(path=str(out / f"{name}-{label}.png"), full_page=name != "clients")
            if errors:
                print(f"[{label}] console errors: {errors}")
            ctx.close()
        browser.close()


if __name__ == "__main__":
    main()
