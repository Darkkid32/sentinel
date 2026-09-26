"""Screenshot tour of the local Sentinel dashboard."""
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

OUT = Path.home() / "workspace/sentinel/showcase/shots"
OUT.mkdir(parents=True, exist_ok=True)
PW = sorted(Path("/tmp").glob("sentinel_demo_*/creds.txt"), key=lambda p: p.stat().st_mtime, reverse=True)
creds = PW[0].read_text()
password = [l.split("=",1)[1] for l in creds.splitlines() if l.startswith("password=")][0]

with sync_playwright() as p:
    b = p.firefox.launch()
    pg = b.new_page(viewport={"width": 1440, "height": 900})
    pg.goto("http://127.0.0.1:8000/", wait_until="networkidle")
    pg.fill("#email", "owner@sentinel.demo")
    pg.fill("#pw", password)
    pg.click("#login-btn")
    pg.wait_for_selector("#app-view:not(.hidden)", timeout=15000)
    pg.wait_for_timeout(2500)
    pg.screenshot(path=str(OUT / "1-scans.png"))
    print("scans ok")

    # findings tab
    pg.click('.nav-item[data-tab="findings"]')
    pg.wait_for_timeout(2500)
    rows = pg.query_selector_all("#finding-list .finding-row")
    print("finding rows:", len(rows))
    if rows:
        rows[0].click()
        pg.wait_for_timeout(1500)
    pg.screenshot(path=str(OUT / "2-findings.png"), full_page=True)
    print("findings ok")

    # matrix tab
    pg.click('.nav-item[data-tab="matrix"]')
    pg.wait_for_timeout(2500)
    pg.screenshot(path=str(OUT / "3-matrix.png"), full_page=True)
    print("matrix ok")

    # reports tab
    pg.click('.nav-item[data-tab="reports"]')
    pg.wait_for_timeout(2500)
    pg.screenshot(path=str(OUT / "4-reports.png"), full_page=True)
    print("reports ok")
    b.close()
print("done", [f.name for f in sorted(OUT.glob("*.png"))])
