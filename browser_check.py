from playwright.sync_api import sync_playwright
import os, secrets
from pathlib import Path

# Only run against the disposable localhost instance described in README.md.
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM"))
    pages = []
    errors = []
    suffix = secrets.token_hex(3)
    for i, name in enumerate(["alice", "bob"]):
        ctx = b.new_context(
            ignore_https_errors=True,
            accept_downloads=True,
            viewport=(
                dict(width=1360, height=880) if not i else dict(width=390, height=844)
            ),
        )
        page = ctx.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.set_default_timeout(16000)
        page.goto("https://127.0.0.1:5443/")
        page.click("#toggle")
        page.fill("#username", name + suffix)
        page.fill("#password", secrets.token_hex(10))
        page.click("#submit")
        page.wait_for_selector("#workspace")
        pages.append(page)
    a, d = pages
    for page, name in [(a, "bob"), (d, "alice")]:
        page.fill("#peer", name + suffix)
        page.click("#join")
        page.wait_for_selector("#clear")
        page.fill("#text", "Hello " + name + "!")
        page.click("#send")
        page.wait_for_selector(".me")
        print(name, "connected")
    for sender, receiver in [(a, d), (d, a)]:
        sender.set_input_files("#file", "sample.txt")
        sender.click("#upload")
        receiver.wait_for_selector(".item button")
        with receiver.expect_download() as downloaded:
            receiver.locator(".item button").first.click()
        assert downloaded.value.path().read_bytes() == Path("sample.txt").read_bytes()
        print("Binary download matched")
    for page in pages:
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    if os.getenv("QS_CAPTURE"):
        a.screenshot(path="docs/messenger.png", full_page=True)
    for page in pages:
        page.click("[data-tab=security]")
        page.wait_for_selector("#events tr")
        with page.expect_download() as f:
            page.click("#auditExport")
        assert "File received" in f.value.path().read_text()
        page.click("[data-tab=bench]")
        page.click("#run")
        page.wait_for_selector("#trials tr")
        with page.expect_download() as f:
            page.click("#export")
        assert len(f.value.path().read_text().splitlines()) == 11
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.click("[data-tab=chat]")
    a.on("dialog", lambda x: x.accept())
    a.click("#clear")
    d.wait_for_selector("#join")
    for page in pages:
        page.click("#logout")
        page.wait_for_selector("#auth")
    print("Browser errors:", errors)
    assert not errors
    print("Browser checks complete")
    b.close()
