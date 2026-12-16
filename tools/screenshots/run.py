"""Drive the OnyxMail web client end to end and take screenshots.

Runs inside the Playwright container with --network host.
Usage: python run.py <alice-signup-url> <out-dir>
"""
import re, subprocess, sys, time
from playwright.sync_api import sync_playwright, expect

BASE = "http://127.0.0.1:18080"
alice_url, OUT = sys.argv[1], sys.argv[2]
remote_requests = []
console_errors = []
T = 60_000

def shot(page, name):
    page.wait_for_timeout(400)
    for _ in range(3):
        t = page.locator(".toast")
        if t.count() == 0:
            break
        t.first.click()
        page.wait_for_timeout(150)
    page.screenshot(path=f"{OUT}/{name}.png")
    print("shot", name, flush=True)

def watch(page):
    page.on("console", lambda m: m.type == "error" and console_errors.append(m.text))
    page.on("pageerror", lambda e: console_errors.append(str(e)))
    page.on("request", lambda r: not r.url.startswith(BASE) and not r.url.startswith("data:")
            and not r.url.startswith("blob:") and not r.url.startswith("about:") and remote_requests.append(r.url))

def signup(page, url, name, pw):
    page.goto(url)
    page.wait_for_selector("input[autocomplete=new-password]", timeout=T)
    page.fill("input[autocomplete=name]", name)
    pw_inputs = page.locator("input[autocomplete=new-password]")
    pw_inputs.nth(0).fill(pw)
    pw_inputs.nth(1).fill(pw)

import http.server, threading
pixel_hits = []
class Pixel(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        pixel_hits.append(self.path); self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
threading.Thread(target=http.server.HTTPServer(("127.0.0.1", 18999), Pixel).serve_forever, daemon=True).start()

with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
    page = ctx.new_page()
    watch(page)

    # --- Alice (admin) signs up ---
    signup(page, alice_url, "Alice Martin", "correct horse battery staple")
    shot(page, "signup")
    page.click("button[type=submit]")
    page.wait_for_selector(".sidebar", timeout=T)
    page.wait_for_selector("text=No messages here.", timeout=T)

    # --- mail arrives from the outside world (SMTP + LMTP) ---
    subprocess.run([sys.executable, "/work/mail.py", "alice@onyx.example"], check=True)
    page.locator(".rows .row").nth(4).wait_for(timeout=T)

    # --- Admin: create Bob through the portal ---
    page.click("a[href='#/admin']")
    page.wait_for_selector(".stats", timeout=T)
    shot(page, "admin-overview")
    page.click("button.tab:has-text('Users')")
    page.fill("input[aria-label=Address]", "bob")
    page.click("button:has-text('Create signup link')")
    page.wait_for_selector(".invite input", timeout=T)
    bob_url = page.input_value(".invite input").replace("http://mail.onyx.example", BASE)
    page.wait_for_selector("td:has-text('bob@onyx.example')", timeout=T)
    shot(page, "admin-users")
    page.click("button.tab:has-text('DNS records')")
    page.wait_for_selector("table.dns", timeout=T)
    shot(page, "admin-dns")

    # --- Bob signs up in his own browser ---
    bctx = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
    bpage = bctx.new_page()
    watch(bpage)
    signup(bpage, bob_url, "Bob Okafor", "bob's own long passphrase")
    bpage.click("button[type=submit]")
    bpage.wait_for_selector(".sidebar", timeout=T)

    # --- Alice writes to Bob: end-to-end encrypted ---
    page.click("a.mbox.role-inbox")
    page.click("button.compose-btn")
    page.fill("#c-to", "bob@onyx.example")
    page.fill("#c-subj", "Keys for the cabin")
    page.fill("textarea.body", "Hi Bob,\n\nThe spare key is under the blue flower pot. Door code is 4471.\n\nSee you Friday!\nAlice")
    page.click("#c-subj")
    page.wait_for_selector(".plan", timeout=T)
    page.wait_for_timeout(800)
    shot(page, "compose-e2e")
    plan_text = page.inner_text(".composer")
    page.click("form.composer button[type=submit]")
    page.wait_for_selector(".composer", state="detached", timeout=T)

    # --- Alice writes to an external address: queued (relay is unreachable) ---
    page.click("button.compose-btn")
    page.fill("#c-to", "carol@example.net")
    page.fill("#c-subj", "Photos from the trip")
    page.fill("textarea.body", "Hi Carol, uploading them tonight!")
    page.click("#c-subj")
    page.wait_for_timeout(800)
    page.click("form.composer button[type=submit]")
    page.wait_for_selector(".composer", state="detached", timeout=T)

    # --- Bob reads it ---
    bpage.locator(".rows .row").nth(0).wait_for(timeout=T)
    bpage.click(".rows .row >> nth=0")
    bpage.wait_for_selector("text=blue flower pot", timeout=T)
    shot(bpage, "reader-e2e")

    # --- Alice's inbox and the HTML newsletter (remote images blocked) ---
    page.click("a.mbox.role-inbox")
    page.locator(".rows .row").nth(4).wait_for(timeout=T)
    shot(page, "inbox")
    page.click(".rows .row:has-text('This week in Rust')")
    page.wait_for_selector("text=Remote images in this message were blocked", timeout=T)
    page.wait_for_timeout(800)
    shot(page, "reader-html")

    page.click("a[href='#/admin']")
    page.click("button.tab:has-text('Outbound queue')")
    page.wait_for_timeout(3000)
    page.click("button:has-text('Refresh')")
    page.wait_for_selector("td:has-text('carol@example.net')", timeout=T)
    shot(page, "admin-queue")

    page.click("a[href='#/settings']")
    page.wait_for_selector(".settings h2", timeout=T)
    shot(page, "settings")

    # --- sign out, sign back in ---
    page.click("button:has-text('Sign out')")
    page.wait_for_selector("input[autocomplete=current-password]", timeout=T)
    page.fill("input[autocomplete=username]", "alice")
    page.fill("input[autocomplete=current-password]", "wrong password!")
    page.click("button[type=submit]")
    page.wait_for_selector("text=Wrong username or password.", timeout=T)
    page.fill("input[autocomplete=current-password]", "correct horse battery staple")
    shot(page, "login")
    page.click("button[type=submit]")
    page.locator(".rows .row").nth(4).wait_for(timeout=T)

    # --- dark mode ---
    dctx = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=2, color_scheme="dark")
    dpage = dctx.new_page()
    watch(dpage)
    dpage.goto(BASE)
    dpage.fill("input[autocomplete=username]", "alice@onyx.example")
    dpage.fill("input[autocomplete=current-password]", "correct horse battery staple")
    dpage.click("button[type=submit]")
    dpage.locator(".rows .row").nth(4).wait_for(timeout=T)
    dpage.click(".rows .row:has-text('Recipe you asked for')")
    dpage.wait_for_selector("text=Apple crumble", timeout=T)
    shot(dpage, "inbox-dark")

    # --- phone ---
    mctx = browser.new_context(**p.devices["iPhone 13"])
    mpage = mctx.new_page()
    watch(mpage)
    mpage.goto(BASE)
    mpage.fill("input[autocomplete=username]", "bob@onyx.example")
    mpage.fill("input[autocomplete=current-password]", "bob's own long passphrase")
    mpage.click("button[type=submit]")
    mpage.locator(".rows .row").nth(0).wait_for(timeout=T)
    shot(mpage, "mobile-inbox")
    mpage.click(".rows .row >> nth=0")
    mpage.wait_for_selector("text=blue flower pot", timeout=T)
    shot(mpage, "mobile-reader")

    browser.close()

print("PLAN:", " ".join(plan_text.split())[:300])
print("REMOTE REQUESTS ATTEMPTED (refused by CSP):", remote_requests)
print("TRACKING PIXEL HITS:", pixel_hits)
assert not pixel_hits, "remote content was loaded!"
print("CONSOLE ERRORS:", console_errors)
