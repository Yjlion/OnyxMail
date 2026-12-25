"""Drive the OnyxMail web client end to end and take screenshots.

Runs inside the Playwright container with --network host.
Usage: python run.py <alice-signup-url> <out-dir>
"""
import base64, datetime, hashlib, hmac, re, struct, subprocess, sys, time
from playwright.sync_api import sync_playwright, expect

BASE = "http://127.0.0.1:18080"
alice_url, OUT = sys.argv[1], sys.argv[2]
remote_requests = []
console_errors = []
T = 60_000

def shot(page, name):
    page.wait_for_timeout(400)
    for _ in range(3):
        t = page.locator(".toast:not(.undo)")
        if t.count() == 0:
            break
        t.first.click()
        page.wait_for_timeout(150)
    page.screenshot(path=f"{OUT}/{name}.png")
    print("shot", name, flush=True)

def type_rich(page, parts):
    """Type into the rich-text editor. parts: str, or ("b", str) for bold,
    or "\n" for a new line."""
    page.click(".editor")
    for part in parts:
        if part == "\n":
            page.keyboard.press("Enter")
        elif isinstance(part, tuple):
            page.click(".format-bar button[aria-label=Bold]")
            page.keyboard.type(part[1])
            page.click(".format-bar button[aria-label=Bold]")
        else:
            page.keyboard.type(part)

totp_last = [0]
def totp(secret_b32):
    s = "".join(secret_b32.split()).upper()
    key = base64.b32decode(s + "=" * (-len(s) % 8))
    step = max(int(time.time()) // 30 - 1, totp_last[0] + 1)
    totp_last[0] = step
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[19] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)

def wait_body(page, text):
    """Wait for text in the message body, which HTML mail renders in a frame."""
    page.frame_locator("iframe").first.locator(f"text={text}").wait_for(timeout=T)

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

def event(page, title, date, start=None, last=None, repeat=None, place=None, guests=None):
    """Add an event. With `last` it takes whole days."""
    form = page.locator(".cal-form")
    page.click(".cal-head button.primary")
    page.fill(".cal-title", title)
    if last:
        form.locator("label:has-text('All day') input").check()
    first = form.locator("input[type=date]").first
    first.fill(date)
    first.blur()
    if last:
        form.locator("input[type=date]").nth(1).fill(last)
    if start:
        page.fill("[aria-label=Start]", start)
        page.locator("[aria-label=Start]").blur()
    if repeat:
        form.locator("label:has-text('Repeat') select").select_option(repeat)
    if place:
        form.locator("label:has-text('Place') input").fill(place)
    if guests:
        form.locator("label:has-text('Guests') textarea").fill(guests)
    form.locator("button[type=submit]").click()
    page.wait_for_selector(".cal-dialog", state="detached", timeout=T)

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
    subprocess.run([sys.executable, f"{sys.path[0]}/mail.py", "alice@onyx.example"], check=True)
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
    type_rich(page, ["Hi Bob,", "\n", "\n", "The spare key is under the ", ("b", "blue flower pot"),
                     ". Door code is 4471.", "\n", "\n", "See you Friday!", "\n", "Alice"])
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
    type_rich(page, ["Hi Carol, uploading them tonight!"])
    page.click("#c-subj")
    page.wait_for_timeout(800)
    page.click("form.composer button[type=submit]")
    page.wait_for_selector(".composer", state="detached", timeout=T)

    # --- Bob reads it ---
    bpage.locator(".rows .row").nth(0).wait_for(timeout=T)
    bpage.click(".rows .row >> nth=0")
    wait_body(bpage, "blue flower pot")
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
    wait_body(mpage, "blue flower pot")
    shot(mpage, "mobile-reader")

    # --- Bob turns on two-factor authentication, then signs in with a code ---
    bpage.click("a[href='#/settings']")
    bpage.click("button:has-text('Set up two-factor authentication')")
    bpage.wait_for_selector(".qr svg", timeout=T)
    secret = bpage.text_content(".secret")
    bpage.locator(".qr").scroll_into_view_if_needed()
    shot(bpage, "settings-2fa")
    bpage.fill(".settings .code-input", totp(secret))
    bpage.click("button:has-text('Turn on')")
    bpage.wait_for_selector("ul.codes li", timeout=T)
    recovery = bpage.locator("ul.codes li").all_text_contents()
    assert len(recovery) == 10
    bpage.click("button:has-text('I have saved my codes')")
    bpage.click("button:has-text('Sign out')")
    bpage.fill("input[autocomplete=username]", "bob")
    bpage.fill("input[autocomplete=current-password]", "bob's own long passphrase")
    bpage.click("button[type=submit]")
    bpage.wait_for_selector(".auth .code-input", timeout=T)
    bpage.fill(".auth .code-input", "000000")
    bpage.click("button[type=submit]")
    bpage.wait_for_selector("text=That code is wrong or was already used.", timeout=T)
    bpage.fill(".auth .code-input", totp(secret))
    shot(bpage, "login-2fa")
    bpage.click("button[type=submit]")
    bpage.wait_for_selector(".sidebar", timeout=T)
    bpage.click("button:has-text('Sign out')")
    bpage.fill("input[autocomplete=username]", "bob")
    bpage.fill("input[autocomplete=current-password]", "bob's own long passphrase")
    bpage.click("button[type=submit]")
    bpage.click("button:has-text('Use a recovery code instead')")
    bpage.fill(".auth .code-input", recovery[0])
    bpage.click("button[type=submit]")
    bpage.wait_for_selector(".sidebar", timeout=T)

    # --- Alice's calendar, with an invitation for Bob ---
    today = datetime.date.today()
    def on(day):
        return today.replace(day=day).isoformat()
    page.click("a[href='#/calendar']")
    page.wait_for_selector(".cal-side li", timeout=T)
    event(page, "Stand-up", on(1), start="09:30", repeat="weekdays")
    event(page, "Choir", on(3), start="19:30", repeat="weekly")
    event(page, "Cabin trip", on(18), last=on(21))
    event(page, "Dentist", on(9), start="14:15")
    event(page, "Rent due", on(28), last=on(28))
    event(page, "Dinner with Bob", on(12), start="18:30", place="Café Zuid", guests="bob@onyx.example")
    page.wait_for_selector(".cal-ev:has-text('Dinner')", timeout=T)
    shot(page, "calendar")
    bpage.click("a.mbox.role-inbox")
    bpage.click(".rows .row:has-text('Dinner with Bob')", timeout=T)
    bpage.wait_for_selector(".invite button:has-text('Accept')", timeout=T)
    shot(bpage, "invitation")

    # --- Hebrew (right to left), dark theme with the teal accent ---
    hctx = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
    hpage = hctx.new_page()
    watch(hpage)
    hpage.goto(BASE)
    hpage.select_option("select.lang-picker", "he")
    hpage.wait_for_selector("html[dir=rtl]", timeout=T)
    hpage.fill("input[autocomplete=username]", "alice")
    hpage.fill("input[autocomplete=current-password]", "correct horse battery staple")
    hpage.click("button[type=submit]")
    hpage.locator(".rows .row").nth(4).wait_for(timeout=T)
    hpage.click("a[href='#/settings']")
    hpage.click(".swatches button[aria-label=טורקיז]")
    hpage.click(".segmented button:has-text('כהה')")
    hpage.wait_for_selector("html[data-theme=dark][data-accent=teal]", timeout=T)
    shot(hpage, "settings-he")
    hpage.click("a.mbox.role-inbox")
    hpage.click(".rows .row:has-text('Recipe you asked for')")
    hpage.wait_for_selector("text=Apple crumble", timeout=T)
    shot(hpage, "inbox-he")
    hpage.click("button[aria-label='תשובה']")
    hpage.wait_for_selector(".editor blockquote", timeout=T)
    hpage.click(".editor")
    hpage.keyboard.press("Control+Home")
    hpage.keyboard.type("תודה! נתראה ביום שישי.")
    shot(hpage, "compose-he")

    browser.close()

print("PLAN:", " ".join(plan_text.split())[:300])
print("REMOTE REQUESTS ATTEMPTED (refused by CSP):", remote_requests)
print("TRACKING PIXEL HITS:", pixel_hits)
assert not pixel_hits, "remote content was loaded!"
print("CONSOLE ERRORS:", console_errors)
