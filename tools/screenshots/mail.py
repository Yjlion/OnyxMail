"""Inject realistic sample mail into the test server over SMTP and LMTP."""
import smtplib, sys, time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

to = sys.argv[1]
SMTP = ("127.0.0.1", 12525)
LMTP = ("127.0.0.1", 12424)

def msg(frm, subject, text, html=None, minutes_ago=0, auth=None):
    m = EmailMessage()
    m["From"] = frm
    m["To"] = to
    m["Subject"] = subject
    m["Date"] = formatdate(time.time() - minutes_ago * 60, localtime=True)
    m["Message-ID"] = make_msgid(domain="example.net")
    if auth:
        m["Authentication-Results"] = auth
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    return m

samples = [
    msg("Hiking Club <events@trailfriends.example.net>", "Saturday ridge walk: meeting point changed",
        "Hi all,\n\nWe now meet at the north car park at 8:30.\nBring water and a rain jacket.\n\nSee you there!\nMarta",
        minutes_ago=60*26),
    msg("Rustacean Weekly <newsletter@rustweekly.example.net>", "This week in Rust: async closures, embedded wins",
        "Read online: https://rustweekly.example.net/issue/412",
        html="""<div style="font-family:Georgia,serif;max-width:560px;margin:auto">
<img src="http://127.0.0.1:18999/pixel.gif?u=123" width="1" height="1" alt="">
<h1 style="color:#b7410e">This week in Rust #412</h1>
<img src="http://127.0.0.1:18999/banner.png" alt="Weekly banner" width="560">
<p><b>Async closures</b> are now stable, making it much easier to pass async callbacks around.</p>
<ul><li>Embedded: a Raspberry Pi mail server in 30&nbsp;MB of RAM</li><li>Tooling: faster incremental builds</li></ul>
<p><a href="https://rustweekly.example.net/issue/412">Read the full issue</a></p></div>""",
        minutes_ago=60*5, auth="mx.example; dkim=pass header.d=rustweekly.example.net; spf=pass"),
    msg("Grandma Rose <rose@family.example.net>", "Recipe you asked for",
        "Here it is, dear!\n\nApple crumble\n- 6 apples\n- 150 g flour\n- 100 g butter\n- 80 g sugar\n\nBake 35 min at 180 °C.\n\nLove,\nGrandma",
        minutes_ago=95),
    msg("Accounting <billing@cloudhost.example.net>", "Your invoice for December",
        "Your monthly VM invoice is EUR 4.50. Thank you for being a customer.",
        minutes_ago=40, auth="mx.example; dkim=pass header.d=cloudhost.example.net"),
    msg("Sam Lee <sam@colleague.example.net>", "Lunch on Thursday?",
        "Hey! Want to grab lunch at the noodle place on Thursday around 12:30?\n\nSam",
        minutes_ago=12),
]
lmtp_ids = {2}  # one handed over by a front MTA via LMTP
for i, m in enumerate(samples):
    if i in lmtp_ids:
        with smtplib.LMTP(*LMTP) as s:
            s.send_message(m)
    else:
        with smtplib.SMTP(*SMTP) as s:
            s.send_message(m)
print("injected", len(samples))
