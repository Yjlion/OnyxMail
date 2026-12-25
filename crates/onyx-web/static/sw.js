// Service worker: shows notifications of new mail. It does not cache or
// intercept anything. The texts come from the page, in the user's language.
"use strict";

const FALLBACK = {
  one: "New message",
  from: "New message from {from}",
  many: "{n} new messages",
  reminder: "Event at {time}",
  lang: "en",
};

async function texts() {
  try {
    const r = await (await caches.open("onyx-push")).match("/push-texts");
    if (r) return { ...FALLBACK, ...(await r.json()) };
  } catch {}
  return FALLBACK;
}

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => e.waitUntil(show(e)));

async function show(e) {
  let d = {};
  try {
    d = e.data.json();
  } catch {}
  const t = await texts();
  const at = new Date((d.at || Date.now() / 1000) * 1000);
  const common = { icon: "/icon-192.png", badge: "/badge-96.png", lang: t.lang, timestamp: +at };
  if (d.t === "reminder") {
    const time = d.day
      ? at.toLocaleDateString(t.lang, { weekday: "long", day: "numeric", month: "long" })
      : at.toLocaleTimeString(t.lang, { hour: "2-digit", minute: "2-digit" });
    await self.registration.showNotification("OnyxMail", {
      ...common,
      body: t.reminder.replace("{time}", () => time),
      tag: "event-" + d.at,
      data: { hash: "#/calendar" },
    });
    return;
  }
  // One notification for all mail not looked at yet, with a count.
  const old = await self.registration.getNotifications({ tag: "mail" });
  const n = (d.n || 1) + (old[0]?.data?.n || 0);
  const body =
    n > 1 ? t.many.replace("{n}", n) : d.from ? t.from.replace("{from}", () => d.from) : t.one;
  const hash =
    n === 1 && d.mailbox && d.id ? `#/mail/${d.mailbox}/${d.id}` : d.mailbox ? `#/mail/${d.mailbox}` : "#/mail";
  await self.registration.showNotification("OnyxMail", {
    ...common,
    body,
    tag: "mail",
    renotify: true,
    data: { n, hash },
  });
}

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(open(e.notification.data?.hash || "#/mail"));
});

async function open(hash) {
  // Reloading a page would sign it out, so an open one is only told where
  // to go.
  const pages = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
  const page = pages.find((c) => c.focused) || pages[0];
  if (page) {
    page.postMessage({ go: hash });
    return page.focus();
  }
  return self.clients.openWindow("/" + hash);
}
