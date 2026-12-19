// Service worker: caches the app shell so the dashboard opens instantly, and shows push alerts.
const SHELL = "guardian-shell-v1";
const FILES = ["/", "/static/app.js", "/static/styles.css", "/static/icon.svg", "/manifest.webmanifest"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(SHELL).then((cache) => cache.addAll(FILES)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== SHELL).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== location.origin) return;
  if (!FILES.includes(url.pathname)) return; // API data is never cached
  // Network first so updates show up; fall back to the cached shell when the hub is unreachable.
  event.respondWith(fetch(event.request).then((response) => {
    const copy = response.clone();
    caches.open(SHELL).then((cache) => cache.put(event.request, copy));
    return response;
  }).catch(() => caches.match(event.request)));
});

self.addEventListener("push", (event) => {
  let data = { title: "Home Guardian", body: "New alert" };
  try { data = event.data.json(); } catch (_) { /* keep default */ }
  event.waitUntil(self.registration.showNotification(data.title, {
    body: data.body, tag: data.tag, renotify: data.severity === "critical",
    requireInteraction: data.severity === "critical", icon: "/static/icon-192.png", badge: "/static/icon-192.png",
    data: { url: "/#alerts" },
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(self.clients.matchAll({ type: "window" }).then((windows) => {
    for (const client of windows) { if ("focus" in client) { client.navigate("/#alerts"); return client.focus(); } }
    return self.clients.openWindow("/#alerts");
  }));
});
