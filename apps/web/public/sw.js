/* boot sync service worker.
 * Caches ONLY: the offline page, icons, and immutable /_next/static/* assets.
 * Never caches HTML of authenticated pages, /login, /api/*, non-GET, or Set-Cookie responses. */
const VERSION = "v1";
const STATIC_CACHE = `boot-static-${VERSION}`;
const PRECACHE = ["/offline.html", "/icon-192.png", "/icon-512.png", "/icon-maskable-512.png", "/apple-touch-icon.png"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(STATIC_CACHE).then((c) => c.addAll(PRECACHE)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith("boot-") && k !== STATIC_CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return; // POSTs / server actions go straight to the network
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname === "/login" || url.pathname.startsWith("/api/")) return; // never touched

  if (url.pathname.startsWith("/_next/static/")) {
    event.respondWith(
      caches.open(STATIC_CACHE).then(async (cache) => {
        const hit = await cache.match(req);
        if (hit) return hit;
        const res = await fetch(req);
        if (res.ok && !res.headers.has("set-cookie")) cache.put(req, res.clone());
        return res;
      }),
    );
    return;
  }

  if (PRECACHE.includes(url.pathname)) {
    event.respondWith(caches.match(req).then((hit) => hit || fetch(req)));
    return;
  }

  if (req.mode === "navigate") {
    // Network only; the page itself is never stored. Offline fallback only.
    event.respondWith(
      fetch(req).catch(() => caches.match("/offline.html").then((r) => r || new Response("Offline", { status: 503 }))),
    );
  }
});
