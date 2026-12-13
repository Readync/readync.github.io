// Send to Readync's worker: catches a Mihon backup shared to the installed app (Android's share
// sheet posts it here), keeps it for the page, and keeps the page working offline.
const SHARE = "readync-send-share";
const SHELL = "readync-send-v2";
const FILES = ["./", "./index.html", "./mihon.js", "./manifest.webmanifest", "./icon-192.png", "./icon-512.png"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(SHELL).then((c) => c.addAll(FILES)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) if (k !== SHELL && k !== SHARE) await caches.delete(k);
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  const scope = new URL(self.registration.scope);
  if (e.request.method === "POST" && url.pathname === scope.pathname + "share") {
    e.respondWith((async () => {
      try {
        const form = await e.request.formData();
        // The backup, under its own name or whatever name the share used.
        const files = [...form.values()].filter((f) => f && typeof f !== "string");
        const file = form.getAll("backup").find((f) => f && typeof f !== "string" && f.size > 0) || files.find((f) => f.size > 0) || files[0];
        if (file) {
          const c = await caches.open(SHARE);
          await c.put(new URL("_shared", scope).href, new Response(file, { headers: { "X-Name": encodeURIComponent(file.name || "backup.tachibk") } }));
        }
      } catch (_) { /* the page says nothing arrived */ }
      return Response.redirect(new URL("./?shared=1", scope).href, 303);
    })());
    return;
  }
  if (e.request.method !== "GET" || url.origin !== location.origin || !url.pathname.startsWith(scope.pathname)) return;
  // The page and its files: fresh when online, kept for offline.
  e.respondWith((async () => {
    try {
      const r = await fetch(e.request);
      if (r.ok) (await caches.open(SHELL)).put(e.request, r.clone());
      return r;
    } catch (_) {
      return (await caches.match(e.request, { ignoreSearch: true })) || (await caches.match(new URL("./", scope).href)) || Response.error();
    }
  })());
});
