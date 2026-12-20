/* Godown Pro service worker: makes the app open and work with no internet.
   Keep this file next to index.html. */
const CACHE = 'godown-pro-v1';

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((c) => c.addAll(['./', './index.html']).catch(() => {}))
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);

  // Never cache the OTP server API (a cached "server OK" answer would be wrong when the server is down)
  if (url.pathname.startsWith('/api/')) return;

  // Never cache live database / login traffic or the Gmail compose page
  if (url.hostname === 'mail.google.com' ||
      url.hostname.endsWith('firebaseio.com') ||
      (url.hostname.endsWith('googleapis.com') && url.hostname !== 'fonts.googleapis.com')) return;

  // Page loads: network first, fall back to the cached copy when offline
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req)
        .then((res) => { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); return res; })
        .catch(() => caches.match(req).then((r) => r || caches.match('./index.html') || caches.match('./')))
    );
    return;
  }

  // Libraries, fonts, scripts: serve from cache instantly, refresh in the background
  event.respondWith(
    caches.match(req).then((cached) => {
      const fresh = fetch(req).then((res) => {
        if (res && (res.ok || res.type === 'opaque')) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
        return res;
      }).catch(() => cached);
      return cached || fresh;
    })
  );
});
