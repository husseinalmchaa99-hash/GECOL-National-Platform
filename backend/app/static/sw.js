const CACHE = 'gecol-citizen-shell-v1';
const SHELL = ['/citizen', '/manifest.webmanifest', '/lab-assets/gecol-logo-transparent.png'];
self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key !== CACHE).map(key => caches.delete(key)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin || url.pathname.startsWith('/citizens/') || url.pathname.startsWith('/reports') || url.pathname.startsWith('/assistant/')) return;
  if (SHELL.includes(url.pathname) || url.pathname === '/citizen') {
    event.respondWith(fetch(event.request).then(response => {
      const copy = response.clone(); caches.open(CACHE).then(cache => cache.put(event.request, copy)); return response;
    }).catch(() => caches.match(event.request).then(cached => cached || caches.match('/citizen'))));
  }
});
