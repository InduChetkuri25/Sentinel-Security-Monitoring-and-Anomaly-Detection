const cacheName = 'sentinel-shell-v1';
const assets = ['./static/css/style.css', './static/js/main.js', './static/js/charts.js',
  './static/icons/icon.svg', './static/icons/icon-192.png', './static/icons/icon-512.png'];
self.addEventListener('install', event => {
  event.waitUntil(caches.open(cacheName).then(cache => cache.addAll(assets)));
});
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(
    keys.filter(key => key.startsWith('sentinel-shell-') && key !== cacheName).map(key => caches.delete(key))
  )));
});
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin) return;
  if (assets.some(asset => new URL(asset, self.location.href).href === url.href)) {
    event.respondWith(fetch(event.request).catch(() => caches.match(event.request)));
  }
});
