// Cache local pour fonctionner hors ligne, et réception du « Partager » d'Android.
// Le texte partagé est intercepté ici, sur l'appareil : il n'est jamais envoyé à un serveur.
const CACHE = 'anti-arnaque-v8';
const INBOX = 'anti-arnaque-partage';
const FILES = ['./', './index.html', './scam-checks.js', './manifest.webmanifest', './icons/icon-192.png', './icons/icon-512.png'];
self.addEventListener('install', e => { self.skipWaiting(); e.waitUntil(caches.open(CACHE).then(c => c.addAll(FILES))); });
self.addEventListener('activate', e => e.waitUntil(
  caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE && k !== INBOX).map(k => caches.delete(k)))).then(() => self.clients.claim())
));
self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method === 'POST' && url.pathname.endsWith('/partage')) {
    e.respondWith((async () => {
      const fd = await e.request.formData();
      const data = { title: fd.get('title') || '', text: fd.get('text') || '', url: fd.get('url') || '' };
      const box = await caches.open(INBOX);
      await box.put('./partage-recu', new Response(JSON.stringify(data), { headers: { 'Content-Type': 'application/json' } }));
      return Response.redirect('./index.html?partage=1', 303);
    })());
    return;
  }
  if (e.request.method !== 'GET') return;
  e.respondWith(caches.match(e.request, { ignoreSearch: url.pathname.endsWith('index.html') }).then(r => r || fetch(e.request)));
});
