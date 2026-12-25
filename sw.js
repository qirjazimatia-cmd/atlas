// Service worker: hyrja offline + skedarët e enkriptuar në cache.
// Fotot ruhen VETËM të enkriptuara; deshifrohen këtu me çelësin e anëtarit (IndexedDB), pas login-it.
const VERSION = 'g-my2vimyk';
const SHELL = `${VERSION}-shell`;
const ENC = 'atlas-enc'; // i qëndrueshëm mes versioneve (skedarë të enkriptuar me emër hash)
const MAX_ENC = 400;
const BASE = new URL(self.registration.scope).pathname;
let memKey = null; // { keyId, key: CryptoKey }

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(SHELL).then((c) => c.addAll([BASE, BASE + 'manifest.webmanifest', BASE + 'icons/icon.svg', BASE + 'icons/icon-192.png'])).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => !k.startsWith(VERSION) && k !== ENC).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

function idbKey() {
  return new Promise((res) => {
    const r = indexedDB.open('atlas', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onerror = () => res(null);
    r.onsuccess = () => { const t = r.result.transaction('k').objectStore('k').get('key'); t.onsuccess = () => res(t.result || null); t.onerror = () => res(null); };
  });
}
async function getKey() {
  const c = await idbKey();
  if (!c) { memKey = null; return null; }
  if (memKey && memKey.keyId === c.keyId && memKey.raw === c.key) return memKey.key;
  const raw = Uint8Array.from(atob(c.key), (x) => x.charCodeAt(0));
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  memKey = { keyId: c.keyId, raw: c.key, key };
  return key;
}
async function trim(name, max) { const c = await caches.open(name); const ks = await c.keys(); for (let i = 0; i < ks.length - max; i++) await c.delete(ks[i]); }
async function encFetch(url) {
  const c = await caches.open(ENC);
  const hit = await c.match(url);
  if (hit) return hit;
  const r = await fetch(url);
  if (r.ok) { await c.put(url, r.clone()); trim(ENC, MAX_ENC); }
  return r;
}

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin) return; // Supabase, harta, moti: gjithmonë rrjeti
  const p = url.pathname;
  if (req.mode === 'navigate') {
    e.respondWith(fetch(req).then((r) => { const cp = r.clone(); caches.open(SHELL).then((c) => c.put(BASE, cp)); return r; }).catch(() => caches.match(BASE)));
    return;
  }
  // Foto: /photos/<hash>.jpg -> /p/<hash>.bin (e enkriptuar) -> deshifrim
  const ph = p.startsWith(BASE + 'photos/') && p.match(/\/photos\/([a-f0-9]+)\.jpg$/);
  if (ph) {
    e.respondWith((async () => {
      const key = await getKey();
      if (!key) return new Response('', { status: 403 });
      const r = await encFetch(new URL(`${BASE}p/${ph[1]}.bin`, location.origin).toString());
      if (!r.ok) return new Response('', { status: 404 });
      const buf = await r.arrayBuffer();
      try {
        const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(buf, 0, 12) }, key, new Uint8Array(buf, 12));
        return new Response(plain, { headers: { 'Content-Type': 'image/jpeg', 'Cache-Control': 'no-store' } });
      } catch { return new Response('', { status: 403 }); }
    })());
    return;
  }
  // Dokumente private: /docs/<hash>.<pdf|jpg> -> /d/<hash>.bin (e enkriptuar) -> deshifrim
  const dm = p.startsWith(BASE + 'docs/') && p.match(/\/docs\/([a-f0-9]{16})\.(pdf|jpg|png)$/);
  if (dm) {
    e.respondWith((async () => {
      const key = await getKey();
      if (!key) return new Response('', { status: 403 });
      const r = await encFetch(new URL(`${BASE}d/${dm[1]}.bin`, location.origin).toString());
      if (!r.ok) return new Response('', { status: 404 });
      const buf = await r.arrayBuffer();
      try {
        const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(buf, 0, 12) }, key, new Uint8Array(buf, 12));
        const type = dm[2] === 'pdf' ? 'application/pdf' : dm[2] === 'png' ? 'image/png' : 'image/jpeg';
        return new Response(plain, { headers: { 'Content-Type': type, 'Cache-Control': 'no-store' } });
      } catch { return new Response('', { status: 403 }); }
    })());
    return;
  }
  if (p.startsWith(BASE + 'a/') && p.endsWith('.bin')) { e.respondWith(encFetch(req.url)); return; }
  if (p === BASE + 'a/manifest.json') {
    e.respondWith(fetch(req).then((r) => { const cp = r.clone(); caches.open(SHELL).then((c) => c.put(req, cp)); return r; }).catch(() => caches.match(req)));
    return;
  }
  if (p.startsWith(BASE + 'assets/') || p.startsWith(BASE + 'icons/')) {
    e.respondWith(caches.match(req).then((hit) => hit || fetch(req).then((r) => { if (r.ok) { const cp = r.clone(); caches.open(SHELL).then((c) => c.put(req, cp)); } return r; })));
  }
});

self.addEventListener('message', (e) => {
  if (e.data?.type === 'lock') { memKey = null; return; }
  if (e.data?.type !== 'precache') return;
  // Paketa offline: shkarkon fotot (të enkriptuara)
  e.waitUntil((async () => {
    for (const u of (e.data.urls || []).slice(0, MAX_ENC)) {
      const m = new URL(u, location.origin).pathname.match(/\/photos\/([a-f0-9]+)\.jpg$/);
      if (!m) continue;
      try { await encFetch(new URL(`${BASE}p/${m[1]}.bin`, location.origin).toString()); } catch { /* vazhdo */ }
    }
  })());
});

// Njoftimet push nga monitorimi (moti, turmat, kujtuesit)
self.addEventListener('push', (e) => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch { d = { title: 'Atlas', body: e.data ? e.data.text() : '' }; }
  e.waitUntil(self.registration.showNotification(d.title || 'Atlas', {
    body: d.body || '', icon: BASE + 'icons/icon-192.png', badge: BASE + 'icons/icon-192.png',
    tag: d.tag || undefined, data: { url: d.url || BASE },
  }));
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || BASE;
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((cs) => {
    for (const c of cs) { if ('focus' in c) { c.navigate(url).catch(() => {}); return c.focus(); } }
    return self.clients.openWindow(url);
  }));
});
