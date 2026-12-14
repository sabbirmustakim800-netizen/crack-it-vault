/*
 * CRACK IT — offline app shell.
 *
 * The whole app is precached when the service worker installs. After that the
 * app runs from the cache and makes no network request. A new version gets a
 * new cache name, so an update replaces the old shell in one step.
 */

const CACHE = "crackit-shell-v2.1.0";

const SHELL = [
  "./",
  "./index.html",
  "./manifest.webmanifest",
  "./css/style.css",
  "./fonts/crack-pixel-2p-latin.woff2",
  "./fonts/vt323-latin.woff2",
  "./js/app.js",
  "./js/base.js",
  "./js/backoff.js",
  "./js/crypto.js",
  "./js/db.js",
  "./js/filefmt.js",
  "./js/sentinel.js",
  "./js/shamir.js",
  "./js/webauthn.js",
  "./js/words.js",
  "./js/vendor/hash-wasm-argon2.umd.min.js",
  "./icons/icon-192.png",
  "./icons/icon-512.png",
  "./icons/icon-maskable-512.png",
  "./icons/apple-touch-icon.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE)
      .then((cache) => cache.addAll(SHELL))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;

  let url;
  try {
    url = new URL(request.url);
  } catch {
    return;
  }
  // Only this app's own files. Nothing else is ever touched, and nothing leaves.
  if (url.origin !== self.location.origin) return;

  event.respondWith(
    caches.match(request, { ignoreSearch: true }).then((hit) => {
      if (hit) return hit;
      if (request.mode === "navigate") {
        return caches.match("./index.html").then((page) => page || Response.error());
      }
      return Response.error();
    }),
  );
});
