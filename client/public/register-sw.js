/*
 * ExSIEM service-worker registration.
 *
 * This lives in a SEPARATE same-origin file (not inline in index.html) on
 * purpose: the app's Content-Security-Policy is `script-src 'self'`, which
 * blocks inline <script>. An inline registration was silently refused on every
 * page load, so a service worker registered under an older build could never be
 * updated — it kept serving stale, content-hashed chunks the new server no
 * longer has, producing ChunkLoadErrors and "new pages don't load" across the
 * whole UI. An external 'self' script satisfies the CSP and always runs.
 *
 * It also registers with a per-build version query (?v=<bundle-hash>). sw.js
 * derives its CACHE_NAME from that value, so each deploy installs a fresh worker
 * whose `activate` purges the previous cache. Registering a constant "/sw.js"
 * (no version) pinned CACHE_NAME to a single name forever and defeated that
 * purge — the root cause of the stale-cache breakage.
 */
(function () {
  if (!('serviceWorker' in navigator)) return;

  // Derive a build version from the hashed main bundle in the current document
  // (e.g. /assets/index-D4y3HvD_.js → "D4y3HvD_"). It changes every deploy, so
  // the SW cache name changes every deploy and the stale cache is purged.
  function buildVersion() {
    try {
      var s = document.querySelector('script[src*="/assets/index-"]');
      if (s && s.src) {
        var m = s.src.match(/index-([A-Za-z0-9_-]+)\.js/);
        if (m) return m[1];
      }
    } catch (e) { /* fall through */ }
    return String(Date.now()); // last resort: still busts a stale constant cache
  }

  window.addEventListener('load', function () {
    var v = buildVersion();
    navigator.serviceWorker
      .register('/sw.js?v=' + encodeURIComponent(v), { scope: '/' })
      .then(function (registration) {
        console.log('[ExSIEM] Service Worker registered (v=' + v + '), scope:', registration.scope);
        // Proactively check for an updated worker on every load so a fixed SW
        // reaches already-open tabs without waiting for the browser's own cycle.
        try { registration.update(); } catch (e) { /* older browsers */ }
      })
      .catch(function (err) {
        console.warn('[ExSIEM] Service Worker registration failed:', err);
      });

    // When a new worker takes control, reload once so the fresh, correctly-hashed
    // assets are used immediately instead of the previous cached shell.
    var reloaded = false;
    navigator.serviceWorker.addEventListener('controllerchange', function () {
      if (reloaded) return;
      reloaded = true;
      window.location.reload();
    });
  });
})();
