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

    // NO AUTOMATIC RELOAD ON `controllerchange`. This deliberately does nothing.
    //
    // It used to reload so a new build's assets were picked up without a manual
    // refresh. That optimisation is worth very little and its failure mode is
    // catastrophic: `controllerchange` also fires the first time a worker claims
    // an uncontrolled page (sw.js calls clients.claim() on activate), which is
    // not a version change at all. Every fresh document starts uncontrolled, gets
    // claimed, reloads, and starts uncontrolled again — measured at ~1.4 document
    // loads per second, unbounded, against the real production build. React
    // mounted and rendered every time and the page reloaded before anything was
    // visible: a permanently blank white page on a completely healthy backend,
    // with ZERO errors in the console to explain it.
    //
    // Guarding it is harder than it looks, which is the other reason it is gone.
    // The original guard was a page-scoped `var reloaded` — erased by the very
    // reload it was meant to bound. A sessionStorage budget survives that, but
    // then has to be cleared on a timer rather than on load (clearing on load
    // resets it on the reload it is bounding). Every version of this is a
    // self-referential guard around an unimportant optimisation.
    //
    // What it was really protecting against — a tab holding stale chunk hashes
    // across a deploy — is already handled properly, at the point of failure,
    // by lazyWithReload(): a failed dynamic import reloads exactly once, guarded
    // by a sessionStorage flag that a later successful import clears. That path
    // is bounded by construction and only fires when something actually broke.
    //
    // Cost of removing this: after a deploy, an already-open tab may need one
    // manual refresh. That is an acceptable trade for a UI that cannot brick
    // itself.
  });
})();
