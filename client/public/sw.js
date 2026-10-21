/**
 * ExSIEM Service Worker
 * - Cache-first for static assets, network-first for API calls
 * - Push notification support with View/Dismiss actions
 * - Background sync for queued failed API requests
 */

// Cache name is derived from the build version passed at registration time
// (`/sw.js?v=<appVersion>`). A constant name (the old "exsiem-v1") meant the
// `activate` purge below NEVER fired across deploys, so old content-hashed chunks
// and a stale index.html were served indefinitely — the running tab then asked
// for chunk hashes the new server no longer has, producing ChunkLoadErrors and
// "new feature pages don't load." Versioning the cache makes each deploy install
// a fresh SW that purges the previous cache.
const SW_VERSION = new URL(self.location.href).searchParams.get("v") || "1";
const CACHE_NAME = "exsiem-" + SW_VERSION;
// Only precache the app entry. Do NOT precache route HTML (/dashboard, …): those
// documents embed the current chunk hashes, so a stale copy would reference dead
// chunks. Navigations are network-first (see below) and only fall back to cache
// when genuinely offline.
const SHELL_URLS = ["/"];
// Content-hashed immutable assets (a given filename always maps to the same
// bytes) are safe to cache-first. NOTE: navigation documents (index.html / route
// HTML) are deliberately handled network-first, never cache-first.
const STATIC_EXTENSIONS = [".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff2", ".woff", ".ttf"];

// …but ONLY when the filename really is content-hashed, which is exactly what
// the bundler emits under /assets/. Root-level scripts like /register-sw.js and
// /sw.js keep a CONSTANT url across every build, so cache-first pins the first
// copy a browser ever saw and no later deploy can replace it.
//
// That is not a theoretical staleness problem, it is unrecoverable: the pinned
// file is the SERVICE-WORKER BOOTSTRAP. A bug in register-sw.js — such as the
// reload loop that made the whole UI a blank page — cannot be fixed by shipping
// a corrected register-sw.js, because the old worker keeps serving the old copy
// from cache to every future load, forever. The only escape was for the user to
// manually clear site data.
//
// So cache-first is scoped to the hashed asset directory, and everything else
// (including the bootstrap) is network-first: it can always be repaired by a
// deploy, and still falls back to cache when genuinely offline.
const HASHED_ASSET_PREFIX = "/assets/";
function isImmutableAsset(url) {
  return url.pathname.startsWith(HASHED_ASSET_PREFIX)
    && STATIC_EXTENSIONS.some((ext) => url.pathname.endsWith(ext));
}

// ── Install: pre-cache shell pages ──────────────────────────────────────────

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => {
      return cache.addAll(SHELL_URLS).catch((err) => {
        console.warn("[SW] Shell pre-cache failed (non-fatal):", err.message);
      });
    }).then(() => self.skipWaiting())
  );
});

// ── Activate: claim clients immediately ─────────────────────────────────────

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((k) => k !== CACHE_NAME)
          .map((k) => caches.delete(k))
      )
    ).then(() => self.clients.claim())
  );
});

// ── Fetch: routing strategy ──────────────────────────────────────────────────

self.addEventListener("fetch", (event) => {
  const { request } = event;
  const url = new URL(request.url);

  // Skip non-GET and cross-origin
  if (request.method !== "GET" || url.origin !== self.location.origin) return;

  // Live streams (SSE) must NEVER be answered through respondWith. The browser
  // may terminate an idle service worker at any time — and when it does, a
  // stream being relayed through the worker dies SILENTLY: the page's
  // EventSource fires no error, never auto-reconnects, and the live pane sits
  // frozen under a green LIVE badge until a hard refresh (which bypasses the
  // SW — exactly why Ctrl+Shift+R "fixed" it). Returning without respondWith
  // hands the request to the network stack, which owns the connection for the
  // tab's lifetime. EventSource always sends `Accept: text/event-stream`, so
  // the header test covers every current and future SSE endpoint; the explicit
  // paths are belt-and-suspenders should anything strip the header.
  if (
    (request.headers.get("accept") || "").includes("text/event-stream") ||
    url.pathname === "/api/logs/live" ||
    url.pathname.startsWith("/api/stream/") ||
    url.pathname === "/api/system/update/stream"
  ) {
    return;
  }

  // API calls → network-first with background sync fallback
  if (url.pathname.startsWith("/api/")) {
    event.respondWith(networkFirstWithSync(request));
    return;
  }

  // Content-hashed assets under /assets/ → cache-first (safe: the name changes
  // whenever the bytes do). Everything else — including the non-hashed
  // /register-sw.js bootstrap — must stay repairable by a deploy.
  if (isImmutableAsset(url)) {
    event.respondWith(cacheFirst(request));
    return;
  }
  const isOtherStatic = STATIC_EXTENSIONS.some((ext) => url.pathname.endsWith(ext));
  if (isOtherStatic) {
    event.respondWith(networkFirstWithShellFallback(request));
    return;
  }

  // HTML navigation → network-first, fallback to shell cache
  event.respondWith(networkFirstWithShellFallback(request));
});

async function cacheFirst(request) {
  const cached = await caches.match(request);
  if (cached) return cached;
  try {
    const response = await fetch(request);
    if (response.ok) {
      const cache = await caches.open(CACHE_NAME);
      cache.put(request, response.clone());
    }
    return response;
  } catch (err) {
    return new Response("Offline", { status: 503, statusText: "Service Unavailable" });
  }
}

async function networkFirstWithSync(request) {
  try {
    const response = await fetch(request);
    return response;
  } catch (err) {
    // Queue for background sync
    await queueFailedRequest(request);
    return new Response(JSON.stringify({ error: "offline", queued: true }), {
      status: 503,
      headers: { "Content-Type": "application/json" },
    });
  }
}

async function networkFirstWithShellFallback(request) {
  try {
    const response = await fetch(request);
    if (response.ok) {
      const cache = await caches.open(CACHE_NAME);
      cache.put(request, response.clone());
    }
    return response;
  } catch (err) {
    const cached = await caches.match(request);
    if (cached) return cached;
    // Return cached shell root
    const shell = await caches.match("/");
    if (shell) return shell;
    return new Response("ExSIEM is offline", { status: 503 });
  }
}

// ── Background Sync ──────────────────────────────────────────────────────────

const SYNC_QUEUE_KEY = "exsiem-sync-queue";

async function queueFailedRequest(request) {
  try {
    const body = request.method !== "GET" ? await request.text() : null;
    const entry = {
      url: request.url,
      method: request.method,
      headers: Object.fromEntries(request.headers.entries()),
      body,
      timestamp: Date.now(),
    };
    const cache = await caches.open(CACHE_NAME);
    const existing = await cache.match(SYNC_QUEUE_KEY);
    const queue = existing ? await existing.json() : [];
    queue.push(entry);
    await cache.put(SYNC_QUEUE_KEY, new Response(JSON.stringify(queue)));
    // Register background sync if supported
    if (self.registration.sync) {
      await self.registration.sync.register("exsiem-api-retry");
    }
  } catch (err) {
    console.warn("[SW] Failed to queue request:", err);
  }
}

self.addEventListener("sync", (event) => {
  if (event.tag === "exsiem-api-retry") {
    event.waitUntil(replayQueuedRequests());
  }
});

async function replayQueuedRequests() {
  try {
    const cache = await caches.open(CACHE_NAME);
    const queueRes = await cache.match(SYNC_QUEUE_KEY);
    if (!queueRes) return;
    const queue = await queueRes.json();
    const remaining = [];
    for (const entry of queue) {
      try {
        await fetch(entry.url, {
          method: entry.method,
          headers: entry.headers,
          body: entry.body || undefined,
        });
      } catch {
        // Keep in queue if still offline
        remaining.push(entry);
      }
    }
    if (remaining.length > 0) {
      await cache.put(SYNC_QUEUE_KEY, new Response(JSON.stringify(remaining)));
    } else {
      await cache.delete(SYNC_QUEUE_KEY);
    }
  } catch (err) {
    console.warn("[SW] Sync replay error:", err);
  }
}

// ── Push Notifications ───────────────────────────────────────────────────────

self.addEventListener("push", (event) => {
  let data = { title: "ExSIEM Alert", body: "New security event detected", severity: "medium", alertId: null };
  if (event.data) {
    try {
      data = { ...data, ...event.data.json() };
    } catch {
      data.body = event.data.text();
    }
  }

  const badgeColor = data.severity === "critical" ? "#dc2626"
    : data.severity === "high" ? "#ea580c"
    : data.severity === "medium" ? "#ca8a04"
    : "#16a34a";

  const options = {
    body: data.body,
    icon: "/icon-192.png",
    badge: "/icon-192.png",
    tag: `exsiem-${data.alertId || Date.now()}`,
    renotify: true,
    requireInteraction: data.severity === "critical",
    silent: false,
    // The sender says where the tap goes (an offense opens /offenses/<id>); it
    // used to be ignored for "/siem-alerts?id=<id>" — the alerts page with an
    // OFFENSE id it does not read, so a critical offense opened an unrelated list.
    data: { url: pushTargetUrl(data), alertId: data.alertId },
    actions: [
      { action: "view", title: "View" },
      { action: "dismiss", title: "Dismiss" },
    ],
  };

  event.waitUntil(self.registration.showNotification(data.title, options));
});

// Same-origin paths only: a payload is server-built, but a value that is not a
// local path ("//evil.example", "https://…") is never handed to openWindow.
function safeLocalPath(v) {
  return typeof v === "string" && v.startsWith("/") && !v.startsWith("//") ? v : null;
}
function pushTargetUrl(data) {
  return safeLocalPath(data && data.data && data.data.url) || safeLocalPath(data && data.url) || "/siem-alerts";
}

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  if (event.action === "dismiss") return;

  const targetUrl = safeLocalPath(event.notification.data && event.notification.data.url) || "/siem-alerts";
  // focus() and navigate() both reject on a client the worker does not
  // control, and navigate() is absent on some engines; either way the tap
  // used to do nothing. Fall back to openWindow, which is what iOS uses to
  // bring the installed app forward.
  event.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const existing = all.find((c) => c.url.startsWith(self.location.origin));
    if (existing) {
      try {
        const focused = await existing.focus();
        const client = focused || existing;
        if (typeof client.navigate === "function") { await client.navigate(targetUrl); return; }
      } catch (_) { /* fall through to openWindow */ }
    }
    await self.clients.openWindow(targetUrl);
  })());
});

// ── Subscription rotation ───────────────────────────────────────────────────
// A push service can replace a subscription behind the page's back (iOS and
// Chrome both do, on key rotation or after a long sleep). The old endpoint then
// answers 410, the server drops its row, and the installed app would go on
// showing "enabled". Re-subscribe under the same application server key and
// tell the server; a same-origin fetch carries the session cookie, so a
// single-workspace user needs nothing else, and a workspace-switching
// superadmin is caught by the dashboard's registration check on next open.
self.addEventListener("pushsubscriptionchange", (event) => {
  const old = event.oldSubscription;
  const key = old && old.options && old.options.applicationServerKey;
  if (!key) return;
  event.waitUntil(
    self.registration.pushManager
      .subscribe({ userVisibleOnly: true, applicationServerKey: key })
      .then((sub) => fetch("/api/push/subscribe", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
        body: JSON.stringify(sub.toJSON()),
      }))
      .catch((err) => console.warn("[SW] push re-subscribe failed:", err && err.message))
  );
});
