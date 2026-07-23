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

  // API calls → network-first with background sync fallback
  if (url.pathname.startsWith("/api/")) {
    event.respondWith(networkFirstWithSync(request));
    return;
  }

  // Static assets → cache-first
  const isStatic = STATIC_EXTENSIONS.some((ext) => url.pathname.endsWith(ext));
  if (isStatic) {
    event.respondWith(cacheFirst(request));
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
    data: { url: data.alertId ? `/siem-alerts?id=${data.alertId}` : "/siem-alerts", alertId: data.alertId },
    actions: [
      { action: "view", title: "View" },
      { action: "dismiss", title: "Dismiss" },
    ],
  };

  event.waitUntil(self.registration.showNotification(data.title, options));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  if (event.action === "dismiss") return;

  const targetUrl = event.notification.data?.url || "/siem-alerts";
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      const existing = clients.find((c) => c.url.includes(self.location.origin));
      if (existing) {
        existing.focus();
        existing.navigate(targetUrl);
      } else {
        self.clients.openWindow(targetUrl);
      }
    })
  );
});
