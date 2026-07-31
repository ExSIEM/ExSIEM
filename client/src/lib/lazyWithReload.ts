import { lazy, type ComponentType, type LazyExoticComponent } from "react";

/**
 * Resilient dynamic-import for React.lazy pages.
 *
 * All page bundles are content-hashed (e.g. `suppression-rules-CxK9.js`). When a
 * new build ships, chunk hashes change and the old files are removed from the
 * server. A tab that was open across the deploy — or one served a STALE
 * `index.html` by the service worker — still asks for the OLD hash, so the
 * dynamic import 404s with a `ChunkLoadError` / "Failed to fetch dynamically
 * imported module". The lazy page then never mounts: it "doesn't load at all"
 * and the console shows a red error, while already-cached pages keep working —
 * i.e. "half the pages / new features are broken."
 *
 * The cure is to fetch the fresh `index.html` (which references the new hashes)
 * with a single automatic reload the first time an import fails, then let the app
 * recover. A sessionStorage guard ensures we reload AT MOST once per failure
 * streak, so a genuinely-missing chunk surfaces to the ErrorBoundary instead of
 * looping. A subsequent successful import clears the guard.
 */
export const CHUNK_RELOAD_FLAG = "exsiem-chunk-reload";

/**
 * How many self-heal reloads a single tab may perform, ever.
 *
 * This is a COUNT that only grows, never a boolean that a success can clear.
 * The previous design cleared the guard on any successful import:
 *
 *     const mod = await factory();
 *     io.clearFlag();            // ← ends the "streak"
 *
 * With many lazy pages that is unbounded by construction. Page A imports fine
 * and clears the flag; page B fails, sees no flag, sets it and reloads; after the
 * reload A succeeds and clears it again, B fails again, reload — forever. The
 * page never stays up long enough to be usable and shows a blank/flashing UI
 * with no error, because each reload discards the exception that explains it.
 *
 * A budget cannot be defeated that way: after this many reloads the import error
 * is allowed to propagate to the ErrorBoundary, which is a far better outcome
 * than an invisible loop.
 */
export const CHUNK_RELOAD_BUDGET = 2;

export interface ReloadIO {
  /** How many self-heal reloads this tab has already spent. */
  getCount: () => number;
  /** Record one more. Must survive the reload it is about to trigger. */
  increment: () => void;
  reload: () => void;
}

/**
 * How long to wait for a dynamic import before treating it as failed.
 *
 * React.lazy caches the promise the factory returns. A chunk import that REJECTS
 * is handled below (reload once, then surface to the ErrorBoundary). But an import
 * that never SETTLES — the browser stalls the request, a service worker holds it
 * open, a flaky connection hangs the socket — leaves React.lazy suspended
 * FOREVER: the page shows an endless spinner and only a manual full refresh
 * recovers it (reported as "pages spinning, nothing happening; a refresh fixes
 * it"). Racing the import against this timeout converts that hang into a
 * rejection, which flows into the SAME bounded self-heal reload — so the tab
 * recovers on its own instead of waiting for the user to refresh.
 */
export const CHUNK_IMPORT_TIMEOUT_MS = 20_000;

class ChunkImportTimeoutError extends Error {
  constructor() { super("Dynamic import timed out"); this.name = "ChunkImportTimeoutError"; }
}

function withImportTimeout<T>(p: Promise<T>, timeoutMs: number): Promise<T> {
  if (!(timeoutMs > 0)) return p;
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new ChunkImportTimeoutError()), timeoutMs);
    p.then(
      (v) => { clearTimeout(timer); resolve(v); },
      (e) => { clearTimeout(timer); reject(e); },
    );
  });
}

// Testable core: retry-then-reload-once around a module factory. A hung import
// (never settles) is bounded by `timeoutMs` and then treated like a failure.
export async function importWithReload<T>(
  factory: () => Promise<T>,
  io: ReloadIO,
  timeoutMs: number = CHUNK_IMPORT_TIMEOUT_MS,
): Promise<T> {
  try {
    // NOTE: a success deliberately does NOT reset the budget. Resetting here is
    // what made the old guard unbounded — see CHUNK_RELOAD_BUDGET.
    return await withImportTimeout(factory(), timeoutMs);
  } catch (err) {
    if (io.getCount() < CHUNK_RELOAD_BUDGET) {
      io.increment();
      io.reload();
      // Hang until the reload navigates away so nothing renders the error first.
      return await new Promise<T>(() => {});
    }
    // Budget spent and still failing → a real, persistent error. Let it reach the
    // ErrorBoundary: a visible error beats an invisible reload loop.
    throw err;
  }
}

const browserIO: ReloadIO = {
  // sessionStorage, not a module variable: the counter has to survive the reload
  // it triggers, or it bounds nothing.
  getCount: () => {
    try { return parseInt(sessionStorage.getItem(CHUNK_RELOAD_FLAG) || "0", 10) || 0; }
    catch { return CHUNK_RELOAD_BUDGET; } // unreadable → assume spent, never loop
  },
  increment: () => {
    try {
      const n = parseInt(sessionStorage.getItem(CHUNK_RELOAD_FLAG) || "0", 10) || 0;
      sessionStorage.setItem(CHUNK_RELOAD_FLAG, String(n + 1));
    } catch { /* private mode — getCount already fails closed */ }
  },
  reload: () => { try { window.location.reload(); } catch { /* ignore */ } },
};

/** Drop-in replacement for React.lazy that self-heals stale-chunk import failures. */
export function lazyWithReload<T extends ComponentType<any>>(
  factory: () => Promise<{ default: T }>,
): LazyExoticComponent<T> {
  return lazy(() => importWithReload(factory, browserIO));
}
