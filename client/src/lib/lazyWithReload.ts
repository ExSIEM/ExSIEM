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

export interface ReloadIO {
  getFlag: () => boolean;
  setFlag: () => void;
  clearFlag: () => void;
  reload: () => void;
}

// Testable core: retry-then-reload-once around a module factory.
export async function importWithReload<T>(
  factory: () => Promise<T>,
  io: ReloadIO,
): Promise<T> {
  try {
    const mod = await factory();
    io.clearFlag(); // a clean load ends any prior reload streak
    return mod;
  } catch (err) {
    if (!io.getFlag()) {
      io.setFlag();
      io.reload();
      // Hang until the reload navigates away so nothing renders the error first.
      return await new Promise<T>(() => {});
    }
    // Already reloaded once and still failing → a real, persistent error.
    throw err;
  }
}

const browserIO: ReloadIO = {
  getFlag: () => { try { return !!sessionStorage.getItem(CHUNK_RELOAD_FLAG); } catch { return false; } },
  setFlag: () => { try { sessionStorage.setItem(CHUNK_RELOAD_FLAG, String(Date.now())); } catch { /* private mode */ } },
  clearFlag: () => { try { sessionStorage.removeItem(CHUNK_RELOAD_FLAG); } catch { /* ignore */ } },
  reload: () => { try { window.location.reload(); } catch { /* ignore */ } },
};

/** Drop-in replacement for React.lazy that self-heals stale-chunk import failures. */
export function lazyWithReload<T extends ComponentType<any>>(
  factory: () => Promise<{ default: T }>,
): LazyExoticComponent<T> {
  return lazy(() => importWithReload(factory, browserIO));
}
