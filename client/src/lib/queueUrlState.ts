/**
 * The queues remember their view: tab, filters, search and page live in the
 * URL query string.
 *
 * WHY. The case and offense queues held their filters in React state only.
 * Open a case from a filtered page three, press Back, and the queue was at
 * its defaults, page one — the analyst re-applied the filters after every
 * case, all shift. With the view in the URL, Back returns to the exact view,
 * a refresh keeps it, and a filtered queue is a link you can send.
 *
 * Plain functions with a spec per queue, so the gate can drive the round
 * trip (encode → decode → the same state; defaults omitted; junk ignored)
 * rather than pin the pages' spelling.
 */

export type QueueFieldSpec =
  | { default: string; allowed?: readonly string[] }
  | { default: number };
export type QueueSpec = Record<string, QueueFieldSpec>;
export type QueueState<S extends QueueSpec> = {
  [K in keyof S]: S[K]["default"] extends number ? number : string;
};

/**
 * Read a query string into a state. A missing or empty key is the default;
 * a value outside a field's allowed list is the default; a page that is not
 * a non-negative integer is the default. Never throws on a malformed string.
 */
export function decodeQueueState<S extends QueueSpec>(search: string, spec: S): QueueState<S> {
  let params: URLSearchParams;
  try {
    params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  } catch {
    params = new URLSearchParams();
  }
  const out: Record<string, string | number> = {};
  for (const [key, field] of Object.entries(spec)) {
    const raw = params.get(key);
    if (typeof field.default === "number") {
      const n = raw === null || raw.trim() === "" ? NaN : Number(raw);
      out[key] = Number.isInteger(n) && n >= 0 ? n : field.default;
    } else {
      const v = (raw ?? "").trim();
      if (!v) out[key] = field.default;
      else if ("allowed" in field && field.allowed && !field.allowed.includes(v)) out[key] = field.default;
      else out[key] = v;
    }
  }
  return out as QueueState<S>;
}

/**
 * Write a state as a query string. Defaults are omitted, so the default view
 * is the bare path and a URL only carries what the analyst changed; keys are
 * sorted, so the same view is always the same string.
 */
export function encodeQueueState<S extends QueueSpec>(state: QueueState<S>, spec: S): string {
  const params = new URLSearchParams();
  for (const key of Object.keys(spec).sort()) {
    const field = spec[key];
    const v = (state as Record<string, unknown>)[key];
    if (typeof field.default === "number") {
      if (typeof v === "number" && Number.isInteger(v) && v >= 0 && v !== field.default) params.set(key, String(v));
    } else {
      const s = typeof v === "string" ? v.trim() : "";
      if (s && s !== field.default) params.set(key, s);
    }
  }
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}

/**
 * Put the query string on the current URL — REPLACING the history entry, so
 * typing in the search box does not fill Back with one entry per keystroke.
 * No-op when the URL already says so.
 */
export function syncQueueUrl(qs: string): void {
  if (typeof window === "undefined") return;
  if (window.location.search === qs) return;
  window.history.replaceState(window.history.state, "", window.location.pathname + qs + window.location.hash);
}

/** The case queue's view. `tab` is the queue tab; `q` the query-language search. */
export const CASE_QUEUE_SPEC = {
  tab: { default: "active", allowed: ["active", "mine", "unassigned", "at_risk", "breached", "all"] as const },
  status: { default: "all" },
  priority: { default: "all" },
  q: { default: "" },
  page: { default: 0 },
} as const satisfies QueueSpec;

/** The offense queue's view. `status` "all" means every ACTIVE status there. */
export const OFFENSE_QUEUE_SPEC = {
  q: { default: "" },
  status: { default: "all" },
  severity: { default: "all" },
  page: { default: 0 },
} as const satisfies QueueSpec;

/**
 * Log Search's last RUN: the ExQL that ran, its time range (custom ranges
 * carry their ISO bounds), the case the search came from, which of the two
 * input modes (the search bar / Ask AI) produced it, and the shared filters
 * and tenant scope that constrained it. Written when a search runs, not on a
 * keystroke, so Back and refresh return to the results on screen, and the
 * query in the URL is always one that ran.
 *
 * `mode` matters as much as `q`: without it, returning to the page after an
 * "Ask AI" search re-ran the same natural-language question but always
 * reopened on the search bar, so the box holding what was actually typed
 * was never the one on screen — indistinguishable, to the analyst, from the
 * question having vanished.
 *
 * `level`/`category`/`source`/`scope`/`tenants` round out the receipt
 * (CC-05/M-101-05, Hotfix Bug Assessment 2026-10-01): the URL used to carry
 * only the query and time range, so Back or a shared link restored those but
 * silently reset the Level/Category/Source dropdowns to "all" and a sweep's
 * tenant scope to "current" — a filtered, scoped view read back as its own,
 * broader unfiltered one. `scope`/`tenants` mirror the page's tenant-scope
 * control (`current`/`all`/`custom`, with `tenants` a comma-joined tenant-id
 * list meaningful only for `custom`) rather than the server's own
 * `scopeAll`/`tenantIds` request fields, so a URL always names a scope even
 * when nothing was swept.
 *
 * Phase 2 of the search UX simplification collapsed the old three-way
 * Filters/ExQL/Ask AI switch into two: the search bar (exact ExQL syntax,
 * quick filters built in — what used to be Filters and ExQL separately) and
 * Ask AI. A URL carrying one of the old "filters"/"exql" values decodes to
 * the "search" default — exactly the view it would have opened on anyway —
 * rather than being treated as the unknown-mode fallback it technically is.
 */
export const LOG_SEARCH_SPEC = {
  q: { default: "" },
  // Every range the page's Time Range control offers. `90d` was missing, so a
  // 90-day search decoded to the 24-hour default on Back, refresh or a shared
  // link — the URL said what ran and the page re-ran something else.
  range: { default: "24h", allowed: ["1h", "24h", "7d", "30d", "90d", "custom"] as const },
  from: { default: "" },
  to: { default: "" },
  case: { default: "" },
  mode: { default: "search", allowed: ["search", "ai"] as const },
  level: { default: "" },
  category: { default: "" },
  source: { default: "" },
  scope: { default: "current", allowed: ["current", "all", "custom"] as const },
  tenants: { default: "" },
} as const satisfies QueueSpec;
