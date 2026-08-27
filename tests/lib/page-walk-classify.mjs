/**
 * How the page-walk decides what an observed page visit MEANS.
 *
 * Extracted from tests/page-walk.mjs so it can be gated. The walker itself is a
 * browser-driving script that only runs with a built dist/ and a live database;
 * the judgement it makes about each route is pure, and pure logic that decides
 * pass/fail deserves a test that can fail.
 *
 * Three outcomes:
 *   - clean      → the page works
 *   - transient  → the observation is consistent with a runner/infrastructure
 *                  stall or the app's own BOUNDED self-heal, not a broken page.
 *                  Retried exactly once; a second occurrence is reported real.
 *   - broken     → a defect. Never retried away.
 */

/**
 * Was this document load the app's own bounded chunk self-heal?
 *
 * client/src/lib/lazyWithReload.ts reloads the document EXACTLY once, on
 * purpose, when a lazy page's chunk import fails or never settles — the
 * designed recovery from a stale/stalled chunk fetch. It records that it did so
 * in sessionStorage under CHUNK_RELOAD_FLAG as {n,t}.
 *
 * So `n` reloads with the flag set is the app working, not a reload loop. The
 * flag is the whole distinction: without it, two loads of one URL is an
 * unexplained reload and stays a defect.
 */
export const CHUNK_RELOAD_FLAG = "exsiem-chunk-reload";

export function selfHealReloads(rawFlag) {
  if (!rawFlag) return 0;
  try {
    const parsed = JSON.parse(rawFlag);
    // A bare integer is the pre-window legacy shape; it still evidences a
    // deliberate self-heal.
    if (typeof parsed === "number") return parsed > 0 ? parsed : 0;
    if (!parsed || typeof parsed !== "object") return 0;
    const n = parsed.n;
    return typeof n === "number" && n > 0 ? n : 0;
  } catch {
    return 0; // unparseable → no evidence of a deliberate reload
  }
}

/**
 * @param {object} o
 * @param {boolean} o.crashed      ErrorBoundary marker present
 * @param {number}  o.kids         #root child element count
 * @param {string}  o.text         visible body text
 * @param {string}  o.loads        per-route document-load counter (sessionStorage)
 * @param {string|null} o.chunkFlag  raw CHUNK_RELOAD_FLAG value
 * @param {string[]} o.errs        page errors + NAV:/WEDGED markers
 * @param {string[]} o.server5xx   5xx responses observed
 * @param {number}  o.attempt      1 = first visit, 2 = the single retry
 */
export function classifyVisit(o) {
  const crashed = !!o.crashed;
  const empty = o.kids === 0 || (o.text || "").length < 25;
  const loads = Number(o.loads);
  const looped = Number.isFinite(loads) && loads > 1;
  const errs = o.errs || [];
  const server5xx = o.server5xx || [];

  const healed = selfHealReloads(o.chunkFlag);
  // EXACTLY two loads, the app says it deliberately reloaded once, and the page
  // then rendered real content. That is lazyWithReload doing its job — the
  // recovery is the feature. Anything more than one extra load, or an extra load
  // the app does not account for, is a reload loop and stays broken.
  const selfHealed = looped && loads === 2 && healed >= 1 && !empty && !crashed;
  const reloadLoop = looped && !selfHealed;

  const bad = crashed || empty || reloadLoop || selfHealed ||
    errs.length > 0 || server5xx.length > 0;

  const why = [
    crashed && "ERROR SCREEN",
    empty && "EMPTY",
    selfHealed && `SELF-HEAL RELOAD (chunk import retried; ${loads} loads, flag n=${healed})`,
    reloadLoop && `RELOADED ${o.loads}×${o.chunkFlag ? "" : " (no chunk self-heal flag — unexplained)"}`,
    errs.length && `JS:${errs[0]}`,
    server5xx.length && `5xx:${server5xx[0]}`,
  ].filter(Boolean).join(" | ");

  // A failed navigation leaves the observation at its defaults, so the route
  // ALSO reads as EMPTY — that emptiness is bookkeeping fallout of the failure,
  // not an observed page state, and must not disqualify the retry. An emptiness
  // OBSERVED on a page that actually navigated still disqualifies.
  const navFailed = errs.some((e) => e.startsWith("NAV: ") || e.startsWith("WEDGED"));
  const stallOnly = bad && !crashed && !looped && server5xx.length === 0 &&
    navFailed && (!empty || (o.text || "").length === 0) &&
    errs.every((e) => e.startsWith("NAV: ") || e.startsWith("WEDGED"));

  // The self-heal is retried for a different reason than a stall: the app
  // recovered by design, so the question the retry answers is whether the page
  // is fine now. If it self-heals a SECOND time, that is a real, repeatable
  // chunk-loading fault and it is reported.
  const transient = bad && (stallOnly || selfHealed) && o.attempt === 1;

  return { bad, transient, why, selfHealed, reloadLoop, stallOnly, empty, crashed };
}
