/**
 * A record's observables, judged: which of them are known bad.
 *
 * The Observables panel on a case or offense lists every address, hash and
 * domain the record names and pivots each into Log Search. It said nothing
 * about whether any of them was KNOWN BAD, although the platform ingests
 * threat-intel feeds for exactly that question and POST /api/ioc/enrich/batch
 * answers it per indicator. The question sat one page away.
 *
 * Plain functions, so the gate can DRIVE the exact request the panel issues
 * against the real route rather than pin its spelling.
 */
import type { Observable } from "./observables";

export const INTEL_BATCH_URL = "/api/ioc/enrich/batch";
/** The route judges at most this many per call. */
export const INTEL_MAX = 50;

/** The kinds the enrichment service can judge. A mailbox or a CVE is not an indicator it understands. */
const JUDGEABLE: ReadonlySet<Observable["kind"]> = new Set(["ip", "domain", "hash"]);

export interface IntelVerdict {
  indicator: string;
  malicious: boolean;
  confidence: number;
  sources: string[];
  tags: string[];
  /** The route answers this while it is still asking. */
  pending?: boolean;
}
export type IntelVerdictMap = Record<string, IntelVerdict | null>;

/** The body the panel posts: judgeable values, each once, capped at the route's limit. */
export function intelBatchBody(observables: ReadonlyArray<Observable>): { indicators: string[] } {
  const seen = new Set<string>();
  const indicators: string[] = [];
  for (const o of observables) {
    if (!JUDGEABLE.has(o.kind)) continue;
    const v = o.value.trim();
    if (!v || seen.has(v)) continue;
    seen.add(v);
    indicators.push(v);
    if (indicators.length >= INTEL_MAX) break;
  }
  return { indicators };
}

/** What a chip shows for a verdict — nothing for a clean one, so a page of chips stays a page of chips. */
export function verdictBadge(v: IntelVerdict | null | undefined): { text: string; tone: "bad" | "pending" } | null {
  if (!v) return null;
  if (v.malicious) {
    const n = Array.isArray(v.sources) ? v.sources.length : 0;
    return { text: `known bad · ${n} source${n === 1 ? "" : "s"}`, tone: "bad" };
  }
  if (v.pending) return { text: "checking…", tone: "pending" };
  return null;
}

/** True while any verdict in the map is still pending, so the panel asks again. */
export function hasPending(map: IntelVerdictMap | undefined): boolean {
  if (!map) return false;
  return Object.values(map).some((v) => !!v && v.pending === true);
}
