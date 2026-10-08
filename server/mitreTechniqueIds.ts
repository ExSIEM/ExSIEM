/**
 * MITRE technique ids as rules carry them: shape, parent, and what the
 * shipped library knows.
 *
 * WHAT WAS WRONG. mitre_technique_ids is free text on both the API (the rule
 * schema accepts any string) and the page (a comma-separated box). The
 * coverage views looked an id up EXACTLY in their grid: a rule mapped to
 * T1027.002 counted under nothing when the grid listed only T1027
 * (mitreCoverageRoutes.ts computeCoverage), and detectionCoverage.ts skipped an
 * id outside its grid and counted the rule as neither covered nor unmapped. A
 * typo (`T10270`, `t1059.1`) stored with a 201 and was invisible everywhere.
 *
 * WHAT THIS GIVES. One canonical spelling, the parent of a sub-technique, a
 * syntactic check for the save path (a 400), and a library check for the
 * save path's WARNING: an id that neither the coverage grid nor the detection
 * library knows — not even by its parent — is accepted but reported, because
 * the shipped library is a curated subset of ATT&CK and a real id outside it
 * is not an error.
 */
import { MITRE_FRAMEWORK } from "./mitreCoverageRoutes";
import { ALL_TECHNIQUES } from "./mitreAttackLibrary";

/** T#### or T####.### — the only shapes an ATT&CK technique id takes. */
export const TECHNIQUE_ID_RE = /^T\d{4}(?:\.\d{3})?$/;

/** Trimmed, upper-cased, with any trailing text after the id removed ("T1059.001 PowerShell" → "T1059.001"). */
export function canonicalTechniqueId(raw: unknown): string {
  return String(raw ?? "").trim().toUpperCase().replace(/^(T\d{4}(?:\.\d{3})?).*$/, "$1");
}

/** "T1059.001" → "T1059"; a base technique is its own parent. */
export function parentTechniqueId(id: string): string {
  const dot = id.indexOf(".");
  return dot > 0 ? id.slice(0, dot) : id;
}

let _known: Set<string> | null = null;
/** Every id the coverage grid or the detection library carries, canonical. */
export function knownTechniqueIds(): Set<string> {
  if (_known) return _known;
  const s = new Set<string>();
  for (const tactic of MITRE_FRAMEWORK) for (const t of tactic.techniques) s.add(canonicalTechniqueId(t.id));
  for (const t of ALL_TECHNIQUES) s.add(canonicalTechniqueId(t.id));
  _known = s;
  return s;
}

/**
 * The grid cell an id counts under: the id itself when the grid has it, else
 * its parent when the grid has that, else null (report it, never drop it).
 */
export function rollUpToGrid(id: string, gridHas: (candidate: string) => boolean): string | null {
  const canonical = canonicalTechniqueId(id);
  if (gridHas(canonical)) return canonical;
  const parent = parentTechniqueId(canonical);
  return parent !== canonical && gridHas(parent) ? parent : null;
}

export interface TechniqueIdReport {
  /** Canonical ids, in input order, deduplicated. */
  canonical: string[];
  /** Inputs that are not T#### / T####.###; the save path refuses these. */
  invalid: string[];
  /** Well-formed ids that neither the library nor a known parent covers; the save path warns. */
  unknown: string[];
}

export function reportTechniqueIds(ids: unknown): TechniqueIdReport {
  const list = Array.isArray(ids) ? ids : [];
  const known = knownTechniqueIds();
  const canonical: string[] = [];
  const invalid: string[] = [];
  const unknown: string[] = [];
  for (const raw of list) {
    const text = String(raw ?? "").trim();
    if (!text) continue;
    // Judged AS TYPED (case-folded only): canonicalTechniqueId's trailing-text
    // strip is for reading stored data leniently, and it would "repair"
    // t1059.1 to T1059 — a typo must be refused, not silently rewritten.
    const c = text.toUpperCase();
    if (!TECHNIQUE_ID_RE.test(c)) { invalid.push(text); continue; }
    if (!canonical.includes(c)) canonical.push(c);
    if (!known.has(c) && !known.has(parentTechniqueId(c)) && !unknown.includes(c)) unknown.push(c);
  }
  return { canonical, invalid, unknown };
}

/** The warning text a save response carries for ids the library does not know. */
export function unknownTechniqueWarning(unknown: string[]): string | null {
  if (!unknown.length) return null;
  return `${unknown.join(", ")} ${unknown.length === 1 ? "is" : "are"} not in the shipped MITRE library (neither the id nor its parent technique), so coverage views cannot place ${unknown.length === 1 ? "it" : "them"}. The rule is saved; check the id against attack.mitre.org.`;
}
