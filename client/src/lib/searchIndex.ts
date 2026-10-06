/**
 * Ranking for the global search palette.
 *
 * Everything here runs client-side against the navigation CATALOG — there is no
 * round trip, so results appear as fast as the user types. Matching is scored
 * rather than boolean so that "log" puts "Log Search" above "Log Pipeline"
 * instead of listing them in declaration order.
 *
 * Multi-word queries are AND-ed: every token must match something on the entry,
 * which is what makes "agent rules" land on Agent Detection Rules rather than on
 * every page containing the word "agent".
 *
 * #StumpIndustriesLLC;)
 */
import { CATALOG, type CatalogEntry } from "@/lib/navigation";
import type { Role } from "@/hooks/useRole";

export interface SearchHit {
  entry: CatalogEntry;
  score: number;
}

/** Lowercase, strip punctuation that users type but nav labels don't contain. */
function norm(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9\s&/.-]/g, " ").replace(/\s+/g, " ").trim();
}

/**
 * Ordered-subsequence test — "ntwrk" matches "network", "logsrc" matches
 * "log sources". Only used as a low-scoring last resort so it can't outrank a
 * real substring match.
 */
function isSubsequence(needle: string, haystack: string): boolean {
  let i = 0;
  for (let j = 0; j < haystack.length && i < needle.length; j++) {
    if (haystack[j] === needle[i]) i++;
  }
  return i === needle.length;
}

/** Initials of a label: "Security Audit Logs" → "sal", so "sal" finds it. */
function initials(label: string): string {
  return norm(label).split(" ").map((w) => w[0] ?? "").join("");
}

/** Score one token against one entry. 0 means "no match at all". */
function scoreToken(token: string, entry: CatalogEntry): number {
  const label = norm(entry.label);
  const href = entry.href.toLowerCase();
  const section = norm(entry.section);
  const description = norm(entry.description ?? "");
  const keywords = (entry.keywords ?? []).map(norm);

  if (label === token) return 1000;
  if (label.startsWith(token)) return 700;

  // Word-boundary hit inside the label ("search" in "Log Search").
  if (label.split(" ").some((w) => w === token)) return 620;
  if (label.split(" ").some((w) => w.startsWith(token))) return 520;
  if (label.includes(token)) return 400;

  if (token.length >= 2 && initials(entry.label).startsWith(token)) return 380;

  let best = 0;
  for (const kw of keywords) {
    if (kw === token) best = Math.max(best, 340);
    else if (kw.startsWith(token)) best = Math.max(best, 260);
    else if (kw.split(" ").some((w) => w.startsWith(token))) best = Math.max(best, 220);
    else if (kw.includes(token)) best = Math.max(best, 150);
  }
  if (best) return best;

  if (href.replace(/[/-]/g, "").includes(token.replace(/[\s-]/g, ""))) return 200;
  if (description.split(" ").some((w) => w.startsWith(token))) return 120;
  if (description.includes(token)) return 80;
  if (section.startsWith(token)) return 70;
  // Loosest match of all, so it needs a long enough token to mean anything:
  // at three characters "cve" is a subsequence of "exeCutiVe dashboard", which
  // is noise, not a result.
  if (token.length >= 4 && isSubsequence(token, label.replace(/\s/g, ""))) return 40;

  return 0;
}

/**
 * Rank catalog entries against a query.
 *
 * @param query    raw user input
 * @param canUse   role predicate — entries the user can't actually open are
 *                 dropped, so search never routes anyone into "Access Restricted"
 * @param recents  hrefs the user picked recently, most recent first
 */
export function searchCatalog(
  query: string,
  canUse: (min: Role) => boolean,
  recents: string[] = [],
  limit = 12,
): SearchHit[] {
  const allowed = CATALOG.filter((e) => !e.effectiveRole || canUse(e.effectiveRole));
  const tokens = norm(query).split(" ").filter(Boolean);

  if (tokens.length === 0) {
    // Empty query: recents first (in order), then a stable list of common pages.
    const ordered: CatalogEntry[] = [];
    for (const href of recents) {
      const hit = allowed.find((e) => e.href === href);
      if (hit) ordered.push(hit);
    }
    for (const e of allowed) {
      if (ordered.length >= limit) break;
      if (!ordered.includes(e)) ordered.push(e);
    }
    return ordered.slice(0, limit).map((entry) => ({ entry, score: 0 }));
  }

  const hits: SearchHit[] = [];
  for (const entry of allowed) {
    let total = 0;
    let matchedAll = true;
    for (const token of tokens) {
      const s = scoreToken(token, entry);
      if (s === 0) { matchedAll = false; break; }
      total += s;
    }
    if (!matchedAll) continue;

    // A whole-phrase hit on the label beats the sum of its parts.
    const phrase = tokens.join(" ");
    if (norm(entry.label).includes(phrase)) total += 250;

    // Gentle recency nudge — enough to break ties, never enough to promote a
    // weak match over a strong one.
    const recentIdx = recents.indexOf(entry.href);
    if (recentIdx >= 0) total += 60 - recentIdx * 8;

    hits.push({ entry, score: total });
  }

  hits.sort((a, b) =>
    b.score - a.score || a.entry.label.localeCompare(b.entry.label));
  return hits.slice(0, limit);
}

/* ─── Recent destinations (localStorage) ─────────────────────── */

const RECENTS_KEY = "exsiem:search-recents";
const RECENTS_MAX = 6;

/** True for a page the catalogue knows — the only kind of href the Recent (pages) list can show. */
export function isCatalogHref(href: string): boolean {
  return CATALOG.some((e) => e.href === href);
}

export function loadRecents(): string[] {
  try {
    const raw = localStorage.getItem(RECENTS_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((h): h is string => typeof h === "string") : [];
  } catch {
    return [];
  }
}

/**
 * Remember a PAGE. A record href (`/cases/<id>`) is refused rather than
 * stored: the Recent group resolves hrefs against the catalogue, so a record
 * could never be shown there — it only pushed a page out of the six slots.
 * Records have their own list below.
 */
export function pushRecent(href: string): string[] {
  if (!isCatalogHref(href)) return loadRecents();
  const next = [href, ...loadRecents().filter((h) => h !== href)].slice(0, RECENTS_MAX);
  try { localStorage.setItem(RECENTS_KEY, JSON.stringify(next)); } catch {}
  return next;
}

/* ─── Recent records (cases and offenses opened from the palette) ─── */

const RECENT_RECORDS_KEY = "exsiem:search-recent-records";
const RECENT_RECORDS_MAX = 6;

export interface RecentRecord {
  kind: "case" | "offense";
  href: string;
  label: string;
}

export function loadRecentRecords(): RecentRecord[] {
  try {
    const raw = localStorage.getItem(RECENT_RECORDS_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed)
      ? parsed.filter((r): r is RecentRecord =>
          r && typeof r === "object" && (r.kind === "case" || r.kind === "offense")
          && typeof r.href === "string" && typeof r.label === "string")
      : [];
  } catch {
    return [];
  }
}

/** Remember a record, most recent first, deduplicated by href, six at most — in its own list. */
export function pushRecentRecord(record: RecentRecord): RecentRecord[] {
  const next = [record, ...loadRecentRecords().filter((r) => r.href !== record.href)].slice(0, RECENT_RECORDS_MAX);
  try { localStorage.setItem(RECENT_RECORDS_KEY, JSON.stringify(next)); } catch {}
  return next;
}

/* ─── Free-text data lookups ─────────────────────────────────── */

export type ObservableKind = "ip" | "hash" | "domain" | "email" | "cve" | "text";

/** Classify what the user typed so the data actions can be labelled usefully. */
export function classifyObservable(raw: string): ObservableKind {
  const q = raw.trim();
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(q)) return "ip";
  if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(q)) return "hash";
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(q)) return "email";
  if (/^cve-\d{4}-\d{4,}$/i.test(q)) return "cve";
  if (/^(?!-)[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(q) && !q.endsWith(".")) return "domain";
  return "text";
}

export const OBSERVABLE_LABEL: Record<ObservableKind, string> = {
  ip: "IP address",
  hash: "file hash",
  domain: "domain",
  email: "email address",
  cve: "CVE",
  text: "text",
};
