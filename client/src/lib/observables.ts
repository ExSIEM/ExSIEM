/**
 * Pull the searchable observables out of a case's own words.
 *
 * WHY. Until this existed, the ⌘K palette was the ONLY thing in ExSIEM that
 * could put a value into Log Search. Not the case page, not the offense page,
 * not an alert. An analyst reading "SSH brute force from 192.0.2.45" had to
 * select the address, copy it, open the palette or navigate to Log Search,
 * paste, and press enter — five interactions to answer the first question
 * anybody asks about a case, and the question they ask about every case.
 *
 * So the case reads its own text and offers the search. One click.
 *
 * WHAT IT WILL NOT DO. A chip that turns out to be a version number or a
 * filename is worse than no chip: it sends the analyst to an empty result set
 * and teaches them the row is noise. Two guards, both pinned by
 * tests/case-observable-pivot.test.ts:
 *
 *   · IPv4 octets are RANGE-CHECKED. `classifyObservable` in searchIndex.ts
 *     accepts `\d{1,3}` per octet, which is fine for a whole string somebody
 *     typed on purpose but would lift "999.1.1.1" and every `2.1341.0`-shaped
 *     version out of prose.
 *   · A "domain" whose last label is a FILE EXTENSION is a filename.
 *     `evil.exe`, `invoice.pdf` and `dump.zip` all satisfy the domain shape,
 *     and security writing is full of them.
 *
 * The kinds themselves come from searchIndex.ts rather than being re-declared,
 * so "what counts as an observable" has one home and the palette and the case
 * page cannot drift apart about it.
 *
 * #StumpIndustriesLLC;)
 */
import { type ObservableKind, OBSERVABLE_LABEL } from "./searchIndex";

export interface Observable {
  /** The matched text, exactly as it will be searched for. */
  value: string;
  kind: Exclude<ObservableKind, "text">;
  /** Human label for the kind, from the palette's own table. */
  label: string;
}

/** One octet, 0-255. */
const OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";

const PATTERNS: ReadonlyArray<{ kind: Observable["kind"]; re: RegExp }> = [
  // Email BEFORE domain: an address contains one, and the address is the more
  // specific fact. The domain inside a matched address is dropped below.
  { kind: "email", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b/g },
  { kind: "cve", re: /\bCVE-\d{4}-\d{4,7}\b/gi },
  // 32 (MD5), 40 (SHA-1), 64 (SHA-256). Bounded on both sides so a 64-char hash
  // does not also surface as two shorter ones.
  { kind: "hash", re: /\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b/g },
  { kind: "ip", re: new RegExp(`\\b${OCTET}(?:\\.${OCTET}){3}\\b`, "g") },
  { kind: "domain", re: /\b(?![0-9]+\b)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b/g },
];

/**
 * Last labels that mean "this is a file", not "this is a host". Security prose
 * is full of them, and each one would otherwise become a chip that searches for
 * nothing.
 */
const FILE_EXTENSIONS = new Set([
  "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jar", "scr", "com", "msi", "lnk",
  "zip", "rar", "7z", "gz", "tar", "iso", "img", "cab",
  "pdf", "doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf", "csv",
  "txt", "log", "json", "xml", "yaml", "yml", "conf", "cfg", "ini", "sh", "py", "php",
  "png", "jpg", "jpeg", "gif", "svg", "bmp", "eml", "msg", "dat", "tmp", "bak", "db",
]);

/** How many chips a panel will show before it stops being a panel. */
export const MAX_OBSERVABLES = 24;

const lastLabel = (v: string) => v.slice(v.lastIndexOf(".") + 1).toLowerCase();

/**
 * Every distinct observable in `text`, in the order the kinds are listed above
 * and then by first appearance. Case-insensitive de-duplication, because
 * `CVE-2024-1` and `cve-2024-1` are one fact.
 */
export function extractObservables(text: string | null | undefined): Observable[] {
  if (!text) return [];
  const out: Observable[] = [];
  const seen = new Set<string>();
  // Spans already claimed by a more specific kind, so the domain inside
  // `user@corp.example` is not also offered on its own.
  const claimed: Array<[number, number]> = [];

  for (const { kind, re } of PATTERNS) {
    re.lastIndex = 0;
    for (let m = re.exec(text); m !== null; m = re.exec(text)) {
      const value = m[0];
      const start = m.index, end = start + value.length;
      if (claimed.some(([s, e]) => start >= s && end <= e)) continue;
      if (kind === "domain") {
        const tail = lastLabel(value);
        // A numeric tail is a version or a malformed address, not a host.
        if (FILE_EXTENSIONS.has(tail) || tail.length < 2 || /^\d+$/.test(tail)) continue;
      }
      claimed.push([start, end]);
      const key = `${kind}:${value.toLowerCase()}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ value, kind, label: OBSERVABLE_LABEL[kind] });
      if (out.length >= MAX_OBSERVABLES) return out;
    }
  }
  return out;
}

/**
 * The same, over several fields of a record — a case's title, description, its
 * offense's title and description, its evidence. Later sources cannot displace
 * an earlier one, so the case's own words lead.
 */
export function extractObservablesFrom(...parts: Array<string | null | undefined>): Observable[] {
  return extractObservables(parts.filter(Boolean).join("\n"));
}

/**
 * Where a chip goes. Matches the contract /log-search reads (`?q=`, and
 * `?case=` when the search starts from a case — Log Search then names the
 * case and can attach a result to it as evidence in one click, so the loop
 * case → logs → evidence → case closes without a clipboard).
 */
export function logSearchHref(value: string, caseId?: string | null, span?: EvidenceSpan | null): string {
  let q = `/log-search?q=${encodeURIComponent(value)}`;
  if (caseId) q += `&case=${encodeURIComponent(caseId)}`;
  // Without a window Log Search runs its default, the last 24 hours. An
  // offense opened three weeks ago — or opened today from logs that arrived
  // late — then led to "no results" for the very address it is about.
  if (span) q += `&range=custom&from=${encodeURIComponent(span.from)}&to=${encodeURIComponent(span.to)}`;
  return q;
}

/** A span of time to search, as two ISO instants. */
export interface EvidenceSpan { from: string; to: string }

/**
 * The window that holds an incident's evidence: from an hour before it was
 * first seen to an hour after it last changed. The margin covers what leads up
 * to the first matching event and whatever lands just after the last one.
 * Null when there is no usable start, so the caller links without a window
 * rather than with a wrong one.
 */
export function evidenceSpan(
  firstSeen: string | Date | null | undefined,
  lastUpdated?: string | Date | null,
  marginMs = 60 * 60 * 1000,
): EvidenceSpan | null {
  const start = firstSeen ? new Date(firstSeen).getTime() : NaN;
  if (!Number.isFinite(start)) return null;
  const last = lastUpdated ? new Date(lastUpdated).getTime() : NaN;
  const end = Number.isFinite(last) && last >= start ? last : start;
  return { from: new Date(start - marginMs).toISOString(), to: new Date(end + marginMs).toISOString() };
}

/** The same value, handed to ExQL to refine rather than run. */
export function exqlHref(value: string): string {
  return `/exql?q=${encodeURIComponent(value)}`;
}
