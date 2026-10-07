/**
 * Pure text helpers the ExQL parser and validator share. Lifted out of
 * server/exqlEngine.ts unchanged (module-size ratchet): nothing here reads a
 * table, a tenant or the clock.
 *
 * #StumpIndustriesLLC;)
 */

/**
 * A QUOTED where literal arrives with the escapes its author (or the field
 * table's pivot, client/src/lib/logFields.ts) wrote: \" for a quote inside
 * the value, \\ for a backslash. The parser kept them, so
 * `where name = "say \"hi\""` compared against the literal text say \"hi\" and
 * matched nothing. An unquoted literal has no escapes to undo.
 */
export function unquoteLiteral(value: string, quote: string | undefined): string {
  return quote ? value.replace(/\\(["'\\])/g, "$1") : value;
}

// Damerau optimal-string-alignment distance — counts a transposition (e.g.
// "tabel"↔"table") as 1, so suggestions match the likely typo.
export function levenshtein(a: string, b: string): number {
  const m = a.length, n = b.length;
  if (!m) return n; if (!n) return m;
  const d: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) d[i][0] = i;
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1); // transposition
      }
    }
  }
  return d[m][n];
}

/** Closest candidate within an edit distance of 2 (for "did you mean"). */
export function closest(word: string, candidates: Iterable<string>): string | null {
  let best: string | null = null, bestD = 3;
  for (const c of candidates) {
    const d = levenshtein(word.toLowerCase(), c.toLowerCase());
    if (d < bestD) { bestD = d; best = c; }
  }
  return best;
}

/** Split a query on `|` outside quoted literals, trimming and dropping empty segments. */
export function splitPipesSafe(query: string): string[] {
  const segments: string[] = [];
  let seg = "", inQ: string | null = null;
  for (let i = 0; i < query.length; i++) {
    const c = query[i];
    if (!inQ && (c === '"' || c === "'")) { inQ = c; seg += c; }
    else if (inQ && c === inQ && query[i - 1] !== "\\") { inQ = null; seg += c; }
    else if (!inQ && c === "|") { const t = seg.trim(); if (t) segments.push(t); seg = ""; }
    else seg += c;
  }
  const tail = seg.trim(); if (tail) segments.push(tail);
  return segments;
}
