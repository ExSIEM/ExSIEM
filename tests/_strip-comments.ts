/**
 * Remove comments from TypeScript/JavaScript source before asserting against it.
 *
 * WHY THIS EXISTS. A source assertion that scans raw text cannot tell code from
 * a sentence describing code, and this repository has shipped both halves of
 * that mistake:
 *
 *   • tests/gamification-score-lost-update.test.ts asserted that the award path
 *     re-reads its row `.for("update")`. Deleting the real call left the gate
 *     GREEN, because the explanatory comment four lines above it says
 *     `.for("update")` too. The gate was pinning its own documentation.
 *   • tests/gamification-credits-real-work.test.ts (first draft) counted a
 *     commented-out `creditAnalystAction(...)` as a wired call site.
 *
 * Strings are respected, so a `//` inside a URL literal does not eat the rest
 * of the line and a `/* *\/` inside a regex-ish string is left alone.
 */
export function stripComments(src: string): string {
  let out = "";
  let i = 0;
  let quote: string | null = null;
  while (i < src.length) {
    const c = src[i], next = src[i + 1];
    if (quote) {
      out += c;
      if (c === "\\") { out += next ?? ""; i += 2; continue; }
      if (c === quote) quote = null;
      i++;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") { quote = c; out += c; i++; continue; }
    if (c === "/" && next === "/") { while (i < src.length && src[i] !== "\n") i++; continue; }
    if (c === "/" && next === "*") { i += 2; while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) i++; i += 2; continue; }
    out += c; i++;
  }
  return out;
}
