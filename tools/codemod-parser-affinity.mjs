#!/usr/bin/env node
/**
 * One-off codemod: wrap every top-level parser dispatch site in logParsers.ts
 * with _memoHit(fn, parsed) so the parser-affinity memo learns which parser
 * claimed each source's lines (see the "Per-source sticky parser cache" block
 * in server/logParsers.ts).
 *
 * The dispatch chain is 99.7% mechanically uniform — exactly two shapes:
 *
 *   two-line:  const parsed = parseXxx(trimmed);
 *              if (parsed) return parsed;
 *   one-line:  const parsed = parseXxx(trimmed); if (parsed) return parsed;
 *
 * Both become `if (parsed) return _memoHit(parseXxx, parsed);` — the parse
 * result is returned unchanged; only the winning function reference is
 * recorded. The script HARD-ASSERTS the expected replacement counts and that
 * zero bare sites remain, so a drifted file fails loudly instead of silently
 * half-transforming. Safe to re-run: a fully transformed file yields 0+0
 * replacements and fails the count assertion (nothing is written).
 *
 * Deliberately untouched (handled by hand or structurally exempt):
 *  - parseSyslog5424 / parseSyslog3164 branches (recursive envelope logic,
 *    pre-memo structural gates)
 *  - the Sysmon site (variable `sysmonParsed`) — hand-edited
 *  - the kv-generic + raw fallbacks (kv goes through _memoHit at its own call
 *    site; raw never returns null and must NOT be memoized)
 */
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const EXPECT_TWO_LINE = 765;
const EXPECT_ONE_LINE = 404;

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const target = join(root, "server", "logParsers.ts");
const src = readFileSync(target, "utf8");

let twoLine = 0;
let oneLine = 0;

let out = src.replace(
  /^([ \t]*)const parsed = (parse\w+)\(trimmed\);\n([ \t]*)if \(parsed\) return parsed;$/gm,
  (_m, i1, fn, i2) => {
    twoLine++;
    return `${i1}const parsed = ${fn}(trimmed);\n${i2}if (parsed) return _memoHit(${fn}, parsed);`;
  },
);
out = out.replace(
  /^([ \t]*)const parsed = (parse\w+)\(trimmed\); if \(parsed\) return parsed;$/gm,
  (_m, i1, fn) => {
    oneLine++;
    return `${i1}const parsed = ${fn}(trimmed); if (parsed) return _memoHit(${fn}, parsed);`;
  },
);

const errors = [];
if (twoLine !== EXPECT_TWO_LINE) {
  errors.push(`two-line sites: expected ${EXPECT_TWO_LINE}, replaced ${twoLine}`);
}
if (oneLine !== EXPECT_ONE_LINE) {
  errors.push(`one-line sites: expected ${EXPECT_ONE_LINE}, replaced ${oneLine}`);
}
const straggler = /if \(parsed\) return parsed;/;
if (straggler.test(out)) {
  const idx = out.search(straggler);
  const lineNo = out.slice(0, idx).split("\n").length;
  errors.push(`bare 'if (parsed) return parsed;' remains after transform (line ~${lineNo})`);
}

if (errors.length) {
  console.error("codemod-parser-affinity: REFUSING to write — count assertions failed:");
  for (const e of errors) console.error(`  - ${e}`);
  console.error("The dispatch chain shape has drifted from the audited census; re-audit before running.");
  process.exit(1);
}

writeFileSync(target, out);
console.log(`codemod-parser-affinity: rewrote ${twoLine} two-line + ${oneLine} one-line = ${twoLine + oneLine} dispatch sites in server/logParsers.ts`);
