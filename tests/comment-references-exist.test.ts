/**
 * A comment that says work is HANDLED somewhere must name somewhere real.
 *
 * 2.900.0 fixed a detection outage whose entire disguise was a comment:
 *
 *     // Skipped checks are handled by the batch correlation path in processLogBatch().
 *     if (_pendingThresholdChecks >= MAX_PENDING_THRESHOLD_CHECKS) continue;
 *
 * There was no `processLogBatch`. The safety net the comment promised had never
 * been built, so single-event detections were dropped silently under load while
 * every reader — including reviewers — was told they were handled. A comment
 * cannot be type-checked, so nothing else can catch this.
 *
 * WHY THIS CHECK IS NARROW. The obvious version — flag any `someName()` in a
 * comment that is defined nowhere — was written first and produced 59 findings
 * against 1 real one. Almost all of it was legitimate: comments documenting the
 * ExQL query language (`isnull()`, `tonumber()`, `tostring()`), Node built-ins,
 * third-party methods. A gate at that signal-to-noise gets silenced, and the way
 * it gets silenced is somebody adding a PROJECT name to the allowlist, which
 * defeats it entirely.
 *
 * So this matches the actual signature of the failure instead: a comment
 * asserting a HANDOFF — "handled by", "delegated to", "falls back to" — to a
 * named function that does not exist. Verified below to flag the original and
 * three phrasing variants while ignoring the noise that sank the broad version.
 *
 * Run:  npx tsx tests/comment-references-exist.test.ts
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");

const SCAN_DIRS = ["server", "shared", "agent", "client/src", "tools"];
const walk = (d: string, out: string[] = []): string[] => {
  let items: string[];
  try { items = readdirSync(d); } catch { return out; }
  for (const f of items) {
    if (f === "node_modules" || f === "dist" || f === ".git") continue;
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx|js|mjs|cjs)$/.test(f)) out.push(p);
  }
  return out;
};
const files = SCAN_DIRS.flatMap(d => walk(join(repo, d)));

const DEF = /\b(?:function|class|const|let|var|interface|type|enum)\s+([A-Za-z_$][\w$]*)/g;
const METH = /^\s*(?:private |public |protected |static |async |\* )*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*[:{]/gm;
const defined = new Set<string>();
const contents = new Map<string, string>();
for (const f of files) {
  const t = readFileSync(f, "utf8");
  contents.set(f, t);
  for (const m of t.matchAll(DEF)) defined.add(m[1]);
  for (const m of t.matchAll(METH)) defined.add(m[1]);
}

/** A comment claiming work is handed off to a named function. */
const HANDOFF = /(handled (?:by|in|via)|delegated to|deferred to|taken care of by|falls back to|recovered by|retried (?:by|in))\b[^.\n]{0,80}?\b([a-z][A-Za-z0-9_$]{4,})\(\)/i;

const orphans: Array<{ name: string; where: string; text: string }> = [];
for (const [f, t] of contents) {
  const lines = t.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const st = lines[i].trim();
    if (!(st.startsWith("//") || st.startsWith("*") || st.startsWith("/*"))) continue;
    const m = HANDOFF.exec(st);
    if (!m || defined.has(m[2])) continue;
    orphans.push({ name: m[2], where: `${f.replace(repo + "/", "")}:${i + 1}`, text: st.slice(0, 120) });
  }
}

console.log(`\n=== indexed ${files.length} files, ${defined.size} identifiers ===`);
ok(defined.size > 5000, "the identifier index actually built — an empty index would make the check below pass vacuously");
ok(files.length > 200, "…and the walk reached the tree rather than silently scanning nothing");

console.log("\n=== no comment hands work off to a function that does not exist ===");
for (const o of orphans.slice(0, 12)) console.log(`     ${o.name}\n       ${o.where}\n       ${o.text}`);
ok(orphans.length === 0,
  `every handoff a comment claims names a function that exists (${orphans.length} orphan${orphans.length === 1 ? "" : "s"}). This is exactly how processLogBatch() hid a detection outage: the comment said the drop was handled, the function had never been written, and no compiler checks prose`);

console.log("\n=== the check would still catch the original (guarding the guard) ===");
// A green result above is worthless if the matcher stopped working. These are
// the real string from 2.900.0 plus three phrasings, and two noise cases that
// sank the broad version of this check.
const PROBES: Array<[string, string, string | null]> = [
  ["the original 2.900.0 comment", "// Skipped checks are handled by the batch correlation path in processLogBatchZZZ().", "processLogBatchZZZ"],
  ["'handled in' phrasing",        "// Remaining rows are handled in reconcileLeftoversZZZ().", "reconcileLeftoversZZZ"],
  ["'delegated to' phrasing",      "/* Overflow is delegated to spillToDiskZZZ() when the lane saturates. */", "spillToDiskZZZ"],
  ["'falls back to' phrasing",     "// On error this falls back to legacyDrainPathZZZ().", "legacyDrainPathZZZ"],
  ["ExQL language docs (noise)",   "//   isnull(), isnotnull(), isnum() - ExQL predicate helpers", null],
  ["a built-in method (noise)",    "// timestamps are normalised with toISOString() before compare", null],
];
for (const [label, text, want] of PROBES) {
  const m = HANDOFF.exec(text);
  const got = m && !defined.has(m[2]) ? m[2] : null;
  ok(got === want, want
    ? `flags ${want} — ${label}`
    : `ignores ${label}, which is why the broad version (59 findings to 1 real) was replaced`);
}

console.log(`\ncomment-references-exist: ${passed} passed, ${failed} failed`);
if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
console.log("No comment promises a handler that was never built.");
process.exit(0);
