/**
 * Every clipboard copy in the console goes through client/src/lib/copyText.
 *
 * On a plain-HTTP origin — the normal state of an on-premises install before
 * TLS is set up — `navigator.clipboard` does not exist. Four pages still
 * called it directly, each broken in its own way:
 *   - `navigator.clipboard?.writeText(token); toast("Copied")` copied nothing
 *     and claimed success (the cluster enrollment token, the raw log line);
 *   - `navigator.clipboard?.writeText(id)` silently did nothing (offense id);
 *   - `navigator.clipboard?.writeText(v).then(…)` threw a TypeError inside the
 *     click handler, because `undefined.then` is not a function.
 * tests/token-rotation-clipboard.test.ts already pins that copyText reports
 * the truth in every environment; this pins that nothing bypasses it.
 *
 * Usage: npx tsx tests/clipboard-through-helper.test.ts
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const HELPER = "client/src/lib/copyText.ts";
const hits: string[] = [];
let scanned = 0;
const walk = (dir: string) => {
  for (const name of readdirSync(join(ROOT, dir)).sort()) {
    const rel = `${dir}/${name}`;
    if (statSync(join(ROOT, rel)).isDirectory()) { walk(rel); continue; }
    if (!/\.(ts|tsx)$/.test(name) || rel === HELPER) continue;
    scanned++;
    readFileSync(join(ROOT, rel), "utf8").split("\n").forEach((line, i) => {
      if (/navigator\s*\.\s*clipboard/.test(line.replace(/\/\/.*$/, ""))) hits.push(`${rel}:${i + 1}: ${line.trim().slice(0, 100)}`);
    });
  }
};
walk("client/src");
ok(scanned > 100, `scanned the client sources (${scanned} files)`);
ok(hits.length === 0, `no client source touches navigator.clipboard outside ${HELPER}${hits.length ? ":\n    " + hits.join("\n    ") : ""}`);

const helper = readFileSync(join(ROOT, HELPER), "utf8");
ok(/navigator\.clipboard\?\.writeText/.test(helper) && /execCommand\(\s*["']copy["']\s*\)/.test(helper), "the helper keeps both paths: the async clipboard API and the execCommand fallback");
ok(/Promise<boolean>/.test(helper), "the helper reports whether the copy happened");

// The four repaired sites toast on the helper's answer, never unconditionally.
for (const rel of ["client/src/pages/cluster-management.tsx", "client/src/pages/log-search.tsx", "client/src/pages/offenses.tsx", "client/src/components/CaseInvestigationPanel.tsx"]) {
  const src = readFileSync(join(ROOT, rel), "utf8");
  ok(/void copyText\([^;]*\)\.then\(\(copied\) => toast\(copied\s*\n?\s*\?/.test(src), `${rel} toasts on copyText's answer`);
}

console.log(`\n  Clipboard through the helper: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n  - " + fails.map((f) => f.split("\n")[0]).join("\n  - ")); process.exit(1); }
