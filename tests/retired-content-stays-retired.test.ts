/** ExSIEM — release regression test. */
/**
 * Content that was withdrawn because it could never work stays withdrawn.
 *
 * WHERE THIS CAME FROM. On 2026-11-14 two sets were removed on the owner's say-so:
 *
 *   - 204 correlation rules: 195 whose pattern was an English sentence no product
 *     writes into a log, and 9 exact duplicates of another rule. None could fire.
 *   - 392 parser names, each of which recognised its input only by a marker key
 *     that no product emits (`{"acunetix": true, …}`), so no real record reached it.
 *
 * Both counted toward the README headline while doing nothing. A removal like
 * that is easy to undo by accident — a merge, a regenerated pack, a "restore the
 * missing rules" tidy-up — and the headline would climb again with nothing
 * behind it.
 *
 * WHAT IT HOLDS.
 *   1. No rule pack declares a rule whose name is retired with `null`.
 *   2. No parser module returns a withdrawn parser name, and none is dispatched.
 *   3. A record that carries only the invented marker is not attributed to that
 *      vendor — the behaviour, not just the text.
 *
 * Run: npx tsx tests/retired-content-stays-retired.test.ts
 */
import fs from "node:fs";
import path from "node:path";
import { RETIRED_RULE_NAMES } from "../server/outOfBoxRules";
import { parseLogLine } from "../server/logParsers";

let passed = 0, failed = 0;
const ok = (cond: unknown, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};
const ROOT = path.resolve(import.meta.dirname, "..");
const read = (p: string) => fs.readFileSync(path.join(ROOT, p), "utf8");
const filesIn = (dir: string) => fs.readdirSync(path.join(ROOT, dir))
  .filter((f) => f.endsWith(".ts")).map((f) => `${dir}/${f}`);

// ── 1. Retired rules ────────────────────────────────────────────────────────
{
  const retired = Object.entries(RETIRED_RULE_NAMES).filter(([, to]) => to === null).map(([n]) => n);
  ok(retired.length >= 204, `1: ${retired.length} rule names are retired outright (at least the 204 of 2026-11-14)`);

  // Every rule a pack declares, by its `name:` property.
  const declared = new Map<string, string>();
  for (const f of filesIn("server/rules")) {
    for (const m of read(f).matchAll(/^\s*name:\s*("(?:[^"\\]|\\.)*")\s*,/gm)) {
      declared.set(JSON.parse(m[1]) as string, f);
    }
  }
  ok(declared.size > 900, `1: read ${declared.size} rule declarations from the packs`);
  const back = retired.filter((n) => declared.has(n));
  ok(back.length === 0,
    `1: no pack declares a retired rule` + (back.length ? ` — back again: ${back.slice(0, 5).map((n) => `"${n}" in ${declared.get(n)}`).join("; ")}` : ""));
}

// ── 2. Withdrawn parser names ───────────────────────────────────────────────
{
  const withdrawn: string[] = JSON.parse(read("tests/fixtures/withdrawn-parsers.json")).names;
  ok(withdrawn.length === 392, `2: the fixture lists ${withdrawn.length} withdrawn parser names`);
  const sources = [...filesIn("server/parsers"), "server/logParsers.ts"].map((f) => [f, read(f)] as const);
  const back: string[] = [];
  for (const name of withdrawn) {
    const asIdentity = `parserUsed: "${name}"`;
    const asFunction = new RegExp(`\\b${name}\\s*\\(`);
    for (const [f, src] of sources) {
      if (src.includes(asIdentity) || (/^parse[A-Z]/.test(name) && asFunction.test(src))) { back.push(`${name} in ${f}`); break; }
    }
  }
  ok(back.length === 0,
    `2: no parser module carries a withdrawn name` + (back.length ? ` — back again: ${back.slice(0, 5).join("; ")}` : ""));
}

// ── 3. The marker alone attributes nothing ──────────────────────────────────
{
  const cases: Array<[string, Record<string, unknown>]> = [
    ["acunetix", { acunetix: true, scan_id: "9f2b", target: "https://app.example.com", severity: "high", status: "open" }],
    ["proofpoint", { proofpoint_email_ext: true, event: "delivered", recipient: "cfo@example.com" }],
    ["hypr", { hypr: true, event: "login", user: "jrivera", result: "success" }],
  ];
  for (const [vendor, rec] of cases) {
    const r: any = parseLogLine(JSON.stringify(rec));
    const claimed = `${r?.source ?? ""} ${r?.parserUsed ?? ""}`.toLowerCase();
    ok(!claimed.includes(vendor),
      `3: {"${vendor}": true, …} is not filed as ${vendor} on the strength of an invented key (got ${r?.parserUsed})`);
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} retired-content-stays-retired: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
