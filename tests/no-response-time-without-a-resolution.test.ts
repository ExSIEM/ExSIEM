/** ExSIEM — release regression test. */
/**
 * An analyst who has resolved nothing is not shown a response time.
 *
 * WHERE THIS CAME FROM. SOC metrics, on a system where no offense had been
 * resolved: "Avg MTTR <1m" on the analyst's card and "<1m" in the leaderboard,
 * beside "0 Offenses Resolved". The stored mean is 0 until something is
 * resolved, and the formatter printed anything under a minute as "<1m" — the
 * best response time the screen can show, for no response at all.
 *
 * WHAT IT HOLDS. formatMttr takes the number resolved and prints a dash for
 * none; every place the screen prints a response time passes that number.
 *
 * Shown to fail: drop the `resolved` guard from client/src/lib/formatMttr.ts.
 *
 * Run: npx tsx tests/no-response-time-without-a-resolution.test.ts
 */
import fs from "node:fs";
import path from "node:path";
import { formatMttr } from "../client/src/lib/formatMttr";

let passed = 0, failed = 0;
const ok = (cond: unknown, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};

ok(formatMttr(0, 0) === "—" && formatMttr(45, 0) === "—", `nothing resolved prints a dash  ["${formatMttr(0, 0)}"]`);
ok(formatMttr(0.4, 2) === "<1m" && formatMttr(42, 1) === "42m" && formatMttr(95, 3) === "1h 35m", "something resolved prints the time, as before");
ok(formatMttr(0, Number.NaN) === "—" && formatMttr(0, undefined as unknown as number) === "—", "a missing count is treated as none, not as a fast response");

const page = fs.readFileSync(path.resolve(import.meta.dirname, "../client/src/pages/soc-metrics.tsx"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
const calls = [...page.matchAll(/formatMttr\(([^()]*(?:\([^()]*\))?[^()]*)\)/g)].map((m) => m[1]);
ok(calls.length === 4 && calls.every((c) => /,\s*\S*(offensesResolved|totalOffensesResolved)/.test(c)), `all ${calls.length} places the screen prints a response time pass the number resolved`);
ok(!/function formatMttr/.test(page) && /import \{ formatMttr \} from "@\/lib\/formatMttr";/.test(page), "the screen uses the one formatter, and has no copy of its own");

console.log(`\n${failed === 0 ? "✅" : "❌"} no-response-time-without-a-resolution: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
