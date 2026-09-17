/**
 * SOC bulk-export routes must enforce the same read scope as their read siblings
 * (server/routes/socOperations.ts).
 *
 * requireScope(...) is enforced ONLY for API-key auth (it passes through for
 * session auth), and it's how an operator restricts what a tenant API key can do.
 * The list reads gate on it — GET /api/iocs → requireScope("read:ioc"),
 * GET /api/offenses → requireScope("read:offenses") — but the two BULK-EXPORT
 * routes (/iocs/export, up to 100k rows, and /offenses/:id/export) were mounted
 * with only isAuthenticated + enforceTenantIsolation, so a key scoped WITHOUT the
 * read scope could still dump the tenant's entire IOC/offense data through export —
 * a silent scope-enforcement bypass on the highest-volume egress path. These
 * assertions lock the export routes to the same scope as the reads.
 *
 * Source-invariant (reads the route registration), so it always runs.
 * Run: npx tsx tests/export-scope-gate.test.ts
 */
import { readFileSync } from "fs";
import { join } from "path";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");
// Strip line/block comments so a commented-out example can't satisfy an assertion.
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

function main() {
  const soc = strip(read("server/routes/socOperations.ts"));

  // Each export route must place requireScope(<read scope>) before the handler.
  ok(/router\.get\(\s*["']\/iocs\/export["'][^)]*requireScope\(\s*["']read:ioc["']\s*\)/.test(soc),
    "/iocs/export must enforce requireScope('read:ioc') (matches GET /api/iocs)");
  ok(/router\.get\(\s*["']\/offenses\/:id\/export["'][^)]*requireScope\(\s*["']read:offenses["']\s*\)/.test(soc),
    "/offenses/:id/export must enforce requireScope('read:offenses') (matches GET /api/offenses)");

  // Guard against a regression where an export route is registered with only
  // isAuthenticated + enforceTenantIsolation and NO requireScope between them.
  const exportLines = soc.split("\n").filter(l => /router\.get\(\s*["']\/(iocs\/export|offenses\/:id\/export)["']/.test(l));
  ok(exportLines.length === 2, `found both bulk-export route registrations (${exportLines.length}/2)`);
  for (const l of exportLines) {
    ok(/requireScope\(/.test(l), `export route registration carries a requireScope gate: ${l.trim().slice(0, 70)}…`);
  }

  // The invariant this locks: export scope === the read-sibling scope. Confirm the
  // siblings still gate on those scopes, so the two stay in lock-step.
  const rt = strip(readRouteSource());
  ok(/app\.get\(\s*["']\/api\/iocs["'][\s\S]{0,160}requireScope\(\s*["']read:ioc["']\s*\)/.test(rt),
    "sibling GET /api/iocs still gates on read:ioc (export must match)");
  ok(/app\.get\(\s*["']\/api\/offenses["'][\s\S]{0,160}requireScope\(\s*["']read:offenses["']\s*\)/.test(rt),
    "sibling GET /api/offenses still gates on read:offenses (export must match)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  SOC export scope gate: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Bulk-export egress enforces the same read scope as the list reads — no scope bypass via export.");
  process.exit(0);
}

main();
