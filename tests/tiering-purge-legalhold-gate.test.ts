/**
 * Storage-tiering frozen purge must honor the legal-hold / auto-delete gate.
 *
 * `purgeFrozenData` PERMANENTLY erases frozen archived logs (bytes + reference) past
 * `frozenRetentionDays`. The tiering cycle called it gated ONLY on `frozenRetentionDays > 0`
 * — it never read `autoDeleteEnabled` or `complianceMode`. So a tenant under a legal/WORM
 * hold, or one that set retention windows for tiering but left Auto-Delete OFF (the
 * default), had its frozen evidence irreversibly deleted every hourly cycle — a second
 * destructive path the retention engine's own gate (which DOES honor both flags) could
 * not protect against. Compliance violation + silent data loss.
 *
 * Fix: getTierConfig now derives autoDelete/legalHold from the policy (mirroring the
 * retention engine's resolveRetention), and the cycle only purges when
 * shouldPurgeFrozen(config) — Auto-Delete on AND no hold. This unit-tests both the
 * derivation and the gate, plus a source-invariant that the cycle is wired to it.
 *
 * Usage: npx tsx tests/tiering-purge-legalhold-gate.test.ts   (no DB — preloadedPolicy path)
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const tier: any = await import("../server/storageTieringEngine");
const { shouldPurgeFrozen, getTierConfig } = tier;

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// ── shouldPurgeFrozen truth table ──────────────────────────────────────────────
console.log("shouldPurgeFrozen(config):");
ok(shouldPurgeFrozen({ autoDelete: true, legalHold: false }) === true,
  "auto-delete ON + no hold → purge allowed");
ok(shouldPurgeFrozen({ autoDelete: false, legalHold: false }) === false,
  "auto-delete OFF (default) → purge BLOCKED (the opt-in gate)");
ok(shouldPurgeFrozen({ autoDelete: true, legalHold: true }) === false,
  "legal hold overrides auto-delete → purge BLOCKED");
ok(shouldPurgeFrozen({ autoDelete: false, legalHold: true }) === false,
  "hold + no auto-delete → purge BLOCKED");

// ── getTierConfig derives the gate from the policy (preloadedPolicy → no DB) ─────
console.log("\ngetTierConfig derivation from the retention policy:");
async function cfg(policy: any) { return getTierConfig("t1", undefined, policy); }
ok((await cfg({ autoDeleteEnabled: true })).autoDelete === true, "autoDeleteEnabled:true → autoDelete true");
ok((await cfg({ autoDeleteEnabled: false })).autoDelete === false, "autoDeleteEnabled:false → autoDelete false");
ok((await cfg({})).autoDelete === false, "absent autoDeleteEnabled → autoDelete false (fail-safe)");
ok((await cfg({ autoDeleteEnabled: "true" })).autoDelete === false, "non-boolean 'true' → autoDelete false (strict === true)");
for (const cm of ["legal_hold", "legal-hold", "LEGAL_HOLD", "worm", "hold", " Hold "]) {
  ok((await cfg({ complianceMode: cm })).legalHold === true, `complianceMode ${JSON.stringify(cm)} → legalHold true`);
}
for (const cm of ["", "standard", "none", undefined]) {
  ok((await cfg({ complianceMode: cm })).legalHold === false, `complianceMode ${JSON.stringify(cm)} → legalHold false`);
}
// End-to-end gate on realistic policies:
ok(shouldPurgeFrozen(await cfg({ frozenRetentionDays: 365, autoDeleteEnabled: true, complianceMode: "standard" })) === true,
  "policy {365d, auto-delete on, standard} → purge allowed");
ok(shouldPurgeFrozen(await cfg({ frozenRetentionDays: 365, autoDeleteEnabled: true, complianceMode: "legal_hold" })) === false,
  "policy {365d, auto-delete on, LEGAL HOLD} → purge BLOCKED (the bug scenario)");
ok(shouldPurgeFrozen(await cfg({ frozenRetentionDays: 365 })) === false,
  "policy {365d, no auto-delete opt-in} → purge BLOCKED (the default-off scenario)");

// ── Source-invariant: the cycle gates the destructive purge ─────────────────────
console.log("\nSource-invariant:");
const src = readFileSync(join(ROOT, "server", "storageTieringEngine.ts"), "utf8");
ok(/if \(config\.legalHold\) \{[\s\S]{0,220}\} else if \(shouldPurgeFrozen\(config\)\) \{\s*purged = await purgeFrozenData/.test(src),
  "the tiering cycle skips the purge under legal hold and only runs it when shouldPurgeFrozen(config)");
ok(!/\/\/ Purge expired frozen data\s*\n\s*const purged = await purgeFrozenData\(tenant\.id, config\);/.test(src),
  "the old ungated `const purged = await purgeFrozenData(...)` call is gone");
ok(/autoDelete: \(effective as any\)\.autoDeleteEnabled === true/.test(src),
  "getTierConfig reads autoDeleteEnabled from the policy");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
process.exit(0);
