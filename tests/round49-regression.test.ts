/**
 * Regression guards for round-49 correctness/security fixes.
 *
 * DB-free: only the pure, exported helpers are exercised here. The DB-backed and
 * route-level fixes (EDR cursor zero-loss gate, parser port/protocol/iocs on the
 * HTTP/OTLP/agent write path, ingest capacity mis-ack, blade:profiles count(*),
 * and the admin guards on /storage/tier-cycle + /ai/ollama-discover) are covered
 * by the http-integration + api-coverage suites.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-session-secret-at-least-16-chars-long";
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}
function section(name: string) { console.log(`\n── ${name} ──`); }

async function main() {
  // ── 1. Network baseline: typical hours are frequency-weighted, not ever-seen ─
  // The old baseline marked an hour "typical" if seen on ANY single day, so a
  // one-off 03:00 event permanently suppressed off_hours alerts and any 24/7 host
  // ended up with all 24 hours (detector could never fire). Now an hour must
  // recur on ≥20% of days (floor 2).
  section("UEBA — network baseline typical-hours is frequency-weighted");
  {
    const { selectTypicalActiveHours } = await import("../server/networkBaseline");

    // A 9-5 host observed on 20 days, PLUS a single stray 03:00 event on one day.
    const rows: { day: string; hour: number }[] = [];
    for (let d = 1; d <= 20; d++) {
      const day = `2026-06-${String(d).padStart(2, "0")}`;
      for (let h = 9; h <= 17; h++) rows.push({ day, hour: h });
    }
    rows.push({ day: "2026-06-05", hour: 3 }); // the stray late-night event

    const typical = selectTypicalActiveHours(rows);
    ok(!typical.includes(3), "a one-off 03:00 event is NOT marked typical (was permanently absorbed before)");
    ok(typical.includes(9) && typical.includes(17), "recurring business hours 9-17 remain typical");
    ok(typical.length === 9, "exactly the 9 recurring hours are typical (9..17)");
    ok(typical[0] === 9 && typical[typical.length - 1] === 17, "typical hours are sorted ascending");

    // A genuinely 24/7 host keeps all 24 hours (correctly → no off-hours alerts).
    const allHours: { day: string; hour: number }[] = [];
    for (let d = 1; d <= 10; d++) {
      const day = `2026-06-${String(d).padStart(2, "0")}`;
      for (let h = 0; h <= 23; h++) allHours.push({ day, hour: h });
    }
    ok(selectTypicalActiveHours(allHours).length === 24, "a true 24/7 host keeps all 24 hours");

    ok(selectTypicalActiveHours([]).length === 0, "no data → no typical hours (no throw)");
  }

  // ── 2. Integration secrets: a resubmitted mask sentinel never overwrites ─────
  // GET masks secrets to "••••••••"; a PATCH that echoes the mask back must NOT
  // persist the sentinel (which would destroy the real secret and make every
  // subsequent dispatch auth with "••••••••"). It restores the stored value.
  section("Integrations — masked secret sentinel preserves the stored value");
  {
    const { encryptConfigSecrets } = await import("../server/integrationRoutes");
    const { isEncrypted } = await import("../server/security");

    // New secret on create → encrypted at rest.
    const created = encryptConfigSecrets({ routingKey: "real-routing-key", label: "prod" }) as any;
    ok(isEncrypted(created.routingKey), "a fresh secret is encrypted");
    ok(created.label === "prod", "non-secret fields pass through untouched");

    // PATCH echoing the mask for an unchanged secret → restore the stored (encrypted) value.
    const stored = { routingKey: created.routingKey, label: "prod" };
    const patched = encryptConfigSecrets({ routingKey: "••••••••", label: "prod-2" }, stored) as any;
    ok(patched.routingKey === created.routingKey, "masked secret restored to the stored encrypted value (NOT the sentinel)");
    ok(patched.routingKey !== "••••••••", "the mask sentinel is never persisted");
    ok(patched.label === "prod-2", "a genuinely changed non-secret field is applied");

    // PATCH echoing the mask with no stored value → the key is dropped (secret untouched).
    const noStore = encryptConfigSecrets({ routingKey: "••••••••", label: "x" }, {}) as any;
    ok(!("routingKey" in noStore), "masked secret with no prior value is dropped, never written as the sentinel");

    // A genuinely changed secret on PATCH → re-encrypted.
    const changed = encryptConfigSecrets({ routingKey: "new-key", label: "x" }, stored) as any;
    ok(isEncrypted(changed.routingKey) && changed.routingKey !== created.routingKey, "a changed secret is re-encrypted");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Round-49 regression: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n"));
    process.exit(1);
  }
  console.log("\n✅ All round-49 regression guards hold!");
}

main().catch((e) => { console.error(e); process.exit(1); });
