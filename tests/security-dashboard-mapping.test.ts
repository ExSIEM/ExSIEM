/**
 * Security dashboard summary must map DB rows to the fields the client renders.
 *
 * /api/security/dashboard-summary returned raw drizzle rows, but the client panels
 * read type/message/timestamp (recentCriticalEvents), username/reason/timestamp
 * (suspiciousLogins), and type (eventSummary bar chart) — while the rows carry
 * eventType/description/createdAt and email/failureReason/createdAt. Every field
 * was a wrong name, so the guards fired and the three panels rendered placeholder
 * text ("Critical Event" / "No details" / "N/A") even with real data. The route
 * now maps each row to the client contract via pure helpers, tested here directly.
 *
 * Usage: npx tsx tests/security-dashboard-mapping.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@127.0.0.1:1/t";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { mapSuspiciousLogin, mapCriticalEvent, mapEventSummaryRow } = await import("../server/securityRoutes.ts");

  console.log("\n=== mapCriticalEvent: security_audit_events row → client fields ===");
  const ev = { id: "e1", eventType: "brute_force", description: "50 failed logins from 1.2.3.4",
    severity: "critical", source: "auth", createdAt: "2026-07-13T00:00:00Z", ipAddress: "1.2.3.4" };
  const me = mapCriticalEvent(ev);
  ok(me.type === "brute_force", "eventType → type (the card title, was blank)");
  ok(me.message === "50 failed logins from 1.2.3.4", "description → message (the card body, was 'No details')");
  ok(me.timestamp === "2026-07-13T00:00:00Z", "createdAt → timestamp (the time, was 'N/A')");
  ok(me.severity === "critical" && me.source === "auth", "severity + source pass through");

  console.log("\n=== mapSuspiciousLogin: login_events row → client fields ===");
  const login = { id: "l1", email: "bob@corp", ipAddress: "9.9.9.9", userAgent: "curl/8",
    failureReason: "invalid_password", suspiciousReasons: null, createdAt: "2026-07-13T01:00:00Z" };
  const ml = mapSuspiciousLogin(login);
  ok(ml.username === "bob@corp", "email → username (was falling back to IP)");
  ok(ml.reason === "invalid_password", "failureReason → reason (was 'Suspicious activity detected')");
  ok(ml.timestamp === "2026-07-13T01:00:00Z", "createdAt → timestamp");
  ok(ml.ipAddress === "9.9.9.9", "ipAddress passes through");
  // suspiciousReasons array is joined when failureReason is absent.
  const ml2 = mapSuspiciousLogin({ id: "l2", ipAddress: "8.8.8.8", suspiciousReasons: ["new_country", "tor_exit"] });
  ok(ml2.reason === "new_country, tor_exit", "suspiciousReasons[] → joined reason when no failureReason");

  console.log("\n=== mapEventSummaryRow: summary row → bar-chart shape ===");
  const s = mapEventSummaryRow({ eventType: "policy_violation", count: "7", severity: "high" });
  ok(s.type === "policy_violation", "eventType → type (the X-axis category, was blank)");
  ok(s.count === 7 && typeof s.count === "number", "count coerced to a number");
  ok(s.severity === "high", "severity passes through");

  console.log("\n=== null/garbage tolerance (no throw) ===");
  ok(!!mapCriticalEvent({}) && !!mapSuspiciousLogin({}) && !!mapEventSummaryRow({}), "empty rows map without throwing");
  ok(mapEventSummaryRow({}).count === 0 && mapEventSummaryRow({}).type === "", "empty summary row → sane defaults");

  console.log(`\n=== security-dashboard-mapping: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("The security dashboard panels now receive the fields they render.");
  process.exit(0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
