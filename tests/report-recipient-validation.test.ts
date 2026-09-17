/**
 * Scheduled-report recipients must be validated (adversarial audit: MEDIUM).
 *
 * A scheduled report emails the tenant's executive PDF (offense/alert data) to
 * every recipient on every run. The list is analyst-controlled, so without
 * validation it is a sanctioned exfiltration channel — an analyst could set
 * recipients to arbitrary external addresses and have the platform mail the tenant
 * briefing out (bypassing DLP), and an unbounded list turns sender reputation into
 * a spam vector. The prior POST/PUT handlers stored recipients with no format check
 * and no length bound, hand-building a PG array literal that only escaped quotes.
 *
 * validateReportRecipients now enforces a strict addr-spec and a bounded count.
 * The strictness also means the validated values are safe to embed in the PG
 * `text[]` literal (no quotes/backslashes/commas/whitespace survive validation),
 * closing the array-literal robustness gap at the same time.
 *
 * Behavioral (dynamic import so DB env is set before module load).
 * Usage: npx tsx tests/report-recipient-validation.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(40);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { validateReportRecipients, MAX_REPORT_RECIPIENTS } = await import("../server/reportScheduler");

console.log("\n=== validateReportRecipients ===");

// Valid list: trimmed, lowercased, de-duplicated.
const good = validateReportRecipients(["Alice@Corp.com", " bob@corp.com ", "alice@corp.com"]);
ok(good.ok && good.recipients!.length === 2, "valid addresses accepted, trimmed + de-duplicated case-insensitively");
ok(good.recipients!.every(r => r === r.toLowerCase()), "recipients are normalized to lowercase");

// undefined / null → untouched (COALESCE semantics), empty list.
ok(validateReportRecipients(undefined).ok && validateReportRecipients(undefined).recipients!.length === 0,
  "undefined is accepted as an empty list (leaves column untouched on update)");

// Non-array is rejected.
ok(!validateReportRecipients("attacker@evil.com").ok, "a bare string (non-array) is rejected");
ok(!validateReportRecipients({ 0: "x@y.com" } as any).ok, "an object is rejected");

// Malformed addresses rejected.
for (const bad of ["notanemail", "no@domain", "@nodomain.com", "sp ace@x.com", "a@b..com",
                   "x@y.com,z@evil.com", 'quote"@y.com', "back\\slash@y.com", "a@b.c"]) {
  ok(!validateReportRecipients([bad]).ok, `rejects malformed address: ${JSON.stringify(bad)}`);
}

// Injection-shaped values that would corrupt a hand-built PG array literal are rejected.
ok(!validateReportRecipients(['a@b.com"}, DROP']).ok, "rejects an address containing array-literal breakout chars");

// Count bound enforced.
const many = Array.from({ length: MAX_REPORT_RECIPIENTS + 1 }, (_, i) => `u${i}@corp.com`);
ok(!validateReportRecipients(many).ok, `rejects a list longer than MAX_REPORT_RECIPIENTS (${MAX_REPORT_RECIPIENTS})`);
ok(validateReportRecipients(many.slice(0, MAX_REPORT_RECIPIENTS)).ok, "accepts exactly MAX_REPORT_RECIPIENTS addresses");

// Empty strings inside the array are skipped, not rejected.
const withEmpty = validateReportRecipients(["a@b.com", "", "  "]);
ok(withEmpty.ok && withEmpty.recipients!.length === 1, "empty/whitespace entries are skipped silently");

// Source check: both POST and PUT routes call the validator before persisting.
// The route corpus: both handlers moved to server/routes/scheduledReports.ts
// in the split, and a read of routes.ts alone counted zero calls.
import { readRouteSource } from "./_route-source";
const routes = readRouteSource();
const calls = (routes.match(/validateReportRecipients\(recipients\)/g) || []).length;
ok(calls >= 2, "both scheduled-report POST and PUT handlers call validateReportRecipients");
ok(!/r\.replace\(\/"\/g, ['"]\\\\"['"]\)/.test(routes),
  "the fragile quote-only escaping of the PG recipient literal is gone");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
