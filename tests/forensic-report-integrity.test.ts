/**
 * Forensic HTML report inside the HMAC boundary.
 *
 * The JSON evidence bundle was signed (evidence hash + custody chain + attribution),
 * but the human-readable HTML report — the artifact an analyst or a court actually
 * reads — sat OUTSIDE that boundary: it embedded the signature for display but was
 * bound to it by nothing, and it rendered a live `os.hostname()` so it could not be
 * regenerated for comparison. This pins the closure:
 *   - bundleId + generatedOnHost are now part of the signed payload
 *   - the report is a deterministic function of signed data (host comes from the bundle)
 *   - verifyBundleIntegrity(bundleJson, reportHtml) regenerates the report and compares,
 *     so a report altered independently of the signed evidence fails verification.
 *
 * A signing secret + stub DB URL must be set before the server module loads
 * (top-level runs before the dynamic import inside main()).
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

function sampleEvidence() {
  return {
    offense: { id: "off-1", title: "Suspected credential theft", severity: "critical", status: "open", createdAt: "2024-01-02T03:04:05.000Z" },
    artifacts: [{ id: "a1", type: "ip", value: "203.0.113.9" }],
    activities: [{ id: "act1", action: "note_added", authorId: "analyst-7", createdAt: "2024-01-02T03:10:00.000Z" }],
    notes: [{ id: "n1", authorId: "analyst-7", body: "escalated", createdAt: "2024-01-02T03:11:00.000Z" }],
    alerts: [{ id: "al1", title: "LSASS access", severity: "critical" }],
    aiInsights: [{ id: "i1", summary: "T1003 credential dumping" }],
    iocMatches: [{ id: "ioc1", type: "ip", value: "203.0.113.9", threatLevel: "high", confidence: 90, source: "internal", tlp: "amber", isActive: true }],
  };
}

async function main() {
  const { assembleForensicBundle, verifyBundleIntegrity } = await import("../server/forensicExporter.ts");

  console.log("\n=== authentic bundle + report verify clean ===");
  const { bundleJson, reportHtml, bundle } = assembleForensicBundle(sampleEvidence() as any, "off-1", "tenant-A", "analyst-7");

  const base = await verifyBundleIntegrity(bundleJson);
  ok(base.valid, "bundle (JSON only) verifies");
  const withHtml = await verifyBundleIntegrity(bundleJson, reportHtml);
  ok(withHtml.valid && withHtml.issues.length === 0, "authentic HTML report verifies inside the boundary");

  console.log("\n=== the report is bound to signed metadata ===");
  ok(typeof bundle.generatedOnHost === "string" && bundle.generatedOnHost.length > 0, "bundle carries generatedOnHost");
  ok(reportHtml.includes(bundle.generatedOnHost) || bundle.generatedOnHost === "", "report renders the bundle host (not a live hostname())");
  ok(reportHtml.includes(bundle.bundleId), "report renders the bundle id");

  console.log("\n=== a report altered independently of the evidence is rejected ===");
  // Flip a visible byte in the human-readable report only; the signed JSON is untouched.
  const tamperedHtml = reportHtml.replace("Suspected credential theft", "Nothing to see here");
  ok(tamperedHtml !== reportHtml, "tamper actually changed the report");
  const tv = await verifyBundleIntegrity(bundleJson, tamperedHtml);
  ok(!tv.valid, "a tampered HTML report fails verification");
  ok(tv.issues.some(i => /HTML report does not match/.test(i)), "the failure names the report mismatch");

  console.log("\n=== swapping in another valid bundle's report is rejected ===");
  const other = assembleForensicBundle(sampleEvidence() as any, "off-1", "tenant-A", "analyst-7");
  const swap = await verifyBundleIntegrity(bundleJson, other.reportHtml);
  ok(!swap.valid, "a different (individually-valid) report does not verify against this bundle");

  console.log("\n=== the newly-signed fields cannot be edited in the JSON ===");
  const parsed = JSON.parse(bundleJson);
  // generatedOnHost is now signed → editing it must break the HMAC.
  const hostEdit = JSON.parse(bundleJson); hostEdit.bundle.generatedOnHost = "attacker-box";
  const he = await verifyBundleIntegrity(JSON.stringify(hostEdit, null, 2));
  ok(!he.valid && he.issues.some(i => /signature is invalid/.test(i)), "editing generatedOnHost breaks the signature");
  // bundleId is now signed → editing it must break the HMAC.
  const idEdit = JSON.parse(bundleJson); idEdit.bundle.bundleId = "FRN-FAKE";
  const ie = await verifyBundleIntegrity(JSON.stringify(idEdit, null, 2));
  ok(!ie.valid && ie.issues.some(i => /signature is invalid/.test(i)), "editing bundleId breaks the signature");
  // Regression: attribution stays signed.
  const byEdit = JSON.parse(bundleJson); byEdit.bundle.createdBy = "someone-else";
  const be = await verifyBundleIntegrity(JSON.stringify(byEdit, null, 2));
  ok(!be.valid, "editing createdBy still breaks the signature (regression guard)");
  // Regression: evidence tamper still caught.
  const evEdit = JSON.parse(bundleJson); evEdit.evidence.offense.title = "changed";
  const ev = await verifyBundleIntegrity(JSON.stringify(evEdit, null, 2));
  ok(!ev.valid, "editing evidence still breaks verification (regression guard)");
  ok(parsed.bundle.signatureB64.length > 0, "bundle is actually signed");

  console.log(`\n=== forensic-report-integrity: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ The HTML forensic report is now inside the HMAC boundary.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
