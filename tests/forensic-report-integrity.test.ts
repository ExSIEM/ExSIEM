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
 * It also pins the two things that closure alone did not cover:
 *
 * 1. The MANIFEST countersignature. The manifest — the list of every file the bundle
 *    ships and its SHA-256 — was appended after `signatureB64` was computed and was
 *    sealed by nothing afterwards. Run against the pre-fix exporter
 *    (`git show bebeb2d^:server/forensicExporter.ts`): rewriting the evidence entry's
 *    sha256 returned valid:true, and replacing the manifest with [] returned
 *    valid:true. A content-rewritten report was caught there by the regeneration diff,
 *    but the hand check the report prints ("hash this file, compare it with its
 *    manifest entry") agreed with the forgery, because the entry was editable too.
 *    The fourteen assertions this file originally carried ALL pass against that
 *    pre-fix exporter — they pinned nothing about the manifest. Nine of the manifest
 *    assertions below fail there, and the filename ones cannot even run (the
 *    functions they call do not exist yet). The downgrade case matters most: an absent
 *    `manifestSignatureB64` must fail CLOSED, never be read as "unsigned, therefore
 *    nothing to check".
 *
 * 2. The filenames. The manifest named `evidence_<id>.json` / `report_<id>.html` while
 *    the download route delivered `forensic_<id>_<ts>.json` / `.html`, so the
 *    verification recipe printed inside the report pointed at a file the recipient did
 *    not have and the manifest attested hashes for files nothing ever produced. Both
 *    sides now come from `forensicArtifactNames`, and the delivery path
 *    (`buildForensicExportResponse`, which the route calls) is checked against the
 *    manifest here rather than only inside a live HTTP handler no test can reach.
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
  const {
    assembleForensicBundle, verifyBundleIntegrity,
    forensicArtifactNames, buildForensicExportResponse,
  } = await import("../server/forensicExporter.ts");
  // Dynamic like the exporter import above: static imports are hoisted above this
  // file's env assignments, and the exporter throws at load without a signing key.
  // crypto would be safe to hoist, but keeping it here leaves the file with no import
  // that can run before the env is set.
  const { createHash } = await import("crypto");
  const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
  const byteLen = (s: string) => Buffer.byteLength(s, "utf8");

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

  // ── The manifest countersignature ───────────────────────────────────────────
  // Attack model: the recipient holds the bundle JSON and the HTML report, and the
  // attacker can edit anything in either. Without a countersignature the manifest is
  // just numbers in a file — so the hash comparison the report instructs the recipient
  // to perform proves nothing, and an analyst or a court can confirm a rewritten
  // narrative against the forgery's own hash.

  console.log("\n=== the manifest is countersigned ===");
  ok(typeof parsed.bundle.manifestSignatureB64 === "string" && parsed.bundle.manifestSignatureB64.length > 0,
    "bundle carries a manifest countersignature");
  ok(Array.isArray(parsed.bundle.manifest) && parsed.bundle.manifest.length === 2,
    "manifest lists both shipped artifacts (evidence JSON + HTML report)");

  console.log("\n=== rewriting the report AND its manifest entry is rejected ===");
  // The attack the countersignature exists for: keep the manifest self-consistent
  // with the forged report, so every hash in the bundle agrees with every file.
  const forgedHtml = reportHtml.replace("Suspected credential theft", "Routine password reset");
  ok(forgedHtml !== reportHtml, "forged report actually differs");
  const relisted = JSON.parse(bundleJson);
  const reportIdx = relisted.bundle.manifest.findIndex((m: any) => m.filename.endsWith(".html"));
  ok(reportIdx >= 0, "manifest has an entry for the HTML report to rewrite");
  relisted.bundle.manifest[reportIdx].sha256 = sha256(forgedHtml);
  relisted.bundle.manifest[reportIdx].sizeBytes = byteLen(forgedHtml);
  const rl = await verifyBundleIntegrity(JSON.stringify(relisted, null, 2), forgedHtml);
  ok(!rl.valid, "a forged report re-listed in the manifest fails verification");
  ok(rl.issues.some(i => /Manifest countersignature is invalid/.test(i)),
    "the countersignature — not just the report regeneration — names the manifest as altered");

  console.log("\n=== a manifest edit is caught with no report supplied at all ===");
  // Isolates the countersignature from the HTML regeneration check (step 6, which
  // needs a report to compare). Only the evidence entry's hash moves.
  const evEntryEdit = JSON.parse(bundleJson);
  const evIdx = evEntryEdit.bundle.manifest.findIndex((m: any) => m.filename.endsWith(".json"));
  ok(evIdx >= 0, "manifest has an entry for the evidence payload");
  evEntryEdit.bundle.manifest[evIdx].sha256 = "0".repeat(64);
  const ee = await verifyBundleIntegrity(JSON.stringify(evEntryEdit, null, 2));
  ok(!ee.valid && ee.issues.some(i => /Manifest countersignature is invalid/.test(i)),
    "rewriting the evidence manifest hash breaks the countersignature");

  console.log("\n=== emptying the manifest is rejected ===");
  // Dropping entries is as good as rewriting them: an unlisted artifact is an
  // unattested one, and step 5 would have nothing to hold the shipped files to.
  const emptied = JSON.parse(bundleJson);
  emptied.bundle.manifest = [];
  const em = await verifyBundleIntegrity(JSON.stringify(emptied, null, 2), reportHtml);
  ok(!em.valid && em.issues.some(i => /Manifest countersignature is invalid/.test(i)),
    "a manifest replaced with [] fails the countersignature");

  console.log("\n=== deleting the countersignature fails CLOSED (downgrade) ===");
  // The one-field downgrade: strip manifestSignatureB64 and the bundle drops back to
  // the verification that passed a rewritten report. Absence must be a failure, not a
  // reason to skip the check.
  const downgrade = JSON.parse(bundleJson);
  delete downgrade.bundle.manifestSignatureB64;
  downgrade.bundle.manifest[reportIdx].sha256 = sha256(forgedHtml);
  downgrade.bundle.manifest[reportIdx].sizeBytes = byteLen(forgedHtml);
  const dg = await verifyBundleIntegrity(JSON.stringify(downgrade, null, 2));
  ok(!dg.valid, "a bundle with no manifestSignatureB64 does not verify");
  ok(dg.issues.some(i => /manifestSignatureB64/.test(i)),
    "the issue names the missing countersignature field");
  ok(!dg.issues.some(i => /Manifest hash mismatch/.test(i)),
    "and the manifest hash checks are skipped rather than run against an unauthenticated manifest");
  // Same downgrade written as an empty string rather than a deleted key.
  const downgradeEmpty = JSON.parse(bundleJson);
  downgradeEmpty.bundle.manifestSignatureB64 = "";
  const dge = await verifyBundleIntegrity(JSON.stringify(downgradeEmpty, null, 2), reportHtml);
  ok(!dge.valid && dge.issues.some(i => /manifestSignatureB64/.test(i)),
    'manifestSignatureB64: "" fails closed too (not just a deleted key)');

  console.log("\n=== a manifest cut-and-paste from another bundle is rejected ===");
  // Why the countersignature is CHAINED to signatureB64 rather than covering the
  // manifest alone: `other` is signed with the same key, so a bare manifest signature
  // would verify here and let this bundle's evidence ship under that bundle's file list.
  const otherParsed = JSON.parse(other.bundleJson);
  const pasted = JSON.parse(bundleJson);
  pasted.bundle.manifest = otherParsed.bundle.manifest;
  pasted.bundle.manifestSignatureB64 = otherParsed.bundle.manifestSignatureB64;
  const cp = await verifyBundleIntegrity(JSON.stringify(pasted, null, 2));
  ok(!cp.valid && cp.issues.some(i => /Manifest countersignature is invalid/.test(i)),
    "a manifest + countersignature lifted from another same-key bundle does not verify here");

  console.log("\n=== an authentic manifest still holds the shipped files to their hashes ===");
  // The countersignature verifies, so step 5 runs: a report whose bytes do not match
  // its (authenticated) entry is named as such.
  const offList = await verifyBundleIntegrity(bundleJson, forgedHtml);
  ok(!offList.valid && offList.issues.some(i => /Manifest hash mismatch for /.test(i)),
    "a report that does not match its authenticated manifest entry is rejected by hash");

  // ── Shipped-artifact filenames ──────────────────────────────────────────────
  console.log("\n=== the manifest names the files the export actually delivers ===");
  const names = forensicArtifactNames(bundle.offenseId, bundle.createdAt);
  const manifestNames = bundle.manifest.map((m) => m.filename);
  ok(manifestNames.includes(names.evidenceFile) && manifestNames.includes(names.reportFile),
    `manifest lists ${names.evidenceFile} and ${names.reportFile}`);

  const jsonOut = buildForensicExportResponse(bundle, bundleJson, reportHtml, "json");
  const htmlOut = buildForensicExportResponse(bundle, bundleJson, reportHtml, "html");
  ok(jsonOut.filename === names.evidenceFile, "format=json is delivered under its manifest filename");
  ok(htmlOut.filename === names.reportFile, "format=html is delivered under its manifest filename");
  // What is delivered must be what the manifest attests, byte for byte.
  const evEntry = bundle.manifest.find((m) => m.filename === names.evidenceFile)!;
  const rpEntry = bundle.manifest.find((m) => m.filename === names.reportFile)!;
  ok(sha256(JSON.stringify(JSON.parse(jsonOut.body).evidence, null, 2)) === evEntry.sha256,
    "the evidence payload inside the delivered JSON hashes to its manifest entry");
  ok(sha256(htmlOut.body) === rpEntry.sha256 && byteLen(htmlOut.body) === rpEntry.sizeBytes,
    "the delivered HTML report hashes (and sizes) to its manifest entry");

  console.log("\n=== the report's printed verification recipe is followable ===");
  ok(reportHtml.includes(names.reportFile), "the report names itself by its manifest/download filename");
  ok(reportHtml.includes(names.evidenceFile), "the report names the evidence file by its manifest/download filename");
  ok(!/filename report_ \+ offense id/.test(reportHtml),
    "the report no longer instructs the recipient to look for a file no export produces");

  console.log("\n=== a bundle taken from the delivery path verifies end to end ===");
  const deliveredCheck = await verifyBundleIntegrity(jsonOut.body, htmlOut.body);
  ok(deliveredCheck.valid && deliveredCheck.issues.length === 0,
    "verifyBundleIntegrity accepts exactly the bytes the download route sends");

  console.log("\n=== the 'both' envelope tells the recipient how to name each file ===");
  const bothOut = buildForensicExportResponse(bundle, bundleJson, reportHtml, "both");
  const bothBody = JSON.parse(bothOut.body);
  ok(bothOut.filename === names.bothFile, "the combined envelope has its own filename");
  ok(bothBody.evidenceFilename === names.evidenceFile && bothBody.reportFilename === names.reportFile,
    "it carries the manifest filename for each embedded artifact");
  const bothCheck = await verifyBundleIntegrity(bothBody.jsonPackage, bothBody.htmlReport);
  ok(bothCheck.valid, "the artifacts embedded in the combined envelope verify");

  console.log("\n=== the offense id is still defanged before it reaches a header ===");
  // The sanitizer moved into forensicArtifactNames; it must still run there, because
  // this string reaches Content-Disposition.
  const hostile = forensicArtifactNames('off"1\r\nX-Injected: 1', bundle.createdAt);
  ok(!/["\r\n]/.test(hostile.evidenceFile) && !/["\r\n]/.test(hostile.reportFile),
    "quotes and CRLF are stripped out of the delivered filename");

  console.log(`\n=== forensic-report-integrity: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ The HTML forensic report is now inside the HMAC boundary.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
