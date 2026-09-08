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
 *    pre-fix exporter — they pinned nothing about the manifest. Measured on this tree:
 *    against `bebeb2d^` nine of the countersignature assertions below fail before the
 *    run stops at `forensicArtifactNames is not a function` (that build has no such
 *    export). The downgrade case matters most: an absent `manifestSignatureB64` must
 *    fail CLOSED, never be read as "unsigned, therefore nothing to check".
 *
 * 2. The names, and the procedure the report prints against them. The manifest named
 *    `evidence_<id>.json` / `report_<id>.html` while the download route delivered
 *    `forensic_<id>_<ts>.json` / `.html`, so the recipe printed inside the report
 *    pointed at a file the recipient did not have. Giving the evidence entry the
 *    delivered JSON's own name made that name resolvable and the hash wrong — a
 *    recipient following the printed steps on an AUTHENTIC bundle got a mismatch, i.e.
 *    a forgery verdict on genuine evidence, which on a chain-of-custody document is
 *    worse than instructions that cannot be followed. The assertion that let it ship
 *    re-derived the payload (`sha256(JSON.stringify(JSON.parse(jsonOut.body).evidence,
 *    null, 2))`) instead of starting from the delivered bytes, and skipped the
 *    `sizeBytes` check its HTML sibling performed. The block below now starts from the
 *    two delivered files only and resolves EVERY manifest entry through the exact steps
 *    the report prints, hash and size both.
 *
 * 3. Backward compatibility. Bundles exported by earlier builds are already held as
 *    evidence. Their envelope signature and countersignature are format-independent and
 *    still verify, but their manifest uses an earlier naming scheme and their report was
 *    rendered by an earlier version of `buildHtmlReport`. Looking their entries up under
 *    only the current names reported them as unmanifested and then as an altered report
 *    — a forgery verdict on an authentic artifact, which is the most damaging thing this
 *    component can do. Each shipped scheme is re-verified here, together with the whole
 *    tamper matrix in that format, so "old format" can never again be confused with
 *    "tampered" in either direction.
 *
 * Measured against the build that shipped defects 2 and 3 (`d086a84`, this file copied
 * in unchanged): 57 passed, 21 failed, no throw. Every assertion added here is read
 * through a `String(…)`/`?? []` guard for that reason — a renamed field or a dropped
 * return member has to fail its own assertion, not throw and silently delete the
 * coverage of everything below it, which is how the naming defect reached a green gate.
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
  const { createHash, createHmac } = await import("crypto");
  const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
  const byteLen = (s: string) => Buffer.byteLength(s, "utf8");
  // Verdict fields are read defensively for the same reason the names are: a dropped
  // field must fail its own assertion, not throw and take the rest of the file with it.
  const notesOf = (v: { notes?: string[] }) => (Array.isArray(v?.notes) ? v.notes : []);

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
  // By exclusion, not by extension: the evidence entry is the one that is not the HTML
  // report, whatever naming scheme produced it. Keying on ".json" made this line throw
  // rather than fail when the entry was renamed, which hides every assertion after it.
  const evIdx = evEntryEdit.bundle.manifest.findIndex((m: any) => !String(m?.filename ?? "").endsWith(".html"));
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

  // ── Names, and the procedure the report prints ──────────────────────────────
  console.log("\n=== the manifest attests what a recipient can actually reproduce ===");
  // Read through String(): a rename must make these assertions FAIL, not throw, or one
  // renamed field silently deletes the coverage of everything below it.
  const rawNames = forensicArtifactNames(bundle.offenseId, bundle.createdAt) as Record<string, string>;
  const names = {
    baseFilename: String(rawNames.baseFilename ?? ""),
    bundleFile: String(rawNames.bundleFile ?? ""),
    reportFile: String(rawNames.reportFile ?? ""),
    bothFile: String(rawNames.bothFile ?? ""),
    evidenceSection: String(rawNames.evidenceSection ?? ""),
  };
  const manifestNames = bundle.manifest.map((m) => m.filename);
  ok(manifestNames.includes(names.evidenceSection) && manifestNames.includes(names.reportFile),
    `manifest lists ${names.evidenceSection} and ${names.reportFile}`);
  // The bundle JSON carries the manifest, so it cannot be one of its entries. Naming an
  // entry after it made the printed recipe resolvable and WRONG: a recipient hashing
  // the delivered file got a mismatch on an authentic bundle, i.e. a forgery verdict on
  // genuine chain-of-custody evidence.
  ok(!manifestNames.includes(names.bundleFile),
    "the delivered bundle JSON is NOT claimed as a manifest entry (it carries the manifest)");
  ok(names.evidenceSection.startsWith(names.bundleFile + "#/"),
    "the evidence entry is named as a section of that file, not as a file of its own");

  const jsonOut = buildForensicExportResponse(bundle, bundleJson, reportHtml, "json");
  const htmlOut = buildForensicExportResponse(bundle, bundleJson, reportHtml, "html");
  ok(jsonOut.filename === names.bundleFile, "format=json is delivered as the bundle JSON");
  ok(htmlOut.filename === names.reportFile, "format=html is delivered under its manifest filename");

  console.log("\n=== executing the report's printed procedure on the delivered bytes ===");
  // This is the check the previous round could not fail: it re-derived the payload
  // instead of starting from what the download hands over. Start from the delivered
  // files only, exactly as a recipient does, and resolve EVERY manifest entry.
  const onDisk: Record<string, string> = { [jsonOut.filename]: jsonOut.body, [htmlOut.filename]: htmlOut.body };
  const NOTHING = "[no such file on the recipient's disk]";
  const held = (n: string) => onDisk[n] ?? NOTHING;
  // Step printed for the ".html" entry: hash the file itself.
  const rpEntry = bundle.manifest.find((m) => m.filename === names.reportFile) ?? { sha256: "", sizeBytes: -1, filename: "", description: "" };
  ok(sha256(held(names.reportFile)) === rpEntry.sha256 && byteLen(held(names.reportFile)) === rpEntry.sizeBytes,
    "the delivered HTML report hashes (and sizes) to its manifest entry");
  // Step printed for the "#/evidence" entry: parse the delivered JSON, re-serialize.
  const f = JSON.parse(onDisk[names.bundleFile] ?? jsonOut.body);
  const evidenceRaw = JSON.stringify(f.evidence, null, 2);
  const evEntry = bundle.manifest.find((m) => m.filename === names.evidenceSection) ?? { sha256: "", sizeBytes: -1, filename: "", description: "" };
  ok(sha256(evidenceRaw) === evEntry.sha256 && byteLen(evidenceRaw) === evEntry.sizeBytes,
    "the printed re-serialization step reproduces the evidence entry's hash AND sizeBytes");
  // And the second binding the report claims for the same bytes.
  ok(sha256(JSON.stringify(f.evidence)) === f.bundle.evidenceHash,
    "evidenceHash === sha256(JSON.stringify(f.evidence)), as the report tells the recipient");
  // Nothing in the manifest may be unreachable from the delivered bytes: every entry is
  // either a delivered file or the one documented section of one. This is the assertion
  // the previous round did not have — it re-derived the payload from `jsonOut.body`
  // instead of hashing what the recipient holds under the name the entry gives, so a
  // manifest entry naming a delivered file whose bytes it does not cover read as green.
  let unreachable = 0;
  for (const m of bundle.manifest) {
    const bytes = m.filename === names.evidenceSection && names.evidenceSection !== "" ? evidenceRaw : held(m.filename);
    if (sha256(bytes) !== m.sha256 || byteLen(bytes) !== m.sizeBytes) unreachable++;
  }
  ok(unreachable === 0, "every manifest entry resolves, by the printed procedure, to matching bytes and size");

  console.log("\n=== the report's printed verification recipe is followable ===");
  ok(reportHtml.includes(names.reportFile), "the report names itself by its manifest/download filename");
  ok(reportHtml.includes(names.bundleFile), "the report names the delivered bundle JSON");
  ok(reportHtml.includes(names.evidenceSection), "the report names the evidence manifest entry");
  ok(/JSON\.stringify\(f\.evidence, null, 2\)/.test(reportHtml),
    "the report prints the re-serialization step, so the evidence entry can be reproduced");
  ok(!/filename report_ \+ offense id/.test(reportHtml),
    "the report no longer instructs the recipient to look for a file no export produces");
  ok(!new RegExp(`${names.bundleFile.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s+\\(the signed bundle JSON\\)\\s*\\n`).test(reportHtml),
    "the report does not present the delivered JSON as a hashable manifest entry");

  console.log("\n=== a bundle taken from the delivery path verifies end to end ===");
  const deliveredCheck = await verifyBundleIntegrity(jsonOut.body, htmlOut.body);
  ok(deliveredCheck.valid && deliveredCheck.issues.length === 0,
    "verifyBundleIntegrity accepts exactly the bytes the download route sends");
  ok(Array.isArray(deliveredCheck.notes), "the verdict carries a notes channel separate from issues");
  ok(notesOf(deliveredCheck).length === 0,
    "and reports no format note for a bundle this build produced");

  console.log("\n=== the 'both' envelope tells the recipient how to name each file ===");
  const bothOut = buildForensicExportResponse(bundle, bundleJson, reportHtml, "both");
  const bothBody = JSON.parse(bothOut.body);
  ok(bothOut.filename === names.bothFile, "the combined envelope has its own filename");
  ok(bothBody.bundleFilename === names.bundleFile && bothBody.reportFilename === names.reportFile &&
     bothBody.evidenceManifestEntry === names.evidenceSection,
    "it names each embedded artifact and the manifest entry covering the evidence");
  ok(bothBody.jsonPackage === jsonOut.body && bothBody.htmlReport === htmlOut.body,
    "the embedded artifacts are the delivered files verbatim");
  // The envelope's own instruction, executed: save each file, then run the two checks.
  const bothDisk: Record<string, string> = { [bothBody.bundleFilename]: bothBody.jsonPackage, [bothBody.reportFilename]: bothBody.htmlReport };
  const savedAs = (n: string) => bothDisk[n] ?? '{"evidence":null}';
  ok(sha256(savedAs(names.reportFile)) === rpEntry.sha256,
    "saving htmlReport under reportFilename and hashing it matches its manifest entry");
  ok(sha256(JSON.stringify(JSON.parse(savedAs(names.bundleFile)).evidence, null, 2)) === evEntry.sha256,
    "and the same re-serialization step on the saved jsonPackage matches the evidence entry");
  const bothCheck = await verifyBundleIntegrity(bothBody.jsonPackage, bothBody.htmlReport);
  ok(bothCheck.valid, "the artifacts embedded in the combined envelope verify");

  console.log("\n=== BOTH halves of the filename are defanged before a header ===");
  // Both reach Content-Disposition. Sanitizing only the id left the timestamp half
  // injectable, and `forensicArtifactNames` is exported API over an arbitrary bundle,
  // so neither half may rely on its caller.
  const hostile = forensicArtifactNames('off"1\r\nX-Injected: 1', '2026" \r\nX-Injected: 1zzzzzzzzzzzzz');
  const hostileNames = [hostile.baseFilename, hostile.bundleFile, hostile.reportFile, hostile.bothFile, hostile.evidenceSection];
  ok(hostileNames.every((n) => !/["\r\n]/.test(n)),
    "quotes and CRLF are stripped out of every name, from BOTH the id and the timestamp");
  ok(hostileNames.every((n) => /^[a-zA-Z0-9._#/-]+$/.test(n)),
    "and nothing but filename-safe characters survives (plus the '#/' section marker)");
  const idOnly = forensicArtifactNames('off"1', "2026-08-18T02:14:33.000Z");
  ok(idOnly.bundleFile === "forensic_off_1_2026-08-18T02-14-33.json",
    "a real ISO-8601 timestamp is untouched by the added defang (no name churn)");

  // ── Bundles produced by earlier builds ──────────────────────────────────────
  // A verifier that calls an authentic artifact forged is worse than no verifier: it
  // destroys the artifact's evidentiary value. Every bundle already exported and held
  // as evidence carries an earlier manifest naming scheme and an earlier build's report
  // bytes. Both must still verify, and a tampered one in that format must still fail.
  //
  // Built here by re-countersigning a real bundle under an older scheme, which is
  // exactly the shape a real old bundle has: the envelope signature and the
  // countersignature are format-independent, only the manifest's filenames and the
  // report's rendered text moved.
  console.log("\n=== bundles from earlier builds verify (backward compatibility) ===");
  // Round three: the bundle key is HKDF-derived from the master (a recipient
  // verifying a bundle must never need FIELD_ENCRYPTION_KEY itself), so the
  // stand-in "older build" signs with the same derived key.
  const { hkdfSync } = await import("crypto");
  const SIGN_KEY = Buffer.from(hkdfSync("sha256", process.env.FIELD_ENCRYPTION_KEY ?? process.env.SESSION_SECRET!, "", "exsiem-forensic-bundle-v1", 32));
  const countersign = (signatureB64: string, manifest: unknown) =>
    createHmac("sha256", SIGN_KEY)
      .update(sha256(JSON.stringify({ signatureB64, manifest })), "utf8")
      .digest("base64");

  // An earlier build's report: same signed evidence, different rendered bytes. Anchored
  // on `</body>` rather than on any of the report's prose, so rewording the printed
  // procedure — which is exactly what happens between builds — cannot silently turn this
  // stand-in into a no-op and hollow out the backward-compatibility block below it.
  const olderBuildReport = reportHtml.replace("</body>", "<!-- rendered by an earlier build -->\n</body>");
  ok(olderBuildReport !== reportHtml, "the stand-in for an earlier build's renderer differs from this build's");

  const legacySchemes: Array<{ label: string; evidence: string; report: string }> = [
    // bebeb2d..443f645^ — entries named after the offense id alone.
    { label: "evidence_<id>.json / report_<id>.html", evidence: `evidence_${bundle.offenseId}.json`, report: `report_${bundle.offenseId}.html` },
    // 443f645 — the evidence entry took the delivered bundle JSON's own name.
    { label: "the delivered bundle JSON's own name", evidence: names.bundleFile, report: names.reportFile },
  ];

  for (const scheme of legacySchemes) {
    const old = JSON.parse(bundleJson);
    old.bundle.manifest = [
      { filename: scheme.evidence, description: "Complete evidence payload (JSON)", sizeBytes: byteLen(evidenceRaw), sha256: sha256(evidenceRaw) },
      { filename: scheme.report, description: "Human-readable HTML forensic report", sizeBytes: byteLen(olderBuildReport), sha256: sha256(olderBuildReport) },
    ];
    old.bundle.manifestSignatureB64 = countersign(old.bundle.signatureB64, old.bundle.manifest);
    const oldJson = JSON.stringify(old, null, 2);

    const ov = await verifyBundleIntegrity(oldJson, olderBuildReport);
    ok(ov.valid && ov.issues.length === 0,
      `[${scheme.label}] an authentic earlier-build bundle still verifies (issues: ${JSON.stringify(ov.issues)})`);
    ok(notesOf(ov).length > 0, `[${scheme.label}] and the verdict says it came from an earlier build`);
    ok(!notesOf(ov).concat(ov.issues).some((s) => /(was|were) altered|forged|TAMPERED|does not match the signed bundle/.test(s)),
      `[${scheme.label}] with no claim of forgery anywhere in the verdict`);
    ok((await verifyBundleIntegrity(oldJson)).valid, `[${scheme.label}] JSON-only verify of an earlier-build bundle`);

    // …and every tamper this verifier exists to catch still fails in that format.
    const oldForged = olderBuildReport.replace("Suspected credential theft", "Routine password reset");
    const t1 = await verifyBundleIntegrity(oldJson, oldForged);
    ok(!t1.valid && t1.issues.some((i) => /Manifest hash mismatch for /.test(i)),
      `[${scheme.label}] a rewritten report is caught by its (earlier-named) manifest entry`);
    const t2src = JSON.parse(oldJson); t2src.evidence.offense.title = "changed";
    ok(!(await verifyBundleIntegrity(JSON.stringify(t2src, null, 2), olderBuildReport)).valid,
      `[${scheme.label}] rewritten evidence is still caught`);
    const t3src = JSON.parse(oldJson);
    t3src.bundle.manifest[1].sha256 = sha256(oldForged);
    t3src.bundle.manifest[1].sizeBytes = byteLen(oldForged);
    const t3 = await verifyBundleIntegrity(JSON.stringify(t3src, null, 2), oldForged);
    ok(!t3.valid && t3.issues.some((i) => /Manifest countersignature is invalid/.test(i)),
      `[${scheme.label}] a rewritten report re-listed in the manifest is still caught`);
    const t4src = JSON.parse(oldJson); delete t4src.bundle.manifestSignatureB64;
    const t4 = await verifyBundleIntegrity(JSON.stringify(t4src, null, 2), olderBuildReport);
    ok(!t4.valid && t4.issues.some((i) => /manifestSignatureB64/.test(i)),
      `[${scheme.label}] the countersignature downgrade still fails closed`);
    const t5src = JSON.parse(oldJson); t5src.bundle.createdBy = "someone-else";
    ok(!(await verifyBundleIntegrity(JSON.stringify(t5src, null, 2), olderBuildReport)).valid,
      `[${scheme.label}] rewritten attribution is still caught`);
  }

  console.log("\n=== the earlier-name fallback is not an attack surface ===");
  // The lookup may fall back only to names that are INSIDE the countersigned manifest,
  // so an attacker cannot rename their way to a weaker comparison.
  const renamed = JSON.parse(bundleJson);
  renamed.bundle.manifest[evIdx].filename = `evidence_${bundle.offenseId}.json`;
  const rn = await verifyBundleIntegrity(JSON.stringify(renamed, null, 2), reportHtml);
  ok(!rn.valid && rn.issues.some((i) => /Manifest countersignature is invalid/.test(i)),
    "renaming an entry to an earlier scheme breaks the countersignature");
  const decoy = JSON.parse(bundleJson);
  decoy.bundle.manifest.push({ filename: `report_${bundle.offenseId}.html`, description: "d", sizeBytes: 1, sha256: "0".repeat(64) });
  const dc = await verifyBundleIntegrity(JSON.stringify(decoy, null, 2), reportHtml);
  ok(!dc.valid && dc.issues.some((i) => /Manifest countersignature is invalid/.test(i)),
    "adding a decoy earlier-scheme entry breaks the countersignature");
  // And when the manifest did NOT authenticate the report, the regeneration diff still
  // calls it what it is — the suppression is scoped to authenticated bytes only.
  ok(swap.issues.some((i) => /HTML report does not match/.test(i)),
    "an unauthenticated report mismatch is still reported as an alteration");

  console.log(`\n=== forensic-report-integrity: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
  console.log("✅ The HTML forensic report is now inside the HMAC boundary.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
