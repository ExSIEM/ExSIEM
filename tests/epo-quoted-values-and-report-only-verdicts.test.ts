/**
 * A quoted value is the whole value, and "would be blocked" is not a block.
 *
 * `parseMcAfeeEPO` reads its fields with `["']?([^"'<\s;]+)` — a capture that
 * accepts an opening quote and then forbids whitespace, so it stops at the
 * first space INSIDE the quotes. One instance of that was fixed earlier, for
 * ThreatName ("EICAR test file" had been yielding "EICAR"). The fix stopped
 * there, and the neighbouring captures read fields where a quoted value with
 * spaces is not an edge case but the vendor's ordinary spelling:
 *
 *     ThreatActionTaken="would be blocked"      -> "would"
 *     AnalyzerName="Trellix Endpoint Security"  -> "Trellix"
 *     TargetFileName="C:\Program Files\…\x.exe" -> "C:\Program"
 *
 * The product name is the one that does real damage, because it is not merely
 * displayed — it picks the `source` every downstream rule and dashboard groups
 * by. Verified against this tree before the fix: `AnalyzerName="Trellix
 * Endpoint Security"` filed as `mcafee-epo` while the SAME product written
 * `AnalyzerName="ENS"` filed as `mcafee-ens`. One product, two sources, decided
 * by whether the vendor spelled its name with spaces — and the spaced spelling
 * is the normal one.
 *
 * Separately, and found while checking whether the classifier had more of the
 * same: `/viruscan/` with one `s` cannot match "VirusScan", and `vse\b` does
 * not occur in the product name either, so the `mcafee-vse` branch was
 * unreachable and every VirusScan Enterprise record fell through to the generic
 * `mcafee-epo`. The entry guard in the same file spells it with both `s`s,
 * which is what makes it a typo rather than a decision.
 *
 * Usage: npx tsx tests/epo-quoted-values-and-report-only-verdicts.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const P = (l: string): any => { try { return parseLogLine(l); } catch { return null; } };

console.log("\nePO: quoted values with spaces, and verdicts that did not happen\n");

const EPO = (o: Record<string, string>) =>
  `<134>2026 Aug 24 09:05:00 epo01 EPOEvents: ` +
  Object.entries(o).map(([k, v]) => `${k}="${v}"`).join(" ");

// ── 1. The product name survives its own spaces, and decides the source ──────
//
// Each product is asserted in BOTH spellings the vendor uses. The pair is the
// point: before the fix the two spellings of one product produced two different
// `source` values, so this cannot pass by accident.
const PRODUCTS: Array<[string, string, string]> = [
  ["Endpoint Security", "Trellix Endpoint Security", "mcafee-ens"],
  ["Endpoint Security", "ENS", "mcafee-ens"],
  ["VirusScan Enterprise", "McAfee VirusScan Enterprise", "mcafee-vse"],
  ["VirusScan Enterprise", "VirusScan Enterprise", "mcafee-vse"],
  ["EDR", "Trellix EDR", "trellix-edr"],
  ["DLP", "McAfee DLP Endpoint", "trellix-dlp"],
  ["Network Security", "McAfee Network Security Manager", "trellix-nsm"],
  ["HIPS", "Host Intrusion Prevention", "mcafee-hips"],
  ["Web Gateway", "McAfee Web Gateway", "mcafee-mwg"],
  ["Application Control", "McAfee Application Control", "mcafee-ac"],
  ["Application Control", "Solidcore", "mcafee-ac"],
];
for (const [product, spelling, want] of PRODUCTS) {
  const r = P(EPO({ ThreatName: "EICAR test file", ThreatActionTaken: "Deleted",
                    SourceHostName: "WKS-14", AnalyzerName: spelling }));
  ok(r?.source === want,
    `1: ${product} spelled ${JSON.stringify(spelling)} files as ${want} (got ${JSON.stringify(r?.source)})`);
}

// ── 2. A verdict the product did not carry out is not stated as one ──────────
//
// "would be blocked" is ENS reporting what it WOULD have done in observe mode.
// Nothing was blocked. The canonical action column answers "was this stopped?",
// so for these it answers nothing — while the vendor's exact words stay visible
// in the message, which is where an analyst reads what the product said.
for (const verdict of ["would be blocked", "would be cleaned", "would be deleted"]) {
  const r = P(EPO({ ThreatName: "Generic Trojan", ThreatActionTaken: verdict,
                    SourceHostName: "WKS-14", AnalyzerName: "ENS" }));
  ok(r?.action == null,
    `2: ${JSON.stringify(verdict)} states NO verdict — nothing was blocked ` +
    `(got action=${JSON.stringify(r?.action)})`);
  ok(typeof r?.message === "string" && r.message.includes(verdict),
    `2: …and the vendor's own words are still in the message (got ${JSON.stringify(r?.message)})`);
}
// The counterpart: a verdict the product DID carry out is still stated. Without
// this, "return undefined always" would satisfy the block above.
{
  const r = P(EPO({ ThreatName: "Exploit CVE-2021-44228", ThreatActionTaken: "blocked",
                    SourceHostName: "SRV-09", AnalyzerName: "ENS" }));
  ok(r?.action === "block", `2: a real block is still a block (got ${JSON.stringify(r?.action)})`);
}

// ── 3. Values with spaces arrive whole ───────────────────────────────────────
{
  const path = "C:\\Program Files\\Acme Reader\\eicar.com";
  const r = P(EPO({ ThreatName: "EICAR test file", ThreatActionTaken: "Deleted",
                    SourceHostName: "WKS-14", TargetFileName: path, AnalyzerName: "ENS" }));
  ok(typeof r?.message === "string" && r.message.includes(path),
    `3: a Windows path containing spaces is not cut at the first one ` +
    `(got ${JSON.stringify(r?.message)})`);
  ok(typeof r?.message === "string" && r.message.includes("EICAR test file"),
    `3: the threat name keeps its spaces too — the fix that came first still holds`);
}
// A display name with a space is the same shape in the user column.
{
  const r = P(EPO({ ThreatName: "Generic Trojan", ThreatActionTaken: "Deleted",
                    SourceHostName: "WKS-14", TargetUserName: "CORP\\John Doe", AnalyzerName: "ENS" }));
  ok(r?.user === "CORP\\John Doe" || r?.user === "John Doe",
    `3: a quoted user with a space is not truncated (got ${JSON.stringify(r?.user)})`);
}

// ── 4. Unquoted KV records are untouched ─────────────────────────────────────
//
// The change only widens what a QUOTED value may contain. ePO's KV-style
// records carry bare values, and those must match exactly as before — the
// whole risk of a three-branch alternation is that it changes the bare case.
{
  const kv = `<134>2026 Aug 24 09:05:00 epo01 EPOEvents: ThreatName=EICAR ThreatActionTaken=Deleted SourceHostName=WKS-14 AnalyzerName=ENS TargetFileName=C:\\Temp\\eicar.com`;
  const r = P(kv);
  ok(r?.source === "mcafee-ens", `4: bare KV still classifies (got ${JSON.stringify(r?.source)})`);
  ok(r?.hostname === "WKS-14", `4: bare KV hostname unchanged (got ${JSON.stringify(r?.hostname)})`);
  ok(typeof r?.message === "string" && r.message.includes("C:\\Temp\\eicar.com"),
    `4: bare KV file path unchanged (got ${JSON.stringify(r?.message)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a quoted value is the whole value, and an observation is not an enforcement");
