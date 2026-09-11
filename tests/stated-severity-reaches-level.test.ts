/**
 * When a product grades its own record, that grade decides the level.
 *
 * `action` is the verdict column; `level` is the severity column. Two parsers
 * parsed the vendor's own grade and then did not use it.
 *
 * PAN-OS grades every THREAT record critical / high / medium / low /
 * informational. parsePaloAlto read that column, validated it against the
 * vendor's vocabulary, wrote it to `fields.statedSeverity` — and then graded the
 * record with `logType === "THREAT" ? "error" : "info"`. url-filtering and
 * WildFire verdicts ARE threat records, and are the highest-volume thing a Palo
 * Alto firewall emits, so a user reading a news site came out at the same level
 * as a blocked Struts RCE. Four of the seven PAN-OS threat records in the corpus
 * are marked `informational`; all seven were `error`.
 *
 * parseArcherRSA was worse in a quieter way: it matched `severity=` into a local
 * and used it for nothing at all — not the level, not the message, not a field.
 * A `critical` GRC finding and a `low` one both arrived as `info`, and the grade
 * was dropped on the way in with nothing downstream able to recover it.
 *
 * The direction matters as much as the change. A severity fix that DEMOTES a
 * serious record is worse than the defect, so assertion 1b pins that nothing
 * PAN-OS calls high or worse ever falls below `error`, and that an unreadable
 * severity column keeps the old grading rather than being assumed benign.
 *
 * Usage: npx tsx tests/stated-severity-reaches-level.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const parse = (line: string) => { try { return parseLogLine(line) as any; } catch { return null; } };

console.log("\nstated severity reaches level\n");

// ── 1. PAN-OS, read from the corpus rather than from a pinned copy ───────────
//
// Every PAN-OS THREAT record the corpus carries is graded against the severity
// the firewall itself stated, so adding a record in a new severity band extends
// the check instead of slipping past it.
const PAN_EXPECT: Record<string, string> = {
  critical: "error", high: "error", medium: "warn", low: "warn", informational: "info",
};
const dir = join(ROOT, "tests/fixtures/parser-corpus");
const seen = new Map<string, number>();
let panRecords = 0;
for (const f of readdirSync(dir).filter((n) => n.endsWith(".json"))) {
  let j: any;
  try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
  for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
    const line = typeof c === "string" ? c : c?.line;
    if (typeof line !== "string") continue;
    const r = parse(line);
    if (r?.parserUsed !== "paloalto") continue;
    const sev = String(r?.fields?.statedSeverity ?? "");
    if (!sev || !(sev in PAN_EXPECT)) continue;
    panRecords++;
    seen.set(sev, (seen.get(sev) ?? 0) + 1);
    ok(r?.level === PAN_EXPECT[sev],
      `1: PAN-OS record the firewall graded ${JSON.stringify(sev)} is level ` +
      `${JSON.stringify(PAN_EXPECT[sev])} (got ${JSON.stringify(r?.level)}) [${f}]`);
  }
}
console.log(`  PAN-OS records graded by the firewall: ${panRecords} ` +
  `(${[...seen].map(([k, n]) => `${k}:${n}`).join(", ")})`);
ok(panRecords >= 6, `1: the corpus still carries PAN-OS records with a stated severity (${panRecords})`);
ok((seen.get("informational") ?? 0) >= 3 && (seen.get("critical") ?? 0) >= 2,
  `1: and covers BOTH directions — informational=${seen.get("informational") ?? 0}, ` +
  `critical=${seen.get("critical") ?? 0} — so this cannot pass by grading everything the same way`);

// ── 1b. The fix may not demote anything serious ──────────────────────────────
//
// A severity change that quiets a real threat is worse than the defect it fixed.
// These are synthetic because the corpus has no high/medium PAN-OS record; the
// point is the floor, not the sample.
const panLine = (sev: string) =>
  `<14>Jul 02 14:23:11 PA-3220 1,2026/07/02 14:23:11,013201001234,THREAT,vulnerability,2561,` +
  `2026/07/02 14:23:11,192.168.1.100,203.0.113.50,10.0.0.1,203.0.113.50,Allow-Web,,,web-browsing,` +
  `vsys1,trust,untrust,ethernet1/2,ethernet1/1,Log-Forwarding,2026/07/02 14:23:11,1,1,54321,443,0,0,` +
  `0x0,tcp,reset-both,"/struts2/action",Apache-Struts-OGNL,any,${sev},client-to-server,1,0x0,US,US,0,,`;
for (const [sev, want] of [["critical", "error"], ["high", "error"], ["medium", "warn"], ["low", "warn"]]) {
  const r = parse(panLine(sev));
  ok(r?.parserUsed === "paloalto", `1b: the ${sev} probe still routes to paloalto (got ${JSON.stringify(r?.parserUsed)})`);
  if (r?.parserUsed !== "paloalto") continue;
  ok(r?.level === want,
    `1b: PAN-OS ${sev} is ${JSON.stringify(want)} — nothing the firewall calls high or worse may ` +
    `fall below error (got ${JSON.stringify(r?.level)})`);
}
// An unparseable severity column must keep the OLD grading, not be assumed benign.
const unreadable = parse(panLine("wat"));
ok(unreadable?.level === "error",
  `1b: a THREAT record whose severity column does not parse stays at error rather than ` +
  `being treated as informational (got ${JSON.stringify(unreadable?.level)})`);

// ── 2. RSA Archer — the grade was read and thrown away ───────────────────────
const archer = (sev: string | null) =>
  `Aug 11 14:22:31 grc01 archer: application=Incident record_id=INC-88214 field_name=Status ` +
  `modified_by=jmalik${sev ? ` severity=${sev}` : ""}`;
for (const [sev, want] of [["critical", "error"], ["high", "warn"], ["low", "info"]]) {
  const r = parse(archer(sev));
  ok(r?.parserUsed === "rsa-archer", `2: the ${sev} probe still routes to rsa-archer (got ${JSON.stringify(r?.parserUsed)})`);
  if (r?.parserUsed !== "rsa-archer") continue;
  ok(r?.level === want,
    `2: an Archer finding marked ${JSON.stringify(sev)} is level ${JSON.stringify(want)} ` +
    `(got ${JSON.stringify(r?.level)})`);
  ok(String(r?.fields?.statedSeverity) === sev,
    `2: …and the grade itself survives in fields.statedSeverity (got ${JSON.stringify(r?.fields?.statedSeverity)})`);
}
const critical = parse(archer("critical")), low = parse(archer("low"));
ok(critical?.level !== low?.level,
  `2: a critical Archer finding does not read like a low one ` +
  `(critical=${critical?.level} low=${low?.level})`);
// No severity in the line is not the same as a benign one.
const noSev = parse(archer(null));
ok(noSev?.parserUsed === "rsa-archer" && noSev?.level === "info",
  `2: an Archer record stating no severity keeps the old default (got ${JSON.stringify(noSev?.level)})`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the grade a product states is the grade the record carries");
