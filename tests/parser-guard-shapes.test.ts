/**
 * Parser guards that can actually decline, and a trace row that names a person.
 *
 * Two JSON parsers opened with `if (!obj?.x === undefined && …) return null;`.
 * `!obj?.x` is a boolean, a boolean is never `undefined`, so the condition was
 * always false and the guard never declined anything: a record with neither a
 * priority nor a rule id was claimed as Cisco FMC, one with no vulnerability
 * counts at all as InsightVM. The same shape had already been fixed once
 * elsewhere in the pack. Section 1 forbids the shape anywhere under server/.
 *
 * The Exchange Online message-trace CSV parser took the first field with an
 * '@' as the sender. The export's second column is the RFC-5322 MessageId,
 * `<id@host>`, so the user pivot was a Message-ID and the real sender became
 * the "recipient" — the same defect its own comment describes for on-premises
 * MSGTRK rows. Its `subject` was declared and never assigned. Section 3 feeds
 * both documented layouts through and checks who the row names.
 *
 * Usage: npx tsx tests/parser-guard-shapes.test.ts
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseCiscoFMCJson, parseInsightVM } from "../server/parsers/pack16-batch-33-json-parsers-email-security-pam-ide";
import { parseMessageTraceCSV } from "../server/parsers/pack02-sonicwall";
import { parseLogLine } from "../server/logParsers";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

// ── 1. No guard compares a negation to undefined/null ──────────────────────
console.log("\n── 1. `!x === undefined` is always false ──");
const DEAD = /!\s*[A-Za-z_$][\w$?.[\]]*\s*(?:===|!==|==|!=)\s*(?:undefined|null)\b/;
const hits: string[] = [];
const walk = (dir: string) => {
  for (const name of readdirSync(join(ROOT, dir)).sort()) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    const rel = `${dir}/${name}`;
    if (statSync(join(ROOT, rel)).isDirectory()) { walk(rel); continue; }
    if (!name.endsWith(".ts") || name.endsWith(".d.ts") || name.endsWith(".test.ts")) continue;
    readFileSync(join(ROOT, rel), "utf8").split("\n").forEach((line, i) => {
      const code = line.replace(/\/\/.*$/, ""); // a comment may quote the shape when explaining the fix
      if (DEAD.test(code)) hits.push(`${rel}:${i + 1}: ${line.trim().slice(0, 110)}`);
    });
  }
};
walk("server");
ok(hits.length === 0, `no server source compares a negated expression to undefined/null${hits.length ? ":\n    " + hits.join("\n    ") : ""}`);

// ── 2. The two guards decline what their header comments say they need ─────
console.log("\n── 2. Cisco FMC and InsightVM guards are live ──");
const fmcBase = { eventType: "Intrusion Event", srcIp: "203.0.113.7", dstIp: "10.0.0.5", classification: "Attempted Admin" };
ok(parseCiscoFMCJson(fmcBase) === null, "FMC: a record with neither priority nor ruleId is declined");
ok(parseCiscoFMCJson({ ...fmcBase, priority: 1 })?.parserUsed === "cisco-fmc-json", "FMC: a record with a priority is claimed");
ok(parseCiscoFMCJson({ ...fmcBase, priority: 0 })?.parserUsed === "cisco-fmc-json", "FMC: priority 0 is a priority (not a missing one)");
ok(parseCiscoFMCJson({ ...fmcBase, ruleId: 2019401 })?.parserUsed === "cisco-fmc-json", "FMC: a record with a ruleId is claimed");
const vmBase = { id: "s1", type: "site-scan", status: "finished", assets: 12 };
ok(parseInsightVM(vmBase) === null, "InsightVM: a record with no vulnerability counts is declined");
ok(parseInsightVM({ ...vmBase, vulnerabilities: { critical: 2, severe: 5, moderate: 9 } })?.level === "error", "InsightVM: critical > 0 is claimed at error");
ok(parseInsightVM({ ...vmBase, vulnerabilities: { severe: 0 } })?.level === "info", "InsightVM: a severe count alone is enough to claim");

// ── 3. The trace row names the sender, the recipient and the subject ───────
console.log("\n── 3. Exchange Online message trace names a person, not a Message-ID ──");
const standard = '"contoso.onmicrosoft.com","<abc@contoso.com>","2026-08-03T10:00:00","jsmith@contoso.com","partner@external-vendor.com","Q3 numbers","Delivered","10.0.0.9","203.0.113.9","53211"';
const alternate = 'jsmith@contoso.com,partner@external-vendor.com,2026-08-03T10:00:00,Delivered,Q3 numbers,<abc@contoso.com>,203.0.113.9';
for (const [name, row] of [["standard", standard], ["alternate", alternate]] as const) {
  const r: any = parseMessageTraceCSV(row);
  ok(!!r && r.parserUsed === "messagetrace-csv", `${name}: the row is claimed by messagetrace-csv`);
  ok(r?.user === "jsmith@contoso.com", `${name}: the user pivot is the sender, not the Message-ID (got ${r?.user})`);
  ok(/to: partner@external-vendor\.com/.test(String(r?.message)), `${name}: the recipient is the recipient (got ${r?.message})`);
  ok(/subj: "Q3 numbers"/.test(String(r?.message)), `${name}: the subject is carried (got ${r?.message})`);
  ok(r?.sourceIp === "203.0.113.9", `${name}: the FromIP column is the source (got ${r?.sourceIp})`);
}
const routed: any = parseLogLine(standard);
ok(routed?.parserUsed === "messagetrace-csv" && routed?.user === "jsmith@contoso.com", `through the dispatcher the same row still routes to messagetrace-csv with the sender as user (got ${routed?.parserUsed}/${routed?.user})`);

console.log(`\n  Parser guard shapes: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n  - " + fails.join("\n  - ")); process.exit(1); }
