/**
 * The field that DECIDES the event must survive parsing.
 *
 * Correlation rules match on `message` and the typed columns. A parser that
 * claims a record and drops its deciding field produces a log that looks fine,
 * reads fine, and cannot be detected on. The fidelity audit
 * (tools/audit-parser-fidelity.ts) finds candidates; this pins the ones that
 * were confirmed and fixed, using the REAL corpus lines.
 *
 * Each case below was a different failure, not one bug repeated:
 *
 *   • cortex-xdr — a genuine LOGIC bug. `obj.alert_category || obj.action`
 *     short-circuits on alert_category ("Malware"), so obj.action ("BLOCKED")
 *     was never read and a PREVENTED attack was not marked blocked.
 *   • Trellix ePO — a REGEX bug. The capture `["']?([^"'<\s;]+)` stops at the
 *     first space, so ThreatName="EICAR test file" yielded "EICAR".
 *   • Windows 4625 — Status/SubStatus never emitted. Those codes are the
 *     difference between a spray (0xC000006A), user enumeration (0xC0000064)
 *     and a lockout (0xC0000234).
 *   • Cisco IDS / Trellix DLP — the block-vs-allow verdict absent entirely.
 *   • Twistlock — obj.msg is PROSE; the literal command is in audits[].command.
 *   • Trellix ATD — the malware family attribution dropped.
 *
 * Run:  npx tsx tests/parser-discriminator-fidelity.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));

/** Everything a rule can read — the same surface the audit checks. */
const readable = (p: any) => [
  p?.message, p?.action, p?.application, p?.user, p?.hostname,
  JSON.stringify(p?.fields ?? {}), (p?.iocs ?? []).join(" "),
].filter(Boolean).join(" ");

async function main() {
  const { parseLogLine } = await import("../server/logParsers.ts");

  // Pull the real corpus line for a label.
  const dir = join(here, "fixtures", "parser-corpus");
  const byLabel = new Map<string, string>();
  for (const f of readdirSync(dir).filter(x => x.endsWith(".json"))) {
    let entries: any[];
    try { entries = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    if (!Array.isArray(entries)) continue;
    for (const e of entries) if (e?.label && e?.line && !byLabel.has(e.label)) byLabel.set(e.label, e.line);
  }

  const CASES: Array<{ label: string; must: string; why: string }> = [
    { label: "cortex-xdr", must: "block",   // normalised downstream to "block"
      why: "cortex-xdr marks a BLOCKED alert as blocked — `alert_category || action` short-circuited on \"Malware\", so obj.action was never read and a prevented attack looked like one that succeeded" },
    { label: "trellix-epo-threat", must: "EICAR test file",
      why: "the FULL quoted threat name survives — the capture stopped at the first space, turning \"EICAR test file\" into \"EICAR\", which matches nothing and reads as a different threat" },
    { label: "parseWindowsLogonJson", must: "0xc000006a",
      why: "4625 carries its SubStatus — the code separating a password spray (0xC000006A) from user enumeration (0xC0000064) from a lockout" },
    { label: "parseCiscoIdsB239Json", must: "Blocked",
      why: "the IPS inline_result survives — without it a PREVENTED intrusion is indistinguishable from one that got through" },
    { label: "trellix-dlp-json", must: "locked",   // "Blocked" lowercased into action
      why: "the DLP ActionTaken survives — a rule asking whether the exfiltration was actually stopped had nothing to read" },
    { label: "twistlock", must: "nc -e /bin/sh",
      why: "the literal reverse-shell command survives — obj.msg is prose about it, and the command itself sat unread in audits[].command" },
    { label: "parseTrellixATDJson", must: "GenericRXAA-AA",
      why: "the sandbox's malware family attribution survives — what the verdict actually identified" },
  ];

  console.log("\n=== the deciding field survives, on the real corpus line ===");
  for (const c of CASES) {
    const line = byLabel.get(c.label);
    if (!line) { ok(false, `corpus line for ${c.label} is present (it is what makes this a test rather than an assertion)`); continue; }
    let p: any = null;
    try { p = (parseLogLine as any)(line); } catch { /* fall through */ }
    if (!p) { ok(false, `${c.label} still parses the line`); continue; }
    ok(readable(p).toLowerCase().includes(c.must.toLowerCase()), c.why);
  }

  console.log("\n=== a value that is genuinely absent is NOT invented ===");
  // The Defender XDR record carries "threatName":null. There is no name to
  // preserve; writing the word "null" into the message to satisfy the audit
  // would be strictly worse than the finding it silenced.
  const dx = byLabel.get("parseMSDefenderXDRJson");
  if (dx) {
    const p: any = (parseLogLine as any)(dx);
    ok(!!p, "the Defender XDR line still parses");
    ok(p && !/\bnull\b/i.test(String(p.message ?? "")),
      "…and its message does NOT contain the literal \"null\" — the source field IS null, so the remaining audit finding is a false positive and is left standing rather than papered over");
  }

  console.log(`\nparser-discriminator-fidelity: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("Every confirmed discriminator reaches something a rule can match.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
