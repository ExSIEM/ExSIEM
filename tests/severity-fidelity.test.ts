/**
 * A critical event graded `info` sits below every alerting threshold.
 *
 * `level` is the first thing every alert rule, dashboard and digest filters
 * on. A parser that grades a stated-critical record as `info` does not drop
 * it — the row is there, searchable, complete. It is simply never surfaced,
 * and nothing distinguishes it from the noise it was filed among.
 *
 * Found by an invariant sweep, not by reading parsers: flag any corpus line
 * whose raw text declares critical/high severity while the parsed result comes
 * out `info` or `debug`. Run over the whole corpus that reported 375 hits —
 * but 370 of those were machine-generated gate probes carrying a synthetic
 * `severity=high`, which says nothing about how the vendor really behaves.
 * Restricted to REAL vendor records the count was five, and all five were
 * genuine. The filtering matters: acting on 375 would have meant editing
 * hundreds of parsers on the authority of a fixture generated from their own
 * gates, which proves nothing.
 *
 * Five records, five distinct causes:
 *
 *   • Juniper SRX hyphenates it — `threat-severity=HIGH` — so no `severity=`
 *     matcher sees it. Worse, the IDP attack log was rendered as a routine
 *     flow close, discarding the attack name and the IPS verdict too.
 *   • Aqua names it `vendor_severity` on vulnerability records.
 *   • Tenable emits the WORD ("critical") where the parser ran parseInt.
 *   • Armis scores risk 0-10 against a threshold written for 0-100.
 *   • Chef InSpec puts the outcome on `controls[].results[].status`, so
 *     counting `controls[].status` found zero of everything.
 *
 * Run:  npx tsx tests/severity-fidelity.test.ts
 *
 * Stump Industries, LLC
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

async function main() {
  const { parseLogLine } = await import("../server/logParsers.ts");

  const dir = join(here, "fixtures", "parser-corpus");
  const byLabel = new Map<string, string>();
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let entries: any[];
    try { entries = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    if (!Array.isArray(entries)) continue;
    for (const e of entries) if (e?.label && e?.line && !byLabel.has(e.label)) byLabel.set(e.label, e.line);
  }

  console.log("\n=== a record that declares critical/high is not graded info ===");
  const CASES: Array<{ label: string; parser: string; level: string; contains?: string; why: string }> = [
    { label: "juniper-srx-idp-attack", parser: "juniper-srx", level: "error", contains: "HTTP:SQL:INJECTION",
      why: "Juniper HYPHENATES it (`threat-severity=HIGH`), so no `severity=` matcher sees it — and the IDP attack log was rendered as a routine flow close, so the attack name and the IPS verdict went with it" },
    { label: "parseAquaRuntimeJson", parser: "parseAquaRuntimeJson", level: "error",
      why: "Aqua names it `vendor_severity` on vulnerability records, so CVE-2024-3094 — the xz backdoor — was graded info" },
    { label: "tenable-cloud-vuln-critical", parser: "tenable-cloud", level: "error", contains: "[critical]",
      why: "Tenable emits the WORD \"critical\" and the parser ran parseInt on it, so a regreSSHion RCE finding was graded info and said so in its own message" },
    { label: "iot-armis", parser: "parseArmisPlatformJson", level: "error",
      why: "Armis scores risk 0-10 against a 70/40 threshold written for 0-100, so EVERY Armis alert graded info — a medical device contacting an unknown external host at risk 9.1 included" },
    { label: "chef-inspec-json", parser: "chef-inspec-json", level: "error", contains: "1 failed",
      why: "InSpec puts the outcome on `controls[].results[].status`; counting `controls[].status` found zero of everything, so a FAILED high-severity CIS control reported \"0 failed, 0 passed\"" },
  ];
  for (const c of CASES) {
    const line = byLabel.get(c.label);
    if (!line) { ok(false, `corpus line "${c.label}" is present`); continue; }
    let p: any = null;
    try { p = (parseLogLine as any)(line); } catch { /* fall through */ }
    if (!p) { ok(false, `${c.label} still parses`); continue; }
    if (p.parserUsed !== c.parser) { ok(false, `${c.label} still routes to ${c.parser} (got ${p.parserUsed})`); continue; }
    ok(p.level === c.level, `${c.parser}: ${c.why}  [level=${p.level}]`);
    if (c.contains) {
      ok(String(p.message).includes(c.contains),
        `…and the message carries "${c.contains}" — the grade is only half of it; an analyst has to be able to READ what happened  [msg: ${String(p.message).slice(0, 90)}]`);
    }
  }

  console.log("\n=== a stated severity beats a derived score, and the scale is per-product ===");
  {
    const armis = (o: Record<string, unknown>) => (parseLogLine as any)(JSON.stringify({
      armis_version: "2.1", device_id: "d-901", activity_uuid: "a-77",
      device_category: "Medical", alert_id: "ar-55", timestamp: "2026-08-03T10:00:00Z", ...o,
    }));
    ok(armis({ risk_score: 9.1 })?.level === "error",
      "risk 9.1 on a 0-10 scale is error — the shared 70/40 threshold could never be reached, so this was info");
    ok(armis({ risk_score: 1.0 })?.level === "info",
      "…and risk 1.0 is still info: the scale was corrected, not the threshold removed");
    ok(armis({ risk_score: 1.0, severity: "critical" })?.level === "error",
      "…and an explicit `severity: critical` OVERRIDES a low score — the vendor already made the judgement, and re-deriving it from a number can only disagree with it");
    ok(armis({ risk_score: 9.9, severity: "low" })?.level === "info",
      "…in both directions: a stated `low` wins over a high score, because guessing against an explicit statement is what caused this class of bug");
  }

  console.log("\n=== Tenable: both the numeric id and the bare word are read ===");
  {
    const tenable = (sev: Record<string, unknown>) => (parseLogLine as any)(JSON.stringify({
      asset: { uuid: "u1", hostname: "web-04.corp.example", ipv4: "10.20.30.44" },
      plugin: { id: 189102, name: "OpenSSH < 9.8p1 RCE (regreSSHion)", family: "Misc." },
      state: "OPEN", port: { port: 22, protocol: "TCP" }, ...sev,
    }));
    // The real corpus record carries BOTH severity_id and severity, so it
    // exercises only the id path. A record with the WORD alone is what the
    // name map exists for, and without this case reverting the map passed.
    const wordOnly: any = tenable({ severity: "critical" });
    ok(wordOnly?.level === "error" && String(wordOnly.message).includes("[critical]"),
      "a finding carrying only the WORD \"critical\" is graded error — parseInt(\"critical\") is NaN, which `|| 0` turned into info");
    const bothFields: any = tenable({ severity: "critical", severity_id: 4 });
    ok(bothFields?.level === "error",
      "…and the documented export shape, which carries BOTH the word and the id, is graded from the id");
    // A record with severity_id and NO severity is declined by the gate, which
    // requires `severity` to be present. That is recorded rather than "fixed":
    // there is no evidence Tenable emits that shape, and widening an acceptance
    // gate on a guess is how parsers end up claiming other vendors' records.
    const idOnly: any = tenable({ severity_id: 4 });
    ok(idOnly === null || idOnly?.parserUsed !== "tenable-cloud",
      "…and a record with severity_id but no severity is NOT claimed — documented, not fixed, because no evidence says Tenable emits it and widening a gate on a guess is how parsers start stealing other vendors' logs");
    const lowWord: any = tenable({ severity: "info" });
    ok(lowWord?.level === "info",
      "…and the map is a mapping, not a blanket promotion: \"info\" stays info");
  }

  console.log("\n=== the InSpec outcome is read where InSpec puts it ===");
  {
    const inspec = (results: any[], sev: string) => (parseLogLine as any)(JSON.stringify({
      platform: { name: "ubuntu", release: "22.04" }, version: "5.22.0",
      profiles: [{ name: "p", controls: [{ id: "c-1", title: "t", tags: { severity: sev }, results }] }],
    }));
    const failedHigh: any = inspec([{ status: "failed", code_desc: "x" }], "high");
    ok(failedHigh?.level === "error" && String(failedHigh.message).includes("1 failed"),
      "a control whose only result FAILED counts as one failure, graded on its own `high` tag");
    const passed: any = inspec([{ status: "passed", code_desc: "x" }], "high");
    ok(passed?.level === "info" && String(passed.message).includes("0 failed"),
      "…and a control that PASSED is info even though it is tagged high — the tag rates the control, not the outcome, and grading a clean run as error would make a passing benchmark page someone");
    const mixed: any = inspec([{ status: "passed" }, { status: "failed" }], "medium");
    ok(mixed?.level === "warn" && String(mixed.message).includes("1 failed"),
      "…and a control with ANY failed result counts as failed, which is InSpec's own rule");
  }

  console.log("\n=== corpus-wide: real vendor records are not graded below what they declare ===");
  {
    const lines: Array<{ label: string; line: string }> = [];
    for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
      let entries: any[];
      try { entries = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
      if (!Array.isArray(entries)) continue;
      // Machine-generated gate probes carry a synthetic `severity=high` that
      // tells us nothing about the vendor. Including them turned 5 findings
      // into 375 and would have meant editing hundreds of parsers on the
      // authority of a fixture built from their own gates.
      for (const e of entries) if (e?.line && !/^gen-/.test(e.label ?? "")) lines.push({ label: e.label ?? "?", line: e.line });
    }
    const DECLARES = /"?(?:severity|sev|priority|risk_level|alert_severity|severity_level|threat-severity|vendor_severity)"?\s*[=:]\s*"?(?:critical|high)\b/i;
    const offenders: string[] = [];
    for (const { label, line } of lines) {
      let p: any; try { p = (parseLogLine as any)(line); } catch { continue; }
      if (!p || !DECLARES.test(line)) continue;
      if (p.level === "info" || p.level === "debug") offenders.push(`${p.parserUsed} (${label})`);
    }
    ok(offenders.length === 0,
      `no real vendor record declaring critical/high is graded info or debug (${lines.length} lines checked)`
      + (offenders.length ? ` — ${[...new Set(offenders)].slice(0, 8).join(", ")}` : ""));
  }

  console.log(`\nseverity-fidelity: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("Severity survives the parse.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
