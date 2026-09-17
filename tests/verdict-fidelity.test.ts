/**
 * A verdict outside the canonical vocabulary is a verdict no rule can match.
 *
 * `action` is the outcome column: shipped detection rules key on `block`,
 * `allow`, `detect`, `quarantine`, `fail` and `challenge`. A parser that leaves
 * a vendor's own spelling in place does not lose the row — it is there,
 * searchable, complete — but every rule written against the vocabulary steps
 * straight over it. A blocked attack that reads `Alert_Deny` is, to the
 * detection engine, an event with no outcome at all.
 *
 * Found by an invariant sweep, not by reading parsers: run every real corpus
 * record through `parseLogLine`, take the results whose `action` is NOT one of
 * the six canonical values, and keep only those whose value plainly MEANS one
 * of them ("Alert_Deny", "block-url", "Alerted"). An operation name is not in
 * scope — `secret.read` and `protected_branch.policy_override` are perfectly
 * good actions that simply are not verdicts. Machine-generated `gen-*` fixtures
 * are excluded: they carry a synthetic `action=blocked` built from the gates
 * they exercise, so they would only confirm what the gates already assume.
 *
 * Six records, and they are not one bug repeated:
 *
 *   • FortiWeb's `Alert_Deny` is the WAF's ordinary enforcement verdict — alert
 *     AND deny. A signature hit reached storage with the request refused and
 *     nothing in the vocabulary saying so.
 *   • PAN-OS URL filtering spells a block `block-url`, which is anchored out by
 *     the `^(block|blocked|…)$` matcher.
 *   • Cynet says `Alerted`; `alert` and `detected` were both mapped and the
 *     past tense simply was not.
 *   • Snort/Suricata fast-log alerts carried `alert src_port=45123` — the
 *     source port was deliberately packed into the VERDICT column, which both
 *     defeated normalisation and gave every alert its own unique action value,
 *     so grouping by outcome produced one bucket per alert.
 *   • Microsoft Sentinel filed the alert's NAME as the action. An unbounded
 *     free-text title in the outcome column means no canonical-verdict rule
 *     ever matched a Sentinel alert.
 *
 * The Sentinel record turned out to be the worst of them, for a reason the
 * sweep only pointed at: `Entities` — where a Sentinel alert says WHO and WHAT
 * it is about — is a JSON *string* in the Log Analytics `SecurityAlert` table,
 * and the parser tested `Array.isArray`. So every alert from the table this
 * parser is named for arrived with no user, no hostname and no source IP, and
 * announced `entities=0` in its own message while carrying three.
 *
 * Run:  npx tsx tests/verdict-fidelity.test.ts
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

/** The vocabulary every shipped rule predicate keys on. */
const CANON = new Set(["allow", "block", "detect", "quarantine", "fail", "challenge"]);

async function main() {
  const { parseLogLine } = await import("../server/logParsers.ts");

  const dir = join(here, "fixtures", "parser-corpus");
  const byLabel = new Map<string, string>();
  const all: Array<{ label: string; line: string }> = [];
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let entries: any[];
    try { entries = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    if (!Array.isArray(entries)) continue;
    for (const e of entries) {
      if (!e?.line) continue;
      if (e.label && !byLabel.has(e.label)) byLabel.set(e.label, e.line);
      if (!/^gen-/.test(e.label ?? "")) all.push({ label: e.label ?? "?", line: e.line });
    }
  }
  const parse = (label: string) => {
    const l = byLabel.get(label);
    if (!l) return null;
    try { return (parseLogLine as any)(l) as any; } catch { return null; }
  };

  console.log("\n=== each confirmed record now carries a canonical verdict ===");
  const CASES: Array<{ label: string; parser: string; action: string; why: string }> = [
    // The parser pin was `kv-generic`, the generic key=value fallback that used
    // to claim this record. A purpose-built `fortiweb-syslog` parser now does,
    // which is the right direction and not a regression: the ACTION this case
    // exists to protect is still `block`, and the dedicated parser additionally
    // recovers `sourceIp` and `category: waf` that the fallback dropped. Pinning
    // the fallback made a better parser look like a defect and aborted the whole
    // job at this step, masking every gate after it.
    { label: "fortiweb-attack", parser: "fortiweb-syslog", action: "block",
      why: "FortiWeb's `Alert_Deny` means the WAF alerted AND denied — the request was refused, and a rule keying `block` could not see a single FortiWeb enforcement" },
    { label: "palo-alto-url", parser: "paloalto", action: "block",
      why: "PAN-OS URL filtering spells a block `block-url`, and the block matcher is anchored, so every blocked URL looked like an event with no outcome" },
    { label: "cynet360-cynetid-alert", parser: "cynet-360", action: "detect",
      why: "`alert` and `detected` were both mapped to detect; Cynet's past tense `Alerted` simply was not" },
    { label: "snort-alert-fast", parser: "snort", action: "detect",
      why: "the source port was packed into the VERDICT column as `alert src_port=45123`, which defeated normalisation entirely — and gave every alert a unique action value, so grouping by outcome produced one bucket per alert" },
    { label: "suricata-fast-log", parser: "snort", action: "detect",
      why: "the same, on the Suricata fast-log shape the parser also claims" },
    { label: "parseMSSentinelJson", parser: "parseMSSentinelJson", action: "detect",
      why: "Sentinel filed the alert's NAME as the action — an unbounded free-text title in the outcome column, so no canonical-verdict rule ever matched a Sentinel alert. Sentinel detects; it does not enforce" },
  ];
  for (const c of CASES) {
    const p = parse(c.label);
    if (!p) { ok(false, `corpus line "${c.label}" is present and parses`); continue; }
    if (p.parserUsed !== c.parser) { ok(false, `${c.label} still routes to ${c.parser} (got ${p.parserUsed})`); continue; }
    ok(p.action === c.action, `${c.parser}: ${c.why}  [action=${JSON.stringify(p.action)}]`);
  }

  console.log("\n=== the value that was displaced is still reachable, not deleted ===");
  {
    const s = parse("snort-alert-fast");
    ok(s?.fields?.sourcePort === "45123",
      "the Snort source port moves to fields.sourcePort — it is genuinely useful for flow correlation (the destination port already owns `port`), so it is relocated to the bag that exists for it, not dropped");
    ok(s?.port === 80 && s?.application === "sid-1:2100498:7",
      "…and the destination port and the SID are untouched");

    const sent = parse("parseMSSentinelJson");
    ok(sent?.application === "Suspicious authentication activity",
      "the Sentinel alert title moves to `application`, which is already where a detection feed's signature identity lives — Snort's SID and Suricata's signature both land there");
  }

  console.log("\n=== a Sentinel alert names its account, host and address ===");
  {
    // The Log Analytics `SecurityAlert` table stores Entities as a JSON STRING.
    // The parser tested Array.isArray, so the string form never parsed at all.
    const rec = {
      TenantId: "8f4a2c1d-3b7e-4d19-9c0a-2e5f6a7b8c9d", TimeGenerated: "2026-08-08T09:14:02Z",
      DisplayName: "Suspicious authentication activity", AlertName: "Suspicious authentication activity",
      AlertSeverity: "High", Description: "Multiple failed sign-ins followed by a success",
      ProviderName: "Azure Sentinel", VendorName: "Microsoft", ProductName: "Azure Sentinel",
      Status: "Closed", Classification: "TruePositive", ClassificationReason: "SuspiciousActivity",
      Tactics: "CredentialAccess", SystemAlertId: "9f2c-11ee", Type: "SecurityAlert",
      StartTime: "2026-08-08T08:50:00Z", EndTime: "2026-08-08T09:10:00Z",
      CompromisedEntity: "WKS-4412",
      Entities: JSON.stringify([
        { $id: "3", Type: "account", Name: "amcguire", UPNSuffix: "corp.example.com" },
        { $id: "4", Type: "host", HostName: "WKS-4412", OSFamily: "Windows" },
        { $id: "5", Type: "ip", Address: "203.0.113.99" },
      ]),
      WorkspaceResourceId: "/subscriptions/8f4a/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/sentinel-prod",
    };
    const p: any = (parseLogLine as any)(JSON.stringify(rec));
    ok(p?.parserUsed === "parseMSSentinelJson", "the SecurityAlert record still routes to the Sentinel parser");
    ok(p?.user === "amcguire@corp.example.com",
      "the account entity reaches `user`, UPN suffix included — Sentinel splits it across Name and UPNSuffix, and neither was read, so a credential-access alert named no principal");
    ok(p?.hostname === "WKS-4412",
      "…and the host entity reaches `hostname`");
    ok(p?.sourceIp === "203.0.113.99",
      "…and the ip entity reaches `sourceIp`: the address the sign-ins came from was in the record the whole time");
    ok(/entities=3\b/.test(String(p?.message)),
      "the message counted `entities=0` on an alert carrying three, because the count ran Array.isArray over a JSON string — the parser was reporting its own blindness and nothing read it");

    // Disposition: a settled alert must not look like a live one.
    ok(p?.fields?.alertStatus === "Closed" && p?.fields?.alertClassification === "TruePositive",
      "the disposition is carried — a triaged-and-closed alert used to arrive byte-identical to a live one, so an analyst re-works a case Sentinel already settled");
    ok(p?.action === "detect",
      "…but the disposition does NOT become the action: New/InProgress/Closed is a CASE state, not a verdict on the traffic");
    ok(p?.fields?.mitreTactic === "CredentialAccess",
      "the MITRE tactic was rendered into the message and keyed nowhere");
    ok(p?.timestamp && new Date(p.timestamp).toISOString() === "2026-08-08T08:50:00.000Z",
      "StartTime is when the activity began; TimeGenerated is ingest-side, so the event time leads");

    // The array shape (REST / incident API) must keep working.
    const asArray: any = (parseLogLine as any)(JSON.stringify({
      ...rec,
      Entities: [{ Type: "account", Name: "svc_backup" }, { Type: "ip", Address: "10.4.0.21" }],
    }));
    ok(asArray?.user === "svc_backup" && asArray?.sourceIp === "10.4.0.21",
      "…and the array shape the REST API returns still works — the string handling is additive, not a replacement");
  }

  console.log("\n=== a vendor word that does NOT mean block is not mapped to one ===");
  {
    // FortiWeb's `Erase` strips sensitive data from a response it still
    // DELIVERED. Calling that a block would report the request as stopped when
    // it completed — a false negative in the safest-looking direction.
    const erase: any = (parseLogLine as any)(
      'date=2026-07-02 time=14:23:11 device_id=FV-1KD3R16800012 log_id=20000010 type=attack '
      + 'subtype="waf_signature_detection" pri=alert severity_level=Medium proto=tcp service=https '
      + 'action=Alert_Erase policy="prod_web" src=203.0.113.44 src_port=51022 dst=10.0.0.80 dst_port=443');
    ok(erase && erase.action !== "block",
      "FortiWeb's `Alert_Erase` redacts data from a response it still DELIVERED — mapping it to `block` would claim the request was stopped when it completed, which is the worst direction for that error");

    // PAN-OS shows an interstitial the user can click through (continue) or
    // unlock with a password (override). That is an interruption, not a block,
    // and `challenge` is the bucket that means exactly that.
    const panBase = byLabel.get("palo-alto-url") ?? "";
    const cont: any = (parseLogLine as any)(panBase.replace(",block-url,", ",block-continue,"));
    ok(cont?.parserUsed === "paloalto" && cont?.action === "challenge",
      "PAN-OS `block-continue` shows the user a page they can click through, so the request may still complete — it is a challenge, not a block; reporting it as blocked would mark traffic stopped that the user then finished");
  }

  console.log("\n=== corpus-wide: no real record carries an unmatched verdict ===");
  {
    // The sweep that found the six, kept as a ratchet. A value only counts as
    // an offender if it plainly MEANS one of the six — an operation name like
    // `secret.read` is a legitimate action that is simply not a verdict.
    const MEANS: RegExp[] = [
      /^(deny|denied|drop|dropped|reject|blocked|block)\b/i,
      /^(allow|permit|accept|pass)\b/i,
      /^(quarantin|isolat|contain|remediat|mitigat)/i,
      /^(fail|failure|error|unauthori[sz]ed|invalid|lock)/i,
      /^(alert|detect|monitor|observ|flag|suspicious)/i,
    ];
    const offenders: string[] = [];
    for (const { label, line } of all) {
      let p: any = null;
      try { p = (parseLogLine as any)(line); } catch { continue; }
      if (!p || typeof p.action !== "string" || !p.action) continue;
      const a = p.action.toLowerCase().trim();
      if (CANON.has(a)) continue;
      if (MEANS.some((re) => re.test(a))) offenders.push(`${p.parserUsed} (${label}) action=${JSON.stringify(p.action)}`);
    }
    ok(offenders.length === 0,
      `no real corpus record produces an action that means a canonical verdict without being one — a vendor spelling left in place is invisible to every rule keyed on the vocabulary${
        offenders.length ? `  [${offenders.slice(0, 8).join("; ")}${offenders.length > 8 ? `, +${offenders.length - 8} more` : ""}]` : ""}`);
  }

  console.log(`\nverdict-fidelity: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("Every outcome a rule can key on is spelled the way the rules spell it.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
