/**
 * `category` is a grouping dimension. A per-event value destroys it.
 *
 * The sweep: run every corpus record through `parseLogLine` and collect the
 * `category` values that are not in `_HOUSE_CATEGORIES`. It reported **177**
 * distinct off-vocabulary values across ~700 parser identities.
 *
 * MOST OF THOSE ARE NOT DEFECTS, and this file exists as much to record that
 * finding as the fixes. The house pass-list governs the two GENERIC JSON
 * FALLBACKS — it was added so an unclaimed record could not donate its
 * vendor's taxonomy to ours — while dedicated parsers deliberately emit richer
 * buckets, and the shipped rule library is written against those exact values:
 *
 *   • 30+ rules in `server/aiSecurityRules.ts` gate on the AI control-plane
 *     category — a hyphenated value the sweep flags.
 *   • Two rules in `server/outOfBoxRules.ts` gate on
 *     `category contains "AuditLogs"`, the raw Azure value, with a comment
 *     recording that a previous attempt to tidy this made both rules inert.
 *
 * So a central "normalise every category" pass — which the raw sweep number
 * argues for — silently disables shipped detections unless the content is
 * carried with it.
 *
 * IT WAS TAKEN ANYWAY, AND THE COST WAS EXACTLY THE ONE PREDICTED HERE.
 * parseLogLine now folds separators estate-wide (`ai-platform` →
 * `ai_platform`), which is defensible on its own terms: 15 concepts were split
 * across two buckets apiece. What made it a defect was landing the fold without
 * the 30 rules, the three UEBA agent detectors and the auto-investigation scope
 * gate that read the old spelling. The AI pack went dark; nothing logged a
 * warning; the only visible trace was seven detection-efficacy scenarios and
 * the last assertion in this file.
 *
 * The fix is on the consuming side, not by reverting the fold: the anchor now
 * accepts both spellings, permanently, because both are genuinely live — the
 * parsers fold and agentIdentityService, complianceApiIngest and
 * complianceApiPoller build their events by hand and do not. The last block
 * below no longer pins a SPELLING (that is what broke); it pins the JOIN, by
 * running the rules' own anchor against a real record's parsed category.
 *
 * What IS indefensible is a category that changes per event. Four parsers wrote
 * a vendor's per-event IDENTIFIER into it:
 *
 *   • CEF field 5 is the Device Event Class ID — the SIGNATURE id, which the
 *     spec explicitly allows to be "a string or an integer". Real corpus
 *     records produced categories `1000552`, `34060`, `1:41978:5`, `agent:031`,
 *     `00013`, `400`, `301`, `200`, `1`, `GNRL_EV_SUSPICIOUS_OBJECT_FOUND`,
 *     `EGRESS-USB`, `Web Application Worm`.
 *   • LEEF EventID, the same trap one format over: `Accept`, `Drop`, `41`,
 *     `99`, `5`, `Malware`.
 *   • Splunk HEC sourcetype — unbounded; every index in an estate mints its own.
 *   • Snort 3 wrote its own classification taxonomy ("Potentially Bad
 *     Traffic"), making it the one IDS parser of fifteen whose category is not
 *     `ids`, so a category filter for intrusion detection missed it alone.
 *
 * A value that changes per event can never be written into a rule, because
 * there is nothing stable to write. Each identifier moves to `fields`, where it
 * is still queryable under its own name, and `category` takes a stable bucket.
 * 177 → 145: every one of the 32 removed was a per-event value.
 *
 * Run:  npx tsx tests/category-fidelity.test.ts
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
const ROOT = join(here, "..");

async function main() {
  const { parseLogLine } = await import("../server/logParsers.ts");
  const { sameLogCategory } = await import("../shared/logCategory.ts");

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
      all.push({ label: e.label ?? "?", line: e.line });
    }
  }
  const parse = (label: string) => {
    const l = byLabel.get(label);
    if (!l) return null;
    try { return (parseLogLine as any)(l) as any; } catch { return null; }
  };

  console.log("\n=== a per-event identifier is not a category ===");
  const CASES: Array<{ label: string; parser: string; category: string; field: string; was: string; why: string }> = [
    { label: "trendmicro-deepsecurity-ips", parser: "cef", category: "security", field: "signatureId", was: "1000552",
      why: "CEF field 5 is the Device Event Class ID — the signature identifier, which the spec allows to be a string OR an integer. A Deep Security IPS record filed its signature number as the category" },
    { label: "cisco-ftd-cef-intrusion", parser: "cef", category: "security", field: "signatureId", was: "1:41978:5",
      why: "the same field carrying a gid:sid:rev triple — one category per Snort rule in the estate" },
    // Kaspersky's object-found events are filed under the house bucket `malware`
    // (server/parsers/vendorForms.ts); the event constant is still not the category.
    { label: "kaspersky-kes-threat-cef", parser: "cef", category: "malware", field: "signatureId", was: "GNRL_EV_SUSPICIOUS_OBJECT_FOUND",
      why: "and carrying a vendor event constant, which is a name for the event type, not a taxonomy our filters know" },
    { label: "digital-guardian-alert", parser: "cef", category: "security", field: "signatureId", was: "EGRESS-USB",
      why: "a DLP policy identifier is not a category either — the record is a security event, and the identifier is what makes it findable" },
    { label: "checkpoint-leef-drop-ips", parser: "leef", category: "security", field: "eventId", was: "Drop",
      why: "LEEF's EventID is the same trap one format over; its VERDICT meaning survives separately, because `action` reads it and Drop normalises to block" },
    { label: "leef2-explicit-caret-delimiter", parser: "leef", category: "security", field: "eventId", was: "41",
      why: "a bare number as the category is the clearest form of the defect: nothing can ever be filtered on it" },
  ];
  for (const c of CASES) {
    const p = parse(c.label);
    if (!p) { ok(false, `corpus line "${c.label}" is present and parses`); continue; }
    if (p.parserUsed !== c.parser) { ok(false, `${c.label} still routes to ${c.parser} (got ${p.parserUsed})`); continue; }
    ok(p.category === c.category && p.fields?.[c.field] === c.was,
      `${c.parser}: ${c.why}  [category=${JSON.stringify(p.category)}, fields.${c.field}=${JSON.stringify(p.fields?.[c.field])}]`);
  }

  console.log("\n=== a class id that DOES name a house bucket still keys one ===");
  {
    const p = parse("arcsight-cef-cat-threat") ?? parse("arcsight-cef");
    ok(p?.parserUsed === "cef" && p?.category === "threat",
      "CEF `THREAT` names a real bucket, so it keeps it — the fix is a pass-list, not a blanket overwrite, and case is folded so THREAT and threat do not become two buckets");
    ok(p?.fields?.signatureId === "THREAT",
      "…and the raw class id is still exposed, because it is also the signature identity");
  }

  console.log("\n=== Splunk's sourcetype and Snort 3's classification ===");
  {
    const s = parse("gen-splunk-hec");
    ok(s?.parserUsed === "splunk-hec" && s?.category === "application",
      "a Splunk sourcetype names the DATA SHAPE an event arrived in and is unbounded — every index in an estate mints its own, so it gave the taxonomy one bucket per sourcetype");
    ok(s?.fields?.sourcetype,
      "…and it is the most useful thing this envelope carries, so it stays — under its own name");

    const n = parse("snort3-alert-json");
    ok(n?.parserUsed === "snort3" && n?.category === "ids",
      "Snort 3 wrote its own classification taxonomy into `category`, making it the ONE IDS parser of fifteen whose category is not `ids` — a category filter for intrusion detection matched every other IDS feed and missed this one");
    ok(n?.fields?.classification === "Potentially Bad Traffic",
      "…the classification is still worth having; it just is not a category");
    ok(n?.application === "sid-1:2100498:7",
      "Snort 3 also dropped the SID the fast-log parser promotes to `application`, so the same detection was queryable in one output format and not the other");
    ok(n?.port === 80 && n?.fields?.sourcePort === "45123",
      "…and `port` fell back to src_port when dst_port was absent, which puts the SOURCE port in the destination column — worse than empty, because a port-keyed rule then matches the wrong end");
  }

  console.log("\n=== a numeric LEEF EventID is not a verdict either ===");
  {
    for (const label of ["leef2-explicit-caret-delimiter", "leef2-explicit-hex-tab-delimiter", "leef1-pipe-delimited-extensions"]) {
      const p = parse(label);
      ok(p?.parserUsed === "leef" && !/^\d+$/.test(String(p?.action ?? "")),
        `${label}: a purely numeric EventID was promoted to \`action\` — it matches no rule and, being per-event, gives the outcome column unbounded cardinality too  [action=${JSON.stringify(p?.action)}]`);
    }
    // The corpus LEEF records all carry an `action=` extension, so they never
    // exercise the EventID fallback — asserting on them would have graded the
    // extension, not the promotion. A LEEF 1.0 producer that relies on the
    // EventID alone is exactly the case the fallback exists for.
    const bare: any = (parseLogLine as any)(
      "LEEF:1.0|Check Point|SmartDefense|R81.20|Drop|src=185.220.100.240\tdst=10.5.5.5\t"
      + "proto=6\tsrcPort=39001\tdstPort=445\tattack=SMB Remote Code Execution\tsev=8");
    ok(bare?.parserUsed === "leef" && bare?.action === "block",
      "…while a NAMED EventID still becomes the verdict when nothing else states one: `Drop` is the only outcome that record carries, and dropping the promotion outright would lose it entirely");
  }

  console.log("\n=== LEEF's own `cat` attribute is the event category, and was unread ===");
  {
    const fw = parse("checkpoint-leef-accept");
    ok(fw?.parserUsed === "leef" && fw?.category === "firewall",
      "LEEF's spec defines `cat` as the event category and the parser never consulted it — `cat=Firewall` sat unread while the per-event EventID took the column");
    ok(fw?.fields?.vendorCategory === "Firewall",
      "…and the vendor's own spelling is kept beside it, so nothing is decided by discarding it");

    const mal = parse("cortex-xdr-agent-syslog-leef");
    ok(mal?.parserUsed === "leef" && mal?.category === "malware",
      "`malware` is what ten dedicated parsers emit, and the pass-list did not carry it — so a Cortex XDR LEEF malware record fell to the generic bucket and split that feed away from the other ten");
  }

  console.log("\n=== the values the shipped rule library keys on are NOT normalised away ===");
  {
    // This is the finding, not an omission. The raw sweep argues for a central
    // normaliser; the rule library says a normaliser would disable detections.
    const ai = readFileSync(join(ROOT, "server", "aiSecurityRules.ts"), "utf8");
    // Rule definitions live in the server/rules/packNN-*.ts split of outOfBoxRules.ts.
    const oob = [join(ROOT, "server", "outOfBoxRules.ts"),
      ...readdirSync(join(ROOT, "server", "rules")).filter((f) => /^pack\d+.*\.ts$/.test(f)).sort()
        .map((f) => join(ROOT, "server", "rules", f))]
      .map((p) => readFileSync(p, "utf8")).join("\n");
    // THIS BLOCK LOST ITS ARGUMENT ONCE, AND THE WAY IT LOST IT IS THE LESSON.
    //
    // It used to count the literal `^ai-platform$` in the AI pack and then
    // require a corpus record to parse to that exact string. The fold shipped
    // anyway — parseLogLine now ends every parse with
    // `.toLowerCase().replace(/[\s-]+/g, "_")` — and BOTH assertions went red
    // while 30 of 31 AI rules went dark, three UEBA agent detectors stopped
    // seeing any record, and auto-investigation's default scope stopped
    // matching. The gate did its job; the spelling it pinned was the wrong
    // thing to pin, and pinning it is why the gate could not survive the fix
    // either — the anchors are `^ai[-_]platform$` now, which the old count
    // regex does not see.
    //
    // What is actually load-bearing is not a spelling but a JOIN: whatever the
    // parser emits must satisfy the anchor the shipped rules carry. So that is
    // what is asserted now — the rule's own regex, read out of source and
    // compiled, run against a real corpus record's parsed category. It holds
    // under either spelling and fails the moment the two drift apart again,
    // which is the property the old form only approximated.
    const anchor = /field: "category", operator: "regex", value: "((?:[^"\\]|\\.)*ai[^"\\]*platform[^"\\]*)"/.exec(ai)?.[1];
    ok(anchor !== undefined,
      "the AI pack still gates its rules on a category regex naming the AI control plane");
    const anchorRe = new RegExp(anchor!.replace(/^\(\?i\)/, ""), "i");
    const aiRules = ai.split(`value: "${anchor}"`).length - 1;
    ok(aiRules >= 20,
      `the AI rule library gates on that anchor in ${aiRules} places — whatever it resolves to has to be what the parsers actually emit`);
    ok(/category"?,?\s*operator:\s*"contains",\s*value:\s*"AuditLogs"/.test(oob),
      "and two Azure rules gate on the RAW vendor value `AuditLogs`, with a comment recording that a previous tidy-up already made them inert once");

    const aiRec = all.find((r) => {
      let p: any; try { p = (parseLogLine as any)(r.line); } catch { return false; }
      return typeof p?.category === "string" && /^ai[-_]platform$/i.test(p.category);
    });
    ok(aiRec !== undefined,
      "a real corpus record still parses to the AI control-plane category at all — without one, nothing downstream of the AI parsers can be reached");
    const parsedCat = (parseLogLine as any)(aiRec!.line)?.category;
    ok(anchorRe.test(String(parsedCat)),
      `…and the category that record actually produces (\`${parsedCat}\`) satisfies the anchor the shipped AI rules gate on (\`${anchor}\`) — the join that broke when the parser layer folded separators and the rule pack did not`);

    // The same join, on the readers that compare in TypeScript rather than
    // through a rule condition. They were the silent half: a rule that stops
    // matching shows up in detection-efficacy, a `!==` in a detector shows up
    // nowhere.
    ok(sameLogCategory(parsedCat, "ai-platform") && sameLogCategory(parsedCat, "ai_platform"),
      "…and sameLogCategory — what the UEBA agent detectors and auto-investigation's default scope gate now use — joins the parsed value to BOTH spellings, because agentIdentityService and the compliance pollers build their events without the fold");
  }

  console.log("\n=== corpus-wide: no category is a bare number or a compound identifier ===");
  {
    // The ratchet. Deliberately narrow: it forbids the SHAPES that can only be
    // per-event (a number, an id with a colon, a sentence), not everything
    // outside the pass-list — because 145 values outside it are load-bearing.
    const BAD = [
      { re: /^\d+$/, why: "a bare number" },
      { re: /:/, why: "a colon-joined identifier" },
      { re: /^\S+\s+\S+\s+\S+/, why: "a sentence" },
    ];
    const offenders: string[] = [];
    for (const { label, line } of all) {
      let p: any = null;
      try { p = (parseLogLine as any)(line); } catch { continue; }
      const c = typeof p?.category === "string" ? p.category.trim() : "";
      if (!c) continue;
      const hit = BAD.find((b) => b.re.test(c));
      if (hit) offenders.push(`${p.parserUsed} (${label}) category=${JSON.stringify(c)} — ${hit.why}`);
    }
    ok(offenders.length === 0,
      `no record produces a category shaped like a per-event identifier — such a value can never be written into a rule, because there is nothing stable to write${
        offenders.length ? `  [${offenders.slice(0, 6).join("; ")}${offenders.length > 6 ? `, +${offenders.length - 6} more` : ""}]` : ""}`);
  }

  console.log(`\ncategory-fidelity: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("The grouping dimension groups.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
