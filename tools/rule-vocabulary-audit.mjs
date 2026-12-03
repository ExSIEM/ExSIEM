#!/usr/bin/env node
// Rules that wait for a word describing a CONCLUSION instead of an OBSERVATION.
//
// Nine rules have been found this session that carried a technique's name and
// could not match that technique's log. Every one failed the same way:
//
//   AD Group Policy Object Hijacking   needed "hijack" or "unauthorized"
//   ESC1 - ADCS Template Priv Esc      needed "ESC1" or the attacker's tool name
//   PetitPotam NTLM Relay Attack       needed "exploit" or "coerce"
//   Default Credentials on Network Dev needed "default credential login"
//   Linux LD_PRELOAD Injection         needed "modified"
//   HashiCorp Vault Unsealed Remotely  needed "unauth", "external", "suspicious"
//   Source Code Repository Mass Clone  needed "multiple repos"
//   …
//
// Active Directory does not editorialise. Vault writes `core: vault is unsealed
// operation=unseal remote_address=…` and never says the unseal was suspicious —
// deciding that is the SIEM's job, and these rules were waiting for someone else
// to have done it first. A rule written that way is not imprecise. It is inert.
//
// Nine by hand is a lead, not a sweep. This is the sweep.
//
// THE TEST. Split each rule's regex into its top-level alternatives — each one an
// independent way the rule can fire. Classify an alternative as VERDICT-DEPENDENT
// when it requires a word from the conclusion lexicon below. A rule is reported
// only when EVERY alternative is verdict-dependent: one alternative made of plain
// vendor text is enough for the rule to fire on a real log, and most good rules
// have several.
//
// WHY THE LEXICON IS NOT ENOUGH ON ITS OWN, and how that is handled. Real security
// products DO emit some of these words — Fortinet writes `attack="…"`, a WAF
// writes `protection_name="SQL Injection"`, an EDR writes "malicious". A rule
// keyed on those is reading a vendor verdict, which is legitimate and is exactly
// how the EDR-verdict rules in this library work. So:
//
//   · Alternatives that also carry a VENDOR ANCHOR — a product name, a log field
//     with `=`, an event id, a file path, a CVE — are not counted as verdict-only.
//   · Rules the ledger already scores PROVEN are excluded outright. They fire on
//     a real attack line; there is nothing to argue about.
//
// What is left is a list of leads: UNTESTED rules whose every path to firing runs
// through a word a device does not write. Each still needs a real log line put in
// front of it to be confirmed — that is what tests/detection-efficacy.scenarios.ts
// is for — but this says WHICH rules to write those lines for first, instead of
// finding them nine at a time by hand.
//
// Run: DATABASE_URL=… npx tsx tools/rule-vocabulary-audit.mjs [--json] [--limit=N]

import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
import { randomBytes } from "node:crypto";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const JSON_OUT = process.argv.includes("--json");
const LIMIT = Number((process.argv.find((a) => a.startsWith("--limit=")) ?? "--limit=40").slice(8));
const TENANT = process.env.BENCH_TENANT ?? "default";

// Words that name a JUDGEMENT about an event rather than any part of the event.
// A router, a domain controller and a certificate authority all emit facts; none
// of them emit these.
const VERDICT_WORDS = [
  "unauthoriz", "unauthoris", "suspicious", "malicious", "anomal", "hijack",
  "abuse", "abusive", "unusual", "unexpected", "coerc", "tamper", "compromis",
  "illegitimate", "rogue", "nefarious", "adversary", "attacker", "breach",
  "exfiltrat", "lateral", "persistence", "privilege escalation", "reconnaissance",
  "recon", "beacon", "c2", "command and control", "insider", "threat actor",
  "bulk", "mass", "excessive", "abnormal", "irregular", "questionable",
];

// Things only a real log line contains. An alternative carrying one of these is
// reading the wire, not a verdict, even if it also mentions "suspicious".
const VENDOR_ANCHORS = [
  /\\\\/,                       // a Windows path separator
  /\//,                         // a unix path or URL
  /=/,                          // a key=value log field
  /\bCVE-\d/i,                  // a CVE id
  /\b\d{3,5}\b/,                // an event id or port
  /\.(exe|dll|ps1|sh|aspx|jsp|php|py|db|json|xml|sock|so)\b/i,
  /\$\w/,                       // a shell or Mongo operator
  /::/,                         // an ARN, a C++ symbol, a mimikatz command
  /\b(HK(LM|CU)|SYSVOL|NTDS|LSASS|SAM|krbtgt)\b/i,
];

function topLevelAlternatives(body) {
  const out = []; let cur = "", depth = 0, cls = false;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === "\\") { cur += c + (body[i + 1] ?? ""); i++; continue; }
    if (cls) { cur += c; if (c === "]") cls = false; continue; }
    if (c === "[") { cls = true; cur += c; continue; }
    if (c === "(") { depth++; cur += c; continue; }
    if (c === ")") { depth--; cur += c; continue; }
    if (c === "|" && depth === 0) { out.push(cur); cur = ""; continue; }
    cur += c;
  }
  out.push(cur);
  return out.filter((a) => a.trim().length);
}

// Strip ONE redundant wrapping group so `(a|b|c)` splits into three alternatives
// rather than being read as a single one.
function unwrap(body) {
  let s = body.replace(/^\(\?[imsx]+\)/i, "").trim();
  for (let guard = 0; guard < 4; guard++) {
    if (!(s.startsWith("(") && s.endsWith(")"))) break;
    const inner = s.slice(s.startsWith("(?:") ? 3 : 1, -1);
    // Only unwrap when the parens actually match each other end-to-end.
    let depth = 0, ok = true;
    for (let i = 0; i < inner.length; i++) {
      const c = inner[i];
      if (c === "\\") { i++; continue; }
      if (c === "(") depth++;
      else if (c === ")") { depth--; if (depth < 0) { ok = false; break; } }
    }
    if (!ok || depth !== 0) break;
    s = inner.trim();
  }
  return s;
}

const isVerdictDependent = (alt) => {
  const lower = alt.toLowerCase();
  if (!VERDICT_WORDS.some((w) => lower.includes(w))) return false;
  return !VENDOR_ANCHORS.some((re) => re.test(alt));
};

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }
  const rp = await import("../server/realtimePipeline.ts");
  const { buildLedger } = await import("./rule-verification-ledger.mjs");

  // The ledger decides which rules are already demonstrated. Re-deriving that
  // here would be a second implementation of the same judgement, free to disagree.
  const { rows: ledgerRows } = await buildLedger();
  const proven = new Set(ledgerRows.filter((r) => r.status === "PROVEN" || r.status === "POLICY").map((r) => r.name));

  const rules = rp._compiledRulesSnapshot().filter((r) => (r.tenantId || "") === TENANT);
  const leads = [];
  for (const r of rules) {
    if (proven.has(r.name)) continue;
    const conds = (r.conditions ?? []).filter((c) => c.operator === "regex" && typeof c.value === "string");
    if (!conds.length) continue;

    // A rule fires only if EVERY condition holds, so one verdict-dependent
    // condition is enough to make the whole rule verdict-dependent.
    let worst = null;
    for (const c of conds) {
      const alts = topLevelAlternatives(unwrap(String(c.value)));
      if (!alts.length) continue;
      const dependent = alts.filter(isVerdictDependent).length;
      if (dependent === alts.length) {
        worst = { alts: alts.length, sample: alts.slice(0, 3).map((a) => a.slice(0, 58)) };
        break;
      }
    }
    if (worst) leads.push({ name: r.name, severity: r.severity ?? "?", ...worst });
  }

  const rank = { critical: 0, high: 1, medium: 2, low: 3 };
  leads.sort((a, b) => (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9) || a.name.localeCompare(b.name));
  const bySev = {};
  for (const l of leads) bySev[l.severity] = (bySev[l.severity] ?? 0) + 1;

  const report = { rulesExamined: rules.length, alreadyProven: proven.size, leads: leads.length, bySev, rows: leads };
  if (JSON_OUT) { console.log(JSON.stringify(report, null, 2)); return; }

  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Vocabulary audit — rules waiting for a word no device writes");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  ${rules.length} rules examined; ${proven.size} already demonstrated on a real`);
  console.log(`  attack line and therefore excluded. ${leads.length} leads.`);
  console.log(`  by severity: ${Object.entries(bySev).map(([k, v]) => `${k} ${v}`).join("   ")}`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  EVERY way these rules can fire runs through a word that names a");
  console.log("  conclusion — \"suspicious\", \"unauthorized\", \"anomalous\" — rather");
  console.log("  than anything a device puts in a log.");
  for (const l of leads.slice(0, LIMIT)) {
    console.log(`   [${l.severity}] ${l.name}   (${l.alts} alternative${l.alts === 1 ? "" : "s"}, all verdict-dependent)`);
    for (const a of l.sample) console.log(`        ${a}`);
  }
  if (leads.length > LIMIT) console.log(`   … +${leads.length - LIMIT} more (--limit=N)`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  Read before quoting: these are LEADS, not proven defects. Some");
  console.log("  will be reading a genuine EDR or WAF verdict, which is a real");
  console.log("  observable — the vendor-anchor test catches most of those but not");
  console.log("  all. Confirming one means putting a real vendor log line in front");
  console.log("  of it, which is what tests/detection-efficacy.scenarios.ts is for.");
  console.log("  What this changes is the ORDER: which rule to write that line for");
  console.log("  next, instead of finding these nine at a time by hand.");
}

main().then(() => process.exit(0)).catch((e) => { console.error("crash:", e); process.exit(2); });
