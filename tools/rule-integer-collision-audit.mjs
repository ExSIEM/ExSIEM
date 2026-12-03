#!/usr/bin/env node
// Which rules alert because a log merely CONTAINS a number?
//
// This generalises a bug found three times by hand and never once by a test.
// A rule keyed on a Windows event id writes the id as a bare integer:
//
//     (?i)((?:^|\D)(4726|4743)\b|Remove-ADUser|…)
//
// `\D` means "any non-digit", so the id matches after a colon, a slash, a
// bracket — after anything. A firewall flow to destination port 4726, an HTTP
// response of 4726 bytes, a cron job with pid 4726: all three raise "Account
// Deleted", critical, at whatever rate the estate happens to produce that
// integer. The rule is not subtly imprecise. It is firing on an unrelated field
// of an unrelated log source, and nothing about the alert says so.
//
// The three found by hand were found because someone thought to write a decoy
// template for that specific number. That does not scale: the library holds
// hundreds of numeric literals and the corpus cannot carry a decoy for each.
//
// So invert it. Take every numeric literal a rule actually keys on, synthesise
// the four log shapes where an arbitrary integer legitimately appears — a port,
// a byte count, a pid, a duration — and ask the compiled rule whether it fires.
// A rule that fires on "response was N bytes" is reported with the number it
// collided on. No curation, no guessing which ids matter: the audit generates
// its own decoys from the library's own constants.
//
// The correct fix is not to delete the number. It is to anchor it in event-id
// context — `(?:^|Event\s?ID\D{0,4})` — so it matches a Windows event line and
// not a byte count. The number carries real signal for terse forwarders that
// emit nothing but the id; it just has to be told where to look for it.
//
// Run: DATABASE_URL=… npx tsx tools/rule-integer-collision-audit.mjs [--json]

import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
import { randomBytes } from "node:crypto";

// ── Runner shim (B36 audit T-01) ──────────────────────────────────────────────
// This launcher imports TypeScript implementation modules, which plain `node`
// cannot load (ERR_UNKNOWN_FILE_EXTENSION). Probe for a TS-capable loader and,
// when absent, re-exec through the project's tsx runner — so `node tools/….mjs`
// and `pnpm exec tsx tools/….mjs` both work identically.
try {
  await import("./lib/ts-probe.ts");
} catch (e) {
  if (e?.code === "ERR_UNKNOWN_FILE_EXTENSION" || e?.code === "ERR_MODULE_NOT_FOUND"
      || /Unknown file extension|Cannot find module/i.test(String(e?.message ?? e))) {
    const { spawnSync } = await import("node:child_process");
    const r = spawnSync("npx", ["--no-install", "tsx", process.argv[1], ...process.argv.slice(2)], {
      stdio: "inherit", shell: process.platform === "win32",
    });
    process.exit(r.status ?? 1);
  }
  throw e;
}

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const JSON_OUT = process.argv.includes("--json");
const TENANT = process.env.BENCH_TENANT ?? "default";

// The four places an arbitrary integer shows up in traffic that is not an
// attack. Each is a real vendor line with one hole in it, so a hit is a
// concrete "this benign log alerts", not a theoretical one.
// Two classes, and the distinction is the whole point of the tool.
//
//   VALUE decoys put the integer somewhere it can only ever be a magnitude — a
//   response size, a process id, a request duration. No rule is ever RIGHT to
//   alert on these. A hit is a defect, full stop, and these are what the tool
//   gates on.
//
//   The PORT decoy is ambiguous by construction. A rule keyed on 9050 SHOULD
//   fire on a connection to port 9050 — that is Tor, and detecting it is the
//   rule's job. Reporting a port hit as a false positive would be wrong, and
//   dropping the probe would hide rules that key on a Windows event id and then
//   match it as a port. So port hits are reported separately, for judgement,
//   and never counted as defects.
const VALUE_DECOYS = [
  { kind: "resp bytes", line: (n) => `10.20.30.40 - - [03/Aug/2026:12:00:00 +0000] "GET /assets/vendor.css HTTP/1.1" 200 ${n} "-" "Mozilla/5.0 Chrome/126.0"` },
  { kind: "pid", line: (n) => `<78>Aug  3 12:00:00 app01 CRON[${n}]: (batchjob) CMD (/usr/local/bin/rotate-logs.sh >/dev/null 2>&1)` },
  { kind: "duration ms", line: (n) => `<14>Aug  3 12:00:00 lb01 haproxy[91]: 10.20.30.40:52180 [03/Aug/2026:12:00:00.000] fe_https be_app/web01 0/0/0/${n}/${n} 200 4310 - - ---- 12/12/0/0/0 0/0 "GET /health HTTP/1.1"` },
];
const PORT_DECOYS = [
  { kind: "dst port", line: (n) => `<134>Aug  3 12:00:00 fw01 %ASA-6-302013: Built outbound TCP connection 91 for outside:52.113.194.132/443 to inside:10.20.30.40/${n}` },
];
const DECOYS = [...VALUE_DECOYS, ...PORT_DECOYS];
const IS_VALUE = new Set(VALUE_DECOYS.map((d) => d.kind));

// Only integers wide enough to collide with a real port/byte/pid. Two digits
// collide with everything and are not written as bare ids anyway; six digits
// and up are too rare in these fields to be worth the noise.
const NUMERIC = /(?<![\d.])(\d{3,5})(?![\d.])/g;

async function main() {
  if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); return; }
  const rp = await import("../server/realtimePipeline.ts");
  const { parseLogLine } = await import("../server/logParsers.ts");

  if (!/^(1|true|yes)$/i.test(process.env.BENCH_NO_RESEED ?? "")) {
    const { seedOutOfBoxRules } = await import("../server/outOfBoxRules.ts");
    const { seedCloudDetectionRules } = await import("../server/cloudDetectionRules.ts");
    await seedOutOfBoxRules();
    await seedCloudDetectionRules(TENANT);
  }
  if (!(await rp.ensureRulesLoaded(60_000))) { console.log("  ❌ rules did not load"); process.exit(1); }

  const snapshot = rp._compiledRulesSnapshot();
  const all = snapshot.filter((r) => (r.tenantId || "") === TENANT);
  // Name lookup spans the WHOLE snapshot, not the tenant slice. _fullScanMatchIds
  // returns correlation-rule ids too, and those carry a different tenant, so a
  // tenant-filtered map rendered them as "(unnamed rule 1bb97f10)" — a finding
  // nobody can act on.
  const byId = new Map(snapshot.map((r) => [r.id, r]));

  // Harvest the constants the LIBRARY itself keys on. Anything else would be a
  // guess about which numbers matter; this is the actual set under test.
  const numbers = new Set();
  for (const r of all) {
    const src = JSON.stringify([r.conditions ?? [], r.matchPattern ?? ""]);
    for (const m of src.matchAll(NUMERIC)) numbers.add(m[1]);
  }
  const nums = [...numbers].sort();

  const hits = new Map(); // ruleId -> [{ n, kind }]
  for (const n of nums) {
    for (const d of DECOYS) {
      const raw = d.line(n);
      const p = parseLogLine(raw) ?? {};
      const ev = {
        tenantId: TENANT, source: p.source ?? "unknown", level: p.level ?? "info",
        category: p.category ?? "general", message: p.message ?? "",
        sourceIp: p.sourceIp, destinationIp: p.destinationIp, user: p.user,
        action: p.action, protocol: p.protocol, hostname: p.hostname, port: p.port,
        rawPayload: { raw }, timestamp: new Date(),
      };
      for (const id of rp._fullScanMatchIds(ev)) {
        // Scope to ONE tenant. The scan is tenant-blind, and a dev database
        // accumulates bench tenants, so an un-scoped count reported the single
        // Tor rule four times — as four rules, which reads like a multiplicity
        // defect that does not exist.
        if ((byId.get(id)?.tenantId || "") !== TENANT) continue;
        if (!hits.has(id)) hits.set(id, []);
        hits.get(id).push({ n, kind: d.kind });
      }
    }
  }

  const mk = (pred) => [...hits.entries()]
    .map(([id, cols]) => ({ id, cols: cols.filter((c) => pred(c.kind)) }))
    .filter((r) => r.cols.length)
    .map(({ id, cols }) => ({
      name: byId.get(id)?.name ?? `(unnamed rule ${id.slice(0, 8)})`,
      severity: byId.get(id)?.severity ?? byId.get(id)?.outputSeverity ?? "?",
      collisions: cols.length,
      numbers: [...new Set(cols.map((c) => c.n))].sort(),
      kinds: [...new Set(cols.map((c) => c.kind))],
    }))
    .sort((a, b) => b.collisions - a.collisions);

  const defects = mk((k) => IS_VALUE.has(k));
  const portHits = mk((k) => !IS_VALUE.has(k));

  const report = { rules: all.length, literals: nums.length, decoys: DECOYS.length,
                   probes: nums.length * DECOYS.length, defects, portHits };
  if (JSON_OUT) { console.log(JSON.stringify(report, null, 2)); return; }

  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Integer collision audit — rules that fire on a number alone");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  rules: ${report.rules}   numeric literals harvested: ${report.literals}` +
              `   probes: ${report.probes} (${report.decoys} benign shapes × each literal)`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  DEFECTS — alerts raised by a byte count, a pid or a duration.");
  console.log("  There is no reading of these logs under which the rule is right.");
  if (!defects.length) console.log("    none");
  for (const r of defects) {
    console.log(`   ${String(r.collisions).padStart(4)}  [${r.severity}] ${r.name}`);
    console.log(`         collides on ${r.numbers.slice(0, 12).join(", ")}` +
                `${r.numbers.length > 12 ? ` … +${r.numbers.length - 12}` : ""}   as: ${r.kinds.join(", ")}`);
  }
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  PORT MATCHES — judgement, not defects. A rule keyed on 9050 is");
  console.log("  SUPPOSED to fire on a connection to port 9050. Read this list to");
  console.log("  check the number is one the rule means as a port, not an event id.");
  if (!portHits.length) console.log("    none");
  for (const r of portHits) console.log(`         [${r.severity}] ${r.name} — ${r.numbers.join(", ")}`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  Read before quoting: a defect is not proof the rule is worthless —");
  console.log("  it is proof the rule cannot tell a Windows event id from a byte");
  console.log("  count. Anchor the literal (`(?:^|Event\\s?ID\\D{0,4})`), do not");
  console.log("  delete it: terse forwarders emit the bare id and nothing else.");
  if (defects.length) process.exitCode = 1;
}

// exitCode is set to 1 above when a value-field defect is present, so this is
// usable as a gate; a crash is 2 so "tool broke" never reads as "library clean".
main().then(() => process.exit(process.exitCode ?? 0)).catch((e) => { console.error("crash:", e); process.exit(2); });
