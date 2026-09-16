// ── The fan-out rule must count HOSTS, not events ───────────────────────────
//
// `Ransomware Network Propagation` claims "one machine wrote to the admin share
// of four or more DIFFERENT servers". That claim lives entirely in
// `uniqueField: "hostname"`, and a uniqueField is the one piece of rule logic
// that can fail completely silently:
//
//   · `hostname` is NOT in SECURITY_LOG_COLUMN_MAP, so it does not resolve
//     through the SQL column path at all — only through PAYLOAD_FIELD_PATHS'
//     `host.name` / `host.hostname`;
//   · a uniqueField that resolves to "" on every candidate counts ZERO forever,
//     so the rule never fires however wide the spread;
//   · and if the uniqueField were dropped or misspelled, the rule degrades to a
//     PLAIN EVENT COUNT — four writes to the SAME server would alert as
//     "propagation", which is the opposite of what it says.
//
// Both failures are invisible to every other gate in this repo: the probe
// matches conditions only, the efficacy suite matches conditions only, and the
// threshold false-positive bench measures benign traffic. So this test drives
// the REAL fire path — insert rows, call fireIfThresholdMet, look for an alert
// row — in both directions.
//
// Run: tsx tests/ransomware-fanout-counts-distinct-hosts.test.ts   (needs DATABASE_URL)

import { randomUUID } from "crypto";
import { Client } from "pg";
import * as rp from "../server/realtimePipeline";
import { parseLogLine } from "../server/logParsers";
import { normalizeParsedLine } from "../server/logNormalizer";

const RULE = "Ransomware Network Propagation";
const TENANT = "fanout-test";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, what: string) {
  if (cond) { passed++; console.log(`  ✓ ${what}`); }
  else { failed++; fails.push(what); console.log(`  ✗ FAIL: ${what}`); }
}

/** A real Windows 5145 admin-share WRITE, as the target server writes it. */
const line = (host: string, src: string, file: string) =>
  `<13>Sep 16 09:30:00 ${host} Microsoft-Windows-Security-Auditing: 5145 A network share object was ` +
  `checked to see whether client can be granted desired access. Subject: Account Name: attacker ` +
  `Network Information: Source Address: ${src} Share Information: Share Name: \\\\*\\ADMIN$ ` +
  `Relative Target Name: ${file} Access Request Information: Accesses: WriteData (or AddFile)`;

/** The event ingest would produce for a raw line: parsed, then NORMALISED. */
function build(raw: string) {
  const p: any = parseLogLine(raw);
  let np: any;
  try { np = normalizeParsedLine(p as any, undefined, raw); } catch { np = undefined; }
  return {
    tenantId: TENANT, source: p?.source ?? "unknown", level: p?.level ?? "info",
    category: p?.category ?? "general", message: p?.message ?? "",
    sourceIp: p?.sourceIp ?? null, destinationIp: p?.destinationIp ?? null,
    user: p?.user ?? null, port: p?.port ?? null, protocol: p?.protocol ?? null,
    action: p?.action ?? null,
    normalizedPayload: np, rawPayload: { raw }, timestamp: new Date(),
  } as any;
}

async function main() {
  const url = process.env.DATABASE_URL;
  if (!url) { console.error("DATABASE_URL is required"); process.exit(2); }
  const c = new Client({ connectionString: url });
  await c.connect();

  // The bench tenant and the system user must exist, or the foreign keys on
  // security_logs and alerts reject every insert.
  await c.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "Ransomware Fan-out Test", "fanout@local"]);
  await c.query(
    `INSERT INTO users (id, email, first_name, last_name, is_active)
     VALUES ('system','system@exsiem.local','ExSIEM','System',false) ON CONFLICT (id) DO NOTHING`);

  await rp.ensureRulesLoaded(60_000);
  const all = (rp as any)._compiledRulesSnapshot() as any[];
  // A near-empty library would make every assertion below pass for the wrong
  // reason, the same trap tools/rule-firing-probe.ts now refuses on.
  ok(all.length >= 200, `the rule library loaded  [${all.length} compiled rules]`);

  const def = all.find((r) => r.name === RULE && (r.tenantId || "") === "default");
  ok(!!def, `"${RULE}" is in the library`);
  if (!def) { await c.end(); return report(); }

  ok(def.uniqueField === "hostname",
    `…and counts DISTINCT hostnames, not events  [uniqueField=${JSON.stringify(def.uniqueField)}]`);
  ok(def.groupByField === "sourceIp",
    `…grouped by the spreading machine  [groupBy=${JSON.stringify(def.groupByField)}]`);
  ok((def.threshold ?? 1) >= 3,
    `…and needs several targets, not one  [threshold=${def.threshold}]`);

  // Both pivots must actually RESOLVE on the record this rule is about. Checked
  // here rather than reasoned about, because "" is the silent failure.
  //
  // NOTE ON THE EVENT SHAPE, because the first version of this test got it
  // wrong and the mistake is instructive. `hostname` resolves only through
  // `normalizedPayload.host.name`, which `normalizeParsedLine` produces at
  // ingest and `hydrateThresholdRow` restores from the `normalized_payload`
  // COLUMN when candidates are fetched back. A test that builds a bare event
  // and inserts no normalized_payload gives the resolver nothing, so the pivot
  // is "" and NOTHING fires — which made the "four writes to one server does
  // not fire" assertion pass for entirely the wrong reason. Build the event the
  // way ingest does, and persist the column.
  {
    const raw = line("FS09", "10.9.9.9", "svc.exe");
    const ev = build(raw);
    ok(rp.resolveGroupKey(ev as any, "sourceIp") === "10.9.9.9",
      "the groupBy pivot resolves to the CLIENT address on a real 5145 record");
    // Compared case-insensitively on purpose: resolveGroupKey lowercases, which
    // is correct — FS09 and fs09 are one host and must count once — and an
    // exact-case assertion here failed while the pivot was working perfectly.
    ok(rp.resolveGroupKey(ev as any, "hostname") === "fs09",
      "…and the uniqueField pivot resolves to the TARGET server, which is the host that wrote the log");
  }

  const rule = { ...def, tenantId: TENANT };
  const wipe = async () => {
    await c.query(`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id=$1)`, [TENANT]);
    await c.query(`DELETE FROM alerts WHERE tenant_id=$1`, [TENANT]);
    await c.query(`DELETE FROM offenses WHERE tenant_id=$1`, [TENANT]);
    await c.query(`DELETE FROM security_logs WHERE tenant_id=$1`, [TENANT]);
  };

  /** Ingest one write per host, then ask the engine whether the window fired. */
  async function run(hosts: string[], src: string): Promise<boolean> {
    await wipe();
    let last: any = null;
    const now = Date.now();
    for (let i = 0; i < hosts.length; i++) {
      const raw = line(hosts[i], src, `payload${i}.exe`);
      const ev = build(raw);
      ev.timestamp = new Date(now - (hosts.length - i) * 30_000);
      await c.query(
        `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message,
           source_ip, destination_ip, "user", raw_payload, normalized_payload)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
        [randomUUID(), TENANT, ev.timestamp, ev.source, ev.level, ev.category, ev.message,
         ev.sourceIp, ev.destinationIp, ev.user, JSON.stringify({ raw }),
         ev.normalizedPayload ? JSON.stringify(ev.normalizedPayload) : null]);
      last = ev;
    }
    const before = Number((await c.query(
      `SELECT COUNT(*)::int n FROM alerts WHERE tenant_id=$1 AND correlation_rule_id=$2`,
      [TENANT, rule.id])).rows[0].n);
    try { await (rp as any).fireIfThresholdMet(rule, last); } catch (e) { console.log("    (fire threw:", String(e).slice(0, 120), ")"); }
    const after = Number((await c.query(
      `SELECT COUNT(*)::int n FROM alerts WHERE tenant_id=$1 AND correlation_rule_id=$2`,
      [TENANT, rule.id])).rows[0].n);
    return after > before;
  }

  // ── The claim.
  const spread = await run(["FS01", "FS02", "FS03", "FS04"], "10.0.0.55");
  ok(spread, "FOUR different servers written to from one machine raises the alert — the spread itself");

  // ── The discrimination, and the reason this file exists. Four writes to ONE
  // server is an administrator staging a build, and a plain event count would
  // call it propagation.
  const oneHost = await run(["FS01", "FS01", "FS01", "FS01"], "10.0.0.55");
  ok(!oneHost, "…and four writes to the SAME server does NOT, because the count is over distinct hosts");

  // ── Below the threshold, so the number is doing work rather than decorating.
  const three = await run(["FS01", "FS02", "FS03"], "10.0.0.55");
  ok(!three, "…and three servers stays quiet, so the threshold is not ornamental");

  await wipe();
  await c.end();
  return report();
}

function report() {
  console.log(`\nransomware fan-out: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("The spread is counted in hosts, not in events.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
