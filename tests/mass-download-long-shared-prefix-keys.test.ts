/**
 * Distinct objects must stay distinct however long their names are.
 *
 * `Cloud Storage Mass File Download` counts DISTINCT objects — `uniqueField:
 * "object_key"`, which resolves through `file.path`, which the CloudTrail
 * parser fills from `requestParameters.key`. That fill clipped the key to 200
 * characters, a display bound used as an identity. S3 keys run to 1024 bytes
 * and real ones share long prefixes: `tenants/<uuid>/exports/2026/09/21/…` is
 * past 200 characters before the part number. Every object under such a prefix
 * therefore produced the SAME group key, the distinct count read 1 however many
 * objects were taken, and the mass-exfiltration rule could not fire (audit
 * M-05: two independent 215-character keys sharing 200 characters collapsed).
 *
 * The parser-level check below is the cheap half. The half that matters is the
 * one the auditor asked for and the one the collapse actually broke: MANY
 * distinct keys under one long prefix, written to the database and run through
 * the real `fireIfThresholdMet`, ending in an offense. Counting and matching are
 * different questions, and only the end-to-end run asks the one that failed.
 *
 * Run: DATABASE_URL=… npx tsx tests/mass-download-long-shared-prefix-keys.test.ts
 */
import { randomUUID } from "crypto";
import { Client } from "pg";
import * as rp from "../server/realtimePipeline";
import { parseLogLine } from "../server/logParsers";
import { normalizeParsedLine } from "../server/logNormalizer";
import { canonicalObjectIdentity, OBJECT_IDENTITY_TEXT_MAX } from "../server/lib/objectIdentity";

const RULE = "Cloud Storage Mass File Download";
const TENANT = "massdl-longkey-test";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, what: string) {
  if (cond) { passed++; console.log(`  ✓ ${what}`); }
  else { failed++; fails.push(what); console.log(`  ✗ FAIL: ${what}`); }
}

/** A realistic long S3 prefix — already past the old 200-character clip. */
const PREFIX = `tenants/${"0123456789abcdef".repeat(12)}/exports/2026/09/21/`;

/** A real CloudTrail S3 data event, as AWS delivers one. */
const line = (user: string, key: string) => JSON.stringify({
  eventVersion: "1.08",
  eventTime: "2026-09-21T14:22:10Z",
  eventSource: "s3.amazonaws.com",
  eventName: "GetObject",
  userIdentity: { type: "IAMUser", userName: user },
  requestParameters: { bucketName: "contoso-finance", key },
  sourceIPAddress: "203.0.113.9",
  recipientAccountId: "123456789012",
});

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
  console.log(`\n── 1. The pivot, on records whose keys differ only past character ${OBJECT_IDENTITY_TEXT_MAX} ──`);
  {
    const a = `${PREFIX}part-00001.parquet`;
    const b = `${PREFIX}part-00002.parquet`;
    ok(a.length > 200 && b.length > 200 && a.slice(0, 200) === b.slice(0, 200),
      `the two keys are ${a.length} characters and share their first 200 — the exact shape of the audit's probe`);
    const ka = rp.resolveGroupKey(build(line("attacker", a)) as any, "object_key");
    const kb = rp.resolveGroupKey(build(line("attacker", b)) as any, "object_key");
    ok(ka !== "" && kb !== "", `the pivot resolves on a CloudTrail data event  [${ka.length} chars]`);
    ok(ka !== kb, "two distinct long keys under one long prefix resolve to DIFFERENT object identities");
    ok(ka.startsWith(PREFIX.slice(0, 200).toLowerCase()),
      "…and the identity still opens with the readable head of the key, so an analyst can read it");
    ok(ka.length <= 240 && kb.length <= 240, `…while staying bounded  [${ka.length} chars]`);

    // A short key — every ordinary object — must be untouched, or existing
    // rules, hunts and saved searches written against a literal key stop
    // matching.
    const short = "exports/customers.csv";
    ok(rp.resolveGroupKey(build(line("jdoe", short)) as any, "object_key") === short,
      "a key shorter than the bound is carried through UNCHANGED (no digest, nothing to re-learn)");
    ok(canonicalObjectIdentity(short) === short && canonicalObjectIdentity(a) !== a,
      "canonicalObjectIdentity clips-and-digests only what exceeds the bound");
    ok(canonicalObjectIdentity(a) === canonicalObjectIdentity(a),
      "…and is stable: the same key yields the same identity on every worker, with no shared state");
  }

  const url = process.env.DATABASE_URL;
  if (!url || /127\.0\.0\.1:1\//.test(url)) {
    console.log("\n  (no reachable DATABASE_URL — the end-to-end half needs the seeded rule library)");
    return report(true);
  }
  const c = new Client({ connectionString: url });
  await c.connect();

  await c.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "Mass Download Long Key Test", "massdl-longkey@local"]);
  await c.query(
    `INSERT INTO users (id, email, first_name, last_name, is_active)
     VALUES ('system','system@exsiem.local','ExSIEM','System',false) ON CONFLICT (id) DO NOTHING`);

  console.log("\n── 2. End to end: many distinct objects under ONE long prefix ──");
  await rp.ensureRulesLoaded(60_000);
  const all = (rp as any)._compiledRulesSnapshot() as any[];
  ok(all.length >= 200, `the rule library loaded  [${all.length} compiled rules]`);
  const def = all.find((r) => r.name === RULE && (r.tenantId || "") === "default");
  ok(!!def, `"${RULE}" is in the library`);
  if (!def) { await c.end(); return report(false); }
  ok(def.uniqueField === "object_key", `…and counts DISTINCT objects  [uniqueField=${JSON.stringify(def.uniqueField)}]`);

  const rule = { ...def, tenantId: TENANT };
  const wipe = async () => {
    await c.query(`DELETE FROM log_offense_mapping WHERE offense_id IN (SELECT id FROM offenses WHERE tenant_id=$1)`, [TENANT]);
    await c.query(`DELETE FROM alerts WHERE tenant_id=$1`, [TENANT]);
    await c.query(`DELETE FROM offenses WHERE tenant_id=$1`, [TENANT]);
    await c.query(`DELETE FROM security_logs WHERE tenant_id=$1`, [TENANT]);
  };

  /** Ingest one GetObject per key, then ask the engine whether the window fired. */
  async function run(keys: string[], user: string): Promise<boolean> {
    await wipe();
    let last: any = null;
    const now = Date.now();
    for (let i = 0; i < keys.length; i++) {
      const raw = line(user, keys[i]);
      const ev = build(raw);
      ev.timestamp = new Date(now - (keys.length - i) * 3_000); // inside the window, oldest first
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
    try { await (rp as any).fireIfThresholdMet(rule, last); } catch (e) { console.log("    (fire threw:", String(e).slice(0, 160), ")"); }
    const after = Number((await c.query(
      `SELECT COUNT(*)::int n FROM alerts WHERE tenant_id=$1 AND correlation_rule_id=$2`,
      [TENANT, rule.id])).rows[0].n);
    return after > before;
  }

  const n = Number(def.threshold ?? 100);
  const longKeys = (count: number) =>
    Array.from({ length: count }, (_, i) => `${PREFIX}part-${String(i).padStart(5, "0")}.parquet`);

  // ── The claim the collapse silently broke.
  ok(await run(longKeys(n), "attacker"),
    `${n} DIFFERENT objects under one ${PREFIX.length}-character prefix raise the alert — they are ${n} objects, not 1`);

  // ── The digest must create distinctness only where the key does.
  const one = `${PREFIX}part-00000.parquet`;
  ok(!(await run(Array.from({ length: n }, () => one), "svc_app")),
    `…and ${n} reads of the SAME long key does NOT — a clipped identity must not manufacture distinctness either`);

  // ── The threshold is still doing work.
  ok(!(await run(longKeys(n - 1), "attacker")),
    `…and ${n - 1} distinct long keys stays quiet, so the count is real rather than "anything long fires"`);

  await wipe();
  await c.end();
  return report(false);
}

function report(parserOnly: boolean) {
  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Long shared-prefix object identity gate: ${passed} passed, ${failed} failed${parserOnly ? " (parser half only)" : ""}`);
  console.log("═══════════════════════════════════════════════════\n");
  if (failed > 0) {
    console.log("❌ Distinct cloud-storage objects still collapse into one identity.");
    console.log("Failures:\n  - " + fails.join("\n  - "));
    process.exit(1);
  }
  console.log("✅ A long shared prefix no longer hides a mass download.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
