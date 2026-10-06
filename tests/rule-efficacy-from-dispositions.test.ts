/**
 * An analyst's verdict reaches the rule that fired, and the rules can be
 * ranked by it.
 *
 * The data model for per-rule efficacy existed — correlation_rules.
 * false_positive_count, alerts.metadata.feedback, recordAlertFeedback(),
 * two /stats routes and a /noisy route — and the UI never fed it. The SIEM
 * Alerts page's "Mark as false positive" calls POST /api/siem/alerts/:id/
 * resolve, which set the alert's status and wrote a note and nothing else:
 * no metadata.feedback, no counter bump. So /noisy, the only ranking, was
 * blind to the one place verdicts were actually given. And the more common
 * verdict — an OFFENSE marked false_positive from the queue — never touched
 * the alert rows at all.
 *
 * Now:
 *  - /alerts/:id/resolve goes through recordAlertFeedback (status, metadata,
 *    the rule's counter, resolved_at and the note move together);
 *  - GET /api/siem/correlation-rules/efficacy derives per-rule fired / false
 *    positives / true positives / precision from the alerts a rule produced
 *    AND the offenses they were stitched into, ranked noisiest first;
 *  - the Correlation Rules page shows the noisiest rules and each rule's
 *    false-positive count and precision.
 *
 * Drives the real routes over HTTP (registerRoutes on a bare express app,
 * the fake session the other http-integration gates use) against a real
 * database, and reads the rows back with SQL.
 *
 * Run: DATABASE_URL=… npx tsx tests/rule-efficacy-from-dispositions.test.ts
 */
import express from "express";
import pg from "pg";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
  process.exit(1);
}
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, "");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID(), tenantB = randomUUID();
const analystA = randomUUID();
const ruleNoisy = randomUUID(), ruleClean = randomUUID(), ruleQuiet = randomUUID(), ruleForeign = randomUUID();
const offenseFp = randomUUID();
// ruleNoisy: a1 marked FP from the alerts page; a2 untouched but inside an
// offense the queue marks false_positive; a3 nobody has looked at.
// ruleClean: a4 resolved as a true positive from the alerts page.
// ruleQuiet: never fired. ruleForeign: tenant B's, must never appear.
const a1 = randomUUID(), a2 = randomUUID(), a3 = randomUUID(), a4 = randomUUID(), b1 = randomUUID();

async function cleanup() {
  try {
    await pool.query(`DELETE FROM alert_notes WHERE alert_id = ANY($1::text[])`, [[a1, a2, a3, a4, b1]]);
    await pool.query(`DELETE FROM alerts WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM offenses WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM correlation_rules WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM users WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [tenantA, tenantB]);
  } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
    return { status: res.status, body: parsed };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `eff-A-${S}`, `a-${S}@example.test`, tenantB, `eff-B-${S}`, `b-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, output_severity)
       VALUES ($1,$2,'Noisy brute-force heuristic','threshold','[]'::jsonb,'high'),
              ($3,$2,'Clean lateral-movement rule','sequence','[]'::jsonb,'critical'),
              ($4,$2,'Quiet rule that never fired','threshold','[]'::jsonb,'low'),
              ($5,$6,'Other tenant''s rule','threshold','[]'::jsonb,'high')`,
      [ruleNoisy, tenantA, ruleClean, ruleQuiet, ruleForeign, tenantB]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,'Stitched from the noisy rule','d','high','open','authentication','correlation_engine',60)`,
      [offenseFp, tenantA]);
    await pool.query(
      `INSERT INTO alerts (id, tenant_id, title, severity, category, status, correlation_rule_id, offense_id)
       VALUES ($1,$2,'a1 noisy','high','intrusion','new',$3,NULL),
              ($4,$2,'a2 noisy in offense','high','intrusion','new',$3,$5),
              ($6,$2,'a3 noisy untriaged','high','intrusion','new',$3,NULL),
              ($7,$2,'a4 clean','critical','intrusion','new',$8,NULL),
              ($9,$10,'b1 foreign','high','intrusion','false_positive',$11,NULL)`,
      [a1, tenantA, ruleNoisy, a2, offenseFp, a3, a4, ruleClean, b1, tenantB, ruleForeign]);
    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    console.log("\n=== 1. the alerts page's false-positive verdict reaches the rule ===");
    let r = await api("POST", `/api/siem/alerts/${a1}/resolve`, { isFalsePositive: true, resolution: "Scanner noise from the vuln team" });
    ok(r.status === 200, `POST /alerts/:id/resolve (isFalsePositive) → 200 (got ${r.status} ${JSON.stringify(r.body).slice(0, 120)})`);
    let row = (await pool.query(`SELECT status, resolved_at, metadata FROM alerts WHERE id = $1`, [a1])).rows[0];
    ok(row?.status === "false_positive", "the alert is false_positive");
    ok(!!row?.resolved_at, "resolved_at is stamped");
    ok(row?.metadata?.feedback?.isFalsePositive === true, "metadata.feedback records the verdict (it never did from this route)");
    ok(String(row?.metadata?.feedback?.submittedBy ?? "").includes(`ada-${S}`), "…and who gave it");
    const cnt = (await pool.query(`SELECT false_positive_count FROM correlation_rules WHERE id = $1`, [ruleNoisy])).rows[0];
    ok(Number(cnt?.false_positive_count) === 1, `the rule's false_positive_count is 1 (got ${cnt?.false_positive_count}) — THE wiring bug`);
    const note = (await pool.query(`SELECT content FROM alert_notes WHERE alert_id = $1`, [a1])).rows;
    ok(note.length === 1 && /false positive/.test(note[0].content) && /Scanner noise/.test(note[0].content), "one note carries the verdict and the resolution text");
    r = await api("POST", `/api/siem/alerts/${a1}/resolve`, { isFalsePositive: true, resolution: "again" });
    ok(r.status === 400, `a second verdict on a resolved alert is refused (${r.status})`);

    console.log("\n=== 2. a true-positive resolution is a verdict too ===");
    r = await api("POST", `/api/siem/alerts/${a4}/resolve`, { isFalsePositive: false, resolution: "Confirmed, contained", rootCause: "Stolen creds" });
    ok(r.status === 200, `resolve as true positive → 200 (${r.status})`);
    row = (await pool.query(`SELECT status, metadata FROM alerts WHERE id = $1`, [a4])).rows[0];
    ok(row?.status === "resolved" && row?.metadata?.feedback?.isFalsePositive === false, "status resolved, feedback says not a false positive");
    const clean = (await pool.query(`SELECT false_positive_count FROM correlation_rules WHERE id = $1`, [ruleClean])).rows[0];
    ok(Number(clean?.false_positive_count ?? 0) === 0, "the clean rule's counter is untouched");

    console.log("\n=== 3. an OFFENSE marked false_positive from the queue counts against its alerts' rule ===");
    r = await api("PATCH", `/api/offenses/${offenseFp}`, { status: "false_positive" });
    ok(r.status === 200, `PATCH /api/offenses/:id {status: false_positive} → 200 (${r.status})`);
    row = (await pool.query(`SELECT status FROM alerts WHERE id = $1`, [a2])).rows[0];
    ok(row?.status === "new", "the alert row itself is untouched (no cascade of writes) — the verdict is derived at read time");

    console.log("\n=== 4. the efficacy ranking ===");
    r = await api("GET", `/api/siem/correlation-rules/efficacy`);
    ok(r.status === 200 && Array.isArray(r.body?.rules), `GET /api/siem/correlation-rules/efficacy → 200 with rules[] (${r.status})`);
    const rules: any[] = r.body?.rules ?? [];
    const byId = new Map(rules.map((x) => [x.ruleId, x]));
    const noisy = byId.get(ruleNoisy), cleanRow = byId.get(ruleClean);
    ok(!!noisy && !!cleanRow, "both rules that fired are present");
    ok(!byId.has(ruleQuiet), "a rule that never fired is not listed");
    ok(!byId.has(ruleForeign), "the other tenant's rule is not listed (tenant isolation)");
    ok(noisy?.fired === 3, `noisy: fired 3 (got ${noisy?.fired})`);
    ok(noisy?.falsePositives === 2, `noisy: 2 false positives — one from the alert verdict, one via the offense (got ${noisy?.falsePositives})`);
    ok(noisy?.truePositives === 0 && noisy?.untriaged === 1, `noisy: 0 true positives, 1 untriaged (got ${noisy?.truePositives}/${noisy?.untriaged})`);
    ok(noisy?.precision === 0, `noisy: precision 0 (got ${noisy?.precision})`);
    ok(cleanRow?.fired === 1 && cleanRow?.falsePositives === 0 && cleanRow?.truePositives === 1 && cleanRow?.precision === 1,
      `clean: fired 1, 0 FP, 1 TP, precision 1 (got ${JSON.stringify(cleanRow)})`);
    ok(rules.indexOf(noisy) < rules.indexOf(cleanRow), "noisiest first");
    ok(typeof noisy?.lastFired === "string" && typeof noisy?.ruleName === "string" && typeof noisy?.isEnabled === "boolean", "each row carries name, enabled, lastFired");
    r = await api("GET", `/api/siem/correlation-rules/efficacy?limit=1`);
    ok(r.status === 200 && r.body?.rules?.length === 1 && r.body.rules[0].ruleId === ruleNoisy, "?limit=1 keeps the noisiest");
    r = await api("GET", `/api/siem/correlation-rules/efficacy?limit=bogus`);
    ok(r.status === 200, "a bad limit falls back to the default rather than 500");
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log("\n=== source pins ===");
  const siem = read("server/routes/productionSiem.ts");
  const resolve = siem.slice(siem.indexOf('router.post("/alerts/:id/resolve"'), siem.indexOf('router.post("/alerts/:id/resolve"') + 3000);
  ok(/recordAlertFeedback\(\{/.test(resolve), "/alerts/:id/resolve goes through recordAlertFeedback");
  ok(!/db\.update\(alerts\)/.test(resolve), "…and no longer updates the alert row on its own");
  ok(siem.indexOf('router.get("/correlation-rules/efficacy"') < siem.indexOf('router.get("/correlation-rules/:id"'),
    "the efficacy route is declared before /correlation-rules/:id, so \"efficacy\" is not read as a rule id");
  const page = read("client/src/pages/correlation-rules.tsx");
  ok(/queryKey: \['\/api\/siem\/correlation-rules\/efficacy'\]/.test(page), "the Correlation Rules page queries the efficacy route");
  ok(/data-testid="card-noisiest-rules"/.test(page), "…renders a Noisiest rules card");
  ok(/data-testid=\{`rule-efficacy-\$\{rule\.id\}`\}/.test(page) && /False positives: \{/.test(page) && /Precision: \{pct\(/.test(page),
    "…and each rule row shows its false-positive count and precision");
  const fb = read("server/alertFeedback.ts");
  ok(/resolved_at = COALESCE\(resolved_at, NOW\(\)\)/.test(fb), "recordAlertFeedback stamps resolved_at on the first verdict");
  ok(/LEFT JOIN offenses o ON o\.id = a\.offense_id/.test(fb) && /o\.status = 'false_positive'/.test(fb), "efficacy joins the offense so a queue verdict counts");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("✅ a verdict reaches the rule that fired, from the alert or from its offense, and the rules rank by it.");
  process.exit(0);
}

main().catch(async (e) => { console.error("crash:", e); await cleanup().catch(() => {}); process.exit(2); });
