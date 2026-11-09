/**
 * Escalating an alert names a person the row can hold — or nobody — and never 500s.
 *
 * WHAT WAS WRONG. The alerts page's per-row Escalate sent
 * `{ escalatedTo: 'security-team' }`. The route wrote that string straight
 * into alerts.escalated_to, which is a foreign key to users.id, so Postgres
 * refused it and the analyst saw 500 "Failed to escalate alert" — every time,
 * for every alert, since the button existed. The page then rendered
 * "Escalated:" from `alert.escalatedAt`, a column that does not exist, so an
 * escalation that DID land (through the API) was invisible on the page.
 *
 * WHAT THIS PINS. Sections 1-4 drive the REAL route over HTTP against a real
 * database — express + a stand-in session + registerRoutes — and read the
 * row back with SQL: a label is refused with 400 (not 500) and the row is
 * untouched; a user from another tenant is refused the same way; a user in
 * this tenant is stored, the status and level move, and the note names them;
 * no target at all still escalates (to "next level"). Section 5 pins the page
 * to that contract: it offers the assignable-users directory and sends an id
 * or nothing, and it renders the escalation from escalatedTo/escalationLevel.
 *
 * Run: DATABASE_URL=… npx tsx tests/alert-escalate-reaches-a-user.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const analystA = randomUUID();
const leadA = randomUUID();
const userB = randomUUID();
const alertId = randomUUID();

async function cleanup() {
  for (const t of [tenantA, tenantB]) {
    try { await purgeTenant(pool, t); } catch { /* best effort */ }
  }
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

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `esc-A-${S}`, `a-${S}@example.test`, tenantB, `esc-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Ada','Lovelace',$3,'analyst'),
              ($4,$5,'Grace','Hopper',$3,'analyst'),
              ($6,$7,'Else','Where',$8,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA, leadA, `grace-${S}@example.test`, userB, `else-${S}@example.test`, tenantB]);
    await pool.query(
      `INSERT INTO alerts (id, tenant_id, title, description, severity, category, status)
       VALUES ($1,$2,'Brute force from 10.0.0.9','d','high','intrusion','new')`,
      [alertId, tenantA]);

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    async function escalate(body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}/api/siem/alerts/${alertId}/escalate`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }
    const row = async () =>
      (await pool.query(`SELECT status, escalated_to, escalation_level FROM alerts WHERE id = $1`, [alertId])).rows[0] as
        { status: string; escalated_to: string | null; escalation_level: number };
    const notes = async () =>
      (await pool.query(`SELECT note_type, content FROM alert_notes WHERE alert_id = $1 ORDER BY created_at`, [alertId])).rows as
        Array<{ note_type: string; content: string }>;

    console.log("\n=== 1. the label the page used to send is refused up front, not by Postgres ===");
    {
      const r = await escalate({ escalatedTo: "security-team", reason: "Requires further investigation" });
      const after = await row();
      ok(r.status === 400, `'security-team' is a 400, not a 500  [${r.status} ${JSON.stringify(r.body).slice(0, 80)}]`);
      ok(/user in this tenant/i.test(String(r.body?.error)), "…and the reason says what escalatedTo has to be");
      ok(after.status === "new" && after.escalated_to === null && Number(after.escalation_level) === 0,
        `…and the row is untouched  [${after.status} / ${after.escalated_to} / level ${after.escalation_level}]`);
      ok((await notes()).length === 0, "…with no escalation note written for a refusal");
    }

    console.log("\n=== 2. a user from another tenant is refused the same way ===");
    {
      const r = await escalate({ escalatedTo: userB, reason: "wrong tenant" });
      const after = await row();
      ok(r.status === 400, `another tenant's user id is a 400  [${r.status}]`);
      ok(after.status === "new" && after.escalated_to === null, "…and the row is untouched");
    }

    console.log("\n=== 3. a user in this tenant is stored, and the note names them ===");
    {
      const r = await escalate({ escalatedTo: leadA, reason: "Needs a second pair of eyes" });
      const after = await row();
      ok(r.status === 200, `escalating to a real user succeeds  [${r.status} ${JSON.stringify(r.body).slice(0, 60)}]`);
      ok(after.escalated_to === leadA, `…escalated_to IS that user  [${after.escalated_to}]`);
      ok(after.status === "escalated" && Number(after.escalation_level) === 1,
        `…status escalated, level 1  [${after.status} / ${after.escalation_level}]`);
      ok(r.body?.escalatedTo === leadA && r.body?.escalationLevel === 1,
        "…and the response row carries escalatedTo and escalationLevel — the fields the page renders");
      const n = await notes();
      ok(n.length === 1 && n[0].note_type === "escalation" && /Grace Hopper/.test(n[0].content) && /second pair of eyes/.test(n[0].content),
        `…and the escalation note names the person and the reason  [${n[0]?.content}]`);
    }

    console.log("\n=== 4. no target at all still escalates — to the next level ===");
    {
      const r = await escalate({ reason: "Shift handover" });
      const after = await row();
      ok(r.status === 200, `an escalation with no target is accepted  [${r.status}]`);
      ok(after.escalated_to === null && Number(after.escalation_level) === 2,
        `…escalated_to cleared, level 2  [${after.escalated_to} / ${after.escalation_level}]`);
      const n = await notes();
      ok(n.length === 2 && /next level/.test(n[1].content), `…and the note says "next level"  [${n[1]?.content}]`);
    }

    console.log("\n=== 5. the list row carries what the page renders, and the page renders exactly that ===");
    {
      const res = await fetch(`http://127.0.0.1:${port}/api/siem/alerts?limit=50`);
      const items: any[] = await res.json();
      const mine = items.find((a) => a.id === alertId);
      ok(res.status === 200 && !!mine, `GET /alerts returns the alert  [${res.status}]`);
      ok(mine && "escalatedTo" in mine && mine.escalationLevel === 2, "…with escalatedTo and escalationLevel on the row");
      ok(mine && !("escalatedAt" in mine), "…and no escalatedAt — the page must not read a field that is not there");

      const page = read("client/src/pages/siem-alerts.tsx");
      ok(!/security-team/.test(page), "the page no longer sends the 'security-team' label");
      ok(!/escalatedAt/.test(page), "…and no longer reads escalatedAt");
      ok(/queryKey: \["\/api\/users\/assignable"\]/.test(page), "it reads the assignable-users directory for the picker");
      ok(/escalatedTo: escalateTo === NEXT_LEVEL \? null : escalateTo,/.test(page),
        "…and sends the chosen user's id, or null for the next level");
      ok(/\{ escalatedTo: escalatedTo \?\? undefined, reason \}/.test(page),
        "…so the wire body carries a users.id or omits the field");
      ok(/\(alert\.status === 'escalated' \|\| \(alert\.escalationLevel \?\? 0\) > 0\) && \(/.test(page)
        && /level \{alert\.escalationLevel \|\| 1\}/.test(page) && /to \$\{userLabel\(alert\.escalatedTo\)\}/.test(page),
        "the row's Escalated line reads escalationLevel and escalatedTo (named through the directory)");
      ok(/data-testid="select-escalate-to"/.test(page) && /data-testid="button-confirm-escalate"/.test(page),
        "the picker dialog exists with a target select and a confirm button");

      const route = read("server/routes/productionSiem.ts");
      ok(/const target = await resolveEscalationTarget\(tenantId, validation\.data\.escalatedTo\);\s*if \(!target\.ok\) return res\.status\(400\)\.json\(\{ error: target\.error \}\);/.test(route),
        "the route resolves the target before touching the row");
      ok(/escalatedTo: target\.userId,/.test(route), "…and stores the resolved id, never the raw body value");
    }
  } finally {
    server.close();
    await cleanup();
    for (const t of [tenantA, tenantB]) {
      const residue = await tenantResidue(pool, t);
      ok(residue.total === 0, `no residue for ${t.slice(0, 8)}  ${JSON.stringify(residue.byTable)}`);
    }
    await pool.end();
  }

  console.log(`\n=== alert-escalate-reaches-a-user: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
