/**
 * A saved gate rule applies to the very next line — no cache window.
 *
 * getTenantRules() caches compiled tenant rules for 5 minutes (RULE_CACHE_TTL)
 * and exports invalidateTenantRuleCache() with the note "call from CRUD
 * routes". This gate exists so that call can never be quietly dropped from the
 * create/update/delete routes: if it were, an operator who saves a DROP rule to
 * stop a flood would watch the flood continue for up to five minutes on the node
 * that took the write, with the rule showing as saved.
 *
 * Verified live before this gate was written: POST -> the next gateLog() call
 * returns `drop tenant-rule:<id>`; DELETE -> the next call stores again.
 *
 * Scope stated plainly: this proves the node that RECEIVED the write. Other
 * workers in a cluster still pick the rule up within the TTL (documented in
 * docs/API.md); an in-process invalidation cannot reach them.
 *
 * Usage: npx tsx tests/gate-rule-applies-immediately.test.ts  (needs DATABASE_URL)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import pg from "pg";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set"); process.exit(1); }
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;
const app = express(); app.use(express.json());
app.use((req: any, _res, next) => { req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() }; next(); });
const { registerRoutes } = await import("../server/routes");
await registerRoutes(app as any);
const { gateLog } = await import("../server/logGate");
const server = app.listen(0); await new Promise<void>((r) => server.once("listening", () => r()));
const port = (server.address() as any).port;

const tenantId = "default";
const uid = randomUUID();
const marker = `GRGATE-${randomUUID().slice(0, 8)}`;
// Each line differs in CONTENT (not just its timestamp): the gate's dedup LRU
// keys on the parsed message, so four otherwise-identical lines would make the
// last one a `duplicate` drop and prove nothing about the rule.
const line = (n: number) => `Sep 16 12:00:0${n} host1 sshd[123]: Accepted publickey for user${n} from 10.0.0.${n + 1} port 22 ssh2 ${marker}-${n}`;
let ruleId: string | null = null;
try {
  // Every real install has the `default` tenant (boot creates it). A CI database
  // that was only pushed does not, and users.tenant_id is a foreign key.
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ('default', 'Default', 'ci@example.com') ON CONFLICT (id) DO NOTHING`);
  await pool.query(`INSERT INTO users (id, email, tenant_id, role) VALUES ($1,$2,$3,'superadmin')`, [uid, `grgate-${uid}@example.test`, tenantId]);
  SESSION = { nativeUserId: uid, loginAt: Date.now() };
  const call = async (method: string, path: string, body?: unknown) => {
    const r = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { "content-type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
    let j: any = null; try { j = await r.json(); } catch { /* no body */ }
    return { status: r.status, body: j };
  };

  console.log("\n── the rule takes effect on the next line ──");
  const before = await gateLog(line(0), "sshd", "info", "auth", tenantId);
  ok(before.action === "store", `control: the line is stored before any rule exists (${before.reason})`);
  const created = await call("POST", "/api/gate-rules", { name: `gate-${marker}`, type: "drop", pattern: marker });
  ruleId = created.body?.id ?? null;
  ok(created.status === 201 && !!ruleId, `POST /api/gate-rules creates the drop rule (got ${created.status})`);
  const after = await gateLog(line(1), "sshd", "info", "auth", tenantId);
  ok(after.action === "drop" && after.reason === `tenant-rule:${ruleId}`,
    `the very next gateLog() drops on that rule — no wait, no cache window (got ${after.action} ${after.reason})`);

  console.log("\n── an update takes effect on the next line ──");
  const upd = await call("PUT", `/api/gate-rules/${ruleId}`, { type: "keep" });
  ok(upd.status === 200, `PUT flips the rule to keep (got ${upd.status})`);
  const kept = await gateLog(line(2), "sshd", "info", "auth", tenantId);
  ok(kept.action === "store" && /tenant-rule:keep/.test(kept.reason), `the next line is kept by the updated rule (got ${kept.action} ${kept.reason})`);

  console.log("\n── a delete takes effect on the next line ──");
  const del = await call("DELETE", `/api/gate-rules/${ruleId}`);
  ok(del.status === 200, `DELETE removes the rule (got ${del.status})`);
  ruleId = null;
  const gone = await gateLog(line(3), "sshd", "info", "auth", tenantId);
  ok(gone.action === "store" && !/tenant-rule/.test(gone.reason), `the next line no longer matches any tenant rule (got ${gone.action} ${gone.reason})`);
} finally {
  if (ruleId) await pool.query(`DELETE FROM gate_rules WHERE id = $1`, [ruleId]).catch(() => {});
  await pool.query(`DELETE FROM gate_rules WHERE name LIKE $1`, [`gate-${marker}%`]).catch(() => {});
  await pool.query(`DELETE FROM users WHERE id = $1`, [uid]).catch(() => {});
  server.close(); await pool.end().catch(() => {});
}
console.log(`\n${"═".repeat(60)}`);
console.log(`  Gate rules apply immediately: ${passed} passed, ${failed} failed`);
console.log(`${"═".repeat(60)}`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
process.exit(failed ? 1 : 0);
