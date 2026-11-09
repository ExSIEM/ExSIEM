/**
 * Correlation-rule version history: every change is a snapshot with a diff and
 * an actor, and any version — including a deleted rule's last one — restores.
 *
 * Before this the audit log said THAT a rule changed and nothing said what it
 * had been. A bad edit on Friday could not be diffed on Monday; a rule the
 * engine disabled for an unusable regex could not be put back to exactly what
 * it was; a deleted rule was gone. Detection content that is "first class"
 * has to be diffable and revertible, like code.
 *
 * What this gate drives, against the REAL server and database:
 *   1. create → v1 `created`, attributed to the user;
 *   2. PATCH name → v2 `updated` with diff.name {from, to};
 *   3. PATCH isEnabled:false → v3 `disabled` (the one action an analyst scans
 *      a history for is not buried among "updated");
 *   4. a rule that predates the history (inserted directly, like a seeded
 *      rule) gets a baseline v1 captured on its first edit, so v2 diffs
 *      against the real previous state instead of "everything from nothing";
 *   5. restore v1 → v4 `restored`, and the rule reads exactly as v1;
 *   6. a version whose snapshot carries a regex the safety gate refuses is
 *      NOT restorable (400) — restore goes through the same gates an edit does;
 *   7. DELETE → v5 `deleted` with the final snapshot; restore v5 recreates the
 *      rule under its ORIGINAL id (alerts and history still point at it);
 *   8. tenant B cannot list or restore tenant A's history (404);
 *   9. an analyst can read history and cannot restore (403);
 *  10. six concurrent PATCHes produce six distinct versions — the unique
 *      (rule_id, version) index turns a race into a retry, never a lost row.
 *
 * RED-PROOF: remove the recordRuleVersion() call from the PATCH handler in
 * server/routes/productionSiem.ts — sections 2, 3 and 10 fail.
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 * Creates disposable tenants named "rule-versions gate <mark>" and removes them.
 *
 * Run: DATABASE_URL=... npx tsx tests/correlation-rule-versions.test.ts
 */
import { spawn, type ChildProcess } from "child_process";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import crypto from "crypto";
import pg from "pg";
import { requireLiveDbConnection } from "./_require-live-db";
import { freePort } from "./_free-port";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL || "";
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
const MARK = crypto.randomBytes(4).toString("hex");
const TENANT_A = `rv-gate-a-${MARK}`;
const TENANT_B = `rv-gate-b-${MARK}`;
const ADMIN_A = { email: `rv-admin-a-${MARK}@example.test`, password: `Rv!${MARK}Aa1` };
const ADMIN_B = { email: `rv-admin-b-${MARK}@example.test`, password: `Rv!${MARK}Bb1` };
const ANALYST_A = { email: `rv-analyst-a-${MARK}@example.test`, password: `Rv!${MARK}Cc1` };

let pass = 0, fail = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { pass++; console.log(`  ✓ ${msg}`); }
  else { fail++; console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try {
  await client.connect();
} catch (e: any) {
  requireLiveDbConnection("correlation-rule-versions", e);
}

let child: ChildProcess | null = null;
function cleanupProc(): void {
  if (child?.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } }
}
process.on("exit", cleanupProc);

/** One cookie jar per principal so tenants and roles can be exercised side by side. */
function session() {
  let cookie = "";
  return async function api(path: string, opts: { method?: string; body?: any } = {}) {
    const headers: Record<string, string> = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" };
    if (cookie) headers.cookie = cookie;
    const r = await fetch(`${BASE}${path}`, {
      method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"),
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const sc = (r.headers as any).getSetCookie?.() ?? [];
    if (sc.length) cookie = sc.map((c: string) => c.split(";")[0]).join("; ");
    let json: any = null;
    try { json = JSON.parse(await r.text()); } catch { /* not json */ }
    return { status: r.status, json };
  };
}

async function seedPrincipal(tenant: string, tenantName: string, user: { email: string; password: string }, role: string, first: string) {
  const bcrypt = (await import("bcrypt")).default;
  const hash = await bcrypt.hash(user.password, 10);
  await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
    [tenant, tenantName, `${tenant}@example.test`]);
  await client.query(
    `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
     VALUES ($1,$2,$3,$4,$5,true,0,NULL,now(),'2.0')`,
    [user.email, first, hash, role, tenant]);
}

async function cleanup() {
  try {
    await client.query(`DELETE FROM users WHERE tenant_id IN ($1, $2)`, [TENANT_A, TENANT_B]);
    await client.query(`DELETE FROM tenants WHERE id IN ($1, $2)`, [TENANT_A, TENANT_B]);
  } catch (e: any) { console.log(`  (cleanup: ${e?.message ?? e})`); }
}

console.log("\n── Boot the real server ──");
child = spawn(process.execPath, ["--import", "tsx", join(root, "server", "index.ts")], {
  cwd: root,
  env: {
    ...process.env,
    DATABASE_URL,
    PORT: String(PORT),
    NODE_ENV: "development",
    FIELD_ENCRYPTION_KEY: "0".repeat(64),
    SESSION_SECRET: "test-session-secret-at-least-32-chars-long",
    SYSLOG_ENABLED: "false",
  },
  stdio: ["ignore", "pipe", "pipe"],
  detached: true,
});
let healthy = false;
for (let i = 0; i < 180; i++) {
  try { if ((await fetch(`${BASE}/api/health`)).ok) { healthy = true; break; } } catch { /* not up */ }
  await new Promise((r) => setTimeout(r, 1000));
}
ok(healthy, "the server boots and serves /api/health");
if (!healthy) { cleanupProc(); process.exit(1); }

await seedPrincipal(TENANT_A, `rule-versions gate A ${MARK}`, ADMIN_A, "admin", "RvAdminA");
await seedPrincipal(TENANT_A, `rule-versions gate A ${MARK}`, ANALYST_A, "analyst", "RvAnalystA");
await seedPrincipal(TENANT_B, `rule-versions gate B ${MARK}`, ADMIN_B, "admin", "RvAdminB");
const a = session(), b = session(), an = session();
const la = await a("/api/auth/login", { body: ADMIN_A });
const lb = await b("/api/auth/login", { body: ADMIN_B });
const ln = await an("/api/auth/login", { body: ANALYST_A });
ok(la.status === 200 && lb.status === 200 && ln.status === 200, `all three principals log in (${la.status}/${lb.status}/${ln.status})`);

const R = "/api/siem/correlation-rules";
const cond = (v: string) => [{ field: "message", operator: "contains", value: v }];
const ruleName = `rv rule ${MARK}`;

try {
  // ── 1. create → v1 ────────────────────────────────────────────────────────
  console.log("\n── 1. create records v1 `created` by the user ──");
  const created = await a(R, { body: { name: ruleName, ruleType: "threshold", severity: "medium", conditions: cond(`rv-${MARK}`), threshold: 3, timeWindow: 10, groupBy: "source.ip" } });
  ok(created.status === 201, `create answers 201 (got ${created.status})`);
  const id: string = created.json?.id;
  let h = await a(`${R}/${id}/versions`);
  ok(h.status === 200 && h.json?.total === 1, `one version after create (total=${h.json?.total})`);
  ok(h.json?.versions?.[0]?.action === "created", `it is \`created\` (got ${h.json?.versions?.[0]?.action})`);
  ok(h.json?.versions?.[0]?.actorType === "user" && h.json?.versions?.[0]?.actorLabel === ADMIN_A.email,
    `attributed to the admin (${h.json?.versions?.[0]?.actorType} ${h.json?.versions?.[0]?.actorLabel})`);

  // ── 2. patch name → v2 with a diff ───────────────────────────────────────
  console.log("\n── 2. PATCH name records v2 `updated` with diff.name ──");
  const renamed = `${ruleName} renamed`;
  const p1 = await a(`${R}/${id}`, { method: "PATCH", body: { name: renamed } });
  ok(p1.status === 200, `patch answers 200 (got ${p1.status})`);
  h = await a(`${R}/${id}/versions`);
  const v2 = h.json?.versions?.find((v: any) => v.version === 2);
  ok(!!v2 && v2.action === "updated", `v2 is \`updated\` (got ${v2?.action})`);
  ok(Array.isArray(v2?.changedFields) && v2.changedFields.length === 1 && v2.changedFields[0] === "name",
    `exactly the name changed (${JSON.stringify(v2?.changedFields)})`);
  ok(v2?.diff?.name?.from === ruleName && v2?.diff?.name?.to === renamed, `diff carries from/to`);
  const full2 = await a(`${R}/${id}/versions/2`);
  ok(full2.status === 200 && full2.json?.snapshot?.name === renamed && full2.json?.snapshot?.ruleLogic?.threshold === 3,
    `the version detail carries the full snapshot (name=${full2.json?.snapshot?.name}, threshold=${full2.json?.snapshot?.ruleLogic?.threshold})`);

  // ── 3. disable → v3 `disabled` ──────────────────────────────────────────
  console.log("\n── 3. PATCH isEnabled:false records `disabled`, not `updated` ──");
  await a(`${R}/${id}`, { method: "PATCH", body: { isEnabled: false } });
  h = await a(`${R}/${id}/versions`);
  const v3 = h.json?.versions?.find((v: any) => v.version === 3);
  ok(v3?.action === "disabled", `v3 is \`disabled\` (got ${v3?.action})`);

  // ── 4. baseline for a rule that predates the history ────────────────────
  console.log("\n── 4. a rule with no history gets its baseline captured on first edit ──");
  const legacyId = crypto.randomUUID();
  await client.query(
    `INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions, rule_logic, time_window_minutes, output_severity, output_category, is_enabled)
     VALUES ($1, $2, $3, 'pattern_match', $4::jsonb, $5::jsonb, 5, 'low', 'threat_detection', true)`,
    [legacyId, TENANT_A, `rv legacy ${MARK}`, JSON.stringify(cond(`legacy-${MARK}`)), JSON.stringify({ conditions: cond(`legacy-${MARK}`), threshold: 1, timeWindow: 5 })]);
  const before = await a(`${R}/${legacyId}/versions`);
  ok(before.status === 200 && before.json?.total === 0, `no history before the first edit (total=${before.json?.total})`);
  const lp = await a(`${R}/${legacyId}`, { method: "PATCH", body: { description: "now described" } });
  ok(lp.status === 200, `the legacy rule patches (got ${lp.status})`);
  const lh = await a(`${R}/${legacyId}/versions`);
  const lv1 = lh.json?.versions?.find((v: any) => v.version === 1);
  const lv2 = lh.json?.versions?.find((v: any) => v.version === 2);
  ok(lh.json?.total === 2, `two versions: baseline + the edit (total=${lh.json?.total})`);
  ok(lv1?.action === "created" && /baseline/i.test(lv1?.note ?? ""), `v1 is the baseline (${lv1?.action}: ${lv1?.note})`);
  ok(lv2?.action === "updated" && lv2?.changedFields?.length === 1 && lv2.changedFields[0] === "description",
    `v2 diffs only the description against the baseline (${JSON.stringify(lv2?.changedFields)})`);

  // ── 5. restore v1 ───────────────────────────────────────────────────────
  console.log("\n── 5. restore v1 puts the rule back exactly, as a new version ──");
  const rs = await a(`${R}/${id}/versions/1/restore`, { method: "POST", body: {} });
  ok(rs.status === 200 && rs.json?.restoredFromVersion === 1 && rs.json?.recreated === false, `restore answers 200 (got ${rs.status}: ${JSON.stringify(rs.json?.error ?? rs.json?.restoredFromVersion)})`);
  const got = await a(`${R}/${id}`);
  ok(got.json?.name === ruleName && got.json?.isEnabled === true, `name and enabled state are v1's again (${got.json?.name}, enabled=${got.json?.isEnabled})`);
  h = await a(`${R}/${id}/versions`);
  const v4 = h.json?.versions?.find((v: any) => v.version === 4);
  ok(v4?.action === "restored" && /v1/.test(v4?.note ?? ""), `v4 is \`restored\` from v1 (${v4?.action}: ${v4?.note})`);

  // ── 6. an unsafe snapshot cannot be restored ────────────────────────────
  console.log("\n── 6. restore goes through the regex safety gate ──");
  const evil = { id, name: ruleName, ruleType: "pattern_match", isEnabled: true, timeWindowMinutes: 5, outputSeverity: "low", outputCategory: "threat_detection",
    conditions: [{ field: "message", operator: "regex", value: "^(a+)+$" }], ruleLogic: { conditions: [{ field: "message", operator: "regex", value: "^(a+)+$" }], threshold: 1, timeWindow: 5 } };
  await client.query(
    `INSERT INTO correlation_rule_versions (tenant_id, rule_id, version, action, snapshot, actor_type, note)
     VALUES ($1, $2, 99, 'updated', $3::jsonb, 'system', 'planted by the gate')`, [TENANT_A, id, JSON.stringify(evil)]);
  const bad = await a(`${R}/${id}/versions/99/restore`, { method: "POST", body: {} });
  ok(bad.status === 400 && /regex/i.test(bad.json?.error ?? ""), `an unusable-regex snapshot is refused (got ${bad.status}: ${bad.json?.error})`);
  const still = await a(`${R}/${id}`);
  ok(still.json?.name === ruleName && !JSON.stringify(still.json?.conditions ?? []).includes("(a+)+"), "…and the rule is untouched");

  // ── 7. delete → deleted version → restore recreates under the same id ──
  console.log("\n── 7. delete keeps the final snapshot; restore recreates the rule under its original id ──");
  const del = await a(`${R}/${id}`, { method: "DELETE" });
  ok(del.status === 204, `delete answers 204 (got ${del.status})`);
  const gone = await a(`${R}/${id}`);
  ok(gone.status === 404, `the rule is gone (got ${gone.status})`);
  h = await a(`${R}/${id}/versions`);
  ok(h.status === 200, `history is still readable after delete (got ${h.status})`);
  const vDel = h.json?.versions?.find((v: any) => v.action === "deleted");
  ok(!!vDel, `a \`deleted\` version exists (v${vDel?.version})`);
  const back = await a(`${R}/${id}/versions/${vDel?.version}/restore`, { method: "POST", body: {} });
  ok(back.status === 200 && back.json?.recreated === true && back.json?.id === id, `restore recreates it (got ${back.status}, recreated=${back.json?.recreated}, id same=${back.json?.id === id})`);
  const again = await a(`${R}/${id}`);
  ok(again.status === 200 && again.json?.name === ruleName, `the rule reads again under the same id (${again.status}, ${again.json?.name})`);

  // ── 8. tenant isolation ─────────────────────────────────────────────────
  console.log("\n── 8. tenant B sees nothing of tenant A's history ──");
  const bh = await b(`${R}/${id}/versions`);
  ok(bh.status === 404, `tenant B listing A's rule history is a 404 (got ${bh.status})`);
  const br = await b(`${R}/${id}/versions/1/restore`, { method: "POST", body: {} });
  ok(br.status === 404, `tenant B restoring A's rule is a 404 (got ${br.status})`);
  const bv = await b(`${R}/${id}/versions/1`);
  ok(bv.status === 404, `tenant B reading A's version detail is a 404 (got ${bv.status})`);

  // ── 9. analyst: read yes, restore no ────────────────────────────────────
  console.log("\n── 9. an analyst reads history and cannot restore ──");
  const ah = await an(`${R}/${id}/versions`);
  ok(ah.status === 200 && ah.json?.total >= 5, `analyst lists the history (got ${ah.status}, total=${ah.json?.total})`);
  const ar = await an(`${R}/${id}/versions/1/restore`, { method: "POST", body: {} });
  ok(ar.status === 403, `analyst restore is a 403 (got ${ar.status})`);

  // ── 10. concurrency ─────────────────────────────────────────────────────
  console.log("\n── 10. six concurrent PATCHes yield six distinct versions ──");
  const beforeC = (await a(`${R}/${id}/versions`)).json?.total ?? 0;
  const results = await Promise.all(Array.from({ length: 6 }, (_, i) =>
    a(`${R}/${id}`, { method: "PATCH", body: { description: `concurrent ${i} ${MARK}` } })));
  ok(results.every((r) => r.status === 200), `all six patches answer 200 (${results.map((r) => r.status).join(",")})`);
  const afterC = await a(`${R}/${id}/versions?limit=200`);
  const versionsNow: number[] = (afterC.json?.versions ?? []).map((v: any) => v.version);
  ok(afterC.json?.total === beforeC + 6, `six new versions (${beforeC} → ${afterC.json?.total})`);
  ok(new Set(versionsNow).size === versionsNow.length, "version numbers are distinct");

  // ── the dashboard's own request path: the client reads what the API says ─
  console.log("\n── the page wires the history dialog to these routes ──");
  const fs = await import("fs");
  const page = fs.readFileSync(join(root, "client", "src", "pages", "correlation-rules.tsx"), "utf8");
  ok(page.includes("/versions") && page.includes("/restore") && page.includes("btn-history-"), "correlation-rules.tsx renders the history button and calls the versions/restore routes");
} finally {
  cleanupProc();
  await cleanup();
  await client.end();
}

console.log(`\n═══════════════════════════════════════════════════\n  Correlation-rule versions gate: ${pass} passed, ${fail} failed\n═══════════════════════════════════════════════════`);
if (fail > 0) { console.log("❌ Rule history is incomplete or restore is unsafe."); process.exit(1); }
console.log("✅ Every change is a diffable version, and any version — even a deleted rule's — restores through the same gates as an edit.");
