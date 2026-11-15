/**
 * Readiness: a tenant is "monitoring" only when it has been MEASURED to be.
 *
 * The setup wizard's completion was the only "you are set up" signal the product
 * gave, and it recorded an organisation profile (ADM-01, docs/FIRST_RUN_BACKLOG.md).
 * server/readiness.ts answers the operational question with named conditions,
 * each verified by evidence and each linking to the page that can make it true.
 *
 * Against the REAL server and database this gate drives:
 *   1. a fresh tenant is not ready; every required condition is unverified and
 *      the one admin without MFA is reported by email;
 *   2. DEMO rows do not count — a security_logs row written to the demo ledger
 *      leaves "source" unverified (and says how many demo rows there are);
 *   3. a real row verifies "source";
 *   4. a channel whose send test FAILS reads "attention"; one that PASSES
 *      verifies "alerting" — the test route remembers the outcome on the channel;
 *   5. a completed backup record verifies "backup";
 *   6. enabling MFA on the only admin verifies "admin_mfa" → ready: true;
 *   7. tenant B sees only its own (unready) state;
 *   8. POST /api/onboarding/invite creates a real account: without outbound email
 *      the one-time password comes back ONCE with emailed:false and the new user
 *      can log in with it; a duplicate email is a 409; an analyst cannot invite;
 *   9. deployment shape round-trips; the listeners endpoint is derived from the
 *      running configuration (default syslog 5514, HEC path);
 *  10. the wizard's launch step, the dashboard and the sidebar render the
 *      readiness component (source), and the wizard's validation no longer
 *      blocks on fields the write-through steps removed.
 *
 * RED-PROOF: in server/readiness.ts delete the `AND NOT EXISTS (… demo_seed_ledger …)`
 * clause — section 2 fails (a demo row verifies the source).
 *
 * Requires a live Postgres. Skips (exit 0) when DATABASE_URL is unreachable.
 * Run: DATABASE_URL=... npx tsx tests/readiness-model.test.ts
 */
import { spawn, type ChildProcess } from "child_process";
import { createServer, type Server } from "http";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { readFileSync } from "fs";
import crypto from "crypto";
import pg from "pg";
import { requireLiveDbConnection } from "./_require-live-db";
import { freePort } from "./_free-port";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL || "";
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
const MARK = crypto.randomBytes(4).toString("hex");
const TENANT_A = `rd-gate-a-${MARK}`;
const TENANT_B = `rd-gate-b-${MARK}`;
const ADMIN_A = { email: `rd-admin-a-${MARK}@example.test`, password: `Rd!${MARK}Aa1x` };
const ADMIN_B = { email: `rd-admin-b-${MARK}@example.test`, password: `Rd!${MARK}Bb1x` };
const INVITEE = `rd-invitee-${MARK}@example.test`;

let pass = 0, fail = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { pass++; console.log(`  ✓ ${msg}`); }
  else { fail++; console.log(`  ✗ FAIL: ${msg}`); }
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try { await client.connect(); } catch (e: any) {
  requireLiveDbConnection("readiness-model", e);
}

let child: ChildProcess | null = null;
let hook: Server | null = null;
function cleanupProc(): void {
  if (child?.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } }
  try { hook?.close(); } catch { /* closed */ }
}
process.on("exit", cleanupProc);

function session() {
  let cookie = "";
  return async function api(path: string, opts: { method?: string; body?: any } = {}) {
    const headers: Record<string, string> = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" };
    if (cookie) headers.cookie = cookie;
    const r = await fetch(`${BASE}${path}`, { method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"), headers, body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined });
    const sc = (r.headers as any).getSetCookie?.() ?? [];
    if (sc.length) cookie = sc.map((c: string) => c.split(";")[0]).join("; ");
    let json: any = null;
    try { json = JSON.parse(await r.text()); } catch { /* not json */ }
    return { status: r.status, json };
  };
}

async function seedAdmin(tenant: string, name: string, user: { email: string; password: string }) {
  const bcrypt = (await import("bcrypt")).default;
  const hash = await bcrypt.hash(user.password, 10);
  await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`, [tenant, name, `${tenant}@example.test`]);
  await client.query(
    `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, mfa_enabled, login_attempts, locked_until, eula_accepted_at, eula_version)
     VALUES ($1,'Rd',$2,'admin',$3,true,false,0,NULL,now(),'2.0')`, [user.email, hash, tenant]);
}
async function cleanup() {
  try {
    await client.query(`DELETE FROM demo_seed_ledger WHERE tenant_id IN ($1,$2)`, [TENANT_A, TENANT_B]).catch(() => {});
    await client.query(`DELETE FROM backup_records WHERE tenant_id IN ($1,$2)`, [TENANT_A, TENANT_B]).catch(() => {});
    await client.query(`DELETE FROM users WHERE tenant_id IN ($1,$2)`, [TENANT_A, TENANT_B]);
    await client.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [TENANT_A, TENANT_B]);
    await client.query(`DELETE FROM system_settings WHERE key = 'deployment_shape' AND value = $1`, [`rd-${MARK}`]).catch(() => {});
  } catch (e: any) { console.log(`  (cleanup: ${e?.message ?? e})`); }
}

// A local webhook receiver: /ok answers 200, /fail answers 500.
const hookHits: string[] = [];
hook = createServer((req, res) => {
  hookHits.push(req.url ?? "");
  if ((req.url ?? "").startsWith("/fail")) { res.statusCode = 500; res.end("no"); return; }
  res.statusCode = 200; res.end("{}");
});
await new Promise<void>((r) => hook!.listen(0, "127.0.0.1", () => r()));
const HOOK = `http://127.0.0.1:${(hook.address() as any).port}`;

console.log("\n── Boot the real server ──");
child = spawn(process.execPath, ["--import", "tsx", join(root, "server", "index.ts")], {
  cwd: root,
  env: {
    ...process.env, DATABASE_URL, PORT: String(PORT), NODE_ENV: "development",
    FIELD_ENCRYPTION_KEY: "0".repeat(64), SESSION_SECRET: "test-session-secret-at-least-32-chars-long", SYSLOG_ENABLED: "false",
    // The channel test goes through the SSRF-guarded fetch; the documented
    // test switch lets it reach the loopback receiver above.
    EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS: "true",
    EXSIEM_WEBHOOK_ALLOW_HTTP: "true",
    SENDGRID_API_KEY: "",
  },
  stdio: ["ignore", "pipe", "pipe"], detached: true,
});
let healthy = false;
for (let i = 0; i < 180; i++) {
  try { if ((await fetch(`${BASE}/api/health`)).ok) { healthy = true; break; } } catch { /* not up */ }
  await new Promise((r) => setTimeout(r, 1000));
}
ok(healthy, "the server boots and serves /api/health");
if (!healthy) { cleanupProc(); process.exit(1); }

await seedAdmin(TENANT_A, `readiness gate A ${MARK}`, ADMIN_A);
await seedAdmin(TENANT_B, `readiness gate B ${MARK}`, ADMIN_B);
const a = session(), b = session();
ok((await a("/api/auth/login", { body: ADMIN_A })).status === 200, "admin A logs in");
ok((await b("/api/auth/login", { body: ADMIN_B })).status === 200, "admin B logs in");
const cond = (r: any, key: string) => (r.json?.conditions ?? []).find((c: any) => c.key === key);
const recheck = () => a("/api/setup/readiness/recheck", { method: "POST", body: {} });

try {
  console.log("\n── 1. a fresh tenant is not ready, and says why ──");
  let r = await a("/api/setup/readiness");
  ok(r.status === 200 && r.json?.ready === false, `not ready (got ${r.status}, ready=${r.json?.ready})`);
  ok(r.json?.requiredTotal === 4 && r.json?.requiredVerified === 0, `0 of 4 required verified (${r.json?.requiredVerified}/${r.json?.requiredTotal})`);
  for (const k of ["source", "alerting", "backup"]) ok(cond(r, k)?.status === "unverified", `${k} is unverified (${cond(r, k)?.status})`);
  ok(cond(r, "admin_mfa")?.status === "attention" && String(cond(r, "admin_mfa")?.message).includes(ADMIN_A.email), `admin_mfa names the admin without MFA (${cond(r, "admin_mfa")?.message})`);
  ok(cond(r, "ai_model")?.required === false && cond(r, "team")?.required === false, "AI model and team are optional");
  ok(cond(r, "vuln_data")?.required === false && cond(r, "vuln_data")?.href === "/vulnerability-overview" && ["verified", "unverified", "attention"].includes(cond(r, "vuln_data")?.status), "the vulnerability database is an optional condition that links to where its download is watched");
  ok(r.json?.requiredTotal === 4, "…and does not change what 'ready' requires");
  ok((r.json?.conditions ?? []).every((c: any) => typeof c.href === "string" && c.href.startsWith("/")), "every condition links to a page");

  console.log("\n── 2. demo rows do not count ──");
  await client.query(`CREATE TABLE IF NOT EXISTS demo_seed_ledger (id varchar PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id varchar NOT NULL, table_name text NOT NULL, row_id varchar NOT NULL, created_at timestamp DEFAULT now())`);
  const demoId = crypto.randomUUID();
  await client.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category) VALUES ($1, $2, now(), 'demo-firewall', 'info', 'demo event ${MARK}', 'demo')`, [demoId, TENANT_A]);
  await client.query(`INSERT INTO demo_seed_ledger (tenant_id, table_name, row_id) VALUES ($1, 'security_logs', $2)`, [TENANT_A, demoId]);
  r = await recheck();
  ok(cond(r, "source")?.status === "unverified", `a demo-ledgered event leaves source unverified (${cond(r, "source")?.status})`);
  ok(Number(cond(r, "source")?.detail?.demoRows) === 1 && /demo/.test(cond(r, "source")?.message ?? ""), `…and the message says demo rows are present (${cond(r, "source")?.detail?.demoRows})`);

  console.log("\n── 3. a real event verifies the source ──");
  await client.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category) VALUES ($1, $2, now(), 'fw-edge-01', 'info', 'real event ${MARK}', 'network')`, [crypto.randomUUID(), TENANT_A]);
  r = await recheck();
  ok(cond(r, "source")?.status === "verified" && /fw-edge-01/.test(cond(r, "source")?.message ?? ""), `source verified by the real event (${cond(r, "source")?.message})`);

  console.log("\n── 4. alert delivery is verified only by a PASSED send test ──");
  const bad = await a("/api/notification-channels", { body: { name: `rd bad ${MARK}`, type: "webhook", config: { webhookUrl: `${HOOK}/fail` }, isEnabled: true } });
  ok(bad.status === 200 && !!bad.json?.id, `a channel is created (got ${bad.status})`);
  const badTest = await a(`/api/notification-channels/${bad.json?.id}/test`, { method: "POST", body: {} });
  ok(badTest.status === 400, `its test fails (got ${badTest.status})`);
  r = await recheck();
  ok(cond(r, "alerting")?.status === "attention", `a channel whose test failed reads attention (${cond(r, "alerting")?.status}: ${cond(r, "alerting")?.message})`);
  const rowBad = (await client.query(`SELECT last_test_ok, last_test_error FROM notification_channels WHERE id = $1`, [bad.json?.id])).rows[0];
  ok(rowBad?.last_test_ok === false && !!rowBad?.last_test_error, `the failure is remembered on the channel (ok=${rowBad?.last_test_ok})`);
  const good = await a("/api/notification-channels", { body: { name: `rd good ${MARK}`, type: "webhook", config: { webhookUrl: `${HOOK}/ok` }, isEnabled: true } });
  const goodTest = await a(`/api/notification-channels/${good.json?.id}/test`, { method: "POST", body: {} });
  ok(goodTest.status === 200, `a reachable channel's test passes (got ${goodTest.status}: ${JSON.stringify(goodTest.json).slice(0, 120)})`);
  ok(hookHits.some((u) => u.startsWith("/ok")), "…and the receiver really got the test message");
  r = await recheck();
  ok(cond(r, "alerting")?.status === "verified" && !!cond(r, "alerting")?.verifiedAt, `alerting verified (${cond(r, "alerting")?.message})`);

  console.log("\n── 5. a completed backup verifies backup ──");
  await client.query(`INSERT INTO backup_records (id, tenant_id, kind, status, created_at, updated_at) VALUES ($1, $2, 'plain', 'completed', now(), now())`, [`rd-backup-${MARK}`, TENANT_A]);
  r = await recheck();
  ok(cond(r, "backup")?.status === "verified" && /restore/i.test(cond(r, "backup")?.message ?? ""), `backup verified, and the message says a restore is still unproven (${cond(r, "backup")?.status})`);
  ok(r.json?.ready === false && cond(r, "admin_mfa")?.status === "attention", "still not ready: the admin has no MFA");

  console.log("\n── 6. MFA on every admin → ready ──");
  await client.query(`UPDATE users SET mfa_enabled = true WHERE email = $1`, [ADMIN_A.email]);
  r = await recheck();
  ok(cond(r, "admin_mfa")?.status === "verified", `admin_mfa verified (${cond(r, "admin_mfa")?.message})`);
  ok(r.json?.ready === true && r.json?.requiredVerified === 4, `READY (${r.json?.requiredVerified}/${r.json?.requiredTotal})`);

  console.log("\n── 7. tenant B sees only its own state ──");
  const rb = await b("/api/setup/readiness");
  ok(rb.status === 200 && rb.json?.ready === false && rb.json?.tenantId === TENANT_B, `tenant B is not ready and reports its own tenant (${rb.json?.tenantId})`);
  ok(cond(rb, "source")?.status === "unverified", "tenant A's events do not verify tenant B's source");

  console.log("\n── 8. invitations create real accounts ──");
  const inv = await a("/api/onboarding/invite", { body: { email: INVITEE, role: "analyst", firstName: "Rd" } });
  ok(inv.status === 201 && inv.json?.emailed === false && typeof inv.json?.temporaryPassword === "string" && inv.json.temporaryPassword.length >= 16,
    `invite creates the account and, with no outbound email, returns the password once (got ${inv.status}, emailed=${inv.json?.emailed})`);
  ok(/SENDGRID_API_KEY/.test(inv.json?.note ?? ""), "…and says plainly why the password is shown");
  const invitee = session();
  const li = await invitee("/api/auth/login", { body: { email: INVITEE, password: inv.json?.temporaryPassword } });
  ok(li.status === 200, `the invitee can log in with the temporary password (got ${li.status})`);
  const dup = await a("/api/onboarding/invite", { body: { email: INVITEE, role: "analyst" } });
  ok(dup.status === 409, `a duplicate email is a 409 (got ${dup.status})`);
  const esc = await invitee("/api/onboarding/invite", { body: { email: `rd-esc-${MARK}@example.test`, role: "admin" } });
  ok(esc.status === 403, `an analyst cannot invite (got ${esc.status})`);
  const badRole = await a("/api/onboarding/invite", { body: { email: `rd-sa-${MARK}@example.test`, role: "superadmin" } });
  ok(badRole.status === 400, `superadmin is not an invitable role (got ${badRole.status})`);
  r = await recheck();
  ok(cond(r, "team")?.status === "verified", `team is verified now that two users exist (${cond(r, "team")?.message})`);

  console.log("\n── 9. deployment shape and listener addresses ──");
  const shape0 = await a("/api/deployment-shape");
  ok(shape0.status === 200 && ["single_org", "mssp", "unset"].includes(shape0.json?.shape), `shape reads (${shape0.json?.shape})`);
  const prevShape = shape0.json?.shape;
  const put = await a("/api/deployment-shape", { method: "PUT", body: { shape: "single_org" } });
  ok(put.status === 200 && put.json?.shape === "single_org" && typeof put.json?.tenantCount === "number", `shape set to single_org with a tenant count (${put.json?.tenantCount})`);
  ok((await a("/api/deployment-shape", { method: "PUT", body: { shape: "clients" } })).status === 400, "an unknown shape is a 400");
  if (prevShape === "mssp") await a("/api/deployment-shape", { method: "PUT", body: { shape: "mssp" } });
  const ls = await a("/api/log-sources/listeners");
  ok(ls.status === 200 && ls.json?.syslog?.udp === 5514 && ls.json?.syslog?.tcp === 5514, `syslog listener reads 5514/5514 from config (${ls.json?.syslog?.udp})`);
  ok(typeof ls.json?.hec?.url === "string" && ls.json.hec.url.endsWith("/services/collector/event"), `HEC endpoint is the Splunk path (${ls.json?.hec?.url})`);
  ok(ls.json?.netflow?.port === 2055 && ls.json?.otlp?.grpc === 4317, "NetFlow and OTLP gRPC defaults are reported");

  console.log("\n── 10. the UI renders readiness where a new administrator looks ──");
  const onboarding = readFileSync(join(root, "client", "src", "pages", "onboarding.tsx"), "utf8");
  const launch = onboarding.slice(onboarding.indexOf("function LaunchStep("));
  ok(/<ReadinessCard\s*\/>/.test(launch), "the launch step renders the live readiness card");
  ok(/launch-mfa-prompt/.test(launch) && /\/mfa-setup/.test(launch), "…and prompts the administrator to enable MFA");
  ok(/\/api\/onboarding\/invite/.test(onboarding) && /\/api\/notification-channels\/\$\{created\.id\}\/test/.test(onboarding) && /\/api\/ai-models\/\$\{created\.id\}\/test/.test(onboarding) && /\/api\/network-assets/.test(onboarding),
    "the team, alert, AI and asset steps write through to the real routes");
  // The team, alert, AI and asset steps are optional sections of the last step
  // now; only the organisation profile on step 1 can hold the wizard.
  ok(/case 1: return data\.companyName && data\.industry;\s*default: return true;/.test(onboarding) && /data-testid=\{`onboarding-optional-\$\{sec\.id\}`\}/.test(onboarding),
    "the wizard blocks only on the organisation profile — the write-through steps are optional sections");
  ok(/\/api\/deployment-shape/.test(onboarding), "the organisation question records the deployment shape");
  const dashboard = readFileSync(join(root, "client", "src", "pages", "dashboard.tsx"), "utf8");
  ok(/<ReadinessCard hideWhenReady/.test(dashboard), "the dashboard shows the card until ready");
  const shell = readFileSync(join(root, "client", "src", "components", "AppShell.tsx"), "utf8");
  ok(/<ReadinessStrip \/>/.test(shell) && /deployment-shape/.test(shell), "the sidebar carries the setup strip and the switcher reads the deployment shape");
  const sources = readFileSync(join(root, "client", "src", "pages", "log-sources.tsx"), "utf8");
  ok(/SourceActivationGuide/.test(sources) && /Waiting for first event/.test(sources), "Log Sources has the activation guide and the waiting-for-first-event indicator");
} finally {
  cleanupProc();
  await cleanup();
  await client.end();
}

console.log(`\n═══════════════════════════════════════════════════\n  Readiness model gate: ${pass} passed, ${fail} failed\n═══════════════════════════════════════════════════`);
if (fail > 0) { console.log("❌ Readiness claims something it did not measure, or the wizard does not write through."); process.exit(1); }
console.log("✅ Readiness is measured, demo data does not count, and the wizard configures the product.");
