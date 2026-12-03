/**
 * Two-way ticketing: Jira / ServiceNow status flows into a case, and a case
 * resolved here flows out to its ticket.
 *
 * Before this the ticketing senders returned `{ success }` and forgot the key
 * Jira handed back; nothing in the product could say "this case IS SEC-12", so
 * closing the case did nothing to the issue and an issue closed by the service
 * desk left the case open. This gate drives the REAL server against a live
 * Postgres and a fake Jira + ServiceNow on 127.0.0.1, and pins every promise:
 *
 *   1. POST /api/cases/:id/ticket raises the ticket through the real sender and
 *      records the link (key, id, URL) — GET /api/cases/:id carries it.
 *   2. The inbound webhook, with the integration's token in X-Webhook-Token or
 *      ?token=, moves the case through the validated transition path and writes
 *      the "Ticket SEC-12 moved to Done by Alice" timeline row.
 *   3. The same payload again is a no-op (idempotent on the ticket's status).
 *   4. A wrong or missing token is 401 — the constant-time compare is the gate.
 *   5. A link in tenant B with the SAME ticket key is untouched by tenant A's
 *      token: the tenant comes from the integration, never the payload.
 *   6. An unknown ticket answers 202 with the same body as a known one.
 *   7. The poll sweep (the leader-only fallback) applies a changed status.
 *   8. Resolving the case posts the outbound comment to Jira / closes the
 *      ServiceNow incident; a redelivered echo of that state is a no-op.
 *   9. Body cap (256 KB → 413) and the per-integration rate limit (429).
 *
 * SSRF: the senders refuse non-public URLs by design. The fake providers live
 * on loopback, so the server runs with EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true
 * — the documented on-prem switch (docs/CONFIGURATION.md → Outbound Integration
 * Targets), the same seam the e2e suite uses. The guard itself is untouched.
 *
 * Requires a live Postgres (DATABASE_URL). Skips (exit 0) locally when none is
 * reachable; CI must provide one.
 *
 * Run: DATABASE_URL=... npx tsx tests/ticket-two-way-sync.test.ts
 */
import { spawn, type ChildProcess } from "child_process";
import { createServer, type IncomingMessage, type ServerResponse } from "http";
import { readFileSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import crypto from "crypto";
import pg from "pg";
import { freePort } from "./_free-port";
import { requireLiveDbConnection } from "./_require-live-db";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@127.0.0.1:5432/exsiem";
// From the kernel, not a literal: two copies of the suite must be able to run
// side by side (tests/tests-bind-ephemeral-ports.test.ts).
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
const MARK = crypto.randomBytes(4).toString("hex");
const TENANT_A = `tkt-a-${MARK}`;
const TENANT_B = `tkt-b-${MARK}`;
const PASS = "Adm1n!Pass23";
const ADMIN_A = `tkt-admin-a-${MARK}@example.test`;
const ADMIN_B = `tkt-admin-b-${MARK}@example.test`;
const TOKEN_A = `jira-secret-a-${crypto.randomBytes(12).toString("hex")}`;
const TOKEN_B = `jira-secret-b-${crypto.randomBytes(12).toString("hex")}`;
// When each delivery under TOKEN_B was sent and answered, so section 10 knows
// which of them count against the rate-limit window its burst runs in.
const tokenBDeliveries: Array<{ sent: number; done: number }> = [];
const TOKEN_SN = `snow-secret-${crypto.randomBytes(12).toString("hex")}`;
const FIELD_KEY = "0".repeat(64);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until(pred: () => boolean | Promise<boolean>, ms = 8000): Promise<boolean> {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { if (await pred()) return true; await sleep(150); }
  return pred();
}

const client = new pg.Client({ connectionString: DATABASE_URL });
try {
  await client.connect();
} catch (e: any) {
  requireLiveDbConnection("ticket-two-way-sync", e);
}

// ── Source pins that need no server ─────────────────────────────────────────
console.log("\n── Wiring pins ──");
{
  const idx = readFileSync(join(root, "server/index.ts"), "utf8");
  ok(/_stagger\(\(\) => startTicketSyncScheduler\(\)\)/.test(idx), "index.ts starts the poll sweep in the leader-only block");
  ok(/\["ticketSyncScheduler",\s*\(\) => stopTicketSyncScheduler\(\)\]/.test(idx), "…and stops it when leadership is lost");
  ok(/\["ticketSyncScheduler", stopTicketSyncScheduler\]/.test(idx), "…and on graceful shutdown");
  ok(/\[\["\/api\/integrations\/tickets\/webhook"\], "256kb"\]/.test(idx), "the webhook body is capped at 256 KB by the prefix parser");
  ok(/registerTicketWebhookRoute\(app\);[\s\S]*const server = await registerRoutes\(app\);/.test(idx), "the webhook route is registered before the authenticated /api/integrations mount");
  const cr = readFileSync(join(root, "server/caseRoutes.ts"), "utf8");
  ok(/Object\.assign\(updates, statusTransitionUpdates\(status, userId, disposition\)\)/.test(cr), "PATCH /api/cases/:id uses the shared statusTransitionUpdates rules");
  const ts = readFileSync(join(root, "server/ticketSync.ts"), "utf8");
  ok(/applyCaseStatusChange\(\{/.test(ts) && !/db\.update\(cases\)/.test(ts), "ticketSync moves cases only through applyCaseStatusChange, never a direct status write");
  ok(/timingSafeEqual\(a, b\)/.test(ts), "the webhook token compare is timingSafeEqual over fixed-length digests");
}

// ── Fake Jira + ServiceNow on loopback ──────────────────────────────────────
interface Seen { method: string; path: string; auth: string; body: any }
const seen: Seen[] = [];
const jiraStatus = new Map<string, { name: string; category: string }>();
const snowState = new Map<string, { number: string; state: string }>();
let issueSeq = 0, incSeq = 0;
function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve) => { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => resolve(b)); });
}
async function fakeTicketSystem(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? "/", "http://fake");
  const raw = await readBody(req);
  let body: any; try { body = raw ? JSON.parse(raw) : null; } catch { body = raw; }
  seen.push({ method: req.method ?? "", path: url.pathname, auth: String(req.headers.authorization ?? ""), body });
  const json = (status: number, obj: any) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
  let m: RegExpMatchArray | null;
  if (req.method === "POST" && url.pathname === "/rest/api/3/issue") {
    const key = `SEC-${++issueSeq}`;
    jiraStatus.set(key, { name: "To Do", category: "new" });
    return json(201, { id: String(10000 + issueSeq), key, self: `http://fake/rest/api/3/issue/${10000 + issueSeq}` });
  }
  if (req.method === "GET" && (m = url.pathname.match(/^\/rest\/api\/3\/issue\/([^/]+)$/))) {
    const key = decodeURIComponent(m[1]);
    const st = jiraStatus.get(key);
    if (!st) return json(404, { errorMessages: ["Issue does not exist"] });
    return json(200, { id: "x", key, fields: { status: { name: st.name, statusCategory: { key: st.category } } } });
  }
  if (req.method === "POST" && /^\/rest\/api\/3\/issue\/[^/]+\/comment$/.test(url.pathname)) return json(201, { id: "c1" });
  if (req.method === "POST" && url.pathname === "/api/now/table/incident") {
    const sysId = crypto.randomBytes(16).toString("hex");
    const number = `INC00${String(10000 + ++incSeq)}`;
    snowState.set(sysId, { number, state: "1" });
    return json(201, { result: { sys_id: sysId, number, state: "1" } });
  }
  if (req.method === "GET" && (m = url.pathname.match(/^\/api\/now\/table\/incident\/([^/]+)$/))) {
    const rec = snowState.get(decodeURIComponent(m[1]));
    if (!rec) return json(404, { error: { message: "No Record found" } });
    return json(200, { result: { sys_id: m[1], number: rec.number, state: rec.state, sys_updated_by: "poller" } });
  }
  if (req.method === "PATCH" && (m = url.pathname.match(/^\/api\/now\/table\/incident\/([^/]+)$/))) {
    const rec = snowState.get(decodeURIComponent(m[1]));
    if (!rec) return json(404, { error: { message: "No Record found" } });
    if (body?.state) rec.state = String(body.state);
    return json(200, { result: { sys_id: m[1], number: rec.number, state: rec.state } });
  }
  json(404, { error: "fake: no route" });
}
// Not `createServer(async …)`: a handler that rejects would be an unhandled
// rejection inside the fake, invisible to the assertions. Route the promise.
const fake = createServer((req: IncomingMessage, res: ServerResponse) => {
  fakeTicketSystem(req, res).catch((e) => { res.writeHead(500); res.end(String(e)); });
});
await new Promise<void>((r) => fake.listen(0, "127.0.0.1", () => r()));
const FAKE = `http://127.0.0.1:${(fake.address() as any).port}`;
console.log(`\n── Fake Jira/ServiceNow at ${FAKE} ──`);

// ── Boot the real server ────────────────────────────────────────────────────
let child: ChildProcess | null = null;
function cleanupProc(): void {
  if (child?.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* gone */ } } }
  try { fake.close(); } catch { /* closed */ }
}
process.on("exit", cleanupProc);

const serverEnv = {
  ...process.env,
  DATABASE_URL,
  PORT: String(PORT),
  NODE_ENV: "development",
  FIELD_ENCRYPTION_KEY: FIELD_KEY,
  SESSION_SECRET: "test-session-secret-at-least-32-chars-long",
  SYSLOG_ENABLED: "false",
  EXSIEM_OFFLINE: "true",
  // The documented on-prem switch: private/loopback integration targets are
  // permitted (metadata never is). The fake providers are on 127.0.0.1.
  EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS: "true",
  // …and they speak plain http. An instance URL carries the Basic credential,
  // so a new one must be https unless this is set (as for a webhook URL).
  EXSIEM_WEBHOOK_ALLOW_HTTP: "true",
  // The sweep is driven explicitly below; the scheduler must accept 0 = off.
  TICKET_SYNC_INTERVAL_MINUTES: "0",
  // Loopback must not go through any egress proxy this host may have.
  HTTP_PROXY: "", http_proxy: "", NO_PROXY: "127.0.0.1,localhost", no_proxy: "127.0.0.1,localhost",
};
console.log("\n── Boot the real server ──");
child = spawn(process.execPath, ["--import", "tsx", join(root, "server", "index.ts")], {
  cwd: root, env: serverEnv, stdio: ["ignore", "pipe", "pipe"], detached: true,
});
let serverLog = "";
child.stdout?.on("data", (d) => { serverLog += d.toString(); if (serverLog.length > 400_000) serverLog = serverLog.slice(-200_000); });
child.stderr?.on("data", (d) => { serverLog += d.toString(); if (serverLog.length > 400_000) serverLog = serverLog.slice(-200_000); });

let healthy = false;
for (let i = 0; i < 180; i++) {
  try { if ((await fetch(`${BASE}/api/health`)).ok) { healthy = true; break; } } catch { /* not up */ }
  await sleep(1000);
}
ok(healthy, "the server boots and serves /api/health");
if (!healthy) { console.log(serverLog.slice(-4000)); cleanupProc(); process.exit(1); }

function makeApi() {
  let cookie = "";
  return async function api(path: string, opts: { method?: string; body?: any; headers?: Record<string, string>; raw?: string } = {}) {
    const headers: Record<string, string> = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest", ...(opts.headers ?? {}) };
    if (cookie) headers.cookie = cookie;
    const r = await fetch(`${BASE}${path}`, {
      method: opts.method ?? (opts.body !== undefined || opts.raw !== undefined ? "POST" : "GET"),
      headers,
      body: opts.raw !== undefined ? opts.raw : opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const sc = (r.headers as any).getSetCookie?.() ?? [];
    if (sc.length) cookie = sc.map((c: string) => c.split(";")[0]).join("; ");
    let json: any = null;
    const text = await r.text();
    try { json = JSON.parse(text); } catch { /* not json */ }
    return { status: r.status, json, text };
  };
}
const anon = makeApi();

// ── Tenants, admins, integrations ───────────────────────────────────────────
const bcrypt = (await import("bcrypt")).default;
const hash = await bcrypt.hash(PASS, 10);
for (const [id, name] of [[TENANT_A, "Ticket A"], [TENANT_B, "Ticket B"]] as const) {
  await client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`, [id, `${name} ${MARK}`, "ticket-gate@example.test"]);
}
async function mkUser(email: string, role: string, tenant: string): Promise<string> {
  const r = await client.query(
    `INSERT INTO users (email, first_name, last_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
     VALUES ($1,'Ticket','Gate',$2,$3,$4,true,0,NULL,now(),'2.0') RETURNING id`,
    [email, hash, role, tenant]);
  return r.rows[0].id;
}
const _adminAId = await mkUser(ADMIN_A, "admin", TENANT_A);
await mkUser(ADMIN_B, "admin", TENANT_B);
const a = makeApi();
const b = makeApi();
ok((await a("/api/auth/login", { body: { email: ADMIN_A, password: PASS } })).status === 200, "tenant A admin logs in");
ok((await b("/api/auth/login", { body: { email: ADMIN_B, password: PASS } })).status === 200, "tenant B admin logs in");

async function mkIntegration(api: ReturnType<typeof makeApi>, provider: "jira" | "servicenow", config: Record<string, any>): Promise<string> {
  const r = await api("/api/integrations", { body: { name: `${provider} ${MARK}`, provider, config } });
  ok(r.status === 201, `${provider} integration created (got ${r.status}: ${JSON.stringify(r.json).slice(0, 200)})`);
  const id = r.json?.id as string;
  const t = await api(`/api/integrations/${id}/test`, { method: "POST", body: {} });
  ok(t.status === 200 && t.json?.success === true, `${provider} integration test succeeds against the fake and activates it (got ${t.status}: ${JSON.stringify(t.json).slice(0, 200)})`);
  return id;
}
console.log("\n── Integrations ──");
const jiraA = await mkIntegration(a, "jira", { instanceUrl: FAKE, email: "bot@example.test", apiToken: "jira-api-token", projectKey: "SEC", webhookToken: TOKEN_A, pollTickets: "true" });
const snowA = await mkIntegration(a, "servicenow", { instanceUrl: FAKE, username: "exsiem", password: "snow-pass", webhookToken: TOKEN_SN, pollTickets: "false" });
const jiraB = await mkIntegration(b, "jira", { instanceUrl: FAKE, email: "bot-b@example.test", apiToken: "jira-api-token-b", projectKey: "SEC", webhookToken: TOKEN_B });
{
  const rows = await client.query(`SELECT config FROM integration_connectors WHERE id = ANY($1)`, [[jiraA, snowA, jiraB]]);
  ok(rows.rows.every((r: any) => typeof r.config.webhookToken === "string" && !r.config.webhookToken.includes(MARK) && !r.config.webhookToken.startsWith("jira-secret") && !r.config.webhookToken.startsWith("snow-secret")),
    "webhookToken is stored encrypted (no plaintext token in the config jsonb)");
  const g = await a(`/api/integrations/${jiraA}`);
  ok(g.json?.config?.webhookToken === "••••••••", "…and masked on read");
}

// ── 1. Create a ticket for a case and link it ───────────────────────────────
console.log("\n── 1. A ticket raised for a case is linked to it ──");
async function mkCase(api: ReturnType<typeof makeApi>, title: string): Promise<string> {
  const r = await api("/api/cases", { body: { title, description: `gate ${MARK}`, severity: "high", priority: "high" } });
  ok(r.status === 201, `case "${title}" created (got ${r.status})`);
  return r.json.id;
}
const caseA1 = await mkCase(a, `A1 ${MARK}`);
const t1 = await a(`/api/cases/${caseA1}/ticket`, { body: { provider: "jira" } });
ok(t1.status === 201 && /^SEC-\d+$/.test(t1.json?.link?.externalKey ?? ""), `POST /api/cases/:id/ticket creates the Jira issue and returns its key (got ${t1.status}: ${JSON.stringify(t1.json).slice(0, 200)})`);
const keyA1: string = t1.json?.link?.externalKey;
ok(t1.json?.link?.url === `${FAKE}/browse/${keyA1}`, "the link carries the browse URL built from the instance URL");
{
  const create = seen.find((s) => s.method === "POST" && s.path === "/rest/api/3/issue" && s.body?.fields?.summary === `A1 ${MARK}`);
  ok(!!create && create.auth === `Basic ${Buffer.from("bot@example.test:jira-api-token").toString("base64")}`, "the issue was created through the real sender with the integration's credentials");
  const detail = await a(`/api/cases/${caseA1}`);
  ok(Array.isArray(detail.json?.ticketLinks) && detail.json.ticketLinks[0]?.externalKey === keyA1 && detail.json.ticketLinks[0]?.lastStatus === null,
    "GET /api/cases/:id carries the link (status not yet reported)");
  ok(detail.json.activities.some((x: any) => x.activityType === "note" && String(x.content).startsWith(`Ticket ${keyA1} created in Jira`)), "…and the timeline records the ticket creation");
  const dup = await a(`/api/cases/${caseA1}/ticket`, { body: { provider: "jira" } });
  ok(dup.status === 409, `a second Jira ticket for the same case is refused (got ${dup.status})`);
}
// Tenant B: a link carrying the SAME key as tenant A's (two Jira instances,
// two projects called SEC — keys are only unique per instance).
const caseB1 = await mkCase(b, `B1 ${MARK}`);
await client.query(
  `INSERT INTO case_ticket_links (tenant_id, case_id, integration_id, provider, external_id, external_key, url)
   VALUES ($1, $2, $3, 'jira', 'b-9999', $4, $5)`, [TENANT_B, caseB1, jiraB, keyA1, `${FAKE}/browse/${keyA1}`]);

// ── 2. Inbound webhook moves the case ───────────────────────────────────────
console.log("\n── 2. The webhook moves the case through the validated transition ──");
const jiraEvent = (key: string, name: string, category: string, who = "Alice") => ({
  timestamp: Date.now(), webhookEvent: "jira:issue_updated",
  issue: { id: "10001", key, fields: { summary: "x", status: { name, statusCategory: { key: category } } } },
  user: { displayName: who },
});
async function caseRow(id: string) {
  const r = await client.query(`SELECT status, closed_at, closed_by, activity_count FROM cases WHERE id = $1`, [id]);
  return r.rows[0];
}
async function activities(id: string): Promise<Array<{ activity_type: string; content: string }>> {
  const r = await client.query(`SELECT activity_type, content FROM case_activities WHERE case_id = $1 ORDER BY created_at`, [id]);
  return r.rows;
}
{
  const r = await anon(`/api/integrations/tickets/webhook/jira`, { body: jiraEvent(keyA1, "In Progress", "indeterminate"), headers: { "x-webhook-token": TOKEN_A } });
  ok(r.status === 202 && r.json?.accepted === true, `X-Webhook-Token delivery answers 202 (got ${r.status})`);
  const c = await caseRow(caseA1);
  ok(c.status === "in_progress", `case A1 is in_progress after "In Progress" (indeterminate) (got ${c.status})`);
  const acts = await activities(caseA1);
  ok(acts.some((x) => x.activity_type === "status_change" && x.content === `Ticket ${keyA1} moved to In Progress by Alice — Status changed from open to in_progress`),
    `the timeline says "Ticket ${keyA1} moved to In Progress by Alice"`);
}
{
  const r = await anon(`/api/integrations/tickets/webhook/jira?token=${encodeURIComponent(TOKEN_A)}`, { body: jiraEvent(keyA1, "Done", "done") });
  ok(r.status === 202, `?token= delivery answers 202 (got ${r.status})`);
  const c = await caseRow(caseA1);
  ok(c.status === "resolved" && c.closed_at !== null && c.closed_by === null, `case A1 is resolved with closed_at stamped and closed_by null (automation is not a user) (got ${c.status}/${c.closed_by})`);
  const acts = await activities(caseA1);
  ok(acts.some((x) => x.activity_type === "status_change" && x.content === `Ticket ${keyA1} moved to Done by Alice — Status changed from in_progress to resolved`),
    `the timeline says "Ticket ${keyA1} moved to Done by Alice"`);
  const link = (await client.query(`SELECT last_status, last_case_status, last_sync_source FROM case_ticket_links WHERE case_id = $1`, [caseA1])).rows[0];
  ok(link.last_status === "Done" && link.last_case_status === "resolved" && link.last_sync_source === "webhook", "the link records the ticket status, the mapped case status and the source");
}

// ── 3. Idempotent ───────────────────────────────────────────────────────────
console.log("\n── 3. The same payload again is a no-op ──");
{
  const before = await activities(caseA1);
  const cBefore = await caseRow(caseA1);
  const r = await anon(`/api/integrations/tickets/webhook/jira?token=${encodeURIComponent(TOKEN_A)}`, { body: jiraEvent(keyA1, "Done", "done") });
  ok(r.status === 202 && r.json?.accepted === true, `redelivery answers 202 (got ${r.status})`);
  const after = await activities(caseA1);
  const cAfter = await caseRow(caseA1);
  ok(after.length === before.length && cAfter.activity_count === cBefore.activity_count, `no timeline row is written for an unchanged ticket status (${before.length} → ${after.length})`);
  ok(cAfter.status === "resolved", "the case status is untouched");
}

// ── 4. Token gate ───────────────────────────────────────────────────────────
console.log("\n── 4. Wrong or missing token is 401 ──");
{
  const wrongQ = await anon(`/api/integrations/tickets/webhook/jira?token=${encodeURIComponent(TOKEN_A + "x")}`, { body: jiraEvent(keyA1, "To Do", "new") });
  const wrongH = await anon(`/api/integrations/tickets/webhook/jira`, { body: jiraEvent(keyA1, "To Do", "new"), headers: { "x-webhook-token": "definitely-not-the-token-000000" } });
  const missing = await anon(`/api/integrations/tickets/webhook/jira`, { body: jiraEvent(keyA1, "To Do", "new") });
  const otherProviderToken = await anon(`/api/integrations/tickets/webhook/jira`, { body: jiraEvent(keyA1, "To Do", "new"), headers: { "x-webhook-token": TOKEN_SN } });
  ok(wrongQ.status === 401, `a wrong ?token= is refused with 401 (got ${wrongQ.status})`);
  ok(wrongH.status === 401, `a wrong X-Webhook-Token is refused with 401 (got ${wrongH.status})`);
  ok(missing.status === 401, `a missing token is refused with 401 (got ${missing.status})`);
  ok(otherProviderToken.status === 401, `a ServiceNow integration's token cannot authenticate to the Jira webhook (got ${otherProviderToken.status})`);
  ok((await caseRow(caseA1)).status === "resolved", "…and none of them moved the case");
  const unknownProvider = await anon(`/api/integrations/tickets/webhook/zendesk?token=${encodeURIComponent(TOKEN_A)}`, { body: {} });
  ok(unknownProvider.status === 404, `an unknown provider is 404 (got ${unknownProvider.status})`);
}

// ── 5. Tenant isolation ─────────────────────────────────────────────────────
console.log("\n── 5. Tenant B's link with the same key is untouched by tenant A's token ──");
{
  const cB = await caseRow(caseB1);
  const linkB = (await client.query(`SELECT last_status FROM case_ticket_links WHERE case_id = $1`, [caseB1])).rows[0];
  ok(cB.status === "open" && linkB.last_status === null, `case B1 is still open and its link never synced (got ${cB.status}/${linkB.last_status})`);
  const actsB = await activities(caseB1);
  ok(!actsB.some((x) => x.activity_type === "status_change"), "case B1 has no status_change row");
  // Snapshot A's timeline BEFORE B's delivery. The previous form of the
  // assertion below read `(await activities(caseA1)).length === (await
  // activities(caseA1)).length` — a value compared to itself, true whatever
  // happened — and its other half checked that A1 was still "resolved", which
  // it already was two assertions earlier and which B's own "Done" event maps
  // to anyway. Neither half could see a cross-tenant leak.
  const actsABefore = await activities(caseA1);
  // And B's own token moves B's case — the key is resolved inside B.
  const sentB = Date.now();
  const r = await anon(`/api/integrations/tickets/webhook/jira`, { body: jiraEvent(keyA1, "Done", "done", "Bea"), headers: { "x-webhook-token": TOKEN_B } });
  tokenBDeliveries.push({ sent: sentB, done: Date.now() });
  ok(r.status === 202 && (await caseRow(caseB1)).status === "resolved", "tenant B's token resolves the same key to tenant B's case");
  const actsAAfter = await activities(caseA1);
  ok(actsAAfter.length === actsABefore.length,
    `…and tenant A's timeline gained nothing from it (${actsABefore.length} → ${actsAAfter.length})`);
  ok(!actsAAfter.some((x) => /Bea/.test(String(x.content))),
    "…and no row attributed to tenant B's reporter appears on tenant A's case");
}

// ── 6. Unknown ticket ───────────────────────────────────────────────────────
console.log("\n── 6. An unknown ticket is 202 with nothing done ──");
{
  const known = await anon(`/api/integrations/tickets/webhook/jira?token=${encodeURIComponent(TOKEN_A)}`, { body: jiraEvent(keyA1, "Done", "done") });
  const unknown = await anon(`/api/integrations/tickets/webhook/jira?token=${encodeURIComponent(TOKEN_A)}`, { body: jiraEvent("SEC-999999", "Done", "done") });
  ok(unknown.status === 202, `an unlinked ticket answers 202 (got ${unknown.status})`);
  ok(unknown.text === known.text, `…with a body identical to a linked ticket's (${unknown.text})`);
  const n = await client.query(`SELECT count(*)::int AS n FROM case_ticket_links WHERE external_key = 'SEC-999999'`);
  ok(n.rows[0].n === 0, "…and no link was created");
}

// ── 7. Poll fallback ────────────────────────────────────────────────────────
console.log("\n── 7. The poll sweep applies a changed ticket status ──");
const caseA2 = await mkCase(a, `A2 ${MARK}`);
const t2 = await a(`/api/cases/${caseA2}/ticket`, { body: { provider: "jira" } });
const keyA2: string = t2.json?.link?.externalKey;
ok(t2.status === 201 && !!keyA2, `a second case gets its own ticket ${keyA2}`);
// The gate drives the SAME function the leader's scheduler calls, in-process,
// against the same database (the case-live-sla gate does the same).
process.env.DATABASE_URL = DATABASE_URL;
process.env.FIELD_ENCRYPTION_KEY = FIELD_KEY;
process.env.SESSION_SECRET ||= "test-session-secret-at-least-32-chars-long";
process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";
process.env.EXSIEM_WEBHOOK_ALLOW_HTTP = "true";
process.env.EXSIEM_OFFLINE = "true";
process.env.HTTP_PROXY = ""; process.env.http_proxy = "";
process.env.NO_PROXY = "127.0.0.1,localhost"; process.env.no_proxy = "127.0.0.1,localhost";
const sync = await import("../server/ticketSync");
{
  ok(sync.ticketSyncIntervalMs("0") === 0, "TICKET_SYNC_INTERVAL_MINUTES=0 disables the sweep");
  ok(sync.ticketSyncIntervalMs(undefined) === 15 * 60_000, "unset → 15 minutes");
  ok(sync.ticketSyncIntervalMs("3") === 3 * 60_000, '"3" → 3 minutes');
  ok(sync.mapProviderStatus("jira", undefined, { status: "Weird", secondary: "indeterminate" }) === "in_progress", "Jira maps by status category by default");
  ok(sync.mapProviderStatus("jira", { "In Review": "pending" }, { status: "In Review", secondary: "indeterminate" }) === "pending", "…and the integration's statusMap wins by status name");
  ok(sync.mapProviderStatus("servicenow", '{"3":"closed"}', { status: "3", secondary: "On Hold" }) === "closed", "a ServiceNow statusMap given as a JSON string is honoured");
  ok(sync.mapProviderStatus("servicenow", undefined, { status: "99", secondary: null }) === null, "an unmapped state maps to nothing (case untouched)");
  ok(sync.tokenMatches("abc", "abc") && !sync.tokenMatches("abc", "abd") && !sync.tokenMatches("abc", "abcd"), "tokenMatches is exact regardless of length");

  jiraStatus.set(keyA2, { name: "In Progress", category: "indeterminate" });
  const snowGetsBefore = seen.filter((s) => s.method === "GET" && s.path.startsWith("/api/now/")).length;
  const r = await sync.sweepTicketLinks();
  ok(r.visited >= 1 && r.changed >= 1 && r.errors === 0, `the sweep visited ${r.visited}, moved ${r.changed}, errored ${r.errors}`);
  const c = await caseRow(caseA2);
  ok(c.status === "in_progress", `case A2 is in_progress after the poll (got ${c.status})`);
  const link = (await client.query(`SELECT last_status, last_sync_source FROM case_ticket_links WHERE case_id = $1`, [caseA2])).rows[0];
  ok(link.last_status === "In Progress" && link.last_sync_source === "poll", "the link records the polled status with source=poll");
  const polled = seen.find((s) => s.method === "GET" && s.path === `/rest/api/3/issue/${keyA2}`);
  ok(!!polled && polled.auth.startsWith("Basic "), "the poll fetched GET /rest/api/3/issue/{key} with the integration's credentials");
  ok((await activities(caseA2)).some((x) => x.content === `Ticket ${keyA2} moved to In Progress (polled) — Status changed from open to in_progress`), "…and the timeline attributes the move to the poll");
  ok(seen.filter((s) => s.method === "GET" && s.path.startsWith("/api/now/")).length === snowGetsBefore, "an integration with pollTickets=false is not polled");
  // Resolved cases are out of the sweep's scope: A1 is resolved, so its Done
  // ticket is not re-read even though it is older.
  ok(!seen.some((s) => s.method === "GET" && s.path === `/rest/api/3/issue/${keyA1}`), "a resolved case's ticket is not polled");
  const again = await sync.sweepTicketLinks();
  ok(again.changed === 0 && again.errors === 0, "a second sweep with nothing changed moves nothing");
}

// ── 8. Outbound ─────────────────────────────────────────────────────────────
console.log("\n── 8. Resolving the case posts to the ticket ──");
{
  // A terminal status carries a disposition since tests/case-settles-with-a-disposition.test.ts.
  const r = await a(`/api/cases/${caseA2}`, { method: "PATCH", body: { status: "resolved", disposition: "true_positive", resolutionNotes: `Contained the host ${MARK}` } });
  ok(r.status === 200 && r.json?.status === "resolved", `PATCH resolves the case (got ${r.status})`);
  const got = await until(() => seen.some((s) => s.method === "POST" && s.path === `/rest/api/3/issue/${keyA2}/comment`));
  const comment = seen.find((s) => s.method === "POST" && s.path === `/rest/api/3/issue/${keyA2}/comment`);
  const text: string = comment?.body?.body?.content?.[0]?.content?.[0]?.text ?? "";
  ok(got && text.includes(`Contained the host ${MARK}`) && text.includes("resolved") && text.includes("Ticket Gate"), `Jira received the resolution as an ADF comment naming the analyst (${JSON.stringify(text).slice(0, 160)})`);
  const link = await until(async () => (await client.query(`SELECT last_sync_source FROM case_ticket_links WHERE case_id = $1`, [caseA2])).rows[0]?.last_sync_source === "outbound");
  ok(link, "the link records the outbound sync");
  // The timeline row and the link's last_sync_source are two separate writes on
  // the same async outbound path. Both assertions above poll with until(); this
  // one read once and lost the race on CI run 2964 — 90 passed, 1 failed, with
  // everything either side of it green.
  const timed = await until(async () => (await activities(caseA2)).some((x) => x.content === `Resolution posted to Jira ${keyA2} as a comment`));
  ok(timed, "…and the timeline records it");
}

// ── 9. ServiceNow: webhook in, PATCH out, echo is a no-op ───────────────────
console.log("\n── 9. ServiceNow: Business Rule in, incident PATCH out ──");
{
  const caseA3 = await mkCase(a, `A3 ${MARK}`);
  const t3 = await a(`/api/cases/${caseA3}/ticket`, { body: { provider: "servicenow" } });
  ok(t3.status === 201 && /^INC00\d+$/.test(t3.json?.link?.externalKey ?? ""), `POST /api/cases/:id/ticket creates the incident and returns its number (got ${t3.status}: ${JSON.stringify(t3.json).slice(0, 200)})`);
  const sysId: string = t3.json?.link?.externalId;
  const number: string = t3.json?.link?.externalKey;
  const r = await anon(`/api/integrations/tickets/webhook/servicenow`, { body: { sys_id: sysId, number, state: "2", state_label: "In Progress", updated_by: "bob" }, headers: { "x-webhook-token": TOKEN_SN } });
  ok(r.status === 202 && (await caseRow(caseA3)).status === "in_progress", "a Business Rule payload with state 2 moves the case to in_progress");
  ok((await activities(caseA3)).some((x) => x.content === `Ticket ${number} moved to 2 (In Progress) by bob — Status changed from open to in_progress`), `the timeline says "Ticket ${number} moved to 2 (In Progress) by bob"`);
  const p = await a(`/api/cases/${caseA3}`, { method: "PATCH", body: { status: "closed", disposition: "duplicate", resolutionNotes: "Duplicate of A2" } });
  ok(p.status === 200, `PATCH closes the case (got ${p.status})`);
  const got = await until(() => seen.some((s) => s.method === "PATCH" && s.path === `/api/now/table/incident/${sysId}`));
  const patch = seen.find((s) => s.method === "PATCH" && s.path === `/api/now/table/incident/${sysId}`);
  ok(got && patch?.body?.state === "7" && String(patch?.body?.close_notes).includes("Duplicate of A2") && patch?.body?.close_code === "Solution provided",
    `ServiceNow received PATCH state=7 with close_notes and close_code (${JSON.stringify(patch?.body).slice(0, 160)})`);
  const settled = await until(async () => (await client.query(`SELECT last_status FROM case_ticket_links WHERE case_id = $1`, [caseA3])).rows[0]?.last_status === "7");
  ok(settled, "the link's lastStatus is the state we set, so the Business Rule's echo is a no-op…");
  // The outbound path writes the link's last_status and then, separately, its
  // timeline row. Counting the timeline the moment last_status settles races
  // that second write: it landed after the count on CI run 44989… and the
  // echo — which added nothing — was blamed for it (the same race section 8
  // already polls for). Wait until the timeline has stopped growing.
  let before = await activities(caseA3);
  for (let quiet = 0, i = 0; quiet < 3 && i < 40; i++) {
    await new Promise((r) => setTimeout(r, 250));
    const now = await activities(caseA3);
    quiet = now.length === before.length ? quiet + 1 : 0;
    before = now;
  }
  const echo = await anon(`/api/integrations/tickets/webhook/servicenow`, { body: { sys_id: sysId, number, state: "7", updated_by: "exsiem" }, headers: { "x-webhook-token": TOKEN_SN } });
  // …and give a write the echo might (wrongly) cause the same time to appear.
  await new Promise((r) => setTimeout(r, 750));
  ok(echo.status === 202 && (await activities(caseA3)).length === before.length, "…and it is");
}

// ── 9b. SOAR create_ticket with ticketSystem raises and links the ticket ────
console.log("\n── 9b. A SOAR create_ticket step with ticketSystem: jira raises and links the ticket ──");
let playbookId: string | null = null;
{
  const caseA4 = await mkCase(a, `A4 ${MARK}`);
  const pb = await a("/api/soar/playbooks", { body: {
    name: `ticket gate ${MARK}`, description: "gate", category: "general", triggerType: "manual", isEnabled: true,
    steps: [{ name: "raise ticket", actionType: "create_ticket", stepOrder: 0,
      actionConfig: { title: `SOAR ticket ${MARK}`, body: "raised by the gate", priority: "high", ticketSystem: "jira" } }],
  } });
  ok(pb.status === 201 && !!pb.json?.id, `playbook with a create_ticket step created (got ${pb.status}: ${JSON.stringify(pb.json).slice(0, 160)})`);
  playbookId = pb.json?.id ?? null;
  const ex = await a(`/api/soar/playbooks/${playbookId}/execute`, { body: { triggerSource: "manual", triggerEntityType: "case", triggerEntityId: caseA4, inputData: { caseId: caseA4 } } });
  ok(ex.status === 202, `execution started against the case (got ${ex.status}: ${JSON.stringify(ex.json).slice(0, 160)})`);
  const done = await until(async () => (await client.query(`SELECT status FROM soar_playbook_executions WHERE playbook_id = $1`, [playbookId])).rows[0]?.status === "completed", 20000);
  const execRow = (await client.query(`SELECT status, execution_log FROM soar_playbook_executions WHERE playbook_id = $1`, [playbookId])).rows[0];
  ok(done, `the run completed (status ${execRow?.status ?? "none"})`);
  const link = (await client.query(`SELECT external_key, url, integration_id FROM case_ticket_links WHERE case_id = $1 AND provider = 'jira'`, [caseA4])).rows[0];
  ok(!!link && /^SEC-\d+$/.test(link.external_key) && link.integration_id === jiraA, `the step raised ${link?.external_key} in tenant A's Jira and linked it to the run's case`);
  const logText = JSON.stringify(execRow?.execution_log ?? "");
  ok(logText.includes('"externalTicket"') && !!link && logText.includes(link.external_key), "the run log reports the external ticket under externalTicket");
  ok((await activities(caseA4)).some((x) => String(x.content).startsWith(`Ticket ${link?.external_key} created in Jira`)), "…and the case timeline records the creation");
  // The same webhook path now moves the SOAR-linked case too.
  const r = await anon(`/api/integrations/tickets/webhook/jira?token=${encodeURIComponent(TOKEN_A)}`, { body: jiraEvent(link.external_key, "Done", "done", "Cara") });
  ok(r.status === 202 && (await caseRow(caseA4)).status === "resolved", "a Done webhook for the SOAR-raised ticket resolves the case");
}

// ── 10. Bounds ──────────────────────────────────────────────────────────────
console.log("\n── 10. Body cap and per-integration rate limit ──");
{
  const big = JSON.stringify({ ...jiraEvent(keyA1, "Done", "done"), pad: "x".repeat(300 * 1024) });
  const r = await anon(`/api/integrations/tickets/webhook/jira?token=${encodeURIComponent(TOKEN_A)}`, { raw: big });
  ok(r.status === 413, `a 300 KB body is refused with 413 (got ${r.status})`);
  // The per-integration limiter counts in fixed wall-clock windows
  // (alignWindow in server/clusterRateLimiter.ts). A burst that crosses a
  // window boundary splits its count across two windows and need never reach
  // the limit. That is the limiter working, and it made this check flaky: on
  // 2026-11-06 CI sent 125 deliveries from 03:19:56.6 to 03:20:01.2 and saw no
  // 429. So the burst starts only with time to spare in its window, the check
  // below proves it stayed there, and B's earlier delivery is counted only if
  // it landed in the same window.
  const { getLimiter, alignWindow } = await import("../server/clusterRateLimiter");
  const WINDOW = getLimiter("ticket-webhook:integration")!.windowMs;
  const MAX = sync.TICKET_WEBHOOK_MAX_PER_INTEGRATION_PER_MIN;
  const SPARE_MS = 20_000;
  const leftInWindow = () => alignWindow(Date.now(), WINDOW) + WINDOW - Date.now();
  if (leftInWindow() < SPARE_MS) await sleep(leftInWindow() + 50);
  const burstStart = Date.now();
  const win = alignWindow(burstStart, WINDOW);
  let first429 = -1;
  for (let i = 0; i < MAX + 5; i++) {
    const x = await anon(`/api/integrations/tickets/webhook/jira`, { body: jiraEvent("SEC-424242", "Done", "done"), headers: { "x-webhook-token": TOKEN_B } });
    if (x.status === 429) { first429 = i; break; }
  }
  const burstEnd = Date.now();
  ok(alignWindow(burstEnd, WINDOW) === win,
    `the burst stayed inside one ${WINDOW / 1000}s limiter window (${burstEnd - burstStart} ms, started ${win + WINDOW - burstStart} ms before the window closed)`);
  // Every earlier delivery happened before the burst, so one sent inside this
  // window certainly counts and one answered before it certainly does not.
  const priorMin = tokenBDeliveries.filter((d) => d.sent >= win).length;
  const priorMax = tokenBDeliveries.filter((d) => d.done >= win).length;
  ok(first429 >= MAX - priorMax && first429 <= MAX - priorMin,
    `tenant B's integration is throttled exactly at its budget of ${MAX} per window, counting ${priorMin === priorMax ? priorMin : `${priorMin}–${priorMax}`} earlier delivery(ies) in the window (${first429 < 0 ? `no 429 in ${MAX + 5} deliveries` : `first 429 at burst delivery #${first429 + 1}`})`);
  const stillA = await anon(`/api/integrations/tickets/webhook/jira?token=${encodeURIComponent(TOKEN_A)}`, { body: jiraEvent(keyA1, "Done", "done") });
  ok(stillA.status === 202, `…while tenant A's integration is unaffected (got ${stillA.status})`);
}

// ── Cleanup ─────────────────────────────────────────────────────────────────
if (playbookId) {
  await client.query("DELETE FROM soar_playbook_executions WHERE playbook_id = $1", [playbookId]).catch(() => {});
  await client.query("DELETE FROM soar_playbook_steps WHERE playbook_id = $1", [playbookId]).catch(() => {});
  await client.query("DELETE FROM soar_playbooks WHERE id = $1", [playbookId]).catch(() => {});
}
for (const t of [TENANT_A, TENANT_B]) {
  await client.query("DELETE FROM case_ticket_links WHERE tenant_id = $1", [t]);
  await client.query("DELETE FROM case_activities WHERE tenant_id = $1", [t]);
  await client.query("DELETE FROM cases WHERE tenant_id = $1", [t]);
  // The SOAR create_ticket step also raises its offense "ticket".
  await client.query("DELETE FROM offenses WHERE tenant_id = $1", [t]).catch(() => {});
  await client.query("DELETE FROM integration_connectors WHERE tenant_id = $1", [t]);
  await client.query("DELETE FROM session_audit WHERE tenant_id = $1", [t]).catch(() => {});
  await client.query("DELETE FROM security_audit_events WHERE tenant_id = $1", [t]).catch(() => {});
}
for (const e of [ADMIN_A, ADMIN_B]) {
  await client.query("DELETE FROM login_events WHERE email = $1", [e]).catch(() => {});
  await client.query("DELETE FROM users WHERE email = $1", [e]);
}
for (const t of [TENANT_A, TENANT_B]) await client.query("DELETE FROM tenants WHERE id = $1", [t]);
await client.end();
cleanupProc();

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Two-way ticketing gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");
if (failed > 0) {
  console.log("❌ Ticket status does not flow both ways safely.");
  process.exit(1);
}
console.log("✅ Jira/ServiceNow status moves the case, the case moves the ticket, and only the right token in the right tenant can do it!");
process.exit(0);
