/**
 * The bell is a personal inbox: what happened TO you reaches you, and nobody else.
 *
 * WHAT THIS REPRODUCES (round-8 analyst survey, item 42). The top-bar bell was a
 * link to the offense queue with an amber dot whenever ANY active offense
 * existed — the same dot for every analyst on the shift. There was no per-user
 * store on the server, so nothing told an analyst that a case had been handed
 * to them, that the manager had answered the question they raised on a case,
 * or that a case of theirs was four hours from breaching its SLA.
 *
 * WHAT IS CHECKED. Sections 1–6 drive the REAL registered routes over HTTP
 * against a real database — express + a stand-in session + registerRoutes +
 * registerCaseRoutes + registerUserNotificationRoutes, the same harness as
 * tests/offense-status-on-the-page.test.ts — and read user_notifications back
 * with SQL, so a 200 that wrote nothing cannot pass:
 *
 *   1. assigning a case to B writes exactly ONE unread row for B, with an href
 *      to the case, and none for the actor;
 *   2. restating, re-assigning through the other route, and unassign →
 *      re-assign never make a second row (the dedupe key);
 *   3. the actor assigning to themselves hears nothing;
 *   4. an offense assignment reaches its new owner the same way;
 *   5. an answer to an information request reaches the analyst who ASKED,
 *      not the one who recorded it;
 *   6. the SLA sweeper's own functions warn the owner of a case inside the
 *      at-risk window once, and tell them once when it breaches;
 *   7. B's list comes back newest first with the unread count, `limit` and
 *      `unread=true` honoured; mark-read and read-all clear it;
 *   8. A cannot read or mark B's rows (404, row untouched); a user in another
 *      tenant sees nothing.
 *
 * Section 9 pins the client to the contract: the bell reads the unread count
 * from /api/me/notifications and offers "mark all read".
 *
 * Run: DATABASE_URL=… SESSION_SECRET=… FIELD_ENCRYPTION_KEY=… npx tsx tests/personal-inbox.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });

/** The session the next request is made under. */
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const actorA = randomUUID();     // the analyst who assigns, answers, and must hear nothing about it
const userB = randomUUID();      // the analyst things happen TO
const userC = randomUUID();      // tenant B — sees nothing
const caseX = randomUUID();      // assigned to B by A
const caseAtRisk = randomUUID(); // B's, deadline in two hours
const caseBreached = randomUUID(); // B's, deadline an hour ago, flag not yet latched
const offenseO = randomUUID();   // assigned to B by A

async function cleanup() {
  try {
    await pool.query(`DELETE FROM user_notifications WHERE user_id IN ($1,$2,$3)`, [actorA, userB, userC]);
    await pool.query(`DELETE FROM case_info_requests WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM case_activities WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM cases WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM offense_activities WHERE offense_id = $1`, [offenseO]);
    await pool.query(`DELETE FROM offenses WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM users WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [tenantA, tenantB]);
  } catch { /* best effort */ }
}

interface Row { id: string; user_id: string; kind: string; title: string; body: string | null; href: string | null; read_at: string | null; dedupe_key: string }
const rowsFor = async (userId: string, kind?: string): Promise<Row[]> =>
  (await pool.query(
    `SELECT id, user_id, kind, title, body, href, read_at::text AS read_at, dedupe_key
       FROM user_notifications WHERE user_id = $1 ${kind ? "AND kind = $2" : ""} ORDER BY created_at DESC`,
    kind ? [userId, kind] : [userId])).rows as Row[];

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  const { registerUserNotificationRoutes, warnAssigneesOfSlaRisk, assignmentRecipient } = await import("../server/userNotifications");
  const { sweepCaseSlaBreaches } = await import("../server/caseSlaSweeper");
  await ensureCaseTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  registerUserNotificationRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  async function call(method: string, path: string, body?: unknown) {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method,
      headers: { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
    return { status: res.status, body: parsed };
  }
  const as = (userId: string) => { SESSION = { nativeUserId: userId, loginAt: Date.now() }; };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `inbox-A-${S}`, `a-${S}@example.test`, tenantB, `inbox-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Ada','Lovelace',$3,'analyst'), ($4,$5,'Grace','Hopper',$3,'analyst'), ($6,$7,'Carl','Other',$8,'analyst')`,
      [actorA, `ada-${S}@example.test`, tenantA, userB, `grace-${S}@example.test`, userC, `carl-${S}@example.test`, tenantB]);
    await pool.query(
      `INSERT INTO cases (id, tenant_id, title, status, priority, severity, assigned_to, sla_deadline, sla_breached)
       VALUES ($1,$2,'Impossible travel for j.doe','open','high','high',NULL,NULL,false),
              ($3,$2,'Two hours left','open','high','high',$4,NOW() + INTERVAL '2 hours',false),
              ($5,$2,'An hour late','open','high','high',$4,NOW() - INTERVAL '1 hour',false)`,
      [caseX, tenantA, caseAtRisk, userB, caseBreached]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,'Brute force from 203.0.113.9','d','high','open','authentication','sshd',70)`,
      [offenseO, tenantA]);

    console.log("\n=== 1. assigning a case to B writes exactly one unread row for B, none for the actor ===");
    {
      as(actorA);
      const r = await call("PATCH", `/api/cases/${caseX}`, { assignedTo: userB });
      ok(r.status === 200, `PATCH /api/cases/:id { assignedTo: B } is accepted  [${r.status}]`);
      const b = await rowsFor(userB, "case_assigned");
      ok(b.length === 1, `B has exactly one case_assigned row  [${b.length}]`);
      ok(b[0]?.read_at === null, "…and it is unread");
      ok(b[0]?.href === `/cases/${caseX}`, `…with an href to the case  [${b[0]?.href}]`);
      ok(/Impossible travel/.test(b[0]?.title ?? ""), `…naming the case  [${b[0]?.title}]`);
      ok((await rowsFor(actorA)).length === 0, "the actor got nothing — they did it");
    }

    console.log("\n=== 2. the same event never makes a second row ===");
    {
      as(actorA);
      const restated = await call("PATCH", `/api/cases/${caseX}`, { assignedTo: userB });
      ok(restated.status === 200 && (await rowsFor(userB, "case_assigned")).length === 1,
        "a PATCH restating the same assignee leaves one row");
      const viaAssign = await call("POST", `/api/cases/${caseX}/assign`, { assignedTo: userB });
      ok(viaAssign.status === 200 && (await rowsFor(userB, "case_assigned")).length === 1,
        "POST /api/cases/:id/assign to the same assignee leaves one row");
      // Read it, unassign, re-assign: still one row, but it is unread again —
      // being handed the case a second time is news a second time.
      await pool.query(`UPDATE user_notifications SET read_at = NOW() WHERE user_id = $1`, [userB]);
      await call("PATCH", `/api/cases/${caseX}`, { assignedTo: null });
      const again = await call("POST", `/api/cases/${caseX}/assign`, { assignedTo: userB });
      const b = await rowsFor(userB, "case_assigned");
      ok(again.status === 200 && b.length === 1, `unassign → re-assign still leaves one row  [${b.length}]`);
      ok(b[0]?.read_at === null, "…brought back unread, because it happened again");
    }

    console.log("\n=== 3. the actor assigning to themselves hears nothing ===");
    {
      as(actorA);
      const r = await call("PATCH", `/api/cases/${caseX}`, { assignedTo: actorA });
      ok(r.status === 200, `A takes the case  [${r.status}]`);
      ok((await rowsFor(actorA)).length === 0, "no row for A — you do not need telling what you just did");
      // Pure rule, pinned directly: the three silences.
      ok(assignmentRecipient({ tenantId: tenantA, id: "x", title: "t", assigneeId: null, previousAssigneeId: userB, actorId: actorA }) === null, "assignmentRecipient: an unassign reaches nobody");
      ok(assignmentRecipient({ tenantId: tenantA, id: "x", title: "t", assigneeId: userB, previousAssigneeId: userB, actorId: actorA }) === null, "assignmentRecipient: a restated owner reaches nobody");
      ok(assignmentRecipient({ tenantId: tenantA, id: "x", title: "t", assigneeId: actorA, previousAssigneeId: null, actorId: actorA }) === null, "assignmentRecipient: self-assignment reaches nobody");
      ok(assignmentRecipient({ tenantId: tenantA, id: "x", title: "t", assigneeId: userB, previousAssigneeId: null, actorId: actorA }) === userB, "assignmentRecipient: a new owner is the recipient");
      // Hand it back to B for the rest of the run.
      await call("PATCH", `/api/cases/${caseX}`, { assignedTo: userB });
    }

    console.log("\n=== 4. an offense assignment reaches its new owner ===");
    {
      as(actorA);
      const r = await call("PATCH", `/api/offenses/${offenseO}`, { assignedTo: userB });
      ok(r.status === 200, `PATCH /api/offenses/:id { assignedTo: B } is accepted  [${r.status}]`);
      const b = await rowsFor(userB, "offense_assigned");
      ok(b.length === 1, `B has exactly one offense_assigned row  [${b.length}]`);
      ok(b[0]?.href === `/offenses/${offenseO}`, `…with an href to the offense  [${b[0]?.href}]`);
      const again = await call("PATCH", `/api/offenses/${offenseO}`, { assignedTo: userB });
      ok(again.status === 200 && (await rowsFor(userB, "offense_assigned")).length === 1, "restating the owner leaves one row");
      ok((await rowsFor(actorA)).length === 0, "the actor still has nothing");
    }

    console.log("\n=== 5. an answer to an information request reaches the analyst who asked ===");
    {
      as(userB);
      const asked = await call("POST", `/api/cases/${caseX}/info-requests`,
        { recipient: "Jane Park (manager)", recipientRole: "manager", question: "Was j.doe travelling on the 4th?" });
      ok(asked.status === 201 || asked.status === 200, `B raises an information request  [${asked.status}]`);
      const requestId: string = asked.body?.id ?? asked.body?.request?.id;
      ok(typeof requestId === "string", "…and gets its id back");
      as(actorA);
      const answered = await call("POST", `/api/cases/${caseX}/info-requests/${requestId}/answer`,
        { answer: "Yes — conference in Osaka, approved travel." });
      ok(answered.status === 200, `A records the answer  [${answered.status}]`);
      const b = await rowsFor(userB, "info_request_answered");
      ok(b.length === 1, `B has exactly one info_request_answered row  [${b.length}]`);
      ok(b[0]?.href === `/cases/${caseX}`, "…linking to the case");
      ok(/Jane Park/.test(b[0]?.title ?? "") && /Osaka/.test(b[0]?.body ?? ""), `…naming who answered and what they said  [${b[0]?.title} / ${b[0]?.body}]`);
      ok((await rowsFor(actorA)).length === 0, "A, who typed it in, hears nothing");

      // The requester recording their own outcome is not news to them.
      const ownAsk = await call("POST", `/api/cases/${caseX}/info-requests`, { recipient: "HR", question: "Start date?" });
      const ownAnswer = await call("POST", `/api/cases/${caseX}/info-requests/${ownAsk.body?.id}/answer`, { status: "cancelled" });
      ok(ownAnswer.status === 200 && (await rowsFor(actorA)).length === 0, "an analyst closing their own request is not notified of it");
    }

    console.log("\n=== 6. the SLA sweeper warns the owner once, and tells them once when it breaches ===");
    {
      const first = await warnAssigneesOfSlaRisk();
      ok(first >= 1, `the at-risk pass wrote a warning  [${first}]`);
      const warn = await rowsFor(userB, "case_sla_warning");
      ok(warn.length === 1 && warn[0].href === `/cases/${caseAtRisk}`, `B has one case_sla_warning, for the case with two hours left  [${warn.length} / ${warn[0]?.href}]`);
      ok(!warn.some((w) => w.href === `/cases/${caseX}`), "…not for the case with no deadline");
      ok(!warn.some((w) => w.href === `/cases/${caseBreached}`), "…and not for the one already past its deadline (that is a breach, below)");
      await warnAssigneesOfSlaRisk();
      ok((await rowsFor(userB, "case_sla_warning")).length === 1, "a second pass a minute later does not warn again");
      // Read it; a third pass must not bring it back — periodic producers do not resurface.
      await pool.query(`UPDATE user_notifications SET read_at = NOW() WHERE user_id = $1 AND kind = 'case_sla_warning'`, [userB]);
      await warnAssigneesOfSlaRisk();
      const afterRead = await rowsFor(userB, "case_sla_warning");
      ok(afterRead.length === 1 && afterRead[0].read_at !== null, "…and a warning the analyst has read stays read");

      const swept = await sweepCaseSlaBreaches();
      ok(swept.flipped >= 1, `the breach sweep latched the overdue case  [${swept.flipped}]`);
      const breached = await rowsFor(userB, "case_sla_breached");
      ok(breached.length === 1 && breached[0].href === `/cases/${caseBreached}`, `B has one case_sla_breached, for the overdue case  [${breached.length} / ${breached[0]?.href}]`);
      await sweepCaseSlaBreaches();
      ok((await rowsFor(userB, "case_sla_breached")).length === 1, "a second sweep does not say it twice");
    }

    console.log("\n=== 7. B's list and count; mark-read and read-all ===");
    let firstId = "";
    {
      as(userB);
      const all = await rowsFor(userB);
      const unreadNow = all.filter((r) => r.read_at === null).length;
      const r = await call("GET", "/api/me/notifications");
      ok(r.status === 200, `GET /api/me/notifications  [${r.status}]`);
      ok(Array.isArray(r.body?.items) && r.body.items.length === all.length, `…lists every row of B's  [${r.body?.items?.length} of ${all.length}]`);
      ok(r.body?.unread === unreadNow, `…with the unread count  [${r.body?.unread} = ${unreadNow}]`);
      const times: number[] = (r.body?.items ?? []).map((i: any) => new Date(i.createdAt).getTime());
      ok(times.every((t, i) => i === 0 || times[i - 1] >= t), "…newest first");
      ok((r.body?.items ?? []).every((i: any) => typeof i.href === "string" && i.href.startsWith("/")), "…every item carries a link");
      const limited = await call("GET", "/api/me/notifications?limit=2");
      ok(limited.body?.items?.length === 2 && limited.body?.unread === unreadNow, "limit=2 narrows the page and keeps the full unread count");
      const unreadOnly = await call("GET", "/api/me/notifications?unread=true");
      ok(unreadOnly.body?.items?.length === unreadNow && unreadOnly.body.items.every((i: any) => i.readAt === null), `unread=true lists only the unread  [${unreadOnly.body?.items?.length}]`);

      firstId = r.body.items.find((i: any) => i.readAt === null).id;
      const marked = await call("POST", `/api/me/notifications/${firstId}/read`);
      ok(marked.status === 200 && marked.body?.unread === unreadNow - 1, `marking one read answers the new count  [${marked.status} / ${marked.body?.unread}]`);
      const row = (await pool.query(`SELECT read_at FROM user_notifications WHERE id = $1`, [firstId])).rows[0];
      ok(row?.read_at !== null, "…and the row IS read, not a 200 over an unchanged row");
      const twice = await call("POST", `/api/me/notifications/${firstId}/read`);
      ok(twice.status === 200, "marking it read again is harmless");
    }

    console.log("\n=== 8. A cannot read or mark B's rows; another tenant sees nothing ===");
    {
      as(actorA);
      const list = await call("GET", "/api/me/notifications");
      ok(list.status === 200 && list.body?.items?.length === 0 && list.body?.unread === 0, "A's inbox is empty — B's rows are not in it");
      const bUnread = (await rowsFor(userB)).find((r) => r.read_at === null)!;
      const steal = await call("POST", `/api/me/notifications/${bUnread.id}/read`);
      ok(steal.status === 404, `A marking B's row is a 404, not a 403 — a foreign id learns nothing  [${steal.status}]`);
      ok((await pool.query(`SELECT read_at FROM user_notifications WHERE id = $1`, [bUnread.id])).rows[0]?.read_at === null, "…and B's row is still unread");
      const readAllA = await call("POST", "/api/me/notifications/read-all");
      ok(readAllA.status === 200 && readAllA.body?.marked === 0, `A's read-all marks nothing  [${readAllA.body?.marked}]`);
      ok((await rowsFor(userB)).some((r) => r.read_at === null), "…and B still has unread rows");

      as(userC);
      const other = await call("GET", "/api/me/notifications");
      ok(other.status === 200 && other.body?.items?.length === 0 && other.body?.unread === 0, "a user in another tenant sees nothing");
      ok((await call("POST", `/api/me/notifications/${bUnread.id}/read`)).status === 404, "…and cannot mark B's row either");

      as(userB);
      const before = (await rowsFor(userB)).filter((r) => r.read_at === null).length;
      const readAll = await call("POST", "/api/me/notifications/read-all");
      ok(readAll.status === 200 && readAll.body?.marked === before && readAll.body?.unread === 0, `B's read-all marks the ${before} unread  [${readAll.body?.marked}]`);
      ok((await rowsFor(userB)).every((r) => r.read_at !== null), "…and every row of B's is read");
      ok((await call("GET", "/api/me/notifications?unread=true")).body?.items?.length === 0, "…so unread=true is empty");
    }

    console.log("\n=== 9. the bell reads the unread count and offers mark-all ===");
    {
      const shell = read("client/src/components/AppShell.tsx");
      const bell = read("client/src/components/InboxBell.tsx");
      ok(/<InboxBell\b/.test(shell) && /from "@\/components\/InboxBell"/.test(shell), "AppShell renders InboxBell in the top bar");
      ok(/INBOX_QUERY_KEY = "\/api\/me\/notifications\?limit=\d+"/.test(bell), "the bell reads /api/me/notifications");
      ok(/const unread = data\?\.unread \?\? 0/.test(bell) && /data-testid="inbox-unread-count"/.test(bell), "…and shows the server's unread count");
      ok(/refetchInterval: INBOX_POLL_MS/.test(bell) && /INBOX_POLL_MS = 60_000/.test(bell), "…polled once a minute");
      ok(/apiRequest\("\/api\/me\/notifications\/read-all", "POST"\)/.test(bell) && /data-testid="inbox-mark-all-read"/.test(bell), "…with a mark-all-read control on the real route");
      ok(/apiRequest\(`\/api\/me\/notifications\/\$\{id\}\/read`, "POST"\)/.test(bell) && /if \(!n\.readAt\) markOne\.mutate\(n\.id\);\s*if \(n\.href\) navigate\(n\.href\);/.test(bell), "…opening an item marks it read and navigates to its href");
      ok(/data-testid="active-offense-queue-link"/.test(bell) && /activeOffenses=\{systemStatus\?\.recentAlerts \?\? 0\}/.test(shell), "…and the old active-offense signal is kept as the menu's queue row");
      const index = read("server/index.ts");
      ok(/registerUserNotificationRoutes\(app\)/.test(index), "server/index.ts registers the inbox routes");
      const sweeper = read("server/caseSlaSweeper.ts");
      ok(/warnAssigneesOfSlaRisk\(\)/.test(sweeper) && /notifyAssigneesOfSlaBreach\(rows\)/.test(sweeper), "the SLA sweeper is the periodic producer");
    }
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  personal-inbox: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
