/**
 * An offense's state is changed on the page you are reading it on.
 *
 * WHAT THIS REPRODUCES. offense-detail.tsx carried Tune, Response Playbook,
 * Export and — since tests/offense-assignment.test.ts — an assignee picker. It
 * carried no status control at all. Acknowledging, resolving, closing or
 * marking an offense a false positive existed only on the queue: a row button
 * that cycles open → investigating → resolved, and an edit dialog with the full
 * list. So the page an analyst actually reads an offense on could not change
 * what the offense IS, and every state change was a trip back to the list.
 *
 * THE SERVER HALF WAS COMPLETE. PATCH /api/offenses/:id validates the value
 * against its own list, normalises the legacy `in_progress` alias, stamps
 * resolvedAt on the FIRST resolution, preserves it across resolved → closed
 * (MTTR measures time to resolve, not time to close), clears it on reopen, and
 * refuses ANY change to a closed or false_positive offense — they are terminal.
 * The page now sends exactly `{ status }` and lets the route do the rest, and
 * disables BOTH controls in its action row — state and owner — once the server
 * would refuse, rather than offering a control that 400s.
 *
 * HOW IT IS CHECKED. Sections 1-6 drive the REAL registered route over HTTP
 * against a real database — express + a stand-in session + registerRoutes, the
 * same harness as tests/offense-assignment.test.ts — and read the row back
 * with SQL, so a 200 that wrote nothing cannot pass. Section 7 pins the client
 * to that contract, and reads the list of states and the list of terminal
 * states from the SERVER's own source rather than from a copy, so the page
 * cannot drift from the route it calls.
 *
 * Run: DATABASE_URL=… npx tsx tests/offense-status-on-the-page.test.ts
 *
 * #StumpIndustriesLLC;)
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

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

/** The session the next request is made under. */
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const analystA = randomUUID();
const worked = randomUUID();    // open → investigating → resolved → closed
const reopened = randomUUID();  // open → resolved → open, then the refusals
const foreign = randomUUID();   // tenant B's offense

async function cleanup() {
  try {
    await pool.query(`DELETE FROM offenses WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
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

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `status-A-${S}`, `a-${S}@example.test`, tenantB, `status-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,'Worked to closure','d','high','open','authentication','sshd',70),
              ($3,$2,'Resolved then reopened','d','medium','open','authentication','sshd',40),
              ($4,$5,'Somebody else''s','d','high','open','authentication','sshd',70)`,
      [worked, tenantA, reopened, foreign, tenantB]);

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    // The page sends exactly this: the id in the path, `{ status }` in the body.
    async function patch(offenseId: string, body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}/api/offenses/${offenseId}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }
    const row = async (offenseId: string) =>
      (await pool.query(
        `SELECT status, assigned_to, resolved_at::text AS resolved_at FROM offenses WHERE id = $1`,
        [offenseId])).rows[0] as { status: string; assigned_to: string | null; resolved_at: string | null };

    console.log("\n=== 1. acknowledge: open → investigating, and the row really changes ===");
    {
      const before = await row(worked);
      const r = await patch(worked, { status: "investigating" });
      const after = await row(worked);
      ok(r.status === 200, `PATCH { status: "investigating" } is accepted  [${r.status}]`);
      ok(before.status === "open" && after.status === "investigating",
        `…and the stored status IS investigating, not a 200 over an unchanged row  [${after.status}]`);
      ok(after.resolved_at === null, "…with no resolution stamp — acknowledging is not resolving");
    }

    console.log("\n=== 2. resolve: the server stamps the time to resolve; the page sends only the state ===");
    let stampedAt: string | null = null;
    {
      const r = await patch(worked, { status: "resolved" });
      const after = await row(worked);
      ok(r.status === 200 && after.status === "resolved", `resolved is stored  [${r.status} / ${after.status}]`);
      ok(after.resolved_at !== null,
        `…and resolved_at is stamped by the ROUTE — the body carried no resolvedAt  [${after.resolved_at}]`);
      const age = after.resolved_at ? Date.now() - new Date(after.resolved_at).getTime() : NaN;
      ok(Number.isFinite(age) && Math.abs(age) < 60_000, `…with the current time, not a client-supplied one  [${Math.round(age)}ms ago]`);
      stampedAt = after.resolved_at;
    }

    console.log("\n=== 3. close: the first resolution time is KEPT, so MTTR is not inflated ===");
    {
      await new Promise((r) => setTimeout(r, 1100)); // a clock tick apart, so a re-stamp would be visible
      const r = await patch(worked, { status: "closed" });
      const after = await row(worked);
      ok(r.status === 200 && after.status === "closed", `closed is stored  [${r.status} / ${after.status}]`);
      ok(after.resolved_at === stampedAt,
        `…and resolved_at is the one stamped at resolution, not re-stamped at closure  [${after.resolved_at} == ${stampedAt}]`);
    }

    console.log("\n=== 4. closed is terminal: the state AND every other field refuse, which is why the page freezes both controls ===");
    {
      const reopen = await patch(worked, { status: "open" });
      ok(reopen.status === 400 && /cannot be transitioned/i.test(JSON.stringify(reopen.body)),
        `open on a closed offense is refused with a reason  [${reopen.status} ${JSON.stringify(reopen.body).slice(0, 60)}]`);
      ok((await row(worked)).status === "closed", "…and the row stays closed");
      const own = await patch(worked, { assignedTo: analystA });
      ok(own.status === 400 && /cannot be modified/i.test(JSON.stringify(own.body)),
        `assigning a closed offense is refused too — the owner picker has nothing to offer here  [${own.status}]`);
      ok((await row(worked)).assigned_to === null, "…and the owner is untouched");
    }

    console.log("\n=== 5. reopen: a resolved offense that is reopened loses its resolution stamp ===");
    {
      await patch(reopened, { status: "resolved" });
      const mid = await row(reopened);
      ok(mid.status === "resolved" && mid.resolved_at !== null, `resolved, stamped  [${mid.resolved_at}]`);
      const r = await patch(reopened, { status: "open" });
      const after = await row(reopened);
      ok(r.status === 200 && after.status === "open", `open again  [${r.status} / ${after.status}]`);
      ok(after.resolved_at === null, "…and resolved_at is cleared, so it stops contributing an MTTR sample while counted as open");
    }

    console.log("\n=== 6. what the route refuses, and the alias it quietly rewrites ===");
    {
      const bogus = await patch(reopened, { status: "bogus" });
      ok(bogus.status === 400 && /Invalid status/i.test(JSON.stringify(bogus.body)),
        `a value outside the list is refused  [${bogus.status}]`);
      ok((await row(reopened)).status === "open", "…and the row is unchanged");
      const legacy = await patch(reopened, { status: "in_progress" });
      ok(legacy.status === 200 && (await row(reopened)).status === "investigating",
        `the legacy in_progress alias is stored as investigating — so the page must not offer it as a state of its own  [${(await row(reopened)).status}]`);
      const other = await patch(foreign, { status: "closed" });
      ok(other.status === 404, `another tenant's offense cannot be changed: it is not found for this caller  [${other.status}]`);
      ok((await row(foreign)).status === "open", "…and their row is untouched");
    }

    console.log("\n=== 7. the page is bound to that contract ===");
    {
      const od = stripComments(read("client/src/pages/offense-detail.tsx"));
      const rt = stripComments(read("server/routes.ts"));

      ok(/data-testid="select-offense-status"/.test(od),
        "the offense page carries a status control");
      ok(/apiJson\(`\/api\/offenses\/\$\{id\}`, "PATCH", \{ status \}\)/.test(od),
        "…that writes exactly { status } through the route above — resolvedAt is the server's to stamp");
      ok(/onValueChange=\{\(v\) => setStatus\.mutate\(v as OffenseStatus\)\}/.test(od),
        "…and the chosen value is what is sent");

      // The states the page offers are the states the route accepts — read from
      // the route's own list, not a copy of it. The legacy alias is excluded on
      // purpose: section 6 showed it is rewritten, so offering it would be a
      // state that never exists.
      // The transition rule (and its list) lives in server/routes/offenseStatusTransition.ts;
      // the PATCH handler must delegate to it, so the list read here is the one in force.
      const handlerAt = rt.indexOf('app.patch("/api/offenses/:id"');
      const delegatesAt = handlerAt >= 0 ? rt.indexOf("applyOffenseStatusChange(existingOffense, status, updateData)", handlerAt) : -1;
      const tx = read("server/routes/offenseStatusTransition.ts");
      const listAt = tx.indexOf("const validStatuses = [");
      const listSrc = listAt >= 0 ? tx.slice(listAt, tx.indexOf("]", listAt)) : "";
      const serverStates = [...listSrc.matchAll(/"([a-z_]+)"/g)].map((m) => m[1]);
      ok(handlerAt >= 0 && delegatesAt > handlerAt && listAt >= 0 && serverStates.length >= 5,
        `the route delegates to the transition module, whose own list was read from source  [${serverStates.join(", ")}]`);
      const optionsAt = od.indexOf("const OFFENSE_STATUSES");
      const optionsSrc = optionsAt >= 0 ? od.slice(optionsAt, od.indexOf("];", optionsAt)) : "";
      for (const s of serverStates.filter((v) => v !== "in_progress")) {
        ok(optionsSrc.includes(`{ value: "${s}"`), `the page offers "${s}", which the route accepts`);
      }
      ok(!/value: "in_progress"/.test(optionsSrc), "…and does not offer the in_progress alias");
      ok(serverStates.includes("in_progress"), "(the route still accepts the alias — the exclusion is deliberate, not accidental)");

      // Terminal states, also read from the route: the page must freeze both
      // controls on exactly those, since section 4 showed the route refuses
      // every edit there.
      // The handler delegates its freeze to frozenOffensePatch (offenseStatusTransition.ts), whose list is read.
      const freezesAt = handlerAt >= 0 ? rt.indexOf("frozenOffensePatch(existingOffense", handlerAt) : -1;
      const termAt = freezesAt > handlerAt ? tx.indexOf("const terminalStates = [") : -1;
      const termSrc = termAt >= 0 ? tx.slice(termAt, tx.indexOf("]", termAt)) : "";
      const terminal = [...termSrc.matchAll(/"([a-z_]+)"/g)].map((m) => m[1]);
      const frozenDef = od.match(/const isFrozenStatus = \(s: string \| undefined\) => (.+);/)?.[1] ?? "";
      ok(terminal.length >= 2, `the route's terminal states were read from source  [${terminal.join(", ")}]`);
      for (const t of terminal) {
        ok(frozenDef.includes(`s === "${t}"`), `the page treats "${t}" as frozen`);
      }
      ok(/disabled=\{setStatus\.isPending \|\| isFrozenStatus\(offense\.status\)\}/.test(od),
        "the status control is disabled on a frozen offense rather than offering a change the route refuses");
      ok(/disabled=\{assign\.isPending \|\| isFrozenStatus\(offense\.status\)\}/.test(od),
        "…and so is the owner picker, because a terminal offense refuses that edit too");

      const statusAt = od.indexOf('data-testid="select-offense-status"');
      const assignAt = od.indexOf('data-testid="select-assign-offense"');
      ok(statusAt > 0 && assignAt > 0 && statusAt < assignAt,
        "state comes before owner in the action row, next to each other");

      // What happened is said when it happens, per state, not a generic "Updated".
      ok(/toast\(STATUS_CHANGED\[status\]\)/.test(od), "the confirmation is the one written for that transition");
      for (const s of serverStates.filter((v) => v !== "in_progress")) {
        ok(new RegExp(`\\n  ${s}: \\{ title: "`).test(od), `…and "${s}" has its own`);
      }
    }
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  offense-status-on-the-page: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
