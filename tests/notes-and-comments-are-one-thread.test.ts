/** ExSIEM — release regression test. */
/**
 * Notes and comments are one thread — on every analyst page.
 *
 * THE REPORT (beta testers, via the project owner): "Notes and comments on the
 * analyst pages should be combined. Notes are the same as comments."
 *
 * WHAT WAS WRONG. Each object already kept what people wrote in ONE store —
 * offense_notes for an offense, case_activities "comment" rows for a case,
 * alert_notes "comment" rows for an alert — but the pages showed it as
 * different things:
 *   • offense page: a "Case Activity Feed" with an "Add Note" button, every
 *     note shown twice (the note, then its "note added" activity row), all of
 *     it interleaved with status changes, and automation's `comment_added`
 *     rows badged "comment added" beside the notes;
 *   • case page: comments read inside the Activity Timeline among status
 *     changes, written in a separate "Add Comment" box ("Write a comment or
 *     investigation note…"), the server's own events badged "note", and a
 *     `note` posted through POST /api/cases/:id/activities stored as a note —
 *     shown apart from the comments;
 *   • alert dialog: its one comment listed under "History" beside the
 *     acknowledge row, "No notes yet." when empty, and no way to write one.
 *
 * WHAT THIS PINS — against the REAL routes over HTTP and a real database:
 *   1. offense: notes posted through POST /notes are the Comments thread,
 *      oldest first, with author and title; the history keeps every activity
 *      except the `note_added` shadows; nothing is in both, nothing in neither.
 *   2. case: GET /api/cases/:id answers `comments` — comments, a `note` posted
 *      now (stored as a comment) and a `note` an API caller posted before — and
 *      NOT the server's own "Case created" / "Evidence removed" / ticket rows,
 *      which stay in the history; the thread survives 210 later rows that push
 *      it out of the 200-row `activities` window.
 *   3. alert: POST /notes is a comment in the thread; acknowledge's row is
 *      history; nothing is lost.
 *   4. the thread every page renders (react-dom/server): labelled Comments,
 *      every entry with author and time, oldest first, the newest 20 on screen
 *      and the rest one click away, the composer under them.
 *   5. each page renders that thread from its store and no longer offers a
 *      separate note box; the docs say what the endpoints are.
 *
 * Run: DATABASE_URL=… npx tsx tests/notes-and-comments-are-one-thread.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { stripComments } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const raw = (p: string) => readFileSync(join(ROOT, p), "utf8");
const read = (p: string) => stripComments(raw(p));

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

// The client compiles JSX against the automatic runtime under Vite; tsx uses
// the classic one, which needs React in scope.
(globalThis as any).React = React;

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 4 });
let SESSION: Record<string, any> | null = null;
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const ada = randomUUID();     // analyst
const root = randomUUID();    // admin — evidence removal is admin-only
const offenseId = randomUUID();
const alertId = randomUUID();
const label = (uid: string) => (uid === ada ? "Ada Lovelace" : uid === root ? "Root Admin" : `?${uid.slice(0, 4)}`);

async function main() {
  const lib = await import("../client/src/lib/commentThread");
  const { CommentThread, COMMENTS_SHOWN } = await import("../client/src/components/CommentThread");
  const render = (props: Record<string, unknown>) =>
    renderToStaticMarkup(React.createElement(CommentThread as any, { onAdd: async () => undefined, isPosting: false, ...props }));

  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  await ensureCaseTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  async function call(method: string, path: string, body?: unknown) {
    const res = await fetch(`${base}${path}`, {
      method, headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any;
    try { json = JSON.parse(text); } catch { json = { raw: text }; }
    return { status: res.status, json };
  }
  const as = (uid: string) => { SESSION = { nativeUserId: uid, loginAt: Date.now() }; };

  let offenseThread: ReturnType<typeof lib.offenseCommentThread> | undefined;
  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `thread-${S}`, `t-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Ada','Lovelace',$3,'analyst'), ($4,$5,'Root','Admin',$3,'admin')`,
      [ada, `ada-${S}@example.test`, tenantA, root, `root-${S}@example.test`]);
    as(ada);

    console.log("\n=== 1. offense: the notes ARE the Comments thread; the history is everything else, once ===");
    {
      await pool.query(
        `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
         VALUES ($1,$2,'Thread offense','d','medium','open','authentication','sshd',40)`, [offenseId, tenantA]);
      const p1 = await call("POST", `/api/offenses/${offenseId}/notes`, { content: `first look ${S}`, noteType: "general" });
      await new Promise((r) => setTimeout(r, 20));
      const p2 = await call("POST", `/api/offenses/${offenseId}/notes`, { content: `blocked the source ${S}`, noteType: "investigation", title: "Containment" });
      ok(p1.status === 201 && p2.status === 201, `two comments posted through the real route  [${p1.status}, ${p2.status}]`);
      const patched = await call("PATCH", `/api/offenses/${offenseId}`, { status: "investigating" });
      ok(patched.status === 200, `a status change through the real PATCH  [${patched.status}]`);
      // The AI narrative files itself under the offense's creator (author_id is
      // NOT NULL); automation's `comment_added` rows carry no user.
      await pool.query(
        `INSERT INTO offense_notes (id, offense_id, title, content, note_type, priority, tags, author_id, tenant_id, created_at)
         VALUES ($1,$2,'AI Incident Narrative',$3,'analysis','medium',ARRAY['ai-narrative','auto-generated'],$4,$5, now() + interval '1 minute')`,
        [randomUUID(), offenseId, `narrative ${S}`, ada, tenantA]);
      await pool.query(
        `INSERT INTO offense_activities (id, offense_id, activity_type, description, created_at)
         VALUES ($1,$2,'comment_added',$3, now() + interval '2 minutes')`, [randomUUID(), offenseId, `Cross-case correlation ${S}`]);

      const notes = (await call("GET", `/api/offenses/${offenseId}/notes`)).json as any[];
      const acts = (await call("GET", `/api/offenses/${offenseId}/activities`)).json as any[];
      ok(acts.filter((a) => a.activityType === "note_added").length === 2, "the server still writes a note_added row per comment (the store is unchanged)");

      offenseThread = lib.offenseCommentThread(notes);
      ok(offenseThread.map((c) => c.content).join(" | ") === `first look ${S} | blocked the source ${S} | narrative ${S}`,
        `the thread is every comment, oldest first  [${offenseThread.map((c) => c.content).join(" | ")}]`);
      ok(offenseThread[0].author === "Ada Lovelace" && offenseThread[0].title === undefined && !!offenseThread[0].createdAt,
        "…each with its author's name and time; the composer's default title is not a heading");
      ok(offenseThread[1].title === "Containment", "…a title someone gave is kept");
      ok(offenseThread[2].author === "ExSIEM" && offenseThread[2].title === "AI Incident Narrative",
        "…and the auto-generated narrative is ExSIEM's, not the analyst's it was filed under");

      const history = lib.offenseHistory(acts, label);
      ok(!history.some((h) => h.type === "note_added"), "the history drops the note_added shadows the thread already shows");
      ok(history.some((h) => h.type === "status_changed" && h.author === "Ada Lovelace"), "…keeps the status change, named");
      const auto = history.find((h) => h.type === "comment_added");
      ok(!!auto && auto.label === "automation" && auto.author === "ExSIEM", `…and automation's comment_added row reads as automation  [${auto?.label}]`);
      const shown = new Set([...offenseThread.map((c) => c.id), ...history.map((h) => h.id)]);
      const all = [...notes.map((n) => n.id), ...acts.filter((a) => a.activityType !== "note_added").map((a) => a.id)];
      ok(all.every((id) => shown.has(id)) && shown.size === offenseThread.length + history.length,
        `every comment and every history row is shown, none twice  [${shown.size}/${all.length}]`);
    }

    console.log("\n=== 2. case: one thread from the real GET, the server's own notes stay history ===");
    {
      const created = await call("POST", "/api/cases", { title: `Thread case ${S}`, priority: "high", severity: "high" });
      ok(created.status === 201 || created.status === 200, `a case created through the real route  [${created.status}]`);
      const caseId = created.json?.id as string;
      const c1 = await call("POST", `/api/cases/${caseId}/activities`, { content: `comment one ${S}`, activityType: "comment" });
      const c2 = await call("POST", `/api/cases/${caseId}/activities`, { content: `posted as a note ${S}`, activityType: "note" });
      const c3 = await call("POST", `/api/cases/${caseId}/activities`, { content: `no type given ${S}` });
      ok(c1.status === 201 && c2.status === 201 && c3.status === 201, `three posts accepted  [${c1.status}, ${c2.status}, ${c3.status}]`);
      ok(c2.json?.activityType === "comment", `"note" is stored as a comment now — one place for new entries  [${c2.json?.activityType}]`);
      // What the route stored before: a person's words typed "note", no old/new value.
      await pool.query(
        `INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, performed_by, created_at)
         VALUES ($1,$2,$3,'note',$4,$5, now() + interval '1 second')`, [randomUUID(), caseId, tenantA, `legacy API note ${S}`, ada]);
      // ticket-sync's notes carry a value; automation's carry no author.
      await pool.query(
        `INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, old_value, new_value, performed_by, created_at)
         VALUES ($1,$2,$3,'note',$4,'','SEC-1',$5, now()), ($6,$2,$3,'note',$7,'To Do','Done',NULL, now())`,
        [randomUUID(), caseId, tenantA, `Ticket SEC-1 created in Jira ${S}`, ada, randomUUID(), `Jira SEC-1 moved to Done ${S}`]);
      const ev = await call("POST", `/api/cases/${caseId}/evidence`, { title: `pcap ${S}`, evidenceType: "file" });
      as(root);
      const del = await call("DELETE", `/api/cases/${caseId}/evidence/${ev.json?.id}`);
      as(ada);
      ok(ev.status === 201 && del.status === 200, `evidence added and removed through the real routes  [${ev.status}, ${del.status}]`);
      await call("PATCH", `/api/cases/${caseId}`, { priority: "critical" });

      const got = await call("GET", `/api/cases/${caseId}`);
      const comments: any[] = got.json?.comments ?? [];
      const activities: any[] = got.json?.activities ?? [];
      ok(got.status === 200 && Array.isArray(got.json?.comments), `GET /api/cases/:id answers comments  [${got.status}]`);
      ok(comments.map((c) => c.content).join(" | ") === `comment one ${S} | posted as a note ${S} | no type given ${S} | legacy API note ${S}`,
        `the thread: every comment and the legacy note, oldest first  [${comments.map((c) => c.content).join(" | ")}]`);
      ok(!comments.some((c) => /^(Case created: |Evidence removed: |Ticket |Jira )/.test(String(c.content))),
        "…and none of the server's own notes (created / evidence removed / ticket sync)");
      ok(activities.some((a) => String(a.content).startsWith("Case created: ")) && activities.some((a) => String(a.content).startsWith("Evidence removed: ")),
        "the real routes did write those two notes — the exclusion was tested against them");

      const thread = lib.caseCommentThread(comments, label);
      ok(thread.every((c) => c.author === "Ada Lovelace" && !!c.createdAt), "each comment carries its author and time");
      const history = lib.caseHistory(activities, comments);
      const inThread = new Set(comments.map((c) => c.id));
      ok(!history.some((a) => inThread.has(a.id)), "the timeline shows none of the thread");
      ok(history.length + activities.filter((a) => inThread.has(a.id)).length === activities.length,
        `…and loses nothing else  [${history.length} history + ${activities.length - history.length} thread = ${activities.length}]`);
      ok(history.map((a) => a.id).join() === activities.filter((a) => !inThread.has(a.id)).map((a) => a.id).join(),
        "…in the order it arrived (newest first)");
      ok(lib.caseActivityLabel("note") === "update" && lib.caseActivityLabel("field_change") === "field change",
        "a server note left in the timeline reads as an update, not as a second place to write");

      // A comment must not fall out of the thread behind the 200-row window.
      await pool.query(
        `INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, created_at)
         SELECT gen_random_uuid(), $1, $2, 'escalation', 'sweep ' || g, now() + (g || ' seconds')::interval FROM generate_series(10, 219) g`,
        [caseId, tenantA]);
      const later = await call("GET", `/api/cases/${caseId}`);
      const laterActs: any[] = later.json?.activities ?? [];
      ok(laterActs.length === 200 && !laterActs.some((a) => a.content === `comment one ${S}`),
        "210 later rows push the first comment out of the 200-row activities window…");
      ok((later.json?.comments ?? []).some((c: any) => c.content === `comment one ${S}`), "…and it is still in the thread");
    }

    console.log("\n=== 3. alert: a comment is in the thread, acknowledge's row is history ===");
    {
      await pool.query(
        `INSERT INTO alerts (id, tenant_id, title, description, severity, category, status)
         VALUES ($1,$2,'Impossible travel','d','high','intrusion','new')`, [alertId, tenantA]);
      const posted = await call("POST", `/api/siem/alerts/${alertId}/notes`, { content: `phoned the user ${S}` });
      ok(posted.status === 201 && posted.json?.noteType === "comment", `the dialog's composer route stores a comment  [${posted.status} ${posted.json?.noteType}]`);
      const ack = await call("POST", `/api/siem/alerts/${alertId}/acknowledge`, {});
      ok(ack.status === 200, `acknowledge through the real route  [${ack.status}]`);
      const rows = (await call("GET", `/api/siem/alerts/${alertId}/notes`)).json as any[];
      const thread = lib.alertCommentThread(rows, label);
      const history = lib.alertHistory(rows);
      ok(thread.length === 1 && thread[0].content === `phoned the user ${S}` && thread[0].author === "Ada Lovelace",
        `the thread is the comment, named  [${thread.map((c) => c.content).join(" | ")}]`);
      ok(history.length >= 1 && history.every((n) => n.noteType !== "comment") && history.some((n) => n.noteType === "status_change"),
        `the history is the rest  [${history.map((n) => n.noteType).join(",")}]`);
      ok(thread.length + history.length === rows.length, "…nothing lost, nothing twice");
    }

    console.log("\n=== 4. the thread every page renders ===");
    {
      const html = render({ comments: offenseThread ?? [] });
      ok(/<h3[^>]*>.*Comments.*<\/h3>/.test(html) && /aria-label="Comments"/.test(html), "it is labelled Comments");
      const i1 = html.indexOf(`first look ${S}`), i2 = html.indexOf(`blocked the source ${S}`), i3 = html.indexOf(`narrative ${S}`);
      ok(i1 > 0 && i1 < i2 && i2 < i3, "every comment, oldest first");
      ok((html.match(/data-testid="comment-author"/g) ?? []).length === 3 && (html.match(/<time /g) ?? []).length === 3 && html.includes("Ada Lovelace"),
        "…each with its author and a <time>");
      ok(html.includes(">Containment<"), "…and its title when it has one");
      ok(/placeholder="Add a comment…"/.test(html) && /data-testid="button-post-comment"[^>]*>(?:<[^>]+>)*Comment</.test(html) && html.lastIndexOf(`narrative ${S}`) < html.indexOf("Add a comment…"),
        "the composer sits under the newest comment");
      const empty = render({ comments: [] });
      ok(/No comments yet\./.test(empty) && !/\bnotes?\b/i.test(empty), `an empty thread says so, in one vocabulary  [${empty.match(/\bnotes?\b/i)?.[0] ?? "no 'note'"}]`);
      const many = Array.from({ length: COMMENTS_SHOWN + 5 }, (_, i) => ({
        id: `c${i + 1}`, author: "Ada Lovelace", createdAt: new Date(Date.UTC(2026, 9, 1, 0, i)).toISOString(), content: `entry-${i + 1}-end`,
      }));
      const long = render({ comments: many });
      ok(long.includes(`entry-${COMMENTS_SHOWN + 5}-end`) && long.includes("entry-6-end") && !long.includes("entry-5-end"),
        `a long thread shows the newest ${COMMENTS_SHOWN} — the one just posted included`);
      ok(/Show 5 earlier comments/.test(long), "…and the rest are one click away, not dropped");
    }

    console.log("\n=== 5. every analyst page renders that thread from its store ===");
    {
      const off = read("client/src/pages/offense-detail.tsx");
      ok(/comments=\{offenseCommentThread\(notes\)\}/.test(off) && /<OffenseComments offenseId=\{id!\} notes=\{notes\} \/>/.test(off),
        "offense: the notes are its Comments thread");
      ok(!/Add Note|Case Activity Feed|investigation note/.test(off), "…with no separate note box or feed");
      const cs = read("client/src/pages/case-detail.tsx");
      ok(/comments=\{caseCommentThread\(comments, userLabel\)\}/.test(cs) && /const comments = caseData\.comments \?\? \[\];/.test(cs),
        "case: its Comments thread is GET /api/cases/:id's comments");
      ok(/\{history\.slice\(0, activitiesShown\)\.map/.test(cs) && /\{caseActivityLabel\(a\.activityType\)\}/.test(cs), "…and the timeline is the rest");
      ok(!/Add Comment|Post Comment|investigation note/.test(cs), "…with no separate comment box");
      const al = read("client/src/pages/siem-alerts.tsx");
      ok(/comments=\{alertCommentThread\(alertNotes, userLabel\)\}/.test(al) && /apiJson\(`\/api\/siem\/alerts\/\$\{alertId\}\/notes`, 'POST', \{ content \}\)/.test(al),
        "alert: its Comments thread reads and writes the notes route");
      ok(!/No notes yet/.test(al), "…and the dialog no longer says \"No notes yet.\"");
      ok(!/case management notes/.test(read("client/src/pages/ai-analyst.tsx")), "the AI Analyst counts offense comments, not notes");
    }

    console.log("\n=== 6. the docs say what the endpoints are ===");
    {
      const api = raw("docs/API.md");
      ok(/"note" is stored as "comment"/.test(api) && /answers them as `comments`/.test(api), "docs/API.md: a case note is stored as a comment; GET answers comments");
      ok(/An offense's comments are stored as \*offense notes\*/.test(api) && /add a comment \{ "content" \}/.test(api), "…offense and alert notes are the comments");
      const readme = raw("README.md");
      ok(/\*\*Notes and comments are one thread\*\*/.test(readme) && /\*\*A case's comments are one thread\*\*/.test(readme) && /its \*\*Comments\*\* thread/.test(readme),
        "README says it on the Offenses, Cases and SIEM Alerts rows");
    }
  } finally {
    server.close();
    await purgeTenant(pool, tenantA).catch(() => {});
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 7. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total} ${JSON.stringify(res.byTable)}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  notes-and-comments-are-one-thread: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
  process.exit(process.exitCode ?? 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
