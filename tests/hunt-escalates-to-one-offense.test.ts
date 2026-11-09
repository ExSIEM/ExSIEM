/**
 * A threat hunt escalates to ONE offense; asking again answers with it.
 *
 * WHAT THIS REPRODUCES. POST /api/threat-hunts/:id/escalate INSERTed a fresh
 * offense on every call and re-pointed the hunt's related_offense_id at the
 * newest. The page kept "Escalate to Offense" live after the first click
 * (nothing read relatedOffenseId), so the natural second click forked a
 * duplicate offense and orphaned the first — an offense with no hunt behind
 * it, in the queue, for someone to triage. The linked offense was shown as
 * plain text, not a link; concluding a hunt never refreshed the TP/month and
 * duration tiles (their key is "/api/threat-hunts/stats", which
 * ["/api/threat-hunts"] does not match); and deleteMutation was declared but
 * reachable from nothing, so a hunt could not be deleted from the UI.
 *
 * WHAT IT IS NOW. The route finds-or-creates under a per-(tenant, hunt)
 * advisory lock: a hunt whose linked offense still exists answers
 * 200 { offenseId, existing: true } and inserts nothing. The page hides
 * Escalate once an offense is linked, links to it (twice: the id and an
 * "Open Offense" button), refreshes the stats key on conclude and escalate,
 * and the hunt list carries a Delete control on the existing DELETE route.
 *
 * HOW IT IS CHECKED. Over HTTP against the real routes on a real database:
 * escalate twice → one offense, second answers existing:true with the same
 * id, hunt points at it; six concurrent escalates on a fresh hunt → one
 * offense; delete the linked offense → escalate creates a new one (a
 * dangling link is not "existing"); DELETE the hunt → 204 and gone. Source
 * pins hold the lock + find-or-create, the client's guard, links, stats
 * refreshes and the wired Delete.
 *
 * Run: DATABASE_URL=… npx tsx tests/hunt-escalates-to-one-offense.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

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

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 8 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const ada = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { registerThreatHuntingRoutes } = await import("../server/threatHuntingRoutes");
  await registerRoutes(app as any);
  registerThreatHuntingRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;

  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, {
      method, headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = text; }
    return { status: res.status, json };
  };
  const huntOffenses = async () => Number((await pool.query(`SELECT count(*)::int AS n FROM offenses WHERE tenant_id = $1 AND source = 'threat_hunt'`, [tenantA])).rows[0].n);
  const linkOf = async (huntId: string) => (await pool.query(`SELECT related_offense_id FROM threat_hunts WHERE id = $1`, [huntId])).rows[0]?.related_offense_id ?? null;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `hunt1-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);

    const mk = async (title: string) => {
      const r = await call("POST", `/api/threat-hunts`, { title, hypothesis: "Beaconing to a fresh domain", huntType: "hypothesis", priority: "high" });
      ok(r.status === 201 && r.json?.id, `hunt "${title}" created  [got ${r.status}]`);
      return r.json.id as string;
    };

    console.log("\n=== 1. escalate twice: one offense, the second answers with it ===");
    const h1 = await mk(`hunt-one-${S}`);
    {
      const a = await call("POST", `/api/threat-hunts/${h1}/escalate`, {});
      ok(a.status === 200 && a.json?.offenseId && !a.json.existing, `first escalate creates an offense  [got ${a.status} existing=${JSON.stringify(a.json?.existing)}]`);
      const b = await call("POST", `/api/threat-hunts/${h1}/escalate`, {});
      ok(b.status === 200 && b.json?.existing === true, `second escalate answers existing:true  [got ${b.status} ${JSON.stringify(b.json?.existing)}]`);
      ok(b.json?.offenseId === a.json?.offenseId, "…with the SAME offense id");
      ok((await huntOffenses()) === 1, "…and exactly one hunt-sourced offense exists in the tenant");
      ok((await linkOf(h1)) === a.json?.offenseId, "…and the hunt still points at the first offense (not re-pointed)");
    }

    console.log("\n=== 2. six analysts escalate the same fresh hunt at once ===");
    const h2 = await mk(`hunt-race-${S}`);
    {
      const rs = await Promise.all(Array.from({ length: 6 }, () => call("POST", `/api/threat-hunts/${h2}/escalate`, {})));
      const created = rs.filter((r) => r.status === 200 && !r.json?.existing).length;
      const existing = rs.filter((r) => r.status === 200 && r.json?.existing === true).length;
      ok(created === 1 && existing === 5, `one created, five existing  [got ${created}/${existing}]`);
      ok(new Set(rs.map((r) => r.json?.offenseId)).size === 1, "…all six name the same offense");
      ok((await huntOffenses()) === 2, "…and the tenant has two hunt offenses in total (one per hunt)");
    }

    console.log("\n=== 3. a dangling link is not 'existing': escalate after the offense is gone creates anew ===");
    {
      const gone = await linkOf(h2);
      await pool.query(`UPDATE threat_hunts SET related_offense_id = NULL WHERE id = $1`, [h2]);
      await pool.query(`DELETE FROM offenses WHERE id = $1`, [gone]);
      await pool.query(`UPDATE threat_hunts SET related_offense_id = $2 WHERE id = $1`, [h2, gone]).catch(() => {});
      // If the FK forbids a dangling id the column is NULL now; either way the linked offense does not exist.
      const r = await call("POST", `/api/threat-hunts/${h2}/escalate`, {});
      ok(r.status === 200 && r.json?.offenseId && r.json.offenseId !== gone && !r.json.existing, `escalate creates a new offense when the linked one no longer exists  [got ${r.status} existing=${JSON.stringify(r.json?.existing)}]`);
      ok((await linkOf(h2)) === r.json?.offenseId, "…and the hunt now points at the new one");
    }

    console.log("\n=== 4. DELETE /api/threat-hunts/:id — the route the page's Delete now reaches ===");
    {
      const r = await call("DELETE", `/api/threat-hunts/${h2}`);
      ok(r.status === 204, `DELETE answers 204  [got ${r.status}]`);
      const n = Number((await pool.query(`SELECT count(*)::int AS n FROM threat_hunts WHERE id = $1`, [h2])).rows[0].n);
      ok(n === 0, "…and the hunt is gone");
    }

    console.log("\n=== 5. source: find-or-create under the lock; the page guards, links, refreshes and deletes ===");
    {
      const srv = read("server/threatHuntingRoutes.ts");
      ok(/const result = await db\.transaction\(async \(tx: typeof db\) => \{\s*await tx\.execute\(sql`SELECT pg_advisory_xact_lock\(hashtext\(\$\{tenantId \+ ":hunt-escalate:" \+ id\}\)\)`\);/.test(srv),
        "escalate takes a per-(tenant, hunt) advisory lock");
      ok(/if \(linked\) \{\s*const exists: any = await tx\.execute\(sql`SELECT id FROM offenses WHERE id = \$\{linked\} AND tenant_id = \$\{tenantId\} LIMIT 1`\);\s*if \(\(exists\.rows \?\? exists\)\.length > 0\) return \{ offenseId: linked, existing: true \};/.test(srv),
        "…answers with the linked offense when it still exists in the tenant");
      ok(/if \(result\.existing\) return res\.json\(\{ offenseId: result\.offenseId, existing: true, message: "This hunt already has an offense" \}\);/.test(srv),
        "…and the response says existing:true");
      const page = read("client/src/pages/threat-hunting.tsx");
      ok(/\{verdict === "true" && !hunt\.relatedOffenseId && \(/.test(page), "Escalate is offered only while no offense is linked");
      ok(/<Link href=\{`\/offenses\/\$\{hunt\.relatedOffenseId\}`\} className="font-mono underline/.test(page) && /<Link href=\{`\/offenses\/\$\{hunt\.relatedOffenseId\}`\}><ExternalLink className="h-3 w-3" \/> Open Offense<\/Link>/.test(page),
        "the linked offense is a link, and there is an Open Offense button");
      ok(!/Linked Offense: <code>/.test(page), "…the plain-text id is gone");
      ok((page.match(/queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/threat-hunts\/stats"\] \}\);/g) ?? []).length >= 2,
        "conclude and escalate both refresh the stats tiles' own key");
      ok(/toast\(data\.existing\s*\? \{ title: "This hunt already has an offense"/.test(page), "the escalate toast says when the offense already existed");
      ok(/aria-label=\{`Delete hunt \$\{hunt\.title\}`\}\s*onClick=\{\(e\) => \{ e\.stopPropagation\(\); if \(confirm\(`Delete hunt "\$\{hunt\.title\}"\? This cannot be undone\.`\)\) deleteMutation\.mutate\(hunt\.id\); \}\}\s*disabled=\{deleteMutation\.isPending && deleteMutation\.variables === hunt\.id\}/.test(page),
        "the hunt list has a labelled Delete that confirms, reaches deleteMutation, and is scoped to its own row");
    }
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 6. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  hunt-escalates-to-one-offense: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error(e);
  try { await purgeTenant(pool, tenantA); } catch { /* best effort */ }
  process.exit(1);
});
