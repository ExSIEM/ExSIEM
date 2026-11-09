/**
 * UEBA: "Watch User" / "Stop Watching" flips on the click.
 *
 * WHAT THIS REPRODUCES. The UEBA page's detail panel — header, the watch
 * button, the stat tiles — rendered `selectedUser`, which is the LIST CARD the
 * analyst clicked: a snapshot. The watch mutation PATCHed the profile and
 * invalidated the profile queries, so the list and the (separate) details
 * query re-fetched — but nothing read the details for anything except the
 * anomaly list, and the snapshot was never updated. The button therefore kept
 * "Watch User" after a successful watch, and a second click UN-watched the
 * profile the analyst had just put under enhanced monitoring. The label only
 * caught up after clicking a different card and coming back.
 *
 * WHAT IT IS NOW. The panel renders `shownUser`: the details response when it
 * is for the same profile, else the snapshot. The mutation's onSuccess applies
 * the PATCH response (the route answers with the updated row) to the snapshot
 * and to the details cache, so the flip is immediate; the invalidation still
 * re-fetches behind it. The toast names the resulting state.
 *
 * HOW IT IS CHECKED. Over HTTP against the real route: the PATCH's response
 * body IS the updated row (id, is_watched, watch_reason) — the contract the
 * client now applies — and a GET afterwards agrees; flipping back works; a
 * profile in another tenant is not found and not changed. Source pins hold the
 * derivation, the response application, and that the panel no longer renders
 * the snapshot.
 *
 * Run: DATABASE_URL=… npx tsx tests/ueba-watch-button-reflects-state.test.ts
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
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 4 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const ada = randomUUID();
const mine = randomUUID();
const foreign = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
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

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `watch-A-${S}`, `a-${S}@example.test`, tenantB, `watch-B-${S}`, `b-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [ada, `ada-${S}@example.test`, tenantA]);
    await pool.query(`INSERT INTO ueba_user_profiles (id, tenant_id, username, email, risk_level, is_watched) VALUES ($1,$2,$3,$4,'high',false), ($5,$6,$7,$8,'low',false)`,
      [mine, tenantA, `jdoe-${S}`, `jdoe-${S}@example.test`, foreign, tenantB, `other-${S}`, `other-${S}@example.test`]);

    console.log("\n=== 1. the PATCH answers with the updated row — what the button now renders from ===");
    {
      const r = await call("PATCH", `/api/ueba/user-profiles/${mine}`, { isWatched: true, watchReason: "Manual watch" });
      ok(r.status === 200, `PATCH isWatched:true returns 200  [got ${r.status}]`);
      ok(r.json?.id === mine, "…the body is the profile that was patched");
      ok(r.json?.isWatched === true, `…and carries isWatched: true  [got ${JSON.stringify(r.json?.isWatched)}]`);
      ok(r.json?.watchReason === "Manual watch", "…and the watch reason that was sent");
      ok(typeof r.json?.username === "string" && r.json.username.length > 0, "…with the username the toast names");
      const g = await call("GET", `/api/ueba/user-profiles/${mine}`);
      ok(g.status === 200 && g.json?.isWatched === true, "a GET of the profile afterwards agrees: watched");
      const row = await pool.query(`SELECT is_watched, watch_reason FROM ueba_user_profiles WHERE id = $1`, [mine]);
      ok(row.rows[0]?.is_watched === true && row.rows[0]?.watch_reason === "Manual watch", "…and so does the stored row");
    }

    console.log("\n=== 2. the second click un-watches, and the response says so ===");
    {
      const r = await call("PATCH", `/api/ueba/user-profiles/${mine}`, { isWatched: false, watchReason: "Manual watch" });
      ok(r.status === 200 && r.json?.isWatched === false, `PATCH isWatched:false returns the row with isWatched: false  [got ${r.status} ${JSON.stringify(r.json?.isWatched)}]`);
      const g = await call("GET", `/api/ueba/user-profiles/${mine}`);
      ok(g.json?.isWatched === false, "…and a GET afterwards agrees: not watched");
    }

    console.log("\n=== 3. another tenant's profile is not found and not changed ===");
    {
      const r = await call("PATCH", `/api/ueba/user-profiles/${foreign}`, { isWatched: true, watchReason: "should not land" });
      ok(r.status === 404, `tenant B's profile answers 404 to tenant A's analyst  [got ${r.status}]`);
      const row = await pool.query(`SELECT is_watched FROM ueba_user_profiles WHERE id = $1`, [foreign]);
      ok(row.rows[0]?.is_watched === false, "…and it is still not watched");
    }

    console.log("\n=== 4. source: the panel renders the freshest copy, and the click applies the response ===");
    {
      const src = read("client/src/pages/ueba.tsx");
      ok(/const shownUser: UserProfile \| null = selectedUser\s*\? \(userDetails\?\.id === selectedUser\.id \? \{ \.\.\.selectedUser, \.\.\.userDetails \} : selectedUser\)\s*: null;/.test(src),
        "shownUser is the details response when it is for the selected profile, else the clicked snapshot");
      ok(/\{shownUser \? \(\s*<div className="space-y-4">/.test(src) && !/\{selectedUser \? \(/.test(src),
        "the detail panel is rendered from shownUser, not from the snapshot");
      ok(/variant=\{shownUser\.isWatched \? "destructive" : "outline"\}/.test(src) && /\{shownUser\.isWatched \? "Stop Watching" : "Watch User"\}/.test(src),
        "the watch button's variant and label read shownUser.isWatched");
      ok(!/selectedUser\.isWatched/.test(src), "…and nothing reads isWatched off the snapshot any more");
      ok(/onClick=\{\(\) => watchUserMutation\.mutate\(\{\s*id: shownUser\.id,\s*isWatched: !shownUser\.isWatched,/.test(src),
        "the click toggles the state the button shows — so the second click cannot un-watch what the first just watched");
      ok(/<CardTitle>\{shownUser\.username\}<\/CardTitle>/.test(src), "the header names the profile from the same copy");
      ok(/apiJson<UserProfile>\(`\/api\/ueba\/user-profiles\/\$\{id\}`, "PATCH", \{ isWatched, watchReason: reason \}\)/.test(src),
        "the mutation keeps the PATCH response as a UserProfile");
      ok(/setSelectedUser\(\(prev\) => \(prev && prev\.id === updated\.id \? \{ \.\.\.prev, \.\.\.updated \} : prev\)\);/.test(src),
        "onSuccess applies the response to the snapshot (only if it is still the selected profile)");
      ok(/queryClient\.setQueryData\(\["\/api\/ueba\/user-profiles", updated\.id\], \(old: UserProfile \| undefined\) => \(old \? \{ \.\.\.old, \.\.\.updated \} : old\)\);/.test(src),
        "…and to the details cache under the details query's key");
      ok(/queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/ueba\/user-profiles"\] \}\);\s*toast\(\{ title: updated\?\.isWatched \? `Now watching \$\{updated\.username\}` : `Stopped watching/.test(src),
        "the list still re-fetches, and the toast names the resulting state instead of 'status updated'");
      ok(!/"User watch status updated"/.test(src), "the vague toast is gone");
    }
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    await purgeTenant(pool, tenantB);
    const resA = await tenantResidue(pool, tenantA);
    const resB = await tenantResidue(pool, tenantB);
    console.log("\n=== 5. nothing leaked ===");
    ok(resA.total === 0 && resB.total === 0, `the scratch tenants are gone  [residue ${resA.total}, ${resB.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  ueba-watch-button-reflects-state: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error(e);
  try { await purgeTenant(pool, tenantA); await purgeTenant(pool, tenantB); } catch { /* best effort */ }
  process.exit(1);
});
