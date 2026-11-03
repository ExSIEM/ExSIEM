/** ExSIEM — release regression test. */
/**
 * A tenant-hierarchy change bites on EVERY cluster worker at once.
 *
 * Each worker answers "is tenant T below this user's home, and with what
 * access?" from its own in-memory snapshot of the parent links
 * (server/tenantHierarchy.ts) — rbac.ts must answer synchronously, so the
 * answer cannot be a query per request. That makes the snapshot an
 * AUTHORIZATION answer, the same class as the tenant-grant cache that kept a
 * revoked MSSP analyst reading a customer on every other worker for 30
 * seconds (README 2.1246.0, EX84-005). It is fixed the same way: the worker
 * that served the write drops its snapshot and tells the cluster primary,
 * which fans TENANT_HIERARCHY_INVALIDATE out to every other worker.
 *
 * Like tests/b84-audit-findings.test.ts this runs REAL forked workers over
 * REAL cluster IPC — a single-process test passes against the broken code. The
 * primary's forwarding rule lives in cluster.ts's setupPrimaryMetrics (which
 * only runs in a real server boot), so it is asserted at source and applied
 * here by the test primary, exactly as b84 does.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/tenant-hierarchy-cluster-invalidation.test.ts
 */
import cluster from "cluster";
import { readFileSync } from "fs";

const HOME = `thc-home-${process.env.THC_MARK ?? ""}`;
const CHILD = `thc-child-${process.env.THC_MARK ?? ""}`;

// ── Worker role ──────────────────────────────────────────────────────────────
if (!cluster.isPrimary) {
  void (async () => {
    const h: any = await import("../server/tenantHierarchy.ts");
    process.on("message", (m: any) => { void (async () => {
      if (m?.type === "ASK") {
        // The question enforceTenantIsolation asks (loads when it has no snapshot).
        const r = await h.hierarchyAccessFor(HOME, CHILD);
        process.send?.({ type: "ANSWER", role: process.env.ROLE, answer: r.status === "below" ? r.access : r.status });
      } else if (m?.type === "PEEK") {
        // The question effectiveRoleFor asks: the snapshot as it stands, no read.
        process.send?.({ type: "ANSWER", role: process.env.ROLE, answer: h.peekHierarchyAccess(HOME, CHILD) ?? "unknown" });
      } else if (m?.type === "WRITE_TRIAGE") {
        // The REAL write path the PATCH …/link route calls.
        await h.updateTenantLink(CHILD, { parentAccess: "triage" }, null);
        process.send?.({ type: "WROTE" });
      } else if (m?.type === "WRITE_CLEAR") {
        await h.clearTenantParent(CHILD);
        process.send?.({ type: "WROTE" });
      }
    })(); });
    process.send?.({ type: "READY", role: process.env.ROLE });
  })();
} else {
  let passed = 0, failed = 0;
  const fails: string[] = [];
  const ok = (c: boolean, l: string) => {
    if (c) { passed++; console.log(`  ✅ ${l}`); } else { failed++; fails.push(l); console.log(`  ❌ ${l}`); }
  };
  const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");
  // Assertions about CODE must not match the comment that explains the code.
  const decomment = (s: string) => s.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

  void (async () => {
    console.log("=== the invalidation leaves the worker that served the write ===");
    {
      const src = decomment(read("server/tenantHierarchy.ts"));
      ok(/process\.send\?\.\(\{\s*type:\s*"TENANT_HIERARCHY_INVALIDATE"/.test(src), "invalidateHierarchyCache tells the primary, not just its own snapshot");
      const listener = src.slice(src.indexOf('process.on("message"'));
      ok(/TENANT_HIERARCHY_INVALIDATE/.test(listener) && !/process\.send/.test(listener.slice(0, listener.indexOf("});") + 3)),
        "…the worker side applies a relayed invalidation and never re-relays it");
      for (const fn of ["setTenantParent", "updateTenantLink"]) {
        const body = src.slice(src.indexOf(`export async function ${fn}`), src.indexOf("\n}\n", src.indexOf(`export async function ${fn}`)));
        ok(/invalidateHierarchyCache\(\)/.test(body), `${fn} invalidates after it commits`);
      }
      const clear = src.slice(src.indexOf("export async function clearTenantParent"), src.indexOf("\n}\n", src.indexOf("export async function clearTenantParent")));
      ok(/invalidateHierarchyCache\(\)/.test(clear), "clearTenantParent invalidates after it commits");
      const clusterSrc = decomment(read("server/cluster.ts"));
      const at = clusterSrc.indexOf('msg?.type === "TENANT_HIERARCHY_INVALIDATE"');
      ok(at > 0, "the primary relays TENANT_HIERARCHY_INVALIDATE");
      ok(/w\.process\.pid !== worker\.process\.pid/.test(clusterSrc.slice(at, at + 420)), "…to every OTHER worker, excluding the origin");
      ok(/HIERARCHY_CACHE_TTL_MS = 30_000/.test(src) && /Date\.now\(\) - s\.loadedAt < HIERARCHY_CACHE_TTL_MS/.test(src),
        "the 30s TTL survives only as the backstop, and is still the freshness test");
    }

    const { requireLiveDb } = await import("./_require-live-db");
    if (!requireLiveDb("the cross-worker hierarchy invalidation")) {
      console.log(`\n${passed} passed, ${failed} failed`);
      process.exit(failed ? 1 : 0);
    }

    console.log("\n=== a hierarchy change reaches EVERY worker on its next request ===");
    const mark = Math.random().toString(36).slice(2, 10);
    process.env.THC_MARK = mark;
    const home = `thc-home-${mark}`, child = `thc-child-${mark}`;
    const { db } = await import("../server/db.ts");
    const { sql } = await import("drizzle-orm");
    await db.execute(sql.raw(read("migrations/0041_tenant_hierarchy.sql")));
    const cleanup = async () => {
      await db.execute(sql`DELETE FROM tenant_parent_links WHERE tenant_id IN (${child}, ${home})`);
      await db.execute(sql`DELETE FROM tenants WHERE id IN (${child}, ${home})`);
    };
    await cleanup();
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${home}, 'THC home', 'thc@example.test'), (${child}, 'THC child', 'thc@example.test')`);
    await db.execute(sql`INSERT INTO tenant_parent_links (tenant_id, parent_tenant_id) VALUES (${child}, ${home})`);

    const answers: Record<string, string> = {};
    let ready = 0, wrote = false;
    cluster.on("message", (worker, msg: any) => {
      // The primary's forwarding rule, applied here exactly as cluster.ts does it.
      if (msg?.type === "TENANT_HIERARCHY_INVALIDATE") {
        for (const id in cluster.workers) {
          const w = cluster.workers[id];
          if (w && w.process.pid !== worker.process.pid) { try { w.send(msg); } catch { /* dying */ } }
        }
        return;
      }
      if (msg?.type === "READY") ready++;
      if (msg?.type === "WROTE") wrote = true;
      if (msg?.type === "ANSWER") answers[msg.role] = msg.answer;
    });
    const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
    const until = async (p: () => boolean, ms = 20000) => { const t0 = Date.now(); while (!p() && Date.now() - t0 < ms) await wait(25); return p(); };
    const byRole: Record<string, any> = {};
    // This gate isolates the INTRA-node IPC relay, so the cross-node LISTEN
    // path (OPS-13, which would also see the out-of-band write below) is off
    // in these workers; tests/ops-hierarchy-cross-node-invalidation.test.ts
    // covers that path.
    const fork = (role: string) => { byRole[role] = cluster.fork({ ROLE: role, THC_MARK: mark, NODE_OPTIONS: process.env.NODE_OPTIONS ?? "", TENANT_HIERARCHY_CROSS_NODE: "off" }); };
    const ask = async (type: "ASK" | "PEEK") => {
      for (const k of Object.keys(answers)) delete answers[k];
      for (const id in cluster.workers) { try { cluster.workers[id]?.send({ type }); } catch { /* dying */ } }
      await until(() => Object.keys(answers).length === 2);
      return { ...answers };
    };
    const write = async (type: string) => {
      wrote = false;
      byRole.origin.send({ type });
      await until(() => wrote);
      await wait(300); // let the fan-out land
    };

    try {
      fork("origin");
      fork("sibling");
      await until(() => ready === 2);

      const warm = await ask("ASK");
      ok(warm.origin === "manage" && warm.sibling === "manage", `both workers: CHILD is below HOME with manage (origin=${warm.origin}, sibling=${warm.sibling})`);

      // Prove the snapshot is genuinely in the way: change the row behind its back.
      await db.execute(sql`UPDATE tenant_parent_links SET parent_access = 'triage' WHERE tenant_id = ${child}`);
      const stale = await ask("ASK");
      ok(stale.origin === "manage" && stale.sibling === "manage",
        `the snapshot really is in the way — both still answer manage for a row that says triage (origin=${stale.origin}, sibling=${stale.sibling})`);
      await db.execute(sql`UPDATE tenant_parent_links SET parent_access = 'manage' WHERE tenant_id = ${child}`);

      // The real write path, on ONE worker.
      await write("WRITE_TRIAGE");
      const peek = await ask("PEEK");
      ok(peek.sibling === "unknown",
        `the instant the fan-out lands, the sibling's synchronous answer is "unknown" (fail closed), never the stale manage (sibling=${peek.sibling})`);
      const after = await ask("ASK");
      ok(after.origin === "triage", `the worker that served the write answers triage (origin=${after.origin})`);
      ok(after.sibling === "triage", `THE OTHER WORKER ANSWERS TRIAGE TOO — no 30-second window (sibling=${after.sibling})`);
      const peek2 = await ask("PEEK");
      ok(peek2.origin === "triage" && peek2.sibling === "triage", "…and the synchronous answer agrees once reloaded");

      await write("WRITE_CLEAR");
      const gone = await ask("ASK");
      ok(gone.origin === "not_below" && gone.sibling === "not_below",
        `removing the link removes the access on both workers at once (origin=${gone.origin}, sibling=${gone.sibling})`);
    } finally {
      for (const id in cluster.workers) cluster.workers[id]?.kill();
      await cleanup().catch(() => {});
    }

    console.log(`\ntenant-hierarchy-cluster-invalidation: ${passed} passed, ${failed} failed`);
    if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
    process.exit(0);
  })().catch((e) => { console.error(e); process.exit(1); });
}
