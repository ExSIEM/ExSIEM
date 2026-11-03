/** ExSIEM — release regression test. */
/**
 * OPS-13 — a tenant-hierarchy change reaches every NODE, not only the workers
 * of the node that served it.
 *
 * Each worker answers "is tenant T below this user's home, and with what
 * access?" from an in-memory snapshot. The invalidation travelled by cluster
 * IPC, which stops at the node boundary: another node kept serving a revoked
 * `manage` link for up to the 30 s TTL — stale AUTHORIZATION, not UI lag.
 *
 * Two independent child processes stand in for two nodes (no IPC relay between
 * them). Node A downgrades the link through the real write path, then a row is
 * changed out of band; node B must stop answering `manage` both times without
 * any relay. A node that cannot listen must not answer from its snapshot.
 *
 * Needs DATABASE_URL on a scratch database with the schema and
 * migrations/0041 + 0045 applied.
 *
 * Run: DATABASE_URL=... npx tsx tests/ops-hierarchy-cross-node-invalidation.test.ts
 */
import { fork, type ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROLE = process.env.OPS_NODE_ROLE;
const HOME = process.env.OPS_HOME ?? "";
const CHILD = process.env.OPS_CHILD ?? "";

if (ROLE) {
  // ── a "node" ──
  const h: any = await import("../server/tenantHierarchy.ts");
  process.on("message", (m: any) => { void (async () => {
    if (m?.type === "WARM") {
      await h.ensureHierarchyListener?.();
      const r = await h.hierarchyAccessFor(HOME, CHILD);
      process.send?.({ type: "ANSWER", answer: r.status === "below" ? r.access : r.status, healthy: h.hierarchyListenerHealthy?.() ?? false });
    } else if (m?.type === "PEEK") {
      process.send?.({ type: "ANSWER", answer: h.peekHierarchyAccess(HOME, CHILD) ?? "unknown" });
    } else if (m?.type === "DEAF") {
      h._setHierarchyListenerHealthyForTests?.(false);
      process.send?.({ type: "ANSWER", answer: h.peekHierarchyAccess(HOME, CHILD) ?? "unknown" });
    } else if (m?.type === "WRITE_TRIAGE") {
      await h.updateTenantLink(CHILD, { parentAccess: "triage" }, null);
      process.send?.({ type: "ANSWER", answer: "wrote" });
    } else if (m?.type === "EXIT") {
      await h.stopHierarchyListener?.();
      process.exit(0);
    }
  })(); });
  process.send?.({ type: "READY" });
} else {
  const { requireLiveDb } = await import("./_require-live-db");
  let passed = 0, failed = 0;
  const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };
  if (!requireLiveDb("OPS-13 cross-node hierarchy invalidation")) process.exit(1);
  process.env.SESSION_SECRET ||= "ops-gate-session-9f3a1c7e5b2d4086";
  process.env.FIELD_ENCRYPTION_KEY ||= "ops-gate-field-key-7d2e9b4c1a6f3058e0";
  const pg = (await import("pg")).default;
  const admin = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const mark = Math.random().toString(36).slice(2, 10);
  const home = `ops-h-${mark}`, child = `ops-c-${mark}`;
  const nodes: Record<string, ChildProcess> = {};
  const pending: Record<string, (v: any) => void> = {};
  const ask = (role: string, type: string) => new Promise<any>((resolve) => {
    const t = setTimeout(() => resolve({ answer: "timeout" }), 5000);
    pending[role] = (v) => { clearTimeout(t); resolve(v); };
    nodes[role].send({ type });
  });
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
  try {
    await admin.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, 'ops home', 'o@example.invalid'), ($2, 'ops child', 'o@example.invalid')`, [home, child]);
    await admin.query(`INSERT INTO tenant_parent_links (tenant_id, parent_tenant_id, parent_access) VALUES ($1, $2, 'manage')`, [child, home]);
    const trig = await admin.query(`SELECT 1 FROM pg_trigger WHERE tgname = 'tenant_parent_links_notify'`);
    ok(trig.rowCount === 1, "migrations/0045's notify trigger is installed");
    for (const role of ["a", "b"]) {
      const env = { ...process.env, OPS_NODE_ROLE: role, OPS_HOME: home, OPS_CHILD: child };
      let ready!: () => void;
      const isReady = new Promise<void>((r) => { ready = r; });
      nodes[role] = fork(fileURLToPath(import.meta.url), [], { env, execArgv: ["--import", "tsx"] });
      nodes[role].on("message", (m: any) => { if (m?.type === "READY") ready(); else if (m?.type === "ANSWER") pending[role]?.(m); });
      await isReady;
    }
    const wa = await ask("a", "WARM"), wb = await ask("b", "WARM");
    ok(wa.answer === "manage" && wb.answer === "manage" && wa.healthy && wb.healthy, `both nodes: CHILD is below HOME with manage, both listening (a=${wa.answer}/${wa.healthy}, b=${wb.answer}/${wb.healthy})`);
    ok((await ask("b", "PEEK")).answer === "manage", "node B serves the decision from its warm snapshot");

    console.log("\n── node A downgrades the link; node B (no IPC to A) follows ──");
    await ask("a", "WRITE_TRIAGE");
    let b = "manage";
    for (let i = 0; i < 40 && b === "manage"; i++) { await sleep(25); b = (await ask("b", "PEEK")).answer; }
    ok(b !== "manage", `node B no longer answers manage within 1 s (answered ${b}) — not after the 30 s TTL`);

    console.log("\n── an out-of-band write is heard too (statement trigger) ──");
    await ask("b", "WARM");
    await admin.query(`UPDATE tenant_parent_links SET parent_access = 'manage' WHERE tenant_id = $1`, [child]);
    await ask("b", "WARM");
    await admin.query(`UPDATE tenant_parent_links SET parent_access = 'triage' WHERE tenant_id = $1`, [child]);
    b = "manage";
    for (let i = 0; i < 40 && b === "manage"; i++) { await sleep(25); b = (await ask("b", "PEEK")).answer; }
    ok(b !== "manage", `node B drops its snapshot on a hand-run UPDATE as well (answered ${b})`);

    console.log("\n── a node that cannot hear other nodes does not answer from memory ──");
    await ask("b", "WARM");
    ok((await ask("b", "DEAF")).answer === "unknown", "with its listener down, peek answers unknown (callers fail closed) instead of a possibly revoked grant");
  } finally {
    for (const n of Object.values(nodes)) { try { n.send({ type: "EXIT" }); } catch { /* gone */ } }
    await sleep(300);
    for (const n of Object.values(nodes)) { try { n.kill(); } catch { /* gone */ } }
    await admin.query(`DELETE FROM tenant_parent_links WHERE tenant_id = $1`, [child]).catch(() => {});
    await admin.query(`DELETE FROM tenants WHERE id IN ($1, $2)`, [child, home]).catch(() => {});
    await admin.end();
  }
  console.log(`\nOPS hierarchy cross-node invalidation: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
