/**
 * Cluster update: "self" is the row THIS process registered — not every manager.
 *
 * triggerClusterUpdate used to treat every `manager`-type cluster_nodes row as
 * this machine and run the LOCAL self-update once per row. With a second
 * manager registered that meant: the second manager was never contacted yet
 * reported "updated successfully", and the local update ran twice — the second
 * run starting after the first had already scheduled process.exit. The result
 * hid exactly the mixed-version cluster the EX-005 accounting exists to show.
 *
 * The fix: only the row whose id this process registered under is self (a
 * manager registers none — see registeredClusterNodeId); a remote manager has
 * no update path (POST /api/system/update refuses the cluster key on anything
 * but an ingest node, by design) and is recorded as NOT CONTACTED, never as a
 * success; the local update runs exactly once, last.
 *
 * Also pins the collapse of POST /api/system/update's `selfOnly` branches,
 * which were byte-for-byte identical: the flag was read and ignored.
 *
 * Run:
 *   npx tsx tests/cluster-update-self-node.test.ts
 */
process.env.SESSION_SECRET ||= "cluster-update-gate-0123456789abcdef";
process.env.DATABASE_URL ||= "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY ||= "00".repeat(32);
process.env.EXSIEM_OFFLINE = "true";
// Every address below is TEST-NET-3 (public-looking, so the SSRF guard admits
// it) and is pinned in the allowlist so the delivery guard admits it too.
process.env.CLUSTER_NODE_ALLOWLIST = "203.0.113.10,203.0.113.11,203.0.113.12";

import { readFileSync, mkdtempSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { triggerClusterUpdate, registeredClusterNodeId } = await import("../server/updateService");

type Row = { id: string; node_name: string; node_type: string; ip_address: string; port: number };
const row = (id: string, node_type: string, ip: string): Row => ({ id, node_name: id.replace(/^n-/, ""), node_type, ip_address: ip, port: 5000 });

/** Drive one pass with every seam in memory: no database, no network, no spawn. */
async function drive(rows: Row[], selfNodeId: string | null, selfOk = true) {
  const pushed: string[] = [];
  const lines: string[] = [];
  let selfCalls = 0;
  const result = await triggerClusterUpdate({
    onProgress: (l) => lines.push(l),
    selfNodeId,
    listNodes: async () => rows,
    pushUpdate: async (node) => { pushed.push(node.id); return { ok: true, status: 200, json: async () => ({ success: true }) } as any; },
    selfUpdate: async () => { selfCalls++; return selfOk ? { success: true } : { success: false, error: "update helper exited with code 1" }; },
  });
  return { result, pushed, lines, selfCalls, node: (id: string) => result.nodes.find((n) => n.nodeId === id) };
}

// ───────────────────────── 1. two managers, one of them this machine? neither.
console.log("\n1. a manager that is not this machine is not 'self'");
{
  // This process is a manager: it registered no row (managers never do), so
  // BOTH manager rows are other machines.
  const rows = [row("n-col-1", "ingest", "203.0.113.10"), row("n-mgr-a", "manager", "203.0.113.11"), row("n-mgr-b", "manager", "203.0.113.12")];
  const d = await drive(rows, null);
  ok(d.selfCalls === 1, "THE POINT: the local self-update runs exactly once — not once per manager row");
  ok(d.pushed.join() === "n-col-1", "the ingest node is pushed to over the cluster transport, and only it");
  for (const id of ["n-mgr-a", "n-mgr-b"]) {
    const n = d.node(id);
    ok(!!n && n.success === false && n.skipped === true, `${id}: a remote manager is recorded as skipped, never as updated`);
    ok(!!n && /not contacted/.test(n.error ?? "") && /superadmin session/.test(n.error ?? ""),
      `${id}: …with the reason: there is no key-authenticated update path to a manager`);
  }
  ok(!d.lines.some((l) => /\(self\).*mgr-/.test(l)), "no progress line calls a remote manager 'self'");
  const self = d.node("self");
  ok(!!self && self.success === true && self.nodeType === "manager", "this manager's own update is recorded once, as the synthetic self entry");
  ok(d.result.success === false, "and the overall result is NOT a success — two nodes were not updated (EX-005: a mixed-version cluster is visible)");
  ok(d.result.nodes.length === 4, "every row has a result entry, plus self");
}

// ───────────────────────── 2. the row this process registered IS self
console.log("\n2. the row this process registered is updated locally, not over the network");
{
  const rows = [row("n-self", "ingest", "203.0.113.10"), row("n-col-2", "ingest", "203.0.113.11")];
  const d = await drive(rows, "n-self");
  ok(d.pushed.join() === "n-col-2", "self is not pushed to over the network — it is this process");
  ok(d.selfCalls === 1, "the local update runs once");
  const self = d.node("n-self");
  ok(!!self && self.success === true && self.nodeName === "self" && self.nodeType === "ingest",
    "and is recorded under the registered row's own id, name and type");
  ok(!d.node("self"), "no synthetic 'self' entry when the real row is known");
  ok(d.result.success === true, "all targets updated → success");
  ok(d.lines.some((l) => /Updating this node \(self\): self/.test(l)), "the progress log names the row being updated locally");
}

// ───────────────────────── 3. EX-005 accounting is intact
console.log("\n3. a failed self-update and a failed node list are still failures");
{
  const d = await drive([row("n-col-1", "ingest", "203.0.113.10")], null, false);
  ok(d.result.success === false && d.node("self")?.error === "update helper exited with code 1",
    "a failed local update is a recorded, failed entry — not discarded");
  const r = await triggerClusterUpdate({ listNodes: async () => { throw new Error("db down"); }, selfUpdate: async () => { throw new Error("must not run"); } });
  ok(r.success === false && r.nodes.length === 0, "an unreadable node list is a failed run against zero nodes, and the self-update is not attempted");
  // A remote manager is skipped BEFORE any address guard — it is never
  // contacted, so the key is never delivered to it.
  const pushedManager = await drive([row("n-mgr-x", "manager", "203.0.113.12")], null);
  ok(pushedManager.pushed.length === 0 && pushedManager.node("n-mgr-x")?.skipped === true, "a remote manager is never contacted at all");
}

// ───────────────────────── 4. registeredClusterNodeId reads what the forwarder persisted
console.log("\n4. registeredClusterNodeId: the id this process registered, or null");
{
  ok(registeredClusterNodeId({ EXSIEM_MODE: "manager" } as any) === null, "a manager registered no row → null");
  ok(registeredClusterNodeId({} as any) === null, "standalone registered no row → null");
  const dir = mkdtempSync(join(tmpdir(), "exsiem-node-state-"));
  writeFileSync(join(dir, "myhost.json"), JSON.stringify({ nodeId: "n-abc", nodeSecret: "s3cret", nodeName: "myhost-w1" }));
  const env = { EXSIEM_MODE: "ingest", EXSIEM_NODE_STATE_DIR: dir, EXSIEM_NODE_NAME: "myhost" } as any;
  ok(registeredClusterNodeId(env) === "n-abc", "an ingest node reads the id from its persisted node-state file");
  ok(registeredClusterNodeId({ ...env, EXSIEM_NODE_NAME: "myhost-w3" }) === "n-abc", "the per-worker suffix is stripped, as the forwarder strips it (one identity per host)");
  ok(registeredClusterNodeId({ ...env, EXSIEM_NODE_NAME: "other" }) === null, "no state file → null (never registered)");
  ok(registeredClusterNodeId({ ...env, EXSIEM_NODE_STATE_DIR: join(dir, "missing") }) === null, "an unreadable state dir → null, not a throw");
}

// ───────────────────────── 5. POST /api/system/update reads no flag it ignores
console.log("\n5. the update route's identical selfOnly branches are gone");
{
  // Full-line comments only: the route file quotes URLs, so a naive `//` strip
  // would eat them.
  const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^[ \t]*\/\/.*$/gm, "");
  const us = strip(readFileSync(join(ROOT, "server", "updateService.ts"), "utf8"));
  const handler = us.slice(us.indexOf('app.post("/api/system/update"'), us.indexOf('app.get("/api/system/update/stream"'));
  ok(handler.length > 0, "the handler is where expected");
  ok(!/selfOnly/.test(handler), "the handler does not destructure a selfOnly flag it then ignores");
  ok((handler.match(/triggerSelfUpdate\(/g) ?? []).length === 1, "one self-update call, not two identical arms");
  ok(!/selfOnly/.test(us), "and the cluster pass no longer sends a flag nothing reads");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} cluster update self-node: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
