/**
 * The install route takes a model name from a browser and hands it to a daemon
 * that downloads and executes weights. That is the whole threat model.
 *
 * Three properties are tested, against a stub Ollama so the pull path runs for
 * real rather than being asserted about:
 *
 *  1. The tag is an ALLOWLIST check — exact membership of MODEL_CATALOG — and it
 *     runs BEFORE anything is contacted. Traversal, a foreign registry host, a
 *     shell metacharacter and a case variant must all be refused with
 *     `not_in_catalog`, not with "Ollama unreachable", because the order of those
 *     two checks is the difference between a validated request and a request that
 *     merely happened not to connect today.
 *
 *  2. A job id is not a cross-tenant read. A foreign tenant must get the same
 *     nothing a nonexistent id gets, so an id cannot be probed for existence.
 *
 *  3. One pull at a time per tenant, and tenants do not block each other.
 *
 * Usage: DATABASE_URL=… npx tsx tests/ai-model-install-allowlist.test.ts
 *        (the DB is needed only because the installer imports the discovery module)
 */
import type { AddressInfo } from "node:net";
import { createServer, type Server } from "node:http";
import { startModelInstall, getInstallJob, listInstallJobs, _resetInstallJobs } from "../server/aiModelInstaller";
import { MODEL_CATALOG } from "../server/aiModelCatalog";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// The cross-worker slot files go somewhere private to this run.
const STATE = mkdtempSync(join(tmpdir(), "exsiem-pull-allowlist-"));

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Records every tag the daemon was actually ASKED to pull. */
const pullsSeen: string[] = [];

function stubOllama(port = 11434): Promise<Server> {
  return new Promise((resolve, reject) => {
    const srv = createServer((req, res) => {
      if (req.url === "/api/tags") {
        res.writeHead(200, { "content-type": "application/json" });
        return res.end(JSON.stringify({ models: [] }));
      }
      if (req.url === "/api/pull" && req.method === "POST") {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          try { pullsSeen.push(String(JSON.parse(body).name)); } catch { pullsSeen.push("<unparseable>"); }
          res.writeHead(200, { "content-type": "application/x-ndjson" });
          res.write(JSON.stringify({ status: "downloading", total: 1000, completed: 500 }) + "\n");
          setTimeout(() => {
            res.write(JSON.stringify({ status: "verifying sha256 digest" }) + "\n");
            res.write(JSON.stringify({ status: "success" }) + "\n");
            res.end();
          }, 120);
        });
        return;
      }
      res.writeHead(404); res.end("{}");
    });
    srv.on("error", reject);
    srv.listen(port, "127.0.0.1", () => resolve(srv));
  });
}

// EPHEMERAL PORT, not 11434. This gate used to bind the real Ollama port and,
// when anything already held it, print "is a real Ollama running? Skipping."
// and `process.exit(0)` — reporting a pass for 29 assertions it never ran. That
// is the gate-that-cannot-fail this repository forbids, and it fires for every
// developer who actually runs Ollama, which is most of the people who would
// touch this code. Port 0 lets the OS pick a free one, and OLLAMA_BASE_URL
// points discovery at it (discoverOllama reads that setting per call), so there
// is no port to contend for and nothing to skip.
const server = await stubOllama(0).catch((e: any) => {
  console.log(`  ✗ FAIL: could not bind an ephemeral port on 127.0.0.1 (${e?.message}).`);
  console.log(`    Exiting non-zero rather than reporting a pass for a verification that never ran.`);
  process.exit(1);
});
const stubPort = (server.address() as AddressInfo).port;
// Read per call by ollamaEndpoints(), so setting it here reaches discoverOllama().
process.env.OLLAMA_BASE_URL = `http://127.0.0.1:${stubPort}`;

try {
  // ── 1. The allowlist, and the ORDER of the checks ─────────────────────────
  _resetInstallJobs(STATE);
  const hostile = [
    ["../../etc/passwd", "path traversal"],
    ["../../../../root/.ssh/id_rsa", "deeper traversal"],
    ["evil.example.com/backdoor:latest", "a foreign registry host"],
    ["llama3.2:3b; rm -rf /", "a shell metacharacter after a valid tag"],
    ["llama3.2:3b && curl attacker.test", "a shell conjunction"],
    ["llama3.2:3b\nFROM scratch", "an embedded newline"],
    ["LLAMA3.2:3B", "a case variant of a real tag"],
    ["llama3.2", "a real family with no tag"],
    ["", "an empty string"],
    ["$(id)", "command substitution"],
  ] as const;
  for (const [tag, what] of hostile) {
    const r = await startModelInstall(tag, "tenant-A");
    ok(!r.ok && r.error === "not_in_catalog",
      `${what} (${JSON.stringify(tag)}) is refused as not_in_catalog — got ${r.ok ? "ACCEPTED" : r.error}`);
  }
  ok(pullsSeen.length === 0,
    `no hostile tag reached the daemon at all (it saw ${pullsSeen.length}: ${pullsSeen.join(", ") || "nothing"})`);

  // Every catalog tag must pass — an allowlist that rejects its own contents is
  // just an outage.
  _resetInstallJobs(STATE);
  for (const m of MODEL_CATALOG.slice(0, 3)) {
    const r = await startModelInstall(m.tag, `t-${m.tag}`);
    ok(r.ok, `the catalog's own tag ${m.tag} is accepted (got ${r.error ?? "ok"})`);
  }

  // ── 2. A job id is not a cross-tenant read ───────────────────────────────
  _resetInstallJobs(STATE);
  // "done" now means downloaded AND registered, so this pull is given a
  // registration that succeeds (tests/ai-model-install-means-installed.test.ts
  // covers the ones that do not).
  const owned = await startModelInstall("llama3.2:1b", "tenant-A", { register: async () => {} });
  ok(owned.ok, "a pull starts for tenant-A");
  const id = owned.job!.id;
  ok(getInstallJob(id, "tenant-A") !== null, "…and tenant-A can read its own job");
  ok(getInstallJob(id, "tenant-B") === null,
    "…and tenant-B gets nothing — a job id must not be a cross-tenant read");
  ok(getInstallJob(id, null) === null, "…nor does the platform-wide null tenant");
  ok(getInstallJob("pull_doesnotexist", "tenant-A") === null,
    "…and a nonexistent id returns the SAME nothing, so an id cannot be probed for existence");
  ok(listInstallJobs("tenant-B").length === 0, "tenant-B's job list does not include tenant-A's pull");
  ok(listInstallJobs("tenant-A").length === 1, "…and tenant-A's does");

  // ── 3. One pull at a time per tenant; tenants are independent ───────────
  const dup = await startModelInstall("llama3.2:3b", "tenant-A");
  ok(!dup.ok && dup.error === "already_running",
    `a second concurrent pull for the same tenant is refused (got ${dup.ok ? "ACCEPTED" : dup.error})`);
  const otherTenant = await startModelInstall("llama3.2:3b", "tenant-B");
  ok(otherTenant.ok, "…but another tenant's pull is not blocked by it");

  // ── 4. Progress is read from the daemon's stream, and terminates ─────────
  for (let i = 0; i < 40 && getInstallJob(id, "tenant-A")?.status !== "done"; i++) await sleep(50);
  const done = getInstallJob(id, "tenant-A")!;
  ok(done.status === "done", `the pull reaches a terminal 'done' state (got '${done.status}')`);
  ok(done.percent === 100, "…and reports 100% when it does");
  ok(/install/i.test(done.phase), `…with a final phase an operator can read (got '${done.phase}')`);
  ok(pullsSeen.includes("llama3.2:1b"),
    `the daemon was asked for exactly the allowlisted tag (saw: ${pullsSeen.join(", ")})`);
  ok(pullsSeen.every((t) => MODEL_CATALOG.some((m) => m.tag === t)),
    "every tag the daemon ever saw was a catalog member");

  // After it finishes, the tenant can start another.
  const again = await startModelInstall("llama3.2:3b", "tenant-A");
  ok(again.ok, "once a pull finishes the tenant may start another");
} finally {
  server.close();
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  AI model install allowlist: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ Only catalog models reach the daemon, and a job id is not a cross-tenant read.");
process.exit(0);
