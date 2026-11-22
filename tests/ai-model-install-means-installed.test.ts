/** ExSIEM — release regression test. */
/**
 * "Installed" means installed: downloaded in full, and registered for the tenant.
 *
 * Four ways the model installer reported something that had not happened
 * (security review 2026-11-21, A5–A8), each driven here against a stub Ollama:
 *
 *  A5  A pull stream that ended after ONE finished layer, with no success line,
 *      was reported as an installed model ("every announced layer is complete").
 *      Now the daemon's success line is required — or, without it, the daemon
 *      is asked and must list exactly that model.
 *  A6  Two start requests arriving together both began a pull: the check for a
 *      running pull and the reservation had an await between them. And each
 *      worker process kept its own table. Now the slot is taken before any
 *      await, in a lock file every worker on the host shares.
 *  A7  Registration ran inside the progress GET behind a flag set before it had
 *      succeeded; a failure was never retried and the console still said
 *      "registered and ready". Now it is a step of the job, "done" requires the
 *      row to have been read back, and a download that was not registered ends
 *      as "downloaded" and can be registered again.
 *  A8  A pull whose connection stayed open and silent held the tenant's slot
 *      for as long as it stayed open. Now it is aborted after an idle deadline
 *      and the slot is free again; a slow pull that keeps reporting is not.
 *
 * Run: npx tsx tests/ai-model-install-means-installed.test.ts   (no database)
 */
import { createServer, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// The installer imports the discovery module, which imports the database
// module. Nothing here queries it; these let the import succeed in a job that
// has no database.
process.env.DATABASE_URL ||= "postgres://ci:ci@localhost:5432/ci_import_only";
process.env.SESSION_SECRET ||= "ci-import-only-session-secret-0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ||= "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const inst = await import("../server/aiModelInstaller");
const { registerPulledModel } = await import("../server/aiModelRegistration");
const { MODEL_CATALOG } = await import("../server/aiModelCatalog");
const TAG = MODEL_CATALOG[0].tag;

// ── a stub daemon whose behaviour each case sets ────────────────────────────
type Script = (res: ServerResponse) => void;
let script: Script = (res) => res.end();
let listed: string[] = [];
let pulls = 0, tagsAsked = 0;
const line = (o: unknown) => JSON.stringify(o) + "\n";
const srv: Server = createServer((req, res) => {
  if (req.url === "/api/tags") {
    tagsAsked++;
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(JSON.stringify({ models: listed.map((name) => ({ name })) }));
  }
  if (req.url === "/api/pull" && req.method === "POST") {
    pulls++;
    req.resume();
    req.on("end", () => { res.writeHead(200, { "content-type": "application/x-ndjson" }); script(res); });
    return;
  }
  res.writeHead(404); res.end("{}");
});
await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
const endpoint = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
const discover = async () => ({ endpoint });

const STATE = mkdtempSync(join(tmpdir(), "exsiem-pull-state-"));
const fresh = () => { inst._resetInstallJobs(STATE); for (const f of readdirSync(STATE)) rmSync(join(STATE, f), { force: true }); pulls = 0; tagsAsked = 0; listed = []; };
async function settle(id: string, tenant: string | null, ms = 4000) {
  const until = Date.now() + ms;
  for (;;) {
    const j = inst.getInstallJob(id, tenant);
    if (j && inst.isTerminalInstallStatus(j.status)) return j;
    if (Date.now() > until) return j;
    await sleep(25);
  }
}
const registered: Array<[string, string]> = [];
const register = async (tenant: string, tag: string) => { registered.push([tenant, tag]); };
const successStream: Script = (res) => {
  res.write(line({ status: "pulling", digest: "sha256:a", total: 100, completed: 100 }));
  res.write(line({ status: "verifying sha256 digest" }));
  res.end(line({ status: "success" }));
};
// One layer, finished — then the stream just ends. The weights never came.
const oneLayerThenEof: Script = (res) => {
  res.write(line({ status: "pulling manifest" }));
  res.end(line({ status: "pulling", digest: "sha256:config", total: 7695, completed: 7695 }));
};

try {
  console.log("\n=== A5: the end of the stream is not the end of the pull ===");
  {
    const t = inst.newPullTracker(1e9);
    inst.applyPullEvent(t, { status: "pulling", digest: "sha256:config", total: 7695, completed: 7695 });
    ok(inst.pullCompleted(t).ok === false, "one announced layer, complete, with no success line is NOT a completed pull");
    inst.applyPullEvent(t, { status: "success" });
    ok(inst.pullCompleted(t).ok === true, "the daemon's success line is");

    fresh(); script = oneLayerThenEof; registered.length = 0;
    const a = await inst.startModelInstall(TAG, "t1", { discover, register });
    const ja = await settle(a.job!.id, "t1");
    ok(ja?.status === "failed" && /not installed/.test(ja.error ?? ""), `EOF after the first complete layer, and the daemon does not list the model → failed, "not installed"  [${ja?.status}: ${ja?.error ?? ""}]`);
    ok(tagsAsked >= 1, "…after ASKING the daemon whether the model is there, not assuming");
    ok(registered.length === 0, "…and nothing was registered for a model that is not installed");

    fresh(); script = oneLayerThenEof; listed = [TAG]; registered.length = 0;
    const b = await inst.startModelInstall(TAG, "t1", { discover, register });
    const jb = await settle(b.job!.id, "t1");
    ok(jb?.status === "done", `the same stream from a daemon that DOES list exactly that model → done (an old daemon with no success line still works)  [${jb?.status}]`);

    fresh(); script = oneLayerThenEof; listed = [`${TAG}-other`, "something:else"];
    const c = await inst.startModelInstall(TAG, "t1", { discover, register });
    ok((await settle(c.job!.id, "t1"))?.status === "failed", "a daemon listing OTHER models, one with a similar name, does not count");

    fresh(); script = successStream;
    const d = await inst.startModelInstall(TAG, "t1", { discover, register });
    ok((await settle(d.job!.id, "t1"))?.status === "done" && tagsAsked === 0, "a stream that ends with success needs no second opinion");
  }

  console.log("\n=== A6: one pull per tenant — simultaneous requests, and other worker processes ===");
  {
    fresh(); script = (res) => { setTimeout(() => successStream(res), 300); };
    const slowDiscover = async () => { await sleep(80); return { endpoint }; };
    const [r1, r2, r3] = await Promise.all([
      inst.startModelInstall(TAG, "t1", { discover: slowDiscover, register }),
      inst.startModelInstall(TAG, "t1", { discover: slowDiscover, register }),
      inst.startModelInstall(MODEL_CATALOG[1].tag, "t1", { discover: slowDiscover, register }),
    ]);
    const started = [r1, r2, r3].filter((r) => r.ok);
    ok(started.length === 1, `three start requests arriving together begin ONE pull (${started.length} started)`);
    ok([r1, r2, r3].filter((r) => r.error === "already_running").length === 2, "…and the other two are told one is already running");
    const other = await inst.startModelInstall(TAG, "t2", { discover, register });
    ok(other.ok, "another tenant is not blocked by it");
    await settle(started[0].job!.id, "t1"); await settle(other.job!.id, "t2");
    ok(pulls === 2, `the daemon was asked to pull exactly twice — once per tenant (${pulls})`);
    const again = await inst.startModelInstall(TAG, "t1", { discover, register });
    ok(again.ok, "once it has finished, the tenant can start another");
    await settle(again.job!.id, "t1");

    fresh();
    const none = await inst.startModelInstall(TAG, "t1", { discover: async () => null, register });
    ok(!none.ok && none.error === "no_ollama", "no daemon found → refused");
    script = successStream;
    const after = await inst.startModelInstall(TAG, "t1", { discover, register });
    ok(after.ok, "…and the slot it reserved while looking was given back");
    await settle(after.job!.id, "t1");

    // Another worker process on this host is pulling for the tenant: its lock
    // file is there and its pid is alive.
    fresh();
    const lockFile = join(STATE, `${createHash("sha256").update("t1").digest("hex").slice(0, 32)}.lock`);
    const otherWorker = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { stdio: "ignore" });
    try {
      writeFileSync(lockFile, JSON.stringify({ pid: otherWorker.pid, jobId: "pull_otherworker1", tag: "some-model:7b", at: Date.now() }));
      const blocked = await inst.startModelInstall(TAG, "t1", { discover, register });
      ok(!blocked.ok && blocked.error === "already_running" && /some-model:7b/.test(blocked.message ?? ""), `a pull held by ANOTHER live worker process blocks this one, and names what it is pulling  [${blocked.error ?? "started"}]`);
      ok(pulls === 0, "…before the daemon is contacted");
    } finally { otherWorker.kill("SIGKILL"); }
    await new Promise((r) => otherWorker.once("exit", r));
    const freed = await inst.startModelInstall(TAG, "t1", { discover, register });
    ok(freed.ok, "once that worker is gone its lock is stale, and the tenant can pull again");
    const jf = await settle(freed.job!.id, "t1");

    // A progress poll that lands on a worker which is not the one pulling.
    inst._resetInstallJobs(STATE);          // this "worker" has no memory of the job
    const seen = inst.getInstallJob(freed.job!.id, "t1");
    ok(seen?.status === jf?.status && seen?.tag === TAG, `a poll answered by a different worker still finds the job  [${seen?.status ?? "not found"}]`);
    ok(inst.getInstallJob(freed.job!.id, "t2") === null, "…and still not for another tenant");
    ok(inst.getInstallJob("../../etc/passwd", "t1") === null && inst.getInstallJob(`${freed.job!.id}/../x`, "t1") === null, "…and a job id is never used as a path unless it is shaped like one");
  }

  console.log("\n=== A7: done means registered; a download that was not registered says so ===");
  {
    fresh(); script = successStream;
    let attempts = 0;
    const failing = async () => { attempts++; throw new Error("Ollama could not be reached to register the model."); };
    const a = await inst.startModelInstall(TAG, "t1", { discover, register: failing });
    const ja = await settle(a.job!.id, "t1");
    ok(ja?.status === "downloaded" && ja.registration === "failed", `the download succeeded and registration threw → "downloaded", not "done"  [${ja?.status}/${ja?.registration}]`);
    ok(/could not be reached/.test(ja?.registrationError ?? ""), "…with the reason");
    for (let i = 0; i < 5; i++) inst.getInstallJob(a.job!.id, "t1");
    ok(attempts === 1, `reading the job's progress never registers anything (${attempts} attempt(s) after 5 polls)`);
    ok((await inst.retryRegistration(a.job!.id, "t2", { register })).error === "not_found", "another tenant cannot retry it");
    registered.length = 0;
    const retried = await inst.retryRegistration(a.job!.id, "t1", { register });
    ok(retried.ok && retried.job?.status === "done" && retried.job.registration === "done" && registered.length === 1 && pulls === 1,
      `registering again succeeds without downloading again  [${retried.job?.status}, ${pulls} pull(s)]`);
    ok((await inst.retryRegistration(a.job!.id, "t1", { register })).error === "not_retryable", "…and a job that is done has nothing to retry");

    fresh(); script = successStream; registered.length = 0;
    const p = await inst.startModelInstall(TAG, null, { discover, register });
    const jp = await settle(p.job!.id, null);
    ok(jp?.status === "downloaded" && jp.registration === "skipped" && /No tenant/.test(jp.registrationError ?? "") && registered.length === 0,
      `with no tenant selected the model is downloaded and NOT called registered  [${jp?.status}/${jp?.registration}]`);

    const calls: string[] = [];
    const steps = (o: Partial<{ found: boolean; row: boolean; seed: () => Promise<{ failed: number }> }>) => ({
      discover: async () => { calls.push("discover"); return { found: o.found ?? true }; },
      rowExists: async (_t: string, names: string[]) => { calls.push(`row:${names.join("|")}`); return o.row ?? true; },
      seedTaskDefaults: o.seed ?? (async () => ({ failed: 0 })),
    });
    const threw = async (f: () => Promise<void>) => { try { await f(); return ""; } catch (e: any) { return String(e?.message ?? e); } };
    ok(/could not be reached/.test(await threw(() => registerPulledModel("t1", TAG, steps({ found: false })))), "registration fails when the daemon cannot be reached");
    ok(/no model entry/.test(await threw(() => registerPulledModel("t1", TAG, steps({ row: false })))), "…and when the tenant's row for exactly that model is not there afterwards");
    ok(calls.some((c) => c.startsWith("row:") && c.includes(TAG)), "…which it checks by reading the row back");
    ok((await threw(() => registerPulledModel("t1", TAG, steps({ seed: async () => { throw new Error("seed down"); } })))) === "", "a failure to seed default task assignments does not undo a registration that happened");

    const routes = readFileSync(join(root, "server", "routes.ts"), "utf8");
    const get = routes.slice(routes.indexOf('app.get("/api/ai/models/install/:id"'));
    // Code only: the comment in that handler describes what used to be there.
    const getBody = get.slice(0, get.indexOf("\n  });") + 6).split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
    ok(getBody.length > 100 && !/_registered|autoDiscover|registerPulled|ensureDefaultTaskAssignments|await /.test(getBody), "the progress GET does nothing but read: no registration, no flag, nothing awaited");
    ok(/startModelInstall\(tag, tenantId, \{ register: registerPulledForTenant \}\)/.test(routes), "the install route hands the job its registration step");
    const ui = readFileSync(join(root, "client", "src", "components", "ModelRecommendation.tsx"), "utf8");
    ok(/jobStatus !== "done"\) return;[\s\S]{0,500}is registered and ready/.test(ui) && /is downloaded, but not registered/.test(ui),
      'the console says "registered and ready" only for done, and says "downloaded, but not registered" otherwise');
  }

  console.log("\n=== A8: a silent pull is stopped and gives the slot back; a slow one is not ===");
  {
    fresh();
    const open: ServerResponse[] = [];
    script = (res) => { res.write(line({ status: "pulling", digest: "sha256:w", total: 1000, completed: 10 })); open.push(res); };
    const t0 = Date.now();
    const a = await inst.startModelInstall(TAG, "t1", { discover, register, idleTimeoutMs: 400 });
    const busy = await inst.startModelInstall(TAG, "t1", { discover, register, idleTimeoutMs: 400 });
    ok(!busy.ok && busy.error === "already_running", "while it is still inside its deadline the slot is held");
    const ja = await settle(a.job!.id, "t1", 5000);
    ok(ja?.status === "failed" && /sent nothing/.test(ja.error ?? "") && Date.now() - t0 < 4000, `a pull that goes silent is failed after the idle deadline  [${ja?.status} after ${Date.now() - t0} ms: ${ja?.error ?? ""}]`);
    script = successStream;
    const retry = await inst.startModelInstall(TAG, "t1", { discover, register });
    ok(retry.ok, "…and the tenant can start again straight away");
    await settle(retry.job!.id, "t1");
    for (const r of open) r.destroy();

    fresh();
    script = (res) => {
      let n = 0;
      const tick = setInterval(() => {
        n++;
        res.write(line({ status: "pulling", digest: "sha256:w", total: 1000, completed: n * 100 }));
        if (n === 10) { clearInterval(tick); res.end(line({ status: "success" })); }
      }, 150);
    };
    const slow = await inst.startModelInstall(TAG, "t1", { discover, register, idleTimeoutMs: 400 });
    const js = await settle(slow.job!.id, "t1", 6000);
    ok(js?.status === "done", `a pull that takes 1.5 s in 150 ms steps outlives a 400 ms IDLE deadline — the deadline is on silence, not on duration  [${js?.status}: ${js?.error ?? ""}]`);

    ok(inst.pullIdleTimeoutMs({}) === 600_000, "the default idle deadline is 10 minutes");
    ok(inst.pullIdleTimeoutMs({ AI_MODEL_PULL_IDLE_TIMEOUT_SEC: "120" }) === 120_000, "AI_MODEL_PULL_IDLE_TIMEOUT_SEC sets it");
    ok(inst.pullIdleTimeoutMs({ AI_MODEL_PULL_IDLE_TIMEOUT_SEC: "0" }) === 600_000 && inst.pullIdleTimeoutMs({ AI_MODEL_PULL_IDLE_TIMEOUT_SEC: "abc" }) === 600_000,
      "…and a value that would abort every pull (0, not a number) falls back to the default");
  }
} finally {
  srv.closeAllConnections?.();
  srv.close();
  rmSync(STATE, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
