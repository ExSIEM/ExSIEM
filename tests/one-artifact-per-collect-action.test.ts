/** ExSIEM — release regression test. */
/**
 * A collect action accepts one artifact, and only while it is in flight.
 *
 * POST /api/agents/artifacts checked that the action was the agent's own and a
 * collect_file / collect_diagnostics, but not that it was still running nor
 * that it had not been answered already. An agent key could replay one
 * actionId and write file after file (each up to the artifact cap) onto the
 * manager's disk, days after the action completed or expired.
 *
 * WHAT THIS CHECKS, through the real upload route against a real database:
 *   1. the first upload for a dispatched collect_file is stored (201);
 *   2. a second upload for the same action is refused 409 — and nothing more
 *      is written to disk;
 *   3. an action that already completed, failed or expired accepts none;
 *   4. an upload the server discards (checksum mismatch) does not use the
 *      action up: a correct retry is stored;
 *   5. two uploads racing for one action store exactly one;
 *   6. a non-collect action still accepts none (400), and another agent's
 *      action none (403).
 *
 * Shown to fail: with claimArtifactUpload's two checks (in flight; no prior
 * artifact) disabled, pins 2, 3 and 5 go red — every replay 201, four files on
 * disk for one action, six of six racing uploads stored.
 *
 * Run: DATABASE_URL=… npx tsx tests/one-artifact-per-collect-action.test.ts
 */
import express from "express";
import pg from "pg";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { purgeTenant } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set — this gate drives the real upload route against a real database."); process.exit(1); }
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
const ART = mkdtempSync(join(tmpdir(), "exsiem-artifacts-"));
process.env.EXSIEM_ARTIFACT_DIR = ART;

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenantId = `artifact-${S}`;

async function main() {
  const app = express();
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const { storage } = await import("../server/storage");

  const files = () => { try { return readdirSync(join(ART, tenantId)).filter((f) => f.endsWith(".bin")).length; } catch { return 0; } };
  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, `Artifact gate ${S}`, `${tenantId}@example.test`]);
    const mk = async (n: string) => {
      const a: any = await storage.createAgent({ name: `${n}-${S}`, type: "endpoint", tenantId, hostname: `${n}-${S}` } as any);
      await pool.query(`UPDATE agents SET status = 'active' WHERE id = $1`, [a.id]);
      return { id: a.id as string, key: a.apiKey as string };
    };
    const agent = await mk("collector"), other = await mk("other");
    const action = async (status: string, type = "collect_file", owner = agent.id) =>
      (await pool.query(`INSERT INTO agent_actions (tenant_id, agent_id, action_type, params, status, signature, ttl_secs, reason) VALUES ($1,$2,$3,'{"path":"/tmp/x"}',$4,'sig',900,'gate') RETURNING id`, [tenantId, owner, type, status])).rows[0].id as string;
    const upload = async (actionId: string, body: Buffer, opts: { key?: string; sha?: string } = {}) => {
      const res = await fetch(`http://127.0.0.1:${port}/api/agents/artifacts?actionId=${actionId}`, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream", Authorization: `Bearer ${opts.key ?? agent.key}`, "X-Artifact-Filename": "sample.bin", "X-Artifact-Sha256": opts.sha ?? createHash("sha256").update(body).digest("hex") },
        body,
      });
      return { status: res.status, body: await res.json().catch(() => null) as any };
    };
    const bytes = () => randomBytes(2048);

    console.log("\n── 1–2. one upload per action ──");
    const a1 = await action("sent");
    const first = await upload(a1, bytes());
    ok(first.status === 201 && first.body?.id, `the first upload for a dispatched collect_file is stored  [${first.status} ${JSON.stringify(first.body).slice(0, 80)}]`);
    const row = (await pool.query(`SELECT status, storage_path, size_bytes FROM agent_artifacts WHERE id = $1`, [first.body?.id])).rows[0];
    ok(row?.status === "stored" && row.storage_path && row.size_bytes === 2048, "…as a stored artifact with its size and path");
    const onDisk = files();
    for (let i = 0; i < 3; i++) {
      const again = await upload(a1, bytes());
      ok(again.status === 409, `replay ${i + 1} for the same action is refused  [${again.status} ${again.body?.message ?? ""}]`);
    }
    ok(files() === onDisk, `…and nothing more reached the disk  [${onDisk} → ${files()}]`);
    ok((await pool.query(`SELECT count(*)::int AS n FROM agent_artifacts WHERE action_id = $1`, [a1])).rows[0].n === 1, "…and there is one artifact row for the action");

    console.log("\n── 3. only while in flight ──");
    for (const st of ["completed", "failed", "expired"]) {
      const done = await upload(await action(st), bytes());
      ok(done.status === 409, `an action that is ${st} accepts no upload  [${done.status}]`);
    }
    ok((await upload(await action("pending", "collect_diagnostics"), bytes())).status === 201, "a pending collect_diagnostics accepts its one upload");

    console.log("\n── 4. a discarded upload does not use the action up ──");
    const a4 = await action("sent");
    const bad = await upload(a4, bytes(), { sha: "0".repeat(64) });
    ok(bad.status === 409 && /checksum/i.test(bad.body?.message ?? ""), `a checksum mismatch is discarded  [${bad.status}]`);
    ok((await upload(a4, bytes())).status === 201, "…and the correct retry is stored");

    console.log("\n── 5. a race stores one ──");
    const a5 = await action("sent");
    const race = await Promise.all(Array.from({ length: 6 }, () => upload(a5, bytes())));
    const won = race.filter((r) => r.status === 201).length;
    ok(won === 1 && race.every((r) => r.status === 201 || r.status === 409), `six concurrent uploads: exactly one stored  [${race.map((r) => r.status).join(",")}]`);

    console.log("\n── 6. the earlier guards still hold ──");
    ok((await upload(await action("sent", "kill_process"), bytes())).status === 400, "a non-collect action accepts no upload");
    ok((await upload(await action("sent", "collect_file", other.id), bytes())).status === 403, "another agent's action accepts none");
  } finally {
    server.close();
    await purgeTenant(pool, tenantId).catch(() => {});
    await pool.end().catch(() => {});
    rmSync(ART, { recursive: true, force: true });
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} one-artifact-per-collect-action: ${passed} passed, ${failed} failed`);
    if (failed) { for (const x of failures) console.log(`  - ${x.split("\n")[0]}`); process.exit(1); }
    process.exit(0);
  });
