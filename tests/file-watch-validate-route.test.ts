/**
 * POST /api/file-watch-sources/validate — the dry-run behind the page's
 * "Check pattern" button — is mounted, admin-gated, and answers with the same
 * shape validateFileWatchConfig() returns.
 *
 * The ingest-admin router is mounted as ONE express layer, so the route
 * inventory cannot see the routes inside it; this drives the real one.
 *
 * Usage: npx tsx tests/file-watch-validate-route.test.ts   (needs DATABASE_URL)
 */
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import express from "express";
import pg from "pg";

const DIR = mkdtempSync(join(tmpdir(), "fw-validate-"));
process.env.FILE_WATCH_ALLOWED_ROOTS = DIR;
process.env.FILE_WATCH_STATE_PATH = join(DIR, "state.json");
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set"); process.exit(1); }
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;
const app = express(); app.use(express.json());
app.use((req: any, _res, next) => { req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() }; next(); });
const { registerRoutes } = await import("../server/routes");
// file_watch_sources is boot DDL (fileTailer.ts), not shared/schema.ts: make the
// "nothing was saved" check below meaningful on a bare drizzle-push database.
await (await import("../server/fileTailer")).ensureFileWatchSchema();
await registerRoutes(app as any);
const server = app.listen(0); await new Promise<void>((r) => server.once("listening", () => r()));
const port = (server.address() as any).port;
const uid = randomUUID(); const tenantId = "default";
try {
  // Every real install has the `default` tenant (boot creates it). A CI database
  // that was only pushed does not, and users.tenant_id is a foreign key.
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ('default', 'Default', 'ci@example.com') ON CONFLICT (id) DO NOTHING`);
  await pool.query(`INSERT INTO users (id, email, tenant_id, role) VALUES ($1,$2,$3,'superadmin')`, [uid, `fwv-${uid}@example.test`, tenantId]);
  SESSION = { nativeUserId: uid, loginAt: Date.now() };
  writeFileSync(join(DIR, "app.log"), "hello\n");
  const post = async (body: unknown, auth = true) => {
    SESSION = auth ? { nativeUserId: uid, loginAt: Date.now() } : null;
    const r = await fetch(`http://127.0.0.1:${port}/api/file-watch-sources/validate`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    let j: any = null; try { j = await r.json(); } catch { /* none */ }
    return { status: r.status, body: j };
  };
  console.log("\n── the dry-run answers without saving ──");
  const good = await post({ pathGlob: join(DIR, "*.log") });
  ok(good.status === 200 && good.body?.ok === true, `a valid glob is accepted (got ${good.status} ${JSON.stringify(good.body).slice(0, 80)})`);
  ok(Array.isArray(good.body?.matchedFiles) && good.body.matchedFiles.some((f: string) => f.endsWith("app.log")), "…and names the file it resolves to right now");
  const rows = await pool.query(`SELECT count(*)::int AS c FROM file_watch_sources WHERE path_glob = $1`, [join(DIR, "*.log")]);
  ok(rows.rows[0].c === 0, "nothing was saved — it is a dry run");
  const bad = await post({ pathGlob: "/etc/../shadow" });
  ok(bad.status === 200 && bad.body?.ok === false && bad.body.errors.length > 0, `a glob with '..' is reported as an error, not accepted (${JSON.stringify(bad.body?.errors?.[0]).slice(0, 70)})`);
  const outside = await post({ pathGlob: "/etc/*.conf" });
  ok(outside.body?.ok === false && /allowed roots/.test(outside.body?.errors?.join(" ") ?? ""), "a path outside FILE_WATCH_ALLOWED_ROOTS is refused with the reason");
  const none = await post({ pathGlob: join(DIR, "nothing-*.log") });
  ok(none.body?.ok === true && none.body.matchedFiles.length === 0 && none.body.warnings.some((w: string) => /matches no readable files/.test(w)),
    "a glob matching nothing is valid but warned about — the single most common 'not collecting' case, answered up front");
  const badEnc = await post({ pathGlob: join(DIR, "*.log"), encoding: "utf16le" });
  ok(badEnc.body?.ok === false && /encoding/i.test(badEnc.body?.errors?.join(" ") ?? ""), "an encoding the tailer cannot split lines in is refused");
  console.log("\n── gated ──");
  const anon = await post({ pathGlob: join(DIR, "*.log") }, false);
  ok(anon.status === 401 || anon.status === 403, `unauthenticated callers are refused (got ${anon.status})`);
} finally {
  await pool.query(`DELETE FROM users WHERE id = $1`, [uid]).catch(() => {});
  server.close(); await pool.end().catch(() => {}); rmSync(DIR, { recursive: true, force: true });
}
console.log(`\n  File-watch validate route: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
process.exit(failed ? 1 : 0);
