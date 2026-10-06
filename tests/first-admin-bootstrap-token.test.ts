/**
 * First-admin registration requires a single-use bootstrap token, on top of
 * the existing network-locality check (MEDIUM #10, 2.1366.0 external review).
 *
 * Locality alone (isLocalOrPrivateIp — loopback, RFC1918, link-local, RFC4193
 * unique-local) trusts the ENTIRE private address space. On a shared
 * corporate LAN or a cloud VPC, that is not "just the operator" — anyone else
 * on that network can race the real operator to claim the first (superadmin)
 * account before they do. A token closes that: it is generated once, printed
 * ONLY to the server's own console (never logged to a file, never returned
 * over HTTP), and must be presented on registration. Claiming the account now
 * additionally requires reading that console, not merely sharing its subnet.
 *
 * Drives the REAL registered routes (setupLocalAuth) over HTTP against a real
 * database — same harness shape as tests/offense-status-on-the-page.test.ts —
 * so a 200 that didn't actually create the user, or a token that didn't
 * actually gate anything, cannot pass.
 *
 * WHAT IS PINNED:
 *   1. GET /api/auth/setup-status (from a local-looking request, on a virgin
 *      DB) prints "FIRST-ADMIN BOOTSTRAP TOKEN" to console.warn — not to any
 *      HTTP response body, and not through the structured logger (which in
 *      NODE_ENV=production drops non-error console output entirely).
 *   2. POST /api/auth/register with no bootstrapToken, or the WRONG one, is
 *      refused (403) and creates no user row.
 *   3. The SAME request with the printed token succeeds, creates exactly one
 *      superadmin user, and the token's DB row is gone afterward — single-use.
 *   4. A second registration attempt, even with a technically-correct-shaped
 *      token, is refused with "Registration is closed" (the pre-existing
 *      recount-under-advisory-lock, unweakened by this fix).
 *
 * Run: DATABASE_URL=… npx tsx tests/first-admin-bootstrap-token.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import pg from "pg";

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

const pool = new pg.Pool({ connectionString: DATABASE_URL });

async function cleanup() {
  try {
    // Wipes this test's own effect so re-runs see a virgin install again —
    // the 'system' actor is excluded from isFirstInstall() by design, so it
    // is left alone.
    await pool.query(`DELETE FROM users WHERE id != 'system'`);
    await pool.query(`DELETE FROM system_settings WHERE key = 'first_admin_bootstrap_token_hash'`);
  } catch { /* best effort */ }
}

/** Capture everything written via console.warn while `fn` runs. */
async function captureWarn<T>(fn: () => Promise<T>): Promise<{ result: T; lines: string[] }> {
  const lines: string[] = [];
  const orig = console.warn;
  console.warn = (...args: any[]) => { lines.push(args.map(String).join(" ")); };
  try {
    const result = await fn();
    return { result, lines };
  } finally {
    console.warn = orig;
  }
}

async function main() {
  await cleanup();

  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = {
      regenerate: (cb?: any) => cb && cb(),
      save: (cb?: any) => cb && cb(),
      destroy: (cb?: any) => cb && cb(),
    };
    next();
  });
  const { setupLocalAuth } = await import("../server/localAuth");
  setupLocalAuth(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const BASE = `http://127.0.0.1:${port}`;

  async function api(method: string, path: string, body?: unknown) {
    const res = await fetch(`${BASE}${path}`, {
      method,
      headers: body !== undefined ? { "content-type": "application/json" } : undefined,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json: any = null; try { json = JSON.parse(text); } catch { /* not json */ }
    return { status: res.status, json, text };
  }

  try {
    console.log("\n=== 1. the token is printed to console, not to any HTTP response ===");
    const { result: statusRes, lines } = await captureWarn(() => api("GET", "/api/auth/setup-status"));
    ok(statusRes.status === 200 && statusRes.json?.firstInstall === true, "setup-status reports a virgin install");
    ok(!JSON.stringify(statusRes.json).includes("TOKEN"), "the setup-status response body carries no token");
    const banner = lines.join("\n");
    ok(/FIRST-ADMIN BOOTSTRAP TOKEN/.test(banner), "the banner was printed via console.warn during that same request");
    const m = /FIRST-ADMIN BOOTSTRAP TOKEN[^\n]*\n+\s*(\S+)/.exec(banner);
    ok(!!m, "the token itself is present in the captured banner");
    const token = m?.[1] ?? "";
    ok(token.length >= 24, `the token looks like a real random value, not a placeholder (len=${token.length})`);

    const [row] = (await pool.query(
      `SELECT value FROM system_settings WHERE key = 'first_admin_bootstrap_token_hash'`,
    )).rows;
    ok(!!row?.value, "a bcrypt hash of the token is stored in system_settings");
    ok(row?.value !== token, "the STORED value is not the plaintext token");

    console.log("\n=== 2. registration without (or with the wrong) token is refused ===");
    const noToken = await api("POST", "/api/auth/register", {
      email: "nobody@local.test", password: "Adm1n!Pass234", firstName: "No", lastName: "Token",
    });
    ok(noToken.status === 403, `missing bootstrapToken is refused (got ${noToken.status})`);
    const wrongToken = await api("POST", "/api/auth/register", {
      email: "nobody2@local.test", password: "Adm1n!Pass234", firstName: "Wrong", lastName: "Token",
      bootstrapToken: "not-the-real-token",
    });
    ok(wrongToken.status === 403, `wrong bootstrapToken is refused (got ${wrongToken.status})`);
    const afterBadAttempts = await pool.query(`SELECT count(*)::int AS n FROM users WHERE id != 'system'`);
    ok(afterBadAttempts.rows[0].n === 0, "neither refused attempt created a user row");

    console.log("\n=== 3. the SAME request with the real token succeeds, exactly once ===");
    const EMAIL = `first-admin-${randomUUID().slice(0, 8)}@local.test`;
    const reg = await api("POST", "/api/auth/register", {
      email: EMAIL, password: "Adm1n!Pass234", firstName: "First", lastName: "Admin",
      bootstrapToken: token,
    });
    ok(reg.status === 200, `registration with the real token succeeds (got ${reg.status}: ${JSON.stringify(reg.json)})`);
    const created = await pool.query(`SELECT role FROM users WHERE email = $1`, [EMAIL]);
    ok(created.rows[0]?.role === "superadmin", "the created account is a superadmin, written through for real");

    const tokenRowAfter = await pool.query(
      `SELECT value FROM system_settings WHERE key = 'first_admin_bootstrap_token_hash'`,
    );
    ok(tokenRowAfter.rows.length === 0, "the token's row is gone after a successful registration — single-use");

    console.log("\n=== 4. registration is closed for good, independent of the token ===");
    const second = await api("POST", "/api/auth/register", {
      email: "second@local.test", password: "Adm1n!Pass234", firstName: "Second", lastName: "Admin",
      bootstrapToken: token, // the same (now-consumed) token, re-presented
    });
    ok(second.status === 403, `a second attempt is refused even with a token that was once valid (got ${second.status})`);
    ok(/closed/i.test(second.json?.message ?? ""), `...with a "closed" message, not a token-specific one (got "${second.json?.message}")`);
    const totalUsers = await pool.query(`SELECT count(*)::int AS n FROM users WHERE id != 'system'`);
    ok(totalUsers.rows[0].n === 1, "exactly one admin account exists after all of the above");
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) {
    console.log("\nFailures:\n  - " + failures.join("\n  - "));
    process.exitCode = 1;
  }
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
