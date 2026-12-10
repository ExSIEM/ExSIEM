/** ExSIEM — release regression test. */
/**
 * A real server, real tenants, real users and real API keys — for gates that
 * must show what a key can actually do over HTTP, not what a unit says the
 * floor would decide.
 *
 * Keys are inserted directly (hash of the raw secret, exactly as
 * apiKeyRoutes.ts stores one), because minting through POST /api/api-keys
 * needs an interactive session per owner and the point of these gates is the
 * key, not the mint. Everything a run creates is under a random marker and is
 * removed by `teardown()` through the catalog-driven tenant purge.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { freePort } from "./_free-port";
import { purgeTenant } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

export interface Reply { status: number; json: any; text: string }

export class LiveServer {
  readonly mark = randomBytes(4).toString("hex");
  readonly password = "LiveGateP@ssw0rd!23";
  base = "";
  client!: pg.Client;
  private child: ChildProcess | null = null;
  private tenants: string[] = [];
  private log: string[] = [];

  async start(extraEnv: Record<string, string> = {}): Promise<boolean> {
    const url = process.env.DATABASE_URL!;
    this.client = new pg.Client({ connectionString: url });
    await this.client.connect();
    const port = await freePort();
    this.base = `http://127.0.0.1:${port}`;
    this.child = spawn(process.execPath, ["--import", "tsx", join(ROOT, "server", "index.ts")], {
      cwd: ROOT,
      env: {
        ...process.env,
        DATABASE_URL: url, PORT: String(port), NODE_ENV: "development",
        FIELD_ENCRYPTION_KEY: process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64),
        SESSION_SECRET: process.env.SESSION_SECRET || "test-session-secret-at-least-32-chars-long",
        SYSLOG_ENABLED: "false", EXSIEM_OFFLINE: "true",
        ...extraEnv,
      },
      stdio: ["ignore", "pipe", "pipe"], detached: true,
    });
    const keep = (b: Buffer) => { this.log.push(String(b)); if (this.log.length > 400) this.log.shift(); if (process.env.BOOT_VERBOSE) process.stdout.write(`[srv] ${b}`); };
    this.child.stdout?.on("data", keep);
    this.child.stderr?.on("data", keep);
    process.on("exit", () => this.kill());
    for (let i = 0; i < 180; i++) {
      try { if ((await fetch(`${this.base}/api/health`)).ok) return true; } catch { /* not up */ }
      await new Promise((r) => setTimeout(r, 1000));
    }
    console.log(this.log.slice(-40).join(""));
    return false;
  }

  kill(): void {
    if (this.child?.pid) { try { process.kill(-this.child.pid, "SIGKILL"); } catch { /* gone */ } }
    this.child = null;
  }

  async tenant(label: string): Promise<string> {
    const id = `${label}-${this.mark}`;
    await this.client.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`, [id, `${label} ${this.mark}`, "live-gate@example.test"]);
    this.tenants.push(id);
    return id;
  }

  async user(label: string, role: string, tenantId: string): Promise<{ id: string; email: string }> {
    const bcrypt = (await import("bcrypt")).default;
    const email = `${label}-${this.mark}@example.test`;
    const r = await this.client.query(
      `INSERT INTO users (email, first_name, password_hash, role, tenant_id, is_active, login_attempts, locked_until, eula_accepted_at, eula_version)
       VALUES ($1,'Live',$2,$3,$4,true,0,NULL,now(),'2.0') RETURNING id`,
      [email, await bcrypt.hash(this.password, 4), role, tenantId]);
    return { id: r.rows[0].id, email };
  }

  /** Insert an API key for `userId` and return the raw secret. */
  async key(userId: string, tenantId: string, scopes: string[], issuedRole: string): Promise<string> {
    const raw = `exsiem_${randomBytes(24).toString("hex")}`;
    await this.client.query(
      `INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, issued_role, is_active)
       VALUES ($1,$2,$3,$4,$5,$6,$7,true)`,
      [tenantId, userId, `live gate ${this.mark}`, createHash("sha256").update(raw).digest("hex"), raw.slice(0, 12), scopes, issuedRole]);
    return raw;
  }

  async request(method: string, path: string, auth: { key?: string; cookie?: string }, body?: unknown): Promise<Reply> {
    const headers: Record<string, string> = { "x-requested-with": "XMLHttpRequest" };
    if (auth.key) headers.authorization = `Bearer ${auth.key}`;
    if (auth.cookie) headers.cookie = auth.cookie;
    if (body !== undefined) headers["content-type"] = "application/json";
    const r = await fetch(`${this.base}${path}`, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined, redirect: "manual" });
    const text = await r.text();
    let json: any = null; try { json = JSON.parse(text); } catch { /* not json */ }
    // A 5xx is never what a check here expects, and without this a CI failure
    // reads only "500 Internal Server Error": the reply body and the server's
    // own log were captured and then thrown away (db-simulation, b5898f8).
    if (r.status >= 500) {
      await new Promise((res) => setTimeout(res, 200)); // let the server's error line arrive
      console.log(`     [srv] ${method} ${path} → ${r.status}: ${text.slice(0, 500)}`);
      console.log(`     [srv] last server output:\n${this.log.slice(-30).join("").replace(/^/gm, "       ")}`);
      // The first diagnosed one was the database out of connections ("remaining
      // connection slots are reserved…", 21b0277). Say how many are in use and
      // by whom, over the connection this harness already holds.
      try {
        const max = (await this.client.query("SHOW max_connections")).rows[0]?.max_connections;
        const act = await this.client.query(
          `SELECT usename, coalesce(state, backend_type) AS state, count(*)::int AS n
             FROM pg_stat_activity GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 12`);
        const used = act.rows.reduce((t: number, r: any) => t + r.n, 0);
        console.log(`     [srv] database connections: ${used} of max_connections ${max} — ${act.rows.map((r: any) => `${r.n} ${r.usename ?? "-"}/${r.state}`).join(", ")}`);
      } catch (e: any) {
        console.log(`     [srv] database connections: could not read pg_stat_activity (${e?.message ?? e})`);
      }
    }
    return { status: r.status, json, text };
  }

  /** Log in with the native form; returns the session cookie. */
  async login(email: string): Promise<string> {
    const r = await fetch(`${this.base}/api/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: JSON.stringify({ email, password: this.password }),
    });
    const cookie = ((r.headers as any).getSetCookie?.() ?? []).map((c: string) => c.split(";")[0]).join("; ");
    if (r.status !== 200 || !cookie) throw new Error(`login ${email} failed: ${r.status} ${await r.text()}`);
    return cookie;
  }

  async teardown(): Promise<void> {
    this.kill();
    try {
      const ids = (await this.client.query(`SELECT id FROM users WHERE tenant_id = ANY($1)`, [this.tenants])).rows.map((r: any) => r.id);
      if (ids.length) {
        await this.client.query(`DELETE FROM api_keys WHERE user_id = ANY($1)`, [ids]);
        await this.client.query(`DELETE FROM sessions WHERE sess->>'nativeUserId' = ANY($1)`, [ids]).catch(() => {});
        await this.client.query(`DELETE FROM webauthn_credentials WHERE user_id = ANY($1)`, [ids]).catch(() => {});
      }
      for (const t of this.tenants) await purgeTenant(this.client as any, t);
    } finally {
      await this.client.end().catch(() => {});
    }
  }
}
