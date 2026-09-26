/**
 * "Refresh breach data" never actually checked for a new breach.
 *
 * WHAT THIS REPRODUCES. client/src/pages/dark-web-monitoring.tsx's "Refresh
 * breach data" button only invalidated the client's own React Query cache
 * for /api/credential-breaches and /api/credential-monitoring/domains and
 * showed a "Refreshing breach data" toast — it never called the server. The
 * server has a fully-built manual-scan endpoint (POST /api/credential-
 * monitoring/domains/:id/scan, server/routes/featureRoutes.ts, backed by
 * scanDomainNow in server/darkWebMonitor.ts) guarded by a shared HIBP
 * circuit breaker, a per-domain cooldown and a DNS-ownership verification
 * check, returning `{ newBreaches }`. `grep -i scan` on the whole page
 * returned zero hits before this fix — the endpoint was unreachable from
 * any UI in the product. An analyst clicking the button believed a fresh
 * breach check just ran; nothing new was ever checked.
 *
 * WHAT IT IS NOW. The button calls a real `scanDomainMutation` that POSTs
 * the manual-scan route, reports the endpoint's actual `newBreaches` count
 * on success, surfaces the endpoint's guard errors (circuit-open / cooldown
 * / unverified) through the toast instead of a canned message, and only
 * invalidates the two queries once the scan has actually run.
 *
 * HOW IT IS CHECKED. Section 1 pins the source: the button's onClick calls
 * the mutation with the domain id (not a bare cache invalidation); the old
 * "invalidate + toast, nothing called" handler is gone; success reads the
 * route's own `newBreaches`; failure reads the thrown error's message.
 * Section 2 drives the REAL registered route over HTTP against a real
 * database — express + a stand-in session + registerRoutes, the same
 * harness as tests/offense-status-on-the-page.test.ts — proving the route
 * is reachable at the exact path the fixed client now calls and that its
 * pre-network guards (domain not found; domain ownership not DNS-verified)
 * are real, checked against real seeded rows, and produce the exact
 * messages the client's toast now surfaces.
 *
 * NOT exercised here, deliberately: a verified domain's actual scan. Both
 * of scanDomain()'s network calls (HIBP, Firefox Monitor) degrade
 * gracefully on failure rather than throwing, but a failed HIBP call also
 * increments a database-backed counter SHARED across the whole app (the
 * circuit breaker) — repeatedly tripping that from a gate run in an
 * environment where haveibeenpwned.com is unreachable (confirmed: this
 * sandbox's egress proxy rejects the connection) would eventually open the
 * circuit for every other caller, including this route the next time it
 * runs. The two guard paths below reject before any network call is made,
 * so they carry no such risk and still prove the endpoint is real and wired.
 *
 * Run: DATABASE_URL=… npx tsx tests/dark-web-refresh-triggers-scan.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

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

console.log("\n=== 1. the source: the button calls the real scan route, not just the client cache ===");
{
  const dwm = stripComments(read("client/src/pages/dark-web-monitoring.tsx"));

  ok(/mutationFn: async \(id: string\) => apiJson<\{ newBreaches: number \}>\(`\/api\/credential-monitoring\/domains\/\$\{id\}\/scan`, "POST"\)/.test(dwm),
    "scanDomainMutation POSTs the real manual-scan route");
  ok(/onClick=\{\(\) => scanDomainMutation\.mutate\(domain\.id\)\}/.test(dwm),
    "…and the \"Refresh breach data\" button calls it, not a bare cache invalidation");
  ok(!/toast\(\{ title: "Refreshing breach data"/.test(dwm),
    "…the old canned \"Refreshing breach data\" toast (shown regardless of any real outcome) is gone");
  ok(/description: `\$\{result\.newBreaches\} new breach/.test(dwm),
    "…success reports the count the route actually returned");
  ok(/title: "Breach check failed", description: error\?\.message/.test(dwm),
    "…failure surfaces the thrown error's message — the endpoint's own guard reasons, not a generic string");
  ok(/disabled=\{scanDomainMutation\.isPending && scanDomainMutation\.variables === domain\.id\}/.test(dwm),
    "…and the button is disabled only for the domain actually being scanned, not every domain in the list");
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const analystA = randomUUID();
const unverifiedDomain = randomUUID();

async function cleanup() {
  try {
    await pool.query(`DELETE FROM credential_monitoring_domains WHERE tenant_id = $1`, [tenantA]);
    await pool.query(`DELETE FROM users WHERE tenant_id = $1`, [tenantA]);
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [tenantA]);
  } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`,
      [tenantA, `dwm-scan-${S}`, `dwm-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-dwm-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO credential_monitoring_domains (id, tenant_id, domain, is_verified)
       VALUES ($1,$2,$3,false)`,
      [unverifiedDomain, tenantA, `probe-${S}.example.test`]);

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    async function scan(id: string) {
      const res = await fetch(`http://127.0.0.1:${port}/api/credential-monitoring/domains/${id}/scan`, { method: "POST" });
      const text = await res.text();
      let body: any; try { body = JSON.parse(text); } catch { body = { raw: text }; }
      return { status: res.status, body };
    }

    console.log("\n=== 2. the real route: reachable at the exact path the fixed client calls, guards are real ===");
    {
      const notFound = await scan(randomUUID());
      ok(notFound.status === 404, `a domain id that does not exist is refused with 404, not a silent no-op  [${notFound.status}]`);

      const unverified = await scan(unverifiedDomain);
      ok(unverified.status === 403, `an un-DNS-verified domain is refused before any scan runs  [${unverified.status}]`);
      ok(/not verified/i.test(unverified.body?.error ?? ""),
        `…with the exact reason the client's error toast now surfaces  [${JSON.stringify(unverified.body)}]`);
    }
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  dark-web-refresh-triggers-scan: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
