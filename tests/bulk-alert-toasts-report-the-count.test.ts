/**
 * The bulk alert toasts report the server's count, never the selection size.
 *
 * WHAT WAS WRONG. POST /api/alerts/bulk/{acknowledge,close,escalate} answer
 * { updated: N }: the rows the UPDATE touched, scoped to the caller's tenant.
 * The page toasted `Acknowledged ${data?.updated || selectedAlertIds.size}
 * alerts` — a truthful 0 fell through `||` to the selection size, so five
 * alerts that were no longer in the tenant read "Acknowledged 5 alerts".
 *
 * WHAT THIS PINS. Live: the route's `updated` is the rows it changed (two of
 * four ids: one belongs to another tenant, one does not exist), and 0 when
 * none are. Source: the page derives the toast from `updated`, says "N of M"
 * when they differ, and is destructive when nothing changed.
 *
 * Run: DATABASE_URL=… npx tsx tests/bulk-alert-toasts-report-the-count.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 8 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID(), tenantB = randomUUID();
const ada = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const post = async (path: string, body: unknown) => {
    const res = await fetch(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" }, body: JSON.stringify(body) });
    return { status: res.status, json: await res.json().catch(() => null) as any };
  };

  try {
    for (const [t, n] of [[tenantA, "A"], [tenantB, "B"]] as const) {
      await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `bulk-${n}-${S}`, `${n}-${S}@example.test`]);
    }
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const mk = async (tenant: string) => {
      const id = randomUUID();
      await pool.query(`INSERT INTO alerts (id, tenant_id, title, severity, category, status) VALUES ($1,$2,$3,'medium','other','new')`, [id, tenant, `bulk ${S}`]);
      return id;
    };
    const a1 = await mk(tenantA), a2 = await mk(tenantA), b1 = await mk(tenantB), ghost = randomUUID();

    console.log("\n=== 1. updated is the rows the server changed, not the ids it was sent ===");
    const r = await post(`/api/alerts/bulk/acknowledge`, { alertIds: [a1, a2, b1, ghost] });
    ok(r.status === 200 && r.json?.updated === 2, `four ids sent (two mine, one another tenant's, one nonexistent) → updated: 2  [got ${r.status}, ${JSON.stringify(r.json?.updated)}]`);
    const st = await pool.query(`SELECT id, status FROM alerts WHERE id = ANY($1)`, [[a1, a2, b1]]);
    ok(st.rows.filter((x) => x.status === "acknowledged").map((x) => x.id).sort().join() === [a1, a2].sort().join(), "…exactly my two are acknowledged; the other tenant's is untouched");
    const none = await post(`/api/alerts/bulk/close`, { alertIds: [b1, ghost] });
    ok(none.status === 200 && none.json?.updated === 0, `nothing of mine selected → updated: 0 (the value the old toast turned into the selection size)  [got ${JSON.stringify(none.json?.updated)}]`);

    console.log("\n=== 2. source ===");
    const page = read("client/src/pages/siem-alerts.tsx");
    ok(/const bulkOutcome = \(verb: string, data: any, requested: number\) => \{\s*const n = Number\(data\?\.updated \?\? 0\);/.test(page), "the toast is derived from the server's `updated` (?? not ||)");
    ok(/if \(n === 0\) return \{ title: `No alerts \$\{verb\}`, description: `None of the \$\{requested\} selected[^`]*`, variant: "destructive" as const \};/.test(page), "…0 updated is not a success");
    ok(/if \(n < requested\) return \{ title: `\$\{verb\[0\]\.toUpperCase\(\)\}\$\{verb\.slice\(1\)\} \$\{n\} of \$\{requested\} alerts`/.test(page), "…fewer than selected says N of M");
    for (const v of ["acknowledged", "closed", "escalated"]) ok(new RegExp(`toast\\(bulkOutcome\\("${v}", data, selectedAlertIds\\.size\\)\\);`).test(page), `bulk ${v} uses it`);
    ok(!/data\?\.updated \|\| selectedAlertIds\.size/.test(page), "the `updated || size` fallback is gone");
    const readme = read("README.md");
    ok(/bulk toasts report the server's count/.test(readme), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    await purgeTenant(pool, tenantB);
    const res = await tenantResidue(pool, tenantA);
    const resB = await tenantResidue(pool, tenantB);
    console.log("\n=== 3. nothing leaked ===");
    ok(res.total === 0 && resB.total === 0, `the scratch tenants are gone  [residue ${res.total}/${resB.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  bulk-alert-toasts-report-the-count: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
