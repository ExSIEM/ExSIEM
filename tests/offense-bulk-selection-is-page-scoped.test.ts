/**
 * The offense bulk selection is page-scoped, and bulk Close asks first.
 *
 * WHAT WAS WRONG. offenses.tsx kept selectedOffenseIds across page and
 * filter changes while its label read "N selected on this page", so an
 * analyst who ticked rows on page 1, paged on and ticked more, closed
 * offenses they could no longer see with one click on Close — and
 * POST /api/offenses/bulk/close is terminal: a closed offense cannot be
 * reopened. cases.tsx already clears its selection on the same changes.
 *
 * WHAT THIS PINS, live: bulk Close closes, and the single-offense route
 * then refuses to reopen what it closed — the reason the click asks
 * first. Source: the selection clears on page/search/status/severity
 * changes, and Close is inside a confirm() that says why.
 *
 * Run: DATABASE_URL=… npx tsx tests/offense-bulk-selection-is-page-scoped.test.ts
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

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 4 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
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
  const H = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" };
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, { method, headers: H, body: body === undefined ? undefined : JSON.stringify(body) });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, json };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `bulk-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const a = randomUUID(), b = randomUUID();
    for (const [id, title] of [[a, "A"], [b, "B"]] as const) {
      await pool.query(`INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, last_updated, created_at) VALUES ($1,$2,$3,'seeded','high','open','other','gate',now(),now())`, [id, tenantA, `Offense ${title} ${S}`]);
    }

    console.log("\n=== 1. bulk Close is terminal — which is why the click asks first ===");
    const closed = await call("POST", "/api/offenses/bulk/close", { offenseIds: [a] });
    ok(closed.status === 200 && Number(closed.json?.updated) === 1, `bulk Close closes the ticked offense  [got ${closed.status}, updated=${closed.json?.updated}]`);
    const reopen = await call("PATCH", `/api/offenses/${a}`, { status: "open" });
    const row = await pool.query(`SELECT status FROM offenses WHERE id = $1`, [a]);
    ok(reopen.status >= 400 || row.rows[0]?.status === "closed", `…and it cannot be reopened afterwards  [PATCH → ${reopen.status}, status=${row.rows[0]?.status}]`);
    ok(row.rows[0]?.status === "closed", `…the row stays closed  [got ${row.rows[0]?.status}]`);
    const other = await pool.query(`SELECT status FROM offenses WHERE id = $1`, [b]);
    ok(other.rows[0]?.status === "open", "…and the offense that was not ticked is untouched");

    console.log("\n=== 2. source ===");
    const page = read("client/src/pages/offenses.tsx");
    ok(/useEffect\(\(\) => \{ setSelectedOffenseIds\(new Set\(\)\); \}, \[offensePage, debouncedSearch, statusFilter, severityFilter\]\);/.test(page), "the selection clears on a page, search, status or severity change");
    ok(/`\$\{selectedOffenseIds\.size\} selected on this page`/.test(page), "…as the label has always claimed");
    ok(/onClick=\{\(\) => \{ if \(confirm\(`Close \$\{selectedOffenseIds\.size\} offense\$\{selectedOffenseIds\.size === 1 \? "" : "s"\}\? Closed offenses cannot be reopened\.`\)\) bulkClose\.mutate\(\); \}\}/.test(page), "bulk Close asks first and says why");
    ok(!/onClick=\{\(\) => bulkClose\.mutate\(\)\}/.test(page), "…and the one-click form is gone");
    const cases = read("client/src/pages/cases.tsx");
    ok(/useEffect\(\(\) => \{ setSelected\(new Set\(\)\); \}, \[casePage, debouncedSearch, statusFilter, priorityFilter, queueTab\]\);/.test(cases), "(the case queue keeps the same rule)");
    ok(/selection clears on a page or filter change/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 3. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  offense-bulk-selection-is-page-scoped: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
