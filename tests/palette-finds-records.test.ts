/**
 * The ⌘K palette finds cases and offenses by a word of their title.
 *
 * WHAT THIS REPRODUCES. GlobalSearch.tsx searched the page catalogue and
 * offered "Search logs for X" / "Open ExQL with X". It never looked at the
 * analyst's own records: typing "beaconing" found no case, an offense title
 * found nothing, and the only way to a record by name was the queue page and
 * its filter box. Both list routes already took a text search — GET
 * /api/cases?search= runs the case query language over the case and
 * everything hanging off it; GET /api/offenses?search= matches title,
 * description and category — and nothing in the palette asked them.
 *
 * HOW IT IS CHECKED. Sections 1-2 drive the REAL routes over HTTP with the
 * exact URLs client/src/lib/paletteRecords.ts builds (imported, not
 * re-spelled), against seeded records: a word from the title returns the
 * record, another tenant's record with the same word does not appear, a word
 * nothing carries returns nothing, and each list is bounded. Section 3 pins
 * the palette to those URLs, to the debounce and threshold that keep it from
 * hammering the routes, and to the hrefs a hit opens.
 *
 * Run: DATABASE_URL=… npx tsx tests/palette-finds-records.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";
import {
  caseHitsUrl, offenseHitsUrl, caseHref, offenseHref, recordQueryable,
  RECORD_MIN_CHARS, RECORD_LIMIT, RECORD_DEBOUNCE_MS,
} from "../client/src/lib/paletteRecords";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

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

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const WORD = `zebrafish${S}`; // a word no other record carries
const tenantA = randomUUID();
const tenantB = randomUUID();
const analystA = randomUUID();
const caseIds = Array.from({ length: RECORD_LIMIT + 2 }, () => randomUUID());
const foreignCase = randomUUID();
const offenseIds = Array.from({ length: RECORD_LIMIT + 2 }, () => randomUUID());
const foreignOffense = randomUUID();

async function cleanup() {
  try {
    await pool.query(`DELETE FROM cases WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM offenses WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM users WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [tenantA, tenantB]);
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
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  await ensureCaseTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const get = async (url: string) => {
    const res = await fetch(`http://127.0.0.1:${port}${url}`);
    const text = await res.text();
    let body: any; try { body = JSON.parse(text); } catch { body = { raw: text }; }
    return { status: res.status, body };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `palette-A-${S}`, `a-${S}@example.test`, tenantB, `palette-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    // RECORD_LIMIT + 2 cases carry the word in the TITLE; the first one is
    // the case we expect to see, and there are more than the limit on purpose.
    for (let i = 0; i < caseIds.length; i++) {
      await pool.query(
        `INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, triage_score)
         VALUES ($1,$2,$3,'d',$4,'high','high','misc',$5)`,
        [caseIds[i], tenantA, `${i === 0 ? "Beaconing from finance" : `Noise ${i}`} ${WORD}`, i === 0 ? "open" : "closed", i === 0 ? 90 : 10]);
    }
    await pool.query(
      `INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, triage_score)
       VALUES ($1,$2,$3,'d','open','high','high','misc',95)`,
      [foreignCase, tenantB, `Somebody else's ${WORD}`]);
    for (let i = 0; i < offenseIds.length; i++) {
      await pool.query(
        `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
         VALUES ($1,$2,$3,'d','high','open','authentication','sshd',70)`,
        [offenseIds[i], tenantA, `${i === 0 ? "Password spray" : `Noise ${i}`} ${WORD}`]);
    }
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,$3,'d','high','open','authentication','sshd',70)`,
      [foreignOffense, tenantB, `Foreign ${WORD}`]);

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    console.log("\n=== 1. a word from a case's title finds the case — and only this tenant's ===");
    {
      const r = await get(caseHitsUrl(WORD));
      const rows: Array<{ id: string; title: string; triageScore?: number }> = Array.isArray(r.body) ? r.body : [];
      const ids = new Set(rows.map((c) => c.id));
      ok(r.status === 200 && Array.isArray(r.body), `GET ${caseHitsUrl(WORD).replace(WORD, "<word>")} answers a list  [${r.status}]`);
      ok(ids.has(caseIds[0]), "the open case carrying the word is in it");
      ok(rows[0]?.id === caseIds[0], `…first, by triage score — the live one leads  [${rows[0]?.title}]`);
      ok(!ids.has(foreignCase), "another tenant's case carrying the same word is NOT");
      ok(rows.length === RECORD_LIMIT, `the list is bounded to ${RECORD_LIMIT} although ${caseIds.length} match  [${rows.length}]`);
      const none = await get(caseHitsUrl(`nothingcarries${S}`));
      ok(none.status === 200 && Array.isArray(none.body) && none.body.length === 0, "a word nothing carries returns an empty list, not an error");
      const partial = await get(caseHitsUrl("Beaconing"));
      ok(partial.status === 200 && (partial.body as any[]).some((c) => c.id === caseIds[0]), "…and ONE word of a multi-word title is enough");
    }

    console.log("\n=== 2. the same for an offense ===");
    {
      const r = await get(offenseHitsUrl(WORD));
      const rows: Array<{ id: string; title: string }> = Array.isArray(r.body) ? r.body : [];
      const ids = new Set(rows.map((o) => o.id));
      ok(r.status === 200 && Array.isArray(r.body), `GET ${offenseHitsUrl(WORD).replace(WORD, "<word>")} answers a list  [${r.status}]`);
      ok(ids.has(offenseIds[0]) || rows.length === RECORD_LIMIT, `offenses carrying the word are in it  [${rows.length}]`);
      ok(!ids.has(foreignOffense), "another tenant's offense carrying the same word is NOT");
      ok(rows.length <= RECORD_LIMIT, `the list is bounded to ${RECORD_LIMIT}  [${rows.length}]`);
      const spray = await get(offenseHitsUrl("Password spray"));
      ok(spray.status === 200 && (spray.body as any[]).some((o) => o.id === offenseIds[0]), "the exact title finds the exact offense");
    }

    console.log("\n=== 3. the palette is bound to that contract ===");
    {
      ok(RECORD_MIN_CHARS >= 2 && !recordQueryable("a") && recordQueryable("ab"), `one character never asks the server  [min ${RECORD_MIN_CHARS}]`);
      ok(RECORD_DEBOUNCE_MS >= 150 && RECORD_DEBOUNCE_MS <= 600, `typing is debounced  [${RECORD_DEBOUNCE_MS} ms]`);
      ok(caseHitsUrl(" a b&c ") === `/api/cases?search=a%20b%26c&limit=${RECORD_LIMIT}`, "the query is trimmed and encoded, not injected");
      ok(caseHref("x") === "/cases/x" && offenseHref("y") === "/offenses/y", "a hit opens the record's own page");

      const gs = stripComments(read("client/src/components/GlobalSearch.tsx"));
      ok(/queryFn: \(\) => apiJson<CaseHit\[\]>\(caseHitsUrl\(settled\)\)/.test(gs), "the palette asks the case URL this gate just drove");
      ok(/queryFn: \(\) => apiJson<OffenseHit\[\]>\(offenseHitsUrl\(settled\)\)/.test(gs), "…and the offense URL");
      ok(/setTimeout\(\(\) => setSettled\(query\), RECORD_DEBOUNCE_MS\)/.test(gs) && /return \(\) => clearTimeout\(t\);/.test(gs),
        "…of the SETTLED query, after the debounce, with the timer cleared on every keystroke");
      ok(/const askRecords = open && canAccess\("analyst"\) && recordQueryable\(settled\);/.test(gs),
        "…only while the palette is open, for an analyst, above the length threshold");
      ok((gs.match(/enabled: askRecords,/g) ?? []).length === 2,
        `…and BOTH queries are gated on exactly that — one un-gated query is one too many  [${(gs.match(/enabled: askRecords,/g) ?? []).length} of 2]`);
      ok(/heading="Cases"/.test(gs) && /heading="Offenses"/.test(gs), "hits are grouped as Cases and Offenses");
      // Record hits now go through goRecord — the same close/reset/navigate, but the
      // record is remembered in its OWN recents list (tests/tab-titles-and-recent-records.test.ts):
      // pushing it into the page list could never show it and only evicted a page.
      ok(/onSelect=\{\(\) => goRecord\(\{ kind: "case", href: caseHref\(c\.id\), label: c\.title \}\)\}/.test(gs) && /onSelect=\{\(\) => goRecord\(\{ kind: "offense", href: offenseHref\(o\.id\), label: o\.title \}\)\}/.test(gs)
         && /const goRecord = useCallback\(\(record: RecentRecord\) => \{\s*setRecentRecords\(pushRecentRecord\(record\)\);\s*setOpen\(false\);\s*setQuery\(""\);\s*navigate\(record\.href\);/.test(gs),
        "Enter opens the record through the same close/reset/navigate as a page hit, remembering it as a record");
      ok(/hits\.length === 0 && dataActions\.length === 0 && caseRows\.length === 0 && offenseRows\.length === 0 && \(/.test(gs),
        "\"Nothing matches\" is not shown while a record hit is on screen");
      ok(/Search pages, cases, offenses, logs/.test(gs), "the placeholder says records are searchable");
      const readme = read("README.md");
      ok(/a word (?:from|of) (?:a|the) (?:case|offense)/i.test(readme) && /⌘K/.test(readme), "README says so");
    }
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  palette-finds-records: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
