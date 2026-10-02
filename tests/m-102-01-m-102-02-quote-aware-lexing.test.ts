/**
 * M-102-01 / M-102-02 (Differential Hotfix Assessment, 2026-10-01, severity
 * Medium, evidence grade live-reproduced) — quote-aware lexing was
 * incomplete, and route-level control detection read raw, unmasked text.
 *
 * CC-02/M-101-01 taught the engine to mask a FOREIGN key's quoted span
 * before every colon-shortcut scan (`message:"source:evil"` no longer minted
 * a second, uninvited `source` filter) — but two other scans never got the
 * same treatment:
 *
 *   - parseTimeRange() matched its "last Nh/d/w", named-range, from/since/
 *     after/before/between regexes straight against the RAW query, before
 *     the base segment (and its quote-span table) even existed. A literal
 *     `message:"last 1h"` had its quoted text read as a real relative-time
 *     window: the window got applied, and the literal text vanished from
 *     the compiled query.
 *   - The base segment's generic `field = value` / `field contains value` /
 *     bare `field=value` scans also read straight from `baseSegment` with no
 *     masking at all — `message:"level = error"` and
 *     `message:"user contains admin"` each minted a second, uninvited
 *     filter from text sitting inside message's own quotes.
 *
 * Separately, server/routes.ts's own control-presence checks — whether a
 * typed ExQL query already carries a Level filter, and whether it already
 * carries a time bound (so the route knows whether to inject the Level/Time
 * Range dropdowns) — had the identical defect one layer up: raw regex over
 * the unmasked exqlQuery, recognizing only a bare `after`/`before` and a
 * numeric `last Nh/d/w/m` as "already bounded", not `since:YYYY-MM-DD` (the
 * colon shortcut) or a named range (`today`, `last week`, …).
 *
 * THE FIX:
 *   - server/exqlEngine.ts: parseTimeRange() now matches every one of its
 *     time-token regexes against a quote-masked copy of the query
 *     (maskQuotedLiterals, position-preserving) and removes the match from
 *     the real string BY POSITION, never by `.replace(text, "")`. The base
 *     segment's OR-split, comparison (`=`/`!=`/`>`/`<`), text-operator
 *     (`contains`/`starts_with`/…) and unknown `field=value` scans now all
 *     run against `maskForeignQuotedSpans([])` (every quoted key:value span
 *     masked — none of these scans has an "own key" to exempt).
 *   - server/routes.ts: the Level-dropdown presence check and the two
 *     time-bound-injection guards now call exqlEngine's
 *     queryHasExplicitTimeToken()/a masked copy of exqlQuery instead of
 *     testing the raw string — asking the REAL parser whether a bound
 *     exists, rather than re-guessing a shorter pattern list that can drift
 *     out of sync with it.
 *
 * Part A drives parseExQLQuery() directly. Part B drives the real POST
 * /api/logs/ai-search route over HTTP to prove the route-level guards it
 * owns are quote-aware and recognize since:/named ranges too.
 *
 * Run: DATABASE_URL=… npx tsx tests/m-102-01-m-102-02-quote-aware-lexing.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — Part B of this gate drives the real route against a real database.");
  process.exit(1);
}
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = (await import("node:crypto")).randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, label: string): void {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ✗ FAIL: ${label}`); }
}

const { parseExQLQuery } = await import("../server/exqlEngine");

function filtersOf(query: string): { field: string; operator: string; value: string }[] {
  const parsed: any = parseExQLQuery(query);
  return (parsed.filters ?? []).map((f: any) => ({ field: f.field, operator: f.operator, value: f.value }));
}
function timeRangeOf(query: string): { start?: Date; end?: Date } | undefined {
  return (parseExQLQuery(query) as any).timeRange;
}

const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;
const S = randomUUID().slice(0, 8);
const tenantId = randomUUID();
const userId = randomUUID();

async function cleanup() {
  try { await purgeTenant(pool as any, tenantId); } catch { /* best effort */ }
  try { await pool.query(`DELETE FROM users WHERE id = $1`, [userId]); } catch { /* best effort */ }
}

async function main() {
  console.log("=== Part A: parseExQLQuery() — exqlEngine.ts, no network ===");

  console.log("\n--- M-102-01a: a quoted comparison/text-operator literal mints no second filter ---");
  {
    const fs = filtersOf(`logs message:"level = error"`);
    ok(fs.length === 1, `exactly one filter for message:"level = error" (got ${fs.length}: ${JSON.stringify(fs)})`);
    ok(fs[0]?.field === "message" && fs[0]?.operator === "contains" && fs[0]?.value === "level = error",
      `the one filter is message contains "level = error", full literal text (got ${JSON.stringify(fs[0])})`);
  }
  {
    const fs = filtersOf(`logs message:"user contains admin"`);
    ok(fs.length === 1, `exactly one filter for message:"user contains admin" (got ${fs.length}: ${JSON.stringify(fs)})`);
    ok(fs[0]?.field === "message" && fs[0]?.operator === "contains" && fs[0]?.value === "user contains admin",
      `the one filter is message contains "user contains admin", full literal text (got ${JSON.stringify(fs[0])})`);
  }
  {
    // The unrecognized-field `field=value` fallback (EventID=4625 style) must
    // also not fire on a quoted KV-shaped literal.
    const fs = filtersOf(`logs message:"EventID=4625"`);
    ok(fs.length === 1 && fs[0]?.value === "EventID=4625",
      `message:"EventID=4625" stays ONE message-contains filter, not also an unrecognized-field match (got ${JSON.stringify(fs)})`);
  }

  console.log("\n--- M-102-01a control: comparison/text operators OUTSIDE quotes still resolve ---");
  {
    const fs = filtersOf(`logs level = error`);
    ok(fs.some((f) => f.field === "level" && f.operator === "=" && f.value === "error"),
      `a real, unquoted "level = error" still compiles to a level filter (got ${JSON.stringify(fs)})`);
  }
  {
    const fs = filtersOf(`logs user contains admin`);
    ok(fs.some((f) => f.field === "user" && f.operator === "contains" && f.value === "admin"),
      `a real, unquoted "user contains admin" still compiles to a user filter (got ${JSON.stringify(fs)})`);
  }
  {
    const fs = filtersOf(`logs message:"level = error" level = warn`);
    const levelFilters = fs.filter((f) => f.field === "level");
    ok(levelFilters.length === 1 && levelFilters[0].value === "warn",
      `a real level filter OUTSIDE the quotes still resolves even while an identical-looking string sits inside message's quotes (got ${JSON.stringify(fs)})`);
  }

  console.log("\n--- M-102-01b: a quoted relative-time literal sets no time window ---");
  {
    const tr = timeRangeOf(`logs message:"last 1h"`);
    ok(!tr?.start && !tr?.end, `message:"last 1h" sets NO time window (got ${JSON.stringify(tr)})`);
    const fs = filtersOf(`logs message:"last 1h"`);
    ok(fs.length === 1 && fs[0]?.value === "last 1h",
      `…and the message filter keeps "last 1h" as its full, untouched literal text (got ${JSON.stringify(fs)})`);
  }
  {
    const tr = timeRangeOf(`logs message:"today"`);
    ok(!tr?.start && !tr?.end, `message:"today" (a named range, quoted) sets NO time window (got ${JSON.stringify(tr)})`);
  }
  {
    const tr = timeRangeOf(`logs message:"since 2026-01-01"`);
    ok(!tr?.start && !tr?.end, `message:"since 2026-01-01" sets NO time window (got ${JSON.stringify(tr)})`);
  }

  console.log("\n--- M-102-01b control: the SAME time tokens, unquoted, still parse for real ---");
  {
    const tr = timeRangeOf(`logs last 1h`);
    ok(!!tr?.start && !!tr?.end, `an unquoted "last 1h" still sets a real time window (got ${JSON.stringify(tr)})`);
  }
  {
    const tr = timeRangeOf(`logs today`);
    ok(!!tr?.start && !!tr?.end, `an unquoted "today" (named range) still sets a real time window (got ${JSON.stringify(tr)})`);
  }
  {
    const tr = timeRangeOf(`logs message:"last 1h" last 7d`);
    ok(!!tr?.start && !!tr?.end, `a REAL "last 7d" outside the quotes still resolves even while "last 1h" sits inside message's quotes (got ${JSON.stringify(tr)})`);
    // 7 days, not 1 hour — proves the resolved window came from the real token, not the quoted one.
    const ms = tr!.end!.getTime() - tr!.start!.getTime();
    ok(ms > 6 * 86400000, `…and the window is ~7 days (${ms}ms), not the quoted 1 hour`);
  }

  console.log("\n=== Part B: route-level control detection — server/routes.ts, real HTTP, real DB ===");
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
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, `m10201-${S}`, `m10201-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role, is_active) VALUES ($1,$2,'A','B',$3,'analyst',true)`,
      [userId, `m10201-user-${S}@example.test`, tenantId]);
    SESSION = { nativeUserId: userId, loginAt: Date.now() };

    async function search(body: Record<string, unknown>) {
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }

    console.log("\n--- M-102-02a: a quoted 'level:' inside message no longer blinds the Level-dropdown guard ---");
    {
      const { status, body } = await search({ query: `logs ${S}-MARKER message:"level:error"`, logLevel: "warn" });
      ok(status === 200, `the search succeeds (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      ok(/(^|\s)level:warn(\s|$)/i.test(body.exqlQuery ?? ""),
        `the REAL Level dropdown (warn) is injected even though "level:error" sits inside message's quotes (got "${body.exqlQuery}")`);
      ok(String(body.exqlQuery ?? "").includes('message:"level:error"'),
        `…and the quoted literal survives untouched (got "${body.exqlQuery}")`);
    }

    console.log("\n--- M-102-02b: since: (colon shortcut) counts as the query's own time token ---");
    {
      const { body } = await search({ query: `logs ${S}-MARKER since:2026-01-01`, timeRange: "7d" });
      ok(!/\blast\s+7d\b/i.test(body.exqlQuery ?? ""),
        `the Time Range dropdown's "last 7d" is NOT layered on top of an explicit since: bound (got "${body.exqlQuery}")`);
      ok(/since:2026-01-01/.test(body.exqlQuery ?? ""),
        `…and the analyst's own since: token survives untouched (got "${body.exqlQuery}")`);
    }

    console.log("\n--- M-102-02c: a named range (today/last week/…) counts as the query's own time token ---");
    {
      const { body } = await search({ query: `logs ${S}-MARKER today`, timeRange: "7d" });
      ok(!/\blast\s+7d\b/i.test(body.exqlQuery ?? ""),
        `the Time Range dropdown's "last 7d" is NOT layered on top of the named range "today" (got "${body.exqlQuery}")`);
    }

    console.log("\n--- M-102-02d: a quoted time-shaped literal is NOT mistaken for a real bound — the dropdown still applies ---");
    {
      const { body } = await search({ query: `logs message:"last 1h" ${S}-MARKER`, timeRange: "7d" });
      ok(/\blast\s+7d\b/i.test(body.exqlQuery ?? ""),
        `the Time Range dropdown's "last 7d" IS applied — the quoted "last 1h" text is not read as the query's own bound (got "${body.exqlQuery}")`);
      ok(String(body.exqlQuery ?? "").includes('message:"last 1h"'),
        `…and the quoted literal survives untouched (got "${body.exqlQuery}")`);
    }

    console.log("\n=== cleanup ===");
    await cleanup();
    const residue = await tenantResidue(pool as any, tenantId);
    ok(residue.total === 0, `no residue  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end();
  }

  console.log(`\n=== m-102-01-m-102-02-quote-aware-lexing: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
