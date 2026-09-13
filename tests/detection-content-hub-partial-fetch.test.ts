/**
 * Regression (Fault-injection R5): a scheduled detection-content pack whose
 * directory fetch PARTIALLY fails must not report a clean "ok".
 *
 * A `sigma_github_dir` source is a directory of independent rule files, each
 * pulled with its own HTTP GET. When some of those GETs fail (GitHub 403
 * rate-limit, a transient 5xx, an SSRF-rejected redirect) the pack used to be
 * silently truncated: fetchSourceBody swallowed the per-file failures with only
 * a debug log, returned just the rules it DID fetch, and pollSource recorded
 * last_status='ok' with a rules_imported count that looked complete. Detection
 * rules that SHOULD exist simply never got imported, and nothing surfaced it —
 * a silent partial import of executable detection content.
 *
 * The fix: fetchSourceBody returns { body, filesFetched, filesFailed, fetchErrors };
 * pollSource folds a non-zero filesFailed into result.errors so the poll is
 * marked 'partial' with the reason recorded — while the rules that DID fetch are
 * still imported (one bad file must not lose the rest of the pack).
 *
 * Requires DATABASE_URL (db-simulation CI job) and a high-entropy SESSION_SECRET.
 * Usage: npx tsx tests/detection-content-hub-partial-fetch.test.ts
 */
import { sql } from "drizzle-orm";


// `require` is not defined in an ES module: this line threw at import time, so
// this suite had never actually run once.
import { randomBytes as _randomBytes } from "node:crypto";
import { purgeTenantVia } from "./_tenant-cleanup";
process.env.SESSION_SECRET = process.env.SESSION_SECRET
  || _randomBytes(48).toString("hex");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { db } = await import("../server/db");
const hub: any = await import("../server/detectionContentHub");

const T1 = "dch-pf-tenant-1";

const SIGMA = `
title: Suspicious PowerShell EncodedCommand
id: 9a9a9a9a-1111-2222-3333-444444444444
status: experimental
description: Detects powershell -enc
author: community
level: high
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: '-enc '
  condition: selection
`;

await hub.ensureDetectionContentTable();
await db.execute(sql`
  INSERT INTO tenants (id, name, contact_email) VALUES (${T1}, ${T1}, 'dch-pf@test.local')
  ON CONFLICT (id) DO NOTHING
`);

async function reset() {
  await db.execute(sql`DELETE FROM detection_content_sources WHERE tenant_id = ${T1}`);
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id = ${T1}`);
}

console.log("\n=== a partially-failed directory fetch is reported PARTIAL, not OK ===");
{
  await reset();
  const src = await hub.addSource(T1, {
    name: "SigmaHQ dir pack", url: "https://example.org/dir", format: "sigma_github_dir", licence: "DRL-1.1",
  });

  // 4 files in the directory; 1 fetched fine, 3 failed (rate-limited / 5xx).
  // This is exactly what the real fetchSourceBody now returns from its loop.
  const result = await hub.pollSource(src, {
    fetchBody: async () => ({
      body: SIGMA,
      filesFetched: 1,
      filesFailed: 3,
      fetchErrors: [
        "https://example.org/dir/a.yml: HTTP 403",
        "https://example.org/dir/b.yml: HTTP 503",
        "https://example.org/dir/c.yml: HTTP 502",
      ],
    }),
  });

  // The one file that DID fetch is still imported — a bad file never loses the rest.
  ok(result.imported === 1, `the successfully-fetched rule is still imported (got ${result.imported})`);

  // THE property: the partial fetch is surfaced as an error, not swallowed.
  ok(
    Array.isArray(result.errors) && result.errors.some((e: string) => /could not be fetched|PARTIAL/i.test(e)),
    "the poll result surfaces the failed-file count as an error (import is PARTIAL)",
  );

  const row: any = await db.execute(sql`
    SELECT last_status, last_error FROM detection_content_sources WHERE id = ${src.id}
  `);
  const rec = (row.rows ?? row)[0];
  ok(rec.last_status === "partial",
    `the source is marked 'partial', NOT 'ok' — an operator can see the pack is incomplete (got '${rec.last_status}')`);
  ok(/could not be fetched|PARTIAL/i.test(String(rec.last_error)),
    "…with the reason recorded, so the missing detections are not invisible");
}

console.log("\n=== a fully-successful fetch (no failures) still reports OK ===");
{
  await reset();
  const src = await hub.addSource(T1, {
    name: "Clean pack", url: "https://example.org/clean", format: "sigma_github_dir", licence: "DRL-1.1",
  });
  // No failures: object form with filesFailed=0 (and the plain-string form both).
  const result = await hub.pollSource(src, {
    fetchBody: async () => ({ body: SIGMA, filesFetched: 1, filesFailed: 0, fetchErrors: [] }),
  });
  ok(result.imported === 1 && result.errors.length === 0, "a clean fetch imports with no errors");
  const row: any = await db.execute(sql`SELECT last_status FROM detection_content_sources WHERE id = ${src.id}`);
  ok((row.rows ?? row)[0].last_status === "ok", "…and the source records a clean 'ok' poll");
}

console.log("\n=== the string return shape (single-file source / test doubles) is unchanged ===");
{
  await reset();
  const src = await hub.addSource(T1, {
    name: "Single file", url: "https://example.org/one.yml", licence: "DRL-1.1",
  });
  const result = await hub.pollSource(src, { fetchBody: async () => SIGMA });
  ok(result.imported === 1 && result.errors.length === 0,
    "a plain-string fetch body still imports cleanly (back-compat with the string seam)");
  const row: any = await db.execute(sql`SELECT last_status FROM detection_content_sources WHERE id = ${src.id}`);
  ok((row.rows ?? row)[0].last_status === "ok", "…and reports 'ok'");
}

await reset();

console.log(`\n${passed} passed, ${failed} failed`);
// Own the cleanup: the tenant row and every per-tenant row its creation seeded
// (tools/run-tests.cjs named this file as leaving its tenant behind).
await purgeTenantVia((stmt) => db.execute(sql.raw(stmt)), T1);
process.exit(failed > 0 ? 1 : 0);
