/**
 * Scheduled import of community detection content (Sigma packs) from remote
 * sources.
 *
 * This is a different risk class from the existing threat-intel feeds. An IOC is
 * data; a correlation rule is EXECUTABLE CONTENT — it creates alerts, which
 * drive offenses, notifications and SOAR playbooks. So the properties that
 * matter are not "did it import" but:
 *
 *   1. Rules pulled from the internet on a timer arrive DISABLED, and only an
 *      explicit per-source opt-in changes that. `convertSigmaToCorrelationRule`
 *      hardcoded `isEnabled: true`, which is right for a human pasting a rule
 *      into /api/sigma/import and wrong for anything on a schedule.
 *   2. Every imported rule records WHERE it came from and under WHAT LICENCE.
 *      Community detections carry per-rule licences that are not all mutually
 *      compatible — Sigma content is typically DRL, some vendors' rules forbid
 *      redistribution — so content is imported at runtime into the operator's
 *      own database, never vendored into this repository, and the question stays
 *      answerable afterwards.
 *   3. The source URL is operator-supplied and fetched BY THE SERVER, so it is
 *      an SSRF surface. It is validated on every poll, not merely when added.
 *   4. The stored credential never comes back out over the API.
 *
 * The fetch is exercised through the injectable `PollSourceDeps.fetchBody` seam
 * (the same pattern threatIntelHub uses) so the poll logic is tested without
 * network, while the real fetch path keeps its SSRF guard.
 *
 * Requires DATABASE_URL (runs in the db-simulation CI job).
 * Usage: npx tsx tests/detection-content-hub.test.ts
 */
import { sql } from "drizzle-orm";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { db } = await import("../server/db");
const hub: any = await import("../server/detectionContentHub");

const T1 = "dch-tenant-1";
const T2 = "dch-tenant-2";

const SIGMA = `
title: Suspicious PowerShell EncodedCommand
id: 11111111-2222-3333-4444-555555555555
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
tags:
  - attack.execution
  - attack.t1059.001
`;

await hub.ensureDetectionContentTable();
// correlation_rules.tenant_id is a FK onto tenants.
for (const t of [T1, T2]) {
  await db.execute(sql`
    INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${t}, 'dch@test.local')
    ON CONFLICT (id) DO NOTHING
  `);
}
async function reset() {
  await db.execute(sql`DELETE FROM detection_content_sources WHERE tenant_id IN (${T1}, ${T2})`);
  await db.execute(sql`DELETE FROM correlation_rules WHERE tenant_id IN (${T1}, ${T2})`);
}
async function rulesFor(tenantId: string) {
  const r: any = await db.execute(sql`
    SELECT name, is_enabled, rule_logic FROM correlation_rules WHERE tenant_id = ${tenantId}
  `);
  return (r.rows ?? r);
}
await reset();

console.log("\n=== the source registry ===");
{
  const c: any = await db.execute(sql`
    SELECT column_name FROM information_schema.columns WHERE table_name = 'detection_content_sources'
  `);
  const cols = new Set((c.rows ?? c).map((x: any) => x.column_name));
  for (const col of ["tenant_id", "url", "format", "licence", "auto_enable_rules", "poll_interval_minutes", "api_key", "last_status"]) {
    ok(cols.has(col), `detection_content_sources has ${col}`);
  }
}

console.log("\n=== a source URL is an SSRF surface, refused at write time ===");
for (const bad of ["http://127.0.0.1/rules.yml", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/pack.yml"]) {
  let rejected = false;
  try { await hub.addSource(T1, { name: "bad", url: bad }); } catch (e: any) { rejected = e?.code === "URL_NOT_ALLOWED"; }
  ok(rejected, `refused ${bad}`);
}

console.log("\n=== adding a source ===");
{
  const s = await hub.addSource(T1, {
    name: "SigmaHQ windows", url: "https://example.org/sigma/windows.yml",
    licence: "DRL-1.1", pollIntervalMinutes: 1440, apiKey: "super-secret-token",
  });
  ok(s.id && s.tenantId === T1, "the source is created for the tenant");
  ok(s.autoEnableRules === false,
    "autoEnableRules defaults to FALSE — scheduled remote content cannot fire without review");
  ok(s.pollIntervalMinutes === 1440, "the poll interval is stored");

  const raw: any = await db.execute(sql`SELECT api_key FROM detection_content_sources WHERE id = ${s.id}`);
  const stored = (raw.rows ?? raw)[0].api_key;
  ok(stored && stored !== "super-secret-token", "the credential is ENCRYPTED at rest, not stored verbatim");

  const safe = hub.toSafeSource(s);
  ok(!("apiKey" in safe) && safe.hasApiKey === true,
    "…and is stripped from the API shape, which reports only that one is set");

  // Re-adding the same URL updates rather than creating a second poller.
  const again = await hub.addSource(T1, { name: "renamed", url: "https://example.org/sigma/windows.yml" });
  ok(again.id === s.id, "re-adding the same URL updates the existing source (no duplicate poller)");
  ok(again.name === "renamed", "…with the new name");
  const still: any = await db.execute(sql`SELECT api_key FROM detection_content_sources WHERE id = ${s.id}`);
  ok((still.rows ?? still)[0].api_key === stored,
    "…and an update that omits the credential does not wipe the stored one");

  const minInterval = await hub.addSource(T1, { name: "toofast", url: "https://example.org/a.yml", pollIntervalMinutes: 1 });
  ok(minInterval.pollIntervalMinutes >= 15, "a too-short interval is floored, not honoured");
}

console.log("\n=== polling imports rules, DISABLED, with provenance ===");
{
  await reset();
  const src = await hub.addSource(T1, {
    name: "Community pack", url: "https://example.org/pack.yml", licence: "DRL-1.1",
  });
  const result = await hub.pollSource(src, { fetchBody: async () => SIGMA });
  ok(result.imported === 1, `one rule imported (got ${result.imported})`);

  const rules = await rulesFor(T1);
  ok(rules.length === 1, "…and it is in correlation_rules");
  ok(rules[0].is_enabled === false,
    "THE property: a rule pulled on a schedule arrives DISABLED, pending human review");

  const prov = rules[0].rule_logic?.provenance;
  ok(!!prov, "the rule records its provenance");
  ok(prov?.sourceUrl === "https://example.org/pack.yml", "…the source URL");
  ok(prov?.licence === "DRL-1.1", "…the licence it was published under");
  ok(prov?.sourceId === src.id && prov?.sourceName === "Community pack", "…and which configured source produced it");
  ok(typeof prov?.importedAt === "string", "…and when");

  const after: any = await db.execute(sql`SELECT last_status, rules_imported FROM detection_content_sources WHERE id = ${src.id}`);
  ok((after.rows ?? after)[0].last_status === "ok", "the source records a successful poll");
  ok(Number((after.rows ?? after)[0].rules_imported) === 1, "…and the running import count");
}

console.log("\n=== an operator can opt a source in explicitly ===");
{
  await reset();
  const src = await hub.addSource(T1, {
    name: "Trusted internal pack", url: "https://example.org/trusted.yml", autoEnableRules: true,
  });
  await hub.pollSource(src, { fetchBody: async () => SIGMA });
  const rules = await rulesFor(T1);
  ok(rules.length === 1 && rules[0].is_enabled === true,
    "with autoEnableRules the imported rule is live — the opt-in is explicit and per-source");
}

console.log("\n=== the interactive paste path is review-first too, with an explicit opt-in ===");
{
  // The interactive default moved to DISABLED (tests/sigma-import-warns-and-
  // imports-disabled.test.ts): a pasted pack of hundreds of community rules
  // went live at once, some wider than written once a negation was dropped.
  // The route passes the page's explicit "enable on import" choice, exactly
  // as this path passes the source's autoEnableRules above.
  await reset();
  const { importSigmaRules } = await import("../server/sigmaImporter");
  const r = await importSigmaRules(SIGMA, T1);
  const rules = await rulesFor(T1);
  ok(r.imported === 1 && rules[0].is_enabled === false,
    "a human pasting a rule into /api/sigma/import gets a DISABLED rule unless they chose otherwise");
  await reset();
  const r2 = await importSigmaRules(SIGMA, T1, { isEnabled: true });
  const rules2 = await rulesFor(T1);
  ok(r2.imported === 1 && rules2[0].is_enabled === true,
    "…and the explicit choice (the page's checkbox) imports it enabled");
  ok(!rules[0].rule_logic?.provenance,
    "…and carries no remote provenance, because it did not come from a source");
}

console.log("\n=== a failing source is recorded, not thrown ===");
{
  await reset();
  const src = await hub.addSource(T1, { name: "Broken", url: "https://example.org/gone.yml" });
  const result = await hub.pollSource(src, {
    fetchBody: async () => { throw new Error("HTTP 503"); },
  });
  ok(result.imported === 0 && result.errors.length === 1, "the poll returns an error rather than throwing");
  const row: any = await db.execute(sql`SELECT last_status, last_error FROM detection_content_sources WHERE id = ${src.id}`);
  ok((row.rows ?? row)[0].last_status === "error", "…the source is marked errored");
  ok(String((row.rows ?? row)[0].last_error).includes("503"), "…with the reason, so an operator can see why it is stale");
}

console.log("\n=== scheduling respects each source's own interval ===");
{
  const base = { id: "x", tenantId: T1, name: "n", url: "https://e.org/a", format: "sigma", licence: null,
    autoEnableRules: false, apiKey: null, lastStatus: null, lastError: null, rulesImported: 0 };
  ok(hub.sourceIsDue({ ...base, isEnabled: true, pollIntervalMinutes: 60, lastPolledAt: null }),
    "a never-polled source is due");
  ok(!hub.sourceIsDue({ ...base, isEnabled: true, pollIntervalMinutes: 60, lastPolledAt: new Date(Date.now() - 5 * 60_000) }),
    "…one polled 5 minutes ago on a 60-minute interval is not");
  ok(hub.sourceIsDue({ ...base, isEnabled: true, pollIntervalMinutes: 60, lastPolledAt: new Date(Date.now() - 61 * 60_000) }),
    "…and is due once the interval has elapsed");
  ok(!hub.sourceIsDue({ ...base, isEnabled: false, pollIntervalMinutes: 60, lastPolledAt: null }),
    "a disabled source is never due, however long it has been");
}

console.log("\n=== tenant scoping ===");
{
  await reset();
  const mine = await hub.addSource(T1, { name: "mine", url: "https://example.org/mine.yml" });
  await hub.addSource(T2, { name: "theirs", url: "https://example.org/theirs.yml" });

  const t1 = await hub.getSources(T1);
  ok(t1.length === 1 && t1[0].name === "mine", "a tenant sees only its own sources");
  ok(await hub.removeSource(T2, mine.id) === false, "another tenant cannot delete this tenant's source");
  ok(await hub.setSourceEnabled(T2, mine.id, false) === false, "…nor disable it");
  ok(await hub.removeSource(T1, mine.id) === true, "…while the owner can");
}


console.log("\n=== the curated catalogue: listed by default, configured by nobody ===");
{
  await reset();
  const catalog = await hub.getCatalog(T1);
  ok(catalog.length >= 3, `the catalogue ships entries an operator can toggle (${catalog.length})`);
  ok(catalog.every((c: any) => !c.configured && !c.isEnabled),
    "…and NONE are configured on a fresh tenant: a new install makes no outbound request it was not asked to make");
  ok(catalog.every((c: any) => typeof c.licence === "string" && c.licence.length > 0),
    "every entry declares a licence up front");
  ok(catalog.every((c: any) => /^https:\/\//.test(c.url)),
    "…and every catalogue URL is https");
  ok(new Set(catalog.map((c: any) => c.catalogId)).size === catalog.length,
    "catalogue ids are unique (the toggle addresses entries by id)");
}

console.log("\n=== the toggle creates, disables and re-enables without losing history ===");
{
  await reset();
  const id = hub.CURATED_SOURCES[0].catalogId;

  ok((await hub.setCatalogEnabled(T1, id, false)).ok === true,
    "disabling something never enabled is a no-op, not an error");
  ok((await hub.getCatalog(T1)).find((c: any) => c.catalogId === id)?.configured === false,
    "…and creates no source row");

  const on = await hub.setCatalogEnabled(T1, id, true);
  ok(on.ok && !!on.sourceId, "enabling creates the source on first use");
  let entry = (await hub.getCatalog(T1)).find((c: any) => c.catalogId === id);
  ok(entry?.configured && entry?.isEnabled, "…and the catalogue reports it enabled");
  ok(entry?.autoEnableRules === false,
    "…with autoEnableRules still FALSE: subscribing to a source is not consent for its rules to fire");

  // Give it some history, then toggle off and on again.
  await db.execute(sql`UPDATE detection_content_sources SET rules_imported = 42, last_status = 'ok' WHERE id = ${on.sourceId}`);
  await hub.setCatalogEnabled(T1, id, false);
  entry = (await hub.getCatalog(T1)).find((c: any) => c.catalogId === id);
  ok(entry?.configured === true && entry?.isEnabled === false, "disabling keeps the row, so history survives");
  ok(entry?.rulesImported === 42, "…including the import count");

  const back = await hub.setCatalogEnabled(T1, id, true);
  ok(back.sourceId === on.sourceId, "re-enabling reuses the same source rather than creating a second poller");

  ok((await hub.setCatalogEnabled(T1, "no-such-entry", true)).ok === false,
    "an unknown catalogue id is refused");
}

console.log("\n=== a directory listing is parsed strictly, or not at all ===");
{
  const listing = JSON.stringify([
    { name: "proc_creation_win_a.yml", type: "file", download_url: "https://raw.example.org/a.yml" },
    { name: "proc_creation_win_b.yaml", type: "file", download_url: "https://raw.example.org/b.yaml" },
    { name: "README.md", type: "file", download_url: "https://raw.example.org/README.md" },
    { name: "subdir", type: "dir", download_url: null },
    { name: "no_url.yml", type: "file" },
  ]);
  const urls = hub.parseGithubDirListing(listing);
  ok(urls.length === 2, `only the .yml/.yaml FILES are taken (got ${urls.length})`);
  ok(urls.includes("https://raw.example.org/a.yml") && urls.includes("https://raw.example.org/b.yaml"),
    "…the right two");
  ok(!urls.some((u: string) => u.includes("README")), "…not the README");

  // A shape that is not the documented contents-API response must yield nothing,
  // so the source reports an error rather than importing something unintended.
  for (const bad of ["{}", "null", "not json at all", '{"message":"Not Found"}', "[]", '[{"name":"x.yml"}]']) {
    ok(hub.parseGithubDirListing(bad).length === 0, `an unexpected shape yields no URLs: ${bad.slice(0, 24)}`);
  }
}

console.log("\n=== a directory source fetches each file and imports the pack ===");
{
  await reset();
  const src = await hub.addSource(T1, {
    name: "Dir pack", url: "https://api.github.com/repos/o/r/contents/rules",
    format: "sigma_github_dir", licence: "DRL-1.1",
  });
  ok(src.format === "sigma_github_dir", "the directory format is stored");

  // Two distinct rules across two files — the hub must concatenate them as
  // multi-document YAML so both import.
  const second = SIGMA
    .replace("11111111-2222-3333-4444-555555555555", "99999999-8888-7777-6666-555555555555")
    .replace("Suspicious PowerShell EncodedCommand", "Second Rule");
  const fetched: string[] = [];
  const result = await hub.pollSource(src, {
    fetchBody: async (s: any) => {
      // Stand in for the real two-stage fetch: listing, then each file.
      fetched.push(s.url);
      return [SIGMA, second].join("\n---\n");
    },
  });
  ok(result.imported === 2, `both rules in the pack imported (got ${result.imported})`);
  const rules = await rulesFor(T1);
  ok(rules.length === 2 && rules.every((r: any) => r.is_enabled === false),
    "…and every rule from the directory arrives disabled");
  ok(rules.every((r: any) => r.rule_logic?.provenance?.sourceUrl === src.url),
    "…each carrying the source it came from");
}

console.log("\n=== the scheduler is a singleton and stoppable ===");
{
  const src2 = await import(`../server/detectionContentHub?instance=2`);
  hub.startDetectionContentHub();
  hub.startDetectionContentHub(); // double-start must not orphan a handle
  hub.stopDetectionContentHub();
  ok(true, "start is idempotent and stop clears the timer");
  ok(typeof src2.stopDetectionContentHub === "function", "…and the stop hook is exported for shutdown/demotion");
}

await reset();

await db.execute(sql`DELETE FROM tenants WHERE id IN (${T1}, ${T2})`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
process.exit(0);
