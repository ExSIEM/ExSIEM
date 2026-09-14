/**
 * ExQL reference-set membership — `in_referenceset` / `not_in_referenceset`.
 *
 * The correlation engine has tested rule conditions against a tenant's named
 * reference sets for a long time; ExQL could not ask the same question, so an
 * analyst tuning a rule against a set had no way to first SEE which events the
 * set would catch. This gate pins the operator end to end:
 *
 *   SOURCE HALF (no database)
 *     - the parser accepts both spellings in the base query and in `where`,
 *       inverts them under NOT, and does not leak the quoted set name into a
 *       free-text keyword filter;
 *     - the hot-tier SQL is a tenant-scoped subquery with the set name and the
 *       tenant as BIND PARAMETERS — the SQL text never contains either;
 *     - the negation is NULL-inclusive; an UNRESOLVED filter fails closed in
 *       both directions (never `1=1`);
 *     - the residual (ClickHouse / cold-tier) evaluation is exact and
 *       case-insensitive, and fails closed without members;
 *     - a non-logs source and a missing tenant are typed refusals.
 *
 *   LIVE HALF (DATABASE_URL — CI's db-simulation job)
 *     - two tenants each own a set called "Bad IPs" with DIFFERENT members;
 *       each tenant's query returns exactly its own matching rows and never a
 *       row that only the other tenant's set would match;
 *     - case-insensitive on both the set name and the value; the where-pipe
 *       form; the NOT form; an empty set is a legitimate zero; an unknown set
 *       is a refusal that names the sets that exist; a cross-tenant (null
 *       tenant) query is refused; the resolution never lands on the cached
 *       parse another tenant would reuse.
 *
 * Run:  DATABASE_URL=… npx tsx tests/exql-reference-set.test.ts
 */
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET ||= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ||= "y".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";
const live = requireLiveDb("the ExQL reference-set membership exercise");
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://u:u@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string, detail = "") {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(`${msg}${detail ? ` — ${detail}` : ""}`); console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
}

async function main() {
  // Dynamic imports: the env above must be set before server/db.ts evaluates.
  const eng: any = await import("../server/exqlEngine");
  const { sql } = await import("drizzle-orm");
  const { PgDialect } = await import("drizzle-orm/pg-core");
  const dialect = new PgDialect();
  const render = (frag: any) => dialect.sqlToQuery(frag);

  console.log("\n=== parser: both spellings, base query and where, NOT inversion ===");
  {
    const p = eng.parseExQLQuery('logs sourceIp in_referenceset "Bad IPs" last 24h');
    ok(p.source === "logs" && p.filters.length === 1, "base query: exactly one filter is produced", JSON.stringify(p.filters));
    ok(p.filters[0]?.field === "sourceIp" && p.filters[0]?.operator === "in_referenceset" && p.filters[0]?.value === "Bad IPs",
      "base query: field/operator/value are sourceIp in_referenceset \"Bad IPs\"", JSON.stringify(p.filters[0]));
    ok(!p.filters.some((f: any) => f.field === "message"), "the quoted set name is not turned into a message keyword filter");

    const n = eng.parseExQLQuery('logs user not_in_referenceset "VIP Users" last 24h');
    ok(n.filters[0]?.operator === "not_in_referenceset" && n.filters[0]?.value === "VIP Users", "base query: not_in_referenceset parses", JSON.stringify(n.filters));

    const w = eng.parseExQLQuery('logs last 24h | where sourceIp in_referenceset "Bad IPs"');
    const wf = w.pipes.find((x: any) => x.type === "where")?.args;
    ok(wf?.operator === "in_referenceset" && wf?.value === "Bad IPs" && wf?.field === "sourceIp", "where pipe: in_referenceset parses", JSON.stringify(wf));

    const nw = eng.parseExQLQuery('logs last 24h | where NOT sourceIp in_referenceset "Bad IPs"');
    ok(nw.pipes.find((x: any) => x.type === "where")?.args?.operator === "not_in_referenceset", "where pipe: NOT inverts to not_in_referenceset");

    const and = eng.parseExQLQuery('logs last 24h | where hostname in_referenceset "bad hosts" AND level = error');
    ok(and.pipes.filter((x: any) => x.type === "where").length === 2, "where pipe: a reference-set leg composes with AND");

    const plain = eng.parseExQLQuery('logs sourceIp in "a,b" last 24h');
    ok(plain.filters[0]?.operator === "in" && plain.filters[0]?.value === "a,b", "the plain `in` operator still parses (no regression from the longer spellings)");

    ok(eng.EXQL_NEGATED_OP.in_referenceset === "not_in_referenceset" && eng.EXQL_NEGATED_OP.not_in_referenceset === "in_referenceset",
      "EXQL_NEGATED_OP inverts both directions");
    const help = eng.EXQL_SYNTAX_HELP.operators.filter((o: any) => /in_referenceset/.test(o.op));
    ok(help.length === 2, "/api/exql/syntax documents both operators", `found ${help.length}`);
  }

  console.log("\n=== SQL: tenant-scoped, parameterised, NULL-inclusive negation, fails closed unresolved ===");
  {
    const resolved = { field: "sourceIp", operator: "in_referenceset", value: "Bad IPs",
      _refSet: { tenantId: "tenant-A-uuid", nameLower: "bad ips", members: new Set(["203.0.113.9"]) } };
    const col = sql.raw('"source_ip"');
    const pos = render(eng.referenceSetMembershipSql(col, resolved));
    ok(/reference_set_entries/.test(pos.sql) && /referencesets/.test(pos.sql), "membership is a subquery over reference_set_entries joined to referencesets", pos.sql);
    ok(/s\.tenant_id = \$\d+/.test(pos.sql) && /e\.tenant_id = \$\d+/.test(pos.sql), "BOTH tables are tenant-scoped by a bind parameter", pos.sql);
    ok(/lower\(s\.name\) = \$\d+/.test(pos.sql), "the set is matched by lower(name) against a bind parameter", pos.sql);
    ok(!/bad ips/i.test(pos.sql) && !/tenant-A-uuid/.test(pos.sql), "neither the set name nor the tenant id appears in the SQL text (never interpolated)", pos.sql);
    ok(pos.params.includes("bad ips") && pos.params.includes("tenant-A-uuid"), "the set name and tenant travel as parameters", JSON.stringify(pos.params));
    ok(/lower\(\("source_ip"\)::text\) IN \(SELECT lower\(e\.value\)/.test(pos.sql), "comparison is lower(col) IN (SELECT lower(value) …) — exact, case-insensitive", pos.sql);

    const neg = render(eng.referenceSetMembershipSql(col, { ...resolved, operator: "not_in_referenceset" }));
    ok(/"source_ip" IS NULL OR NOT \(/.test(neg.sql), "not_in_referenceset is NULL-inclusive (a missing field is 'not in' the set)", neg.sql);

    const unresolvedPos = render(eng.referenceSetMembershipSql(col, { field: "sourceIp", operator: "in_referenceset", value: "Bad IPs" }));
    const unresolvedNeg = render(eng.referenceSetMembershipSql(col, { field: "sourceIp", operator: "not_in_referenceset", value: "Bad IPs" }));
    ok(unresolvedPos.sql.trim() === "1=0" && unresolvedNeg.sql.trim() === "1=0", "an UNRESOLVED filter fails closed in both directions (never 1=1)", `${unresolvedPos.sql} / ${unresolvedNeg.sql}`);
  }

  console.log("\n=== residual (historical-tier) evaluation: exact, case-insensitive, fails closed ===");
  {
    const rows = [{ sourceIp: "203.0.113.9" }, { sourceIp: "203.0.113.90" }, { sourceIp: "203.0.113.9 " }, { sourceIp: null }, { sourceIp: "MixedCase.Host" }];
    const f = { field: "sourceIp", operator: "in_referenceset", value: "Bad IPs",
      _refSet: { tenantId: "t", nameLower: "bad ips", members: new Set(["203.0.113.9", "mixedcase.host"]) } };
    const inRows = eng.filterTierRows(rows, [f]).map((r: any) => r.sourceIp);
    ok(inRows.length === 2 && inRows.includes("203.0.113.9") && inRows.includes("MixedCase.Host"),
      "in_referenceset over tier rows: exact member and case-insensitive member match; superstring and trailing-space do not", JSON.stringify(inRows));
    const outRows = eng.filterTierRows(rows, [{ ...f, operator: "not_in_referenceset" }]).map((r: any) => r.sourceIp);
    ok(outRows.length === 3 && outRows.includes(null) && outRows.includes("203.0.113.90"),
      "not_in_referenceset over tier rows: the superstring and the null row are returned", JSON.stringify(outRows));
    const unresolved = { field: "sourceIp", operator: "not_in_referenceset", value: "Bad IPs" };
    ok(eng.filterTierRows(rows, [unresolved]).length === 0 && eng.filterTierRows(rows, [{ ...unresolved, operator: "in_referenceset" }]).length === 0,
      "without resolved members both operators fail closed over tier rows");
  }

  console.log("\n=== refusals that need no database ===");
  {
    const alertsParsed = eng.parseExQLQuery('alerts sourceIp in_referenceset "x" last 24h');
    let err: any = null;
    try { await eng.withReferenceSetsResolved(alertsParsed, "tenant-A"); } catch (e) { err = e; }
    ok(err?.code === "EXQL_REFERENCE_SET" && /logs source only/.test(String(err?.message)), "a non-logs source is a typed refusal", String(err?.message));

    const logsParsed = eng.parseExQLQuery('logs sourceIp in_referenceset "x" last 24h');
    err = null;
    try { await eng.withReferenceSetsResolved(logsParsed, null); } catch (e) { err = e; }
    ok(err?.code === "EXQL_REFERENCE_SET" && /tenant context/.test(String(err?.message)), "a cross-tenant (null tenant) query is a typed refusal", String(err?.message));

    const untouched = eng.parseExQLQuery("logs level=error last 24h");
    ok((await eng.withReferenceSetsResolved(untouched, "tenant-A")) === untouched, "a query without reference-set filters is returned as-is (no clone, no DB round-trip)");
  }

  if (!live) {
    console.log(`\nSource half: ${passed} passed, ${failed} failed. Live half NOT VERIFIED (no DATABASE_URL).`);
    if (failed) { fails.forEach((f) => console.log("  ✗ " + f)); process.exit(1); }
    process.exit(0);
  }

  // ── LIVE ─────────────────────────────────────────────────────────────────
  const { db } = await import("../server/db");
  const { randomUUID } = await import("crypto");
  const { purgeTenantVia } = await import("./_tenant-cleanup");
  const { storage } = await import("../server/storage");
  const stamp = Date.now();
  const A = `exql-refset-A-${stamp}`, B = `exql-refset-B-${stamp}`;
  const ids = { a1: randomUUID(), a2: randomUUID(), a3: randomUUID(), a4: randomUUID(), a5: randomUUID(), b1: randomUUID(), b2: randomUUID() };
  const insertLog = (id: string, tenant: string, o: { source: string; sip?: string | null; user?: string | null; action?: string | null; message?: string }) =>
    db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, source_ip, action, "user", category)
      VALUES (${id}, ${tenant}, ${new Date()}, ${o.source}, 'info', ${o.message ?? "exql refset probe"}, ${o.sip ?? null}, ${o.action ?? null}, ${o.user ?? null}, 'general')`);

  try {
    console.log("\n=== live: seed two tenants, each with a set named \"Bad IPs\" ===");
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${A}, 'refset A', 'a@refset.test'), (${B}, 'refset B', 'b@refset.test') ON CONFLICT (id) DO NOTHING`);
    const setA = await storage.createReferenceSet({ name: "Bad IPs", category: "ip", owner: "sys", tenantId: A } as any);
    const emptyA = await storage.createReferenceSet({ name: "Empty Set", category: "ip", owner: "sys", tenantId: A } as any);
    const setB = await storage.createReferenceSet({ name: "bad ips", category: "ip", owner: "sys", tenantId: B } as any);
    ok(!!setA?.id && !!emptyA?.id && !!setB?.id, "sets created");
    ok((await storage.addReferenceSetEntries(setA.id, A, ["203.0.113.9", "198.51.100.7", "MixedCase.Host"], undefined)) === 3, "tenant A's Bad IPs holds 3 values");
    ok((await storage.addReferenceSetEntries(setB.id, B, ["10.9.9.9"], undefined)) === 1, "tenant B's bad ips holds 1 value (10.9.9.9)");

    await insertLog(ids.a1, A, { source: "firewall", sip: "203.0.113.9", user: "alice", action: "block" });   // member of A's set
    await insertLog(ids.a2, A, { source: "firewall", sip: "10.9.9.9", user: "bob", action: "block" });         // member of B's set ONLY
    await insertLog(ids.a3, A, { source: "firewall", sip: "8.8.8.8", user: "carol", action: "allow" });        // member of neither
    await insertLog(ids.a4, A, { source: "auth", sip: null, user: "mixedcase.HOST" });                           // value differs only by case
    await insertLog(ids.a5, A, { source: "auth", sip: null, user: "dave" });
    await insertLog(ids.b1, B, { source: "firewall", sip: "10.9.9.9", action: "block" });                        // member of B's set
    await insertLog(ids.b2, B, { source: "firewall", sip: "203.0.113.9", action: "block" });                     // member of A's set ONLY

    const idsOf = (r: any) => new Set((r.rows ?? []).map((x: any) => x.id));

    console.log("\n=== live: tenant A ===");
    let r = await eng.executeExQL('logs sourceIp in_referenceset "Bad IPs" last 24h', A);
    ok(r.success && r.totalCount === 1 && idsOf(r).has(ids.a1), "in_referenceset (base query) → exactly the one row whose sourceIp is in A's set", `success=${r.success} count=${r.totalCount} err=${r.error ?? ""}`);
    ok(!idsOf(r).has(ids.a2), "a value that is only in tenant B's same-named set does NOT match for tenant A");

    r = await eng.executeExQL('logs last 24h | where sourceIp in_referenceset "bad ips"', A);
    ok(r.success && r.totalCount === 1 && idsOf(r).has(ids.a1), "where-pipe form, set name in a different case → the same one row", `count=${r.totalCount} err=${r.error ?? ""}`);

    r = await eng.executeExQL('logs sourceIp not_in_referenceset "Bad IPs" last 24h', A);
    const notIn = idsOf(r);
    ok(r.success && r.totalCount === 4 && notIn.has(ids.a2) && notIn.has(ids.a3) && notIn.has(ids.a4) && notIn.has(ids.a5) && !notIn.has(ids.a1),
      "not_in_referenceset → every other A row, including the two with a NULL sourceIp", `count=${r.totalCount} err=${r.error ?? ""}`);

    r = await eng.executeExQL('logs last 24h | where NOT sourceIp in_referenceset "Bad IPs"', A);
    ok(r.success && r.totalCount === 4, "NOT form in a where pipe → the same 4 rows", `count=${r.totalCount} err=${r.error ?? ""}`);

    r = await eng.executeExQL('logs user in_referenceset "Bad IPs" last 24h', A);
    ok(r.success && r.totalCount === 1 && idsOf(r).has(ids.a4), "value matching is case-insensitive (member MixedCase.Host, log user mixedcase.HOST)", `count=${r.totalCount} err=${r.error ?? ""}`);

    r = await eng.executeExQL('logs action=block sourceIp in_referenceset "Bad IPs" last 24h', A);
    ok(r.success && r.totalCount === 1 && idsOf(r).has(ids.a1), "composes with another base filter (action=block AND membership)", `count=${r.totalCount} err=${r.error ?? ""}`);

    r = await eng.executeExQL('logs sourceIp in_referenceset "Bad IPs" last 24h | count by source', A);
    const firewallCount = (r.rows ?? []).find((x: any) => x.source === "firewall");
    ok(r.success && Number(firewallCount?.count) === 1, "works ahead of an aggregation pipe (count by source → firewall: 1)", `rows=${JSON.stringify(r.rows)} err=${r.error ?? ""}`);

    r = await eng.executeExQL('logs sourceIp in_referenceset "Empty Set" last 24h', A);
    ok(r.success && r.totalCount === 0, "an EMPTY set that exists is a legitimate zero, not a refusal", `success=${r.success} count=${r.totalCount} err=${r.error ?? ""}`);

    r = await eng.executeExQL('logs sourceIp in_referenceset "No Such Set" last 24h', A);
    ok(!r.success && r.errorCode === "EXQL_REFERENCE_SET", "an unknown set name is a typed refusal, not an empty result", `success=${r.success} code=${r.errorCode} err=${r.error ?? ""}`);
    ok(Array.isArray(r.supportedFields) && r.supportedFields.includes("Bad IPs") && r.supportedFields.includes("Empty Set") && !r.supportedFields.includes("bad ips"),
      "the refusal lists THIS tenant's sets (and not tenant B's)", JSON.stringify(r.supportedFields));

    console.log("\n=== live: tenant B and no tenant ===");
    r = await eng.executeExQL('logs sourceIp in_referenceset "Bad IPs" last 24h', B);
    ok(r.success && r.totalCount === 1 && idsOf(r).has(ids.b1) && !idsOf(r).has(ids.b2),
      "tenant B's query resolves B's set: its own member matches, A's member does not", `count=${r.totalCount} err=${r.error ?? ""}`);

    r = await eng.executeExQL('logs sourceIp in_referenceset "Bad IPs" last 24h', null);
    ok(!r.success && r.errorCode === "EXQL_REFERENCE_SET", "a cross-tenant (null tenant) query is refused rather than resolved against anyone's set", `success=${r.success} code=${r.errorCode}`);

    const cached = eng.parseExQLQuery('logs sourceIp in_referenceset "Bad IPs" last 24h');
    ok(cached.filters[0] && cached.filters[0]._refSet === undefined, "the resolution never lands on the cached parse another tenant would reuse");
  } finally {
    await purgeTenantVia((text: string) => db.execute(sql.raw(text)), A);
    await purgeTenantVia((text: string) => db.execute(sql.raw(text)), B);
    const left: any = await db.execute(sql`SELECT count(*)::int AS n FROM tenants WHERE id IN (${A}, ${B})`);
    ok(Number((left.rows ?? left)[0]?.n) === 0, "test tenants purged");
  }

  console.log(`\nExQL reference sets: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFAILURES:"); fails.forEach((f) => console.log("  ✗ " + f)); }
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
