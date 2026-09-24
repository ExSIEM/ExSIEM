/**
 * Searching a case finds what is IN the case, not just what is on its cover.
 *
 * WHAT THIS REPRODUCES. `GET /api/cases?search=` matched three columns: title,
 * description, id. None of those is what an analyst remembers. What they
 * remember is the comment where somebody wrote "escalated to IR", the evidence
 * record naming mimikatz, the filename of the .eml that started it, the answer
 * that came back from the asset owner, the Jira key on the ticket. All of it
 * was stored, none of it was reachable, so finding a case you half-remember
 * meant opening cases one at a time.
 *
 * THE LIVE HALF IS THE POINT. Every capability below is exercised by compiling
 * a real query and running it against a real Postgres holding a real case with
 * real children. Two defects were found that way and could not have been found
 * any other way:
 *
 *   • `created:<7d` split on the `<` instead of the `:`, failed to resolve
 *     "created:" as a field, and fell through to a free-text search for the
 *     literal string — which matched nothing and read as "no such case".
 *   • The relative age compiled to `(${n} || ' ' || ${unit})::interval` from
 *     two bound parameters. It ran without error and matched nothing.
 *
 * Both are the same class: a search that silently returns zero rows is worse
 * than one that errors, because the analyst believes it.
 *
 * Run: DATABASE_URL=… npx tsx tests/case-search.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

if (!requireLiveDb("case search")) process.exit(0);

const T = "casesearch-" + randomUUID().slice(0, 8);
const OTHER = "casesearch-x-" + randomUUID().slice(0, 8);

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { ensureCaseTables } = await import("../server/caseRoutes");
  const { buildCaseQuery, parseCaseQuery, relativeCutoff, MAX_TERMS } = await import("../server/caseQuery");
  const { CASE_QUERY_FIELDS, resolveCaseField, CASE_QUERY_TOKENS, CASE_IS_VALUES, CASE_HAS_VALUES } = await import("../shared/caseQueryFields");
  await ensureCaseTables();

  const uid = randomUUID(), otherUid = randomUUID();
  const hot = randomUUID(), cold = randomUUID(), foreign = randomUUID();

  // ── the fixture: one case that carries something in every child table ────
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, 'cs', 'cs@test'), (${OTHER}, 'cs-other', 'x@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO users (id, tenant_id, email, first_name, last_name, role)
    VALUES (${uid}, ${T}, ${"nia-" + T + "@test"}, 'Nia', 'Okoro', 'analyst'),
           (${otherUid}, ${OTHER}, ${"rhys-" + OTHER + "@test"}, 'Rhys', 'Okoro', 'analyst')`);
  await db.execute(sql`INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, assigned_to, tags, evidence_count, triage_score, created_at, sla_deadline)
    VALUES (${hot}, ${T}, 'Suspicious logon burst', 'many failures from one host', 'open', 'high', 'high', 'authentication', ${uid}, '["ransomware","vip"]'::jsonb, 3, 71, NOW() - INTERVAL '2 days', NOW() - INTERVAL '1 hour')`);
  await db.execute(sql`INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, tags, created_at)
    VALUES (${cold}, ${T}, 'Routine noise', 'nothing of interest', 'closed', 'low', 'low', 'misc', '["test"]'::jsonb, NOW() - INTERVAL '90 days')`);
  await db.execute(sql`INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, assigned_to)
    VALUES (${foreign}, ${OTHER}, 'Another tenant mimikatz case', 'not yours', 'open', 'high', 'high', 'malware', ${otherUid})`);
  await db.execute(sql`INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content)
    VALUES (${randomUUID()}, ${hot}, ${T}, 'comment', 'escalated to IR after powershell -enc seen on the host')`);
  await db.execute(sql`INSERT INTO case_evidence (id, case_id, tenant_id, evidence_type, title, description)
    VALUES (${randomUUID()}, ${hot}, ${T}, 'note', 'memory capture', 'mimikatz strings present in the dump')`);
  await db.execute(sql`INSERT INTO case_attachments (id, case_id, tenant_id, filename, original_name, storage_path)
    VALUES (${randomUUID()}, ${hot}, ${T}, 'stored', 'phish-original.eml', '/bucket/obj')`);
  await db.execute(sql`INSERT INTO case_info_requests (id, case_id, tenant_id, recipient, question, status, answer)
    VALUES (${randomUUID()}, ${hot}, ${T}, 'owner@test', 'Was that VPN session yours?', 'answered', 'No — access approved in error')`);
  await db.execute(sql`INSERT INTO case_ticket_links (id, tenant_id, case_id, provider, external_id, external_key)
    VALUES (${randomUUID()}, ${T}, ${hot}, 'jira', '10001', 'SEC-1042')`);

  /** Run a query as a member of tenant T and return the titles it found. */
  const find = async (q: string, tenantId = T, userId: string | null = uid): Promise<string[] | string> => {
    const b = buildCaseQuery(q, { tenantId, userId });
    if (b.errors.length) return `ERRORS: ${b.errors.join(" | ")}`;
    if (!b.where) return [];
    const r = await db.execute(sql`SELECT title FROM cases WHERE tenant_id = ${tenantId} AND (${b.where}) ORDER BY title`);
    return (r.rows as any[]).map((x) => String(x.title));
  };
  const finds = async (q: string, want: string) => {
    const got = await find(q);
    return Array.isArray(got) && got.length === 1 && got[0] === want;
  };

  console.log("\n=== 1. a bare word reaches every child of the case ===");
  {
    ok(await finds("powershell", "Suspicious logon burst"), "a word from a COMMENT finds the case");
    ok(await finds("mimikatz", "Suspicious logon burst"), "…from an EVIDENCE record");
    ok(await finds(".eml", "Suspicious logon burst"), "…from an ATTACHMENT filename");
    ok(await finds("VPN", "Suspicious logon burst"), "…from an INFORMATION REQUEST");
    ok(await finds("approved in error", "Suspicious logon burst"), "…from the ANSWER that came back");
    ok(await finds("SEC-1042", "Suspicious logon burst"), "…from the linked TICKET key");
    ok(await finds("ransomware", "Suspicious logon burst"), "…from a TAG");
    ok(await finds("authentication", "Suspicious logon burst"), "…from the category");
    ok(await finds('"escalated to IR"', "Suspicious logon burst"), "a quoted phrase is kept together");
    ok(await finds(hot.slice(0, 8), "Suspicious logon burst"), "an id prefix still works");
    ok(await finds("#" + hot.slice(0, 8), "Suspicious logon burst"), "…with or without the leading #");
  }

  console.log("\n=== 2. fields, comparisons, ages, negation, OR ===");
  {
    ok(await finds("status:open", "Suspicious logon burst"), "status:open");
    ok(await finds("severity>=high", "Suspicious logon burst"), "severity>=high keeps high and critical");
    ok(await finds("severity<high", "Routine noise"), "…and severity<high keeps the rest");
    ok(await finds("score>=70", "Suspicious logon burst"), "score>=70");
    ok(await finds("evidence>=3", "Suspicious logon burst"), "evidence>=3");
    ok(await finds("created:<7d", "Suspicious logon burst"), "created:<7d is the last week");
    ok(await finds("created:>30d", "Routine noise"), "…and created:>30d is older than a month");
    ok(await finds("created<7d", "Suspicious logon burst"), "the colon before a comparison is optional");
    ok(await finds("assignee:me", "Suspicious logon burst"), "assignee:me resolves the signed-in analyst");
    ok(await finds("assignee:Nia", "Suspicious logon burst"), "…and a person can be named instead");
    ok(await finds("assignee:none", "Routine noise"), "assignee:none is the unassigned queue");
    ok(await finds("-tag:test", "Suspicious logon burst"), "a `-` term excludes");
    ok(await finds("is:unassigned", "Routine noise"), "is:unassigned");
    ok(await finds("is:breached", "Suspicious logon burst"), "is:breached reads the live SLA predicate");
    ok(await finds("has:ticket", "Suspicious logon burst"), "has:ticket");
    ok(await finds("has:attachment", "Suspicious logon burst"), "has:attachment");
    ok(await finds("comment:powershell", "Suspicious logon burst"), "comment: scopes to the timeline");
    ok(await finds("evidencetext:mimikatz", "Suspicious logon burst"), "evidencetext: to the evidence");
    ok(await finds("file:.eml", "Suspicious logon burst"), "file: to the attachments");
    ok(await finds("answer:approved", "Suspicious logon burst"), "answer: to the replies");
    ok(await finds("ticket:jira", "Suspicious logon burst"), "ticket: to the link, by provider or key");

    const both = await find("status:open OR status:closed");
    ok(Array.isArray(both) && both.length === 2, `OR widens  [${Array.isArray(both) ? both.join(", ") : both}]`);
    const anded = await find("status:open severity>=high");
    ok(Array.isArray(anded) && anded.length === 1 && anded[0] === "Suspicious logon burst", "…and terms side by side narrow");
    const none = await find("status:open status:closed");
    ok(Array.isArray(none) && none.length === 0, "a contradiction returns nothing rather than everything");
  }

  console.log("\n=== 3. a refusal beats an empty result ===");
  {
    const typo = await find("assigne:me");
    ok(typeof typo === "string" && /Unknown field "assigne"/.test(typo),
      `a typo'd field is a named error, not a phrase that matches nothing  [${String(typo).slice(0, 70)}]`);
    const badStatus = await find("status:bogus");
    ok(typeof badStatus === "string" && /open, in_progress/.test(badStatus),
      "a bad enum value names the values that would work");
    const badSeverity = await find("severity>=nope");
    ok(typeof badSeverity === "string" && /low, medium, high, critical/.test(badSeverity), "…and so does a bad ordered value");
    const badDate = await find("created:<banana");
    ok(typeof badDate === "string" && /age like 7d/.test(badDate), "…and a bad age says what an age looks like");

    // The failure that started this: a query that silently matches nothing.
    ok(relativeCutoff("7d") !== null && relativeCutoff("24h") !== null && relativeCutoff("2w") !== null,
      "7d / 24h / 2w all parse to a real instant");
    ok(relativeCutoff("banana") === null && relativeCutoff("0d") === null && relativeCutoff("-3d") === null,
      "…and nonsense does not parse to `now`, which would match everything");
    const sevenDaysAgo = relativeCutoff("7d", Date.parse("2026-01-08T00:00:00Z"))!;
    ok(sevenDaysAgo.toISOString() === "2026-01-01T00:00:00.000Z",
      `the arithmetic is checkable  [${sevenDaysAgo.toISOString()}]`);
  }

  console.log("\n=== 4. a query cannot leave its tenant, or be injected ===");
  {
    const mine = await find("mimikatz");
    ok(Array.isArray(mine) && mine.length === 1 && mine[0] === "Suspicious logon burst",
      "the other tenant's mimikatz case is not in the results");
    const theirs = await find("mimikatz", OTHER, otherUid);
    ok(Array.isArray(theirs) && theirs.length === 1 && theirs[0] === "Another tenant mimikatz case",
      "…and that tenant sees only its own");
    // `Okoro` is the surname of a person in BOTH tenants.
    const byName = await find("assignee:Okoro");
    ok(Array.isArray(byName) && byName.length === 1 && byName[0] === "Suspicious logon burst",
      "a name shared across tenants still resolves to this tenant's case only");
    // NOTE, honestly: the assertion above passes with or without the tenant
    // predicate inside the user lookup, because the outer query is tenant-scoped
    // anyway — it cannot fail, so it is not the check. The predicate is
    // defence in depth (it stops one tenant's queue resolving names out of
    // another tenant's directory at all) and it is pinned where it lives.
    const q = stripComments(read("server/caseQuery.ts"));
    const userLookup = /SELECT u\.id FROM users u([\s\S]*?)\)\)`/.exec(q)?.[1] ?? "";
    ok(userLookup.length > 0 && /WHERE u\.tenant_id = \$\{ctx\.tenantId\}/.test(userLookup),
      "…and the directory lookup itself carries the tenant predicate");

    for (const nasty of ["'; DROP TABLE cases; --", "100% of", "a_b", "\\", "' OR '1'='1"]) {
      const r = await find(nasty);
      ok(Array.isArray(r), `a hostile value is bound, not interpreted  [${nasty.slice(0, 22)}]`);
    }
    const still = await db.execute(sql`SELECT count(*)::int AS n FROM cases WHERE tenant_id = ${T}`);
    ok(Number((still.rows[0] as any).n) === 2, "…and both cases are still there afterwards");

    ok(buildCaseQuery("", { tenantId: T }).where === null, "an empty query filters nothing rather than everything");
    // `me` is implemented in TWO places — `assignee:me` in userTerm and
    // `is:mine` in isTerm — and a proof that only exercises one of them is a
    // proof that the other can regress silently. Both, explicitly.
    ok((await find("is:mine", T, null) as string[]).length === 0,
      "`is:mine` with no signed-in user matches NOTHING, never the whole queue");
    ok((await find("assignee:me", T, null) as string[]).length === 0,
      "…and neither does `assignee:me`");
    const flood = parseCaseQuery(Array.from({ length: MAX_TERMS + 10 }, (_, i) => `t${i}`).join(" "));
    ok(flood.errors.some((e) => /Too many terms/.test(e)), `a flood of terms is refused at ${MAX_TERMS}`);
  }

  console.log("\n=== 5. one vocabulary, both halves ===");
  {
    const uncompilable: string[] = [];
    for (const f of CASE_QUERY_FIELDS) {
      const value = f.values?.[0]
        ?? (f.kind === "date" ? "7d" : f.kind === "number" ? "1" : f.kind === "user" ? "me" : "x");
      const b = buildCaseQuery(`${f.name}:${value}`, { tenantId: T, userId: uid });
      if (b.errors.length > 0 || !b.where) uncompilable.push(`${f.name} (${b.errors.join("; ") || "no predicate"})`);
    }
    ok(uncompilable.length === 0,
      `every catalogued field compiles${uncompilable.length ? ": " + uncompilable.join(", ") : ""}`);

    // …and every field the compiler knows is catalogued, so the help is
    // complete. Scoped to one function at a time: `isTerm`'s switch labels are
    // VALUES ("open", "mine"), not field names, and reading the file as one
    // blob flagged all ten of them.
    const compiled = stripComments(read("server/caseQuery.ts"));
    const bodyOf = (name: string): string => {
      const start = compiled.search(new RegExp(`^function ${name}\\b`, "m"));
      if (start < 0) return "";
      const end = compiled.indexOf("\n}", start);
      return end < 0 ? "" : compiled.slice(start, end + 2);
    };
    const labels = (body: string) => [...new Set([...body.matchAll(/case "([a-z_]+)":/g)].map((m) => m[1]))];

    const compileBody = bodyOf("compileTerm");
    ok(compileBody.length > 500, `compileTerm was located  [${compileBody.length} chars]`);
    const uncatalogued = labels(compileBody).filter((c) => !resolveCaseField(c));
    ok(uncatalogued.length === 0,
      `every field compileTerm handles is in the catalog${uncatalogued.length ? ": " + uncatalogued.join(", ") : ""}`);

    // The same rule for the two value vocabularies the UI completes on.
    const isBody = bodyOf("isTerm"), hasBody = bodyOf("hasTerm");
    ok(isBody.length > 100 && hasBody.length > 100, "isTerm and hasTerm were located");
    const unlistedIs = labels(isBody).filter((v) => !(CASE_IS_VALUES as readonly string[]).includes(v) && v !== "atrisk");
    const unlistedHas = labels(hasBody).filter((v) => !(CASE_HAS_VALUES as readonly string[]).includes(v));
    ok(unlistedIs.length === 0, `every is: value the compiler accepts is offered${unlistedIs.length ? ": " + unlistedIs.join(", ") : ""}`);
    ok(unlistedHas.length === 0, `every has: value the compiler accepts is offered${unlistedHas.length ? ": " + unlistedHas.join(", ") : ""}`);
    const unhandledIs = (CASE_IS_VALUES as readonly string[]).filter((v) => !labels(isBody).includes(v));
    const unhandledHas = (CASE_HAS_VALUES as readonly string[]).filter((v) => !labels(hasBody).includes(v));
    ok(unhandledIs.length === 0, `…and none is offered that the compiler rejects${unhandledIs.length ? ": " + unhandledIs.join(", ") : ""}`);
    ok(unhandledHas.length === 0, `…on both lists${unhandledHas.length ? ": " + unhandledHas.join(", ") : ""}`);
    ok(CASE_QUERY_TOKENS.length >= CASE_QUERY_FIELDS.length,
      `the completion list covers the aliases too  [${CASE_QUERY_TOKENS.length} tokens, ${CASE_QUERY_FIELDS.length} fields]`);
    ok(CASE_QUERY_FIELDS.every((f) => f.help.length > 10 && f.example.length > 2),
      "every field carries a one-line explanation and a copyable example");
  }

  console.log("\n=== 6. the route and the queue use it ===");
  {
    const routes = stripComments(read("server/caseRoutes.ts"));
    ok(/buildCaseQuery\(rawQuery/.test(routes), "the list route compiles the query");
    ok(/const rawQuery = qstr\(req\.query\.q\) \|\| search;/.test(routes),
      "…and `?search=` runs through the SAME compiler, so there are not two searches to drift");
    ok(!/ilike\(cases\.title/.test(routes) && !/ilike\(cases\.description/.test(routes),
      "the route builds NO text predicate of its own — any spelling of the three-column LIKE is gone");
    ok(/return res\.status\(400\)\.json\(\{ error: "Could not run that search", details/.test(routes),
      "a query the parser refuses comes back as 400 with the reason, not as an empty page");

    const page = stripComments(read("client/src/pages/cases.tsx"));
    ok(/params\.set\("q", debouncedSearch\)/.test(page), "the queue sends the query language");
    ok(/<CaseSearchBar/.test(page) && /errors=\{searchErrors\}/.test(page),
      "…and shows the server's own reason when a query is refused");
    ok(/data-testid="text-case-search-refused"/.test(page),
      "…rather than telling the analyst the page is broken");

    const bar = stripComments(read("client/src/components/CaseSearchBar.tsx"));
    ok(/CASE_QUERY_FIELDS/.test(bar) && /f\.help/.test(bar) && /f\.example/.test(bar),
      "the help panel is generated from the parser's vocabulary, not written by hand");
    ok(/onInsert\(f\.example\)/.test(bar), "…and clicking a field inserts a working example");
  }

  console.log("\n=== 7. nothing leaked ===");
  for (const t of ["case_ticket_links", "case_info_requests", "case_attachments", "case_evidence", "case_activities", "cases"]) {
    await db.execute(sql`DELETE FROM ${sql.raw(t)} WHERE tenant_id IN (${T}, ${OTHER})`);
  }
  await db.execute(sql`DELETE FROM users WHERE tenant_id IN (${T}, ${OTHER})`);
  await db.execute(sql`DELETE FROM tenants WHERE id IN (${T}, ${OTHER})`);
  {
    const left = await db.execute(sql`SELECT
      (SELECT count(*)::int FROM cases WHERE tenant_id IN (${T}, ${OTHER})) AS c,
      (SELECT count(*)::int FROM users WHERE tenant_id IN (${T}, ${OTHER})) AS u`);
    const r = left.rows[0] as any;
    ok(r.c === 0 && r.u === 0, `the scratch tenants are gone  [cases ${r.c}, users ${r.u}]`);
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} case-search: ${passed} passed, ${failed} failed`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch(async (e) => {
  console.error(e);
  try {
    const { db } = await import("../server/db");
    const { sql } = await import("drizzle-orm");
    for (const t of ["case_ticket_links", "case_info_requests", "case_attachments", "case_evidence", "case_activities", "cases"]) {
      await db.execute(sql`DELETE FROM ${sql.raw(t)} WHERE tenant_id IN (${T}, ${OTHER})`);
    }
    await db.execute(sql`DELETE FROM users WHERE tenant_id IN (${T}, ${OTHER})`);
    await db.execute(sql`DELETE FROM tenants WHERE id IN (${T}, ${OTHER})`);
  } catch { /* best effort */ }
  process.exit(1);
});
