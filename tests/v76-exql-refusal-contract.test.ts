/**
 * V76-SEARCH-001 — a refused query is not a no-match.
 *
 * `iocs tag:V76-NO-SUCH-TAG | head 50` came back HTTP 200, `totalCount: 0`, no
 * error, no warnings. The executor had done its job: the IOC source rejects a
 * field it cannot filter on (the alternative is v74's defect, where an
 * unsupported predicate was dropped and the entire 15,748-row IOC corpus came
 * back looking like a match). It threw, `executeExQL` turned the throw into
 * `{ success: false, error }` — and `performAiLogSearch` never looked at the
 * flag, so the refusal became a zero-result search with a summary and a risk
 * verdict attached.
 *
 * The two readings are opposites for a threat hunter. "0 results" means the
 * indicator is not there, and they stop. "Your predicate was invalid" means fix
 * it and look again. The same route already answers `| frobnicate` with a 400,
 * so the contract existed; it just wasn't applied to execution-time validation.
 *
 * Two layers are pinned here because the defect needed BOTH to be wrong: the
 * engine must report a typed refusal, and the route must not swallow it.
 *
 * Requires DATABASE_URL. A live server (BASE as argv[2] or EXSIEM_BASE_URL)
 * additionally exercises the HTTP contract, which is what the v76 acceptance
 * criteria are actually written against; without one those checks are SKIPPED
 * LOUDLY rather than silently passing.
 *
 * Run: npx tsx tests/v76-exql-refusal-contract.test.ts [http://127.0.0.1:5210]
 */
process.env.NODE_ENV ||= "test";
process.env.SESSION_SECRET ||= "test-only-0123456789abcdef0123456789abcdef";
process.env.DATABASE_URL ||= "postgresql://postgres@127.0.0.1:5432/exsiem_test";
process.env.EXSIEM_OFFLINE ||= "true";

let pass = 0, fail = 0, skipped = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { pass++; console.log("  ✓ " + m); }
  else { fail++; fails.push(m); console.log("  ✗ FAIL: " + m); }
};
const skip = (m: string) => { skipped++; console.log("  ⊘ SKIPPED — " + m); };

const BASE = process.argv[2] || process.env.EXSIEM_BASE_URL || "";
const EMAIL = process.argv[3] || process.env.EXSIEM_EMAIL || "firstuser@local.test";
const PASS = process.argv[4] || process.env.EXSIEM_PASSWORD || "FirstUser1234!";

async function main() {
  const { executeExQL, ExQLUnsupportedFieldError } = await import("../server/exqlEngine");

  console.log("\n=== the engine REFUSES an unsupported IOC field, and says so in a typed way ===");
  {
    const r = await executeExQL("iocs tag:V76-NO-SUCH-TAG | head 50", null);
    ok(r.success === false, `the refusal is reported as a failure, not a result (success=${r.success})`);
    ok(r.totalCount === 0 && r.rows.length === 0, "and returns no rows — the v74 broadening stays fixed");
    ok(typeof r.error === "string" && /unsupported field/i.test(r.error), `the error names the problem (${String(r.error).slice(0, 70)}…)`);
    ok(/tag/i.test(String(r.error)), "…using the shortcut the analyst actually typed, not only its resolved name");
    // Structured, so a UI can act on it without parsing prose.
    ok(r.errorCode === "EXQL_UNSUPPORTED_FIELD", `the failure is machine-readable (code=${r.errorCode})`);
    ok(r.errorSource === "iocs", `…naming the source that refused (${r.errorSource})`);
    ok(Array.isArray(r.supportedFields) && r.supportedFields.includes("value") && r.supportedFields.includes("type"),
      `…and what it WOULD accept (${(r.supportedFields ?? []).join(", ")})`);
    ok(!(r as any).aiSummary && !(r as any).riskLevel, "a refused query carries no summary and no risk verdict");
  }

  console.log("\n=== the typed error is a real class, so callers can branch on it ===");
  {
    const e = new ExQLUnsupportedFieldError("nope", "iocs", ["value"]);
    ok(e instanceof Error, "it is an Error");
    ok(e.code === "EXQL_UNSUPPORTED_FIELD", "it carries a stable code");
    ok(e.exqlSource === "iocs" && e.supportedFields[0] === "value", "…and the source and its fields as data, not prose");
  }

  console.log("\n=== a VALID query that genuinely matches nothing is still a result ===");
  {
    // The whole point of the distinction: this one really is a no-match, and it
    // must not become a 400 or the fix has just swapped one lie for another.
    const r = await executeExQL("iocs value:V76-DEFINITELY-NO-SUCH-INDICATOR | head 50", null);
    ok(r.success === true, `a supported field with no matches SUCCEEDS (success=${r.success})`);
    ok(r.totalCount === 0, "…with a genuine zero");
    ok(!r.errorCode, "…and no error code");
  }

  console.log("\n=== unrelated query shapes are unchanged ===");
  {
    const logs = await executeExQL("logs last 24h | head 5", null);
    ok(logs.success === true, "an ordinary log query still succeeds");

    // The v76 report explicitly asks that this fail-closed-with-warning
    // behaviour be preserved rather than standardised onto 400.
    const unknownField = await executeExQL("logs last 24h | where noSuchField = X | head 50", null);
    ok(unknownField.success === true, "an unknown WHERE field stays a graceful success, not a refusal");
    ok(!unknownField.errorCode, "…with no unsupported-field code");
  }

  console.log("\n=== the HTTP contract the analyst actually sees ===");
  if (!BASE) {
    skip("no BASE url given — the 400 contract is exercised by CI's http-integration job, which boots a real server");
  } else {
    const jar: string[] = [];
    const login = await fetch(BASE + "/api/auth/login", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: EMAIL, password: PASS }),
    });
    const setCookie = (login.headers as any).getSetCookie?.() ?? [];
    for (const c of setCookie) jar.push(String(c).split(";")[0]);
    ok(login.ok, `logged in as ${EMAIL} (HTTP ${login.status})`);
    const H = { "Content-Type": "application/json", Cookie: jar.join("; ") };
    const post = (body: any) => fetch(BASE + "/api/logs/ai-search", { method: "POST", headers: H, body: JSON.stringify(body) });

    // The v76 reproduction, verbatim.
    {
      const res = await post({ query: "iocs tag:V76-NO-SUCH-TAG | head 50", timeRange: "24h" });
      const body: any = await res.json().catch(() => ({}));
      ok(res.status === 400, `the v76 query is a CLIENT ERROR, not a 200 no-match (HTTP ${res.status})`);
      ok(typeof body.error === "string" && /unsupported field/i.test(body.error), `…with the reason (${String(body.error).slice(0, 60)}…)`);
      ok(body.code === "EXQL_UNSUPPORTED_FIELD", `…a machine-readable code (${body.code})`);
      ok(body.source === "iocs", `…the refusing source (${body.source})`);
      ok(Array.isArray(body.supportedFields) && body.supportedFields.length > 0, "…and the fields it would accept");
      ok(body.totalCount === undefined && body.results === undefined, "…and NO result payload that could read as a search");
      ok(body.aiSummary === undefined && body.riskLevel === undefined, "…and no summary or risk verdict for a query that never ran");
    }

    // The control that proved the contract already existed.
    {
      const res = await post({ query: "logs last 24h | frobnicate", timeRange: "24h" });
      const body: any = await res.json().catch(() => ({}));
      ok(res.status === 400, `an unknown pipe command still returns 400 (HTTP ${res.status})`);
      ok(/frobnicate/i.test(JSON.stringify(body)), "…still naming the command");
    }

    // …and the thing that must NOT have become an error.
    {
      const res = await post({ query: "iocs value:V76-DEFINITELY-NO-SUCH-INDICATOR | head 50", timeRange: "24h" });
      const body: any = await res.json().catch(() => ({}));
      ok(res.status === 200, `a valid IOC query with no matches is still a SEARCH (HTTP ${res.status})`);
      ok(body.error === undefined, "…with no error");
      ok((body.totalCount ?? body.results?.length ?? 0) === 0, "…and a qualified zero");
    }

    {
      const res = await post({ query: "logs last 24h | head 5", timeRange: "24h" });
      ok(res.status === 200, `an ordinary search is unaffected (HTTP ${res.status})`);
    }
  }

  console.log(`\n${pass} passed, ${fail} failed${skipped ? `, ${skipped} skipped` : ""}`);
  if (fail > 0) console.log("\nFailures:\n  - " + fails.join("\n  - "));
  process.exit(fail > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
