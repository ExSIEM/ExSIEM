/**
 * `NOT <shortcut>:` must EXCLUDE — for every shortcut, not the seven that were
 * measured once. V89-001 gate.
 *
 * The v88 repair taught polarity to the four families an external validation had
 * exercised, plus three siblings. Everything else kept its own imperative parse
 * branch calling `filters.push({ operator: "contains" | "=" })` directly, and a
 * ledger over the rest found 18 of 25 emitting a POSITIVE operator under `NOT`:
 *
 *     logs NOT app:nginx last 1h   →   source CONTAINS 'nginx'
 *
 * Measured end to end, that query returned the nginx record the analyst asked to
 * exclude and dropped the one they wanted. An exact search silently answering the
 * opposite question is worse than an error: nothing tells the analyst to look
 * again (V89-001).
 *
 * Patching the 18 branches would have left the 19th to be written wrong later, so
 * the shape of the defect is what this gate pins:
 *
 *   1. Every alias is DECLARED in EXQL_SHORTCUT_SPECS, and this file carries a
 *      sample for each — add a spec without a sample and the gate fails.
 *   2. For every declared alias, the NOT parse is the positive parse with each
 *      operator inverted. Not "contains a negative operator": the same fields,
 *      the same values, every operator flipped and none left positive. That
 *      catches a residue term surviving the exclusion as well as a missed flip.
 *   3. The 18 families the report names are exercised through the real executor
 *      against a two-record tenant-isolated fixture: the excluded record must not
 *      come back and the retained one must.
 *   4. An alias with no safe negation REFUSES, typed. Answering it as its own
 *      positive is the defect, so silence is not an acceptable outcome either.
 *   5. Positive and mixed-polarity forms are unchanged — the half that stops this
 *      fix from becoming the next regression.
 *
 * Sections 1, 2, 4 and 5 need no database. Section 3 needs DATABASE_URL and is
 * SKIPPED LOUDLY without one.
 *
 * Run: npx tsx tests/exql-shortcut-negation-coverage.test.ts
 */
process.env.NODE_ENV ||= "test";
process.env.SESSION_SECRET ||= "exql-negation-gate-secret-at-least-32-chars";
process.env.EXSIEM_OFFLINE ||= "true";
const HAS_DB = !!process.env.DATABASE_URL;
process.env.DATABASE_URL ||= "postgres://unused:unused@127.0.0.1:1/unused";

// The server pins the process to UTC before anything reads a clock (server/
// bootTimezone.ts); this gate runs the engine directly, so it pins the same
// way — otherwise, on a host with a local TZ, the fixture's JS-Date timestamps
// and the `last 1h` bound land on different clocks and every row falls outside.
await import("../server/bootTimezone");
import { randomUUID } from "crypto";

let passed = 0, failed = 0, skipped = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};
const skip = (msg: string) => { skipped++; console.log(`  ⊘ SKIPPED — ${msg}`); };

const {
  parseExQLQuery, executeExQL, EXQL_SHORTCUT_SPECS, EXQL_NEGATED_OP,
  ExQLUnsupportedNegationError, stripDeclaredShortcuts,
} = await import("../server/exqlEngine") as any;

/** One query fragment per declared alias, plus the fixture its executor control uses. */
const SAMPLES: Record<string, string> = {
  host: "host:web01", app: "app:nginx", domain: "domain:evil.com", email: "email:a@b.com",
  process: "process:cmd.exe", org: "org:finance", rule: "rule:myrule", agent: "agent:collector1",
  sensor: "sensor:sensor1", source: "source:firewalld", message: "message:denied",
  net: "net:10.0.0.0/24", src: "src:10.0.0.9", dst: "dst:10.0.0.9",
  hour: "hour:9-17", day: "day:mon-fri", tz: "tz:UTC",
  mitre: "mitre:T1059", mitre_tactic: "mitre:TA0001", ttp: "ttp:T1078",
  tactic: "tactic:TA0002", technique: "technique:T1003",
  hash: "hash:d41d8cd98f00b204e9800998ecf8427e", cve: "cve:CVE-2024-1234",
  actor: "actor:APT28", sig: "sig:sigma1", family: "family:mirai", verdict: "verdict:malicious",
  asn: "asn:AS15169", os: "os:windows", country: "country:US",
  eventid: "eventid:4625", logontype: "logontype:3", cmdline: "cmdline:whoami",
  regkey: "regkey:HKLM", filepath: "filepath:/etc/passwd",
  sha256: "sha256:" + "a".repeat(64), sha1: "sha1:" + "b".repeat(40), md5: "md5:" + "c".repeat(32),
  file: "file:evil.exe", cmd: "cmd:whoami", url: "url:/admin", status: "status:404",
  method: "method:POST", bytes: "bytes:>500", alert: "alert:foo", offense: "offense:42",
  id: "id:abc123", storageTier: "storageTier:cold", tag: "tag:critical",
  flag_high: "high:x", flag_medium: "medium:x", flag_low: "low:x", flag_critical: "critical:x",
  flag_warn: "warning:x", flag_info: "info:x", flag_error: "error:x",
  flag_allowed: "allowed:x", flag_blocked: "blocked:x", flag_denied: "denied:x",
  flag_failed: "failed:x", flag_success: "success:x",
  tenant: "tenant:acme",
};

const filtersOf = (q: string) => (parseExQLQuery(q).filters ?? []) as any[];
const show = (fs: any[]) => fs.map((f) => `${f.field} ${f.operator} ${f.value}`).join(" AND ") || "(none)";

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 1. Every alias is declared, and every declaration is exercised ──");
{
  const ids = new Set(EXQL_SHORTCUT_SPECS.map((s: any) => s.id));
  const missing = [...ids].filter((id) => !(id as string in SAMPLES));
  ok(missing.length === 0,
    `every declared shortcut has a sample here${missing.length ? ` — missing: ${missing.join(", ")}` : ` (${ids.size} declared)`}`);
  const stale = Object.keys(SAMPLES).filter((id) => !ids.has(id));
  ok(stale.length === 0, `no sample names a shortcut that no longer exists${stale.length ? ` — stale: ${stale.join(", ")}` : ""}`);

  // The families the V89 report names by hand. Declared under these alias
  // spellings, so a rename cannot quietly drop one out of coverage.
  const REQUIRED = ["ip", "host", "app", "domain", "email", "process", "mitre", "ttp", "hash",
                    "cve", "eventid", "cmdline", "regkey", "filepath", "storageTier", "tag",
                    "source", "message"];
  const declaredNames = new Set(EXQL_SHORTCUT_SPECS.flatMap((s: any) => s.names));
  // `ip:` expands to a source/destination PAIR and is applied by the parser
  // directly rather than through a single-target spec — it is covered by
  // sections 2 and 3 below on its own.
  const notDeclared = REQUIRED.filter((n) => n !== "ip" && !declaredNames.has(n));
  ok(notDeclared.length === 0,
    `every family the report names is declared${notDeclared.length ? ` — absent: ${notDeclared.join(", ")}` : ""}`);

  // The inversion table has to be total over what the registry can emit, or an
  // alias would refuse a form it should answer.
  const emitted = new Set<string>();
  for (const spec of EXQL_SHORTCUT_SPECS) {
    for (const op of ["=", "in", "in_numeric", "contains", "or_contains"]) {
      if (spec.mode === "equals" && ["=", "in"].includes(op)) emitted.add(op);
      if (spec.mode === "equals_numeric" && ["=", "in_numeric"].includes(op)) emitted.add(op);
      if (spec.mode === "contains" && ["contains", "or_contains"].includes(op)) emitted.add(op);
      if (typeof spec.mode === "function") { emitted.add("="); emitted.add("contains"); }
    }
  }
  const uninvertible = [...emitted].filter((op) => !EXQL_NEGATED_OP[op]);
  ok(uninvertible.length === 0,
    `EXQL_NEGATED_OP inverts every operator the registry emits${uninvertible.length ? ` — missing: ${uninvertible.join(", ")}` : ""}`);
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 2. NOT <alias> is the positive parse with every operator inverted ──");
{
  // `ip:` is not a single-target spec — it expands to a source/destination pair —
  // so it is asserted alongside the declared ones rather than through them.
  const cases: Array<[string, string]> = [
    ["ip", "ip:10.1.2.3"],
    ...EXQL_SHORTCUT_SPECS.map((s: any) => [s.id, SAMPLES[s.id]] as [string, string]),
  ];
  for (const [id, token] of cases) {
    const spec = EXQL_SHORTCUT_SPECS.find((s: any) => s.id === id);
    if (spec && spec.negatable === false) continue; // section 4 owns the refusals
    const pos = filtersOf(`logs ${token} last 1h`);
    let neg: any[] = [];
    let threw: any = null;
    try { neg = filtersOf(`logs NOT ${token} last 1h`); } catch (e) { threw = e; }
    if (threw) { ok(false, `${id}: NOT ${token} threw ${threw?.code ?? threw?.message}`); continue; }

    const sameShape = pos.length > 0 && pos.length === neg.length
      && pos.every((p, i) => neg[i].field === p.field && String(neg[i].value) === String(p.value));
    const allInverted = sameShape && pos.every((p, i) => neg[i].operator === EXQL_NEGATED_OP[p.operator]);
    ok(allInverted,
      `${id.padEnd(13)} ${token.length > 26 ? token.slice(0, 23) + "…" : token.padEnd(26)} → ${show(neg)}` +
      (allInverted ? "" : `   [positive was: ${show(pos)}]`));
  }
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 3. No alias survives into the free-text keyword search ──");
{
  // The residue cleaner used to be its own hand-maintained alias list, and it was
  // missing filepath/regkey/cmdline: `NOT filepath:/etc/passwd` pushed the correct
  // exclusion AND a positive `message contains "filepath:/etc/passwd"` beside it.
  for (const id of ["filepath", "regkey", "cmdline", "rule", "agent"]) {
    const token = SAMPLES[id];
    const residue = stripDeclaredShortcuts(token).trim();
    ok(residue === "", `${id}: "${token}" leaves no free text (got "${residue}")`);
    const neg = filtersOf(`logs NOT ${token} last 1h`);
    ok(!neg.some((f: any) => f.field === "message" && f.operator === "contains"),
      `${id}: and its NOT form pushes no positive message-contains alongside the exclusion`);
  }
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 4. An alias with no safe negation refuses, typed ──");
{
  let err: any = null;
  try { parseExQLQuery("logs NOT tenant:acme"); } catch (e) { err = e; }
  ok(err instanceof ExQLUnsupportedNegationError, "NOT tenant: throws ExQLUnsupportedNegationError");
  ok(err?.code === "EXQL_UNSUPPORTED_NEGATION", `…with a machine-readable code (${err?.code})`);
  ok(/tenant/i.test(String(err?.message)), "…naming the shortcut the analyst typed");
  // The point of refusing: it must not be answered as its own positive.
  let positiveLeak = false;
  try { parseExQLQuery("logs NOT tenant:acme"); positiveLeak = true; } catch { /* expected */ }
  ok(!positiveLeak, "…and never falls through to the positive predicate");
  // The positive form still works.
  const posTenant = parseExQLQuery("tenant:acme");
  ok(posTenant.source === "tenants" && posTenant.filters.some((f: any) => f.field === "_tenant_name" && f.operator === "="),
    "the positive tenant: form is untouched");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 5. Positive and mixed-polarity forms are unchanged ──");
{
  const has = (q: string, want: string) =>
    filtersOf(q).some((f: any) => `${f.field} ${f.operator} ${f.value}` === want);
  ok(has("logs app:nginx last 1h", "source contains nginx"), "app:nginx still matches positively");
  ok(has("logs storageTier:cold", "storageTier = cold"), "storageTier:cold still matches positively");
  ok(has("logs eventid:4625", "np.winlog.event_id = 4625"), "eventid:4625 still resolves to the winlog path");
  ok(has("logs mitre:T1059", "mitreTechnique contains T1059"), "mitre:T1059 still resolves to the technique");
  ok(has("logs mitre:TA0001", "message contains TA0001"), "mitre:TA0001 still resolves to the message");
  ok(has("logs sha256:" + "a".repeat(64), "np.process.hash.sha256 = " + "a".repeat(64)),
    "a full-length sha256 is still an exact JSONB match");
  ok(has("logs sha256:abcdef", "message contains abcdef"), "…and a truncated one still falls back to the message");
  // A single mitre token must not emit two ANDed predicates — the expansion that
  // has no correct negation.
  ok(filtersOf("logs mitre:T1059").length === 1, "mitre:T1059 emits exactly one predicate, not an AND of two");
  // Mixed polarity, the v88 shape, still splits.
  const mixed = filtersOf("logs app:nginx NOT app:apache last 1h");
  ok(mixed.some((f: any) => f.field === "source" && f.operator === "contains" && f.value === "nginx")
     && mixed.some((f: any) => f.field === "source" && f.operator === "not_contains" && f.value === "apache"),
    `a mixed app: query emits both clauses → ${show(mixed)}`);
  // Several values of one polarity still merge into one clause.
  const multi = filtersOf("logs NOT app:nginx NOT app:apache last 1h");
  ok(multi.length === 1 && multi[0].operator === "not_or_contains" && /nginx/.test(multi[0].value) && /apache/.test(multi[0].value),
    `two negated app: values merge into one clause → ${show(multi)}`);
  // The v88 families keep their behaviour.
  ok(has("logs user:alice NOT user:bob", "user = alice") && has("logs user:alice NOT user:bob", "user != bob"),
    "the v88 user: mixed-polarity fix is intact");
  ok(has("logs NOT port:443", "port != 443"), "the v88 port: negation is intact");
  // `ip:X` positive keeps its equal-valued pair (the executor ORs it); negated it
  // becomes two != filters, which the executor must NOT OR.
  const ipPos = filtersOf("logs ip:10.1.2.3");
  ok(ipPos.length === 2 && ipPos.every((f: any) => f.operator === "=") && ipPos[0].value === ipPos[1].value,
    "ip:X still emits the equal-valued source/destination pair the executor OR-joins");
  const ipNeg = filtersOf("logs NOT ip:10.1.2.3");
  ok(ipNeg.length === 2 && ipNeg.every((f: any) => f.operator === "!="),
    "NOT ip:X emits two != filters — De Morgan, ANDed, not OR-joined");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n── 6. Executor: the excluded record does not come back ──");

type Row = Record<string, any>;
const E2E: Array<{ id: string; q: string; hit: Row; miss: Row }> = [
  { id: "ip",          q: "logs NOT ip:10.1.2.3 last 1h",         hit: { source_ip: "10.1.2.3" }, miss: { source_ip: "10.9.9.9" } },
  { id: "host",        q: "logs NOT host:web01 last 1h",          hit: { message: "boot on web01 ok" }, miss: { message: "boot on db77 ok" } },
  { id: "app",         q: "logs NOT app:nginx last 1h",           hit: { source: "nginx" }, miss: { source: "postfix" } },
  { id: "domain",      q: "logs NOT domain:evil.com last 1h",     hit: { message: "lookup evil.com" }, miss: { message: "lookup good.test" } },
  { id: "email",       q: "logs NOT email:a@b.com last 1h",       hit: { user: "a@b.com" }, miss: { user: "z@q.com" } },
  { id: "process",     q: "logs NOT process:cmd.exe last 1h",     hit: { message: "ran cmd.exe" }, miss: { message: "ran bash" } },
  { id: "mitre",       q: "logs NOT mitre:T1059 last 1h",         hit: { message: "technique T1059 seen" }, miss: { message: "technique T9999 seen" } },
  { id: "ttp",         q: "logs NOT ttp:T1078 last 1h",           hit: { message: "technique T1078 seen" }, miss: { message: "technique T9999 seen" } },
  { id: "hash",        q: "logs NOT hash:d41d8cd98f00b204e9800998ecf8427e last 1h", hit: { message: "sum d41d8cd98f00b204e9800998ecf8427e" }, miss: { message: "sum ffffffffffffffffffffffffffffffff" } },
  { id: "cve",         q: "logs NOT cve:CVE-2024-1234 last 1h",   hit: { message: "hit CVE-2024-1234 here" }, miss: { message: "hit CVE-2020-9999 here" } },
  { id: "eventid",     q: "logs NOT eventid:4625 last 1h",        hit: { normalized_payload: { winlog: { event_id: "4625" } } }, miss: { normalized_payload: { winlog: { event_id: "4624" } } } },
  { id: "cmdline",     q: "logs NOT cmdline:whoami last 1h",      hit: { normalized_payload: { process: { command_line: "c:\\whoami.exe /all" } } }, miss: { normalized_payload: { process: { command_line: "c:\\ipconfig.exe" } } } },
  { id: "regkey",      q: "logs NOT regkey:HKLM last 1h",         hit: { normalized_payload: { registry: { key: "HKLM\\Run" } } }, miss: { normalized_payload: { registry: { key: "HKCU\\Env" } } } },
  { id: "filepath",    q: "logs NOT filepath:/etc/passwd last 1h", hit: { normalized_payload: { file: { path: "/etc/passwd" } } }, miss: { normalized_payload: { file: { path: "/var/log/syslog" } } } },
  { id: "storageTier", q: "logs NOT storageTier:cold last 1h",    hit: { storage_tier: "cold" }, miss: { storage_tier: "hot" } },
  { id: "tag",         q: "logs NOT tag:malware last 1h",         hit: { category: "malware" }, miss: { category: "general" } },
  { id: "source",      q: "logs NOT source:firewalld last 1h",    hit: { source: "firewalld" }, miss: { source: "sshd" } },
  { id: "message",     q: "logs NOT message:denied last 1h",      hit: { message: "access denied here" }, miss: { message: "access granted here" } },
  { id: "net",         q: "logs NOT net:10.0.0.0/24 last 1h",     hit: { source_ip: "10.0.0.7" }, miss: { source_ip: "192.0.2.7" } },
];

async function runE2E() {
  if (!HAS_DB) {
    skip("no DATABASE_URL — the executor controls need a database (CI runs them in the DB-backed jobs)");
    return;
  }
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const TENANT = "9c89e2e9-0001-0002-0003-000000000089";
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'V89 negation gate', 'v89@test') ON CONFLICT (id) DO NOTHING`);

  const seed = async (tag: string, r: Row) => {
    const b: Row = {
      id: randomUUID(), source: "probe-src", level: "info", message: `probe ${tag}`,
      source_ip: null, destination_ip: null, category: "general", storage_tier: "hot",
      user: null, normalized_payload: null, ...r,
    };
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, source_ip, destination_ip, "user", category, storage_tier, normalized_payload)
      VALUES (${b.id}, ${TENANT}, ${new Date()}, ${b.source}, ${b.level}, ${b.message},
              ${b.source_ip}, ${b.destination_ip}, ${b.user}, ${b.category}, ${b.storage_tier},
              ${b.normalized_payload ? JSON.stringify(b.normalized_payload) : null}::jsonb)`);
    return b.id as string;
  };

  try {
    for (const c of E2E) {
      await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);
      const excluded = await seed(`${c.id}-EXCLUDED`, c.hit);
      const retained = await seed(`${c.id}-RETAINED`, c.miss);
      const r: any = await executeExQL(c.q, TENANT);
      const ids = (r.rows ?? []).map((x: any) => x.id);
      ok(r.success && ids.length === 1 && ids[0] === retained,
        `${c.id.padEnd(12)} ${c.q.padEnd(52)} → ${ids.length} row(s)` +
        (ids.includes(excluded) ? "  [RETURNED THE EXCLUDED RECORD]" : "") +
        (!ids.includes(retained) ? "  [DROPPED THE RETAINED RECORD]" : ""));
    }
  } finally {
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);
    await db.execute(sql`DELETE FROM tenants WHERE id = ${TENANT}`);
  }
}

await runE2E();

console.log(`\nexql-shortcut-negation-coverage: ${passed} passed, ${failed} failed, ${skipped} skipped`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of fails) console.log("  - " + f);
  process.exit(1);
}
console.log("Every declared shortcut excludes what its NOT form says it excludes.");
process.exit(0);
