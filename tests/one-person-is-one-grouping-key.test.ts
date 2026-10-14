/**
 * `CORP\mallory` and `mallory` are two grouping keys for one person.
 *
 * parseLogLine already normalises identities centrally, and the comment there
 * states the reason: "`user` is a GROUPING entity: a threshold rule counting 'N
 * events for one account' splits `bob` and `bob)` into two groups, so a source
 * that emits both spellings never reaches the threshold and the rule silently
 * fails to fire." That step stopped at a vendor's punctuation. The domain
 * prefix is the same defect and is not a slip — it is half the products in an
 * estate reporting the directory while the other half do not.
 *
 * Measured over the corpus: of 2,042 records carrying a user, 66 were
 * domain-qualified, and ELEVEN principals appeared BOTH ways across products —
 * amcguire, jdoe, svc_backup, asmith, m.okafor, jrivera, svc_deploy, admin,
 * mrivera, mallory, jsmith. `CORP\mallory` from Tanium and Varonis never joined
 * `mallory` from anywhere else. 82 shipped rules group by `user` and 4 more
 * count distinct users, so for each of those eleven people every one of those
 * rules saw two half-sized groups and neither half reached its threshold.
 *
 * WHY AT INGEST, not in resolveGroupKey. The threshold path narrows its
 * candidate fetch in SQL with `lower(col) = groupVal` and then counts in
 * memory. A transformation applied only to the in-memory key would make the SQL
 * narrow exclude the very rows the count needs — the undercount that path's own
 * comment warns about for case-folding. Normalising the value once, at the
 * single place every parser passes through, keeps storage, the SQL narrow and
 * the in-memory grouping in agreement by construction.
 *
 * The domain is not discarded: it moves to the field that means it, and reaches
 * ECS `user.domain` / `user.target.domain` through ingest lists that already
 * existed. After the change no stored principal is `DOMAIN\user` at all, and
 * the corpus carries 66 records with `user.domain` populated against 11 before.
 *
 * WHAT IS STILL SPLIT, stated as debt rather than rounded off: EIGHTEEN
 * principals remain two grouping keys because one product spells them `jdoe`
 * and another `jdoe@corp.example`, and two more because of a path-style
 * identity. Collapsing an email is refused — the corpus carries
 * mallory@corp.com AND mallory@contoso.com, so it would MERGE two people, and a
 * wrong merge attributes one person's activity to another while a split is at
 * least visible as two groups. Closing it needs a tenant's own UPN suffix list,
 * which no log line carries. Section 6 pins both counts so neither grows
 * quietly.
 *
 * AND THE NORMALISATION WAS NOT WHERE IT CLAIMED TO BE. Its comment says it
 * "fixes every parser at once", but three later steps SUPPLY the identity it
 * cleans: the key=value harvest fills `user` for the ~482 parsers that return a
 * tidy message and no field, the "…changed by CORP\user" actor fallback fills
 * it from the message, and the syslog-header backfill fills `hostname` for 858
 * records across 783 parsers. All three ran after it. Measured: a Veeam line
 * whose user the harvest supplies as `user='bob',` reached storage as `'bob'` —
 * the very defect that block exists to prevent, live on the path that needs it
 * most — and the actor fallback REQUIRES a domain separator, so every principal
 * it recovers was qualified and none were ever split. It now runs last.
 *
 * Usage: npx tsx tests/one-person-is-one-grouping-key.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine } = await import("../server/logNormalizer");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const get = (o: any, p: string): unknown => p.split(".").reduce((a: any, k) => a?.[k], o);

console.log("\none person is one grouping key\n");

// ── 1. A domain-qualified principal becomes one key plus its domain ─────────
{
  const CASES: Array<[string, string, string, string]> = [
    ["CEF suser", "CEF:0|Acme|G|1|100|x|6|suser=CORP\\\\mallory msg=t", "mallory", "CORP"],
    ["a lower-case NetBIOS domain", "user=acme\\\\svc_backup action=login", "svc_backup", "acme"],
    ["a DNS-shaped domain", "user=corp.example\\\\rphillips action=login", "rphillips", "corp.example"],
    ["a name containing a space", "CEF:0|Acme|G|1|100|x|6|suser=CORP\\\\Jane Roe msg=t", "Jane Roe", "CORP"],
    ["a service account", "user=EXAMPLE\\\\svc-sql action=login", "svc-sql", "EXAMPLE"],
  ];
  for (const [name, line, wantUser, wantDomain] of CASES) {
    const r: any = parseLogLine(line);
    ok(r?.user === wantUser,
      `1: ${name} — user = ${JSON.stringify(wantUser)} (got ${JSON.stringify(r?.user)})`);
    ok(r?.fields?.userDomain === wantDomain,
      `1: ${name} — the domain is kept as fields.userDomain = ${JSON.stringify(wantDomain)} (got ${JSON.stringify(r?.fields?.userDomain)})`);
  }
}

// ── 2. The two spellings now land on ONE key ───────────────────────────────
// The defect stated directly: the same person, reported by two products, must
// produce one grouping value. `user` is what 82 shipped rules group by.
{
  const qualified: any = parseLogLine("CEF:0|Tanium|Threat|1|100|x|6|suser=CORP\\\\mallory msg=t");
  const bare: any = parseLogLine("user=mallory action=login src_ip=10.1.1.1");
  ok(qualified?.user === bare?.user && qualified?.user === "mallory",
    `2: CORP\\mallory and mallory group together (${JSON.stringify(qualified?.user)} vs ${JSON.stringify(bare?.user)})`);
  // …and the domain still distinguishes them when a rule needs it to.
  ok(qualified?.fields?.userDomain === "CORP" && bare?.fields?.userDomain === undefined,
    "2: …while the directory is still recorded on the record that stated one");
}

// ── 3. What it refuses, and why a refusal is right here ────────────────────
// A wrong MERGE is worse than a split: a split is visible as two groups, while
// a merge silently attributes one person's activity to another.
{
  // The split is DEFINED on the backslash form. A UPN carries no separator this
  // rule recognises, so it is untouched — and that is the behaviour to pin,
  // because "also split on @" is a change someone would plausibly make.
  // jdoe@corp.example and jdoe@partner.example are two people, and the corpus
  // settles it rather than an argument: it carries mallory@corp.com AND
  // mallory@contoso.com, two directories, same short name.
  const upn: any = parseLogLine("CEF:0|Acme|G|1|100|x|6|suser=jdoe@corp.example msg=t");
  ok(upn?.user === "jdoe@corp.example" && upn?.fields?.userDomain === undefined,
    `3: a UPN is left whole (got ${JSON.stringify(upn?.user)} / ${JSON.stringify(upn?.fields?.userDomain)})`);
  const conjur: any = parseLogLine("host=cjr1 user=host/app/frontend action=authn");
  ok(conjur?.user === "host/app/frontend" && conjur?.fields?.userDomain === undefined,
    `3: a forward-slash identity is left whole — Conjur's host/app/frontend is not DOMAIN\\user, and an ARN's tail can be a role (got ${JSON.stringify(conjur?.user)})`);
  const arn: any = parseLogLine('{"eventSource":"kms.amazonaws.com","userIdentity":{"arn":"arn:aws:iam::111:user/mallory"},"eventName":"Decrypt","awsRegion":"us-east-1"}');
  ok(typeof arn?.user !== "string" || !/^[^\\]+\\/.test(arn.user),
    `3: an AWS principal ARN is not rewritten by this rule (got ${JSON.stringify(arn?.user)})`);
  // Three parts: nothing says which one is the directory, so it is left alone
  // rather than guessed at.
  const threePart: any = parseLogLine("CEF:0|Acme|G|1|100|x|6|suser=CORP\\\\SUB\\\\bob msg=t");
  ok(threePart?.user === "CORP\\SUB\\bob" && threePart?.fields?.userDomain === undefined,
    `3: a two-separator value is refused, not guessed at (got ${JSON.stringify(threePart?.user)} / ${JSON.stringify(threePart?.fields?.userDomain)})`);
  const bareBackslash: any = parseLogLine("user=\\\\mallory action=login");
  ok(bareBackslash?.fields?.userDomain === undefined,
    `3: a leading separator with no domain in front of it yields no domain (got ${JSON.stringify(bareBackslash?.fields?.userDomain)})`);
}

// ── 3b. The hygiene runs after every step that supplies an identity ────────
// A vendor parser that leaves `user` empty gets it from the key=value harvest,
// which used to run AFTER this normalisation — so for the ~482 parsers that
// depend on it, neither the edge-stripping nor the split ever happened.
{
  const veeam: any = parseLogLine("Aug 11 14:22:31 veeam-01 Veeam_MP[4821]: [origin enterpriseManager] "
    + "Job 'Daily-Finance-VMs' finished with Failed state. user='bob', src_ip=10.1.1.1");
  ok(veeam?.parserUsed === "veeam", `3b: the line reaches a vendor parser, not the generic one (${veeam?.parserUsed})`);
  ok(veeam?.user === "bob",
    `3b: a user the HARVEST supplied is edge-stripped like any other (got ${JSON.stringify(veeam?.user)})`);
  const wg: any = parseLogLine('<134>Aug 25 08:30:00 wgfw Firebox: msg_id="3000-0148" msg="ProxyDeny" '
    + 'policy="HTTPS-Outgoing-00" user_name="CORP\\Jane Roe"');
  ok(wg?.user === "Jane Roe" && wg?.fields?.userDomain === "CORP",
    `3b: …and split like any other (got ${JSON.stringify(wg?.user)} / ${JSON.stringify(wg?.fields?.userDomain)})`);
  // The actor fallback REQUIRES a domain separator to accept a principal at
  // all, so every identity it recovers arrived qualified — it was the one path
  // guaranteed to need the split and guaranteed never to get it.
  const byActor: any = parseLogLine("2026-09-01T10:00:00Z somebox widgetd[12]: Scheduled task removed by CORP\\mallory");
  ok(byActor?.user === "mallory" && byActor?.fields?.userDomain === "CORP",
    `3b: a principal recovered from the message is split too (got ${JSON.stringify(byActor?.user)} / ${JSON.stringify(byActor?.fields?.userDomain)})`);
  // NT AUTHORITY\SYSTEM is the most common qualified principal on a Windows
  // estate and the one a service-abuse rule groups on.
  const sys: any = parseLogLine('{"docs":[{"process_name":"mimikatz.exe","hostname":"AD-DC-01","username":"NT AUTHORITY\\\\SYSTEM","path":"c:\\\\temp\\\\mimikatz.exe","cmdline":"m"}]}');
  ok(sys?.user === "SYSTEM" && sys?.fields?.userDomain === "NT AUTHORITY",
    `3b: a domain label with one internal space still splits (got ${JSON.stringify(sys?.user)} / ${JSON.stringify(sys?.fields?.userDomain)})`);
}

// ── 4. The target principal gets the same treatment ────────────────────────
// The same argument applies to the account that was ACTED UPON, and a policy
// declared for one identity field is not a policy for the other.
{
  const r: any = parseLogLine("CEF:0|Acme|G|1|100|x|6|suser=CORP\\\\helpdesk1 duser=CORP\\\\svc_backup msg=t");
  ok(r?.fields?.targetUser === "svc_backup",
    `4: a qualified target user is split too (got ${JSON.stringify(r?.fields?.targetUser)})`);
  ok(r?.fields?.targetDomain === "CORP",
    `4: …and its domain is kept as fields.targetDomain (got ${JSON.stringify(r?.fields?.targetDomain)})`);
}

// ── 5. …and both reach the ECS fields that mean them ───────────────────────
{
  const line = "CEF:0|Acme|G|1|100|x|6|suser=CORP\\\\helpdesk1 duser=ACME\\\\svc_backup msg=group changed";
  const np = normalizeParsedLine(parseLogLine(line) as any, undefined, line);
  const WANT: Array<[string, unknown]> = [
    ["user.name", "helpdesk1"],
    // Canonical, not as the record spelled it: an AD/NetBIOS domain is
    // case-insensitive, and `CORP` from fourteen Windows parsers beside `corp`
    // from another source was one domain filed as two. See
    // tests/one-entity-one-spelling-where-the-spec-says-so.test.ts.
    ["user.domain", "corp"],
    ["user.target.name", "svc_backup"],
    ["user.target.domain", "acme"],
  ];
  for (const [p, v] of WANT) ok(get(np, p) === v, `5: normalized ${p} = ${JSON.stringify(v)} (got ${JSON.stringify(get(np, p))})`);
}

// ── 6. Measured over the corpus, not asserted about one line ───────────────
// Ground truth from the fixtures the rest of the suite runs on: after the
// change, a principal must not appear both qualified-with-a-backslash and bare.
// The ceiling is 0 for the backslash form; the forward-slash and email forms are
// counted separately and left where they are, with their own ceilings, so a
// future change that starts splitting THOSE shows up here as a number moving.
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  const users: string[] = [];
  let withDomainField = 0;
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let p: any = null;
      try { p = parseLogLine(line); } catch { /* counted by other gates */ }
      if (typeof p?.user === "string" && p.user) users.push(p.user);
      if (p?.fields?.userDomain) withDomainField++;
    }
  }
  ok(users.length > 1500, `6: the sweep had a corpus to work on (${users.length} records carrying a user)`);

  const backslashQualified = users.filter((u) => u.includes("\\"));
  ok(backslashQualified.length === 0,
    `6: no stored principal is still DOMAIN\\user (${backslashQualified.length}: ${[...new Set(backslashQualified)].slice(0, 4).join(", ")})`);

  ok(withDomainField >= 45, `6: …and the directory was kept, not dropped (${withDomainField} records carry fields.userDomain)`);

  const bare = new Set(users.filter((u) => !/[\\/@]/.test(u)).map((u) => u.toLowerCase()));
  const splitBySlash = [...new Set(users.filter((u) => u.includes("/")).map((u) => u.split("/").pop()!.toLowerCase()))].filter((n) => bare.has(n));
  const splitByEmail = [...new Set(users.filter((u) => u.includes("@")).map((u) => u.split("@")[0].toLowerCase()))].filter((n) => bare.has(n));
  // Both are REFUSALS, recorded as numbers so the decision stays visible: an
  // ARN's tail can be a role and two emails with one short name are two people.
  ok(splitBySlash.length <= 2,
    `6: path-style identities left whole, and the count is recorded (${splitBySlash.length}: ${splitBySlash.join(", ")})`);
  // 18 is DEBT, not success: eighteen principals are still two grouping keys
  // because one product spells them `jdoe` and another `jdoe@corp.example`.
  // Collapsing an email would close it and is refused — the corpus carries
  // mallory@corp.com AND mallory@contoso.com, so the collapse would merge two
  // people, and a wrong merge attributes one person's activity to another while
  // a split is at least visible as two groups. Closing it properly needs a
  // tenant's own UPN suffix list, which no log line carries. Pinned so the
  // number cannot grow quietly and so the decision stays on the record.
  ok(splitByEmail.length <= 18,
    `6: email-style identities left whole, and the count is recorded (${splitByEmail.length}: ${splitByEmail.join(", ")})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ one person is one grouping key");
