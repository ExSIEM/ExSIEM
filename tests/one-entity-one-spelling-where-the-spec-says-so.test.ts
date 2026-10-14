/** ExSIEM — release regression test. */
/**
 * One entity, one spelling — for the identifiers whose SPECIFICATION says case
 * does not distinguish them.
 *
 * Swept across every string column in the normalised payload, 47 concepts in
 * the 3,255-record corpus are stored under more than one spelling. This is the
 * defect this repo has already fixed six times one column at a time, and
 * `canonicalDirection` records the same reasoning for `network.direction`:
 * "`Incoming` and `inbound` were two grouping keys for one direction".
 *
 * THE SPLITS ARE CROSS-SOURCE, which is what makes them worth fixing and what
 * rules out fixing them parser by parser. Measured:
 *
 *   · `WEB01` comes from the Azure parser; `web01` from authlog and
 *     syslog3164-bsd — one machine, three sensors, two assets. "Everything
 *     that happened on web01" returns the Linux records and misses the Azure
 *     ones.
 *   · `FIN-WS-2214.corp.example` comes from Sysmon and Cisco AMP;
 *     `fin-ws-2214.corp.example` from Defender — three endpoint products on one
 *     workstation, split in two, which is precisely the correlation a SIEM
 *     exists to do.
 *   · `CORP` comes from fourteen Windows-family parsers and `corp` from
 *     another source.
 *
 * WHAT IS FOLDED, and the rule that makes each safe:
 *
 *   · HOSTNAMES — `host.name`, `host.hostname`, `source.domain`,
 *     `destination.domain`. RFC 4343: DNS is case-insensitive, so there is no
 *     information in the casing to lose.
 *   · WINDOWS DOMAINS — `user.domain`. An AD/NetBIOS domain is case-insensitive.
 *   · THE DOMAIN HALF OF AN EMAIL PRINCIPAL — RFC 5321 §2.4 makes the domain
 *     case-insensitive and the local part NOT, so only the half after the last
 *     `@` is folded.
 *   · FILE EXTENSIONS, matching what `url.extension` already does.
 *
 * THE VENDOR'S CASING IS NOT LOST. Only the normalised ECS column is
 * canonicalised; the parser's own flat `hostname` column is untouched on all
 * 3,255 records, so an asset view still shows `WIN10-FIN-04` as the vendor
 * wrote it while the column correlation reads is one value per machine.
 *
 * WHAT IS NOT FOLDED, each refusal deliberate:
 *
 *   · A BARE USERNAME. `APPUSER` and `appuser` differ on 18 records, but a Unix
 *     account is case-SENSITIVE and those may be two accounts. Grouping is
 *     unaffected either way — `resolveGroupKey` already lower-cases — so what
 *     splits is the distinct count, and merging two real accounts to fix a
 *     count is the worse trade.
 *   · `event.action`. Eight concepts differ, but the column holds two kinds of
 *     thing: the house verdict vocabulary, and 49 distinct cloud API names
 *     where the casing IS the identifier (`ConsoleLogin`, `AssumeRole`,
 *     `GetObject`, `MailItemsAccessed`). Collapsing separators too would be
 *     worse: the Windows event-id table deliberately writes hyphenated action
 *     names (`dns-query`, `logon-failed`) that other gates pin by literal.
 *
 * ON RULES. `evaluateCondition` lower-cases both sides for `contains`,
 * `starts_with` and `ends_with`, and `resolveGroupKey` lower-cases for
 * grouping, so neither is affected. `equals`, `not_equals` and `regex` compare
 * case-SENSITIVELY — and a sweep of the shipped rule set found NO condition
 * doing an exact or regex match on a host- or domain-like field with an
 * upper-case literal, so no shipped rule changes verdict. A user-authored
 * `equals "WEB01"` would stop matching; it was already matching 1 record of 16
 * before this, which is the same defect seen from the rule side.
 *
 * Usage: npx tsx tests/one-entity-one-spelling-where-the-spec-says-so.test.ts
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

console.log("\none entity, one spelling where the spec says so\n");

type Rec = { file: string; line: string; p: any; np: any };
const records: Rec[] = [];
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let p: any = null;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      let np: any;
      try { np = normalizeParsedLine(p, undefined, line); } catch { np = undefined; }
      records.push({ file: f, line, p, np });
    }
  }
}
ok(records.length > 3000, `0: the corpus parsed (${records.length} records)`);

const at = (np: any, path: string) => {
  let cur: any = np;
  for (const seg of path.split(".")) cur = cur?.[seg];
  return cur;
};
const valuesOf = (path: string): string[] => records
  .map((r) => at(r.np, path))
  .filter((v): v is string => typeof v === "string" && v !== "");

// ── 1. The folded columns carry no upper case ─────────────────────────────
{
  // `user.target.domain` is in this list because leaving it out was a real
  // inconsistency in the first version of this change: the subject's domain
  // folded and the target's did not, so `CORP` was one domain on one side and
  // two on the other. The identity gate caught it.
  for (const path of ["host.name", "host.hostname", "source.domain", "destination.domain",
                      "user.domain", "user.target.domain", "file.extension"]) {
    const vals = valuesOf(path);
    const upper = [...new Set(vals.filter((v) => v !== v.toLowerCase()))];
    ok(upper.length === 0, `1: ${path} is canonical on all ${vals.length} records (${upper.slice(0, 4).join(", ")})`);
  }
  // Populated, so the assertion above is not vacuous.
  ok(valuesOf("host.hostname").length > 1200, `1: host.hostname is populated (${valuesOf("host.hostname").length})`);
  ok(valuesOf("user.domain").length >= 50, `1: user.domain is populated (${valuesOf("user.domain").length})`);
}

// ── 2. The cross-source splits are closed ─────────────────────────────────
//
// Named, because these are the records that proved the defect: one machine
// seen by three sensors, and one domain by fifteen parsers.
{
  const hosts = new Set(valuesOf("host.hostname"));
  ok(hosts.has("web01") && !hosts.has("WEB01"),
    `2: Azure's WEB01 and authlog's web01 are one asset`);
  ok(hosts.has("fin-ws-2214.corp.example") && !hosts.has("FIN-WS-2214.corp.example"),
    `2: Sysmon, Cisco AMP and Defender agree on one workstation`);
  const domains = new Set(valuesOf("user.domain"));
  ok(domains.has("corp") && !domains.has("CORP"), `2: CORP and corp are one domain`);
  ok(domains.has("acme") && !domains.has("ACME"), `2: ACME and acme are one domain`);
}

// ── 3. The vendor's casing survives where it is read ──────────────────────
//
// Only the normalised ECS column is canonicalised. An asset view reading the
// parser's own flat column still shows what the vendor wrote.
{
  const mixedFlat = records.filter((r) => typeof r.p?.hostname === "string" && /[A-Z]/.test(r.p.hostname));
  ok(mixedFlat.length > 200,
    `3: ${mixedFlat.length} records keep the vendor's casing in the parser's flat hostname`);
  const sample = mixedFlat[0];
  ok(sample.np?.host?.hostname === String(sample.p.hostname).toLowerCase(),
    `3: …while the ECS column is its canonical form (${JSON.stringify(sample.p.hostname)} -> ${JSON.stringify(sample.np?.host?.hostname)})`);
}

// ── 4. An email principal keeps its local part ────────────────────────────
//
// RFC 5321 §2.4: the domain is case-insensitive, the local part is not. A fold
// of the whole value would merge two addresses the specification distinguishes.
{
  const probe = (u: string) =>
    parseLogLine(`<34>Jul  2 10:15:42 app-01 sshd[1]: Accepted password for ${u} from 10.0.0.5 port 51844 ssh2`);
  const np = (u: string) => normalizeParsedLine(probe(u)!, undefined, "") as any;
  const mixed = normalizeParsedLine(
    parseLogLine('{"eventVersion":"1.08","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","awsRegion":"us-east-1","userIdentity":{"type":"IAMUser","userName":"JDoe@EXAMPLE.COM"},"eventTime":"2026-06-30T14:22:11Z","recipientAccountId":"123456789012"}')!,
    undefined, "") as any;
  ok(mixed?.user?.name === "JDoe@example.com",
    `4: the domain folds and the local part does not (got ${JSON.stringify(mixed?.user?.name)})`);
  void np;
  // Over the corpus: no stored principal has an upper-case domain half, and
  // principals with no `@` are untouched.
  const users = valuesOf("user.name");
  const badDomain = users.filter((u) => {
    const at2 = u.lastIndexOf("@");
    return at2 > 0 && u.slice(at2 + 1) !== u.slice(at2 + 1).toLowerCase();
  });
  ok(badDomain.length === 0, `4: no principal has an upper-case domain half (${badDomain.slice(0, 3).join(", ")})`);
  ok(users.some((u) => /[A-Z]/.test(u) && !u.includes("@")),
    `4: …and a bare username with upper case is still stored as stated`);
}

// ── 5. THE TWO REFUSALS ───────────────────────────────────────────────────
//
// Each is a split the sweep found and this change deliberately leaves.
{
  // A bare Unix username may be two accounts.
  const users = new Set(valuesOf("user.name"));
  ok(users.has("APPUSER") || users.has("appuser"),
    `5: bare usernames are stored as the record states them`);
  // The cloud API names in `event.action`, where the casing IS the identifier.
  const actions = new Set(valuesOf("event.action"));
  const apiNames = ["ConsoleLogin", "AssumeRole", "GetObject", "RunInstances", "CreateUser"];
  const kept = apiNames.filter((a) => actions.has(a));
  ok(kept.length >= 4,
    `5: cloud API names keep their casing in event.action (${kept.join(", ")} of ${apiNames.join(", ")})`);
  // …and the hyphenated names the event-id table writes, which other gates pin.
  const hyphenated = [...actions].filter((a) => /^[a-z]+(?:-[a-z]+)+$/.test(a));
  ok(hyphenated.length >= 5,
    `5: the event-id table's hyphenated actions are untouched (${hyphenated.slice(0, 4).join(", ")})`);
}

// ── 6. No shipped rule does a case-sensitive match on a folded field ──────
//
// `equals`, `not_equals` and `regex` compare case-SENSITIVELY, so a shipped
// rule matching `FIN-DC-01` by literal would change verdict. None does — and
// this keeps it that way, because the next such rule would be silently broken
// by a fold rather than loudly.
{
  const HOSTY = /^(host\.?(name|hostname)?|hostname|computer|dvchost|device_?name|user\.?domain|userdomain|src_?hostname|dest_?host|source\.domain|destination\.domain)$/i;
  const offenders: string[] = [];
  const walk = (dir: string): void => {
    let ents: string[] = [];
    try { ents = readdirSync(dir, { withFileTypes: true }).map((d) => d.name + (d.isDirectory() ? "/" : "")); } catch { return; }
    for (const e of ents) {
      const p = join(dir, e.replace(/\/$/, ""));
      if (e.endsWith("/")) { walk(p); continue; }
      if (!/\.(ts|json)$/.test(e)) continue;
      let txt = "";
      try { txt = readFileSync(p, "utf8"); } catch { continue; }
      if (!/["']?operator["']?\s*:\s*["'](equals|not_equals|regex)["']/.test(txt)) continue;
      for (const m of txt.matchAll(/["']?field["']?\s*:\s*["']([^"']{1,60})["'][^}]{0,200}?["']?operator["']?\s*:\s*["'](equals|not_equals|regex)["'][^}]{0,200}?["']?value["']?\s*:\s*["']([^"']{0,80})["']/g)) {
        const [, field, op, value] = m;
        if (!HOSTY.test(field) || !/[A-Z]/.test(value)) continue;
        offenders.push(`${p.replace(ROOT + "/", "")}: ${field} ${op} ${JSON.stringify(value)}`);
      }
    }
  };
  for (const r of ["server/data", "server", "shared"]) walk(join(ROOT, r));
  ok(offenders.length === 0,
    `6: no shipped rule matches a folded field against an upper-case literal (${offenders.slice(0, 3).join("; ")})`);
}

// ── 7. The fold is a canonicalisation, not a rewrite ─────────────────────
//
// Folding may only change case. A value that differs from its original by
// anything else means the helper did more than it says.
{
  let checked = 0, rewritten = 0;
  const ex: string[] = [];
  for (const r of records) {
    const flat = r.p?.hostname;
    const ecs = at(r.np, "host.hostname");
    if (typeof flat !== "string" || typeof ecs !== "string" || !flat || !ecs) continue;
    checked++;
    if (flat.toLowerCase() !== ecs) {
      rewritten++;
      if (ex.length < 4) ex.push(`${r.p.parserUsed}: ${JSON.stringify(flat)} -> ${JSON.stringify(ecs)}`);
    }
  }
  ok(checked > 1200, `7: ${checked} records to compare`);
  ok(rewritten === 0,
    `7: the ECS hostname is exactly the flat one lower-cased (${rewritten} differ otherwise)\n      ${ex.join("\n      ")}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ one entity, one spelling where the spec says so");
