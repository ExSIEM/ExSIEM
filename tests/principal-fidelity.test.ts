/**
 * The principal is who did it. A record that names one and yields no `user`
 * cannot be grouped, thresholded, or attributed to a person.
 *
 * Found by an invariant sweep over real vendor records: flag any line that
 * explicitly names a principal — an email, a DOMAIN\account, a documented user
 * field — while the parsed result carries no `user`. Four hits, and the split
 * is the point of this file: TWO were real, and TWO would have been actively
 * harmful to "fix".
 *
 *   REAL
 *   • GCP Security Command Center puts it in `sourceProperties.principalEmail`,
 *     which nothing read — so a PERSISTENCE_IAM_ANOMALOUS_GRANT finding, whose
 *     entire subject is a principal, named nobody.
 *   • NXLog's im_msvistalog FLATTENS event data onto the top level, and the
 *     parser read `obj.EventData ?? {}`. On the flattened form every field was
 *     lost: a 4720 (user account created) rendered as "[EventID 4720] User
 *     account created" with no account, no creator, no domain, no source IP.
 *     The same NXLog flattening was already fixed in
 *     parseWindowsPowerShellJson — this was the second parser with it.
 *
 *   NOT REAL, and pinned as such
 *   • The AWS WAF record's `user=admin` is inside `httpRequest.args` — it is
 *     the SQL-injection PAYLOAD, not an identity. Promoting it would attribute
 *     an attacker's query string to an account that may well exist.
 *   • SentinelOne Ranger's `accountName: "Contoso Ltd"` is the TENANT, not a
 *     person. Filing a company name in the identity column poisons every
 *     user-keyed rule that groups by it.
 *
 * This file also pins the extractor's input. `_extractDetectionFields` used to
 * read `result.rawLine`, and 165 parsers truncate that — usually
 * `JSON.stringify(obj).substring(0, 500)` — so the shared sweep was reading a
 * lossy, frequently invalid copy of the record.
 *
 * Run:  npx tsx tests/principal-fidelity.test.ts
 *
 * Stump Industries, LLC
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));

async function main() {
  const { parseLogLine } = await import("../server/logParsers.ts");

  const dir = join(here, "fixtures", "parser-corpus");
  const byLabel = new Map<string, string>();
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let entries: any[];
    try { entries = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    if (!Array.isArray(entries)) continue;
    for (const e of entries) if (e?.label && e?.line && !byLabel.has(e.label)) byLabel.set(e.label, e.line);
  }
  const parse = (label: string) => {
    const l = byLabel.get(label);
    return l ? (parseLogLine as any)(l) : null;
  };

  // Identity hygiene (server/parsers/identityHygiene.ts) splits a qualified
  // principal at ingest: `CORP\\svc_deploy` is `user: "svc_deploy"` with the
  // directory in `fields.userDomain`. The principal is still named — in two
  // halves, so that it is ONE grouping key across every product that reports it.
  console.log("\n=== a record that names a principal yields one ===");
  {
    const scc: any = parse("gcp-scc-finding");
    ok(scc?.parserUsed === "gcp-scc", "the GCP SCC finding still routes to gcp-scc");
    ok(scc?.user === "deploy-svc@acme-prod-payments.iam.gserviceaccount.com",
      "SCC puts the principal in `sourceProperties.principalEmail`, which nothing read — so a PERSISTENCE_IAM_ANOMALOUS_GRANT finding, whose entire subject is a principal, named nobody");

    const nx: any = parse("nxlog-windows-event");
    ok(nx?.parserUsed === "nxlog-windows-event", "the NXLog Windows event still routes to nxlog-windows-event");
    ok(nx?.user === "svc_deploy" && nx?.fields?.userDomain === "CORP",
      "NXLog's im_msvistalog FLATTENS event data onto the top level and the parser read `obj.EventData ?? {}` — so on the shape NXLog actually ships, a 4720 account-creation carried no account, no creator and no domain");
    ok(String(nx?.message).includes("svc_deploy"),
      "…and the message says which account was created, rather than just that one was");
  }

  console.log("\n=== both NXLog shapes work — the fix widens, it does not replace ===");
  {
    const nested: any = (parseLogLine as any)(JSON.stringify({
      EventID: 4625, Channel: "Security", SourceName: "Microsoft-Windows-Security-Auditing",
      Hostname: "DC01", EventData: { TargetUserName: "jdoe", TargetDomainName: "CORP", IpAddress: "10.44.2.117" },
    }));
    ok(nested?.user === "jdoe" && nested?.fields?.userDomain === "CORP" && nested?.sourceIp === "10.44.2.117",
      "the NESTED EventData shape still parses — the top-level read is a fallback, so a shipper that does wrap its data is unaffected");
    const flat: any = (parseLogLine as any)(JSON.stringify({
      EventID: 4625, Channel: "Security", SourceName: "Microsoft-Windows-Security-Auditing",
      Hostname: "DC01", Message: "An account failed to log on",
      TargetUserName: "jdoe", TargetDomainName: "CORP", IpAddress: "10.44.2.117",
    }));
    ok(flat?.user === "jdoe" && flat?.fields?.userDomain === "CORP" && flat?.sourceIp === "10.44.2.117",
      "…and the FLATTENED shape now yields the same user and source IP");
  }

  console.log("\n=== a value that is not a principal does not become one ===");
  {
    // The half of the sweep that must NOT be acted on.
    const waf: any = parse("aws-waf-log");
    ok(waf && !waf.user,
      "the AWS WAF record's `user=admin` sits inside httpRequest.args — it is the SQL-injection PAYLOAD, and promoting it would attribute an attacker's query string to an account that may well exist");
    ok(waf?.sourceIp === "203.0.113.7",
      "…while the attacker's clientIp IS captured, which is the field that record actually identifies someone by");

    const ranger: any = parse("parseSentinelOneRangerJson");
    ok(ranger && !ranger.user,
      "SentinelOne Ranger's `accountName: \"Contoso Ltd\"` is the TENANT, not a person — a company name in the identity column poisons every user-keyed rule that groups by it");
  }

  console.log("\n=== the shared extractor reads the whole record, not a truncated copy ===");
  {
    // 165 parsers truncate rawLine, most as JSON.stringify(obj).substring(0,500).
    // The extractor read that, so anything past 500 characters was invisible to
    // every parser at once.
    const pad = "y".repeat(520);
    const line = JSON.stringify({
      _id: "6600a1f2", type: "incident", category: "reverseShell", severity: "high",
      time: "2026-03-11T14:02:13.123Z", hostname: "ip-10-14-22-31",
      attackTechniques: ["execution"], msg: "shell spawned", filler: pad,
      ProcessName: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c whoami",
    });
    const p: any = (parseLogLine as any)(line);
    ok(line.length > 500 && String(p?.rawLine ?? "").length < line.length,
      `the fixture is longer than the truncation point and the parser does truncate rawLine (${String(p?.rawLine ?? "").length} of ${line.length}) — otherwise this case proves nothing`);
    ok(p?.fields?.processName === "C:\\Windows\\System32\\cmd.exe" && p?.fields?.commandLine === "cmd.exe /c whoami",
      "…and the fields past character 500 are still extracted, because the sweep now reads the line as received rather than the parser's shortened copy");
  }

  console.log("\n=== a vendor record is not degraded to the generic catch-all ===");
  {
    // nginx's ERROR log is a completely different shape from its access log,
    // and only the CLF form was handled — so the half of an ingress feed an
    // operator actually watches (upstream timeouts, 502s, connection refused)
    // fell through to the syslog catch-all with source="syslog": no client, no
    // upstream, no server name, and invisible to every ingress-scoped rule.
    const err: any = (parseLogLine as any)(
      "Aug  8 12:45:17 node-1 nginx_ingress: 2026/08/08 12:45:17 [error] 41#41: *8821 upstream timed out "
      + '(110: Connection timed out) while reading response header from upstream, client: 198.51.100.77, '
      + 'server: siem.corp.example, request: "GET /api/search?q=failed HTTP/1.1", '
      + 'upstream: "http://10.244.1.9:5000/api/search?q=failed", host: "siem.corp.example"');
    ok(err?.parserUsed === "nginx-ingress",
      "an nginx ingress ERROR line is claimed by the ingress parser rather than falling through to the generic syslog catch-all");
    ok(err?.sourceIp === "198.51.100.77" && err?.destinationIp === "10.244.1.9" && err?.port === 5000,
      "…and it yields the client and the upstream it failed to reach, which is what makes an upstream timeout actionable");
    ok(err?.level === "error" && err?.hostname === "siem.corp.example",
      "…graded from nginx's own [error] tag, and attributed to the server name it was serving");
    // The syslog relay stamps its own header, and it drifts from the app's
    // clock. This case makes them DIFFER on purpose: with the two equal, the
    // parseLogLine backfill rescues a parser that ignored nginx's clock
    // entirely, so the assertion proved nothing.
    const skewed: any = (parseLogLine as any)(
      "Aug  8 12:59:02 node-1 nginx_ingress: 2026/08/08 12:45:17 [error] 41#41: *8821 upstream timed out "
      + '(110: Connection timed out) while reading response header from upstream, client: 198.51.100.77, '
      + 'server: siem.corp.example, upstream: "http://10.244.1.9:5000/x"');
    ok(skewed?.timestamp instanceof Date && skewed.timestamp.toISOString() === "2026-08-08T12:45:17.000Z",
      `…and the time is nginx's own YYYY/MM/DD clock — which \`new Date\` will not take unaided — not the relay's header, which here is 14 minutes later  [got ${skewed?.timestamp instanceof Date ? skewed.timestamp.toISOString() : skewed?.timestamp}]`);

    // The access-log form must keep working — the branch is additive.
    const clf: any = (parseLogLine as any)(
      'Aug  8 12:45:17 node-1 nginx-ingress: 198.51.100.77 - jdoe [08/Aug/2026:12:45:17 +0000] '
      + '"GET /api/x HTTP/1.1" 502 1234');
    ok(clf?.parserUsed === "nginx-ingress" && clf?.sourceIp === "198.51.100.77" && clf?.level === "error",
      "…and the CLF access-log form is unchanged: the error branch runs only when the CLF anchor fails");
  }

  console.log("\n=== corpus-wide: no real record names a principal and yields none ===");
  {
    const lines: Array<{ label: string; line: string }> = [];
    for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
      let entries: any[];
      try { entries = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
      if (!Array.isArray(entries)) continue;
      for (const e of entries) if (e?.line && !/^gen-/.test(e.label ?? "")) lines.push({ label: e.label ?? "?", line: e.line });
    }
    // Only DOCUMENTED principal fields count. A bare `user=` anywhere in the
    // text is what produced the AWS WAF false positive, so the JSON form is
    // required to name a real field rather than appear inside a query string.
    const NAMED = /"(?:userName|user_name|username|userPrincipalName|principalEmail|actorUserPrincipalName|samAccountName|user_email|loginName|SubjectUserName|TargetUserName|alternateId)"\s*:\s*"([^"]{2,80})"/i;
    const BAD = /^(?:n\/a|unknown|none|null|-|\d+$)/i;
    const offenders: string[] = [];
    for (const { label, line } of lines) {
      let p: any; try { p = (parseLogLine as any)(line); } catch { continue; }
      if (!p || p.user) continue;
      const v = NAMED.exec(line)?.[1];
      if (!v || BAD.test(v)) continue;
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v) || /^[0-9a-f]{32,}$/i.test(v)) continue;
      offenders.push(`${p.parserUsed} (${label}) names "${v}"`);
    }
    ok(offenders.length === 0,
      `no real vendor record names a principal in a documented field and yields no user (${lines.length} lines checked)`
      + (offenders.length ? ` — ${[...new Set(offenders)].slice(0, 6).join("; ")}` : ""));
  }

  console.log(`\nprincipal-fidelity: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("Principals survive the parse; payloads and tenants do not become principals.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
