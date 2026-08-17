// A parser whose gates cannot all be satisfied at once is dead code that looks
// alive. This pins the ones that were.
//
// THE CLASS
// tools/audit-parser-reachability.ts looks for INVENTED PREFIXES — a gate that
// demands `nxos_version=` when no Cisco device emits such a field. It reported
// 0 provably-gated-out parsers, and that was correct on its own terms.
//
// It cannot see a different failure: gates that are individually plausible but
// MUTUALLY EXCLUSIVE. parseNginxIngress had three:
//
//   1. /nginx.ingress|ingress.nginx|kubernetes.io\/ingress/   an ingress marker
//   2. /\[nginx\]|nginx_ingress|ingress_nginx/                a second marker
//   3. /^(\S+)\s+-\s+(\S+)\s+\[...\]\s+"..."\s+(\d+)\s+(\d+)/ anchored CLF
//
// Every real line fails at least one:
//
//   · bare container stdout starts with the client IP and satisfies (3), but the
//     k8s access-log format contains no "nginx" token anywhere in the payload,
//     so (1) and (2) reject it
//   · a syslog-forwarded line carries the marker — in the program TAG — and that
//     same prefix pushes the client IP off the start, so the anchor in (3) fails
//
// And (2) accepted only the UNDERSCORE spellings, while both real products are
// hyphenated: `ingress-nginx` is the Kubernetes project (tag
// `ingress-nginx-controller`), `nginx-ingress` is NGINX Inc.'s.
//
// So the parser could never fire, and every ingress access log fell through to
// generic BSD syslog — losing status code, method, path, client IP and latency.
// A corpus fixture built FROM a gate can never expose this, because it is built
// to satisfy the gate it is testing. Only a line written from the VENDOR's
// documented format does.
//
// Run:  npx tsx tests/parser-gate-reachability.test.ts
//
//Stump Industries, LLC
import { parseLogLine } from "../server/logParsers";

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}
function eq(name: string, actual: unknown, expected: unknown) {
  check(name, Object.is(actual, expected), `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

console.log("\n═══ parser gate reachability ═══\n");

// The Kubernetes ingress-nginx DEFAULT access-log format, verbatim from its
// documentation — NOT constructed from the parser's gate:
//   $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
//   "$http_referer" "$http_user_agent" $request_length $request_time
//   [$proxy_upstream_name] [$proxy_alternative_upstream_name] $upstream_addr
//   $upstream_response_length $upstream_response_time $upstream_status $req_id
const CLF =
  '203.0.113.42 - - [08/Aug/2026:12:44:03 +0000] "POST /api/v1/ingest HTTP/2.0" 200 412 ' +
  '"-" "exsiem-agent/1.29.6" 883 0.042 [default-exsiem-svc-5000] [] 10.244.2.17:5000 412 0.041 200 5f1c2a3b';

// ── 1. Every real transport form reaches the parser ──────────────────────────
{
  const forms: [string, string][] = [
    ["BSD syslog, k8s project tag", `Aug  8 12:44:03 node-3 ingress-nginx-controller: ${CLF}`],
    ["BSD syslog, NGINX Inc. tag", `Aug  8 12:44:03 node-3 nginx-ingress-controller: ${CLF}`],
    ["with <PRI> and a pid", `<190>Aug  8 12:44:03 node-3 ingress-nginx-controller[41]: ${CLF}`],
    ["ISO-8601 syslog header", `2026-08-08T12:44:03Z node-3 ingress-nginx-controller: ${CLF}`],
  ];
  for (const [name, line] of forms) {
    const r: any = parseLogLine(line);
    eq(`1a ${name} reaches nginx-ingress`, r?.parserUsed, "nginx-ingress");
  }
}

// ── 2. It extracts what generic syslog cannot ────────────────────────────────
// Firing is only half of it: the point of a vendor parser is the fields. Before
// the fix these lines produced a generic syslog event with none of them.
{
  const r: any = parseLogLine(`Aug  8 12:44:03 node-3 ingress-nginx-controller: ${CLF}`);
  eq("2a the client IP is extracted", r?.sourceIp, "203.0.113.42");
  eq("2b the HTTP status is extracted", r?.fields?.httpStatus, 200);
  eq("2c the method is extracted", r?.fields?.httpMethod, "POST");
  check("2d the path is extracted", JSON.stringify(r?.fields ?? {}).includes("/api/v1/ingest"), JSON.stringify(r?.fields));
  eq("2e it is categorised as a web server event", r?.category, "webserver");

  // The CLF bracket date is not parseable by `new Date` — a parser that fires
  // but emits an invalid timestamp poisons every time-ordered query downstream.
  const t = new Date(r?.timestamp);
  check("2f the CLF bracket date parses to a real instant", !Number.isNaN(t.getTime()), String(r?.timestamp));
  eq("2g and to the right one", t.toISOString(), "2026-08-08T12:44:03.000Z");
}

// ── 3. A 5xx is not reported as a success ────────────────────────────────────
{
  const err = CLF.replace('HTTP/2.0" 200 412', 'HTTP/2.0" 503 0');
  const r: any = parseLogLine(`Aug  8 12:44:03 node-3 ingress-nginx-controller: ${err}`);
  eq("3a a 503 still reaches the parser", r?.parserUsed, "nginx-ingress");
  eq("3b the status is carried through", r?.fields?.httpStatus, 503);
  check("3c and it is not levelled as info", r?.level !== "info", `level=${r?.level}`);
}

// ── 4. The gates still reject what is not an ingress log ─────────────────────
// The fix widens reachability; it must not turn this into a catch-all. An
// over-broad parser is a different bug with the same cause.
{
  // Bare CLF with no ingress marker: correctly NOT claimed as ingress, because
  // nothing in it distinguishes ingress from any other web server.
  const bare: any = parseLogLine(CLF);
  check("4a a bare CLF line is not claimed as ingress", bare?.parserUsed !== "nginx-ingress", String(bare?.parserUsed));

  // Plain nginx, not the ingress controller.
  const plain: any = parseLogLine('Aug  8 12:44:03 web-1 nginx: 203.0.113.42 - - [08/Aug/2026:12:44:03 +0000] "GET / HTTP/1.1" 200 12');
  check("4b plain nginx is not claimed as ingress", plain?.parserUsed !== "nginx-ingress", String(plain?.parserUsed));

  // The marker present but no CLF payload behind it — must not fire on a
  // controller log line that is not an access log.
  const notAccess: any = parseLogLine("Aug  8 12:45:00 node-3 ingress-nginx-controller: Configuration changes detected, backend reload required");
  check("4c a non-access controller line is not claimed", notAccess?.parserUsed !== "nginx-ingress", String(notAccess?.parserUsed));
}

// ── 5. The gates are not mutually exclusive any more ─────────────────────────
// The invariant, stated directly against the source so a future edit that
// re-anchors the CLF match against the raw line fails here rather than silently
// killing the parser again.
{
  // The parser implementations live in server/parsers/*.ts since the mechanical
  // split; concatenate the barrel and every pack so the source anchor is found
  // wherever the parser body now resides.
  const fsm = await import("fs");
  const pathm = await import("path");
  const packDir = pathm.join(process.cwd(), "server", "parsers");
  const src = [pathm.join(process.cwd(), "server", "logParsers.ts"),
    ...fsm.readdirSync(packDir).filter((f) => f.endsWith(".ts")).sort().map((f) => pathm.join(packDir, f))]
    .map((f) => fsm.readFileSync(f, "utf8")).join("\n");
  const fnAt = src.indexOf("function parseNginxIngress");
  const body = src.slice(fnAt, fnAt + 2000);

  check("5a the CLF match runs against the syslog BODY, not the raw line",
    /_extSyslogBody\(line\)/.test(body),
    "the anchored CLF match is applied to the raw line again — a syslog prefix will kill it");
  check("5b both hyphenated controller names are accepted",
    /nginx-ingress/.test(body) && /ingress-nginx/.test(body),
    "only the underscore spellings are accepted; neither real product tag matches");
}

// ── Result ───────────────────────────────────────────────────────────────────

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) {
  console.log(`✓ parser gate reachability: ${passed} assertions passed`);
  process.exit(0);
} else {
  console.log(`✗ parser gate reachability: ${failures.length} failed, ${passed} passed\n`);
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
