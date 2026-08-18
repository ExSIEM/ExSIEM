// Test bed for the issue report and the log collector.
//
// These two tools build files that a user UPLOADS. That makes redaction the
// highest-stakes code in either of them: a leaked FIELD_ENCRYPTION_KEY is worse
// than every bug the report would have helped fix. So the bulk of this suite is
// not "does the report contain the right sections" — it is "can a secret get
// out", asked from as many angles as I can construct.
//
// The redaction has two independent layers and both are tested separately AND
// together, because the whole design rests on the second one catching what the
// first cannot know about:
//
//   layer 1  by NAME   — a variable whose name looks secret is never read
//   layer 2  by SHAPE  — every surviving string is scanned for credential shapes
//
// The env var names below are not invented. They are the real secret-bearing
// variables this codebase reads, taken from a grep of process.env across
// server/, shared/ and tools/ (~380 variables, these are the dangerous ones).
//
// Run:  npx tsx tests/exsiem-issue-report.test.ts
//       npm run test:health
//
//Stump Industries, LLC
import fs from "fs";
import os from "os";
import path from "path";
import {
  redact, redactDeep, safeUrl, describeEnv, groupLogLines,
  SECRET_NAME_PATTERN, URL_NAME_PATTERN, buildReport,
} from "../tools/exsiem-issue-report.mjs";
import { collectFile, lineTimestamp } from "../tools/collect-logs.mjs";

let passed = 0;
const failures: string[] = [];

function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}
function eq(name: string, actual: unknown, expected: unknown) {
  check(name, Object.is(actual, expected), `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}
// The assertion that matters most: the marker must not survive anywhere.
function noLeak(name: string, haystack: string, marker: string) {
  check(name, !haystack.includes(marker), `"${marker}" SURVIVED in: ${haystack.slice(0, 300)}`);
}

console.log("\n═══ issue report · redaction ═══\n");

// ── 1. Every real secret-bearing variable is caught by name ──────────────────
// This is the list that matters. If a name here is not matched, its value is
// printed verbatim into an uploaded file.
{
  const SECRET_VARS = [
    "FIELD_ENCRYPTION_KEY", "SESSION_SECRET", "CLUSTER_KEY", "METRICS_TOKEN",
    "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GOOGLE_AI_API_KEY", "SENDGRID_API_KEY",
    "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "HIBP_API_KEY",
    "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "AWS_SESSION_TOKEN",
    "LDAP_BIND_PASSWORD", "SAML_PRIVATE_KEY", "SAML_CERT", "VAPID_PRIVATE_KEY",
    "EXSIEM_COLD_MASTER_KEY", "EXSIEM_COLD_MASTER_KEY_RING", "EXSIEM_COLD_MASTER_KEY_ID",
    "LOG_ENCRYPTION_MASTER_KEY", "ORI_ENCRYPTION_KEY", "EXSIEM_LICENSE_KEY",
    "EXSIEM_ENROLLMENT_TOKEN", "EXSIEM_UI_PASSWORD", "SMOKE_PASSWORD",
    "BEATS_SHARED_TOKEN", "OIDC_CLIENT_SECRET", "KAFKA_SASL_PASSWORD",
    "CLICKHOUSE_PASSWORD", "EXSIEM_CLUSTER_TLS_KEY", "EXSIEM_CLUSTER_CA",
    "GOOGLE_APPLICATION_CREDENTIALS", "BEATS_TLS_KEY_PATH", "BEATS_TLS_CLIENT_CA",
  ];
  for (const name of SECRET_VARS) {
    check(`1a ${name} is recognised as secret-bearing`, SECRET_NAME_PATTERN.test(name));
  }

  // And each one's value really is withheld end to end.
  const env: Record<string, string> = {};
  for (const [i, name] of SECRET_VARS.entries()) env[name] = `LEAKMARKER${i}xyzzy`;
  const { shown, setButHidden } = describeEnv(env);
  const rendered = JSON.stringify(shown);
  for (const [i, name] of SECRET_VARS.entries()) {
    noLeak(`1b ${name} value never printed`, rendered, `LEAKMARKER${i}xyzzy`);
  }
  eq("1c every secret var is listed as withheld", setButHidden.length, SECRET_VARS.length);
  check("1d withheld entries still report the length, which is diagnostic",
    setButHidden.every(([, state]: any) => /set \(\d+ chars\)/.test(state)), JSON.stringify(setButHidden[0]));
}

// ── 2. Ordinary config is still shown ────────────────────────────────────────
// Redaction that hides everything is useless. The report has to stay diagnostic.
{
  const { shown } = describeEnv({
    NODE_ENV: "production", PORT: "5000", EXSIEM_MODE: "ingest",
    CLUSTER_WORKERS: "8", DB_MAX_CONNECTIONS: "40", LOG_LEVEL: "info",
    INGEST_SPOOL_ENABLED: "true", BATCH_MAX_WAIT_MS: "250",
  });
  const map = new Map(shown as [string, string][]);
  eq("2a NODE_ENV is shown", map.get("NODE_ENV"), "production");
  eq("2b EXSIEM_MODE is shown", map.get("EXSIEM_MODE"), "ingest");
  eq("2c CLUSTER_WORKERS is shown", map.get("CLUSTER_WORKERS"), "8");
  eq("2d DB_MAX_CONNECTIONS is shown", map.get("DB_MAX_CONNECTIONS"), "40");
  eq("2e all 8 operational vars survive", shown.length, 8);
}

// ── 2b. Identity and unknown variables are withheld (EX27-001) ───────────────
// HOSTNAME carries no credential shape, so both redaction layers passed it
// through and the raw hostname rode into a "Safe to upload" bundle. Values now
// travel only for allowlisted names; identity, path-like and unknown variables
// are recorded as set-with-length only.
{
  const { shown, setButHidden } = describeEnv({
    HOSTNAME: "siem-prod-04.corp.example",
    USER: "svc_exsiem_prod",
    LOGNAME: "svc_exsiem_prod",
    HOME: "/home/svc_exsiem_prod",
    PWD: "/home/svc_exsiem_prod/deploy",
    HTTPS_PROXY: "http://proxy4.dmz.corp.example:3128",
    VENDOR_AGENT_LABEL: "rack4-siem-prod-04",
    EXSIEM_DATA_DIR: "/srv/exsiem/data",
    EXSIEM_MODE: "ingest",
  });
  const rendered = JSON.stringify(shown);
  noLeak("2f HOSTNAME's value never printed", rendered, "siem-prod-04");
  noLeak("2g USER/LOGNAME's value never printed", rendered, "svc_exsiem_prod");
  noLeak("2h an unknown variable's value never printed", rendered, "rack4");
  noLeak("2i a proxy endpoint never printed", rendered, "proxy4.dmz");
  noLeak("2j a path-like value never printed, even on an allowlisted name", rendered, "/srv/exsiem/data");
  const hidden = new Map(setButHidden as [string, string][]);
  check("2k HOSTNAME is still recorded as set", hidden.has("HOSTNAME"), JSON.stringify([...hidden.keys()]));
  check("2l an unknown variable is still recorded as set", hidden.has("VENDOR_AGENT_LABEL"));
  // Secrets keep their diagnostic length; identity/unknown variables are
  // recorded as bare "set" — either way, never the value.
  check("2m withheld entries never carry a value",
    [...hidden.values()].every((v) => /^set( \(\d+ chars\))?$/.test(v)), JSON.stringify([...hidden.entries()].slice(0, 3)));
  eq("2n the allowlisted config value still shows — redaction must stay diagnostic",
    new Map(shown as [string, string][]).get("EXSIEM_MODE"), "ingest");
}

// ── 3. Connection strings: host kept, password gone ──────────────────────────
// The most useful line in the whole report and the most dangerous. Both halves
// are asserted: the credential must go AND the topology must stay.
{
  const url = "postgresql://exsiem:sup3rs3cr3tpw@db.internal.example:5432/exsiem?sslmode=require";
  const safe = safeUrl(url);
  noLeak("3a the password is removed", safe!, "sup3rs3cr3tpw");
  check("3b the host survives", safe!.includes("db.internal.example"), safe!);
  check("3c the port survives", safe!.includes("5432"), safe!);
  check("3d the database name survives", safe!.includes("/exsiem"), safe!);
  check("3e the user survives", safe!.includes("exsiem"), safe!);

  const { shown } = describeEnv({ DATABASE_URL: url, REDIS_URL: "redis://:hunter2@127.0.0.1:6379" });
  const rendered = JSON.stringify(shown);
  noLeak("3f DATABASE_URL password never printed", rendered, "sup3rs3cr3tpw");
  noLeak("3g REDIS_URL password never printed", rendered, "hunter2");
  check("3h but DATABASE_URL is still reported", rendered.includes("db.internal.example"), rendered);

  // A URL inside free text, not an env var — the shape layer must catch it too.
  const line = `error: connect ECONNREFUSED postgresql://exsiem:pl41nt3xt@10.0.0.5:5432/exsiem`;
  noLeak("3i credentials in a log line are removed", redact(line), "pl41nt3xt");
  check("3j and the host is still readable", redact(line).includes("10.0.0.5"), redact(line));
}

// ── 4. Credential shapes in free text ────────────────────────────────────────
// Layer 2 standing alone. Every one of these is a real vendor format.
{
  const cases: [string, string, string][] = [
    ["OpenAI key", "using sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345", "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345"],
    ["GitHub PAT", "token ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123", "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123"],
    ["GitHub fine-grained", "github_pat_11ABCDEFG0abcdefghijklmnop", "github_pat_11ABCDEFG0abcdefghijklmnop"],
    ["AWS access key", "AKIAIOSFODNN7EXAMPLE failed", "AKIAIOSFODNN7EXAMPLE"],
    ["AWS session key", "ASIAIOSFODNN7EXAMPLE expired", "ASIAIOSFODNN7EXAMPLE"],
    ["Slack token", "xoxb-1234567890-abcdefghijk", "xoxb-1234567890-abcdefghijk"],
    ["Google API key", "AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q", "AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"],
    ["SendGrid key", "SG.AbCdEfGhIjKlMnOpQr.StUvWxYz0123456789", "SG.AbCdEfGhIjKlMnOpQr.StUvWxYz0123456789"],
    ["JWT", "auth failed for eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27u", "eyJhbGciOiJIUzI1NiJ9"],
    ["bearer token", "authorization: Bearer abcdef1234567890xyz", "abcdef1234567890xyz"],
    ["basic auth", "Authorization: Basic ZXhzaWVtOnBhc3N3b3Jk", "ZXhzaWVtOnBhc3N3b3Jk"],
    ["64-char hex key", "key=" + "a1b2c3d4".repeat(8), "a1b2c3d4".repeat(8)],
    // The two shapes that slipped through the first cut of this redactor. Both
    // are what you get from the most common ways to generate a key, and both
    // sit under the 40-char threshold the rules originally used.
    ["32-char hex (openssl rand -hex 16)", "auth key a1b2c3d4e5f60718293a4b5c6d7e8f90 rejected", "a1b2c3d4e5f60718293a4b5c6d7e8f90"],
    ["32-byte url-safe base64", "token dGhpcy1pcy1hLXNlY3JldC1rZXktdmFsdWU_LQ used", "dGhpcy1pcy1hLXNlY3JldC1rZXktdmFsdWU_LQ"],
  ];
  for (const [label, input, marker] of cases) {
    noLeak(`4a ${label} is redacted`, redact(input), marker);
  }

  // JSON/KV fields whose KEY says secret, whatever the value looks like.
  const kv = [
    `{"password":"correcthorsebattery","user":"admin"}`,
    `{"apiKey":"short123","endpoint":"https://x"}`,
    `{"client_secret":"abc-def-ghi"}`,
    `token=myplaintexttoken&next=/home`,
    `SESSION_SECRET=notverysecret`,
  ];
  const markers = ["correcthorsebattery", "short123", "abc-def-ghi", "myplaintexttoken", "notverysecret"];
  for (const [i, input] of kv.entries()) {
    noLeak(`4b secret-named field ${i} is redacted`, redact(input), markers[i]);
  }

  // PEM private keys, in every header form OpenSSL emits.
  for (const kind of ["RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "PRIVATE KEY"]) {
    const pem = `-----BEGIN ${kind}-----\nMIIEowIBAAKCAQEAsupersecretkeymaterial\n-----END ${kind}-----`;
    noLeak(`4c ${kind} body is redacted`, redact(pem), "supersecretkeymaterial");
  }
}

// ── 4d. The process table ────────────────────────────────────────────────────
// A REAL leak, found by generating an actual bundle with planted secrets and
// grepping every byte of it. `ps auxww` captures full command lines, so a
// process started as `LDAP_BIND_PASSWORD=hunter2 node dist/index.js` puts the
// password in the process table and from there into the bundle. No shape rule
// can catch it — `hunter2` does not look like anything. The fix applies layer
// 1's knowledge (which NAMES are secret) to free text.
{
  const cases: [string, string, string][] = [
    ["inline env in ps output", "root 123 /bin/bash -c LDAP_BIND_PASSWORD=hunter2 node dist/index.js", "hunter2"],
    ["FIELD_ENCRYPTION_KEY in ps", "root 99 FIELD_ENCRYPTION_KEY=abc123plain node x.js", "abc123plain"],
    ["SESSION_SECRET in ps", "SESSION_SECRET=notrandom1 node dist/index.js", "notrandom1"],
    ["PGPASSWORD", "PGPASSWORD=mypgpass psql -h localhost", "mypgpass"],
    ["a .env line echoed into a log", "ANTHROPIC_API_KEY=sk-ant-plain123", "sk-ant-plain123"],
    ["--password= argument", "psql --password=hunter2 -h db", "hunter2"],
    ["--token argument", "curl --token abc123def -X POST", "abc123def"],
    ["--client-secret argument", "oidc --client-secret sh4red -u x", "sh4red"],
  ];
  for (const [label, input, marker] of cases) {
    noLeak(`4d ${label} is redacted`, redact(input), marker);
  }
  // The name must survive even though the value does not — knowing that
  // LDAP_BIND_PASSWORD was passed on the command line is itself diagnostic.
  check("4d9 the variable name survives so the reader knows it was set",
    redact("LDAP_BIND_PASSWORD=hunter2 node x").includes("LDAP_BIND_PASSWORD"),
    redact("LDAP_BIND_PASSWORD=hunter2 node x"));
}

// ── 5. What must NOT be redacted ─────────────────────────────────────────────
// Over-redaction destroys the report's usefulness just as surely as
// under-redaction destroys its safety. Both directions get asserted.
{
  const keep: [string, string][] = [
    ["a git SHA", "commit ed2858da"],
    ["a full git SHA", "commit ed2858da1234567 at HEAD"],
    ["a UUID", "tenant 550e8400-e29b-41d4-a716-446655440000"],
    ["an IP and port", "listening on 127.0.0.1:5000"],
    ["a file path", "reading /var/log/postgresql/postgresql-16-main.log"],
    ["a version", "ExSIEM 2.838.0 on node v22.14.0"],
    ["a hostname", "connecting to db.internal.example"],
    ["an error message", "FATAL: sorry, too many connections already"],
    ["a SQL statement", "SELECT * FROM security_events WHERE tenant_id = $1"],
    ["a stack frame", "at BatchLogWriter.flush (/app/server/batchLogWriter.ts:214:19)"],
    // The NAME=value rule must not swallow ordinary operational config — those
    // assignments are among the most useful lines in a process listing.
    ["operational env in a command line", "NODE_ENV=production node dist/index.js"],
    ["a port", "PORT=5000"],
    ["worker count", "CLUSTER_WORKERS=8"],
    ["the deployment mode", "EXSIEM_MODE=ingest"],
    ["a pool size", "DB_MAX_CONNECTIONS=40"],
    ["a query predicate", "WHERE tenant_id=abc AND severity=high"],
  ];
  for (const [label, input] of keep) {
    eq(`5a ${label} is left alone`, redact(input), input);
  }

  // A UUID is exactly 32 hex digits with hyphens — it must not trip the
  // 40-char hex rule, and tenant ids are in nearly every log line.
  const line = `{"tenantId":"550e8400-e29b-41d4-a716-446655440000","event":"ingest"}`;
  eq("5b a tenant id survives redaction intact", redact(line), line);
}

// ── 6. Object walking ────────────────────────────────────────────────────────
// redactDeep is what lets a whole snapshot be embedded without hand-auditing
// every field. It must mask by key AND recurse into every container.
{
  const obj = {
    ok: "visible",
    password: "leak1",
    nested: { apiKey: "leak2", deeper: { SESSION_SECRET: "leak3" } },
    list: [{ token: "leak4" }, "postgresql://u:leak5@h:5432/d"],
    databaseUrl: "postgresql://u:leak6@h:5432/d",
  };
  const out = JSON.stringify(redactDeep(obj));
  for (const [i, marker] of ["leak1", "leak2", "leak3", "leak4", "leak5", "leak6"].entries()) {
    noLeak(`6a secret ${i + 1} is masked wherever it lives`, out, marker);
  }
  check("6b non-secret values survive", out.includes("visible"), out);

  // Cycles must not hang or throw — snapshots can contain them.
  const cyclic: any = { a: 1 }; cyclic.self = cyclic;
  let survived = true;
  try { redactDeep(cyclic); } catch { survived = false; }
  check("6c a cyclic object does not throw", survived);

  // Non-string leaves pass through without being mangled.
  const typed = redactDeep({ count: 42, ok: true, missing: null }) as any;
  eq("6d numbers survive", typed.count, 42);
  eq("6e booleans survive", typed.ok, true);
  eq("6f nulls survive", typed.missing, null);
}

// ── 7. Duplicate collapsing ──────────────────────────────────────────────────
// A crash loop writes the same stack thousands of times. Showing it thousands
// of times buries the one line that is different.
{
  const lines: string[] = [];
  for (let i = 0; i < 500; i++) {
    lines.push(JSON.stringify({ timestamp: "2026-08-07 12:00:00.000", level: "error", message: `connection ${i} refused`, service: "db" }));
  }
  lines.push(JSON.stringify({ timestamp: "2026-08-07 12:00:00.000", level: "error", message: "disk full", service: "spool" }));
  const { groups, parsed } = groupLogLines(lines.join("\n"), 0);
  eq("7a every line is parsed", parsed, 501);
  eq("7b messages differing only by a number collapse into one", groups.length, 2);
  const big = groups.find((g: any) => g.message.includes("refused"));
  eq("7c with the true count", big?.count, 500);
  check("7d and the rare event is not buried", !!groups.find((g: any) => g.message === "disk full"));

  // Errors sort above warnings regardless of count — a single error matters
  // more than a thousand warnings.
  const mixed = [
    ...Array.from({ length: 100 }, () => JSON.stringify({ timestamp: "2026-08-07 12:00:00.000", level: "warn", message: "slow query" })),
    JSON.stringify({ timestamp: "2026-08-07 12:00:00.000", level: "error", message: "OOM" }),
  ].join("\n");
  eq("7e errors sort above more-frequent warnings", groupLogLines(mixed, 0).groups[0].level, "error");

  // The time window is honoured, and unparseable lines do not break the run.
  const old = JSON.stringify({ timestamp: "2020-01-01 00:00:00.000", level: "error", message: "ancient" });
  const recent = JSON.stringify({ timestamp: "2099-01-01 00:00:00.000", level: "error", message: "recent" });
  const windowed = groupLogLines([old, recent, "{{{garbage"].join("\n"), Date.now());
  eq("7f out-of-window lines are excluded", windowed.groups.length, 1);
  eq("7g and counted, not silently dropped", windowed.outOfWindow, 1);
  eq("7h malformed lines are counted too", windowed.skipped, 1);
}

// ── 8. Log collection: window, cap, redaction ────────────────────────────────
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-collect-test-"));
  const file = path.join(dir, "test.log");

  const nowTs = (offsetMin: number) => {
    const d = new Date(Date.now() - offsetMin * 60_000);
    const p = (n: number, w = 2) => String(n).padStart(w, "0");
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.000`;
  };

  fs.writeFileSync(file, [
    JSON.stringify({ timestamp: nowTs(60 * 48), level: "error", message: "two days ago" }),
    JSON.stringify({ timestamp: nowTs(60 * 3), level: "error", message: "three hours ago" }),
    JSON.stringify({ timestamp: nowTs(30), level: "error", message: "half an hour ago" }),
    JSON.stringify({ timestamp: nowTs(5), level: "error", message: "five minutes ago, password=leakme" }),
    "a line with no timestamp at all",
  ].join("\n") + "\n");

  const res = collectFile(file, { sinceMs: Date.now() - 3600_000, maxBytes: 10 * 1024 * 1024 });
  check("8a old lines are excluded", !res.body.includes("two days ago"), res.body);
  check("8b recent lines are kept", res.body.includes("five minutes ago"), res.body);
  check("8b2 lines just inside the window are kept", res.body.includes("half an hour ago"), res.body);
  eq("8c every dropped line is counted", res.droppedOld, 2);
  // An undated line is kept on purpose: guessing wrong toward discarding
  // evidence is the one mistake a log collector must not make.
  check("8d undated lines are kept, not guessed away", res.body.includes("no timestamp at all"), res.body);
  eq("8e and counted as undated", res.undated, 1);
  noLeak("8f collected lines are redacted", res.body, "leakme");
  eq("8g the original size is reported", res.originalBytes, fs.statSync(file).size);

  // --raw really does skip redaction (it is an explicit, warned-about opt-in).
  const raw = collectFile(file, { sinceMs: Date.now() - 3600_000, maxBytes: 10 * 1024 * 1024, doRedact: false });
  check("8h --raw leaves content untouched", raw.body.includes("leakme"));

  // Reading only the tail of a large file must not emit a partial first line.
  const big = path.join(dir, "big.log");
  fs.writeFileSync(big, Array.from({ length: 5000 }, (_, i) =>
    JSON.stringify({ timestamp: nowTs(1), level: "info", message: `line ${i} ${"x".repeat(200)}` })).join("\n") + "\n");
  const tail = collectFile(big, { sinceMs: 0, maxBytes: 50 * 1024 });
  check("8i the tail is bounded", tail.keptBytes <= 60 * 1024, `${tail.keptBytes}`);
  check("8j truncation is reported", tail.truncatedHead === true);
  check("8k every kept line is complete JSON",
    tail.body.split("\n").filter(Boolean).every((l: string) => { try { JSON.parse(l); return true; } catch { return false; } }));

  const missing = collectFile(path.join(dir, "nope.log"), { sinceMs: 0, maxBytes: 1024 });
  eq("8l a missing file reports the errno rather than throwing", missing.error, "ENOENT");

  // Timestamp parsing across both real formats.
  check("8m winston JSON timestamps parse", lineTimestamp(JSON.stringify({ timestamp: "2026-08-07 12:00:00.000" })) !== null);
  check("8n postgres plain timestamps parse", lineTimestamp("2026-08-07 05:12:01.001 UTC [123] FATAL:  boom") !== null);
  eq("8o an undated line returns null so it is kept", lineTimestamp("no date here"), null);

  fs.rmSync(dir, { recursive: true, force: true });
}

// ── 9. End to end: plant a secret in every dangerous variable ────────────────
// The decisive test. Not units — the actual document, generated the way the
// user generates it, grepped for markers.
{
  const PLANTED: Record<string, string> = {
    FIELD_ENCRYPTION_KEY: "ZZLEAKZZ01", SESSION_SECRET: "ZZLEAKZZ02", CLUSTER_KEY: "ZZLEAKZZ03",
    ANTHROPIC_API_KEY: "sk-ant-ZZLEAKZZ04aaaaaaaaaaaaaaaaa", OPENAI_API_KEY: "sk-ZZLEAKZZ05aaaaaaaaaaaaaaaaa",
    AWS_SECRET_ACCESS_KEY: "ZZLEAKZZ06", AWS_SESSION_TOKEN: "ZZLEAKZZ07",
    LDAP_BIND_PASSWORD: "ZZLEAKZZ08", SAML_PRIVATE_KEY: "ZZLEAKZZ09", VAPID_PRIVATE_KEY: "ZZLEAKZZ10",
    EXSIEM_COLD_MASTER_KEY: "ZZLEAKZZ11", METRICS_TOKEN: "ZZLEAKZZ12", BEATS_SHARED_TOKEN: "ZZLEAKZZ13",
    OIDC_CLIENT_SECRET: "ZZLEAKZZ14", KAFKA_SASL_PASSWORD: "ZZLEAKZZ15", CLICKHOUSE_PASSWORD: "ZZLEAKZZ16",
    LOG_ENCRYPTION_MASTER_KEY: "ZZLEAKZZ17", ORI_ENCRYPTION_KEY: "ZZLEAKZZ18", EXSIEM_LICENSE_KEY: "ZZLEAKZZ19",
    EXSIEM_ENROLLMENT_TOKEN: "ZZLEAKZZ20", EXSIEM_UI_PASSWORD: "ZZLEAKZZ21", SMOKE_PASSWORD: "ZZLEAKZZ22",
    VIRUSTOTAL_API_KEY: "ZZLEAKZZ23", HIBP_API_KEY: "ZZLEAKZZ24", GOOGLE_AI_API_KEY: "ZZLEAKZZ25",
    SENDGRID_API_KEY: "ZZLEAKZZ26", ABUSEIPDB_API_KEY: "ZZLEAKZZ27",
    DATABASE_URL: "postgresql://exsiem:ZZLEAKZZ28@127.0.0.1:5432/exsiem",
    REDIS_URL: "redis://:ZZLEAKZZ29@127.0.0.1:6379",
  };

  // A log directory whose contents also carry secrets — the report reads these
  // back, so they are a second, independent path a secret could take out.
  const logDir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-report-e2e-"));
  const ts = (() => {
    const d = new Date();
    const p = (n: number, w = 2) => String(n).padStart(w, "0");
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.000`;
  })();
  fs.writeFileSync(path.join(logDir, "ExSIEM.error"), [
    JSON.stringify({ timestamp: ts, level: "error", message: "connect failed postgresql://exsiem:ZZLEAKZZ30@db:5432/exsiem", service: "db" }),
    JSON.stringify({ timestamp: ts, level: "error", message: "auth rejected", service: "api", authorization: "Bearer ZZLEAKZZ31aaaaaaaaaa" }),
    JSON.stringify({ timestamp: ts, level: "error", message: "config load", service: "boot", config: { password: "ZZLEAKZZ32", host: "db" } }),
  ].join("\n") + "\n");
  fs.writeFileSync(path.join(logDir, "ExSIEM.log"), "");

  const saved = { ...process.env };
  Object.assign(process.env, PLANTED);
  let report = "";
  try {
    report = await buildReport({ hours: 24, logDir, note: "e2e leak check" });
  } finally {
    for (const k of Object.keys(PLANTED)) delete (process.env as any)[k];
    Object.assign(process.env, saved);
  }

  for (let i = 1; i <= 32; i++) {
    const marker = `ZZLEAKZZ${String(i).padStart(2, "0")}`;
    noLeak(`9a planted secret ${marker} does not reach the report`, report, marker);
  }
  // ...and no marker at all, in case one is constructed differently.
  noLeak("9b no planted marker survives anywhere in the document", report, "ZZLEAKZZ");

  // The report still has to be useful, or safety was bought with uselessness.
  check("9c the report names the version", /ExSIEM version/.test(report));
  check("9d the report has a service table", /## Service state/.test(report));
  check("9e the report lists withheld secrets by name", /FIELD_ENCRYPTION_KEY/.test(report));
  check("9f the report includes the errors section", /## Errors/.test(report));
  check("9g the note is carried through", /e2e leak check/.test(report));
  check("9h DATABASE_URL is still reported with its host", /127\.0\.0\.1:5432/.test(report));
  check("9i the report is substantial", report.length > 3000, `${report.length} chars`);

  fs.rmSync(logDir, { recursive: true, force: true });
}

// ── 9b. Clustered deployments: every worker's errors must surface ────────────
// server/logger.ts gives each cluster worker its own file, because a shared
// filename made N workers race their rotations and lose data. The consequence
// for this tool is that ExSIEM.error is one writer's file, so reading the
// symlink alone would make every worker's errors invisible — in the report
// whose entire job is surfacing errors. It reads the whole STREAM instead.
{
  const logDir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-cluster-"));
  const now = new Date();
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  const ts = `${now.getFullYear()}-${p(now.getMonth() + 1)}-${p(now.getDate())} ` +
             `${p(now.getHours())}:${p(now.getMinutes())}:${p(now.getSeconds())}.000`;
  const day = `${now.getFullYear()}-${p(now.getMonth() + 1)}-${p(now.getDate())}`;

  for (const w of [0, 1, 2, 3]) {
    fs.writeFileSync(path.join(logDir, `ExSIEM-error-${day}-w${w}.log`),
      JSON.stringify({ timestamp: ts, level: "error", message: `WORKER${w}_UNIQUE_FAILURE`, service: "ingest" }) + "\n");
  }
  // The primary's own file, unsuffixed — both shapes coexist in a real cluster.
  fs.writeFileSync(path.join(logDir, `ExSIEM-error-${day}.log`),
    JSON.stringify({ timestamp: ts, level: "error", message: "PRIMARY_UNIQUE_FAILURE", service: "cluster" }) + "\n");
  fs.writeFileSync(path.join(logDir, `ExSIEM-${day}.log`),
    JSON.stringify({ timestamp: ts, level: "info", message: "primary boot" }) + "\n");

  const report = await buildReport({ hours: 24, logDir, note: "cluster visibility" });
  for (const w of [0, 1, 2, 3]) {
    check(`9b${w} worker ${w}'s error appears in the report`, report.includes(`WORKER${w}_UNIQUE_FAILURE`),
      "a worker's errors are invisible — the clustered logger fix broke the report");
  }
  check("9b4 the primary's error appears too", report.includes("PRIMARY_UNIQUE_FAILURE"));
  check("9b5 the report says how many files it read", /ExSIEM-error-\*\.log \(5 file/.test(report),
    (report.match(/## Errors[^\n]*\n/) ?? [""])[0]);

  // A real (non-symlink) ExSIEM.error must still be picked up — the health
  // recorder creates one when no symlink exists.
  const plainDir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-plain-"));
  fs.writeFileSync(path.join(plainDir, "ExSIEM.error"),
    JSON.stringify({ timestamp: ts, level: "error", message: "PLAIN_FILE_FAILURE", service: "health" }) + "\n");
  const plainReport = await buildReport({ hours: 24, logDir: plainDir, note: "" });
  check("9b6 a plain ExSIEM.error file is still read", plainReport.includes("PLAIN_FILE_FAILURE"));

  fs.rmSync(logDir, { recursive: true, force: true });
  fs.rmSync(plainDir, { recursive: true, force: true });
}

// ── 10. The redactor is not trivially defeated by volume ─────────────────────
// Redaction runs on every line of megabytes of logs. If it is quadratic or
// throws on odd input, it fails exactly when the logs are worth collecting.
{
  const nasty = [
    "", " ", "\u0000", "a".repeat(100_000),
    "password=" + "x".repeat(10_000),
    JSON.stringify({ a: "b".repeat(50_000) }),
    "\\\\\\", "%s%s%s", "🔑 emoji key sk-abcdefghijklmnopqrstuvwx",
  ];
  let threw = false;
  const start = Date.now();
  for (const s of nasty) { try { redact(s); } catch { threw = true; } }
  const elapsed = Date.now() - start;
  check("10a redact survives hostile input", !threw);
  check("10b and does so quickly", elapsed < 5000, `${elapsed}ms`);
  noLeak("10c emoji does not smuggle a key past it", redact("🔑 sk-abcdefghijklmnopqrstuvwx"), "sk-abcdefghijklmnopqrstuvwx");
  eq("10d null is handled", redact(null as any), null);
  eq("10e undefined is handled", redact(undefined as any), undefined);
}

// ── Result ───────────────────────────────────────────────────────────────────

console.log(`\n${"─".repeat(60)}`);
// ── 11. Planted host/account identifiers never leave the network ─────────────
// The bundle is offered to customers as "Safe to upload" (tools/collect-logs.mjs).
// It was not: describeEnv worked from a DENYLIST, so anything that matched
// neither the URL nor the secret name pattern was printed in full. A realistic
// environment therefore disclosed the host FQDN, the service account, the home
// path and the Kubernetes API address — while PWD was withheld only because its
// NAME happens to match the password pattern. Protection by coincidence.
//
// Each value below is a unique marker, so a leak is located rather than merely
// detected, and the whole rendered document is searched — not just the field the
// variable was expected to land in.
{
  const IDENTIFIERS: Record<string, string> = {
    HOSTNAME:                "IDMARKER-hostname-prod-siem-01.internal.example.test",
    HOST:                    "IDMARKER-host-bastion.example.test",
    COMPUTERNAME:            "IDMARKER-computername-WINSIEM01",
    USER:                    "IDMARKER-user-svcexsiem",
    USERNAME:                "IDMARKER-username-svcexsiem",
    LOGNAME:                 "IDMARKER-logname-svcexsiem",
    HOME:                    "/home/IDMARKER-home-svcexsiem",
    PATH:                    "/opt/IDMARKER-path-acme/bin",
    SHELL:                   "/bin/IDMARKER-shell",
    KUBERNETES_SERVICE_HOST: "IDMARKER-k8s-10.4.0.1",
    AWS_REGION:              "IDMARKER-awsregion-us-gov-west-1",
    AZURE_TENANT_ID:         "IDMARKER-azuretenant-abc123",
    SMTP_HOST:               "IDMARKER-smtphost-mail.example.test",
    LDAP_BIND_USER:          "IDMARKER-binduser-cn=svc",
    CUSTOMER_DOMAIN:         "IDMARKER-customerdomain-acme.example.test",
    // Not identity, but equally unvetted: an unrecognised variable must be
    // withheld by default rather than printed because nobody listed it.
    SOME_FUTURE_KNOB:        "IDMARKER-futureknob-internal-label",
  };
  const { shown, setButHidden } = describeEnv({ ...IDENTIFIERS });
  const rendered = JSON.stringify({ shown, setButHidden });
  for (const [name, value] of Object.entries(IDENTIFIERS)) {
    noLeak(`11a ${name} value never appears anywhere in the report`, rendered, value);
  }
  // Presence is still reported — withholding the value must not cost the
  // diagnostic of knowing the variable is configured at all.
  const hiddenNames = new Set(setButHidden.map(([n]: any) => n));
  check("11b every withheld identifier is still reported as present",
    Object.keys(IDENTIFIERS).every((n) => hiddenNames.has(n)),
    JSON.stringify(Object.keys(IDENTIFIERS).filter((n) => !hiddenNames.has(n))));
  // And the allowlist is genuinely closed: nothing here should be shown.
  eq("11c none of the planted identifiers are shown by value", shown.length, 0);
}

if (failures.length === 0) {
  console.log(`✓ issue report · redaction: ${passed} assertions passed`);
  process.exit(0);
} else {
  console.log(`✗ issue report · redaction: ${failures.length} failed, ${passed} passed\n`);
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
