/**
 * Regression guards for the recent correctness / security fixes (2.110–2.118).
 *
 * DB-free: pure functions and generators only. The DB-backed behaviours (ExQL
 * alerts/offenses negation, ingest-key policy enforcement, the alerts dedup
 * ON CONFLICT arbiter, AI-key decrypt resilience) are covered by the http-
 * integration + fresh-db-smoke suites; this file locks in everything that can be
 * proven without Postgres so a refactor can't silently undo it.
 *
 * Some imports below (realtimePipeline, logGate) transitively pull in ./db, which
 * throws at load without DATABASE_URL — provide a dummy DSN (no query is issued).
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}
function section(name: string) { console.log(`\n── ${name} ──`); }

async function main() {
  // ── 1. Agent installer embeds TLS verification for HTTPS (audit F3, 2.117.0) ──
  // Generated agents used to fall back to rejectUnauthorized=false; the installer
  // now bakes tlsVerify=true into every generated config when the URL is https://.
  section("Agent installer — TLS verification embedded for HTTPS");
  {
    const { generateInstaller, RUNTIME_JS } = await import("../server/agentInstaller");
    const runtimeFiles = RUNTIME_JS.map((name: string) => ({ name, content: Buffer.from("x") }));

    const httpsOpts = { agentName: "h1", apiKey: "exs_KEY", baseUrl: "https://siem.example.com" };
    const httpOpts = { agentName: "h2", apiKey: "exs_KEY", baseUrl: "http://siem.internal" };

    // JSON-config installers whose body is READABLE text (linux / macos shell
    // scripts). The .deb body is a binary ar-archive (its agent-config.json lives
    // in a gzipped postinst), so it can't be substring-checked here — the .deb
    // tlsVerify embedding rides the same code path and is exercised via linux/macos.
    // The value is no longer a literal chosen at GENERATION time — a per-agent
    // installer now accepts --url, so the scheme it ends up using is not known
    // when the file is written, and a baked `false` would survive being
    // re-pointed at https. The audit's guarantee is unchanged and stronger:
    // whatever URL is in force, https must verify. Proven by running the
    // derivation the generated script actually contains, rather than by
    // matching a string that says it does.
    const { execFileSync } = await import("child_process");
    for (const os of ["linux", "macos"]) {
      const body = generateInstaller(os as any, httpsOpts as any, runtimeFiles as any).body.toString("utf8");
      ok(/"tlsVerify":\s*\$TLS_VERIFY/.test(body), `${os}: config writes the derived value, not a baked literal`);
      ok(!/"tlsVerify":\s*(true|false)\b/.test(body), `${os}: no baked boolean survives`);

      const block = /case "\$EXSIEM_URL" in\s*\n\s*https:\/\/\*\)[\s\S]*?esac/.exec(body)?.[0];
      ok(!!block, `${os}: the script carries a TLS_VERIFY derivation`);
      if (block) {
        for (const [url, want] of [["https://siem.example.com", "true"], ["http://siem.internal", "false"]]) {
          const got = execFileSync("bash", ["-c", `EXSIEM_URL=${JSON.stringify(url)}\n${block}\necho "$TLS_VERIFY"`])
            .toString().trim();
          ok(got === want, `${os}: ${url} derives tlsVerify=${want} (got ${got})`);
        }
      }
    }

    // Windows PowerShell: same rule, asserted on the emitted expression — there
    // is no PowerShell here to run it in.
    const winHttps = generateInstaller("windows-ps1", httpsOpts as any, runtimeFiles as any).body.toString("utf8");
    const winHttp = generateInstaller("windows-ps1", httpOpts as any, runtimeFiles as any).body.toString("utf8");
    for (const [label, body] of [["https", winHttps], ["http", winHttp]] as const) {
      ok(/\$ExsiemTlsVerify\s*=\s*\$ExsiemUrl\.ToLower\(\)\.StartsWith\("https:\/\/"\)/.test(body),
        `windows (${label}): tlsVerify is derived from the URL in force`);
      ok(/tlsVerify\s*=\s*\$ExsiemTlsVerify/.test(body),
        `windows (${label}): the config writes that derived value`);
      ok(!/tlsVerify\s*=\s*\$(true|false)\b/.test(body),
        `windows (${label}): no baked boolean survives`);
    }

    // Docker compose env → TLS_VERIFY: "true"|"false"
    const dockerHttps = generateInstaller("docker", httpsOpts as any, runtimeFiles as any).body.toString("utf8");
    const dockerHttp = generateInstaller("docker", httpOpts as any, runtimeFiles as any).body.toString("utf8");
    ok(/TLS_VERIFY:\s*"true"/.test(dockerHttps), "docker: https compose sets TLS_VERIFY \"true\"");
    ok(/TLS_VERIFY:\s*"false"/.test(dockerHttp), "docker: http compose sets TLS_VERIFY \"false\"");
  }

  // ── 2. Parser survives an out-of-range timestamp token (2.116.0) ─────────────
  // extractTimestamp's ISO branch used to throw a RangeError on a regex-valid but
  // out-of-range date, collapsing a fully-parsed event to a parse_error row and
  // discarding every extracted field. It must now fall through and keep the fields.
  section("Parser — out-of-range timestamp does not discard a parsed event");
  {
    const { parseLogLine } = await import("../server/logParsers");
    const good = parseLogLine("2026-07-10T00:00:00Z sshd[1]: Accepted password for bob from 10.0.0.5 port 22");
    const bad = parseLogLine("2026-13-45T25:99:99 sshd[1]: Accepted password for bob from 10.0.0.5 port 22");

    ok(bad.parserUsed !== "error" && bad.category !== "parse_error", "bad-timestamp line is NOT a parse_error row");
    ok(!!bad.message && bad.message.includes("bob"), "bad-timestamp line keeps its message");
    // A real Date is produced (falls through to 'now') rather than an Invalid Date.
    ok(bad.timestamp instanceof Date ? !isNaN(bad.timestamp.getTime()) : /\d{4}-\d{2}-\d{2}/.test(String(bad.timestamp)),
      "bad-timestamp line still yields a valid timestamp");
    ok(good.category !== "parse_error", "well-formed line still parses normally");
  }

  // ── 3. Parser extracts IOCs and the gate carries them through (2.116.0) ──────
  // NormalizedLog.iocs is meant to land in security_logs.iocs so detection rules
  // and threat-intel can pivot. The parser must extract them and the gate must
  // pass them through in parsedFields (they were dropped on non-fast-lane ingest).
  section("Ingest — IOCs extracted by the parser and passed through the gate");
  {
    const { parseLogLine } = await import("../server/logParsers");
    const line = "alert: user downloaded sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa from http://evil.example/x by admin";
    const parsed = parseLogLine(line);
    ok(Array.isArray(parsed.iocs) && parsed.iocs.length > 0, "parser extracts IOCs into NormalizedLog.iocs");
    ok((parsed.iocs || []).some((i) => /sha256/i.test(i)), "extracted IOCs include the sha256 hash");

    const { gateLog } = await import("../server/logGate");
    const gate = await gateLog(line, "edr", "warn", "malware");
    // Whatever the verdict, the gate must surface the parser's iocs in parsedFields.
    ok(Array.isArray(gate.parsedFields?.iocs) && (gate.parsedFields!.iocs!.length > 0),
      "gateLog carries parser-extracted iocs in parsedFields (not dropped)");
  }

  // ── 4. Correlation groupBy field normalization (2.116.0) ─────────────────────
  // Out-of-box rules author groupBy in snake_case; the engine reads log[field] and
  // indexes a camelCase-only column map, so snake_case silently disabled grouping.
  section("Correlation — groupBy snake_case aliases normalize to canonical keys");
  {
    const { normalizeGroupByField } = await import("../server/realtimePipeline");
    ok(normalizeGroupByField("src_ip") === "sourceIp", "src_ip → sourceIp");
    ok(normalizeGroupByField("source_ip") === "sourceIp", "source_ip → sourceIp");
    ok(normalizeGroupByField("dst_ip") === "destinationIp", "dst_ip → destinationIp");
    ok(normalizeGroupByField("destination_ip") === "destinationIp", "destination_ip → destinationIp");
    ok(normalizeGroupByField("sourceIp") === "sourceIp", "sourceIp passthrough (already canonical)");
    ok(normalizeGroupByField("user") === "user", "user passthrough (works as-is)");
    ok(normalizeGroupByField(null) === null, "null → null");
    ok(normalizeGroupByField("") === null, "empty → null");
    ok(normalizeGroupByField("process_name") === "process_name", "unmapped JSONB field left untouched");
  }

  // ── 5. Deep secret redaction for error logs (audit F8, 2.117.0) ──────────────
  // The error handler redacted only four TOP-LEVEL body keys and logged req.query
  // in the clear. deepRedact must recurse and match sensitive keys by substring.
  section("Redaction — nested/variant secrets are recursively masked");
  {
    const { deepRedact } = await import("../server/securityHardening");
    const input = {
      username: "bob",
      password: "hunter2",
      config: { apiKey: "sk-123", nested: { authorization: "Bearer xyz" } },
      // non-sensitive parent so the individual nested secret keys are exercised
      data: { token: "tok", privateKey: "-----BEGIN-----" },
      // sensitive PARENT key ("credentials" matches) → whole subtree collapses
      credentials: { inner: "leak" },
      headers: { "x-api-key": "k", "content-type": "application/json" },
      list: [{ secret: "s" }, { keep: "ok" }],
      count: 5,
    };
    const r = deepRedact(input) as any;
    ok(r.username === "bob", "non-secret top-level value preserved");
    ok(r.count === 5, "non-object value preserved");
    ok(r.password === "***REDACTED***", "top-level password redacted");
    ok(r.config.apiKey === "***REDACTED***", "NESTED config.apiKey redacted");
    ok(r.config.nested.authorization === "***REDACTED***", "DEEPLY nested authorization redacted");
    ok(r.data.token === "***REDACTED***", "nested data.token redacted");
    ok(r.data.privateKey === "***REDACTED***", "nested privateKey redacted");
    ok(r.credentials === "***REDACTED***", "a sensitive PARENT key redacts its whole subtree");
    ok(r.headers["x-api-key"] === "***REDACTED***", "hyphenated x-api-key redacted (substring match)");
    ok(r.headers["content-type"] === "application/json", "content-type NOT redacted");
    ok(r.list[0].secret === "***REDACTED***" && r.list[1].keep === "ok", "secrets inside arrays redacted");
    // depth cap: a very deep structure must not throw
    let deep: any = { token: "t" };
    for (let i = 0; i < 30; i++) deep = { child: deep };
    ok((() => { try { deepRedact(deep); return true; } catch { return false; } })(), "deeply nested input does not throw (depth-capped)");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Recent-fixes regression: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n"));
    process.exit(1);
  }
  console.log("\n✅ All recent-fixes regression guards hold!");
}

// Deterministic teardown: imported services (realtimePipeline, logGate -> db) open a pg Pool
// (and other long-lived handles) at import time, so the process would otherwise hang after the
// assertions complete and the independent runner would treat the timeout as a failure. Exit
// explicitly — 0 on success, 1 on failure — so the test always terminates cleanly.
main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
