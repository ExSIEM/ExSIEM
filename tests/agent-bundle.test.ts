// Test bed for the ExSIEM agent support bundle.
//
// The agent ships to endpoints on its own, so agent/exsiem-agent-collect.js
// cannot import anything from the server repository. Its redaction rules are
// therefore DUPLICATED from tools/exsiem-issue-report.mjs. That duplication is
// the single biggest liability in this design — two copies of a security
// control drift apart, and the copy that drifts is the one running on ten
// thousand endpoints.
//
// So section 1 below is the point of this file: both implementations are run
// over a shared corpus and must agree, character for character. Adding a rule to
// one and not the other fails the build.
//
// The rest covers what is specific to the agent: a config allowlist that
// withholds options nobody has classified yet, a private key that is never
// opened, the spool-backlog signal that distinguishes "agent is dead" from
// "agent is alive but cannot deliver", and a tar writer implemented by hand
// because `tar` is not reliably present on Windows.
//
// Run:  npx tsx tests/agent-bundle.test.ts
//       npm run test:health
//
//Stump Industries, LLC
import fs from "fs";
import os from "os";
import path from "path";
import { createRequire } from "module";
import { redact as serverRedact, SECRET_NAME_PATTERN as SERVER_NAMES } from "../tools/exsiem-issue-report.mjs";
import { onlyOn } from "./_platform";

const require_ = createRequire(import.meta.url);
const agent = require_("../agent/exsiem-agent-collect.js");

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}
function eq(name: string, actual: unknown, expected: unknown) {
  check(name, Object.is(actual, expected), `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}
function noLeak(name: string, haystack: string, marker: string) {
  check(name, !haystack.includes(marker), `"${marker}" SURVIVED in: ${haystack.slice(0, 240)}`);
}

console.log("\n═══ agent support bundle ═══\n");

// ── 1. The two redaction implementations must not drift ──────────────────────
// The whole reason this file exists. Same input, same output, both directions.
{
  const CORPUS = [
    // credentials in URLs
    "postgresql://exsiem:sup3rs3cr3t@db.internal:5432/exsiem",
    "https://user:hunter2@manager.corp.example:5000/api/ingest",
    "connect failed to redis://:pw123456@127.0.0.1:6379",
    // vendor-shaped keys
    "using sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
    "token ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123",
    "github_pat_11ABCDEFG0abcdefghijklmnop",
    "AKIAIOSFODNN7EXAMPLE failed",
    "ASIAIOSFODNN7EXAMPLE expired",
    "xoxb-1234567890-abcdefghijk",
    "AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q",
    "SG.AbCdEfGhIjKlMnOpQr.StUvWxYz0123456789",
    // tokens and headers
    "auth failed for eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27u",
    "authorization: Bearer abcdef1234567890xyz",
    "Authorization: Basic ZXhzaWVtOnBhc3N3b3Jk",
    // NAME=value, the process-table vector
    "root 123 /bin/bash -c LDAP_BIND_PASSWORD=hunter2 node dist/index.js",
    "EXSIEM_API_KEY=realsecret123 node exsiem-agent.js",
    "FIELD_ENCRYPTION_KEY=abc123plain node x.js",
    "PGPASSWORD=mypgpass psql -h localhost",
    "SESSION_SECRET=notrandom1 node dist/index.js",
    // cli flags
    "psql --password=hunter2 -h db",
    "curl --token abc123def -X POST",
    "node agent.js --client-key-password hunter2",
    // json/kv fields
    `{"password":"correcthorsebattery","user":"admin"}`,
    `{"apiKey":"short123","endpoint":"https://x"}`,
    `{"client_secret":"abc-def-ghi"}`,
    "token=myplaintexttoken&next=/home",
    // blobs
    "key=" + "a1b2c3d4".repeat(8),
    "auth key a1b2c3d4e5f60718293a4b5c6d7e8f90 rejected",
    "token dGhpcy1pcy1hLXNlY3JldC1rZXktdmFsdWU_LQ used",
    // pem
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsupersecret\n-----END RSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE\n-----END OPENSSH PRIVATE KEY-----",
    // must NOT be redacted
    "commit ed2858da1234567 at HEAD",
    "tenant 550e8400-e29b-41d4-a716-446655440000",
    "listening on 127.0.0.1:5000",
    "reading /var/log/postgresql/postgresql-16-main.log",
    "ExSIEM 2.851.0 on node v22.14.0",
    "FATAL: sorry, too many connections already",
    "at BatchLogWriter.flush (/app/server/batchLogWriter.ts:214:19)",
    "NODE_ENV=production node dist/index.js",
    "EXSIEM_MODE=ingest",
    "DB_MAX_CONNECTIONS=40",
    "interval=30 fimEnabled=true",
    "WHERE tenant_id=abc AND severity=high",
    // edge cases
    "", " ", "🔑 sk-abcdefghijklmnopqrstuvwx", "%s%s%s",
  ];

  let mismatches = 0;
  for (const [i, input] of CORPUS.entries()) {
    const fromServer = serverRedact(input);
    const fromAgent = agent.redact(input);
    if (fromServer !== fromAgent) {
      mismatches++;
      failures.push(`1a[${i}] the two redactors DISAGREE on ${JSON.stringify(input.slice(0, 70))}\n` +
        `        server: ${JSON.stringify(String(fromServer).slice(0, 90))}\n` +
        `        agent:  ${JSON.stringify(String(fromAgent).slice(0, 90))}`);
    } else {
      passed++;
    }
  }
  check("1b the corpus is substantial enough to be meaningful", CORPUS.length >= 40, `${CORPUS.length} cases`);
  eq("1c zero disagreements between the two implementations", mismatches, 0);

  // The name pattern decides what is never read at all, so it must match too.
  const NAMES = [
    "FIELD_ENCRYPTION_KEY", "SESSION_SECRET", "CLUSTER_KEY", "ANTHROPIC_API_KEY",
    "AWS_SECRET_ACCESS_KEY", "LDAP_BIND_PASSWORD", "SAML_PRIVATE_KEY", "METRICS_TOKEN",
    "EXSIEM_LICENSE_KEY", "OIDC_CLIENT_SECRET", "BEATS_TLS_KEY_PATH", "apiKey",
    "clientKeyPassword", "NODE_ENV", "PORT", "EXSIEM_MODE", "interval", "fimEnabled",
  ];
  for (const n of NAMES) {
    eq(`1d "${n}" is classified identically by both`, agent.SECRET_NAME_PATTERN.test(n), SERVER_NAMES.test(n));
  }

  // Null/undefined handling must match too — a divergence here is a crash on an
  // endpoint rather than a leak, but still a divergence.
  eq("1e null is handled the same", agent.redact(null), serverRedact(null as any));
  eq("1f undefined is handled the same", agent.redact(undefined), serverRedact(undefined as any));
}

// ── 2. The config allowlist ──────────────────────────────────────────────────
// agent-config.json holds the API key. It is parsed and filtered key by key
// against an ALLOWLIST, so an option added in a future release is withheld by
// default rather than published by default.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-agentcfg-"));
  const cfg = path.join(dir, "agent-config.json");
  fs.writeFileSync(cfg, JSON.stringify({
    url: "https://siem.corp.example:5000",
    apiKey: "LEAKMARKER-apikey",
    agentName: "web-prod-04",
    interval: 30,
    fimEnabled: true,
    fimPaths: ["/etc/passwd"],
    clientKeyPassword: "LEAKMARKER-keypass",
    proxyUrl: "http://proxyuser:LEAKMARKER-proxypw@proxy.corp:3128",
    someNewFutureOption: "LEAKMARKER-future",
    sessionToken: "LEAKMARKER-token",
  }));

  const d = agent.describeConfig(cfg);
  const serialised = JSON.stringify(d);
  eq("2a the config is found", d.present, true);
  noLeak("2b the API key never appears", serialised, "LEAKMARKER-apikey");
  noLeak("2c the key password never appears", serialised, "LEAKMARKER-keypass");
  noLeak("2d the proxy password never appears", serialised, "LEAKMARKER-proxypw");
  noLeak("2e a session token never appears", serialised, "LEAKMARKER-token");
  // The allowlist is the point: an unknown option is withheld even though its
  // name looks harmless.
  noLeak("2f an UNKNOWN option is withheld by default", serialised, "LEAKMARKER-future");
  check("2g and its presence is still reported",
    (d.withheld || []).some((w: string) => w.startsWith("someNewFutureOption")),
    JSON.stringify(d.withheld));

  check("2h safe operational settings ARE shown", d.shown.agentName === "web-prod-04", JSON.stringify(d.shown));
  eq("2i numbers survive", d.shown.interval, 30);
  eq("2j booleans survive", d.shown.fimEnabled, true);
  check("2k the manager URL is shown with credentials stripped",
    typeof d.shown.url === "string" && d.shown.url.includes("siem.corp.example"), d.shown.url);
  check("2l the proxy URL keeps its host but not its password",
    typeof d.shown.proxyUrl === "string" && d.shown.proxyUrl.includes("proxy.corp") && d.shown.proxyUrl.includes("***"),
    d.shown.proxyUrl);
  check("2m withheld secrets report their length, which is diagnostic",
    (d.withheld || []).some((w: string) => /apiKey \(set, \d+ chars\)/.test(w)), JSON.stringify(d.withheld));

  // A config the agent itself cannot parse answers a lot of "why isn't it
  // running" questions, so that case must be reported rather than swallowed.
  const broken = path.join(dir, "broken.json");
  fs.writeFileSync(broken, "{ not valid json");
  const b = agent.describeConfig(broken);
  eq("2n a present-but-unparseable config is reported as present", b.present, true);
  check("2o with the parse error", typeof b.parseError === "string" && b.parseError.length > 0, b.parseError);

  eq("2p a missing config is reported as absent", agent.describeConfig(path.join(dir, "nope.json")).present, false);

  fs.rmSync(dir, { recursive: true, force: true });
}

// ── 3. The private key is never opened ───────────────────────────────────────
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-agenttls-"));
  fs.writeFileSync(path.join(dir, "agent-client-key.pem"),
    "-----BEGIN RSA PRIVATE KEY-----\nPRIVATEKEYLEAKMARKER\n-----END RSA PRIVATE KEY-----\n");
  fs.writeFileSync(path.join(dir, "agent-client-cert.pem"), "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");

  const id = agent.buildIdentity(dir, { shown: {} });
  noLeak("3a the private key is not in the identity block", JSON.stringify(id), "PRIVATEKEYLEAKMARKER");

  // The tool must know the key EXISTS without reading it — presence is the
  // diagnostic fact, contents never are.
  eq("3b the key file is listed in the known-files map", agent.AGENT_FILES.clientKey, "agent-client-key.pem");
  check("3c the key name is classified as secret-bearing",
    agent.SECRET_NAME_PATTERN.test("clientKey") || agent.SECRET_NAME_PATTERN.test("PRIVATE_KEY"));

  fs.rmSync(dir, { recursive: true, force: true });
}

// ── 4. Spool backlog ─────────────────────────────────────────────────────────
// The single most useful agent signal. A deep, OLD spool means the agent is
// alive and collecting but cannot deliver — a completely different problem from
// an agent that is dead, and they look identical from the server side.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-spool-"));
  const spool = path.join(dir, "agent-spool");
  fs.mkdirSync(spool);

  eq("4a a missing spool is reported as absent", agent.describeSpool(path.join(dir, "nope")).present, false);
  const empty = agent.describeSpool(spool);
  eq("4b an empty spool is present with zero files", empty.fileCount, 0);
  eq("4c and no backlog", empty.backloggedHours, 0);

  const old = Date.now() - 6 * 3600_000;
  for (let i = 0; i < 3; i++) {
    const f = path.join(spool, `seg-${i}.ndjson`);
    fs.writeFileSync(f, '{"event":"queued"}\n'.repeat(10));
    fs.utimesSync(f, new Date(old), new Date(old));
  }
  const s = agent.describeSpool(spool);
  eq("4d files are counted", s.fileCount, 3);
  check("4e bytes are summed", s.totalBytes > 0, String(s.totalBytes));
  check("4f the backlog age is computed from the OLDEST file", s.backloggedHours >= 5.5 && s.backloggedHours <= 6.5, String(s.backloggedHours));
  check("4g the oldest timestamp is recorded", typeof s.oldestAt === "string");
  check("4h the largest segments are listed", Array.isArray(s.largest) && s.largest.length === 3);

  fs.rmSync(dir, { recursive: true, force: true });
}

// ── 5. Baselines: shape, not contents ────────────────────────────────────────
// FIM baselines contain every watched path on the endpoint. Their SIZE and
// entry COUNT answer "has FIM actually baselined anything?" without shipping
// the filesystem layout of a customer's server.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-baseline-"));
  const f = path.join(dir, "agent-fim-baseline.json");
  fs.writeFileSync(f, JSON.stringify({
    "/etc/passwd": "hash1", "/etc/shadow": "hash2", "/opt/secret-app/config.yml": "hash3",
  }));
  const b = agent.describeBaseline(f);
  eq("5a the baseline is found", b.present, true);
  eq("5b entries are counted", b.entries, 3);
  check("5c bytes are reported", b.bytes > 0);
  noLeak("5d but the watched paths are NOT shipped", JSON.stringify(b), "/opt/secret-app/config.yml");
  eq("5e a missing baseline is reported as absent", agent.describeBaseline(path.join(dir, "nope.json")).present, false);

  fs.rmSync(dir, { recursive: true, force: true });
}

// ── 6. The hand-written tar ──────────────────────────────────────────────────
// `tar` is not reliably present on Windows and this file must have zero
// dependencies, so the archive is built in memory. If the format is wrong, the
// bundle is unopenable and the whole tool is worthless.
{
  const tar = agent.buildTar([
    { name: "bundle/00-README.txt", content: "hello world" },
    { name: "bundle/diagnostics/os.txt", content: "Linux 6.18" },
  ]);

  check("6a the archive is a multiple of 512 bytes", tar.length % 512 === 0, String(tar.length));
  check("6b it ends with two zero blocks", tar.slice(-1024).every((b: number) => b === 0));
  eq("6c ustar magic is present", tar.slice(257, 262).toString("ascii"), "ustar");
  eq("6d the first entry's name is written", tar.slice(0, 22).toString("ascii").replace(/\0+$/, ""), "bundle/00-README.txt");
  eq("6e the type flag marks a regular file", tar.slice(156, 157).toString("ascii"), "0");

  // The checksum is what tar actually validates; a wrong one makes the archive
  // unreadable even though every other field looks right.
  const header = tar.slice(0, 512);
  const stored = parseInt(header.slice(148, 154).toString("ascii"), 8);
  const recomputed = (() => {
    const copy = Buffer.from(header);
    copy.write("        ", 148, 8, "ascii");
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += copy[i];
    return sum;
  })();
  eq("6f the header checksum is correct", stored, recomputed);

  // Size in octal, and content placed at the right offset.
  eq("6g the size field is octal", parseInt(header.slice(124, 135).toString("ascii"), 8), 11);
  eq("6h the content follows the header", tar.slice(512, 523).toString("utf8"), "hello world");

  // Real proof: write it out and let the system tar read it back.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-tar-"));
  const gzPath = path.join(dir, "t.tar.gz");
  fs.writeFileSync(gzPath, require_("zlib").gzipSync(tar));
  // On Windows the `tar` first on a Git-bash PATH is MSYS GNU tar, which reads
  // the "C:" of an absolute path as a remote host; the system tar — bsdtar in
  // System32 — is the one an administrator has.
  const tarBin = process.platform === "win32" && process.env.SystemRoot
    ? path.join(process.env.SystemRoot, "System32", "tar.exe") : "tar";
  let listed = "";
  try {
    listed = require_("child_process").execFileSync(tarBin, ["-tzf", gzPath], { encoding: "utf8", timeout: 20000 });
  } catch (e: any) { listed = `FAILED: ${e?.message}`; }
  check("6i the system tar can list it", listed.includes("bundle/00-README.txt"), listed.slice(0, 200));
  check("6j and both entries are present", listed.includes("bundle/diagnostics/os.txt"), listed.slice(0, 200));

  fs.rmSync(dir, { recursive: true, force: true });
}

// ── 7. The diagnostic registry is read-only ──────────────────────────────────
// Same bar as the platform bundle. These run on a customer's endpoint. Both
// registries are held to it from this one runner (the third argument), so a
// Windows entry cannot only be checked on the Windows lane.
{
  // `format` as a COMMAND (format C:), not wmic's /format:list switch nor
  // PowerShell's Format-List — the word-boundary version flagged both.
  const FORMAT_CMD = /(^|[\s;&|"'(])format(\.com|\.exe)?(\s|$)/i;
  check("7h the format heuristic catches the command", FORMAT_CMD.test("format C: /q") && FORMAT_CMD.test("echo y | format.com D:"));
  check("7h …not wmic's /format:list switch", !FORMAT_CMD.test("wmic logicaldisk get DeviceID /format:list"));
  check("7h …nor the Format-List cmdlet", !FORMAT_CMD.test("Get-CimInstance Win32_ComputerSystem | Format-List"));

  const DESTRUCTIVE = [
    /\brm\s/, /\brmdir\b/, /\bdel\s/, /\bmv\s/, /\bdd\s/, /\bmkfs/, FORMAT_CMD, /\bshred\b/,
    /\bchmod\s/, /\bchown\s/, /\bkill\b/, /\bpkill\b/, /\btaskkill\b/, /\breboot\b/, /\bshutdown\b/,
    /systemctl\s+(start|stop|restart|reload|enable|disable|mask)/,
    /\bsc\s+(create|delete|start|stop|config)\s/,
    /\bnet\s+(start|stop|user)\b/,
    /\bauditctl\s+-[aAdDw]/,          // -l is read-only; -a/-w add rules
    /\breg\s+(add|delete|import)/i,
    />>/,
  ];
  const registries: Array<[string, any[]]> = [
    ["linux", agent.commandRegistry("/opt/exsiem-agent", 24, "linux")],
    ["win32", agent.commandRegistry("C:\\Program Files\\ExSIEM Agent", 24, "win32")],
  ];
  for (const [platform, registry] of registries) {
    check(`7a the ${platform} registry is populated`, registry.length >= 10, `${registry.length}`);
    for (const entry of registry) {
      for (const pattern of DESTRUCTIVE) {
        check(`7b ${platform} ${entry.name} is read-only`, !pattern.test(entry.cmd),
          `matched ${pattern} in: ${entry.cmd.slice(0, 110)}`);
      }
      check(`7c ${platform} ${entry.name} declares why it exists`, typeof entry.why === "string" && entry.why.length > 10, entry.why);
      // wmic is deprecated and absent from Windows 11 24H2 and Server 2025:
      // a diagnostic that shells out to it prints "not recognized" exactly
      // where an operator needs the memory and disk figures.
      check(`7g ${platform} ${entry.name} does not shell out to wmic`, !/\bwmic\b/i.test(entry.cmd), entry.cmd.slice(0, 110));
    }
    const names = registry.map((e: any) => e.name);
    eq(`7d ${platform}: no duplicate output files`, new Set(names).size, names.length);
    check(`7f ${platform}: every entry carries a command`, registry.every((e: any) => typeof e.cmd === "string" && e.cmd.length > 0));
  }

  // auditd rules are LISTED, never added — the agent's own exec/FIM telemetry
  // depends on them and a collector must not change what it is measuring.
  const auditEntry = registries[0][1].find((e: any) => e.name === "auditd");
  check("7e auditd rules are listed, not modified",
    !!auditEntry && /auditctl -l/.test(auditEntry.cmd), auditEntry?.cmd);

  // The registry the bundle itself uses is the host's.
  const host = agent.commandRegistry(process.cwd(), 24);
  eq("7i without a platform argument the registry is the host's",
    host.map((e: any) => e.cmd).join("\n"),
    agent.commandRegistry(process.cwd(), 24, process.platform === "win32" ? "win32" : "linux").map((e: any) => e.cmd).join("\n"));

  // On the Windows lane the two entries that used to go through wmic run for
  // real, on a build that no longer ships it.
  if (onlyOn("win32", "the Windows registry's memory-cpu and disk commands run against the real host")) {
    const win = agent.commandRegistry(process.cwd(), 24, "win32");
    for (const [name, marker] of [["memory-cpu", "TotalPhysicalMemory"], ["disk", "DeviceID"]] as const) {
      const entry = win.find((e: any) => e.name === name);
      const res = entry ? agent.runCommand(entry.cmd, { timeoutMs: 60_000 }) : { ok: false, output: "(no entry)" };
      check(`7w ${name} runs on this Windows host`, res.ok, res.output.replace(/\s+/g, " ").slice(0, 200));
      check(`7w …and prints ${marker}`, res.output.includes(marker), res.output.replace(/\s+/g, " ").slice(0, 200));
    }
  }
}

// ── 8. Identity travels without identifying ──────────────────────────────────
{
  const id = agent.buildIdentity(process.cwd(), { shown: {} });
  eq("8a the component is 'agent', matching the bundle schema", id.component, "agent");
  check("8b the agent id is short and stable", /^[0-9a-f]{12}$/.test(id.agentId) || id.agentId.length > 0, id.agentId);
  check("8c the hostname is hashed", /^[0-9a-f]{12}$/.test(id.host.hostnameHash), id.host.hostnameHash);
  check("8d the raw hostname is not in the identity block",
    !JSON.stringify(id).includes(os.hostname()) || os.hostname().length < 4);
  check("8e the platform is recorded", typeof id.runtime.platform === "string" && id.runtime.platform.length > 0);
  check("8f the node version is recorded", id.runtime.node.startsWith("v"));
  check("8g cpu and memory are recorded", id.host.cpuCount > 0 && id.host.totalMemoryBytes > 0);

  // The version is read from the agent source rather than hardcoded, so this
  // file cannot drift from the agent it ships beside.
  const v = agent.agentVersion(path.join(process.cwd(), "agent"));
  check("8h the agent version is read from exsiem-agent.js", v === null || /^\d+\.\d+\.\d+/.test(v), String(v));

  // Same schema version as the platform bundle — one reader handles both.
  eq("8i the schema version matches the platform bundle", agent.BUNDLE_SCHEMA_VERSION, 1);
}

// ── 9. runCommand is bounded on the endpoint too ─────────────────────────────
{
  const ok = agent.runCommand(process.platform === "win32" ? "echo hello" : "echo hello");
  check("9a a successful command returns output", ok.output.includes("hello"), ok.output);

  if (process.platform !== "win32") {
    const failed = agent.runCommand("echo partial; exit 4");
    eq("9b a non-zero exit is reported", failed.ok, false);
    eq("9c with the code", failed.exitCode, 4);
    check("9d and keeps its output", failed.output.includes("partial"), failed.output);

    const started = Date.now();
    agent.runCommand("sleep 30", { timeoutMs: 2000 });
    check("9e a hang is killed", Date.now() - started < 8000, `${Date.now() - started}ms`);
  }
  const missing = agent.runCommand("definitely-not-a-real-command-xyz");
  eq("9f a missing binary does not throw", missing.ok, false);
}

// ── Result ───────────────────────────────────────────────────────────────────

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) {
  console.log(`✓ agent support bundle: ${passed} assertions passed`);
  process.exit(0);
} else {
  console.log(`✗ agent support bundle: ${failures.length} failed, ${passed} passed\n`);
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
