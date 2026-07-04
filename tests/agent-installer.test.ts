/**
 * Agent installer generator tests — focus on Windows compatibility across the
 * popular editions (Windows 10 / 11, Server 2016 / 2019 / 2022 / 2025) plus
 * basic cross-OS invariants. Pure string generation; no DB / network / root.
 */

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

async function main() {
  const { generateInstaller, RUNTIME_JS } = await import("../server/agentInstaller");
  const opts = { agentName: "win-host-1", apiKey: "KEY-ABC-123", baseUrl: "https://siem.example.com" };
  const runtimeFiles = RUNTIME_JS.map((name: string) => ({ name, content: Buffer.from("x") }));

  // ── Windows PowerShell installer ────────────────────────────────────────────
  section("Windows installer — popular-edition compatibility");
  const win = generateInstaller("windows", opts as any, runtimeFiles as any);
  const ps = win.body.toString("utf8");

  assert(win.filename.endsWith(".ps1"), "windows: filename is a .ps1");
  assert(ps.includes(opts.apiKey), "windows: embeds the API key");
  assert(ps.includes(opts.baseUrl), "windows: embeds the server URL");

  // TLS 1.2 is the load-bearing fix: Server 2016 / older Win10 PS 5.1 default to
  // TLS 1.0/1.1 and cannot download from a modern HTTPS server without this.
  assert(ps.includes("SecurityProtocol"), "windows: sets ServicePointManager SecurityProtocol");
  assert(ps.includes("-bor 3072"), "windows: enables TLS 1.2 (numeric 3072, enum-name-safe)");

  // Invoke-WebRequest must use -UseBasicParsing for Server Core / fresh images.
  // Count actual invocations (those carrying -Uri), not the explanatory comment.
  const iwrCount = (ps.match(/Invoke-WebRequest[^\n]*-Uri/g) || []).length;
  const iwrBasic = (ps.match(/Invoke-WebRequest -UseBasicParsing[^\n]*-Uri/g) || []).length;
  assert(iwrCount > 0 && iwrCount === iwrBasic, "windows: every Invoke-WebRequest uses -UseBasicParsing");

  // Scheduled task must survive as a long-lived agent on all editions:
  assert(ps.includes("ExecutionTimeLimit ([TimeSpan]::Zero)"), "windows: disables the default 72h task time limit");
  assert(ps.includes("-AllowStartIfOnBatteries"), "windows: laptop — start on battery (Win 10/11)");
  assert(ps.includes("-DontStopIfGoingOnBatteries"), "windows: laptop — keep running on battery");
  assert(ps.includes("Register-ScheduledTask"), "windows: registers a scheduled task");
  assert(ps.includes('-UserId "SYSTEM"'), "windows: runs as SYSTEM");

  // Node 18+ presence AND version check.
  assert(ps.includes("Get-Command node"), "windows: checks node presence");
  assert(ps.includes("nodeMajor -lt 18"), "windows: rejects Node < 18");

  // Explicit supported-edition banner so operators know the coverage.
  assert(/Server 2016 \/ 2019 \/ 2022 \/ 2025/.test(ps), "windows: documents supported Server editions");
  assert(/Windows 10 \/ 11/.test(ps), "windows: documents supported client editions");

  // Every runtime module the agent needs is downloaded.
  for (const f of RUNTIME_JS) {
    assert(ps.includes(`/downloads/agent/$f`) || ps.includes(f), `windows: RUNTIME_JS includes ${f}`);
  }
  assert(RUNTIME_JS.includes("exsiem-identity.js") && RUNTIME_JS.includes("exsiem-persist.js"),
    "windows: newest capability modules (identity, persist) are shipped");

  // ── Cross-OS sanity ─────────────────────────────────────────────────────────
  section("cross-OS installer sanity");
  for (const os of ["linux", "macos", "docker"] as const) {
    const g = generateInstaller(os, opts as any, runtimeFiles as any);
    const s = g.body.toString("utf8");
    assert(s.includes(opts.apiKey), `${os}: embeds the API key`);
    assert(s.includes(opts.baseUrl), `${os}: embeds the server URL`);
  }
  const deb = generateInstaller("debian", opts as any, runtimeFiles as any);
  assert(deb.filename.endsWith(".deb"), "debian: produces a .deb");
  assert(deb.body.length > 0, "debian: package is non-empty");

  console.log("\n══════════════════");
  console.log(`  Agent-installer tests: ${passed} passed, ${failed} failed`);
  console.log("══════════════════");
  if (failed > 0) {
    console.log("Failures:\n" + failures.map((f) => `  - ${f}`).join("\n"));
    process.exit(1);
  }
  console.log("✅ All agent-installer tests passed!");
}

main().catch((e) => { console.error(e); process.exit(1); });
