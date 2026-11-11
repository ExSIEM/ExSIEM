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
  const { generateInstaller, RUNTIME_JS, NODE_DIST_VERSION, INSTALLER_OS_LIST, BOOTSTRAP_JS } = await import("../server/agentInstaller");
  const { AGENT_INSTALLER_OPTIONS, defaultEndpointAgentName } = await import("../shared/agentInstallers");
  const opts = { agentName: "win-host-1", apiKey: "KEY-ABC-123", baseUrl: "https://siem.example.com" };
  const runtimeFiles = RUNTIME_JS.map((name: string) => ({ name, content: Buffer.from("x") }));

  // ── Windows PowerShell installer ────────────────────────────────────────────
  section("Windows installer — popular-edition compatibility");
  // "windows" is now the MSI, produced by baking a cached package the CI build
  // made; that path is exercised in tests/agent-msi-bake.test.ts. The script
  // moved to "windows-ps1" and everything below is about the script.
  const win = generateInstaller("windows-ps1", opts as any, runtimeFiles as any);
  const ps = win.body.toString("utf8");

  assert(win.filename.endsWith(".ps1"), "windows-ps1: filename is a .ps1");
  // Windows PowerShell 5.1 reads a BOM-less script as ANSI and parses the smart
  // quote an em-dash decodes to as a string terminator — the Windows lane's
  // first parse of this script failed on it. BOM first, ASCII dashes always.
  const winBytes = Buffer.isBuffer(win.body) ? win.body : Buffer.from(String(win.body), "utf8");
  assert(winBytes[0] === 0xef && winBytes[1] === 0xbb && winBytes[2] === 0xbf, "windows-ps1: the script starts with a UTF-8 byte-order mark, so Windows PowerShell 5.1 reads it as UTF-8");
  const winText = winBytes.toString("utf8").replace(/^\uFEFF/, "");
  assert(!/[\u2013\u2014\u2018\u2019\u201c\u201d]/.test(winText), "windows-ps1: no dash or quotation mark outside ASCII anywhere in the script, so a copy that lost the mark still parses");
  assert(winText.startsWith("# ExSIEM endpoint agent installer (Windows)"), "windows-ps1: the header comment follows the mark");
  const { windowsPowerShellText } = await import("../server/agentInstaller");
  assert(windowsPowerShellText("throw \"a \u2014 b\"").toString("utf8") === "\uFEFFthrow \"a - b\"", "the dash is rewritten, not just the mark added");
  let refused = false;
  try { windowsPowerShellText("Write-Host \u201chello\u201d"); } catch { refused = true; }
  assert(refused, "a smart quotation mark is refused at generation time rather than translated into a real quote");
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

  // The agent-file download loop must use a valid PowerShell array @(...); a
  // JSON-style ["a","b"] array literal is a PARSE error (PowerShell has no []
  // array literal) and would kill the whole script before anything runs.
  assert(/foreach \(\$f in @\(/.test(ps), "windows: file loop uses a valid PowerShell array @(...)");
  assert(!/foreach \(\$f in \[/.test(ps), "windows: no invalid [\"...\"] array literal in the file loop");
  // Get-Command can return multiple node commands; must collapse to one so
  // Ensure-Node returns a single path, not an array.
  assert(/Get-Command node[^\n]*Select-Object -First 1/.test(ps), "windows: node lookup collapses to a single command");
  assert(ps.includes('-UserId "SYSTEM"'), "windows: runs as SYSTEM");

  // Node 18+ is auto-provisioned: use an existing Node when present, else
  // download a private copy — the installer no longer aborts when Node is absent.
  assert(ps.includes("Get-Command node"), "windows: checks for an existing node");
  assert(ps.includes("-ge 18"), "windows: accepts an existing Node 18+");
  assert(ps.includes("function Ensure-Node") && ps.includes("function Get-NodeFile"),
    "windows: auto-provisions Node (bootstrap + server-first fetch functions)");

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

  // ── Node auto-download (ExSIEM cache first) + shell syntax ──────────────────
  section("Node auto-download + shell syntax");
  const { spawnSync } = await import("child_process");
  const { mkdtempSync, writeFileSync, rmSync } = await import("fs");
  const { tmpdir } = await import("os");
  const { join } = await import("path");
  const tmp = mkdtempSync(join(tmpdir(), "exsiem-inst-"));
  // The Node auto-download lives in the SCRIPT installers; the MSI bundles Node
  // and is exercised in tests/agent-msi-bake.test.ts.
  for (const os of ["linux", "macos", "windows-ps1"] as const) {
    const s = generateInstaller(os, opts as any, runtimeFiles as any).body.toString("utf8");
    // Server-first: the fetch helper hits /downloads/node/ before the "$base/"
    // (nodejs.org) fallback CALL. ($base is *assigned* earlier, so compare
    // against the fallback call marker "$base/", not the literal nodejs.org URL.)
    const iServer = s.indexOf("/downloads/node/");
    const iFallback = s.indexOf("$base/");
    assert(s.includes("nodejs.org/dist/"), `${os}: nodejs.org is the fallback source`);
    assert(iServer !== -1 && iFallback !== -1 && iServer < iFallback, `${os}: tries the ExSIEM Node cache before the nodejs.org fallback`);
    assert(s.includes("SHASUMS256"), `${os}: verifies the Node download checksum`);
    assert(s.includes(NODE_DIST_VERSION) && !s.includes("${NODE_DIST_VERSION}"), `${os}: pinned Node version is interpolated`);
  }
  for (const os of ["linux", "macos"] as const) {
    const f = join(tmp, `${os}.sh`);
    writeFileSync(f, generateInstaller(os, opts as any, runtimeFiles as any).body);
    const r = spawnSync("bash", ["-n", f], { encoding: "utf8" });
    if (r.status !== 0) process.stdout.write(`     bash -n: ${r.error?.message ?? r.stderr}\n`);
    assert(r.status === 0, `${os}: generated script passes bash -n`);
  }
  {
    const v = spawnSync("bash", ["--version"], { encoding: "utf8" });
    console.log(`     (bash -n ran under: ${(v.stdout ?? "").split("\n")[0] || v.error?.message || "bash not found"})`);
  }

  // ── The same scripts, on the platform that will run them ────────────────
  // `bash -n` above is whichever bash is on PATH. What the scripts will
  // actually meet is macOS's own /bin/bash 3.2 (a .command double-clicked in
  // Finder) and Windows PowerShell 5.1 (Server 2016 through 2025 ship it; the
  // array-literal parse error this file guards against was a 5.1 one). Each
  // is asked directly, on the lane of platform-gates.yml that has it.
  const { onlyOn, powershell } = await import("./_platform");
  if (onlyOn("darwin", "the macOS .command parses under /bin/bash 3.2, and its launchd plist under plutil")) {
    const macVersion = spawnSync("/bin/bash", ["--version"], { encoding: "utf8" }).stdout ?? "";
    assert(/version 3\.2/.test(macVersion), `macos: /bin/bash is the 3.2 Apple ships (${macVersion.split("\n")[0]})`);
    const f = join(tmp, "macos.sh");
    const r = spawnSync("/bin/bash", ["-n", f], { encoding: "utf8" });
    if (r.status !== 0) process.stdout.write(`     /bin/bash -n: ${r.stderr}\n`);
    assert(r.status === 0, "macos: the generated .command passes /bin/bash 3.2's own syntax check");

    // The launchd plist is written by a heredoc inside the script. Take it as
    // written, fill the two shell variables the way the script would, and ask
    // Apple's own tool whether launchd would accept it.
    const script = generateInstaller("macos", opts as any, runtimeFiles as any).body.toString("utf8");
    const heredoc = /cat > "\$PLIST" <<EOF\n([\s\S]*?)\nEOF\n/.exec(script);
    assert(!!heredoc, "macos: the launchd plist heredoc was located in the generated script");
    if (heredoc) {
      const plist = heredoc[1].replace(/\$NODE_BIN/g, "/usr/local/bin/node").replace(/\$INSTALL_DIR/g, "/opt/exsiem-agent");
      const p = join(tmp, "com.exsiem.agent.plist");
      writeFileSync(p, plist);
      const lint = spawnSync("plutil", ["-lint", p], { encoding: "utf8" });
      assert(lint.status === 0, `macos: plutil -lint accepts the plist (${(lint.stdout + lint.stderr).trim()})`);
      const asJson = spawnSync("plutil", ["-convert", "json", "-o", "-", p], { encoding: "utf8" });
      let parsed: any = null;
      try { parsed = JSON.parse(asJson.stdout); } catch { /* asserted below */ }
      assert(parsed?.Label === "com.exsiem.agent", "macos: …with the label launchctl will list it under");
      // The service manager runs the stable bootstrap, which loads the agent
      // (AGT-07) — on launchd as on systemd and the Windows task. This check
      // still named exsiem-agent.js after that change and has been the one
      // red step on the macOS lane since; it runs nowhere else, so nothing
      // local showed it. The name is read from the generator, not repeated.
      assert(Array.isArray(parsed?.ProgramArguments) && parsed.ProgramArguments[1] === `/opt/exsiem-agent/${BOOTSTRAP_JS}`,
        `macos: …running the stable bootstrap (${BOOTSTRAP_JS}) from the install directory (got ${JSON.stringify(parsed?.ProgramArguments)})`);
      assert(parsed?.WorkingDirectory === "/opt/exsiem-agent", "macos: …with the install directory as its working directory");
      assert(parsed?.RunAtLoad === true && parsed?.KeepAlive === true, "macos: …started at load and kept alive, so a crash restarts it");
    }
  }
  if (onlyOn("win32", "the generated PowerShell installers parse under Windows PowerShell 5.1")) {
    const variants = [
      { label: "per-agent", o: opts },
      { label: "bootstrap", o: { agentName: "fleet", bootstrap: true, baseUrl: opts.baseUrl } },
    ];
    for (const v of variants) {
      const f = join(tmp, `${v.label}.ps1`);
      writeFileSync(f, generateInstaller("windows-ps1", v.o as any, runtimeFiles as any).body);
      const r = powershell(
        "$tokens = $null; $errors = $null; " +
        `$null = [System.Management.Automation.Language.Parser]::ParseFile('${f.replace(/'/g, "''")}', [ref]$tokens, [ref]$errors); ` +
        "if ($errors.Count -gt 0) { $errors | ForEach-Object { \"line $($_.Extent.StartLineNumber): $($_.Message)\" }; exit 1 }; " +
        "\"parsed by PowerShell $($PSVersionTable.PSVersion)\"",
      );
      assert(r.ok && /^parsed by PowerShell 5\.1/.test(r.out),
        `windows-ps1 (${v.label}): Windows PowerShell 5.1's parser reports no errors — ${r.ok ? r.out : (/^line \d+:/m.test(r.out) ? r.out : (r.err || r.out)).split("\n").filter(Boolean).slice(0, 4).join(" / ")}`);
    }
  }
  rmSync(tmp, { recursive: true, force: true });

  // ── Quick-deploy UI options ⇔ server generator (no drift) ────────────────────
  section("shared installer options ⇔ server");
  const sharedOsSet = AGENT_INSTALLER_OPTIONS.map((o: any) => o.os).sort();
  assert(JSON.stringify(sharedOsSet) === JSON.stringify([...INSTALLER_OS_LIST].sort()),
    "shared AGENT_INSTALLER_OPTIONS covers exactly INSTALLER_OS_LIST");
  const { installerFilename, MsiUnavailableError } = await import("../server/agentInstaller");
  for (const o of AGENT_INSTALLER_OPTIONS) {
    // installerFilename() is the single source of truth every builder reads,
    // so parity with the UI table is checked against it directly — including
    // for "windows", whose builder needs a cached MSI that a unit test does
    // not have.
    assert(installerFilename(o.os) === o.filename, `${o.os}: UI filename matches installerFilename() (${o.filename})`);
    if (o.os === "windows-exe") {
      // The .exe is built by server/agentExe.ts from the route, because the
      // build is ASYNCHRONOUS (it may fetch the base node.exe first) and
      // generateInstaller is synchronous. What matters here is that it refuses
      // LOUDLY rather than substituting a script under an .exe filename — the
      // failure mode every earlier Windows package eventually reached.
      assert(typeof o.installCmd === "string" && o.installCmd.includes(o.filename),
        "windows-exe: the install command is the file itself");
      let threw: unknown = null;
      try { generateInstaller("windows-exe", opts as any, runtimeFiles as any); } catch (e) { threw = e; }
      assert(threw instanceof MsiUnavailableError, "windows-exe: generateInstaller refuses rather than substituting");
      assert(/buildWindowsExe/.test(String((threw as any)?.reason ?? "")),
        `windows-exe: the refusal names the builder to call — got: ${(threw as any)?.reason}`);
      continue;
    }
    if (o.os === "windows") {
      // Without a cached package the generator must REFUSE with the typed
      // error the route turns into a visible fallback — never hand back a
      // .ps1 body under an .msi filename.
      let threw: unknown = null;
      try { generateInstaller("windows", opts as any, runtimeFiles as any); } catch (e) { threw = e; }
      assert(threw instanceof MsiUnavailableError, "windows: no cached MSI → MsiUnavailableError, not a silent substitute");
      assert(typeof (threw as any)?.reason === "string" && /fetch-agent-msi|not cached|msitools/i.test((threw as any).reason),
        "windows: the error names the remedy (fetch script / msitools)");
      continue;
    }
    const gen = generateInstaller(o.os, opts as any, runtimeFiles as any);
    assert(gen.filename === o.filename, `${o.os}: UI filename matches generated (${o.filename})`);
    assert(typeof o.installCmd === "string" && o.installCmd.length > 0, `${o.os}: has a non-empty install command`);
    // Script/package installers name their artifact in the run command (docker
    // runs compose, so it's exempt).
    if (o.os !== "docker") {
      assert(o.installCmd.includes(o.filename), `${o.os}: install command references ${o.filename}`);
    }
  }

  // ── Quick-deploy default name ────────────────────────────────────────────────
  section("defaultEndpointAgentName");
  assert(defaultEndpointAgentName(0) === "endpoint-0", "epoch 0 → endpoint-0");
  assert(defaultEndpointAgentName(1_700_000_000_000) === `endpoint-${(1_700_000_000_000).toString(36)}`,
    "base36 of epoch ms");
  assert(defaultEndpointAgentName(123) === defaultEndpointAgentName(123), "deterministic for a fixed time");
  assert(/^endpoint-[0-9a-z]+$/.test(defaultEndpointAgentName(1_700_000_000_123)),
    "name is a safe slug (endpoint-<base36>)");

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
