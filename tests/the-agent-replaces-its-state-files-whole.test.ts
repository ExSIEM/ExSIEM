/** ExSIEM — release regression test. */
/**
 * The agent replaces its state files whole, or leaves them as they were.
 *
 * agent-config.json (the server's address and this agent's API key), the
 * upgrade marker the bootstrap rolls back from, the pushed runtime
 * configuration and the integrity baselines were written with
 * fs.writeFileSync straight onto the live file. That call empties the file
 * and then fills it: a full disk, a crash or a power cut in between left it
 * empty or half-written. For agent-config.json that is an agent that exits
 * "EXSIEM_URL is required" on every start — after enrollment it has already
 * spent its token, so it cannot enrol again either.
 *
 * A second fault sat beside it: when agent-config.json would not parse, the
 * two functions that add a value to it started from {} and wrote that back,
 * replacing an operator's whole configuration with one key.
 *
 *   1. writeFileAtomic on a real directory, with the disk failing mid-write.
 *   2. readJsonForRewrite keeps what it could not read.
 *   3. The agent's own persistLocalConfigValue and persistEnrolledKey (cut
 *      from agent/exsiem-agent.js) with the disk failing mid-write.
 *   4. Every state file named above goes through writeFileAtomic.
 *
 *   npx tsx tests/the-agent-replaces-its-state-files-whole.test.ts
 */
import nodeFs, { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path, { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const require_ = createRequire(import.meta.url);
const { writeFileAtomic, readJsonForRewrite } = require_("../agent/exsiem-hostfiles.js");
const agentSrc = readFileSync(join(ROOT, "agent", "exsiem-agent.js"), "utf8");
let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; failures.push(m); console.log(`  ✗ FAIL: ${m}`); } };

/** The real fs, except that the disk fills after `bytes` more bytes: every way of writing a file stops there and throws ENOSPC. */
function diskThatFills(bytes: number) {
  const full = () => Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
  return {
    ...nodeFs,
    writeSync: (fd: number, buf: any, off = 0, len = buf.length - off) => {
      const n = Math.min(bytes, len);
      if (n > 0) nodeFs.writeSync(fd, buf, off, n);
      bytes -= n;
      if (n < len) throw full();
      return n;
    },
    // What fs.writeFileSync does on a full disk: the file is emptied, part of the data lands, then it throws.
    writeFileSync: (file: string, data: any) => {
      const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data));
      const n = Math.min(bytes, buf.length);
      nodeFs.writeFileSync(file, buf.subarray(0, n));
      bytes -= n;
      if (n < buf.length) throw full();
    },
  };
}
function cut(name: string): string {
  const m = new RegExp(`function ${name}\\(`).exec(agentSrc);
  if (!m) throw new Error(`no function ${name} in exsiem-agent.js`);
  let i = agentSrc.indexOf("{", agentSrc.indexOf(")", m.index)), depth = 0;
  for (; i < agentSrc.length; i++) {
    const ch = agentSrc[i];
    if (ch === "{") depth++;
    else if (ch === "}") { depth--; if (depth === 0) break; }
    else if (ch === "/" && agentSrc[i + 1] === "/") { i = agentSrc.indexOf("\n", i); }
    else if (ch === "/" && agentSrc[i + 1] === "*") { i = agentSrc.indexOf("*/", i) + 1; }
    else if (ch === "\"" || ch === "'" || ch === "`") { const q = ch; for (i++; i < agentSrc.length && agentSrc[i] !== q; i++) if (agentSrc[i] === "\\") i++; }
  }
  return agentSrc.slice(m.index, i + 1);
}
const leftovers = (dir: string) => readdirSync(dir).filter((n) => n.includes(".tmp-"));

console.log("\n1. writeFileAtomic");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-atomic-"));
  const file = join(dir, "agent-config.json");
  const old = JSON.stringify({ url: "https://siem.example.test", apiKey: "exs_old_key" }, null, 2);
  writeFileSync(file, old, { mode: 0o644 });
  writeFileAtomic(file, "{\"a\":1}");
  ok(readFileSync(file, "utf8") === "{\"a\":1}" && leftovers(dir).length === 0, "a write that succeeds replaces the file and leaves nothing beside it");
  if (process.platform !== "win32") ok((statSync(file).mode & 0o777) === 0o600, "the new file is 0600 whatever the old one was");
  writeFileSync(file, old);
  let err: any = null;
  try { writeFileAtomic(file, JSON.stringify({ url: "https://siem.example.test", apiKey: "exs_new_key", agentId: "a-1" }, null, 2), { fs: diskThatFills(25) }); } catch (e) { err = e; }
  ok(err?.code === "ENOSPC", `a disk that fills mid-write is an error to the caller (${err?.code})`);
  ok(readFileSync(file, "utf8") === old, "…and the file is byte for byte what it was");
  ok(leftovers(dir).length === 0, "…with no half-written temporary file left behind");
  const dribble = { ...nodeFs, writeSync: (fd: number, buf: any, off = 0, len = buf.length - off) => nodeFs.writeSync(fd, buf, off, Math.min(5, len)) };
  writeFileAtomic(file, "x".repeat(64), { fs: dribble });
  ok(readFileSync(file, "utf8") === "x".repeat(64), "a disk that takes 5 bytes at a time still gets the whole file");
  err = null;
  try { writeFileAtomic(file, "y".repeat(64), { fs: { ...nodeFs, writeSync: () => 0 } }); } catch (e) { err = e; }
  ok(/short write/.test(String(err?.message)) && readFileSync(file, "utf8") === "x".repeat(64), "a disk that takes nothing is an error, and the file is untouched");
  rmSync(dir, { recursive: true, force: true });
}

console.log("\n2. readJsonForRewrite");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-rewrite-"));
  const file = join(dir, "agent-config.json");
  ok(JSON.stringify(readJsonForRewrite(file)) === "{}", "a file that is not there is an empty object");
  writeFileSync(file, "\uFEFF{\"url\":\"https://siem.example.test\"}");
  ok(readJsonForRewrite(file).url === "https://siem.example.test", "valid JSON is read (a byte-order mark is tolerated)");
  const broken = "{\n  \"url\": \"https://siem.example.test\",\n  \"apiKey\": \"exs_key\",\n}\n";
  writeFileSync(file, broken);
  const said: string[] = [];
  const got = readJsonForRewrite(file, { log: (m: string) => said.push(m), now: () => 42 });
  const kept = join(dir, "agent-config.json.unreadable-42");
  ok(JSON.stringify(got) === "{}" && existsSync(kept) && readFileSync(kept, "utf8") === broken, "a file that will not parse is kept, whole, beside it before anything rewrites it");
  ok(said.length === 1 && /not valid JSON/.test(said[0]) && said[0].includes(kept), `…and it is said where (${said[0]})`);
  rmSync(dir, { recursive: true, force: true });
}

console.log("\n3. the agent's own configuration writers, with the disk filling mid-write");
{
  const run = (fn: string, call: string, fsImpl: any, dir: string) => {
    const warned: string[] = [];
    const ctx: any = {
      fs: fsImpl, path, process: { cwd: () => dir, pid: process.pid, platform: process.platform },
      console: { warn: (...a: any[]) => warned.push(a.join(" ")), log() {}, error: (...a: any[]) => warned.push(a.join(" ")) },
      // The helpers the agent requires, bound to the same failing disk.
      writeFileAtomic: (f: string, d: any, o: any = {}) => writeFileAtomic(f, d, { ...o, fs: fsImpl }),
      readJsonForRewrite: (f: string, o: any = {}) => readJsonForRewrite(f, { ...o, fs: fsImpl }),
    };
    vm.createContext(ctx);
    let threw: any = null;
    try { vm.runInContext(`${cut(fn)}\n${call}`, ctx); } catch (e) { threw = e; }
    return { threw, warned };
  };
  const original = JSON.stringify({ url: "https://siem.example.test", enrollToken: "exse_fleet_token", tlsVerify: true }, null, 2);
  for (const [fn, call, what] of [
    ["persistEnrolledKey", "persistEnrolledKey('exs_this_agents_key', 'agent-7', 'web-01')", "saving the key enrollment returned"],
    ["persistLocalConfigValue", "persistLocalConfigValue('serverSigningKey', 'MCowBQYDK2VwAyEA' + 'A'.repeat(27))", "pinning the server's signing key"],
  ] as const) {
    const dir = mkdtempSync(join(tmpdir(), "exsiem-cfg-"));
    const file = join(dir, "agent-config.json");
    writeFileSync(file, original);
    run(fn, call, diskThatFills(30), dir);
    let after: any = null; try { after = JSON.parse(readFileSync(file, "utf8")); } catch { /* reported below */ }
    ok(readFileSync(file, "utf8") === original && after?.url === "https://siem.example.test",
      `[${what}] the disk fills 30 bytes in: agent-config.json is still the file it was — the agent can start again (${readFileSync(file, "utf8").length} bytes, was ${original.length})`);
    const good = run(fn, call, nodeFs, dir);
    try { after = JSON.parse(readFileSync(file, "utf8")); } catch { after = null; }
    ok(!good.threw && after?.url === "https://siem.example.test" && (fn === "persistEnrolledKey" ? after.apiKey === "exs_this_agents_key" && !("enrollToken" in after) : typeof after.serverSigningKey === "string" && after.enrollToken === "exse_fleet_token"),
      `[${what}] with room on the disk the value is added and everything else is kept`);
    // An operator's file with one stray comma.
    const broken = original.replace("\n}", ",\n}");
    writeFileSync(file, broken);
    const b = run(fn, call, nodeFs, dir);
    const keptName = readdirSync(dir).find((n) => n.startsWith("agent-config.json.unreadable-"));
    ok(!!keptName && readFileSync(join(dir, keptName!), "utf8") === broken && b.warned.some((w) => /not valid JSON/.test(w)),
      `[${what}] a configuration that will not parse is kept beside the rewritten one, and said (${keptName})`);
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log("\n4. every state file goes through it");
{
  const read = (f: string) => readFileSync(join(ROOT, "agent", f), "utf8");
  ok(!/fs\.writeFileSync\(\s*(configPath|RUNTIME_CONFIG_PATH|FIM_BASELINE_PATH)\b/.test(agentSrc), "exsiem-agent.js writes agent-config.json, the runtime configuration and the FIM baseline in place nowhere");
  for (const target of ["RUNTIME_CONFIG_PATH", "FIM_BASELINE_PATH", "configPath"]) ok(new RegExp(`writeFileAtomic\\(${target},`).test(agentSrc), `…${target} is written with writeFileAtomic`);
  const su = read("exsiem-selfupdate.js");
  ok(/function writeMarker\(m\) \{[\s\S]{0,400}writeFileAtomic\(markerPath, JSON\.stringify\(m\)/.test(su) && !/fs\.writeFileSync\(markerPath/.test(su), "the upgrade marker the bootstrap rolls back from");
  for (const f of ["exsiem-selfprotect.js", "exsiem-regfim.js", "exsiem-rootcheck.js"]) {
    ok(/writeFile: options\.writeFile \|\| \(\(p, \w+\) => require\("\.\/exsiem-hostfiles"\)\.writeFileAtomic\(p, \w+\)\)/.test(read(f)), `${f}'s baseline`);
  }
}

console.log(`\n${failed ? "❌" : "✅"} the agent replaces its state files whole: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
process.exit(0);
