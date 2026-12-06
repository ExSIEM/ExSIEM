/** ExSIEM — release regression test. */
/**
 * The Windows agent executable is run on Windows exactly as a server builds it,
 * and the runtime it embeds is the one the documents describe.
 *
 * A server builds ExSIEMAgent.exe from two halves of NODE_DIST_VERSION: a blob
 * made by the Linux x64 Node and nodejs.org's win-x64 node.exe. A blob from one
 * Node version injected into another segfaults at launch, so the pin stayed on
 * v22.12.0 (OpenSSL 3.0, no post-quantum key exchange) while every other part
 * of ExSIEM moved to Node 22.20+. platform-gates.yml's Windows job builds from
 * the runner's own node.exe as both halves, which proves the agent but not the
 * pinned runtime. .github/workflows/agent-exe-on-windows.yml proves the pin:
 *
 *   1. the Linux job builds with ensureGenericWindowsExe() — the function a
 *      server calls — downloading both halves from the real nodejs.org;
 *   2. the Windows job runs that same file (sha256 carried across), checks the
 *      Node version inside it against the pin, and runs --version and --help;
 *   3. it runs on any change to the pin, the builder or the agent, on a pull
 *      request as well as on main;
 *   4. docs/CRYPTOGRAPHY.md says the Windows agent is post-quantum exactly when
 *      the pin is 22.20 or later.
 *
 * Run: npx tsx tests/agent-exe-runs-on-windows-as-built.test.ts
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

const installer = read("server/agentInstaller.ts");
const pin = /^export const NODE_DIST_VERSION = "(v(\d+)\.(\d+)\.(\d+))";$/m.exec(installer);
ok(!!pin, `NODE_DIST_VERSION is readable (${pin?.[1] ?? "not found"})`);
const [maj, min] = [Number(pin?.[2] ?? 0), Number(pin?.[3] ?? 0)];
const pinIsPq = maj > 22 || (maj === 22 && min >= 20);

console.log("\n── the server builds both halves from the pin ──");
{
  const exe = read("server/agentExe.ts");
  const gen = /export async function ensureGenericWindowsExe\(\)[\s\S]*?\n}\n/.exec(exe)?.[0] ?? "";
  ok(/Promise\.all\(\[ensureWindowsNodeBase\(\), ensureBlobBuilderNode\(\)\]\)/.test(gen),
     "ensureGenericWindowsExe takes its base and its blob builder from ensureWindowsNodeBase / ensureBlobBuilderNode");
  ok(/`node-\$\{NODE_DIST_VERSION\}-win-x64\.zip`/.test(exe) && /`node-\$\{NODE_DIST_VERSION\}-linux-x64\.tar\.gz`/.test(exe),
     "…both named from NODE_DIST_VERSION");
}

console.log("\n── the lane ──");
const file = ".github/workflows/agent-exe-on-windows.yml";
ok(existsSync(join(ROOT, file)), `${file} exists`);
if (existsSync(join(ROOT, file))) {
  const wf = read(file);
  const doc: any = loadYaml(wf);
  const build = doc?.jobs?.build, run = doc?.jobs?.run;
  ok(build?.["runs-on"] === "ubuntu-latest", "the build runs on Linux, as a server does");
  const buildText = JSON.stringify(build ?? {});
  ok(/ensureGenericWindowsExe\(\)/.test(buildText), "…by calling ensureGenericWindowsExe(), the server's own function");
  ok(!/EXSIEM_NODE_DIST_URL/.test(wf), "…against the real nodejs.org (no stand-in URL)");
  ok(/node-\$\{\{ steps\.pin\.outputs\.node \}\}-win-x64\.zip/.test(buildText), "…and checks the pinned win-x64 build is what it downloaded");
  ok(/NODE_DIST_VERSION = /.test(buildText) && /server\/agentInstaller\.ts/.test(buildText), "the pin is read from server/agentInstaller.ts, not restated");

  ok(run?.["runs-on"] === "windows-latest" && run?.needs === "build", "the run job is on Windows and takes the build job's file");
  const runText = JSON.stringify(run ?? {});
  ok(/ExSIEMAgent\.exe\.sha256/.test(runText) && /Get-FileHash/.test(runText), "…the same file, by sha256");
  ok(/VersionInfo\.ProductVersion/.test(runText) && /node_dist_version/.test(runText), "…carrying the pinned Node runtime (the PE version resource)");
  ok(/--version/.test(runText) && /LASTEXITCODE -ne 0/.test(runText) && /agent_version/.test(runText),
     "…and it launches: --version exits 0 and prints the agent version");

  const on: any = doc.on ?? doc[true as any];
  for (const ev of ["pull_request", "push"]) {
    const paths: string[] = on?.[ev]?.paths ?? [];
    ok(["server/agentInstaller.ts", "server/agentExe.ts", "agent/**"].every((p) => paths.includes(p)),
       `it runs on a ${ev} that changes the pin, the builder or the agent`);
  }
  ok(JSON.stringify(on?.push?.branches) === '["main"]' && "workflow_dispatch" in (on ?? {}), "…on main, and on demand");
}

console.log("\n── the documents say what the pin gives ──");
{
  const crypto = read("docs/CRYPTOGRAPHY.md");
  const row = crypto.split("\n").find((l) => l.startsWith("| **Windows agent executable**")) ?? "";
  ok(row !== "", "docs/CRYPTOGRAPHY.md has a Windows agent executable row");
  ok(row.includes(pin?.[1] ?? "\0"), `…naming the pinned runtime ${pin?.[1]}`);
  ok(pinIsPq ? /\| \*\*Yes\*\* \|/.test(row) : /\| \*\*Not yet\*\* \|/.test(row),
     `…and saying ${pinIsPq ? "Yes" : "Not yet"}, because ${pin?.[1]} is ${pinIsPq ? "" : "not "}22.20 or later`);
}

console.log(`\n  Agent executable on Windows: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
