/** ExSIEM — release regression test. */
/**
 * The privileged Unix installers decide whether a PATH Node may run as root
 * BEFORE running it, judge the whole path to it, and never install a Node
 * runtime they could not checksum (2.1402.0 audit AGT-13, AGT-14).
 *
 * WHAT WAS WRONG.
 *   AGT-13  ensure_node ran `node -v` — the PATH node, as root — and only
 *           afterwards asked node_is_root_owned, which looked at the final
 *           file alone (stat -L), not at the directories above it or the
 *           links on the way, so a root-owned binary in a user-writable
 *           directory passed. Same in the macOS script.
 *   AGT-14  With no sha256sum on the host the Linux script said "NOT
 *           checksum-verified" and unpacked and ran the download as root.
 *
 * WHAT THIS PINS. The generated Linux and macOS scripts' own functions are
 * cut out and run in bash against fixtures: a fake `node` that records being
 * executed, links through writable directories, and a PATH without any
 * SHA-256 tool.
 */
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, rmSync, symlinkSync, chmodSync, realpathSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { spawnSync, execFileSync } from "child_process";
import { generateInstaller, type InstallerOs } from "../server/agentInstaller";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
void ROOT;
let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const T = mkdtempSync(join(tmpdir(), "exsiem-agents-nodetrust-"));
const OPTS = { agentName: "trust-probe", apiKey: "exs_testonlykey_notasecret", baseUrl: "https://siem.test" };

/** The script's helper functions and ensure_node, as the installer defines them. */
function nodeSection(os: InstallerOs): string {
  const body = generateInstaller(os, OPTS, []).body.toString("utf8");
  const start = body.indexOf("NODE_BIN=\"\"\n");
  const end = body.indexOf("\nensure_node\n", start);
  if (start < 0 || end < 0) throw new Error(`${os}: could not find the Node section`);
  return body.slice(start, end);
}

/**
 * The script under test is written FOR a platform; the host running the test
 * need not be that platform. The macOS script accepts `arm64` or `x86_64` from
 * `uname -m` and stops on anything else — so on a Linux ARM64 host, whose
 * `uname -m` says `aarch64`, it left at the architecture check and never
 * reached the missing-checksum message this test asserts (release report on
 * c209b38: 25 assertions passed, 1 failed, on aarch64 only). The target's
 * `uname` is what the script should see.
 */
const TARGET_UNAME: Record<string, string> = {
  macos: `uname() { case "\${1:-}" in -m) echo arm64;; -s) echo Darwin;; *) command uname "$@";; esac; }`,
};

/** Run ensure_node under `path`, with download/progress stubbed to a recorder. */
function runEnsureNode(os: InstallerOs, path: string) {
  const inst = mkdtempSync(join(T, "inst-"));
  const log = join(inst, "downloaded");
  const script = `set -u
note() { echo "note: $*"; }
say() { echo "say: $*"; }
INSTALL_DIR=${JSON.stringify(inst)}
EXSIEM_URL=https://siem.test
DL() { echo dl >> ${JSON.stringify(log)}; return 1; }
PUB_DL() { echo dl >> ${JSON.stringify(log)}; return 1; }
with_progress() { echo dl >> ${JSON.stringify(log)}; return 1; }
${TARGET_UNAME[os] ?? ""}
${nodeSection(os)}
ensure_node
echo "NODE_BIN=$NODE_BIN"
`;
  const r = spawnSync("bash", ["-c", script], { encoding: "utf8", env: { PATH: path, HOME: inst }, timeout: 20000 });
  return { ...r, downloaded: existsSync(log) };
}

/** A directory of links to the tools the Node section uses — and nothing else. */
const TOOLS = join(T, "tools");
mkdirSync(TOOLS);
for (const t of ["bash", "sh", "stat", "dirname", "readlink", "awk", "sed", "cut", "tail", "head", "mktemp", "uname", "rm", "mkdir", "wc", "tr", "cat", "grep", "tar", "date"]) {
  try { symlinkSync(execFileSync("bash", ["-c", `command -v ${t}`], { encoding: "utf8" }).trim(), join(TOOLS, t)); } catch { /* not on this host */ }
}
const SYS_PATH = `${TOOLS}`;

// A fake node: records that it was executed, claims v22.
const FAKE_DIR = join(T, "userbin");
mkdirSync(FAKE_DIR);
const RAN = join(T, "fake-node-was-executed");
writeFileSync(join(FAKE_DIR, "node"), `#!/bin/sh\necho executed > ${JSON.stringify(RAN)}\necho v22.0.0\n`);
chmodSync(join(FAKE_DIR, "node"), 0o755);
chmodSync(FAKE_DIR, 0o777); // a directory anyone can write: whatever its owner, not root's alone

try {
  for (const os of ["linux", "macos"] as InstallerOs[]) {
    console.log(`\n${os}: AGT-13 — the PATH node is judged before it is run`);
    rmSync(RAN, { force: true });
    const r = runEnsureNode(os, `${FAKE_DIR}:${SYS_PATH}`);
    ok(!existsSync(RAN), `${os}: a node in a writable directory is NEVER executed (it was${existsSync(RAN) ? "" : " not"})`);
    ok(/not root's alone — not running it/.test(r.stdout), `${os}: the installer says why it passed it over`);
    ok(!/NODE_BIN=\S*userbin/.test(r.stdout), `${os}: and does not adopt it`);

    // A link in a writable directory to a root-owned binary: the link can be re-pointed.
    const LINKDIR = join(T, `linkdir-${os}`);
    mkdirSync(LINKDIR);
    chmodSync(LINKDIR, 0o777);
    const sh = realpathSync(execFileSync("bash", ["-c", "command -v sh"], { encoding: "utf8" }).trim());
    symlinkSync(sh, join(LINKDIR, "node"));
    const section = nodeSection(os);
    const judge = (p: string) => spawnSync("bash", ["-c", `${section}\nnode_is_trusted ${JSON.stringify(p)} && echo TRUSTED || echo REFUSED`], { encoding: "utf8", env: { PATH: SYS_PATH } }).stdout.trim();
    ok(judge(join(LINKDIR, "node")) === "REFUSED", `${os}: a link to a root binary from a writable directory is refused`);
    ok(judge(join(FAKE_DIR, "node")) === "REFUSED", `${os}: a binary in a writable directory is refused`);
    ok(judge("node") === "REFUSED", `${os}: a relative path is refused`);
    const shOwner = execFileSync("stat", ["-c", "%U", sh], { encoding: "utf8" }).trim();
    if (shOwner === "root") {
      ok(judge(sh) === "TRUSTED", `${os}: control — a root-owned binary under root-only directories (${sh}) is trusted`);
    } else {
      console.log(`  - ${sh} is not root-owned on this host; the positive control is skipped`);
    }

    console.log(`\n${os}: AGT-14 — no SHA-256 tool, no install`);
    const noSha = runEnsureNode(os, SYS_PATH);
    ok(noSha.status === 1, `${os}: exits 1 (got ${noSha.status})`);
    ok(/no SHA-256 tool/.test(noSha.stdout), `${os}: and says why`);
    ok(!noSha.downloaded, `${os}: before downloading anything`);
    ok(!/NOT checksum-verified/.test(noSha.stdout), `${os}: never "NOT checksum-verified" and carry on`);
  }

  console.log("\nsource: the old order and the old check are gone");
  for (const os of ["linux", "macos"] as InstallerOs[]) {
    const s = nodeSection(os);
    ok(!/major=\$\(node -v/.test(s) && !/node_is_root_owned/.test(s), `${os}: no \`node -v\` before the trust check, no final-file-only check`);
    ok(/got=\$\(sha256_of "\$tmp\/\$tarball"\)/.test(s), `${os}: the tarball is hashed with sha256_of`);
  }
} finally {
  rmSync(T, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
