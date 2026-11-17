/** ExSIEM — release regression test. */
/**
 * install.sh must DECLARE every external command it shells out to, in ONE place.
 *
 * "Ubuntu Server" is not one package set. A desktop or a developer's box carries
 * sudo, openssl and psmisc; a cloud-minimal, container or debootstrap server
 * image need not. 2.1126.0 already shipped one defect of exactly this shape —
 * `lsb_release` is from the *optional* lsb-release package and the installer
 * used it as its only source of OS identity, so a genuine Ubuntu 24.04 host was
 * refused. The same hole was still open for three more tools:
 *
 *   - `sudo`     — 28 call sites (`sudo -u postgres psql`, dropping to
 *                  SERVICE_USER), no `command -v` guard, in neither
 *                  prerequisite list.
 *   - `openssl`  — 16 call sites issuing the self-signed TLS material and the
 *                  per-node certificates. Two entry points were guarded; the
 *                  cluster-CA heredoc that runs later on the host was not, and
 *                  no preflight mentioned it.
 *   - `fuser`    — psmisc. `_wait_for_dpkg_lock` silently stops waiting for the
 *                  apt lock when it is absent, and races the lock instead.
 *
 * Each failure lands PART WAY THROUGH an install, after the host has already
 * been changed, rather than at preflight with a list of packages to install.
 *
 * And the declaration itself was duplicated, which is how it went stale:
 * preflight_checks (online) apt-installed git/rsync/curl/iproute2/msitools
 * while offline_preflight reported git/rsync/curl/ss — so an offline install
 * never checked msitools, although the comment above that list claims it
 * covers the same base tooling. Two copies of a list are two different lists.
 *
 * Section 3 is the part that keeps this fixed: it reads the commands install.sh
 * actually invokes OUT OF THE SOURCE and insists each one is accounted for —
 * declared in EXSIEM_BASE_TOOLS, guarded by `command -v`, defined as a function
 * in the file, a shell builtin, or listed in the assumed-present fixture, which
 * may only shrink. Adding an unguarded new tool is red until you say where it
 * comes from.
 *
 * Run: npx tsx tests/installer-declares-the-tools-it-shells-out-to.test.ts
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, chmodSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

const install = read("install.sh");
const lines = install.split("\n");

/** The body of a top-level `name() { … }`, read out of the file. */
const fn = (name: string): string => {
  const start = lines.findIndex((l) => l.startsWith(`${name}() {`));
  if (start < 0) return "";
  const end = lines.findIndex((l, i) => i > start && l === "}");
  return lines.slice(start, end + 1).join("\n");
};

console.log("\n── 1. there is ONE base-tool list, and both preflights read it ──");

const arrayBlock = (() => {
  const s = lines.findIndex((l) => l.startsWith("readonly EXSIEM_BASE_TOOLS=("));
  if (s < 0) return "";
  const e = lines.findIndex((l, i) => i > s && l.trim() === ")");
  return lines.slice(s, e + 1).join("\n");
})();
ok(arrayBlock !== "", "install.sh declares EXSIEM_BASE_TOOLS");

const declared = new Map<string, string>();
for (const m of arrayBlock.matchAll(/^\s*"([a-z0-9_.+-]+):([a-z0-9_.+-]+)"/gm)) declared.set(m[1], m[2]);
ok(declared.size >= 8, `…as ${declared.size} command:package pairs`);
for (const needed of ["sudo", "openssl", "fuser"])
  ok(declared.has(needed), `…including ${needed}, which had no guard and was in neither list`);

const online = fn("preflight_checks");
const offline = fn("offline_preflight");
ok(online.includes("_missing_base_tools"), "preflight_checks reads the shared list");
ok(offline.includes("_missing_base_tools"), "offline_preflight reads the same shared list");

// Neither may keep a hand-rolled copy: `command -v X … || missing+=(…)` is the
// shape the two lists had, and the shape they would drift back into.
// (A deploy-mode prerequisite — nginx on an app node — is not a base tool and
// may keep its own line; only the shared list's own commands may not.)
for (const [name, body] of [["preflight_checks", online], ["offline_preflight", offline]] as const) {
  const handRolled = body.split("\n").filter((l) => {
    const m = /command -v ([a-z][a-z0-9_.+-]*)\b.*\|\|\s*missing\+=/.exec(l);
    return m !== null && declared.has(m[1]);
  });
  ok(handRolled.length === 0, `${name} keeps no second copy of the list (${handRolled.length} hand-rolled entries)`);
}

console.log("\n── 2. nothing on the list is stale ──");
{
  // A tool that stops being used should leave the list, or the next reader
  // trusts a package requirement the installer no longer has.
  const body = install.replace(arrayBlock, "");
  for (const cmd of declared.keys())
    ok(new RegExp(`(^|[\\s;&|(\`"'])${cmd.replace(/[.+]/g, "\\$&")}\\s`, "m").test(body),
      `${cmd} is still invoked by install.sh`);
}

console.log("\n── 3. every command install.sh invokes is accounted for ──");

/** Commands in command position, read from source: heredocs, comments and quoted prose removed. */
function invokedCommands(src: string): Map<string, number> {
  const out: Array<[number, string]> = [];
  const all = src.split("\n");
  for (let i = 0; i < all.length; i++) {
    const line = all[i];
    out.push([i + 1, line]);
    const h = /<<-?\s*'?"?([A-Za-z_][A-Za-z0-9_]*)'?"?/.exec(line);
    if (h) { i++; while (i < all.length && all[i].trim() !== h[1]) i++; }
  }
  const stripQuotes = (s: string): string => {
    const res: string[] = [];
    let q: string | null = null;
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (q === null) { if (c === "'" || c === '"') { q = c; res.push(" "); } else res.push(c); continue; }
      if (c === "\\" && q === '"') { res.push(" "); i++; continue; }
      if (c === q) { q = null; res.push(" "); continue; }
      // A $( … ) inside a double-quoted string is still a command position.
      if (q === '"' && s.startsWith("$(", i)) {
        let depth = 1, j = i + 2; const start = j;
        while (j < s.length && depth > 0) { if (s[j] === "(") depth++; else if (s[j] === ")") depth--; j++; }
        res.push(` ; ${s.slice(start, j - 1)} ; `); i = j - 1; continue;
      }
      res.push(" ");
    }
    return res.join("");
  };
  const found = new Map<string, number>();
  for (const [ln, raw] of out) {
    let s = raw.trim();
    if (s.startsWith("#")) continue;
    s = stripQuotes(s);
    s = s.replace(/\s#.*$/, "");
    s = s.replace(/\$?\(\([^)]*\)\)/g, " ");          // arithmetic is not a command
    for (const m of (" " + s + " ").matchAll(/(?:^|[;&|(]|\$\(|\bthen\b|\belse\b|\bdo\b|&&|\|\|)\s*(?:!\s*)?([a-z][a-z0-9_.+-]{1,24})\s/g))
      if (!found.has(m[1])) found.set(m[1], ln);
  }
  return found;
}

// The language itself. Not a package, so not a prerequisite.
const SHELL_WORDS = new Set([
  "break", "case", "cd", "command", "continue", "do", "done", "echo", "elif", "else", "esac",
  "exec", "exit", "export", "fi", "for", "if", "local", "mapfile", "printf", "pwd", "read",
  "readonly", "return", "set", "shift", "then", "trap", "true", "false", "umask", "while",
  "eval", "source", "shopt", "unset", "wait", "type", "hash", "let", "declare", "builtin",
]);

const definedFns = new Set(Array.from(install.matchAll(/^([a-z_][a-z0-9_]*)\(\) *\{/gm), (m) => m[1]));
const guarded = new Set(Array.from(install.matchAll(/command -v ([a-z][a-z0-9_.+-]*)/g), (m) => m[1]));
const assumedFixture = JSON.parse(read("tests/fixtures/installer-assumed-commands.json")) as {
  ceiling: number; commands: Record<string, string>;
};
const assumed = new Set(Object.keys(assumedFixture.commands));

const invoked = invokedCommands(install);
const unaccounted = [...invoked.keys()].filter(
  (c) => !SHELL_WORDS.has(c) && !definedFns.has(c) && !declared.has(c) && !guarded.has(c) && !assumed.has(c));
ok(unaccounted.length === 0,
  `every one of the ${invoked.size} commands install.sh invokes is declared, guarded, defined or assumed` +
  (unaccounted.length ? ` — unaccounted: ${unaccounted.map((c) => `${c} (line ${invoked.get(c)})`).join(", ")}` : ""));

// The extractor has to actually see the call sites, or the check above passes
// by finding nothing. Pin the three tools this release added.
for (const cmd of ["sudo", "openssl", "fuser"])
  ok(invoked.has(cmd), `…and the scan really reaches ${cmd} (first at line ${invoked.get(cmd) ?? "—"})`);

console.log("\n── 3b. the assumed-present fixture only shrinks, and holds nothing stale ──");
{
  ok(assumed.size <= assumedFixture.ceiling,
    `${assumed.size} assumed-present commands, ceiling ${assumedFixture.ceiling}`);
  const stale = [...assumed].filter((c) => !invoked.has(c));
  ok(stale.length === 0, `no assumed command has stopped being used (${stale.join(", ") || "none"})`);
  const alsoDeclared = [...assumed].filter((c) => declared.has(c));
  ok(alsoDeclared.length === 0, `nothing is both assumed-present and declared (${alsoDeclared.join(", ") || "none"})`);
  const unexplained = Object.entries(assumedFixture.commands).filter(([, why]) => !why || why.length < 10);
  ok(unexplained.length === 0, `each entry says why it is safe to assume (${unexplained.length} without a reason)`);
}

console.log("\n── 4. the real helpers, executed ──");
{
  // Drive the array and both helpers out of install.sh itself — not a copy.
  // The helpers read the list through _base_tool_pairs, which maps it onto the
  // host's family; with OS_FAMILY unset that is the Ubuntu list, unchanged.
  const isRhel = /^is_rhel\(\) \{.*\}$/m.exec(install)?.[0] ?? "";
  const rhelExtras = /^readonly EXSIEM_RHEL_EXTRA_TOOLS=\([\s\S]*?^\)$/m.exec(install)?.[0] ?? "";
  const helpers = [arrayBlock, rhelExtras, isRhel, fn("_base_tool_for_os"), fn("_base_tool_pairs"),
    fn("_missing_base_tools"), fn("_missing_base_tools_labelled")].join("\n");
  ok(isRhel !== "" && rhelExtras !== "", "the family test and the RHEL-only tool list were extracted too");
  ok(/_missing_base_tools\(\) \{/.test(helpers) && /_missing_base_tools_labelled\(\) \{/.test(helpers),
    "both helpers extracted from install.sh");

  // PATH is set INSIDE the script: setting it in the child's environment would
  // only stop Node finding bash, and the helper would never run at all.
  const run = (script: string, path: string): string => {
    try {
      return execFileSync("bash", ["-c", `${helpers}\nPATH=${path}\n${script}`], { encoding: "utf8" }).trim();
    } catch (e: any) { return `__ERR__ ${(e.stdout ?? "")}${(e.stderr ?? "")}`.trim(); }
  };

  // Nothing on PATH: every package is reported, once, in list order.
  const none = run("_missing_base_tools", "/nonexistent").split("\n").filter(Boolean);
  ok(none.join(",") === [...declared.values()].join(","),
    `with an empty PATH every package is reported in order (${none.length}/${declared.size})`);

  const labelled = run("_missing_base_tools_labelled", "/nonexistent").split("\n").filter(Boolean);
  ok(labelled.every((l, i) => l === `${[...declared.keys()][i]} (${[...declared.values()][i]})`),
    "…and the human-facing form names the command and its package");
  ok(labelled.some((l) => l.startsWith("ss (iproute2)")),
    "…so `ss` still tells the reader to install iproute2, as the old offline list did");

  // Everything on PATH: silence. A preflight that cannot come back clean would
  // make a correct host fail.
  const stub = mkdtempSync(join(tmpdir(), "exsiem-basetools-"));
  try {
    for (const cmd of declared.keys()) {
      const p = join(stub, cmd);
      writeFileSync(p, "#!/bin/sh\nexit 0\n");
      chmodSync(p, 0o755);
    }
    ok(run("_missing_base_tools", stub) === "", "with all of them present, nothing is reported");
    const one = join(stub, "sudo");
    rmSync(one);
    ok(run("_missing_base_tools", stub) === "sudo",
      "…and removing exactly one reports exactly that one package");
  } finally { rmSync(stub, { recursive: true, force: true }); }

  // The same list on Red Hat Enterprise Linux, Rocky Linux and AlmaLinux: the
  // names that differ are mapped, the two that do not apply are dropped, and
  // what a minimal image there lacks is added.
  const rhel = run("OS_FAMILY=rhel; _missing_base_tools", "/nonexistent").split("\n").filter(Boolean);
  ok(rhel.includes("cronie") && !rhel.includes("cron"), "on the RHEL family cron is the cronie package");
  ok(rhel.includes("iproute") && !rhel.includes("iproute2"), "…and ss comes from iproute");
  ok(!rhel.includes("psmisc"), "…fuser is not asked for: it waits for the apt lock, and dnf has none");
  ok(!rhel.includes("msitools"), "…msitools is not REQUIRED there (it is not in RHEL's own repositories)");
  ok(["tar", "xz", "gzip", "findutils", "procps-ng", "hostname"].every((p) => rhel.includes(p)),
    `…and what a minimal RHEL image lacks is asked for (${rhel.join(", ")})`);
  const rhelLabelled = run("OS_FAMILY=rhel; _missing_base_tools_labelled", "/nonexistent");
  ok(/^crond \(cronie\)$/m.test(rhelLabelled), "…the human-facing form names crond, the command that exists there");
  ok(!none.includes("findutils") && !none.includes("cronie"), "an Ubuntu host is asked for none of the RHEL-only packages");
}

console.log("\n── 5. the install docs agree with what the installer enforces ──");
{
  const minDisk = /^MIN_DISK_GB=(\d+)$/m.exec(install);
  ok(minDisk !== null, "install.sh states a disk floor");
  const gb = Number(minDisk?.[1] ?? 0);
  // The floor is fatal (`exit 1`), so a doc that understates it sends people
  // into an install that stops at preflight.
  ok(new RegExp(`Need \\$\\{MIN_DISK_GB\\}GB free disk`).test(install) && /free_gb.*-ge.*MIN_DISK_GB/.test(install),
    "…and refuses to continue below it");
  const gs = read("GETTING_STARTED.md");
  const docDisk = /^- \*\*Disk:\*\* (\d+) GB minimum/m.exec(gs);
  ok(docDisk !== null, "GETTING_STARTED.md states a disk minimum");
  ok(Number(docDisk?.[1] ?? 0) >= gb,
    `GETTING_STARTED.md's ${docDisk?.[1]} GB is not below the ${gb} GB install.sh enforces`);

  // README's "minimal images work" promise now has to say what the installer
  // brings with it, because on a minimal server image it is bringing more.
  const readme = read("README.md");
  const at = readme.split("\n").findIndex((l) => l.includes("Minimal images work"));
  const para = at < 0 ? "" : readme.split("\n").slice(at, at + 3).join("\n");
  ok(/sudo/.test(para) && /openssl/.test(para),
    "README's minimal-image note names the base tooling the installer supplies");
}

console.log(`\n  Installer tool declaration: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ One base-tool list, read by both preflights, covering every command install.sh runs.");
