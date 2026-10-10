/** ExSIEM — release regression test. */
/**
 * A hook the service account plants cannot execute when root updates or rolls back.
 *
 * EXSIEM-106-001 (Critical). The update and rollback helpers ran git AS ROOT inside
 * $INSTALL_DIR — the directory install.sh hands to the service account, and the same one
 * npm's postinstall hooks write to as that account. Everything git reads for behaviour
 * there was therefore attacker-controlled:
 *
 *   • .git/hooks/post-merge, post-checkout, pre-commit, post-commit — `git merge`,
 *     `git checkout` and `git commit` all ran in that tree;
 *   • .git/config — core.fsmonitor and credential.helper are executed, core.pager too;
 *   • .gitattributes — filter.<driver>.smudge runs on every checkout and `reset --hard`.
 *
 * So a service-account compromise became ROOT on the next `sudo exsiem-update`, and the
 * script-hash snapshot did not close it: that is taken after the sync and covers two
 * shell files, not git's own hook and config surface. The helper even ran
 * `git config --global --add safe.directory "$INSTALL_DIR"`, which switches OFF the one
 * protection git ships for operating in another uid's checkout — permanently, for root.
 *
 * The fix is the one the review asked for: root never runs git in that tree. It clones
 * from the remote into a staging directory it owns (mode 700), with hooks disabled, and
 * copies the result in through the same sync the --source path already used. Rollback
 * clones the recorded commit the same way. The pre-update commit is read out of
 * .git/HEAD as text, which executes nothing.
 *
 * WHAT THIS PINS, in two halves, because either alone would be a half-truth:
 *
 *   1. BEHAVIOURAL — real git, real hooks, in a throwaway repo. A post-merge and a
 *      post-checkout hook are planted and shown to FIRE under a plain command and NOT to
 *      fire under the flags the helpers now use. That is the mechanism, proved on the git
 *      actually installed rather than assumed from the documentation.
 *   2. SOURCE — the shipped helpers are sliced out of install.sh and held to the
 *      contract: no git command takes $INSTALL_DIR as its repository, the commands that
 *      used to (merge/stash/fetch into the install tree, reset --hard, checkout for
 *      rollback) are gone, every git invocation disables hooks, the staging directories
 *      are root-owned and 700, and the global safe.directory grant is not reinstated.
 *
 * RED-PROOF — five mutations, each run against a green baseline and then reverted, with
 * the new failures each cost: the hook-disabling flags dropped from the update helper's
 * clone (1); `git merge origin/main` put back in the update path (3); the rollback's
 * `git checkout "$COMMIT"` restored in $INSTALL_DIR (2); the staging chmod weakened to
 * 755 (1); the global safe.directory grant reinstated (2). The behavioural half is its
 * own proof as well: it asserts the UNHARDENED command does run the hook, so a git that
 * ignored hooks entirely could not make this gate pass by accident.
 *
 * Run: npx tsx tests/update-root-git-hook-refusal.test.ts      (needs git, no database)
 *
 * #StumpIndustriesLLC;)
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

/** The flags the helpers put in front of every git command. */
const SAFE_FLAGS = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.pager=cat"];

// ── 1. the mechanism, on the git that is actually installed ───────────────────
console.log("\n1. a planted hook fires without the flags and not with them");
{
  const work = mkdtempSync(join(tmpdir(), "exsiem-hook-proof-"));
  const git = (args: string[], cwd: string) =>
    execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 60_000 });
  try {
    // An "upstream" with one extra commit, and a "clone" standing in for the install tree.
    const up = join(work, "upstream"), inst = join(work, "install");
    mkdirSync(up); git(["init", "-q", "-b", "main"], up);
    git(["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "base"], up);
    git(["clone", "-q", up, inst], work);
    git(["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "newer"], up);

    // What a compromised service account would write.
    const marker = join(work, "ROOT-WAS-HERE");
    for (const hook of ["post-merge", "post-checkout"]) {
      const h = join(inst, ".git", "hooks", hook);
      writeFileSync(h, `#!/bin/sh\nprintf '%s' "${hook}" >> "${marker}"\n`, { mode: 0o755 });
    }
    git(["fetch", "-q", "origin", "main"], inst);

    git(["merge", "--no-edit", "-q", "FETCH_HEAD"], inst);
    const firedPlain = existsSync(marker);
    ok(firedPlain, `a plain \`git merge\` DOES run the planted post-merge hook (${firedPlain ? "it fired" : "it did not — this gate would prove nothing"})`);
    if (firedPlain) rmSync(marker);

    // Reset and repeat with the flags the helpers use.
    git(["reset", "-q", "--hard", "HEAD~1"], inst);
    git([...SAFE_FLAGS, "merge", "--no-edit", "-q", "FETCH_HEAD"], inst);
    ok(!existsSync(marker), "…and the same merge with core.hooksPath=/dev/null does NOT run it");
    git([...SAFE_FLAGS, "checkout", "-q", "--detach", "HEAD~1"], inst);
    ok(!existsSync(marker), "…nor does a checkout with those flags run post-checkout");
  } catch (e: any) {
    ok(false, `the hook proof could not run (${String(e?.message ?? e).replace(/\s+/g, " ").slice(0, 160)})`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

// ── 2. the shipped helpers obey the contract ──────────────────────────────────
const installer = readFileSync(join(ROOT, "install.sh"), "utf8");
/** The body of a helper script install.sh writes, sliced out of its heredoc. */
function helperBody(marker: string): string {
  const open = installer.indexOf(`<<'${marker}'`);
  const close = installer.indexOf(`\n${marker}\n`, open);
  return open < 0 || close < 0 ? "" : installer.slice(open, close);
}
const update = helperBody("UPDATEEOF");
const rollback = helperBody("ROLLBACKEOF");

console.log("\n2. the update and rollback helpers were found at all");
ok(update.length > 2000, `the update helper's body was sliced out of install.sh (${update.length} chars)`);
ok(rollback.length > 1000, `the rollback helper's body was sliced out of install.sh (${rollback.length} chars)`);

/**
 * Lines that INVOKE git. Three things had to be excluded, and each was a real false
 * positive on the first run of this gate: a comment about git, a message that merely
 * prints a git command for the operator to run ("Inspect: diff <(… git -C …)"), and a
 * path or array element that merely contains `.git`. What is left is git in command
 * position — line start, after a pipe/&&/||/;/(/$(, or inside an array literal.
 */
function gitCommands(body: string): string[] {
  return body.split("\n")
    .map((l) => l.trim())
    .filter((l) => !l.startsWith("#"))
    .filter((l) => !/^(warn|echo|log|die|print_[a-z_]+)\b/.test(l))
    .filter((l) => /(^|[;&|(]\s*|\$\(\s*|=\(\s*)git\s+(-|[a-z])/.test(l));
}

console.log("\n3. no git command takes the service user's tree as its repository");
for (const [name, body] of [["update", update], ["rollback", rollback]] as const) {
  const cmds = gitCommands(body);
  ok(cmds.length > 0, `the ${name} helper still runs git somewhere (${cmds.length} line(s)) — a gate over nothing would pass forever`);
  const inInstallDir = cmds.filter((l) => /-C\s+"?\$INSTALL_DIR/.test(l));
  ok(inInstallDir.length === 0, `the ${name} helper runs no git with -C $INSTALL_DIR${inInstallDir.length ? `: ${inInstallDir.join(" | ").slice(0, 200)}` : ""}`);
  const unhardened = cmds.filter((l) => !/core\.hooksPath=\/dev\/null/.test(l) && !/_git_safe|_rb_git|_head_commit/.test(l));
  ok(unhardened.length === 0, `every git invocation in the ${name} helper disables hooks${unhardened.length ? `: ${unhardened.join(" | ").slice(0, 200)}` : ""}`);
}

console.log("\n4. the commands that carried the vector are gone");
for (const [what, re] of [
  ["`git merge origin/main` in the install tree", /git merge origin\/main/],
  ["`git stash push` in the install tree", /git stash push/],
  ["`git fetch origin main` in the install tree", /^\s*git fetch origin main/m],
  ["the global safe.directory grant", /git config --global --add safe\.directory/],
] as const) {
  ok(!re.test(update) && !re.test(rollback) && !re.test(installer), `${what} is gone`);
}
ok(!/\n\s*git checkout "\$COMMIT"/.test(rollback), "rollback no longer runs `git checkout \"$COMMIT\"` in the install tree");
ok(/_head_commit/.test(update) && /\.git\/HEAD/.test(update),
  "the pre-update commit is read out of .git/HEAD as text instead of asked for with rev-parse");

console.log("\n5. the staging directories belong to root and nobody else");
for (const [name, body] of [["update", update], ["rollback", rollback]] as const) {
  ok(/chmod 700 "\$_(stage|rb_stage)_root"/.test(body), `the ${name} helper's staging directory is chmod 700`);
  ok(/chown root:root "\$_(stage|rb_stage)_root"/.test(body), `…and chowned to root:root`);
  ok(/rm -rf "\$_(stage|rb_stage)_root"/.test(body), `…and removed again, so nothing root-owned is left to tamper with between runs`);
}

console.log("\n6. install.sh's own re-run path does not reset --hard in that tree either");
ok(!/git reset --hard origin\/main/.test(installer), "`git reset --hard origin/main` inside $INSTALL_DIR is gone (it applies .gitattributes filter drivers)");
const installerGit = gitCommands(installer).filter((l) => /-C\s+"?\$INSTALL_DIR/.test(l));
ok(installerGit.every((l) => /core\.hooksPath=\/dev\/null/.test(l)),
  `every git install.sh runs against $INSTALL_DIR disables hooks (${installerGit.length} line(s))`);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log(fails.map((f) => `  - ${f}`).join("\n")); process.exit(1); }
process.exit(0);
