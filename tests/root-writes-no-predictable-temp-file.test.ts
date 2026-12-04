/** ExSIEM — release regression test. */
/**
 * The installer's root-written scratch files, counts and teardown noise.
 *
 * Three findings from the 2.1388.0 external assessment, all in the installer
 * and uninstaller shell, all reproduced here before they were fixed.
 *
 * EXSIEM-108-002 (P1) — A PREDICTABLE ROOT-WRITTEN LOG. install.sh wrote the
 * schema-push output to the fixed path `/tmp/drizzle-push.log` and then read it
 * back. /tmp is world-writable and sticky, so any local user can create that
 * name first. The assessment reproduced an INSTALL FAILURE: a planted file the
 * root shell could not write made the push report failure and exit 1 after ~39s.
 * The case it deliberately did not attempt is the worse one — `>` follows a
 * SYMLINK, so the root shell's redirect truncates whatever it points at, and on
 * the install-log fallback (`touch` then `chmod 600`) root would have chmod'd
 * the target. Nine such paths were in the file; mktemp was already the
 * convention everywhere else in it (six call sites).
 *
 * EXSIEM-108-003 (P3, five sites) — `grep -c` PRINTS 0 AND EXITS 1 when nothing
 * matches, so `$(grep -c … || echo 0)` appends a SECOND zero and the variable
 * becomes "0\n0". Every numeric test on it then throws "syntax error in
 * expression". The assessment saw it once, in the PostgreSQL tuner; it was in
 * five places, two of them the validator's PASSED/FAILED counts inside the
 * generated `exsiem-update` script.
 *
 * EXSIEM-108-005 (P3) — PM2 PRINTS ITS USAGE BANNER ON STDOUT when a subcommand
 * is unrecognised or has nothing to act on, and the teardown calls redirected
 * `2>/dev/null` only, so "PM2 is a Production Process Manager…" and
 * "http://pm2.io/" landed in the uninstall transcript of a host with no ExSIEM
 * PM2 service.
 *
 * The static checks read the shipped scripts; the behavioural ones EXECUTE the
 * real line out of install.sh rather than a copy of it, so a regression in the
 * file is a red test and not a stale assertion.
 *
 * Run: npx tsx tests/root-writes-no-predictable-temp-file.test.ts
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, statSync, rmSync } from "node:fs";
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
const bash = (script: string, args: string[] = []): string => {
  try { return execFileSync("bash", ["-c", script, "bash", ...args], { encoding: "utf8", stderr: "pipe" } as never).trim(); }
  catch (e: any) { return `__ERR__ ${(e.stdout ?? "")}${(e.stderr ?? "")}`.trim(); }
};

const install = read("install.sh");
const uninstall = read("uninstall.sh");

console.log("\n── 1. no root-written scratch file sits at a predictable path ──");
{
  // Every literal /tmp/<name> the script WRITES. mktemp templates are the fix
  // rather than an offender, ${TMPDIR:-/tmp} is mktemp's own base, and a COMMENT
  // naming the old path is documentation — this fix's own comment names
  // /tmp/drizzle-push.log, because that is the path the assessment planted a
  // file at and a reader needs to know which name was unsafe.
  const writes = (src: string): string[] =>
    src.split("\n")
      .filter((l) => !/^\s*#/.test(l))
      .flatMap((l) => [...l.matchAll(/(["'>\s=])(\/tmp\/[A-Za-z0-9_.*-]+)/g)].map((m) => m[2]))
      .filter((q) => !/XXXX/.test(q));
  const literals = writes(install);
  ok(literals.length === 0,
    `install.sh writes no fixed /tmp path (${[...new Set(literals)].join(", ") || "none"})`);
  ok(writes(uninstall).length === 0,
    `uninstall.sh likewise (${[...new Set(writes(uninstall))].join(", ") || "none"})`);
  // …and the comment that names the old path is still there to explain it.
  ok(/#[^\n]*\/tmp\/drizzle-push\.log/.test(install),
    "…while the comment still names the path the assessment planted a file at");

  // The private directory is created with mktemp -d and locked down.
  // Under TMPDIR as exsiem_trusted_tmp_parent checked and re-exported it
  // (EXSIEM-109-014; tests/root-scratch-ignores-an-untrusted-tmpdir.test.ts).
  const decl = /EXSIEM_TMPDIR="\$\(mktemp -d "\$TMPDIR\/exsiem-install\.X{6,}"\)"/.test(install);
  ok(decl, "install.sh creates EXSIEM_TMPDIR with `mktemp -d` on an unguessable template");
  ok(/chmod 700 "\$EXSIEM_TMPDIR"/.test(install), "…and chmod 700s it");

  // It must be declared BEFORE the install-log fallback that now uses it,
  // or the fallback expands to an empty path and root writes to /install.log.
  const declAt = install.indexOf("EXSIEM_TMPDIR=\"$(mktemp -d");
  const useAt = install.indexOf('INSTALL_LOG="$EXSIEM_TMPDIR/install.log"');
  ok(declAt > 0 && useAt > declAt,
    `…and declares it before the install-log fallback uses it (decl@${declAt}, use@${useAt})`);

  // The paths the installer PRINTS on failure must be the real ones, so an
  // operator can still read them: the directory is deliberately not removed.
  ok(!/trap[^\n]*rm -rf[^\n]*EXSIEM_TMPDIR/.test(install),
    "the directory is not removed on exit — failure messages name these logs for the operator");
}

console.log("\n── 2. mktemp -d really yields a private directory ──");
{
  // Executed, not asserted from the string: this is the property the fix buys.
  // The declaration needs the TMPDIR check above it (EXSIEM-109-014), so the
  // whole block runs: from the check's definition through the declaration.
  const from = install.indexOf("exsiem_trusted_tmp_parent() {");
  const declLine = install.split("\n").find((l) => l.includes('EXSIEM_TMPDIR="$(mktemp -d'));
  const line = from >= 0 && declLine ? install.slice(from, install.indexOf(declLine) + declLine.length) : undefined;
  ok(!!line, "the declaration is in the file to execute");
  const out = bash(`${line}\nchmod 700 "$EXSIEM_TMPDIR"\nprintf '%s %s' "$EXSIEM_TMPDIR" "$(stat -c %a "$EXSIEM_TMPDIR")"`);
  const [dir, mode] = out.split(" ");
  ok(!out.startsWith("__ERR__") && /exsiem-install\.[A-Za-z0-9]{8}$/.test(dir ?? ""),
    `…and makes an unguessable directory (${dir ?? out})`);
  ok(mode === "700", `…mode 0700 (${mode})`);
  // Two runs must not collide — that is the whole point against a fixed name.
  const second = bash(`${line}\nprintf '%s' "$EXSIEM_TMPDIR"`);
  ok(second !== dir, "…and a second run gets a different directory");
  for (const d of [dir, second]) { try { rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ } }
}

console.log("\n── 3. a zero count is the number 0, not \"0\\n0\" ──");
{
  ok(!/grep -c[^\n|]*\|\|\s*echo 0/.test(install),
    "install.sh has no `grep -c … || echo 0` (it appends a second zero)");
  // Every count capture is followed by a numeric-shape assertion.
  const captures = [...install.matchAll(/^(\s*)(\w+)=\$\(grep -c [^\n]*\)\n([^\n]*)/gm)];
  ok(captures.length >= 5, `${captures.length} grep -c captures found to check (expected 5)`);
  const unguarded = captures.filter(([, , varName, next]) => !new RegExp(`\\[\\[ "\\$${varName}" =~ \\^\\[0-9\\]\\+\\$ \\]\\] \\|\\| ${varName}=0`).test(next));
  ok(unguarded.length === 0,
    `every count is shape-checked on the next line (${unguarded.map((m) => m[2]).join(", ") || "all guarded"})`);

  // BEHAVIOURAL, on the real tuner line lifted out of the file.
  const tuner = install.split("\n").filter((l) => l.includes("_legacy_blocks=$(grep -c") || l.includes('"$_legacy_blocks" =~'));
  ok(tuner.length === 2, "the tuner's capture and its guard are both in the file");
  const probe = (conf: string) => bash(
    `pg_conf="$1"\n${tuner.join("\n")}\nif [[ "$_legacy_blocks" -gt 0 ]]; then printf 'gt:%s' "$_legacy_blocks"; else printf 'le:%s' "$_legacy_blocks"; fi`,
    [conf]);
  const dir = mkdtempSync(join(tmpdir(), "exsiem-tuner-"));
  const empty = join(dir, "empty.conf");
  const matching = join(dir, "legacy.conf");
  writeFileSync(empty, "shared_buffers = 128MB\n");
  writeFileSync(matching, "# ── ExSIEM Database Node tuning\nshared_buffers = 1GB\n");
  ok(probe(empty) === "le:0", `no legacy block → 0 with no shell error (got ${probe(empty)})`);
  ok(probe(matching) === "gt:1", `one legacy block → 1 (got ${probe(matching)})`);
  ok(probe(join(dir, "absent.conf")) === "le:0", `a missing file → 0, not "" (got ${probe(join(dir, "absent.conf"))})`);
  // The defect itself, so this section cannot pass against a shell that does
  // not reproduce it: the OLD form must still misbehave.
  const oldForm = bash(
    `pg_conf="$1"\n_v=$(grep -c '^# ── ExSIEM Database Node tuning' "$pg_conf" 2>/dev/null || echo 0)\nprintf '%q' "$_v"`,
    [empty]);
  ok(oldForm.includes("0\\n0") || oldForm.includes("$'0\n0'"),
    `…and the old \`|| echo 0\` form still yields two zeros, so the fix is load-bearing (got ${oldForm})`);
  rmSync(dir, { recursive: true, force: true });
  statSync(join(ROOT, "install.sh"));
}

console.log("\n── 3b. EVERY shipped script, not just the two installers ──");
{
  // THE GATE'S OWN BLIND SPOT, and how it was found: EXSIEM-108-002's
  // recommendation was "audit ALL fixed /tmp paths", and this file checked two
  // files. Eight other shipped scripts had them, and the worst were not logs:
  //
  //   scripts/dev/feature_check.sh  /tmp/{admin,alice,bob}_cookies.txt — 55 uses of
  //                         three FIXED cookie jars holding a live ADMIN
  //                         session. curl creates a jar at the process umask,
  //                         measured 0644, and the script's own header documents
  //                         running it against ANY deployment with real
  //                         credentials, so that session was readable by every
  //                         local user on the host.
  //   scripts/dev/full-setup.sh  /tmp/exsiem-setup-cookies.txt — the same, fixed.
  //   scripts/dev/full_e2e_test.sh  /tmp/e2e_*_$(date +%s).txt — admin and five MFA
  //                         jars; a timestamp is guessable within a window.
  //   scripts/dev/multi_node_test.sh  /tmp/.pgpass-cluster-$$ — the cluster DB PASSWORD,
  //                         written by two printfs and chmod 600'd AFTERWARDS,
  //                         so it existed world-readable with the password
  //                         already in it.
  //
  // mktemp creates 0600, and curl preserves the mode of a file that already
  // exists — both measured. A jar must be TRUNCATED rather than removed between
  // logins, or curl recreates it at the umask and the fix undoes itself.
  const scripts = execFileSync("git", ["ls-files", "*.sh", "install.sh", "uninstall.sh",
    "watch_seclogs", "logs_collect", "generate_seclogs", "mock_seclogs", "scripts/dev/installer_test.sh"],
    { cwd: ROOT, encoding: "utf8" }).trim().split("\n").filter(Boolean);
  ok(scripts.length >= 20, `${scripts.length} shipped scripts in the sweep`);

  // A path is an offender when the script WRITES or READS it as a real file.
  // Exempt: comments; mktemp templates; an attacker-command corpus
  // (art-runner/ sends `/tmp/...` strings as EVENT TEXT, which is the point);
  // a path used only as a deliberately-nonexistent value; and
  // tools/sandbox-postgres.sh, whose PGDATA default must be STABLE across runs
  // for the sandbox to be restartable — mktemp there would be wrong, not safer.
  const EXEMPT_FILES = new Set(["tools/sandbox-postgres.sh"]);
  const offenders: string[] = [];
  for (const f of scripts) {
    if (EXEMPT_FILES.has(f) || f.startsWith("art-runner/")) continue;
    const src = readFileSync(join(ROOT, f), "utf8");
    src.split("\n").forEach((l, i) => {
      if (/^\s*#/.test(l)) return;
      for (const m of l.matchAll(/(^|[^A-Za-z0-9_])(\/tmp\/[A-Za-z0-9_${}.*-]+)/g)) {
        const path = m[2];
        // NOT `|| /mktemp/.test(l)`: that excused a fixed path merely because
        // something ELSE on the same line used mktemp, and three jar
        // declarations shared one line — a red-proof passed silently because of
        // it. A mktemp template carries XXXX, which is enough on its own.
        if (/XXXX/.test(path)) continue;
        if (/nonexistent/.test(path)) continue;          // a value chosen BECAUSE it is absent
        if (/grep -q|grep -c/.test(l)) continue;          // asserting about another file's text
        offenders.push(`${f}:${i + 1} ${path}`);
      }
    });
  }
  ok(offenders.length === 0,
    `no shipped script writes a fixed /tmp path (${offenders.slice(0, 6).join("; ") || "none"}${offenders.length > 6 ? ` +${offenders.length - 6}` : ""})`);

  // The credential files specifically: a jar or a pgpass must come from mktemp.
  const credScripts = ["scripts/dev/feature_check.sh", "scripts/dev/full-setup.sh", "scripts/dev/full_e2e_test.sh", "scripts/dev/multi_node_test.sh"];
  for (const f of credScripts) {
    const src = readFileSync(join(ROOT, f), "utf8");
    // Split on `;` first: one line used to hold three declarations, so a fixed
    // path in the first was hidden by `mktemp` in the third.
    const decls = src.split("\n").flatMap((l) => l.split(";"))
      .flatMap((part) => [...part.matchAll(/^\s*(?:local\s+)?(\w*(?:JAR|jar|pgpass|TMPDIR)\w*)=(.+)$/g)]);
    const bad = decls.filter(([, , rhs]) => /\/tmp\//.test(rhs) && !/mktemp/.test(rhs));
    ok(bad.length === 0, `${f}: every jar/pgpass path comes from mktemp (${bad.map((b) => b[1]).join(", ") || "all do"})`);
  }
  // …and no jar is rm'd mid-run, which would hand the mode back to the umask.
  const fc = readFileSync(join(ROOT, "scripts/dev/feature_check.sh"), "utf8");
  const midRunRm = fc.split("\n").filter((l) => /^\s*rm\s+-f\s+"\$(ADMIN|ALICE|BOB)_JAR"/.test(l) && !/trap/.test(l));
  ok(midRunRm.length === 0,
    `feature_check.sh truncates its jars instead of removing them (${midRunRm.length} bare rm)`);
  ok(/:\s*>"\$ADMIN_JAR"/.test(fc), "…with `: >` on the admin jar, which keeps the 0600 inode");
}

console.log("\n── 4. best-effort teardown is silent on both streams ──");
{
  const pm2Lines = uninstall.split("\n").filter((l) => /\bpm2 \w/.test(l) && l.includes("|| true"));
  // delete <id>, save --force, unstartup, kill. `pm2 delete all` is gone on purpose: it
  // took root's unrelated PM2 apps down with ExSIEM (INS-23).
  ok(pm2Lines.length >= 4, `${pm2Lines.length} best-effort pm2 teardown calls found`);
  const stderrOnly = pm2Lines.filter((l) => /2>\/dev\/null/.test(l) && !/>\/dev\/null 2>&1|&>\/dev\/null/.test(l));
  ok(stderrOnly.length === 0,
    `each silences stdout too — PM2 prints its usage banner there (${stderrOnly.length} stderr-only)`);
}

console.log(`\n  Installer temp files, counts and teardown: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ No root-written scratch file sits at a predictable path; a zero count is 0; teardown is quiet.");
