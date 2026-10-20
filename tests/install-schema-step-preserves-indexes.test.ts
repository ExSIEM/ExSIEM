/**
 * The installer's schema step must go through tools/db-push.cjs.
 *
 * WHAT WENT WRONG. Two paths did the same job differently:
 *
 *   install.sh        npx drizzle-kit push --force        (directly)
 *   exsiem-update     npm run db:migrate  →  tools/db-push.cjs
 *
 * That difference is not cosmetic. `drizzle-kit push` DROPS every index
 * shared/schema.ts does not declare — the ~125 created by migrations/*.sql and
 * the 92 server/dbOptimize.ts builds at boot. db-push.cjs snapshots the index
 * catalogue first and re-creates whatever the push removed. drizzle-kit alone
 * does not, and the SQL-migration ledger then SKIPS re-creating the migration
 * indexes, because it records them as already applied. From db-push.cjs's own
 * notes, measured on a sandbox cluster: run 2 removed 42 migration indexes,
 * 13 of them for good — idx_alerts_unstitched, idx_agents_api_key,
 * idx_security_logs_dest_ip.
 *
 * A SIEM missing idx_security_logs_dest_ip raises no error. It sequentially
 * scans a table holding ninety million rows on a real install, and nothing
 * anywhere connects that to an upgrade run weeks earlier.
 *
 * db-push.cjs also refuses to push when it cannot read the index catalogue
 * (nothing to restore from), fingerprints its inputs so a no-schema-change
 * upgrade skips the drop/rebuild entirely, bootstraps the extensions, and
 * applies the supplemental SQL migrations. The installer had none of it.
 *
 * HOW THIS TESTS IT. The real command line is lifted out of install.sh and run
 * with `node`, `npx` and `timeout` shimmed, recording what each was asked to
 * execute. Asserting on the source text alone would pass on a line that is
 * never reached.
 *
 * Run:
 *   npx tsx tests/install-schema-step-preserves-indexes.test.ts
 */
import { execFileSync, spawnSync } from "child_process";
import { mkdtempSync, writeFileSync, chmodSync, rmSync, readFileSync, existsSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const script = readFileSync(join(ROOT, "install.sh"), "utf8");

console.log("\n=== the installer runs the same schema tool the update path does ===");
{
  // The whole `sudo -u … timeout … <tool>` invocation, as one logical line.
  const lines = script.split("\n");
  const at = lines.findIndex((l) => /^\s*timeout\s+"\$_dk_timeout"/.test(l));
  ok(at >= 0, "found the schema-apply command in install.sh");
  const cmd = lines[at];
  console.log(`    install.sh:${at + 1}: ${cmd.trim()}`);

  ok(/db-push\.cjs/.test(cmd),
    "the schema step invokes tools/db-push.cjs, which snapshots and restores indexes");
  ok(!/drizzle-kit\s+push/.test(cmd),
    "…and does NOT call drizzle-kit push directly, which drops them with nothing to restore from");
}

console.log("\n=== and the command actually executes that, not just mentions it ===");
{
  const dir = mkdtempSync(join(tmpdir(), "dbstep-"));
  try {
    const ran = join(dir, "ran.txt");
    // `timeout <secs> <cmd...>` → record and run nothing.
    writeFileSync(join(dir, "timeout"), `#!/usr/bin/env bash
shift            # drop the seconds
echo "$@" >> "${ran}"
exit 0
`);
    // If anything reaches for npx/drizzle-kit directly, record that too.
    writeFileSync(join(dir, "npx"), `#!/usr/bin/env bash
echo "npx $@" >> "${ran}"
exit 0
`);
    writeFileSync(join(dir, "sudo"), `#!/usr/bin/env bash
while [[ "\${1:-}" == -* ]]; do case "$1" in -u) shift 2 ;; *) shift ;; esac; done
while [[ "\${1:-}" == *=* ]]; do shift; done
exec "$@"
`);
    for (const f of ["timeout", "npx", "sudo"]) chmodSync(join(dir, f), 0o755);

    const idx = script.split("\n").findIndex((l) => /^\s*timeout\s+"\$_dk_timeout"/.test(l));
    const cmdLines = script.split("\n").slice(idx - 5, idx + 1).join("\n");
    // Every variable the extracted command reads has to be defined here, because
    // the snippet runs under `set -u`: an undefined one aborts the shell BEFORE
    // the command, and the assertions below then read "(nothing)" and blame the
    // installer. EXSIEM_TMPDIR is the live case — 2.1389.0 moved the push log off
    // a predictable /tmp path into it, and this harness went red on a correct
    // change with no indication why.
    const prog = `#!/usr/bin/env bash
set -uo pipefail
export PATH="${dir}:$PATH"
SERVICE_USER=exsiem; INSTALL_DIR="${ROOT}"; pgpass_file=/dev/null
db_url="postgres://x@localhost/y"; _dk_rc=0; _dk_timeout=1800
EXSIEM_TMPDIR="${dir}"
${cmdLines.replace(/^\s+/, "")}
`;
    writeFileSync(join(dir, "run.sh"), prog);
    // spawnSync, not execFileSync: the extracted command ends in `|| _dk_rc=$?`,
    // which SWALLOWS the failure, so the script exits 0 even when `set -u` killed
    // the expansion — execFileSync never threw and the first version of the
    // assertion below could not fire. The diagnosis has to come from stderr,
    // which is captured whatever the exit code.
    const run = spawnSync("bash", [join(dir, "run.sh")], { encoding: "utf8" });
    const runErr = String(run.stderr ?? "").trim();

    const recorded = existsSync(ran) ? readFileSync(ran, "utf8") : "";
    console.log(`    executed: ${recorded.trim() || "(nothing)"}`);
    // Say WHY nothing ran. Without this the next unbound variable reads exactly
    // like the installer having stopped calling db-push.cjs.
    ok(recorded.trim() !== "" || runErr === "",
      `the extracted command ran at all${recorded.trim() === "" && runErr ? ` — the shell said: ${runErr.split("\n")[0].slice(0, 120)}` : ""}`);
    ok(/db-push\.cjs/.test(recorded), "the process actually launched is tools/db-push.cjs");
    ok(!/drizzle-kit/.test(recorded), "…and drizzle-kit was never invoked directly");
    ok(/--force/.test(recorded), "…with --force preserved, which db-push.cjs forwards verbatim");
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log("\n=== db-push.cjs still holds the properties the installer now depends on ===");
{
  // If these are ever removed, routing install.sh through it buys nothing.
  const cjs = readFileSync(join(ROOT, "tools", "db-push.cjs"), "utf8");
  ok(/snapshotIndexes/.test(cjs) && /restoreDroppedIndexes/.test(cjs),
    "it snapshots the index catalogue and restores what the push dropped");
  ok(/REFUSING TO PUSH/.test(cjs),
    "…refuses to push at all when it cannot read that catalogue");
  ok(/apply-sql-migrations/.test(cjs),
    "…applies the supplemental SQL migrations");
  ok(/PUSH_FINGERPRINT_KEY|pushFingerprint/.test(cjs),
    "…and skips the drop/rebuild entirely when the schema inputs are unchanged");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of fails) console.log(`  - ${f}`);
  process.exit(1);
}
