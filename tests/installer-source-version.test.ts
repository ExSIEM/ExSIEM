/**
 * The installer must say what version it is installing, and refuse to downgrade
 * silently.
 *
 * `resolve_source_root()` checks `$SCRIPT_DIR` first, and the rule is explicit:
 *
 *     # Order matters: a local source the operator already has ALWAYS wins, so a
 *     # private/unreachable GitHub repo is never contacted when installing from a
 *     # download.
 *
 * That rule is right — it is what lets an air-gapped or private-repo install work
 * with no network. But it also means running install.sh out of an old download
 * reinstalls that old code, and GitHub is never consulted. The installer printed
 * only the PATH it was using, never the version, so a stale tree looked exactly
 * like a current one.
 *
 * Observed consequence: an install kept presenting the licence-activation screen
 * deleted in 2.639.0 (commit e6f983b) through repeated uninstall/reinstall
 * cycles, because every run resynced the same stale folder. No amount of
 * rebuilding fixes that — the build was correct, the SOURCE was old.
 *
 * Now the installer announces "Installing ExSIEM <version> from <path>" and, on
 * detecting that the source is older than what is already installed, SELF-
 * CORRECTS: it fetches the latest from GitHub and uses that instead. Requiring
 * the operator to know about a flag is the wrong default here — the person most
 * likely to hit this is the one who does not yet realise their download is
 * stale. It only falls back to prompting when the network cannot help (private
 * repo, no route), and `--offline` never reaches for the network at all, which
 * is the entire point of that flag. `--pull` remains for forcing the fetch up
 * front.
 *
 * The two shell helpers are re-implemented faithfully below and driven through
 * the ordering cases that matter, plus source invariants pinning the script.
 *
 * Pure/static: no DB, no network, no root. Runs in the unit job.
 * Usage: npx tsx tests/installer-source-version.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const sh = readFileSync(join(ROOT, "install.sh"), "utf8");

/** version_cmp, as re-implemented from install.sh. */
function versionCmp(a: string, b: string): "newer" | "older" | "same" | "unknown" {
  if (a === "unknown" || b === "unknown") return "unknown";
  if (a === b) return "same";
  const A = a.split("."), B = b.split(".");
  for (let i = 0; i < 3; i++) {
    const x = A[i] ?? "0", y = B[i] ?? "0";
    if (!/^[0-9]+$/.test(x) || !/^[0-9]+$/.test(y)) return "unknown";
    if (+x > +y) return "newer";
    if (+x < +y) return "older";
  }
  return "same";
}

console.log("\n=== version ordering is numeric, not lexical ===");
{
  ok(versionCmp("2.638.0", "2.680.0") === "older",
    "the case that caused this: a 2.638.0 download over a 2.680.0 install reads as a downgrade");
  ok(versionCmp("2.680.0", "2.638.0") === "newer", "…and the upgrade direction is newer");
  ok(versionCmp("2.680.0", "2.680.0") === "same", "identical versions compare same");
  // Lexically "2.7.0" > "2.10.0"; numerically it is not. A string compare here
  // would call a real upgrade a downgrade and block it behind a scary prompt.
  ok(versionCmp("2.7.0", "2.10.0") === "older", "2.7.0 is older than 2.10.0 (numeric, not string, comparison)");
  ok(versionCmp("2.680.1", "2.680.0") === "newer", "a patch bump is detected");
  ok(versionCmp("3.0.0", "2.999.9") === "newer", "a major bump is detected");
}

console.log("\n=== anything it cannot order, it refuses to guess about ===");
{
  ok(versionCmp("unknown", "2.680.0") === "unknown", "a source with no VERSION file is unknown, not 'older'");
  ok(versionCmp("2.680.0", "unknown") === "unknown", "…and neither is a first install onto an empty dir");
  ok(versionCmp("2.680.0-rc1", "2.680.0") === "unknown",
    "a non-numeric component (tag/suffix) is unknown rather than mis-ordered");
  // Critical: "unknown" must never be treated as a downgrade, or a FIRST install
  // — where INSTALL_DIR has no VERSION at all — would prompt the operator to
  // confirm a downgrade that is not happening.
  ok(versionCmp("2.680.0", "unknown") !== "older",
    "a first install (nothing installed yet) never triggers the downgrade prompt");
}

console.log("\n=== install.sh implements it, and acts on it ===");
{
  ok(/^tree_version\(\) \{/m.test(sh) && /^version_cmp\(\) \{/m.test(sh),
    "install.sh defines tree_version and version_cmp");
  ok(/_src_ver="\$\(tree_version "\$src_root"\)"/.test(sh) &&
     /_inst_ver="\$\(tree_version "\$INSTALL_DIR"\)"/.test(sh),
    "…and reads the version of BOTH the source and what is already installed");

  // The headline: the version must appear in the line the operator reads. The
  // old message printed the path only.
  ok(/print_status "Installing ExSIEM \$\{_src_ver\} from local source \(no network\): \$src_root"/.test(sh),
    "the install line names the VERSION, not just the path");
  ok(!/print_status "Installing from local source \(no network\): \$src_root"/.test(sh),
    "…and the old path-only message is gone");

  ok(/if \[\[ "\$_cmp" == "older" \]\]/.test(sh), "an older source is detected");
  ok(/DOWNGRADE: installing \$\{_src_ver\} over \$\{_inst_ver\}/.test(sh),
    "…and reported as a downgrade, naming both versions");
  ok(/re-run with --pull once the repo is reachable/.test(sh),
    "…with the escape hatch named in the warning itself");
  ok(/read -rp "  Continue and DOWNGRADE to/.test(sh) && /exit 1/.test(sh.slice(sh.indexOf("Continue and DOWNGRADE"))),
    "…and it stops for confirmation, defaulting to abort");
  ok(/\[\[ "\$ASSUME_YES" != "true" \]\]/.test(sh),
    "--yes still proceeds unprompted, so CI/IaC runs do not hang on the question");
  ok(/This source tree has no VERSION file/.test(sh),
    "an unversioned source tree says so rather than passing silently");
}

console.log("\n=== --pull escapes a stale local tree ===");
{
  ok(/FORCE_PULL=false/.test(sh), "install.sh defines FORCE_PULL, defaulting to the existing behaviour");
  ok(/--pull\)\s+FORCE_PULL=true/.test(sh), "…set by --pull");
  ok(/if \[\[ "\$FORCE_PULL" == "true" && -n "\$src_root" \]\]; then[\s\S]{0,220}src_root=""/.test(sh),
    "--pull clears the resolved local source so the GitHub path is taken");
  ok(/--pull\s+Ignore any local source tree/.test(sh), "…and is documented in --help");

  // Ordering: the flag must clear src_root BEFORE the branch that consumes it,
  // or it would announce a local install and then not do one.
  ok(sh.indexOf('if [[ "$FORCE_PULL" == "true" && -n "$src_root" ]]') <
     sh.indexOf('print_status "Installing ExSIEM ${_src_ver} from local source'),
    "the --pull check runs before the local-source branch");
}

console.log("\n=== a stale local tree self-corrects, without needing --pull ===");
{
  // Requiring the operator to know about --pull is a bad default: the person
  // most likely to hit this is the one who does not yet realise their download
  // is stale. So a detected downgrade reaches for the network FIRST.
  ok(/Fetching the latest release instead/.test(sh),
    "a detected downgrade tries GitHub automatically before asking anything");
  ok(/if \[\[ "\$NETWORK_OFFLINE" != "true" \]\] && command -v git/.test(sh),
    "…except under --offline, where reaching the network would defeat the flag");
  ok(/if \[\[ "\$\(version_cmp "\$_new_ver" "\$_src_ver"\)" == "newer" \]\]/.test(sh),
    "…and it only switches if what it fetched is genuinely newer than the local tree");
  ok(/src_root="\$_tmp_pull"; _src_ver="\$_new_ver"; _cmp="newer"/.test(sh),
    "…rewriting the source to the fetched tree, so the rest of the install uses it");

  // Fall back to asking only when the network could not help — and still abort
  // by default. A failed clone must not silently install the stale tree.
  ok(/Could not reach \$\{GITHUB_REPO\}/.test(sh), "an unreachable repo is reported, not swallowed");
  ok(/if \[\[ "\$_cmp" == "older" \]\]; then\n\s*echo ""\n\s*print_warning "DOWNGRADE: installing/.test(sh),
    "…and the downgrade prompt still runs when the fetch did not resolve it");

  // The temp clone must not be left behind on disk.
  ok(/PULLED_TMP="\$_tmp_pull"/.test(sh) && /\[\[ -n "\$\{PULLED_TMP:-\}" \]\] && \{ rm -rf "\$PULLED_TMP"/.test(sh),
    "the temporary clone is removed after the sync");
  ok(/rm -rf "\$_tmp_pull"/.test(sh),
    "…and on every path where the fetch is not used");
}

console.log("\n=== the local-source-wins rule is intact ===");
{
  // The fix must not break air-gapped installs: without --pull, a local tree
  // still wins and the network is still never contacted.
  ok(/# Order matters: a local source the operator already has ALWAYS wins/.test(sh),
    "a local source still wins by default (air-gapped and private-repo installs keep working)");
  ok(/resolve_source_root \|\| true/.test(sh), "…resolved the same way as before");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
process.exit(0);
