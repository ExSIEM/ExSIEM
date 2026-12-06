/**
 * An upgrade must never keep serving the previous release's compiled bundle.
 *
 * install.sh decided whether to rebuild by comparing file mtimes:
 *
 *     if [[ -f dist/index.js ]] && [[ -z "$(find server client shared … -newer dist/index.js)" ]]; then
 *         _needs_build=false
 *     fi
 *
 * `sync_source_tree` uses `rsync -a`, which PRESERVES timestamps. So a source
 * tree unpacked from an archive, restored from a backup, or copied off another
 * machine can carry mtimes OLDER than the dist already on the box — and the test
 * then reports "current", skips the build, and leaves `dist/public` serving the
 * client bundle of whatever release was installed before.
 *
 * That is the mechanism by which a pre-2.639 bundle survives an upgrade. Those
 * builds render a licence-activation screen that the current API can never
 * satisfy: `POST /api/license/activate` accepts only an Ed25519-signed
 * support grant, so every key the operator types is refused — a fresh install
 * that appears to demand a licence nobody can supply.
 *
 * The gate is now the source VERSION (plus the commit, for a git checkout),
 * recorded in dist/.build-stamp after a successful build. A version mismatch
 * cannot be masked by a timestamp.
 *
 * The shell decision logic is re-implemented faithfully below and driven through
 * the scenarios that matter, plus source invariants pinning the real script to
 * the same shape.
 *
 * Pure/static: no DB, no network, no root. Runs in the unit job.
 * Usage: npx tsx tests/installer-build-stamp.test.ts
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

/** The installer's rebuild decision, as re-implemented from install.sh. */
interface BoxState {
  distIndexExists: boolean;
  distStamp: string | null;     // contents of dist/.build-stamp, null if absent
  srcStamp: string;             // "<version> <rev>" of the source now in place
  srcNewerThanDist: boolean;    // the old mtime test
}
function decide(s: BoxState): { build: boolean; reason: string } {
  if (!s.distIndexExists) return { build: true, reason: "no dist/index.js" };
  if (!s.distStamp) return { build: true, reason: "dist has no build stamp" };
  if (s.distStamp !== s.srcStamp) return { build: true, reason: "version mismatch" };
  if (s.srcNewerThanDist) return { build: true, reason: "source edited since the build" };
  return { build: false, reason: "current" };
}

console.log("\n=== the case the old gate got wrong ===");
{
  // An upgrade whose source files carry OLDER mtimes than the dist already on
  // the box. The mtime test alone says "current" and skips the build.
  const upgradeWithOldMtimes: BoxState = {
    distIndexExists: true,
    distStamp: "2.638.0 aaaaaaa",
    srcStamp: "2.679.0 bbbbbbb",
    srcNewerThanDist: false,          // rsync -a preserved the archive's timestamps
  };
  ok(decide(upgradeWithOldMtimes).build === true,
    "a version change forces a rebuild even when every source file looks older than dist");

  // Prove the old rule really did skip it, so this test cannot pass vacuously.
  const oldRule = (s: BoxState) => !(s.distIndexExists && !s.srcNewerThanDist);
  ok(oldRule(upgradeWithOldMtimes) === false,
    "…and that the mtime-only rule skipped it — the stale client bundle stayed served");
}

console.log("\n=== the stamp is the primary gate ===");
{
  ok(decide({ distIndexExists: true, distStamp: "2.679.0 abc1234", srcStamp: "2.679.0 abc1234", srcNewerThanDist: false }).build === false,
    "same version and commit, untouched tree: no rebuild (a re-run stays fast)");
  ok(decide({ distIndexExists: true, distStamp: "2.679.0 abc1234", srcStamp: "2.679.0 def5678", srcNewerThanDist: false }).build === true,
    "same version, different commit: rebuild (a hotfix on one release line still ships)");
  ok(decide({ distIndexExists: true, distStamp: null, srcStamp: "2.679.0 abc1234", srcNewerThanDist: false }).build === true,
    "an unstamped dist is of unknown provenance, so it is rebuilt rather than trusted");
  ok(decide({ distIndexExists: false, distStamp: "2.679.0 abc1234", srcStamp: "2.679.0 abc1234", srcNewerThanDist: false }).build === true,
    "a missing dist/index.js always rebuilds, stamp or not");
}

console.log("\n=== mtime survives as a SECOND trigger, never the only one ===");
{
  ok(decide({ distIndexExists: true, distStamp: "2.679.0 abc1234", srcStamp: "2.679.0 abc1234", srcNewerThanDist: true }).build === true,
    "a working tree edited in place at the same version still rebuilds (dev boxes, local patches)");
}

console.log("\n=== a downgrade is a change too ===");
{
  ok(decide({ distIndexExists: true, distStamp: "2.679.0 abc1234", srcStamp: "2.640.0 zzz9999", srcNewerThanDist: false }).build === true,
    "rolling BACK rebuilds as well — the gate is inequality, not 'is the source newer'");
}

console.log("\n=== install.sh matches this shape ===");
{
  ok(/build_source_stamp\(\)/.test(sh), "install.sh defines build_source_stamp");
  ok(/_src_stamp="\$\(build_source_stamp\)"/.test(sh), "…and computes the source stamp before deciding");
  ok(/tr -d '\[:space:\]' < "\$INSTALL_DIR\/VERSION"/.test(sh),
    "the stamp reads VERSION, the file updateService already treats as the release identity");
  ok(/rev-parse --short HEAD/.test(sh), "…and the commit, when the tree is a git checkout");
  ok(/\[\[ "\$_dist_stamp" != "\$_src_stamp" \]\]/.test(sh),
    "a stamp mismatch triggers the rebuild");
  ok(/elif \[\[ -z "\$_dist_stamp" \]\]/.test(sh),
    "…and so does an absent stamp (a dist left by an older installer)");

  // Ordering: the stamp must be written only after the build command succeeds,
  // or an interrupted build leaves a stamp that suppresses the next rebuild.
  const buildBlock = sh.slice(sh.indexOf('if [[ "$_needs_build" == true ]]'),
                              sh.indexOf('if [[ "$_needs_build" == true ]]') + 900);
  ok(buildBlock.indexOf("npm run build") < buildBlock.indexOf('> "$_stamp_file"'),
    "the stamp is written AFTER npm run build, so an interrupted build cannot suppress the next one");
  ok(/exit 1/.test(buildBlock.slice(0, buildBlock.indexOf('> "$_stamp_file"'))),
    "…and a failed build exits before the stamp is written at all");

  // The mtime test must still be present, but only as a later branch.
  ok(sh.indexOf('[[ "$_dist_stamp" != "$_src_stamp" ]]') < sh.indexOf("-newer \"$INSTALL_DIR/dist/index.js\""),
    "the version comparison is evaluated before the mtime fallback");
}

console.log("\n=== the installer asks for no licence key ===");
{
  // ExSIEM is AGPLv3 with no feature gating: no install-time key exists to ask
  // for, and an installer that appeared to want one would be asking for
  // something no operator can supply.
  const prompts = [...sh.matchAll(/(?:read -rp|_ask(?:_secret)?)\s+"([^"]*)"/g)].map((m) => m[1]);
  ok(prompts.length > 0, `the installer has interactive prompts to check (${prompts.length})`);
  const licencePrompt = prompts.find((p) => /licen[cs]e|activat|product key/i.test(p));
  ok(!licencePrompt, `no prompt asks for a licence or activation key${licencePrompt ? ` (found: ${licencePrompt})` : ""}`);
  ok(/no license key required/.test(sh),
    "…and the completion banner says so outright");
  // The pure-DB node runs no application, so it has no use for the variable.
  const dbEnv = sh.slice(sh.indexOf("# No Node.js app — this is a pure DB node"),
                         sh.indexOf("# No Node.js app — this is a pure DB node") + 400);
  ok(!/EXSIEM_LICENSE_KEY/.test(dbEnv),
    "the database-node .env carries no EXSIEM_LICENSE_KEY (nothing there reads it)");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
process.exit(0);
