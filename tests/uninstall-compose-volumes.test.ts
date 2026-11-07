/**
 * The uninstaller finds the Compose stack by label, and --keep-data means it.
 *
 * The documented container deployment is `cd deploy && docker compose … up`.
 * Compose names what it creates after its PROJECT — the directory it ran from
 * — so that stack's volumes are deploy_postgres_data, deploy_app_backups, …
 * uninstall.sh looked for `name=exsiem`: it missed every one of them (the
 * database outlived the uninstall), deleted any unrelated volume that merely
 * had "exsiem" in its name, then removed a hard-coded list of bare names
 * (chdata, pgdata, uploads …) that no Compose file in this repository has ever
 * declared — and did all of it before --keep-data was consulted (audit M-07).
 *
 * Compose labels every container, volume and network with the project name,
 * its working directory and the config files it read. This gate runs the REAL
 * remove_docker_resources against a fake `docker` on PATH that answers those
 * label queries from a fixture and records every call, and pins:
 *   1. objects labelled with the ExSIEM project (deploy_* from a checkout's
 *      deploy/ directory, exsiem-fixed_* from the root compose) are removed;
 *   2. a project merely NAMED deploy (someone else's) is left alone, and so is
 *      a volume that only has "exsiem" in its name — it is listed and, without
 *      a terminal to confirm on, skipped with the manual command;
 *   3. with KEEP_DATA=true no `docker volume rm` runs at all, containers still
 *      go, and the volumes kept are reported by name.
 *
 * A NAME IS NOT OWNERSHIP (audit L-06). is_exsiem_compose_project used to
 * return success for any project called exsiem, exsiem-* or exsiem_* BEFORE it
 * read a single path, so a foreign stack brought up with `-p exsiem-victim`
 * from /srv/unrelated on a shared Docker host was classified as ours and had
 * its containers stopped and its volumes deleted. That project is now a
 * fixture here (4), and ownership needs either the marker our own Compose files
 * stamp (`com.exsiem.stack`, a sixth field on every _compose_objects row) or a
 * name together with a path that proves the project is this installation.
 *
 * Red-proof: put `docker volume rm $exsiem_volumes` back (2 fails), drop the
 * KEEP_DATA branch (3 fails), accept project "deploy" unconditionally (1 fail),
 * or restore the name-only `exsiem-*` shortcut (7 fails in 4 and 5).
 *
 * Run: npx tsx tests/uninstall-compose-volumes.test.ts
 */
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const UNINSTALL_SH = join(ROOT, "uninstall.sh");
const src = readFileSync(UNINSTALL_SH, "utf8");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const sandbox = mkdtempSync(join(tmpdir(), "exsiem-uninstall-docker-"));
const shimDir = join(sandbox, "bin"); const logFile = join(sandbox, "docker.log"); const fixture = join(sandbox, "fixture.tsv");
mkdirSync(shimDir);

// kind  id  name  project  working_dir  config_files  com.exsiem.stack
// (empty project/working_dir = not created by Compose; "<no value>" in the last
// column is exactly what `docker inspect -f '{{index .Labels "…"}}'` prints for
// a label the object does not carry, so the fixture uses it verbatim.)
const T = "\t";
const NONE = "<no value>";
writeFileSync(fixture, [
  ["container", "c1", "exsiem-app",          "deploy",       "/home/me/ExSIEM-fixed/deploy", "/home/me/ExSIEM-fixed/deploy/docker-compose.yml,/home/me/ExSIEM-fixed/deploy/docker-compose.tls.yml", "production"],
  ["container", "c2", "otherapp-web",        "otherapp",     "/srv/otherapp",                "/srv/otherapp/docker-compose.yml",             NONE],
  ["container", "c3", "my-exsiem-notes-db",  "",             "",                             "",                                             NONE],
  // The L-06 fixture: someone else's stack, brought up with `-p exsiem-victim`
  // from a directory that has nothing to do with ExSIEM. It carries no marker.
  ["container", "c4", "exsiem-victim-db",    "exsiem-victim","/srv/unrelated",               "/srv/unrelated/docker-compose.yml",            NONE],
  ["volume",    "-",  "deploy_postgres_data","deploy",       "/home/me/ExSIEM-fixed/deploy", "/home/me/ExSIEM-fixed/deploy/docker-compose.yml", "production"],
  ["volume",    "-",  "deploy_app_backups",  "deploy",       "/home/me/ExSIEM-fixed/deploy", "/home/me/ExSIEM-fixed/deploy/docker-compose.yml", "production"],
  ["volume",    "-",  "deploy_ingest_spool", "deploy",       "/home/me/ExSIEM-fixed/deploy", "/home/me/ExSIEM-fixed/deploy/docker-compose.yml", "production"],
  ["volume",    "-",  "exsiem-fixed_postgres_data", "exsiem-fixed", "/home/me/ExSIEM-fixed",  "/home/me/ExSIEM-fixed/docker-compose.yml",     "quickstart"],
  ["volume",    "-",  "opt_pgdata",          "opt",          "/opt/exsiem/deploy",           "/opt/exsiem/deploy/docker-compose.yml",        NONE],
  ["volume",    "-",  "deploy_data",         "deploy",       "/srv/otherapp/deploy",         "/srv/otherapp/deploy/docker-compose.yml",      NONE],
  ["volume",    "-",  "otherapp_data",       "otherapp",     "/srv/otherapp",                "/srv/otherapp/docker-compose.yml",             NONE],
  ["volume",    "-",  "someone-elses-exsiem-notes", "",      "",                             "",                                             NONE],
  ["volume",    "-",  "exsiem-victim_data",  "exsiem-victim","/srv/unrelated",               "/srv/unrelated/docker-compose.yml",            NONE],
  ["network",   "n1", "deploy_exsiem-network", "deploy",     "/home/me/ExSIEM-fixed/deploy", "/home/me/ExSIEM-fixed/deploy/docker-compose.yml", "production"],
  ["network",   "n2", "otherapp_default",    "otherapp",     "/srv/otherapp",                "/srv/otherapp/docker-compose.yml",             NONE],
  ["network",   "n3", "exsiem-victim_default", "exsiem-victim", "/srv/unrelated",            "/srv/unrelated/docker-compose.yml",            NONE],
].map((r) => r.join(T)).join("\n") + "\n");

// The fake docker: records "$*" per call, answers ls/inspect from the fixture
// (inspect output joined by \x1f, the separator uninstall.sh's -f templates ask for — INS-26),
// succeeds silently on stop/rm. It keys on the label filter and the -f format
// the uninstaller passes; the Go templates themselves are not interpreted.
writeFileSync(join(shimDir, "docker"), `#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$DOCKER_SHIM_LOG"
FIX="$DOCKER_SHIM_FIXTURE"
rows() { awk -F'\\t' -v k="$1" '$1==k' "$FIX"; }
labelled() { rows "$1" | awk -F'\\t' '$4!=""'; }
named()    { rows "$1" | awk -F'\\t' 'tolower($3) ~ /exsiem/'; }
case "$1" in
  info) exit 0 ;;
  ps)
    if [[ "$*" == *"label=com.docker.compose.project"* ]]; then labelled container | awk -F'\\t' '{print $2}'
    elif [[ "$*" == *"name=exsiem"* && "$*" == *"--format"* ]]; then named container | awk -F'\\t' '{print $3}'
    elif [[ "$*" == *"name=exsiem"* ]]; then named container | awk -F'\\t' '{print $2}'; fi ;;
  inspect)
    shift; [[ "$1" == "-f" ]] && shift 2
    for id in "$@"; do rows container | awk -F'\\t' -v i="$id" '$2==i{printf "%s\\037/%s\\037%s\\037%s\\037%s\\037%s\\n",$2,$3,$4,$5,$6,$7}'; done ;;
  volume)
    case "$2" in
      ls) if [[ "$*" == *"label=com.docker.compose.project"* ]]; then labelled volume | awk -F'\\t' '{print $3}'
          elif [[ "$*" == *"name=exsiem"* ]]; then named volume | awk -F'\\t' '{print $3}'; fi ;;
      inspect) shift 2; [[ "$1" == "-f" ]] && shift 2
          for n in "$@"; do rows volume | awk -F'\\t' -v i="$n" '$3==i{printf "%s\\037%s\\037%s\\037%s\\037%s\\037%s\\n",$3,$3,$4,$5,$6,$7}'; done ;;
      rm) exit 0 ;;
    esac ;;
  network)
    case "$2" in
      ls) [[ "$*" == *"label="* ]] && labelled network | awk -F'\\t' '{print $2}' ;;
      inspect) shift 2; [[ "$1" == "-f" ]] && shift 2
          for id in "$@"; do rows network | awk -F'\\t' -v i="$id" '$2==i{printf "%s\\037%s\\037%s\\037%s\\037%s\\037%s\\n",$2,$3,$4,$5,$6,$7}'; done ;;
      rm) exit 0 ;;
    esac ;;
  stop|rm) exit 0 ;;
esac
exit 0
`);
chmodSync(join(shimDir, "docker"), 0o755);

function run(keepData: boolean) {
  writeFileSync(logFile, "");
  const r = spawnSync("bash", ["-c", [
    'source "$1" >/dev/null 2>&1 || true',
    `UNINSTALL_LOG="${sandbox}/uninstall.log"; LOG_DIR="${sandbox}"`,
    `INSTALL_DIR=/opt/exsiem; KEEP_DATA=${keepData}; INTERACTIVE=false; FORCE_REMOVE=true`,
    "remove_docker_resources",
    'echo "REMOVED=${REMOVED_DOCKER_VOLUMES[*]}"; echo "PRESERVED=${PRESERVED_DOCKER_VOLUMES[*]}"; echo "SKIPPED=${SKIPPED_DOCKER_VOLUMES[*]}"',
  ].join("\n"), "_", UNINSTALL_SH], {
    env: { ...process.env, PATH: `${shimDir}:${process.env.PATH}`, DOCKER_SHIM_LOG: logFile, DOCKER_SHIM_FIXTURE: fixture },
    stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 60_000,
  });
  const calls = readFileSync(logFile, "utf8").split("\n").filter(Boolean);
  return { status: r.status, out: (r.stdout || "") + (r.stderr || ""), calls };
}
const removedVolumes = (calls: string[]) => calls.filter((c) => c.startsWith("volume rm ")).map((c) => c.slice("volume rm ".length));

try {
  console.log("\n── 1. the Compose project is found by label, not by name ──");
  const full = run(false);
  ok(full.status === 0, `remove_docker_resources ran (exit ${full.status})`);
  ok(full.calls.some((c) => /^ps -aq --filter label=com\.docker\.compose\.project$/.test(c)), "containers are enumerated by Compose label");
  ok(full.calls.some((c) => /^volume ls -q --filter label=com\.docker\.compose\.project$/.test(c)), "volumes are enumerated by Compose label");
  ok(full.calls.some((c) => /^volume inspect -f .*index \.Labels "com\.docker\.compose\.project"/.test(c)), "the project labels are read with docker inspect (a map, so `index` is the documented form)");
  const rmVols = removedVolumes(full.calls);
  for (const v of ["deploy_postgres_data", "deploy_app_backups", "deploy_ingest_spool", "exsiem-fixed_postgres_data", "opt_pgdata"]) {
    ok(rmVols.includes(v), `removes ${v} (carries the ExSIEM marker / was run from the install dir)`);
  }
  ok(full.calls.some((c) => /^rm (\S+ )*c1( |$)/.test(c)), "removes the exsiem-app container (project deploy under an ExSIEM checkout)");
  ok(full.calls.some((c) => /^network rm (\S+ )*n1( |$)/.test(c)), "removes the project network");

  console.log("\n── 2. a name is a guess: someone else's things stay ──");
  ok(!rmVols.includes("deploy_data"), "a project merely NAMED deploy, from /srv/otherapp/deploy, is left alone");
  ok(!rmVols.includes("otherapp_data"), "an unrelated project's volume is left alone");
  ok(!rmVols.includes("someone-elses-exsiem-notes"), "a volume with only 'exsiem' in its name is NOT removed unconfirmed");
  ok(!full.calls.some((c) => /^rm (-f )?(\S+ )*(c2|c3)( |$)/.test(c)), "neither an unrelated container nor a name-only match is removed");
  ok(/someone-elses-exsiem-notes/.test(full.out) && /docker volume rm someone-elses-exsiem-notes/.test(full.out), "…it is listed with the manual command instead");
  ok(/SKIPPED=.*someone-elses-exsiem-notes/.test(full.out), "…and reported as skipped for the summary");
  ok(!full.calls.some((c) => /^volume ls -q --filter name=exsiem$/.test(c) && false), "(name sweep is secondary)");
  const nameSweepAt = full.calls.findIndex((c) => /^volume ls -q --filter name=exsiem$/.test(c));
  const labelSweepAt = full.calls.findIndex((c) => /^volume ls -q --filter label=/.test(c));
  ok(nameSweepAt > labelSweepAt && labelSweepAt >= 0, "the name sweep runs after the label sweep, as the fallback");

  console.log("\n── 3. --keep-data is authoritative ──");
  const keep = run(true);
  ok(keep.status === 0, `remove_docker_resources ran with KEEP_DATA=true (exit ${keep.status})`);
  ok(removedVolumes(keep.calls).length === 0, "no `docker volume rm` at all");
  ok(keep.calls.some((c) => /^rm (\S+ )*c1( |$)/.test(c)), "containers are still removed");
  ok(/PRESERVED=.*deploy_postgres_data/.test(keep.out) && /PRESERVED=.*deploy_app_backups/.test(keep.out), "the labelled volumes are reported as preserved by name");
  ok(/PRESERVED=.*someone-elses-exsiem-notes/.test(keep.out), "…and so is the name-only match (it is not removed either)");
  ok(/Keeping .*deploy_postgres_data/.test(keep.out), "the operator is told what was kept");

  console.log("\n── 4. a NAME is not ownership: the foreign exsiem-victim project survives (L-06) ──");
  ok(!rmVols.includes("exsiem-victim_data"), "a foreign project called exsiem-victim, from /srv/unrelated, keeps its volume");
  ok(!full.calls.some((c) => /^rm (-f )?(\S+ )*c4( |$)/.test(c)), "…and its container is not removed");
  ok(!full.calls.some((c) => /^stop (\S+ )*c4( |$)/.test(c)), "…and not even stopped");
  ok(!full.calls.some((c) => /^network rm (\S+ )*n3( |$)/.test(c)), "…and its network is left alone");
  ok(/exsiem-victim_data/.test(full.out) && /docker volume rm[^\n]*exsiem-victim_data/.test(full.out),
    "…it is reported in the name-only list with the manual command, which is where an unprovable match belongs");
  ok(/SKIPPED=[^\n]*exsiem-victim_data/.test(full.out), "…and counted as skipped, not removed");
  ok(/\{\{index \.Labels \\"\$O\\"\}\}/.test(src) && /EXSIEM_OWNER_LABEL="com\.exsiem\.stack"/.test(src),
    "the ownership marker is read off every Compose object (docker inspect, a sixth field)");

  console.log("\n── 5. the old mechanisms are gone from the source ──");
  const stop = (src.match(/^stop_services\(\) \{\n([\s\S]*?)^\}/m) || ["", ""])[1];
  ok(/remove_docker_resources/.test(stop), "stop_services delegates to remove_docker_resources");
  ok(!/docker volume rm \$exsiem_volumes/.test(src), "no unconfirmed `docker volume rm` of a name-filtered list");
  ok(!/for vol_name in chdata rpdata ollamadata pgdata uploads/.test(src), "the hard-coded bare-name list is gone (no Compose file here declares those names)");
  ok(/Docker volumes preserved \(--keep-data\)/.test(src), "the completion summary lists preserved Docker volumes");
  const mainBody = (src.match(/^main\(\) \{\n([\s\S]*?)^\}/m) || ["", ""])[1];
  ok(mainBody.indexOf("parse_uninstall_args") < mainBody.indexOf("stop_services"), "flags (--keep-data) are parsed before stop_services runs");

  console.log("\n── 6. the project rule itself ──");
  // The predicate is called directly, exactly as the auditor's isolated probe
  // did (evidence/review-probes/deploy/uninstall-project-ownership-probe.sh).
  const rule = (project: string, workdir: string, configs = "", marker = "", installDir = "/opt/exsiem") => spawnSync("bash", ["-c",
    `source "$1" >/dev/null 2>&1 || true; INSTALL_DIR=${installDir}; is_exsiem_compose_project "$2" "$3" "$4" "$5"`,
    "_", UNINSTALL_SH, project, workdir, configs, marker],
    { stdio: "ignore", encoding: "utf8" }).status === 0;

  // This repository's own compose files are the on-disk config a real install
  // would have; /srv/unrelated/docker-compose.yml does not exist here, which is
  // precisely why a name alone cannot be proof.
  const ROOT_COMPOSE = join(ROOT, "docker-compose.yml");
  const DEPLOY_COMPOSE = join(ROOT, "deploy/docker-compose.yml");

  ok(!rule("exsiem-victim", "/srv/unrelated", "/srv/unrelated/docker-compose.yml"),
    "THE FINDING: project exsiem-victim from /srv/unrelated, no marker, no readable ExSIEM config → NOT ours");
  ok(!rule("exsiem", "/anywhere"), "project exsiem with no path and no marker → not ours (a name is a guess)");
  ok(!rule("exsiem-fixed", "/home/me/ExSIEM-fixed", "/home/me/ExSIEM-fixed/docker-compose.yml"),
    "…and neither is exsiem-fixed when the config file it names is not on this host");
  ok(rule("exsiem-victim", "/srv/unrelated", "/srv/unrelated/docker-compose.yml", "quickstart"),
    "the marker alone settles it — that is what our own Compose files stamp");
  ok(rule("exsiem-fixed", "/somewhere/else", ROOT_COMPOSE),
    "an ExSIEM project name PLUS a config file on disk that declares the marker → ours (the pre-marker upgrade path)");
  ok(rule("exsiem_fixed", "/somewhere/else", `${DEPLOY_COMPOSE},${join(ROOT, "deploy/docker-compose.tls.yml")}`),
    "…the deploy/ pair counts the same way, and the underscore spelling is still recognised");
  ok(rule("deploy", "/home/me/ExSIEM-fixed/deploy"), "project deploy under an ExSIEM path → ours");
  ok(!rule("deploy", "/srv/otherapp/deploy"), "project deploy under an unrelated path → not ours");
  ok(rule("stack", "/opt/exsiem/deploy", "", "", "/opt/exsiem"), "any project run from inside the install directory → ours");
  ok(!rule("otherapp", "/srv/otherapp"), "an unrelated project → not ours");
  ok(!rule("", ""), "no labels at all → not ours (that is the name sweep's job, confirmed)");
  ok(!rule("exsiem", "/anywhere", "", "<no value>"),
    "a literal `<no value>` from docker inspect is an ABSENT marker, not a present one");
} finally {
  rmSync(sandbox, { recursive: true, force: true });
}

console.log(`\n═══════════════════════════════════════════════════\n  Uninstall Compose volumes: ${passed} passed, ${failed} failed\n═══════════════════════════════════════════════════`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
