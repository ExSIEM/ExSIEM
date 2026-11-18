/** ExSIEM — release regression test. */
/**
 * uninstall.sh removes what install.sh creates, keeps what --keep-data and
 * --keep-backups promise, and cannot be steered by the account it removes
 * (EXSIEM-109-002, substance).
 *
 * The 2.1399.0 assessment reported uninstall.sh as ABSENT. That did not
 * reproduce: the archive it was given was truncated, and uninstall.sh is in the
 * repository. Its substance — does the current uninstaller tear down what the
 * current installer builds? — was reviewed against main 087584c3 item by item,
 * and these did not hold:
 *
 *   1. THE FINAL BACKUP WAS WRITTEN WHERE THE SERVICE ACCOUNT COULD STEER IT.
 *      create_final_backup ran `mkdir -p "$BACKUP_DIR/final-backup-<second>"`,
 *      `chmod 700` on it, then wrote the DB dump, the app tarball and .env into
 *      it — as root, BEFORE the services are stopped — and BACKUP_DIR
 *      (${INSTALL_DIR}-backups) is the directory install.sh chowns to the service
 *      user. A symlink planted at final-backup-<second> made root chmod 700 its
 *      target and write the dump and .env there. Reproduced below with a planted
 *      symlink for every second of the next two minutes.
 *   2. --keep-data DID NOT KEEP THE KEYS TO THE DATA. The .env (FIELD_ENCRYPTION_KEY,
 *      the cold-tier key) is deleted with the application and /etc/exsiem is
 *      deleted in every mode; the final backup was the only copy, and
 *      `--keep-data --remove-backups` deleted it too.
 *   3. A DATABASE NODE STAYED OPEN. setup_database_node's per-client ufw rules on
 *      the DB port were never recorded, so never removed; its pg_hba lines and its
 *      managed postgresql.conf block (listen_addresses = '*') stayed; scripts/
 *      pg-tune.sh's systemd drop-in stayed on every install.
 *   4. /var/log/nginx/exsiem.access.log (and nginx's rotated copies) stayed.
 *
 * WHAT THIS PINS — sections 1-5 EXECUTE the shipped code (uninstall.sh sourced,
 * main guarded; install.sh's database-node block lifted verbatim) against temp
 * paths and stub ufw/pg_dump/sudo, never the host's real /etc. Section 6 holds
 * the inventory: every system path install.sh (and the pg-tune.sh it runs)
 * writes is either removed by uninstall.sh or listed here as kept, with why — a
 * path install.sh starts writing turns this red until it is classified.
 *
 * Run: npx tsx tests/uninstall-removes-what-install-creates.test.ts   (no root, no database)
 */
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const UNINSTALL = join(ROOT, "uninstall.sh");
const install = readFileSync(join(ROOT, "install.sh"), "utf8");
const uninstall = readFileSync(UNINSTALL, "utf8");
/** Shell source without its comment lines, so a sentence cannot satisfy a check. */
const code = (s: string) => s.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
const installCode = code(install) + "\n" + code(readFileSync(join(ROOT, "scripts", "pg-tune.sh"), "utf8"));
const uninstallCode = code(uninstall);

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

const work = mkdtempSync(join(tmpdir(), "exsiem-uninstall-gate-"));
chmodSync(work, 0o700);
const bin = join(work, "bin");
mkdirSync(bin);
const stub = (name: string, body: string) => { writeFileSync(join(bin, name), `#!/usr/bin/env bash\n${body}\n`); chmodSync(join(bin, name), 0o755); };
// pg_dump writes a recognisable dump; `sudo -u <user> cmd…` runs cmd; ufw keeps
// rules in a file and logs every call; systemctl/pgrep/psql do nothing.
stub("pg_dump", 'echo "-- stub dump of $*"');
// The uninstaller asks the server whether its database exists before it dumps
// (nothing to dump is not a failed dump). Answer for it, so this never reads
// whatever PostgreSQL the machine running the test happens to have.
// (PSQL_DBS: the databases `psql -lqt` lists; the final-backup section sets it.)
stub("sudo", 'while [[ "$1" == -* ]]; do [[ "$1" == -u ]] && shift; shift; done; [[ "$1" == *=* ]] && shift; exec "$@"');
stub("psql", 'case "$*" in *"SHOW port"*) echo 5432 ;; *"SHOW hba_file"*) echo "$PG_HBA" ;; *-lqt*) for d in ${PSQL_DBS:-}; do echo " $d | postgres | UTF8"; done ;; *) : ;; esac');
stub("systemctl", "exit 1");
stub("ufw", [
  'echo "$*" >> "$UFW_CALLS"; touch "$UFW_STATE"',
  'case "$1" in',
  '  status) echo "Status: active"; sed "s/$/ ALLOW Anywhere/" "$UFW_STATE" ;;',
  '  allow)  shift; grep -qxF "$*" "$UFW_STATE" || echo "$*" >> "$UFW_STATE" ;;',
  '  delete) shift; [[ "$1" == allow ]] && shift; grep -vxF "$*" "$UFW_STATE" > "$UFW_STATE.n"; mv "$UFW_STATE.n" "$UFW_STATE" ;;',
  "esac",
].join("\n"));

/** Source uninstall.sh (its main is guarded), point its paths into the sandbox, run `body`. */
function bash(body: string, env: Record<string, string> = {}): { out: string; code: number } {
  const script = join(work, `s-${Math.random().toString(36).slice(2)}.sh`);
  writeFileSync(script, [
    `source ${JSON.stringify(UNINSTALL)} >/dev/null 2>&1`,
    `UNINSTALL_LOG=${JSON.stringify(join(work, "uninstall.log"))}`,
    body,
  ].join("\n"));
  try {
    const out = execFileSync("bash", [script], { encoding: "utf8", env: { PATH: `${bin}:${process.env.PATH}`, HOME: work, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    return { out, code: 0 };
  } catch (e: any) { return { out: `${e.stdout ?? ""}${e.stderr ?? ""}`, code: e.status ?? 1 }; }
}
const mode = (p: string) => (statSync(p).mode & 0o7777).toString(8);
const ls = (p: string) => (existsSync(p) ? readdirSync(p).sort() : []);

console.log("\n── 1. the final backup cannot be steered by the account being removed ──");
{
  const opt = join(work, "s1", "opt"); mkdirSync(join(opt, "exsiem"), { recursive: true });
  writeFileSync(join(opt, "exsiem", ".env"), "FIELD_ENCRYPTION_KEY=k\n");
  // ${INSTALL_DIR}-backups is the SERVICE USER's (install.sh chowns it); 0777 here
  // stands for "an account other than root can write it" without needing root.
  const svcBackups = join(opt, "exsiem-backups"); mkdirSync(svcBackups); chmodSync(svcBackups, 0o777);
  const victim = join(work, "s1", "victim"); mkdirSync(victim); chmodSync(victim, 0o755); writeFileSync(join(victim, "canary"), "x");
  // The account plants final-backup-<second> for every second of the next two minutes.
  const now = Date.now();
  const stamp = (t: number) => { const d = new Date(t); const p = (n: number) => String(n).padStart(2, "0");
    return `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`; };
  for (let s = -2; s < 120; s++) { try { symlinkSync(victim, join(svcBackups, `final-backup-${stamp(now + s * 1000)}`)); } catch { /* duplicate second */ } }
  const state = join(work, "s1", "var-backups-exsiem");
  const r = bash(`INSTALL_DIR=${JSON.stringify(join(opt, "exsiem"))}; BACKUP_DIR=${JSON.stringify(svcBackups)}; KEEP_DATA=false; KEEP_BACKUPS=true
create_final_backup; echo "__FINAL__=$FINAL_BACKUP_DIR"`, { EXSIEM_UPDATE_STATE_DIR: state, PSQL_DBS: "exsiem_db" });
  const final = (r.out.match(/^__FINAL__=(.*)$/m) || [])[1] ?? "";
  ok(mode(victim) === "755" && ls(victim).join(",") === "canary",
    `a symlink planted at final-backup-<second> under the service user's directory steers nothing: its target keeps mode 755 and gains no file  [mode ${mode(victim)}; ${ls(victim).join(", ")}]`);
  ok(final.startsWith(join(opt, "exsiem-backup") + "/final-backup-") && /\.[A-Za-z0-9]{6}$/.test(final),
    `the final backup is under the root-only ${"${INSTALL_DIR}"}-backup, under an unpredictable name  [${final.replace(work, "<tmp>")}]`);
  ok(final !== "" && mode(final) === "700" && existsSync(join(final, "config", ".env")) && /stub dump/.test(existsSync(join(final, "database.sql")) ? readFileSync(join(final, "database.sql"), "utf8") : ""),
    "…mode 0700, holding the database dump and .env");

  // The nightly directory is a symlink (or anyone can write it): not used — the
  // update snapshots' root-only directory is, and if that is unsafe too, nothing.
  const opt2 = join(work, "s1b", "opt"); mkdirSync(join(opt2, "exsiem"), { recursive: true });
  symlinkSync(victim, join(opt2, "exsiem-backup"));
  const state2 = join(work, "s1b", "state"); mkdirSync(state2); chmodSync(state2, 0o700);
  // BACKUP_DIR is pinned into the sandbox in every call: a regression that
  // wrote there again must not write to the host's real /opt/exsiem-backups.
  const r2 = bash(`INSTALL_DIR=${JSON.stringify(join(opt2, "exsiem"))}; BACKUP_DIR=${JSON.stringify(join(opt2, "exsiem-backups"))}; KEEP_DATA=true; KEEP_BACKUPS=false
create_final_backup; echo "__FINAL__=$FINAL_BACKUP_DIR"`, { EXSIEM_UPDATE_STATE_DIR: state2 });
  const final2 = (r2.out.match(/^__FINAL__=(.*)$/m) || [])[1] ?? "";
  ok(final2.startsWith(state2 + "/final-backup-") && ls(victim).join(",") === "canary",
    `a symlinked ${"${INSTALL_DIR}"}-backup is refused and the root-only snapshot directory used instead  [${final2.replace(work, "<tmp>")}]`);
  const state3 = join(work, "s1c-state"); mkdirSync(state3); chmodSync(state3, 0o777);
  const r3 = bash(`INSTALL_DIR=${JSON.stringify(join(opt2, "exsiem"))}; BACKUP_DIR=${JSON.stringify(join(opt2, "exsiem-backups"))}; KEEP_DATA=true
create_final_backup; echo "__FINAL__=$FINAL_BACKUP_DIR"`, { EXSIEM_UPDATE_STATE_DIR: state3 });
  // Under --keep-data that is no longer a warning: the kept data is unreadable
  // without the keys this backup carries, so the uninstall stops before any
  // removal (INS-25).
  ok(r3.code !== 0 && !/__FINAL__=/.test(r3.out) && ls(state3).length === 0 && ls(join(opt2, "exsiem-backups")).length === 0
      && /No safe place for the final backup/.test(r3.out) && /Nothing has been removed/.test(r3.out),
    "with no safe directory at all under --keep-data, nothing is written anywhere and the uninstall stops before removing anything");
  const r3b = bash(`INSTALL_DIR=${JSON.stringify(join(opt2, "exsiem"))}; BACKUP_DIR=${JSON.stringify(join(opt2, "exsiem-backups"))}; KEEP_DATA=false; KEEP_BACKUPS=true
create_final_backup; echo "__FINAL__=$FINAL_BACKUP_DIR"`, { EXSIEM_UPDATE_STATE_DIR: state3 });
  ok(/__FINAL__=$/m.test(r3b.out) && ls(state3).length === 0 && /No safe place for the final backup/.test(r3b.out),
    "without --keep-data, the operator is told to back up first and nothing is written anywhere");
}

console.log("\n── 2. --keep-data keeps the backup that holds its keys, even with --remove-backups ──");
{
  const setup = (tag: string) => {
    const d = join(work, `s2-${tag}`, "opt", "exsiem-backup"); mkdirSync(d, { recursive: true }); chmodSync(d, 0o700);
    writeFileSync(join(d, "exsiem_20260101_020000.tar.gz"), "nightly"); writeFileSync(join(d, "backup.sh"), "#!/bin/bash");
    const fin = join(d, "final-backup-20261026-120000.AbC123"); mkdirSync(join(fin, "config"), { recursive: true });
    writeFileSync(join(fin, "config", ".env"), "FIELD_ENCRYPTION_KEY=k\n");
    return { d, fin };
  };
  const a = setup("keep");
  bash(`KEEP_DATA=true; KEEP_BACKUPS=false; FINAL_BACKUP_DIR=${JSON.stringify(a.fin)}; remove_backup_root ${JSON.stringify(a.d)}`);
  ok(existsSync(join(a.fin, "config", ".env")) && ls(a.d).join(",") === "final-backup-20261026-120000.AbC123",
    `--keep-data --remove-backups: the nightly backups go, this run's final backup (its .env) stays  [${ls(a.d).join(", ")}]`);
  const b = setup("drop");
  bash(`KEEP_DATA=false; KEEP_BACKUPS=false; FINAL_BACKUP_DIR=${JSON.stringify(b.fin)}; remove_backup_root ${JSON.stringify(b.d)}`);
  ok(!existsSync(b.d), "--remove-backups without --keep-data: the whole directory goes, as before");
  // The install dir's parent reached through a symlink (a symlinked /opt): the
  // final backup was made under the PHYSICAL path, and is still recognised.
  const c = setup("link");
  const linked = join(work, "s2-link-alias"); symlinkSync(dirname(c.d), linked);
  bash(`KEEP_DATA=true; FINAL_BACKUP_DIR=${JSON.stringify(c.fin)}; remove_backup_root ${JSON.stringify(join(linked, "exsiem-backup"))}`);
  ok(existsSync(join(c.fin, "config", ".env")) && !existsSync(join(c.d, "backup.sh")), "…and through a symlinked parent, the same");
  ok(/cp \/etc\/exsiem\/cold-master\.key "\$final_backup_dir\/config\/"/.test(uninstallCode),
    "the final backup also carries /etc/exsiem/cold-master.key, which remove_application deletes in every mode");
  ok(/remove_backup_root "\$_backup_dir"/.test(uninstallCode) && /remove_backup_root "\$_update_state_dir"/.test(uninstallCode),
    "both root-only backup roots are removed through remove_backup_root");
  ok(!/final_backup_dir="\$BACKUP_DIR\//.test(uninstallCode), "nothing writes the final backup under $BACKUP_DIR any more");
}

console.log("\n── 3. a database node's firewall rules and pg_hba lines go with its database ──");
{
  // install.sh's own block (setup_database_node's pg_hba + ufw loop), lifted.
  const start = install.indexOf('    if [[ -n "$ALLOWED_DB_CLIENTS" ]]; then');
  const end = install.indexOf("    # ── postgresql.conf — performance tuning");
  const block = start > 0 && end > start ? install.slice(start, end) : "";
  ok(block.includes("# exsiem-installer") && block.includes("_db_ufw_rules+="), "install.sh's database-node block marks its pg_hba lines and records its ufw rules");
  const d = join(work, "s3"); mkdirSync(d);
  const hba = join(d, "pg_hba.conf");
  writeFileSync(hba, "local   all   postgres   peer\nhost    all    all    192.168.9.9/32    md5\nhost    reporting    analyst    10.9.0.0/16    scram-sha-256\n");
  const env = { UFW_STATE: join(d, "ufw.state"), UFW_CALLS: join(d, "ufw.calls"), PG_HBA: hba, EXSIEM_UFW_RULES_MARKER: join(d, "etc", "installer-ufw-rules") };
  writeFileSync(env.UFW_STATE, "OpenSSH\n");
  const inst = execFileSync("bash", ["-c", [
    'print_status(){ :; }; print_warning(){ echo "[WARN] $*"; }',
    `pg_hba=${JSON.stringify(hba)}; UFW_RULES_MARKER=${JSON.stringify(env.EXSIEM_UFW_RULES_MARKER)}; ALLOWED_DB_CLIENTS="10.0.0.5, 10.1.0.0/16, not-an-ip"`,
    "setup(){", block, "}", "setup",
  ].join("\n")], { encoding: "utf8", env: { PATH: `${bin}:${process.env.PATH}`, ...env } });
  const marker = existsSync(env.EXSIEM_UFW_RULES_MARKER) ? readFileSync(env.EXSIEM_UFW_RULES_MARKER, "utf8").split("\n").filter(Boolean) : [];
  ok(marker.includes("from 10.0.0.5/32 to any port 5432 proto tcp") && marker.includes("from 10.1.0.0/16 to any port 5432 proto tcp") && marker.length === 2,
    `the installer records each client rule it opened  [${marker.join(" | ")}]${/WARN/.test(inst) ? "" : ""}`);
  const hbaAfterInstall = readFileSync(hba, "utf8");
  ok((hbaAfterInstall.match(/# exsiem-installer$/gm) || []).length === 2, "…and marks each pg_hba line it added");

  // remove_firewall_rules also tidies fail2ban when the host has it; this
  // sandbox must never reach the host's /etc/fail2ban, so it is hidden here.
  const noF2b = 'command() { if [[ "$1" == -v && "$2" == fail2ban-client ]]; then return 1; fi; builtin command "$@"; }';
  // Uninstall with --keep-data: the database stays, so does its access.
  const keep = bash(`${noF2b}\nKEEP_DATA=true; remove_firewall_rules; strip_exsiem_pg_hba "$PG_HBA" || true`, env);
  ok(readFileSync(env.UFW_STATE, "utf8").includes("from 10.0.0.5/32 to any port 5432 proto tcp") && keep.out.includes("per --keep-data"),
    "--keep-data: the client rules stay (the database they admit to is kept)");
  // Uninstall without it: exactly the recorded rules and the marked lines go.
  const drop = bash(`${noF2b}\nKEEP_DATA=false; remove_firewall_rules; strip_exsiem_pg_hba "$PG_HBA"`, env);
  const ufwAfter = readFileSync(env.UFW_STATE, "utf8").split("\n").filter(Boolean);
  ok(!ufwAfter.some((l) => /port 5432/.test(l)) && ufwAfter.includes("OpenSSH"), `the recorded client rules are deleted and nothing else  [ufw now: ${ufwAfter.join(", ")}]`);
  const hbaAfter = readFileSync(hba, "utf8");
  ok(!/# exsiem-installer/.test(hbaAfter) && /local   all   postgres   peer/.test(hbaAfter) && /reporting    analyst/.test(hbaAfter),
    "the marked pg_hba lines are deleted; the operator's own lines stay");
  ok(/host    all    all    192\.168\.9\.9\/32    md5/.test(hbaAfter) && /older ExSIEM installer/.test(drop.out) && /192\.168\.9\.9/.test(drop.out),
    "an unmarked line in an older installer's form is listed for review, not deleted");
  ok(existsSync(hba + ".exsiem-uninstall.bak"), "…and a copy of pg_hba.conf is kept beside it");
}

console.log("\n── 4. the managed postgresql.conf block, exactly ──");
{
  const d = join(work, "s4"); mkdirSync(d);
  // The block as install.sh's database node writes it, cut out of install.sh.
  const blk = install.match(/^# >>> ExSIEM tuning \(managed\) >>>$[\s\S]*?^# <<< ExSIEM tuning \(managed\) <<<$/m)?.[0] ?? "";
  ok(/listen_addresses = '\*'/.test(blk), "the database node's managed block is the one that sets listen_addresses = '*'");
  const before = "# operator's own\nport = 5432\nshared_preload_libraries = 'timescaledb'\n";
  const after = "# appended later by the operator\nwork_mem = 8MB\n";
  const conf = join(d, "postgresql.conf"); writeFileSync(conf, `${before}\n${blk}\n${after}`);
  const r = bash(`strip_exsiem_pg_tuning ${JSON.stringify(conf)}; echo "__RC__=$?"`);
  ok(/__RC__=0/.test(r.out) && readFileSync(conf, "utf8") === `${before}\n${after}`,
    "the block is removed and every line around it is byte-for-byte what it was");
  const open = join(d, "unterminated.conf"); const openText = `${before}# >>> ExSIEM tuning (managed) >>>\nlisten_addresses = '*'\n${after}`;
  writeFileSync(open, openText);
  const u = bash(`strip_exsiem_pg_tuning ${JSON.stringify(open)}; echo "__RC__=$?"`);
  ok(/__RC__=1/.test(u.out) && readFileSync(open, "utf8") === openText && /not editing it/.test(u.out),
    "a start marker with no end is left alone (a sed range would have deleted to the end of the file)");
  const none = join(d, "plain.conf"); writeFileSync(none, before);
  ok(/__RC__=1/.test(bash(`strip_exsiem_pg_tuning ${JSON.stringify(none)}; echo "__RC__=$?"`).out) && !existsSync(none + ".exsiem-uninstall.bak"), "a file without the block is not touched");
  ok(/^\s+remove_database\n\s+remove_postgres_config\n/m.test(uninstallCode), "main runs remove_postgres_config right after remove_database");
  const fn = uninstallCode.match(/^remove_postgres_config\(\) \{[\s\S]*?^\}/m)?.[0] ?? "";
  ok(/if \[\[ "\$KEEP_DATA" == true \]\]; then[\s\S]*?return 0/.test(fn) && /"\$PG_CONF_ROOT"\/\*\/\*\/postgresql\.conf/.test(fn) && /"\$PG_CONF_ROOT"\/\*\/\*\/pg_hba\.conf/.test(fn)
    && /exsiem-resilience\.conf/.test(fn) && /pg_reload_conf/.test(fn),
    "remove_postgres_config: skipped under --keep-data; strips every cluster's block and marked lines; removes pg-tune.sh's drop-in; reloads");
}

console.log("\n── 5. nginx's access log for the site ──");
{
  const d = join(work, "s5"); mkdirSync(d);
  for (const f of ["exsiem.access.log", "exsiem.access.log.1", "exsiem.access.log.2.gz", "access.log", "other-site.access.log"]) writeFileSync(join(d, f), "x");
  const outside = join(work, "s5-outside"); writeFileSync(outside, "keep");
  symlinkSync(outside, join(d, "exsiem.access.log.9"));
  bash(`remove_nginx_exsiem_logs ${JSON.stringify(d)}`);
  ok(ls(d).join(",") === "access.log,exsiem.access.log.9,other-site.access.log",
    `the site's log and its rotated copies are removed; other logs stay; a symlink is not followed  [${ls(d).join(", ")}]`);
  const isLink = (p: string) => { try { return lstatSync(p).isSymbolicLink(); } catch { return false; } };
  ok(readFileSync(outside, "utf8") === "keep" && isLink(join(d, "exsiem.access.log.9")), "…and what the symlink points at is untouched");
  ok(/remove_nginx_exsiem_logs \/var\/log\/nginx/.test(uninstallCode) && /access_log \/var\/log\/nginx\/exsiem\.access\.log/.test(install),
    "remove_nginx_config removes the log the installer's site config names");
}

console.log("\n── 6. every system path install.sh writes is removed or kept on purpose ──");
{
  // Each artifact: a pattern that finds it in install.sh / pg-tune.sh code, and
  // either a pattern uninstall.sh's code must carry to remove it, or why it stays.
  const removed: Array<[string, RegExp, RegExp]> = [
    ["the exsiem systemd unit", /\/etc\/systemd\/system\/exsiem\.service/, /rm -f \/etc\/systemd\/system\/exsiem\.service/],
    ["the init.d script", /\/etc\/init\.d\/exsiem\b/, /rm -f \/etc\/init\.d\/exsiem\n/],
    ["the mock-AI unit", /\/etc\/systemd\/system\/exsiem-mock-ai\.service/, /rm -f \/etc\/systemd\/system\/exsiem-mock-ai\.service/],
    ["the update and cert-apply path/service units", /\/etc\/systemd\/system\/exsiem-update\.path/, /for _unit in exsiem-update\.path exsiem-update\.service exsiem-apply-cert\.path exsiem-apply-cert\.service/],
    ["the cert-apply helper", /\/usr\/local\/sbin\/exsiem-apply-cert/, /rm -f \/usr\/local\/sbin\/exsiem-apply-cert/],
    ["the cert-apply sudoers", /\/etc\/sudoers\.d\/exsiem-cert/, /rm -f \/etc\/sudoers\.d\/exsiem-cert/],
    ["the cert-apply output directory", /\/var\/lib\/exsiem-cert-helper/, /rm -rf \/var\/lib\/exsiem-cert-helper/],
    ["exsiem-update and exsiem-rollback", /mv -f "\$_upd" "\$\{HELPER_BIN_DIR\}\/exsiem-update"/, /for helper in \/usr\/local\/bin\/exsiem-update \/usr\/local\/bin\/exsiem-rollback/],
    ["the nginx site", /\$NGINX_AVAILABLE\/exsiem/, /rm -f \/etc\/nginx\/sites-available\/exsiem/],
    ["the nginx site's access log", /access_log \/var\/log\/nginx\/exsiem\.access\.log/, /remove_nginx_exsiem_logs \/var\/log\/nginx/],
    ["the TLS directory and the ufw record under /etc/exsiem", /\/etc\/exsiem\/tls/, /rm -rf \/etc\/exsiem\n/],
    ["the ufw rules install_nginx recorded", /printf '%s\\n' "\$_ngx_profile" 5514\/udp 5514\/tcp "\$_beats_ufw"/, /'Nginx HTTP'\|'Nginx HTTPS'\|'Nginx Full'\)[\s\S]*?5044\/tcp\)/],
    ["the database node's recorded client rules", /_db_ufw_rules\+=\("from \$\{client_ip\} to any port \$\{_db_port\} proto tcp"\)/, /'from '\*' to any port '\*' proto tcp'\)/],
    ["the database node's marked pg_hba lines", /md5    # exsiem-installer/, /sed -i '\/\[\[:space:\]\]# exsiem-installer\$\/d'/],
    ["the managed postgresql.conf block", /# >>> ExSIEM tuning \(managed\) >>>/, /sed -i '\/\^# >>> ExSIEM tuning \(managed\) >>>\$\/,\/\^# <<< ExSIEM tuning \(managed\) <<<\$\/d'/],
    ["pg-tune.sh's PostgreSQL drop-in", /PG_UNIT_DROPIN=\/etc\/systemd\/system\/postgresql@\.service\.d\n[\s\S]*?cat > "\$PG_UNIT_DROPIN\/exsiem-resilience\.conf"/, /local dropin=\/etc\/systemd\/system\/postgresql@\.service\.d\/exsiem-resilience\.conf/],
    ["the same drop-in on the RHEL family's plain unit", /PG_UNIT_DROPIN=\/etc\/systemd\/system\/postgresql\.service\.d/, /local dropin_rhel=\/etc\/systemd\/system\/postgresql\.service\.d\/exsiem-resilience\.conf/],
    ["the firewalld rules the installer recorded (RHEL family)", /_fwd_record "\$kind \$val"/, /firewall-cmd --permanent --remove-"\$_kind"="\$_val"/],
    ["the SELinux boolean the installer turned on (RHEL family)", /setsebool -P httpd_can_network_connect 1/, /setsebool -P httpd_can_network_connect 0/],
    ["the nginx conf.d link (RHEL family)", /ln -sf "\$NGINX_AVAILABLE\/exsiem" "\$NGINX_ENABLED\/\$NGINX_SITE_LINK"/, /rm -f -- "\$NGINX_CONFD_LINK"/],
    ["the helper links in /usr/bin (RHEL family, where sudo does not search /usr/local/bin)", /ln -s -- "\$target" "\$link"/, /rm -f -- "\/usr\/bin\/\$_hl"/],
    ["kernel tuning", /\/etc\/sysctl\.d\/99-exsiem\.conf/, /rm -f \/etc\/sysctl\.d\/99-exsiem\.conf/],
    ["the limits.conf lines", /\/etc\/security\/limits\.conf/, /sed -i "\/\^\$\{SERVICE_USER\} \/d" \/etc\/security\/limits\.conf/],
    ["logrotate config", /\/etc\/logrotate\.d\/exsiem/, /rm -f \/etc\/logrotate\.d\/exsiem/],
    ["the hourly logrotate driver and its state", /\/etc\/cron\.hourly\/exsiem-logrotate/, /rm -f \/etc\/cron\.hourly\/exsiem-logrotate[\s\S]*?rm -f \/var\/lib\/logrotate\/exsiem\.state/],
    ["the nightly backup cron", /\/etc\/cron\.d\/exsiem-backup/, /for cronfile in \/etc\/cron\.d\/exsiem \/etc\/cron\.d\/exsiem-\*/],
    ["application logs", /\/var\/log\/exsiem\/exsiem\.log/, /rm -rf \/var\/log\/exsiem\n/],
    ["the install directory", /INSTALL_DIR=/, /rm -rf -- "\$INSTALL_DIR"/],
    ["the service user", /useradd/, /userdel "\$SERVICE_USER"/],
    ["the database and its role", /CREATE DATABASE \$\{DB_NAME\}/, /dropdb --force "\$DB_NAME"[\s\S]*?dropuser "\$DB_USER"/],
  ];
  const keptByMode: Array<[string, RegExp, RegExp]> = [
    ["cold tier and update state (/var/lib/exsiem): kept with --keep-data", /\/var\/lib\/exsiem\/cold/, /if \[\[ "\$KEEP_DATA" == true \]\]; then\n\s+print_info "Keeping cold-tier data directory/],
    ["nightly backups (${INSTALL_DIR}-backup): kept unless --remove-backups", /local _backup_dir="\$\{INSTALL_DIR%\/\}-backup"/, /Keeping nightly backup directory/],
    ["in-app backups (${INSTALL_DIR}-backups): kept unless --remove-backups", /_runtime_backup_dir="\$\{INSTALL_DIR%\/\}-backups"/, /rm -rf "\$BACKUP_DIR"/],
    ["update/rollback snapshots: kept unless --remove-backups", /UPDATE_STATE_DIR="\$\{EXSIEM_UPDATE_STATE_DIR:-\/var\/backups\/exsiem\}"/, /Keeping update\/rollback snapshots/],
    ["installer logs (/var/log/exsiem-installer): kept unless --remove-backups", /INSTALLER_LOG_DIR="\/var\/log\/exsiem-installer"/, /CLEANUP_LOG_DIR="\$LOG_DIR"/],
    ["Node.js, the NodeSource and TimescaleDB apt sources: removed only with --remove-deps", /\/etc\/apt\/sources\.list\.d\/nodesource\.list/, /rm -f \/etc\/apt\/sources\.list\.d\/timescaledb\.list/],
  ];
  for (const [what, inInstall, inUninstall] of [...removed, ...keptByMode]) {
    ok(inInstall.test(installCode) && inUninstall.test(uninstallCode), `${what}${inInstall.test(installCode) ? "" : " — NOT FOUND in install.sh any more (stale entry)"}`);
  }
  // Kept on purpose, never removed: what each one is and why.
  const keptOnPurpose: Record<string, string> = {
    "/etc/hosts": "a host-name line added so sudo resolves this host; removing it would break sudo again",
    "/etc/apt/keyrings": "the system's standard keyring directory",
    "/etc/cron.hourly": "the system's standard cron directory",
    "/usr/local/sbin": "the system's standard directory",
    "/var/lib/logrotate": "logrotate's own state directory",
    "/var/lib/dkms": "a broken third-party DKMS module the installer clears so apt can run — host repair, not ExSIEM's",
    "/var/lib/dkms/virtualbox": "as above",
    "/etc/systemd/system/postgresql@.service.d": "the drop-in directory; removed only when emptied (rmdir)",
    "/etc/fstab": "never written: it is named only in the swap-file commands exsiem-update PRINTS for the operator when memory is short",
  };
  // Discovery: every literal system path on a line that writes. A new one must
  // be classified above before this goes green again.
  const WRITE = /(cat >|>>|> ?"|> \/|mkdir |install -[dmo]|cp |ln -s|mv |tee |touch |chmod |chown |sed -i|rm -)/;
  const PATH = /\/(?:etc|usr\/local|var\/lib|var\/log|var\/backups|var\/cache|run|opt|root)\/[A-Za-z0-9_.@*-]+(?:\/[A-Za-z0-9_.@*{}-]+)*/g;
  const found = new Set<string>();
  for (const line of installCode.split("\n")) if (WRITE.test(line)) for (const m of line.match(PATH) ?? []) found.add(m);
  // Removed by a loop or a glob rather than by name.
  const removedByLoop = (p: string) =>
    (/^\/etc\/systemd\/system\/(exsiem-update|exsiem-apply-cert)\.(path|service)$/.test(p)
      && new RegExp(`for _unit in [^\\n]*\\b${p.split("/").pop()!.replace(".", "\\.")}\\b`).test(uninstallCode))
    || (/^\/etc\/cron\.d\/exsiem-[a-z-]+$/.test(p) && /for cronfile in \/etc\/cron\.d\/exsiem \/etc\/cron\.d\/exsiem-\*/.test(uninstallCode));
  const covered = (p: string) =>
    keptOnPurpose[p] !== undefined
    || removedByLoop(p)
    || /^\/(opt\/node|usr\/local\/bin\/np?[mx]?$|usr\/local\/bin\/node$|etc\/apt\/)/.test(p)         // --remove-deps (checked above)
    || /^\/etc\/exsiem(\/|$)/.test(p) || /^\/var\/log\/exsiem(\/|$)/.test(p) || /^\/var\/lib\/exsiem(\/|$)/.test(p)
    || /^\/var\/log\/exsiem-installer(\/|$)/.test(p)
    || uninstallCode.includes(p);
  const unclassified = [...found].filter((p) => !covered(p));
  ok(found.size >= 30 && unclassified.length === 0,
    `${found.size} system paths install.sh writes, each removed by uninstall.sh or kept on purpose  [unclassified: ${unclassified.join(", ") || "none"}]`);
}

try { rmSync(work, { recursive: true, force: true }); } catch { /* best effort */ }
console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
