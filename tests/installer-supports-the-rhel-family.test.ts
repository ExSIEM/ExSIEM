/** ExSIEM — release regression test. */
/**
 * install.sh supports Red Hat Enterprise Linux, Rocky Linux and AlmaLinux 9 and
 * 10 — and the parts of that which can be checked without booting one are
 * checked here, by running the installer's and uninstaller's OWN functions.
 *
 * The proof that a host ends up with a working ExSIEM is the "Installer on
 * RHEL" workflow, which boots those systems with SELinux enforcing and
 * firewalld running and runs install.sh on them
 * (tests/rhel-installed-host.test.sh). That lane takes a quarter of an hour
 * per system and does not run on every push. This gate does, and it holds the
 * rules that lane found or depends on:
 *
 *   1. PostgreSQL's RPM ships a pg_hba.conf whose loopback TCP lines say
 *      `ident`, which refuses every password login. The application connects to
 *      127.0.0.1 with a password. Exactly those lines are switched; nothing an
 *      operator wrote is touched, and the original is kept.
 *   2. firewalld: the installer records what it ADDED and only that — a
 *      service that was already open is not claimed, so uninstall.sh cannot
 *      close it. Beats 5044 follows the same rule the ufw path follows.
 *   3. uninstall.sh closes exactly the recorded rules, keeps the web services
 *      while another nginx site needs them, and keeps the record when a rule
 *      could not be removed.
 *   4. SELinux is never turned off. One boolean lets nginx reach the app, and
 *      it is recorded only when this installer was the one that set it.
 *   5. A file moved into place keeps the SELinux label of where it was made.
 *      The first real run on AlmaLinux 9 stopped at "exsiem.service: Failed to
 *      load environment files: Permission denied" for exactly that reason — so
 *      the install tree is relabelled BEFORE the service is started.
 *   6. The RHEL branches never reach for apt, dpkg or ufw, and add no
 *      third-party repository.
 *   7. pg-tune.sh understands a cluster configured inside its data directory,
 *      and no longer builds a count that is "0<newline>0".
 *   8. The lane that proves the rest exists, requires SELinux enforcing and
 *      firewalld on the virtual machines, and covers every release
 *      check_os accepts; the install documents name those releases.
 *
 * Run: npx tsx tests/installer-supports-the-rhel-family.test.ts
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, chmodSync, rmSync, existsSync, mkdirSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

const install = read("install.sh");
const uninstall = read("uninstall.sh");
const pgTune = read("scripts/pg-tune.sh");

/** The body of a top-level `name() { … }`, read out of a script. */
const fnOf = (src: string) => (name: string): string => {
  const lines = src.split("\n");
  const start = lines.findIndex((l) => l.startsWith(`${name}() {`));
  if (start < 0) return "";
  if (/\}\s*(#.*)?$/.test(lines[start]) && !lines[start].trimEnd().endsWith("{")) return lines[start]; // one-liner
  const end = lines.findIndex((l, i) => i > start && l === "}");
  return lines.slice(start, end + 1).join("\n");
};
const ifn = fnOf(install);
const ufn = fnOf(uninstall);

const STUBS = [
  'print_status(){ echo "STATUS: $*"; }', 'print_info(){ echo "INFO: $*"; }', 'print_warning(){ echo "WARN: $*"; }',
  'print_error(){ echo "ERROR: $*"; }', 'print_success(){ echo "OK: $*"; }', 'print_step(){ echo "STEP: $*"; }',
].join("\n");

const run = (script: string, env: Record<string, string> = {}): string => {
  try {
    return execFileSync("bash", ["-c", script], { encoding: "utf8", env: { ...process.env, ...env } });
  } catch (e: any) { return `__ERR__ ${(e.stdout ?? "")}${(e.stderr ?? "")}`; }
};

const tmp = mkdtempSync(join(tmpdir(), "exsiem-rhel-"));
try {
  // ───────────────────────────────────────────────────────────────────────────
  console.log("\n── 1. loopback `ident` becomes password authentication, and nothing else changes ──");
  {
    const hbaFn = ifn("_rhel_pg_hba_password_auth");
    ok(hbaFn !== "", "_rhel_pg_hba_password_auth extracted from install.sh");
    // The pg_hba.conf RHEL's postgresql-setup writes, plus an operator's own lines.
    const stock = [
      "# TYPE  DATABASE        USER            ADDRESS                 METHOD",
      "local   all             all                                     peer",
      "host    all             all             127.0.0.1/32            ident",
      "host    all             all             ::1/128                 ident",
      "local   replication     all                                     peer",
      "host    replication     all             127.0.0.1/32            ident",
      "host    reports         analyst         10.20.0.0/16            ident   # the operator's own",
      "",
    ].join("\n");
    const hba = join(tmp, "pg_hba.conf");
    writeFileSync(hba, stock);
    const out = run(`${STUBS}\n${hbaFn}\n_rhel_pg_hba_password_auth "${hba}"`);
    const after = readFileSync(hba, "utf8").split("\n");
    ok(/^host\s+all\s+all\s+127\.0\.0\.1\/32\s+scram-sha-256$/.test(after[2]), `the IPv4 loopback line takes passwords now (${after[2].replace(/\s+/g, " ")})`);
    ok(/^host\s+all\s+all\s+::1\/128\s+scram-sha-256$/.test(after[3]), `…and the IPv6 one (${after[3].replace(/\s+/g, " ")})`);
    ok(after[1] === stock.split("\n")[1] && after[4] === stock.split("\n")[4], "the local (peer) lines are untouched — `sudo -u postgres psql` still works");
    ok(after[5] === stock.split("\n")[5], "the replication line is untouched");
    ok(after[6] === stock.split("\n")[6], "an operator's own ident line for another network is untouched");
    ok(existsSync(`${hba}.exsiem-orig`) && readFileSync(`${hba}.exsiem-orig`, "utf8") === stock, "the original file is kept beside it, byte for byte");
    ok(/ident to scram-sha-256/.test(out), "…and the change is said out loud");
    const once = readFileSync(hba, "utf8");
    writeFileSync(`${hba}.exsiem-orig`, stock); // unchanged by a second run:
    const out2 = run(`${STUBS}\n${hbaFn}\n_rhel_pg_hba_password_auth "${hba}"`);
    ok(readFileSync(hba, "utf8") === once && out2.trim() === "", "a second run changes nothing and says nothing");
    // A fresh cluster never has the problem: initdb is told the method.
    ok(/initdb -D "\$data" --encoding=UTF8 --locale=C\.UTF-8 \\\n\s+--auth-local=peer --auth-host=scram-sha-256/.test(ifn("_rhel_pg_prepare")),
      "a new cluster is created UTF8 with scram for TCP and peer for the local socket");
    ok(/\[\[ ! -s "\$data\/PG_VERSION" \]\]/.test(ifn("_rhel_pg_prepare")), "…and only when there is no cluster — an existing one is never re-initialised");
  }

  // A firewall-cmd that keeps a permanent and a running rule set in two files.
  const fakeBin = join(tmp, "bin"); mkdirSync(fakeBin);
  const fwState = join(tmp, "fw"); mkdirSync(fwState);
  writeFileSync(join(fakeBin, "firewall-cmd"), `#!/bin/bash
S="${fwState}"; set="$S/runtime"; perm=false; touch "$S/permanent" "$S/runtime"
echo "$*" >> "$S/calls"
for a in "$@"; do
  case "$a" in
    --state) [[ -e "$S/stopped" ]] && exit 252; exit 0 ;;
    --permanent) perm=true; set="$S/permanent" ;;
  esac
done
for a in "$@"; do
  case "$a" in
    --query-*) k=\${a#--query-}; grep -qxF -- "\${k%%=*} \${k#*=}" "$set"; exit $? ;;
    --add-*)   k=\${a#--add-};   [[ -e "$S/refuse-add" ]] && exit 1; grep -qxF -- "\${k%%=*} \${k#*=}" "$set" || echo "\${k%%=*} \${k#*=}" >> "$set"; exit 0 ;;
    --remove-*) k=\${a#--remove-}; [[ -e "$S/refuse-remove" && $perm == true ]] && exit 1
               grep -vxF -- "\${k%%=*} \${k#*=}" "$set" > "$set.t"; mv "$set.t" "$set"; exit 0 ;;
  esac
done
exit 0
`);
  chmodSync(join(fakeBin, "firewall-cmd"), 0o755);
  const fwRead = (which: string) => (existsSync(join(fwState, which)) ? readFileSync(join(fwState, which), "utf8").split("\n").filter(Boolean).sort() : []);
  const fwReset = (permanent: string[], runtime: string[] = permanent) => {
    for (const f of ["permanent", "runtime", "calls", "refuse-add", "refuse-remove", "stopped"]) rmSync(join(fwState, f), { force: true });
    writeFileSync(join(fwState, "permanent"), permanent.map((l) => `${l}\n`).join(""));
    writeFileSync(join(fwState, "runtime"), runtime.map((l) => `${l}\n`).join(""));
  };
  const marker = join(tmp, "etc-exsiem", "installer-firewalld-rules");
  const markerLines = () => (existsSync(marker) ? readFileSync(marker, "utf8").split("\n").filter(Boolean).sort() : []);

  // ───────────────────────────────────────────────────────────────────────────
  console.log("\n── 2. firewalld: the record holds what the installer added, and only that ──");
  const fwdFns = ["_fwd_record", "_fwd_forget", "_fwd_is_ours", "_fwd_active", "_fwd_allow", "_fwd_close_if_ours", "_rhel_open_firewall", "_fwd_allow_db_client"].map(ifn);
  ok(fwdFns.every((f) => f !== ""), "the firewalld helpers were extracted from install.sh");
  const openFw = (vars: string) => run(
    `${STUBS}\nPATH="${fakeBin}:$PATH"\nFIREWALLD_RULES_MARKER="${marker}"\nINSTALL_DIR="${tmp}/opt"\nTRANSPORT_MODE=self-signed\nENABLE_BEATS=false\n` +
    `effective_beats_enabled(){ echo "\${BEATS_NOW:-false}"; }\n${vars}\n${fwdFns.join("\n")}\n_rhel_open_firewall`);
  {
    // The operator already allows http and ssh. https and the syslog ports are new.
    fwReset(["service ssh", "service http"]);
    rmSync(marker, { force: true });
    const out = openFw("");
    ok(!out.startsWith("__ERR__"), `_rhel_open_firewall ran${out.startsWith("__ERR__") ? `: ${out.slice(0, 300)}` : ""}`);
    ok(["service https", "port 5514/udp", "port 5514/tcp"].every((l) => fwRead("permanent").includes(l)), "https and syslog 5514 udp+tcp are opened in the permanent configuration");
    ok(["service https", "port 5514/udp", "port 5514/tcp"].every((l) => fwRead("runtime").includes(l)), "…and in the running firewall, without a reload");
    ok(!readFileSync(join(fwState, "calls"), "utf8").includes("--reload"), "…(a reload would drop an operator's runtime-only rules, so none is issued)");
    ok(markerLines().join("|") === ["port 5514/tcp", "port 5514/udp", "service https"].join("|"),
      `the record holds exactly what was added (${markerLines().join(", ")})`);
    ok(!markerLines().includes("service http"), "…and NOT the http service that was open before the install — uninstall must not close it");
    ok(!fwRead("permanent").includes("port 5044/tcp"), "Beats 5044 is not opened when it was not asked for");
    ok(!fwRead("permanent").some((l) => /5000|5432/.test(l)), "neither the app's own port nor PostgreSQL's is opened");
    ok(/Syslog 5514 is open to every network/.test(out), "the operator is told 5514 is open to every network");

    openFw("");
    ok(markerLines().length === 3, "a second run records nothing twice");

    fwReset(["service ssh"]); rmSync(marker, { force: true });
    openFw("TRANSPORT_MODE=plaintext");
    ok(fwRead("permanent").includes("service http") && !fwRead("permanent").includes("service https"),
      "a plaintext install opens 80 only — no rule for a 443 nothing serves");

    fwReset(["service ssh"]); rmSync(marker, { force: true });
    const beats = openFw("ENABLE_BEATS=true\nBEATS_NOW=true");
    ok(fwRead("permanent").includes("port 5044/tcp") && markerLines().includes("port 5044/tcp"), "--enable-beats opens 5044 and records it");
    ok(/Beats 5044 is open too/.test(beats), "…and warns that it accepts any sender until a control is set");
    openFw("BEATS_NOW=true");
    ok(fwRead("permanent").includes("port 5044/tcp") && markerLines().includes("port 5044/tcp"), "a re-run with Beats still on keeps the rule it opened");
    const closed = openFw("BEATS_NOW=false");
    ok(!fwRead("permanent").includes("port 5044/tcp") && !fwRead("runtime").includes("port 5044/tcp") && !markerLines().includes("port 5044/tcp"),
      "a re-run with Beats off closes the 5044 this installer opened, and forgets it");
    ok(/closed 5044\/tcp/.test(closed), "…and says so");

    // An operator's own 5044 (Logstash) is never the installer's to close.
    fwReset(["service ssh", "port 5044/tcp"]); rmSync(marker, { force: true });
    openFw("BEATS_NOW=false");
    ok(fwRead("permanent").includes("port 5044/tcp"), "a 5044 the operator opened is left alone when Beats is off");

    fwReset(["service ssh"]); writeFileSync(join(fwState, "stopped"), ""); rmSync(marker, { force: true });
    const stopped = openFw("");
    ok(fwRead("permanent").join() === "service ssh" && !existsSync(marker) && /firewalld is not running/.test(stopped),
      "with firewalld stopped nothing is changed, nothing is recorded, and that is said");

    fwReset(["service ssh"]); rmSync(marker, { force: true });
    run(`${STUBS}\nPATH="${fakeBin}:$PATH"\nFIREWALLD_RULES_MARKER="${marker}"\n${fwdFns.join("\n")}\n_fwd_allow_db_client 10.0.0.7/32 5432; _fwd_allow_db_client fd00::7/128 5432`);
    ok(fwRead("permanent").includes('rich-rule rule family="ipv4" source address="10.0.0.7/32" port port="5432" protocol="tcp" accept'),
      "a database client is admitted by a rich rule scoped to its address and the database port");
    ok(fwRead("permanent").some((l) => l.includes('family="ipv6" source address="fd00::7/128"')), "…with the right family for an IPv6 client");
    ok(markerLines().filter((l) => l.startsWith("rich-rule ")).length === 2, "…and both are recorded");
  }

  // ───────────────────────────────────────────────────────────────────────────
  console.log("\n── 3. uninstall.sh closes exactly what was recorded ──");
  {
    const rm = ufn("remove_firewalld_rules");
    ok(rm !== "", "remove_firewalld_rules extracted from uninstall.sh");
    const confd = join(tmp, "confd"); mkdirSync(confd);
    const body = rm.replaceAll("/etc/nginx/conf.d/*.conf", `${confd}/*.conf`);
    ok(body !== rm, "the conf.d glob was redirected to a scratch directory for this test");
    const uninstallFw = (vars = "") => run(
      `${STUBS}\nPATH="${fakeBin}:$PATH"\nFIREWALLD_RULES_MARKER="${marker}"\nNGINX_CONFD_LINK="${confd}/exsiem.conf"\nKEEP_DATA=false\n` +
      `FIREWALL_CLEANUP_OK=true\nUNINSTALL_ACTION_FAILURES=0\n${vars}\n${body}\nremove_firewalld_rules\necho "CLEANUP_OK=$FIREWALL_CLEANUP_OK FAILURES=$UNINSTALL_ACTION_FAILURES"`);
    const seed = (lines: string[]) => { mkdirSync(dirname(marker), { recursive: true }); writeFileSync(marker, lines.map((l) => `${l}\n`).join("")); };
    const ours = ["service https", "port 5514/udp", "port 5514/tcp", "port 5044/tcp"];

    fwReset(["service ssh", "service http", ...ours]); seed(ours);
    let out = uninstallFw();
    ok(fwRead("permanent").join("|") === ["service http", "service ssh"].join("|"),
      `every recorded rule is gone from the permanent configuration; ssh and the operator's http remain (${fwRead("permanent").join(", ")})`);
    ok(fwRead("runtime").join("|") === ["service http", "service ssh"].join("|"), "…and from the running firewall");
    ok(!existsSync(marker), "the record is removed once everything in it is closed");
    ok(/CLEANUP_OK=true FAILURES=0/.test(out), "…and the uninstall counts no failure");

    // Another site on this host still needs the web ports.
    fwReset(["service ssh", ...ours]); seed(ours); writeFileSync(join(confd, "wiki.conf"), "server {}\n");
    out = uninstallFw();
    ok(fwRead("permanent").includes("service https"), "the https service is kept while another nginx site is enabled");
    ok(/Keeping firewalld service 'https'.*wiki\.conf/.test(out), "…and the reason names the site");
    ok(!fwRead("permanent").some((l) => l.startsWith("port ")), "…while ExSIEM's own ports are still closed");
    rmSync(join(confd, "wiki.conf"));

    // A rule that will not go: the record must survive, naming it.
    fwReset(["service ssh", ...ours]); seed(ours); writeFileSync(join(fwState, "refuse-remove"), "");
    out = uninstallFw();
    ok(/CLEANUP_OK=false/.test(out) && !/FAILURES=0/.test(out), "a rule that cannot be removed is a counted failure");
    ok(markerLines().length === ours.length, "…and the record keeps every rule still open, so a later run can finish");
    ok(/firewall-cmd --permanent --remove-port='5514\/udp'/.test(out), "…and the operator is given the command");

    // --keep-data keeps the database reachable as it was.
    const rich = 'rich-rule rule family="ipv4" source address="10.0.0.7/32" port port="5432" protocol="tcp" accept';
    fwReset(["service ssh", "port 5514/udp", rich]); seed(["port 5514/udp", rich]);
    out = uninstallFw("KEEP_DATA=true");
    ok(fwRead("permanent").includes(rich) && !fwRead("permanent").includes("port 5514/udp"),
      "under --keep-data a database client's rule stays and the rest is closed");
    // …and the record of it stays with it. The record used to be deleted with
    // /etc/exsiem in that case: the next install found the rule "already there",
    // did not record it, and the uninstall after that left 5432 open to that
    // client with nothing to say whose rule it was (seen on the cluster lane).
    ok(markerLines().join("|") === rich, "…and the record still lists the kept rule, and only it");
    const etcBranch = ufn("remove_application").split("\n").find((l) => /elif \[\[.*FIREWALLD_RULES_MARKER.*\/etc\/exsiem\/\*/.test(l)) ?? "";
    ok(/-s "\$FIREWALLD_RULES_MARKER"/.test(etcBranch) && !/FIREWALL_CLEANUP_OK/.test(etcBranch),
      "remove_application keeps a non-empty firewalld record whenever it is non-empty — not only when a removal failed");

    // Nothing recorded, nothing touched — including on a host with no firewalld at all.
    fwReset(["service ssh", "service https"]); rmSync(marker, { force: true });
    uninstallFw();
    ok(fwRead("permanent").includes("service https") && !existsSync(join(fwState, "calls")), "without a record firewalld is not even asked — nothing is guessed");
    ok(/remove_firewalld_rules\n\s+restore_selinux_booleans/.test(ufn("remove_firewall_rules")), "remove_firewall_rules runs both, before /etc/exsiem (and the records in it) is removed");
    ok(uninstall.indexOf("    remove_firewall_rules\n") < uninstall.indexOf("    remove_application\n"), "…and main() calls it before remove_application");
  }

  // ───────────────────────────────────────────────────────────────────────────
  console.log("\n── 4. SELinux stays on; one boolean is set, and recorded only when the installer set it ──");
  {
    ok(!/setenforce|SELINUX=(permissive|disabled)/.test(install.replace(/^\s*#.*$/gm, "")), "install.sh never runs setenforce and never rewrites /etc/selinux/config");
    const se = ifn("_rhel_selinux_for_proxy");
    const seMarker = join(tmp, "etc-exsiem", "installer-selinux-booleans");
    const seBin = join(tmp, "sebin"); mkdirSync(seBin);
    const seState = join(tmp, "sebool");
    writeFileSync(join(seBin, "getenforce"), `#!/bin/bash\ncat "${tmp}/enforce"\n`);
    writeFileSync(join(seBin, "getsebool"), `#!/bin/bash\necho "$1 --> $(cat "${seState}")"\n`);
    writeFileSync(join(seBin, "setsebool"), `#!/bin/bash\necho "$*" >> "${tmp}/setsebool.calls"\n[[ "$1" == -P ]] || exit 1\n[[ "$3" == 1 ]] && echo on > "${seState}" || echo off > "${seState}"\n`);
    for (const b of ["getenforce", "getsebool", "setsebool"]) chmodSync(join(seBin, b), 0o755);
    const seRun = () => run(`${STUBS}\nPATH="${seBin}:$PATH"\nSELINUX_BOOLS_MARKER="${seMarker}"\n${se}\n_rhel_selinux_for_proxy`);

    writeFileSync(join(tmp, "enforce"), "Enforcing\n"); writeFileSync(seState, "off\n"); rmSync(seMarker, { force: true });
    const out = seRun();
    ok(readFileSync(seState, "utf8").trim() === "on", "with SELinux enforcing and the boolean off, httpd_can_network_connect is turned on");
    ok(readFileSync(join(tmp, "setsebool.calls"), "utf8").trim() === "-P httpd_can_network_connect 1", "…persistently (-P), so it survives a reboot");
    ok(existsSync(seMarker) && readFileSync(seMarker, "utf8").trim() === "httpd_can_network_connect", "…and recorded as the installer's doing");
    ok(/SELinux stays Enforcing/.test(out), "…and the message says SELinux stays enforcing");

    rmSync(seMarker, { force: true }); rmSync(join(tmp, "setsebool.calls"), { force: true });
    seRun();
    ok(!existsSync(seMarker) && !existsSync(join(tmp, "setsebool.calls")), "a boolean that was ALREADY on is not set again and not recorded — it is the operator's");

    writeFileSync(join(tmp, "enforce"), "Disabled\n"); writeFileSync(seState, "off\n");
    seRun();
    ok(readFileSync(seState, "utf8").trim() === "off" && !existsSync(seMarker), "with SELinux disabled nothing is touched");

    // …and uninstall turns back off only what was recorded.
    const restore = ufn("restore_selinux_booleans");
    const confd2 = join(tmp, "confd2"); mkdirSync(confd2);
    const rbody = restore.replaceAll("/etc/nginx/conf.d/*.conf", `${confd2}/*.conf`);
    const seUn = () => run(`${STUBS}\nPATH="${seBin}:$PATH"\nSELINUX_BOOLS_MARKER="${seMarker}"\nNGINX_CONFD_LINK="${confd2}/exsiem.conf"\n${rbody}\nrestore_selinux_booleans`);
    writeFileSync(seState, "on\n"); rmSync(seMarker, { force: true });
    seUn();
    ok(readFileSync(seState, "utf8").trim() === "on", "uninstall leaves the boolean on when there is no record that the installer set it");
    writeFileSync(seMarker, "httpd_can_network_connect\n"); writeFileSync(join(confd2, "wiki.conf"), "server {}\n");
    seUn();
    ok(readFileSync(seState, "utf8").trim() === "on", "…and when another nginx site is still enabled");
    rmSync(join(confd2, "wiki.conf"));
    seUn();
    ok(readFileSync(seState, "utf8").trim() === "off" && !existsSync(seMarker), "with a record and no other site, it is turned back off and the record removed");
  }

  // ───────────────────────────────────────────────────────────────────────────
  console.log("\n── 5. files are relabelled before systemd is asked to read them ──");
  {
    const relabel = ifn("_selinux_relabel_install");
    ok(/"\$INSTALL_DIR"/.test(relabel), "the install directory — where the staged .env lands — is relabelled");
    for (const p of ["/usr/local/bin/exsiem-update", "/usr/local/sbin/exsiem-apply-cert", "/etc/exsiem"]) {
      ok(relabel.includes(p), `…and so is ${p}, which is also staged and moved into place`);
    }
    const main = install.slice(install.lastIndexOf("\nmain() {"));
    const iRelabel = main.indexOf("    _selinux_relabel_install\n");
    const iService = main.indexOf("    create_systemd_service\n");
    ok(iRelabel > 0 && iService > 0 && iRelabel < iService, "main() relabels BEFORE create_systemd_service starts the service");
    ok(main.lastIndexOf("    _selinux_relabel_install\n") > main.indexOf("    create_update_script\n"), "…and again after the update script and cert helper are in place");
    // The function itself, against a recording restorecon.
    const rbin = join(tmp, "rbin"); mkdirSync(rbin);
    writeFileSync(join(rbin, "restorecon"), `#!/bin/bash\necho "$*" >> "${tmp}/restorecon.calls"\n`); chmodSync(join(rbin, "restorecon"), 0o755);
    const there = join(tmp, "there"); writeFileSync(there, "x");
    symlinkSync(there, join(tmp, "a-link"));
    run(`PATH="${rbin}:$PATH"\n${ifn("_selinux_relabel")}\n_selinux_relabel "${there}" "${tmp}/absent" "${tmp}/a-link"`);
    const calls = readFileSync(join(tmp, "restorecon.calls"), "utf8").trim().split("\n");
    ok(calls.length === 2 && calls[0] === `-R ${there}` && calls[1] === `-R ${tmp}/a-link`, `only paths that exist are relabelled (${calls.join(" ; ")})`);
    const none = run(`PATH="/nonexistent"\n${ifn("_selinux_relabel")}\n_selinux_relabel "${there}"; echo "rc=$?"`);
    ok(/rc=0/.test(none), "without restorecon (an Ubuntu host) it is a quiet no-op");
    const updater = install.slice(install.indexOf("create_update_script() {"));
    ok(/restorecon -R "\$INSTALL_DIR"[\s\S]{0,400}systemctl restart "\$SERVICE"/.test(updater), "exsiem-update relabels the install tree before it restarts the service");
    ok(/restorecon -R \/opt\/node22/.test(install), "the Node.js tarball fallback is relabelled, so systemd may execute it");
    // Found by the same lane: the unit names ${INSTALL_DIR}-backups in ReadWritePaths,
    // and it was created several steps AFTER the service was first started.
    const unitAt = install.indexOf("\nReadWritePaths=${INSTALL_DIR} ${INSTALL_DIR%/}-backups");
    const svcHead = install.slice(install.indexOf("\ncreate_systemd_service() {"), unitAt);
    ok(unitAt > 0 && /_svc_backups_dir="\$\{INSTALL_DIR%\/\}-backups"\n\s+mkdir -p "\$_svc_backups_dir"/.test(svcHead),
      "create_systemd_service creates ${INSTALL_DIR}-backups before it writes and starts the unit that mounts it");
    const rw = (/^ReadWritePaths=\$\{INSTALL_DIR\} \$\{INSTALL_DIR%\/\}-backups (.*)$/m.exec(install)?.[1] ?? "").split(" ").filter((p) => p && p !== "/tmp");
    ok(rw.length >= 2 && rw.every((p) => { const i = install.indexOf(`mkdir -p ${p}`); return i > 0 && i < unitAt; }),
      `…and every other directory in ReadWritePaths is created before that too (${rw.join(", ")})`);
    ok(/mkdir -p \/etc\/sysctl\.d\b[^\n]*\n\s+cat > \/etc\/sysctl\.d\/99-exsiem\.conf/.test(install), "/etc/sysctl.d is created before it is written to (absent on a minimal image)");
  }

  // ───────────────────────────────────────────────────────────────────────────
  console.log("\n── 6. the RHEL branches use dnf and the distribution's own packages ──");
  {
    const rhelOnly = ["_dnf_install_or_die", "_rhel_optional_msitools", "_update_system_rhel", "_install_nodejs_rhel",
      "_install_postgresql_rhel", "_rhel_pg_prepare", "_rhel_open_firewall", "_rhel_selinux_for_proxy"];
    for (const name of rhelOnly) {
      const body = ifn(name).replace(/^\s*#.*$/gm, "");
      ok(body !== "" && !/\b(apt-get|apt|dpkg|ufw|snap|pg_ctlcluster)\b/.test(body), `${name} never reaches for apt, dpkg, ufw, snap or pg_ctlcluster`);
    }
    const noComments = install.replace(/^\s*#.*$/gm, "");
    ok(!/yum\.repos\.d|dnf config-manager|rpm --import|epel-release|pgdg-redhat/.test(noComments),
      "install.sh adds no repository and imports no key on this family — packages come from the distribution");
    ok(/dnf -y -q module enable nodejs:22/.test(ifn("_install_nodejs_rhel")) && /"\$\{OS_MAJOR:-0\}" -lt 10/.test(ifn("_install_nodejs_rhel")),
      "Node.js 22 is the module stream on 9 and the default on 10");
    ok(/dnf -y -q module enable postgresql:16/.test(ifn("_install_postgresql_rhel")), "PostgreSQL 16 is the module stream on 9 (the default there is 13)");
    ok(/command -v postgres &>\/dev\/null && ! \[\[ -x \/usr\/bin\/postgres \]\]/.test(ifn("_install_postgresql_rhel")),
      "…and the stream is not switched under a PostgreSQL that is already installed");
    for (const [name, call] of [["update_system", "_update_system_rhel"], ["install_postgresql", "_install_postgresql_rhel"],
      ["setup_database_node", "_install_postgresql_rhel"], ["install_nodejs", "_install_nodejs_rhel"], ["install_nginx", "_dnf_install_or_die nginx"]] as const) {
      ok(ifn(name).includes(call), `${name} takes the RHEL path through ${call}`);
    }
    ok(/if is_rhel; then[\s\S]{0,400}TimescaleDB is not installed on Red Hat Enterprise Linux[\s\S]{0,80}return 0/.test(ifn("install_timescaledb")),
      "TimescaleDB is skipped there, out loud, before any apt command");
    ok(/systemctl enable --now "\$CRON_SERVICE"/.test(ifn("setup_backup")) && /CRON_SERVICE="crond"/.test(ifn("_apply_os_layout")),
      "the backup schedule enables crond there, not a service called cron");
    ok(/ln -sf "\$NGINX_AVAILABLE\/exsiem" "\$NGINX_ENABLED\/\$NGINX_SITE_LINK"/.test(install) && /NGINX_SITE_LINK="exsiem\.conf"/.test(ifn("_apply_os_layout")),
      "the nginx site is linked into conf.d under a .conf name — the only names RHEL's nginx reads");
    ok(/is_rhel && \[\[ "\$link" == \/usr\/local\/bin\/\* \]\]/.test(ifn("_link_node_bin")),
      "a fallback Node.js is also linked into /usr/bin there (RHEL's sudo secure_path has no /usr/local/bin)");
    // `sudo exsiem-update` — the command every upgrade document gives — was
    // "command not found" on the first real host: sudo's secure_path there has
    // no /usr/local/bin.
    const linkFn = ifn("_rhel_link_helpers_for_sudo");
    // Read off what install.sh actually writes into the helper directory, not a
    // copy of the list: a new helper (exsiem-reset-password) must be linked too.
    const written = [...new Set([...install.matchAll(/"\$\{HELPER_BIN_DIR\}\/(exsiem-[a-z-]+)"/g)].map((m) => m[1]))];
    const linked = (/for h in ([^;]+); do/.exec(linkFn)?.[1] ?? "").trim().split(/\s+/);
    const unlinked = written.filter((h) => !linked.includes(h));
    ok(written.length >= 4 && unlinked.length === 0 && /link="\/usr\/bin\/\$h"/.test(linkFn),
      `every helper command is linked into /usr/bin there, where sudo looks  [${written.join(", ")}${unlinked.length ? `; not linked: ${unlinked.join(", ")}` : ""}]`);
    ok(/if \[\[ -e "\$link" \|\| -L "\$link" \]\]; then\n\s+print_warning[^\n]*\n\s+continue/.test(linkFn),
      "…never over a file of that name that is not ExSIEM's — it is left, and the full path is given");
    const mainFn = install.slice(install.lastIndexOf("\nmain() {"));
    ok(mainFn.indexOf("    create_update_script\n") > 0 && mainFn.indexOf("    _rhel_link_helpers_for_sudo\n") > mainFn.indexOf("    create_update_script\n"),
      "…and main() does it once the helpers exist");
    ok(/-L "\/usr\/bin\/\$_hl" && "\$\(readlink -- "\/usr\/bin\/\$_hl"\)" == "\/usr\/local\/bin\/\$_hl"/.test(uninstall),
      "uninstall.sh removes such a link only while it still points at ExSIEM's helper");
    // uninstall.sh
    ok(/_is_rhel; then\n\s+_remove_dependencies_rhel/.test(ufn("remove_dependencies")), "uninstall.sh --remove-deps takes a dnf path on this family");
    ok(!/\b(apt|apt-get|dpkg)\b/.test(ufn("_remove_dependencies_rhel")), "…which never calls apt");
    ok(/readlink -- "\$NGINX_CONFD_LINK"\)" == \/etc\/nginx\/sites-available\/exsiem/.test(ufn("remove_nginx_config")),
      "uninstall.sh removes conf.d/exsiem.conf only while it is still the installer's link");
  }

  // ───────────────────────────────────────────────────────────────────────────
  console.log("\n── 7. pg-tune.sh on a cluster configured inside its data directory ──");
  {
    ok(/PG_CONF="\$PG_DATA_RHEL\/postgresql\.conf"\n\s+PG_LAYOUT="rhel"/.test(pgTune), "it finds postgresql.conf in the data directory when /etc/postgresql has none");
    ok(/head -n1 "\$\(dirname "\$PG_CONF"\)\/PG_VERSION"/.test(pgTune), "…and reads the major version from PG_VERSION, since the path no longer carries it");
    ok(/PG_UNIT_DROPIN=\/etc\/systemd\/system\/postgresql\.service\.d/.test(pgTune), "the restart-on-crash drop-in goes on the plain postgresql.service there");
    ok(/enumvals[\s\S]{0,400}WAL_COMPRESSION="lz4"/.test(pgTune), "wal_compression is chosen from the values the running server lists, not assumed from the version");
    ok(!/grep -c [^\n]*\|\| echo 0\)/.test(pgTune.replace(/^\s*#.*$/gm, "")), "no count is built as `$(grep -c … || echo 0)` — that is \"0<newline>0\" when nothing matches");
    // The exact expression, executed against a config with no legacy block.
    const line = pgTune.split("\n").find((l) => l.startsWith("LEGACY_BLOCKS=")) ?? "";
    const conf = join(tmp, "postgresql.conf"); writeFileSync(conf, "max_connections = 100\n");
    const out = run(`PG_CONF="${conf}"\n${line}\nif [[ "\${LEGACY_BLOCKS:-0}" -gt 0 ]]; then echo legacy; else echo "clean:$LEGACY_BLOCKS"; fi 2>&1`);
    ok(out.trim() === "clean:0", `on a config with no legacy block the count is 0 and the test evaluates (${out.trim().slice(0, 80)})`);
    writeFileSync(conf, "# ExSIEM SIEM Performance Tuning\nshared_buffers = 30GB\n");
    ok(run(`PG_CONF="${conf}"\n${line}\necho "$LEGACY_BLOCKS"`).trim() === "1", "…and a legacy block is still counted");
  }

  // ───────────────────────────────────────────────────────────────────────────
  console.log("\n── 8. the lane that proves it, and the documents that promise it ──");
  {
    const supportedEl = [...(/local -a supported_el=\(([^)]*)\)/.exec(install)?.[1] ?? "").matchAll(/"(\d+)"/g)].map((m) => m[1]);
    ok(supportedEl.length > 0, `check_os's RHEL-family release list is readable (${supportedEl.join(", ") || "none"})`);
    const ids = /^\s+(rhel(?:\|[a-z]+)*)\)$/m.exec(ifn("check_os"))?.[1].split("|") ?? [];
    ok(ids.join("|") === "rhel|rocky|almalinux", `check_os accepts exactly rhel, rocky and almalinux by ID (${ids.join(", ")})`);

    const wfPath = ".github/workflows/installer-rhel.yml";
    ok(existsSync(join(ROOT, wfPath)), `${wfPath} exists`);
    const wf = existsSync(join(ROOT, wfPath)) ? read(wfPath) : "";
    for (const id of ["almalinux", "rocky"]) for (const major of supportedEl) {
      ok(new RegExp(`id: ${id}\\n\\s+major: "${major}"`).test(wf), `a virtual machine runs the installer on ${id} ${major}`);
    }
    for (const major of supportedEl) ok(wf.includes(`registry.access.redhat.com/ubi${major}/ubi`), `Red Hat's own UBI ${major} build runs it too (the ID=rhel path)`);
    const vmJob = wf.slice(wf.indexOf("\n  vm:"), wf.indexOf("\n  red-hat-ubi:"));
    const hostRuns = [...vmJob.matchAll(/^.*rhel-installed-host\.test\.sh (installed|uninstalled).*$/gm)].map((m) => m[0]);
    ok(hostRuns.length >= 5, `the VM job checks the host after install, after a reboot, after a re-run, after exsiem-update and after uninstall (${hostRuns.length} runs)`);
    ok(/sudo exsiem-update --source/.test(vmJob), "…and the update is the real exsiem-update, pointed at a tree the way a private-beta host is upgraded");
    ok(hostRuns.every((l) => /EXSIEM_EXPECT_SELINUX=enforcing EXSIEM_EXPECT_FIREWALLD=1/.test(l)),
      "…and every one REQUIRES SELinux enforcing and firewalld — a host with neither cannot pass");
    ok(/systemctl reboot/.test(vmJob) && /boot_id[\s\S]{0,900}did not actually reboot/.test(vmJob), "…including across a reboot, proved by a changed boot id");
    ok(/uninstall\.sh --force/.test(vmJob) && /rhel-installed-host\.test\.sh uninstalled/.test(vmJob), "…and after uninstall.sh");
    ok(/sha256sum/.test(vmJob) && /does not match the published checksum/.test(vmJob), "each cloud image is checked against the distribution's published checksum before it is booted");
    ok(/has no \/dev\/kvm[\s\S]{0,300}exit 1/.test(vmJob), "without KVM the job fails and says why — it does not pass unexercised");
    for (const p of ["install.sh", "uninstall.sh", "scripts/pg-tune.sh"]) ok(new RegExp(`^\\s+- ${p.replace(/[./]/g, "\\$&")}$`, "m").test(wf), `a change to ${p} on main runs the lane`);
    ok(!/rhel-installer\]/.test(wf), "the lane is not left listening on a development branch");
    const hostTest = read("tests/rhel-installed-host.test.sh");
    ok(/EXSIEM_EXPECT_SELINUX:-\}" == "enforcing"[\s\S]{0,200}ok \$\?/.test(hostTest) && /EXSIEM_EXPECT_FIREWALLD:-\}" == "1"[\s\S]{0,200}ok \$\?/.test(hostTest),
      "the host test turns 'not present here' into a failure when the lane says it must be present");

    for (const doc of ["README.md", "GETTING_STARTED.md", "DEPLOYMENT.md"]) {
      const text = read(doc);
      ok(/Red Hat Enterprise Linux/.test(text) && /Rocky Linux/.test(text) && /AlmaLinux/.test(text), `${doc} names Red Hat Enterprise Linux, Rocky Linux and AlmaLinux`);
      ok(supportedEl.every((m) => new RegExp(`(Linux|AlmaLinux|RHEL)[^.\\n]{0,80}\\b${m}\\b`).test(text)), `…with every release line check_os accepts (${supportedEl.join(", ")})`);
    }
    const readme = read("README.md");
    ok(/SELinux[^\n]{0,200}enforcing/i.test(readme) && /firewalld/.test(readme), "README says SELinux stays enforcing and firewalld is what gets configured");
    ok(/TimescaleDB[^\n]{0,200}(not installed|is not)[^\n]{0,200}(Red Hat|RHEL)|(Red Hat|RHEL)[^\n]{0,300}TimescaleDB/.test(readme), "…and that TimescaleDB is not installed on this family");
    ok(/subscription|registered/i.test(readme), "…and what was and was not exercised on a registered Red Hat host");
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

console.log(`\n  RHEL-family installer: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
console.log("✅ install.sh's RHEL-family path keeps its rules; the Installer on RHEL lane proves the install itself.");
