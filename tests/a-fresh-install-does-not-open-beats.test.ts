/** ExSIEM — release regression test. */
/**
 * A fresh install does not open the Beats listener (EXSIEM-108-001).
 *
 * The 2.1388.0 assessment's first finding, P1: a fresh install opened the
 * Beats/Lumberjack listener on 0.0.0.0:5044 with no token, client CA or
 * source-match control, and the boot SECURITY line was the only thing between
 * the host and any sender that could reach it. The code's default stays ON —
 * flipping it would stop every shipper on every existing install the moment
 * it upgraded, a silent loss — so the INSTALLER is where the default changes:
 *
 *   · a NEW .env gets BEATS_ENABLED=false unless --enable-beats was passed,
 *     which is the explicit acknowledgement the report asked for;
 *   · an upgrade keeps what the .env already said, and an .env that predates
 *     the line keeps the listener on, because it was on;
 *   · ufw opens 5044 only with --enable-beats, and the summary says which;
 *   · .env.example declares the switch as a first-run setting, so the
 *     first-run docs gate holds README, GETTING_STARTED, DEPLOYMENT and
 *     docs/CONFIGURATION.md to naming it.
 *
 * The block builder is EXECUTED here, lifted out of install.sh and run under
 * bash — a static pin of the text would not notice an inverted condition.
 *
 * Run: npx tsx tests/a-fresh-install-does-not-open-beats.test.ts   (no database)
 */
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
}
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");
const installSh = read("install.sh");

/** Lift one top-level function `name() { … }` out of install.sh. */
function liftFunction(name: string): string {
  const m = installSh.match(new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?^\\}\\n`, "m"));
  if (!m) throw new Error(`install.sh no longer defines ${name}()`);
  return m[0];
}
// The block takes its value from beats_enabled_value, the one decision the
// firewall shares with it (EXSIEM-109-015), so both are lifted.
const beatsBlockFn = liftFunction("beats_enabled_value") + liftFunction("beats_env_block");
const summaryFn = liftFunction("beats_summary_line");

/** Run the lifted builder and return the BEATS_ENABLED value it wrote, plus the whole block. */
function blockFor(preexisted: string, existing: string, flag: string): { value: string | null; text: string } {
  const r = spawnSync("bash", ["-c", `${beatsBlockFn}\nbeats_env_block "$1" "$2" "$3"`, "x", preexisted, existing, flag], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`beats_env_block failed: ${r.stderr}`);
  const line = r.stdout.split("\n").find((l) => /^BEATS_ENABLED=/.test(l));
  return { value: line ? line.slice("BEATS_ENABLED=".length) : null, text: r.stdout };
}

console.log("\n── the block builder, executed: a new install is off, the flag turns it on, an upgrade keeps its value ──");
let b = blockFor("false", "", "false");
ok(b.value === "false", `a NEW .env (nothing existed, no flag) gets BEATS_ENABLED=false  [got ${b.value}]`);
ok(/new install/.test(b.text) && /--enable-beats/.test(b.text), "…and the block says why, naming --enable-beats");
b = blockFor("false", "", "true");
ok(b.value === "true", `--enable-beats on a new install writes BEATS_ENABLED=true  [got ${b.value}]`);
ok(/--enable-beats was passed/.test(b.text), "…and the block records that the flag was the reason");
b = blockFor("true", "false", "false");
ok(b.value === "false", `an upgrade keeps an existing BEATS_ENABLED=false  [got ${b.value}]`);
b = blockFor("true", "true", "false");
ok(b.value === "true", `an upgrade keeps an existing BEATS_ENABLED=true  [got ${b.value}]`);
b = blockFor("true", "", "false");
ok(b.value === "true", `an .env that PREDATES the switch keeps the listener on (it was on): no silent loss on upgrade  [got ${b.value}]`);
ok(/predates the switch/.test(b.text), "…and the block says so");
b = blockFor("true", "false", "true");
ok(b.value === "true", "--enable-beats wins over an existing false (the operator just asked for it)");
b = blockFor("true", "yes", "false");
ok(b.value === "true", `a value that is neither true nor false is treated as the code default (on), not copied  [got ${b.value}]`);
ok(/accepts events from ANY sender/.test(b.text) && /BEATS_SHARED_TOKEN/.test(b.text) && /BEATS_TLS_CLIENT_CA/.test(b.text) && /BEATS_REQUIRE_SOURCE_MATCH/.test(b.text),
  "every block names the exposure and the three controls that close it");
ok((b.text.match(/^BEATS_ENABLED=/gm) ?? []).length === 1 && !/^#\s*BEATS_ENABLED=/m.test(b.text),
  "exactly one BEATS_ENABLED= line, and no commented-out second one for the first-run gate to misread");

console.log("\n── the summary line, executed against a written .env ──");
const dir = mkdtempSync(join(tmpdir(), "exsiem-beats-gate-"));
try {
  const summary = (envText: string | null) => {
    if (envText != null) writeFileSync(join(dir, ".env"), envText); else rmSync(join(dir, ".env"), { force: true });
    const r = spawnSync("bash", ["-c", `INSTALL_DIR="$1"\n${summaryFn}\nbeats_summary_line 10.0.0.5`, "x", dir], { encoding: "utf8" });
    return r.stdout.trim();
  };
  ok(/^off — set BEATS_ENABLED=true/.test(summary("BEATS_ENABLED=false\n")), "BEATS_ENABLED=false → the summary says off and how to turn it on");
  ok(/^TCP 10\.0\.0\.5:5044 — accepts ANY sender/.test(summary("BEATS_ENABLED=true\n")), "BEATS_ENABLED=true → the summary names the port and the exposure");
  ok(/^off/.test(summary(null)), "no .env at all → off, never a throw");
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log("\n── install.sh wiring: the flag, the three app-node .env files, the firewall, the summary ──");
ok(/^ENABLE_BEATS=false\s/m.test(installSh), "ENABLE_BEATS defaults to false");
ok(/--enable-beats\)\s+ENABLE_BEATS=true;\s+shift ;;/.test(installSh), "--enable-beats is parsed");
ok(/echo "  --enable-beats\s+Turn the Beats/.test(installSh), "--help describes --enable-beats");
ok(/_beats_env_block=\$\(beats_env_block "\$_env_preexisted" "\$\{existing_beats_enabled:-\}" "\$ENABLE_BEATS"\)/.test(installSh), "the block is built from: did a .env exist, what it said, was the flag passed");
ok(/existing_beats_enabled=\$\(grep '\^BEATS_ENABLED=' +"\$INSTALL_DIR\/\.env"/.test(installSh) && /_env_preexisted=true/.test(installSh), "an existing .env's BEATS_ENABLED is read before the file is rewritten");
// Each `cat > "$INSTALL_DIR/.env" <<EOF … EOF` heredoc, with the mode it writes.
const heredocs = [...installSh.matchAll(/cat > "\$INSTALL_DIR\/\.env" <<EOF\n([\s\S]*?)\nEOF\n/g)].map((m) => m[1]);
const modeOf = (t: string) => t.match(/^EXSIEM_MODE=(\w+)/m)?.[1] ?? "?";
ok(heredocs.length === 4, `four .env heredocs in install.sh (standalone, manager, ingest, database)  [found ${heredocs.length}: ${heredocs.map(modeOf).join(", ")}]`);
for (const mode of ["standalone", "manager", "ingest"]) {
  const t = heredocs.find((h) => modeOf(h) === mode);
  ok(t != null && t.includes("${_beats_env_block}"), `the ${mode} .env carries the Beats block`);
}
const dbEnv = heredocs.find((h) => modeOf(h) === "database");
ok(dbEnv != null && !dbEnv.includes("${_beats_env_block}"), "the database node's .env does not (no Node app runs there)");
// The branch that opens it; what happens to an existing rule on a re-run is
// tests/the-beats-firewall-rule-follows-the-beats-setting.test.ts (EXSIEM-109-015).
ok(/if \[\[ "\$ENABLE_BEATS" == "true" \]\]; then\n\s+ufw allow 5044\/tcp >\/dev\/null; _beats_ufw="5044\/tcp"\n/.test(installSh)
  && (installSh.match(/ufw allow 5044\/tcp >\/dev\/null/g) ?? []).length === 1, "ufw opens 5044 only with --enable-beats");
ok(/printf '%s\\n' "\$_ngx_profile" 5514\/udp 5514\/tcp "\$_beats_ufw";/.test(installSh), "…and records it in the rules marker so uninstall closes exactly that (quoted: empty when off, and the marker pipeline drops the blank line)");
ok(!/^\s*ufw allow 5044\/tcp\s*>\/dev\/null\s*$/m.test(installSh), "no unconditional `ufw allow 5044`");
ok(/print_warning "Beats 5044 is open too \(--enable-beats\)/.test(installSh), "with the flag, the firewall step warns about the open listener the way it does for syslog");
const uninstallSh = read("uninstall.sh");
const replay = uninstallSh.match(/while IFS= read -r _rule; do[\s\S]*?done < "\$_marker"/)?.[0] ?? "";
ok(/5044\/tcp\)[\s\S]*?(ufw delete allow|_ufw_delete) 5044\/tcp/.test(replay) && /_ufw_delete\(\) \{[\s\S]*?ufw delete allow "\$@"/.test(uninstallSh), "uninstall.sh closes a recorded 5044/tcp when it replays the installer's marker (paired lifecycle: what --enable-beats opened, uninstall closes)");
const fixedList = uninstallSh.match(/local -a exsiem_only_rules=\(([\s\S]*?)\)/)?.[1] ?? "";
ok(fixedList.includes("5514/udp") && !fixedList.includes("5044"), "…and only from the record: 5044 is Logstash's port too, so the fixed list of ExSIEM-only rules never guesses it");
ok((installSh.match(/beats_summary_line "\$ip"/g) ?? []).length === 3, "all three install summaries carry the Beats line (ingest node, standalone/manager, first steps)");

console.log("\n── .env.example and the docs ──");
const envExample = read(".env.example");
const section = envExample.match(/^# ── Beats \(Filebeat \/ Winlogbeat\) listener \[first-run\] ─+\n([\s\S]*?)(?=^# ── )/m)?.[1] ?? "";
ok(section !== "", ".env.example has a Beats section tagged [first-run]");
ok(/^BEATS_ENABLED=false$/m.test(section), "…declaring BEATS_ENABLED=false");
ok(!/^#?\s*BEATS_(SHARED_TOKEN|TLS_CLIENT_CA|REQUIRE_SOURCE_MATCH|PORT|BIND)=/m.test(section), "…and only that switch as a first-run setting (the controls are named, not declared)");
ok(/predates this line keeps its/.test(section), "…and it says an .env without the line keeps its Beats ingest");
const cfg = read("docs/CONFIGURATION.md");
ok(/\| `BEATS_ENABLED` \| `true` in the code; \*\*`false` in a new `\.env`\*\* \|/.test(cfg), "docs/CONFIGURATION.md's BEATS_ENABLED row states both defaults");
for (const doc of ["README.md", "GETTING_STARTED.md", "DEPLOYMENT.md"]) {
  const t = read(doc);
  ok(/BEATS_ENABLED=false/.test(t) && /--enable-beats/.test(t), `${doc} says a fresh install writes BEATS_ENABLED=false and names --enable-beats`);
}
ok(/ingest\.beats\.enabled` \(`BEATS_ENABLED`\) defaults to `true`/.test(read("DEPLOYMENT.md")), "DEPLOYMENT.md says the Helm chart's own default is still on (deliberate, documented)");
ok(/BEATS_ENABLED !== "false"/.test(read("server/beatsReceiver.ts")), "the code's default is unchanged (on when the variable is absent) — the installer is where the default moved");
ok(read(".github/workflows/ci.yml").includes("tests/a-fresh-install-does-not-open-beats.test.ts"), "wired into ci.yml");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  A fresh install does not open the Beats listener: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { for (const f of fails) console.log("  - " + f); process.exit(1); }
