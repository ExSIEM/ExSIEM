/** ExSIEM — release regression test. */
/**
 * The installer's UFW rule for Beats (5044/tcp) follows the BEATS_ENABLED the
 * same run writes (EXSIEM-109-015).
 *
 * WHAT WAS WRONG. install_nginx runs before create_env_config, and it decided
 * the firewall from the --enable-beats flag alone, while the .env decision is
 * made later from the flag AND the existing .env. Reproduced on main 087584c3
 * by executing install.sh's own install_nginx with a stub ufw: after an earlier
 * `--enable-beats` run had opened and recorded 5044/tcp, a re-run with
 * BEATS_ENABLED=false in .env wrote BEATS_ENABLED=false and left 5044/tcp OPEN
 * and still recorded — an open port for a listener that is off, which is
 * exactly what EXSIEM-108-001 closed for fresh installs.
 *
 * THE POLICY THIS PINS (decided, and documented in docs/CONFIGURATION.md → Beats):
 *   · the effective setting is resolved BEFORE the firewall work, by the same
 *     function the .env block uses (beats_enabled_value);
 *   · 5044/tcp is OPENED only on --enable-beats, the explicit acknowledgement;
 *   · an upgrade that keeps BEATS_ENABLED=true without the flag does NOT open it
 *     — the operator may have scoped 5044 to their shippers, and an .env that
 *     predates the line counts as on — it warns instead, unless some rule
 *     already admits 5044;
 *   · when Beats ends up OFF, the rule is CLOSED if this installer recorded it,
 *     and dropped from the record — exactly that rule, never an operator's;
 *   · while Beats stays on, a rule the installer recorded stays open and
 *     recorded, so uninstall.sh still closes it.
 *
 * Every case EXECUTES install.sh's own functions (lifted verbatim) under set -e,
 * with a ufw stub that records every call.
 *
 * Run: npx tsx tests/the-beats-firewall-rule-follows-the-beats-setting.test.ts   (no database, no root)
 */
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const install = readFileSync(join(ROOT, "install.sh"), "utf8");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

/** One top-level `name() { … }` out of install.sh, verbatim; "" when absent. */
const lift = (name: string): string => install.match(new RegExp(`^${name}\\(\\) \\{\\n[\\s\\S]*?^\\}\\n`, "m"))?.[0] ?? "";

const work = mkdtempSync(join(tmpdir(), "exsiem-beats-ufw-"));
const bin = join(work, "bin");
mkdirSync(bin);
// A ufw that keeps its rules in a file and logs every call it gets.
writeFileSync(join(bin, "ufw"), [
  "#!/usr/bin/env bash",
  'echo "$*" >> "$UFW_CALLS"',
  'touch "$UFW_STATE"',
  'case "$1" in',
  '  status) echo "Status: active"; sed "s/$/ ALLOW Anywhere/" "$UFW_STATE" ;;',
  '  allow)  shift; grep -qxF "$*" "$UFW_STATE" || echo "$*" >> "$UFW_STATE" ;;',
  '  delete) shift; [[ "$1" == allow ]] && shift; grep -vxF "$*" "$UFW_STATE" > "$UFW_STATE.n"; mv "$UFW_STATE.n" "$UFW_STATE" ;;',
  "esac",
].join("\n"));
writeFileSync(join(bin, "pgrep"), "#!/bin/sh\nexit 0\n");
chmodSync(join(bin, "ufw"), 0o755); chmodSync(join(bin, "pgrep"), 0o755);

interface Run { out: string; state: string[]; marker: string[] | null; calls: string[]; envWrites: string; err?: string }
let n = 0;
/** Run install.sh's install_nginx once, as `create_env_config` would follow it. */
function run(opts: { env?: string | null; flag: boolean; marker?: string[]; ufw?: string[] }): Run {
  const d = join(work, `case-${++n}`);
  mkdirSync(join(d, "opt"), { recursive: true }); mkdirSync(join(d, "etc"));
  if (opts.env != null) writeFileSync(join(d, "opt", ".env"), opts.env);
  if (opts.marker) writeFileSync(join(d, "etc", "installer-ufw-rules"), opts.marker.join("\n") + "\n");
  if (opts.ufw) writeFileSync(join(d, "ufw.state"), opts.ufw.join("\n") + "\n");
  const script = join(d, "h.sh");
  writeFileSync(script, [
    "set -e",
    'print_step(){ :; }; print_status(){ echo "[..] $*"; }; print_success(){ :; }; print_warning(){ echo "[WARN] $*"; }; print_error(){ echo "[ERR] $*"; }; log(){ :; }',
    "_apt_install_or_die(){ :; }; is_rhel(){ return 1; }; svc_start(){ :; }; svc_enable(){ :; }",
    'NGINX_AVAILABLE="$PWD/ngx-available"; NGINX_ENABLED="$PWD/ngx-enabled"',
    lift("beats_enabled_value"), lift("effective_beats_enabled"), lift("beats_env_block"), lift("install_nginx"),
    "install_nginx",
    // The .env decision create_env_config makes from the same file:
    'pre=false; ex=""; if [[ -f "$INSTALL_DIR/.env" ]]; then pre=true; ex=$(grep "^BEATS_ENABLED=" "$INSTALL_DIR/.env" | cut -d= -f2- | head -1 | tr -d "[:space:]"); fi',
    'echo "__ENV__ $(beats_env_block "$pre" "$ex" "$ENABLE_BEATS" | grep "^BEATS_ENABLED=")"',
  ].join("\n"));
  const env = {
    PATH: `${bin}:${process.env.PATH}`, UFW_STATE: join(d, "ufw.state"), UFW_CALLS: join(d, "ufw.calls"),
    INSTALL_DIR: join(d, "opt"), UFW_RULES_MARKER: join(d, "etc", "installer-ufw-rules"),
    ENABLE_BEATS: opts.flag ? "true" : "false", TRANSPORT_MODE: "tls", APP_PORT: "5000",
  };
  const lines = (p: string) => (existsSync(p) ? readFileSync(p, "utf8").split("\n").filter(Boolean) : []);
  let out: string, err: string | undefined;
  try { out = execFileSync("bash", [script], { encoding: "utf8", env, stdio: ["ignore", "pipe", "pipe"] }); }
  catch (e: any) { err = `${e.stdout ?? ""}${e.stderr ?? ""}` || String(e); out = e.stdout ?? ""; }
  const markerPath = join(d, "etc", "installer-ufw-rules");
  return {
    out, err, state: lines(join(d, "ufw.state")), calls: lines(join(d, "ufw.calls")),
    marker: existsSync(markerPath) ? lines(markerPath) : null,
    envWrites: (out.match(/^__ENV__ BEATS_ENABLED=(\w+)/m) || [])[1] ?? "?",
  };
}
const open = (r: Run) => r.state.includes("5044/tcp");
const recorded = (r: Run) => (r.marker ?? []).includes("5044/tcp");
const BASE = ["Nginx Full", "5514/tcp", "5514/udp"];
const SCOPED = "from 10.0.0.0/8 to any port 5044 proto tcp";

console.log("\n── 0. install.sh's functions are there to execute ──");
for (const f of ["beats_enabled_value", "effective_beats_enabled", "beats_env_block", "install_nginx"]) ok(lift(f) !== "", `install.sh defines ${f}()`);

console.log("\n── 1. fresh install ──");
{
  const r = run({ env: null, flag: false });
  ok(!r.err && r.envWrites === "false" && !open(r) && !recorded(r), `no flag: .env says false, 5044 is not opened and not recorded  [env ${r.envWrites}; ufw ${r.state.join(", ")}]${r.err ? ` ERR ${r.err}` : ""}`);
  const f = run({ env: null, flag: true });
  ok(f.envWrites === "true" && open(f) && recorded(f), `--enable-beats: .env says true, 5044 is opened and recorded  [env ${f.envWrites}; marker ${f.marker?.join(", ")}]`);
  ok(/Beats 5044 is open too/.test(f.out), "…and the firewall step warns that it accepts ANY sender until a control is set");
}

console.log("\n── 2. an upgrade that keeps Beats on, without the flag ──");
{
  const r = run({ env: "BEATS_ENABLED=true\n", flag: false });
  ok(r.envWrites === "true" && !open(r) && !recorded(r) && !r.calls.some((c) => /5044/.test(c) && /^allow/.test(c)),
    `.env keeps true; 5044 is NOT opened to the world behind the operator's back  [calls: ${r.calls.join(" | ")}]`);
  ok(/Beats is on in .*BEATS_ENABLED=true.* no firewall rule admits 5044/.test(r.out) && /ufw allow from <cidr> to any port 5044 proto tcp/.test(r.out),
    "…and it says so, with the scoped rule to add or --enable-beats");
  const p = run({ env: "SESSION_SECRET=x\n", flag: false });
  ok(p.envWrites === "true" && !open(p), `an .env that predates the line counts as on, and 5044 is still not opened for it  [env ${p.envWrites}]`);
  const s = run({ env: "BEATS_ENABLED=true\n", flag: false, ufw: [...BASE, SCOPED] });
  ok(s.state.includes(SCOPED) && !open(s) && !/no firewall rule admits 5044/.test(s.out),
    "with the operator's own scoped 5044 rule in place: left exactly as it is, and no warning");
}

console.log("\n── 3. Beats was on (installer-opened), now off ──");
{
  const r = run({ env: "BEATS_ENABLED=false\n", flag: false, marker: [...BASE, "5044/tcp"], ufw: [...BASE, "5044/tcp"] });
  ok(r.envWrites === "false" && !open(r), `.env says false, and the 5044/tcp the installer opened is closed  [ufw ${r.state.join(", ")}]`);
  ok(r.calls.filter((c) => c.startsWith("delete")).join("|") === "delete allow 5044/tcp", `…by deleting exactly that rule and nothing else  [deletes: ${r.calls.filter((c) => c.startsWith("delete")).join(" | ")}]`);
  ok(!recorded(r) && BASE.every((b) => (r.marker ?? []).includes(b)), `…and it leaves the record, which keeps every other entry  [marker ${r.marker?.join(", ")}]`);
  ok(/closed 5044\/tcp — Beats is off/.test(r.out), "…and says it closed it");
  const o = run({ env: "BEATS_ENABLED=false\n", flag: false, marker: BASE, ufw: [...BASE, SCOPED, "5044/tcp"] });
  ok(o.state.includes(SCOPED) && o.state.includes("5044/tcp") && !o.calls.some((c) => c.startsWith("delete")),
    "Beats off but 5044 rules the installer never recorded (an operator's own): nothing is deleted");
}

console.log("\n── 4. Beats was on (installer-opened) and stays on ──");
{
  const r = run({ env: "BEATS_ENABLED=true\n", flag: false, marker: [...BASE, "5044/tcp"], ufw: [...BASE, "5044/tcp"] });
  ok(r.envWrites === "true" && open(r) && recorded(r) && !r.calls.some((c) => c.startsWith("delete")),
    "an upgrade without the flag keeps the rule it opened, open and recorded (so uninstall still closes it)");
  ok(/Beats 5044 is open too/.test(r.out), "…and still warns about the open listener");
  const again = run({ env: "BEATS_ENABLED=true\n", flag: true, marker: [...BASE, "5044/tcp"], ufw: [...BASE, "5044/tcp"] });
  ok((again.marker ?? []).filter((l) => l === "5044/tcp").length === 1, "a second --enable-beats records it once");
}

console.log("\n── 5. the firewall and the .env decide from one function ──");
{
  // Every combination of (an .env existed, what it said, the flag): the value
  // install_nginx acted on is the value create_env_config writes.
  let agree = 0, total = 0;
  for (const envText of [null, "SESSION_SECRET=x\n", "BEATS_ENABLED=true\n", "BEATS_ENABLED=false\n", "BEATS_ENABLED=yes\n", "BEATS_ENABLED= true \n"]) {
    for (const flag of [false, true]) {
      total++;
      const r = run({ env: envText, flag, marker: [...BASE, "5044/tcp"], ufw: [...BASE, "5044/tcp"] });
      // With a recorded rule, "open afterwards" is exactly "Beats on".
      if ((r.envWrites === "true") === open(r)) agree++;
      else console.log(`    disagree: env=${JSON.stringify(envText)} flag=${flag} → .env ${r.envWrites}, ufw ${open(r) ? "open" : "closed"}`);
    }
  }
  ok(agree === total, `${agree}/${total} combinations: with the installer's rule recorded, 5044 ends open exactly when the .env says true`);
  const nginx = lift("install_nginx");
  ok(/_beats_on=\$\(effective_beats_enabled\)/.test(nginx), "install_nginx asks effective_beats_enabled, not the flag alone");
  ok(/value=\$\(beats_enabled_value "\$preexisted" "\$existing" "\$flag"\)/.test(lift("beats_env_block")) && /beats_enabled_value "\$preexisted" "\$existing" "\$ENABLE_BEATS"/.test(lift("effective_beats_enabled")),
    "…and the .env block and the firewall both call beats_enabled_value");
  const allows = (nginx.match(/ufw allow 5044\/tcp/g) || []).length;
  ok(allows === 1 && /if \[\[ "\$ENABLE_BEATS" == "true" \]\]; then\n\s+ufw allow 5044\/tcp >\/dev\/null; _beats_ufw="5044\/tcp"/.test(nginx),
    `5044 is opened in exactly one place, under --enable-beats  [${allows}]`);
  const main = lift("main");
  ok(main.indexOf("install_nginx") > 0 && main.indexOf("install_nginx") < main.indexOf("create_env_config"),
    "install_nginx still runs before create_env_config — which is why the decision is resolved, not read from the new .env");
}

try { rmSync(work, { recursive: true, force: true }); } catch { /* best effort */ }
console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
