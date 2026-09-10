/**
 * Linux/macOS/Windows installer hardening — found by RUNNING the installer, not
 * by reading it.
 *
 * Two defects, both fixed here, both invisible to every existing installer test
 * because those assert on what the script CONTAINS rather than on what it does
 * when a download misbehaves.
 *
 * 1. CHECKSUM VERIFICATION FAILED OPEN.
 *    The Node runtime is downloaded, unpacked, and then run as root (systemd) or
 *    SYSTEM (scheduled task), so "unverified" means "attacker-supplied" for
 *    anyone able to influence the download — a plain-http install, a proxy, or
 *    the ExSIEM server's own /downloads/node path. Verification was skipped
 *    entirely in two cases:
 *      a. SHASUMS256.txt could not be fetched (the shell guarded the whole block
 *         on a successful fetch; PowerShell swallowed the failure in a catch).
 *      b. SHASUMS256.txt was fetched but carried NO LINE for this tarball, so
 *         the wanted hash was empty — and `-n "$want" && "$want" != "$got"` is
 *         FALSE when $want is empty. Deleting one line from a checksum file
 *         disabled the check, which is far easier than forging a SHA-256.
 *    Reproduced live: a server answering 200 with a wrong body (a SPA catch-all,
 *    a captive portal, a proxy error page) drove case (b) and the installer
 *    proceeded to untar the response.
 *
 * 2. tlsVerify WAS BAKED AT GENERATION TIME IN THE BOOTSTRAP SCRIPT.
 *    The one-line installer takes its server URL from --url at RUN time, but
 *    tlsVerify was computed from the generation-time default. A script generated
 *    while the server was reached over http baked tlsVerify=false; an operator
 *    who then pointed it at the real https endpoint got an agent that skipped
 *    certificate verification on every request while carrying a fleet
 *    enrollment token.
 *
 * Standalone: npx tsx tests/agent-installer-linux-hardening.test.ts
 */

import { generateInstaller } from "../server/agentInstaller";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

const linux = generateInstaller("linux", { agentName: "a", apiKey: "exs_k", baseUrl: "https://s.example.com" }, []).body.toString();
const mac = generateInstaller("macos", { agentName: "a", apiKey: "exs_k", baseUrl: "https://s.example.com" }, []).body.toString();
const win = generateInstaller("windows-ps1", { agentName: "a", apiKey: "exs_k", baseUrl: "https://s.example.com" }, []).body.toString();
const boot = generateInstaller("linux", { agentName: "fleet", bootstrap: true, baseUrl: "https://s.example.com" }, []).body.toString();
const bootHttp = generateInstaller("linux", { agentName: "fleet", bootstrap: true, baseUrl: "http://10.0.0.5:5000" }, []).body.toString();

console.log("═══════════════════════════════════════════════════════════════");
console.log("  Installer hardening — Node verification and bootstrap TLS");
console.log("═══════════════════════════════════════════════════════════════");

// ── 1. Checksum verification fails CLOSED ────────────────────────────────────
section("Node checksum verification fails closed (Linux)");
ok(/carries no entry for .* refusing to install an unverified Node/i.test(linux),
  "a SHASUMS256.txt with no entry for this tarball aborts the install");
ok(/Could not fetch SHASUMS256\.txt/.test(linux),
  "a SHASUMS256.txt that cannot be fetched aborts the install");
ok(!/\[ -n "\$want" \] && \[ "\$want" != "\$got" \]/.test(linux),
  "the fail-open test (-n want AND want != got) is gone");
ok(/if \[ -z "\$want" \]/.test(linux),
  "an empty wanted hash is now an explicit hard failure");
ok(/checksum mismatch/.test(linux), "a genuine mismatch still aborts");

section("…and on macOS");
ok(/carries no entry for .* refusing to install an unverified Node/i.test(mac),
  "macOS aborts on a missing checksum entry");
ok(/Could not fetch SHASUMS256\.txt/.test(mac), "macOS aborts when the checksum file is unfetchable");
ok(!/\[ -n "\$want" \] && \[ "\$want" != "\$got" \]/.test(mac), "macOS fail-open test is gone");

section("…and on Windows");
ok(/carries no entry for .* refusing to install an unverified Node/i.test(win),
  "Windows aborts on a missing checksum entry");
ok(/Refusing to install an unverified Node runtime that would run as SYSTEM/.test(win),
  "Windows aborts when the checksum file is unfetchable");
ok(!/if \(\$line\) \{/.test(win),
  "the `if ($line)` skip is gone — a missing line no longer means 'no check'");
ok(!/if \("\$_" -like "\*checksum mismatch\*"\) \{ throw \}/.test(win),
  "the catch that swallowed every non-mismatch error is gone");

// ── 2. Bootstrap tlsVerify follows the RUNTIME url ───────────────────────────
section("bootstrap tlsVerify is decided at run time, not at generation time");
ok(/TLS_VERIFY=true/.test(boot) && /TLS_VERIFY=false/.test(boot),
  "the script derives TLS_VERIFY from the URL in force");
ok(/"tlsVerify": \$TLS_VERIFY/.test(boot),
  "the config writes the runtime variable, not a baked literal");
ok(!/"tlsVerify": (true|false)/.test(boot),
  "no baked boolean survives in the bootstrap script");
// The dangerous direction: generated from an http server, then pointed at https.
ok(/"tlsVerify": \$TLS_VERIFY/.test(bootHttp),
  "a script generated from an http server still decides at run time (the unsafe case)");
ok(!/"tlsVerify": false/.test(bootHttp),
  "…so it cannot bake tlsVerify=false into an install that ends up on https");
// A per-agent (non-bootstrap) installer USED to have a fixed URL, so baking the
// boolean was correct there. It no longer does: the address is not a credential
// and `--url` re-points a downloaded installer, which is how an operator repairs
// one generated from the wrong address without regenerating it. The moment the
// URL can change at run time, a baked literal is the same unsafe case this
// section already pins for the bootstrap script — generated over http, pointed
// at https, certificate verification silently off.
ok(/"tlsVerify": \$TLS_VERIFY/.test(linux),
  "a per-agent installer derives tlsVerify at run time too, because --url can change the scheme");
ok(!/"tlsVerify": (true|false)/.test(linux),
  "…so no baked boolean survives there either");
const linuxHttp = generateInstaller("linux", { agentName: "a", apiKey: "exs_k", baseUrl: "http://10.0.0.5:5000" }, []).body.toString();
ok(/"tlsVerify": \$TLS_VERIFY/.test(linuxHttp) && !/"tlsVerify": false/.test(linuxHttp),
  "…including one generated over http and later re-pointed at https with --url");

// ── The bootstrap script carries no credential ───────────────────────────────
section("the unauthenticated bootstrap script carries no secret");
const secretish = boot.split("\n").filter((l) =>
  /exse_[0-9a-f]{8}|exs_[0-9a-f]{8}/.test(l));
ok(secretish.length === 0,
  `no credential-shaped literal appears in the served script (found ${secretish.length})`);
ok(/--token/.test(boot) && /EXSIEM_ENROLL_TOKEN/.test(boot),
  "it collects its token from a flag or the environment instead");

console.log("\n═══════════════════════════════════════════════════════════════");
console.log(`  Installer hardening tests: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════════════════");
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
console.log("✅ Node downloads verify or abort; bootstrap TLS follows the real URL.");
