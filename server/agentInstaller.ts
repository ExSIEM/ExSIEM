/**
 * Per-OS installer generators for the ExSIEM endpoint agent.
 *
 * Each generator produces a ready-to-run installer with the target agent's
 * server URL and API key baked in, so an operator can download it from the
 * Agents page and run it with no manual configuration. The plaintext key is
 * only ever written into the returned file body (served over an
 * admin-authenticated, no-store response) — never placed in a URL.
 *
 * Script installers (sh / command / ps1) fetch the agent runtime files from
 * the server's /downloads/agent/ path; the Debian package embeds them.
 *
 * Pure string/Buffer templating plus a tiny ar+tar+gzip writer for the .deb —
 * no new dependencies (Node's zlib is built in).
 *
 * #StumpIndustriesLLC;)
 */

import { rootCertificates as tlsRootCertificates } from "tls";
import { gzipSync } from "zlib";
import { bakeMsiProperties, msiPassesServerTrust, windowsMsiCapability, MSI_CONTENT_TYPE } from "./agentMsi";
import { agentSigningPublicKeyBase64, isEd25519PublicKeyBase64 } from "./agentSigning";
import { caPemToBase64List, type ServerTrust } from "./lib/serverTrustAnchor";
import { buildMacPkg, PKG_CONTENT_TYPE, PKG_DOWNLOAD_FILENAME } from "./agentPkg";

// The canonical agent runtime version. MUST match AGENT_VERSION in
// agent/exsiem-agent.js — the signed self-upgrade version endpoint
// (GET /api/agents/version) advertises this and agents semver-compare it.
export const AGENT_VERSION = "1.29.10";
// Every local module the agent entry point can reach, transitively.
//
// THIS LIST IS NOT DOCUMENTATION — it is the shipping manifest. Every generated
// installer (Linux, macOS, Windows, Docker, Debian) copies exactly these files,
// so a module missing here is a module missing on every endpoint, and because
// exsiem-agent.js requires its collectors at TOP LEVEL the agent does not
// degrade: it exits immediately with MODULE_NOT_FOUND and never registers.
//
// That is not hypothetical. exsiem-aiclient.js, exsiem-multiline.js and
// exsiem-otlp.js were absent here while being required unconditionally at
// exsiem-agent.js:49, :1291 and :55 — so every installer this server generated
// produced an agent that could not start. The installer tests passed throughout,
// because they checked that generated artifacts contain everything in THIS list
// and the list was itself the thing that was wrong.
//
// tests/agent-runtime-closure.test.ts now parses the real require()/import()
// graph from agent/exsiem-agent.js and fails if it is not exactly this set, so
// adding a collector without shipping it can no longer reach a release.
export const RUNTIME_JS = ["exsiem-agent.js", "exsiem-sca.js", "exsiem-inventory.js", "exsiem-deps.js", "exsiem-schedule.js", "exsiem-spool.js", "exsiem-rootcheck.js", "exsiem-whodata.js", "exsiem-regfim.js", "exsiem-actions.js", "exsiem-threatscan.js", "exsiem-predetect.js", "exsiem-netmon.js", "exsiem-container.js", "exsiem-selfupdate.js", "exsiem-selfprotect.js", "exsiem-livequery.js", "exsiem-mtls.js", "exsiem-logpipe.js", "exsiem-cloudmeta.js", "exsiem-proctree.js", "exsiem-credguard.js", "exsiem-persist.js", "exsiem-identity.js", "exsiem-winlog.js", "exsiem-oslog.js", "exsiem-budget.js", "exsiem-fimwatch.js", "exsiem-usbmon.js", "exsiem-decoy.js", "exsiem-statusfile.js", "exsiem-fwmon.js", "exsiem-kmod.js", "exsiem-dnsmon.js", "exsiem-cryptomine.js", "exsiem-ktelemetry.js", "exsiem-ktelfetch.js", "exsiem-aiclient.js", "exsiem-multiline.js", "exsiem-otlp.js", "exsiem-proxy.js", "exsiem-watchdog.js", "exsiem-files.js", "exsiem-persist-remove.js", "exsiem-hostfiles.js", "exsiem-tailstate.js", "exsiem-agent-collect.js", "exsiem-keypin.js", "exsiem-winsys.js", "exsiem-console.js"];

/**
 * The stable bootstrap the service manager runs (agent/exsiem-boot.js). It
 * counts a boot under an armed upgrade marker BEFORE the runtime loads and
 * restores the backup when the upgraded runtime cannot even load — the case the
 * runtime's own guard (exsiem-selfupdate.js onStartup) never reaches (2.1402.0
 * audit AGT-07). Installed beside RUNTIME_JS by every installer, but NOT in
 * RUNTIME_JS: the signed self-upgrade manifest is built from RUNTIME_JS, and an
 * upgrade must never be able to replace the code that rolls it back.
 */
export const BOOTSTRAP_JS = "exsiem-boot.js";
/** Every .js file an installer puts in the install dir: the bootstrap and the runtime. */
export const INSTALLED_JS: readonly string[] = [BOOTSTRAP_JS, ...RUNTIME_JS];
// Three Windows variants, in the order the Agents page offers them:
//
//   "windows-exe"  ExSIEMAgent.exe — the default. One self-contained file this
//                  server builds itself (server/agentExe.ts), depending on
//                  nothing that can be missing on a customer's box.
//   "windows"      ExSIEMAgent.msi — for GPO/SCCM rollouts that require a
//                  Windows Installer package. Needs a CI-built package cached
//                  here and msitools to customise it.
//   "windows-ps1"  the PowerShell script: the readable version, and what the
//                  route serves when the MSI cannot be produced.
export type InstallerOs = "windows-exe" | "windows" | "windows-ps1" | "linux" | "debian" | "macos" | "macos-pkg" | "docker";

// Exported so tests assert against the real constant. A test carrying its own
// copy of this string would keep passing if the policy were renamed here and
// only some installers updated — which is the exact class of drift that left
// Docker shipping an empty sca-policies/ directory.
//
// The policy is PER-OS. It used to be one constant, and the Windows installer
// downloaded the Linux baseline onto Windows — a policy whose every rule reads
// /etc or shells out to `stat`. Nine checks aimed at a host that has none of
// them. Pick by target, and ship the whole set in packages that carry files.
export const RUNTIME_POLICY = "sca-policies/linux-baseline.json";
export const RUNTIME_POLICY_WINDOWS = "sca-policies/windows-baseline.json";

/** Every policy file the server must be able to serve from /downloads/agent/. */
export const RUNTIME_POLICIES = [RUNTIME_POLICY, RUNTIME_POLICY_WINDOWS];

/**
 * The policy an installer for `os` should provision. Both Windows variants —
 * the MSI and the PowerShell script — get the Windows baseline; every other
 * target is a POSIX host and gets the Linux one. Keyed on the HOST the
 * installer lands on, not the packaging format: when "windows-ps1" was split
 * out of "windows" this compared the format name and quietly handed the
 * script the Linux policy again, the exact defect the per-OS split fixed.
 * Also the default the agent itself falls back to — see scaPolicies in
 * agent/exsiem-agent.js, which makes the same choice from process.platform.
 */
export function runtimePolicyFor(os: InstallerOs): string {
  return os === "windows" || os === "windows-ps1" || os === "windows-exe" ? RUNTIME_POLICY_WINDOWS : RUNTIME_POLICY;
}

/**
 * The server's agent signing PUBLIC key (server/agentSigning.ts), baked into
 * every generated agent-config.json as `serverSigningKey` so a fresh install
 * verifies upgrade manifests, add-on manifests and actions from its first poll
 * without trusting the first contact. Null — with one warning — only when this
 * server cannot derive a key (no master secret), in which case the agent pins
 * the key the server offers on first contact instead. Never throws: a missing
 * key must not stop an installer from being generated. The value is validated
 * as a canonical Ed25519 SPKI base64 string before it goes near a heredoc, a
 * PowerShell string or a YAML scalar.
 */
let _installerSigningKeyWarned = false;
export function installerSigningKey(): string | null {
  try {
    const key = agentSigningPublicKeyBase64();
    return isEd25519PublicKeyBase64(key) ? key : null;
  } catch (e: any) {
    if (!_installerSigningKeyWarned) {
      _installerSigningKeyWarned = true;
      console.warn(`[installer] generated agent-config.json will not carry serverSigningKey: ${e?.message ?? String(e)}`);
    }
    return null;
  }
}

// Node.js runtime the script installers auto-download when the host has no
// Node 18+. Pinned to a current LTS; the installer fetches the official
// prebuilt binary from nodejs.org and verifies it against SHASUMS256.txt over
// TLS before use. Bump alongside the server's install.sh pin.
// v22.20.0 is the first Node 22 on OpenSSL 3.5, which offers the post-quantum
// hybrid key exchange (docs/CRYPTOGRAPHY.md). The Windows executable embeds
// this runtime too: .github/workflows/agent-exe-on-windows.yml builds it as a
// server does and runs it on Windows, so a bump is proved there, not assumed.
export const NODE_DIST_VERSION = "v22.23.4";


export interface InstallerOpts {
  agentName: string;
  /**
   * This agent's own unique key, for a per-endpoint installer. Mutually
   * exclusive with `enrollToken` — exactly one credential is baked in.
   */
  apiKey?: string;
  /**
   * A SHARED fleet enrollment token, for an installer that is deployed to MANY
   * machines (GPO / Intune / SCCM / a config-management push). The agent
   * exchanges it for its own unique key on first boot and deletes it from its
   * config, so the artifact is identical for every endpoint and no per-machine
   * download is needed. Mutually exclusive with `apiKey`.
   */
  enrollToken?: string;
  /**
   * Emit a CREDENTIAL-FREE script that reads its token from `--token` (or the
   * EXSIEM_ENROLL_TOKEN environment variable) at run time, instead of baking one
   * in at download time.
   *
   * This is what makes a Linux one-liner possible:
   *
   *   curl -fsSL https://siem.example.com/install-agent.sh | sudo bash -s -- --token exse_…
   *
   * A baked-credential script cannot be served that way — it would have to be
   * generated per machine behind an admin session, which is the whole problem
   * fleet enrollment exists to remove. Because this variant carries no secret,
   * it can be served unauthenticated and cached, and the same URL works for one
   * laptop, a cloud-init block, an Ansible play, or a golden image.
   */
  bootstrap?: boolean;
  /**
   * Absolute path of the cached generic MSI, for os === "windows". The route
   * resolves it (server/agentMsi.ts findGenericMsi) and passes it in; the
   * generator never goes looking for files itself. Absent → generateInstaller
   * throws MsiUnavailableError and the ROUTE decides the fallback.
   */
  msiSourcePath?: string;
  /**
   * What the agent must trust to reach the server (server/lib/serverTrustAnchor.ts):
   * a CA to verify against, or a self-signed leaf to pin. Applied by every
   * installer whose agent runs on Node (Windows, macOS, Linux, .deb) — none had
   * another way to reach a server using the default self-signed certificate.
   */
  serverTrust?: Pick<ServerTrust, "mode" | "caPem" | "fingerprint" | "spki">;
  baseUrl: string; // no trailing slash
}

/**
 * The trust an installer carries, in the forms PowerShell and MSI can hold
 * without quoting rules: base64 DER (comma-separated) and lowercase hex.
 * Both empty when there is nothing to carry.
 */
// NOT through psDq/safeText: those cut every value at 200 characters, and a
// certificate is ~1,000. Both values are held to an alphabet with nothing a
// double-quoted PowerShell string or an MSI property row interprets.
export function bakedTrust(t: InstallerOpts["serverTrust"]): { caB64: string; pin: string } {
  if (t?.mode === "anchor" && t.caPem) {
    const caB64 = caPemToBase64List(t.caPem);
    if (/^[A-Za-z0-9+/=,]+$/.test(caB64)) return { caB64, pin: "" };
  }
  if (t?.mode === "pin" && t.fingerprint && /^[0-9a-f]{64}$/.test(t.fingerprint)) return { caB64: "", pin: t.fingerprint };
  return { caB64: "", pin: "" };
}

/**
 * The trust a SHELL installer carries (the Linux .sh, the one-line
 * install-agent.sh, the macOS .command, the .deb): the CA as PEM, or a pin as
 * the leaf's sha256 (what the agent compares) plus its public key's sha256
 * (what `curl --pinnedpubkey` compares, for the script's own downloads).
 *
 * The PEM is REBUILT from bakedTrust's validated base64 DER, so nothing reaches
 * the script's quoted heredoc but the base64 alphabet and the armour lines.
 */
export function shellTrust(t: InstallerOpts["serverTrust"]): { mode: "anchor" | "pin" | "none"; caPem: string; pin: string; keyPin: string } {
  const { caB64, pin } = bakedTrust(t);
  if (caB64) {
    const caPem = caB64.split(",").filter(Boolean)
      .map((b) => `-----BEGIN CERTIFICATE-----\n${b.replace(/(.{64})/g, "$1\n").replace(/\n$/, "")}\n-----END CERTIFICATE-----\n`).join("");
    return { mode: "anchor", caPem, pin: "", keyPin: "" };
  }
  // A pin without the key hash would let the agent connect while this script's
  // own downloads could not — carry both or neither.
  if (pin && t?.spki && /^[A-Za-z0-9+/]{43}=$/.test(t.spki)) return { mode: "pin", caPem: "", pin, keyPin: t.spki };
  return { mode: "none", caPem: "", pin: "", keyPin: "" };
}

/**
 * The shell installers' certificate handling, emitted once and shared by the
 * Linux and macOS scripts. Placed AFTER the script has root (the macOS one
 * re-executes itself under sudo, which would skip an EXIT trap set before it).
 *
 * It defines:
 *   DL <url> <out>      a download FROM THE EXSIEM SERVER, held to the carried
 *                       certificate (curl; on Linux wget if curl is absent)
 *   PUB_DL <url> <out>  a download from a public site (nodejs.org), held to the
 *                       system's own CAs as before
 *   explain_tls <rc>    what to do when the server's certificate is refused
 *   finish_trust        after Node is ready: write server-ca.pem (the carried
 *                       CA followed by Node's own roots, so a later move to a
 *                       public certificate keeps working) and TRUST_JSON, the
 *                       agent-config.json fields that make the agent trust it
 */
/**
 * How every shell installer talks while it works.
 *
 * An installer that downloads a Node runtime and twenty files behind `curl -s`
 * and prints nothing between "Node ready" and "installed and started" is
 * indistinguishable from one that has hung — and that is exactly how it read
 * on a real endpoint: "it looks like it just stalled out and I can't tell what
 * it is even doing". So every installer now says what step it is on, what it
 * found, what it is downloading and how far it has got, what it wrote, and what
 * it verified at the end — and appends the same lines to install.log beside the
 * agent, so a window that closed still left a record.
 *
 * Everything goes to stderr, so it shows through `curl … | sudo bash` too.
 */
function shReporterBlock(): string {
  return `
# ── Saying what is happening ─────────────────────────────────────────────────
INSTALL_LOG=""
STEP_N=0
STEP_TOTAL=6
INSTALL_T0=$SECONDS
say()  { printf '%s\\n' "$*" >&2; if [ -n "$INSTALL_LOG" ]; then printf '%s\\n' "$*" >> "$INSTALL_LOG" 2>/dev/null || true; fi; }
note() { say "      $*"; }
step() { STEP_N=$((STEP_N + 1)); say ""; say "[$STEP_N/$STEP_TOTAL] $*"; }
# Run a download in the background and say how much has arrived every few
# seconds, so a slow link reads as slow rather than stuck.
#   with_progress <output file> <command...>
with_progress() {
  local out="$1" pid last=-1 size t0=$SECONDS rc=0
  shift
  "$@" & pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    sleep 3
    kill -0 "$pid" 2>/dev/null || break
    size=$(wc -c < "$out" 2>/dev/null | tr -d ' ' || echo 0)
    if [ "\${size:-0}" != "$last" ]; then note "  $(( \${size:-0} / 1048576 )) MB received so far ($(( SECONDS - t0 ))s)"; fi
    last="\${size:-0}"
  done
  wait "$pid" || rc=$?
  return "$rc"
}
# "set -e" ends the script on the first failing command. This makes sure that
# moment is named — which step, which exit code, where the log is — rather than
# the terminal simply getting its prompt back.
on_exit() {
  local rc=$?
  rm -rf "\${EXSIEM_TRUST_DIR:-}" 2>/dev/null || true
  if [ "$rc" -ne 0 ] && [ "$STEP_N" -gt 0 ]; then
    say ""
    say "ExSIEM agent install FAILED at step $STEP_N/$STEP_TOTAL (exit $rc). The lines above say why."
    say "Fix the cause and run this installer again — it is safe to re-run."
    [ -n "$INSTALL_LOG" ] && say "Log: $INSTALL_LOG"
  fi
  exit "$rc"
}
trap on_exit EXIT
`;
}

function shTrustBlock(t: InstallerOpts["serverTrust"], os: "linux" | "macos"): string {
  const st = shellTrust(t);
  const wget = os === "linux";
  return `
# ── The server's certificate ─────────────────────────────────────────────────
# What this machine must trust to reach ExSIEM, decided by the server from a
# TLS handshake with the address above when this file was downloaded
# (server/lib/serverTrustAnchor.ts). Without it neither curl here nor the agent
# accepts the default self-signed certificate — the agent runs on Node, which
# verifies against the CA list compiled into it, not ${os === "macos" ? "the macOS keychain" : "/etc/ssl"}.
#   anchor  a CA (or install.sh's self-signed certificate) to verify against
#   pin     a self-signed certificate that does not name the address: this
#           script pins its key, the agent pins its sha256
#   none    a public CA, plain http, or nothing the server could carry
EXSIEM_TRUST="${st.mode}"
EXSIEM_SERVER_PIN="${st.pin}"
EXSIEM_SERVER_KEY_PIN="${st.keyPin}"
EXSIEM_TRUST_DIR="$(mktemp -d)"
# Removed on exit by on_exit (the reporter above), which also names a failure.
EXSIEM_CA_BUNDLE="$EXSIEM_TRUST_DIR/server-ca.pem"
${st.mode === "anchor" ? `cat > "$EXSIEM_CA_BUNDLE" <<'EXSIEM_SERVER_CA'
${st.caPem}EXSIEM_SERVER_CA
` : ""}# Over http there is no certificate to check.
case "$EXSIEM_URL" in https://*) ;; *) EXSIEM_TRUST="none" ;; esac

# How long to wait for the server to answer a connection, in seconds. Without a
# limit curl waits out the kernel's own retries — over two minutes when a
# firewall drops the port — and then says only "Couldn't connect to server".
EXSIEM_CONNECT_TIMEOUT="\${EXSIEM_CONNECT_TIMEOUT:-15}"
# Extra curl flags for ONE download: the connection probe bounds its whole
# request, the long downloads must be allowed to take as long as the link needs.
DL_EXTRA=""
DL() {   # $1 = a URL on the ExSIEM server, $2 = output file
  if command -v curl >/dev/null 2>&1; then
    case "$EXSIEM_TRUST" in
      anchor) curl -fsSL --connect-timeout "$EXSIEM_CONNECT_TIMEOUT" $DL_EXTRA --cacert "$EXSIEM_CA_BUNDLE" "$1" -o "$2" ;;
      pin)    curl -fsSL --connect-timeout "$EXSIEM_CONNECT_TIMEOUT" $DL_EXTRA --insecure --pinnedpubkey "sha256//$EXSIEM_SERVER_KEY_PIN" "$1" -o "$2" ;;
      *)      curl -fsSL --connect-timeout "$EXSIEM_CONNECT_TIMEOUT" $DL_EXTRA "$1" -o "$2" ;;
    esac
    return
  fi
${wget ? `  command -v wget >/dev/null 2>&1 || { echo "Neither curl nor wget is installed — install curl and re-run." >&2; return 2; }
  local rc=0
  case "$EXSIEM_TRUST" in
    anchor) wget -q --timeout="$EXSIEM_CONNECT_TIMEOUT" --tries=1 --ca-certificate="$EXSIEM_CA_BUNDLE" -O "$2" "$1" || rc=$? ;;
    pin)    say "curl is required to pin this server's certificate (wget cannot) — install curl and re-run."; return 2 ;;
    *)      wget -q --timeout="$EXSIEM_CONNECT_TIMEOUT" --tries=1 -O "$2" "$1" || rc=$? ;;
  esac
  # wget's 5 is "SSL verification failed"; report it as curl's 60. Its 4 is any
  # network failure (refused, timed out, unresolvable), which curl tells apart.
  [ "$rc" -eq 5 ] && rc=60
  [ "$rc" -eq 4 ] && rc=200
  return "$rc"` : `  echo "curl is required." >&2; return 2`}
}
PUB_DL() {   # $1 = a URL on a public site, $2 = output file
  curl -fsSL --connect-timeout "$EXSIEM_CONNECT_TIMEOUT" "$1" -o "$2"${wget ? ` 2>/dev/null || wget -q --timeout="$EXSIEM_CONNECT_TIMEOUT" --tries=1 -O "$2" "$1"` : ""}
}
explain_unreachable() {   # $1 = curl's exit code (wget's network failure arrives as 200: a shell status is 0-255, and curl uses up to 101)
  local hp="\${EXSIEM_URL#*://}" port
  hp="\${hp%%/*}"
  case "$hp" in *:*) port="\${hp##*:}" ;; *) case "$EXSIEM_URL" in https://*) port=443 ;; *) port=80 ;; esac ;; esac
  local host="\${hp%:*}"
  say ""
  case "$1" in
    6)  say "This machine cannot resolve $host, the server address this installer carries ($EXSIEM_URL)." ;;
    28) say "Nothing answered at $host port $port within $EXSIEM_CONNECT_TIMEOUT s ($EXSIEM_URL)."
        say "The connection was attempted and never answered: usually a firewall dropping port $port, or an"
        say "address that is no longer the server's." ;;
    7)  say "Nothing accepted a connection at $host port $port ($EXSIEM_URL): refused, or no route to it." ;;
    *)  say "Could not reach $host port $port ($EXSIEM_URL): refused, timed out after $EXSIEM_CONNECT_TIMEOUT s, or not resolvable." ;;
  esac
  say "  From this machine:   curl -vk --connect-timeout 5 $EXSIEM_URL/api/health"
  say "  On the ExSIEM server: ip -4 addr          — is $host still its address?"
  say "                        sudo ss -ltnp | grep ':$port '   — is anything listening on $port?"
  say "                        sudo ufw status       — does the firewall allow $port from this machine?"
  say "If the server is at another address, re-run this installer with --url https://<that address>,"
  say "or set PUBLIC_BASE_URL on the server and download the installer again."
}
explain_tls() {
  say ""
  say "The ExSIEM server's certificate was not accepted at $EXSIEM_URL (exit $1)."
  case "$EXSIEM_TRUST" in
    anchor|pin)
      say "This installer trusts the certificate the server had when the file was downloaded."
      say "If the server's certificate has changed since, or --url points at a different server,"
      say "download the installer again from the Agents page." ;;
    *)
      say "This installer carries no certificate for the server, so it trusts public CAs only."
      say "If the server uses a private or self-signed certificate, set AGENT_SERVER_CA_FILE on the"
      say "ExSIEM server to that CA (docs/CONFIGURATION.md), then download the installer again." ;;
  esac
}
# Is the server there, and does it accept this installer's trust? Asked BEFORE
# anything is written, so a wrong address or a changed certificate leaves the
# machine untouched and is named — instead of surfacing as a failed download
# twenty lines later, or as an agent that installs and then reports nothing.
# /api/health is the one answer an ExSIEM server gives unauthenticated.
probe_server() {
  local rc=0
  DL_EXTRA="--max-time 45"
  DL "$EXSIEM_URL/api/health" "$EXSIEM_TRUST_DIR/health.json" || rc=$?
  DL_EXTRA=""
  case "$rc" in
    0)    note "reached — ExSIEM answered at $EXSIEM_URL"; return 0 ;;
    22|8) note "reached — but $EXSIEM_URL/api/health answered an HTTP error; is that address really an ExSIEM server? Continuing."; return 0 ;;
    35|51|53|54|58|59|60|66|77|80|82|83|90|91) explain_tls "$rc" ;;
    6|7|28|200) say "Could not reach $EXSIEM_URL."; explain_unreachable "$rc" ;;
    *)    say "Could not reach $EXSIEM_URL (exit $rc)." ;;
  esac
  say "Nothing was installed. Fix the above and run this installer again."
  exit 1
}
TRUST_JSON=""
finish_trust() {
  case "$EXSIEM_TRUST" in
    anchor)
      { cat "$EXSIEM_TRUST_DIR/server-ca.pem"
        "$NODE_BIN" -e 'process.stdout.write(require("tls").rootCertificates.join("\\n") + "\\n")' || true
      } > "$INSTALL_DIR/server-ca.pem"
      chmod 644 "$INSTALL_DIR/server-ca.pem"
      EXSIEM_CA_BUNDLE="$INSTALL_DIR/server-ca.pem"
      TRUST_JSON=",
  \\"serverCaPath\\": \\"$INSTALL_DIR/server-ca.pem\\"" ;;
    pin)
      # The agent checks serverFingerprint only when tlsVerify is off.
      TLS_VERIFY=false
      TRUST_JSON=",
  \\"serverFingerprint\\": \\"$EXSIEM_SERVER_PIN\\"" ;;
  esac
}
`;
}

/** root_only and dir_chain_root_only: who may change a path. Emitted where the
 *  install path is checked and again with the Node helpers (the same text), so
 *  each of those sections still stands on its own. */
const SH_ROOT_ONLY = `# Owned by root and neither group- nor world-writable (no -L: a link's own
# entry is judged by its directory, the file it names by itself).
root_only() {
  local f="$1" owner perm
  owner=$(stat -c %U "$f" 2>/dev/null || stat -f %Su "$f" 2>/dev/null) || return 1
  perm=$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f" 2>/dev/null) || return 1
  [ "$owner" = "root" ] || return 1
  [ $(( 8#$perm & 8#022 )) -eq 0 ] || return 1
}
# A directory and every directory above it, up to /, are root's alone.
dir_chain_root_only() {
  local d="$1"
  while :; do
    root_only "$d" || return 1
    [ "$d" = "/" ] && return 0
    d=$(dirname "$d")
  done
}
`;

/** Whether the agent may be installed at a path (see the comment in the script). */
function shInstallPathCheck(): string {
  return `${SH_ROOT_ONLY}# May the agent be installed at this path? The service runs as root from it,
# so the path must be one only root can redirect. It was checked for being a
# link itself and nothing else: a folder above it that another account may
# write to (that account renames the agent's folder away and puts its own
# there), or a link left where the installer creates sca-policies (the chown
# that follows went through it to whatever it named), were not looked at.
install_path_is_trusted() {
  local dir="$1" up phys
  if [ -L "$dir" ]; then
    echo "$dir is a symbolic link. The agent runs as root from that folder, so it is not installed through a link — remove it and re-run." >&2
    return 1
  fi
  if [ -e "$dir" ] && [ ! -d "$dir" ]; then
    echo "$dir exists and is not a folder — remove it and re-run." >&2
    return 1
  fi
  up=$(dirname "$dir")
  while [ ! -e "$up" ]; do up=$(dirname "$up"); done
  # The real folder: a link above (an /opt that points at another volume) is
  # judged by where it leads.
  phys=$(cd "$up" 2>/dev/null && pwd -P) || { echo "Cannot enter $up, the folder $dir is created in." >&2; return 1; }
  if ! dir_chain_root_only "$phys"; then
    echo "$phys, or a folder above it, is not owned by root or can be written by other accounts. The agent runs as root from $dir, so whoever can write there could replace it. Make those folders root's alone (chown root, chmod go-w) and re-run." >&2
    return 1
  fi
  if [ -L "$dir/sca-policies" ] || { [ -e "$dir/sca-policies" ] && [ ! -d "$dir/sca-policies" ]; }; then
    echo "$dir/sca-policies is a link or a file, not a folder — remove it and re-run." >&2
    return 1
  fi
  return 0
}`;
}

/**
 * Shell helpers for the privileged Unix installers: decide whether a Node
 * binary may be RUN as root, without running it first (2.1402.0 audit
 * AGT-13), and hash a file with whatever SHA-256 tool the host has (AGT-14).
 *
 * The old order was `node -v` (the PATH node, executed as root) and only then
 * an ownership check — of the final file alone, never of the directories
 * above it, so a root-owned binary in a user-writable directory (or reached
 * through a link in one) passed. Now the PATH candidate is resolved link by
 * link without executing anything; every hop's directory, up to /, and the
 * final file must be root-owned and not group/world-writable; only then is it
 * executed for its version.
 */
function shTrustHelpers(): string {
  return `# Every hop of a symlink chain, the path itself first and the final file last.
# Nothing is executed. Fails on a relative path, a loop, or a final non-file.
resolve_chain() {
  local f="$1" n=0 l
  case "$f" in /*) ;; *) return 1 ;; esac
  printf '%s\\n' "$f"
  while [ -L "$f" ]; do
    n=$((n + 1)); [ "$n" -le 40 ] || return 1
    l=$(readlink "$f") || return 1
    case "$l" in /*) f="$l" ;; *) f="$(dirname "$f")/$l" ;; esac
    printf '%s\\n' "$f"
  done
  [ -f "$f" ]
}
${SH_ROOT_ONLY}# May this binary be run as root? Decided WITHOUT running it.
node_is_trusted() {
  local hops
  hops=$(resolve_chain "$1") || return 1
  printf '%s\\n' "$hops" | while IFS= read -r hop; do
    dir_chain_root_only "$(dirname "$hop")" || exit 1
  done || return 1
  root_only "$(printf '%s\\n' "$hops" | tail -n 1)"
}
# SHA-256 of a file with whichever tool this host has; fails when it has none.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 -r "$1" | awk '{print $1}'
  else return 1; fi
}
have_sha256() { command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || command -v openssl >/dev/null 2>&1; }`;
}

/**
 * Download the agent's runtime from the server, explaining a refused
 * certificate instead of leaving curl's own message as the last line.
 */
function shDownloadRuntime(quiesce: string): string {
  // Each file is named as it is fetched: this is the stretch that used to be
  // silent, and the one an operator most wants to see moving.
  //
  // Every file is fetched into a staging folder first. They used to be written
  // one by one straight over the files of the agent that was RUNNING: a
  // download that failed at file 30 left 29 new files under 20 old ones, with
  // the old service still up and restarting into that mixture. Now nothing in
  // the install folder changes until all of them are here; then the running
  // agent is stopped, and each file is renamed into place (a rename replaces a
  // link left at that name, it does not write through it) as root's own.
  return `STAGE="$INSTALL_DIR/.incoming"
rm -rf "$STAGE"
( umask 077; mkdir -p "$STAGE/sca-policies" )
RUNTIME_N=${INSTALLED_JS.length}; RUNTIME_I=0
for f in ${INSTALLED_JS.join(" ")}; do
  RUNTIME_I=$((RUNTIME_I + 1))
  note "[$RUNTIME_I/$RUNTIME_N] $f"
  rc=0; DL "$EXSIEM_URL/downloads/agent/$f" "$STAGE/$f" || rc=$?
  if [ "$rc" -ne 0 ]; then
    rm -rf "$STAGE"
    case "$rc" in
      35|51|53|54|58|59|60|66|77|80|82|83|90|91) explain_tls "$rc" ;;
      6|7|28|200) echo "Could not download $f from $EXSIEM_URL." >&2; explain_unreachable "$rc" ;;
      *) say "Could not download $f from $EXSIEM_URL (exit $rc)." ;;
    esac
    exit 1
  fi
done
note "[policy] ${RUNTIME_POLICY}"
HAVE_POLICY=1
DL "$EXSIEM_URL/downloads/agent/${RUNTIME_POLICY}" "$STAGE/${RUNTIME_POLICY}" \\
  || { HAVE_POLICY=0; rm -f "$STAGE/${RUNTIME_POLICY}"; note "  (not on this server — configuration assessment runs without a baseline policy)"; }
${quiesce}
publish_file() {
  # A folder at a file's name is not ours; a link there is replaced by the rename.
  if [ -d "$INSTALL_DIR/$1" ] && [ ! -L "$INSTALL_DIR/$1" ]; then rm -rf "$INSTALL_DIR/$1"; fi
  chown 0:0 "$STAGE/$1" && chmod 644 "$STAGE/$1" && mv -f "$STAGE/$1" "$INSTALL_DIR/$1"
}
for f in ${INSTALLED_JS.join(" ")}; do
  publish_file "$f" || { say "Could not put $f in place in $INSTALL_DIR — the agent is NOT installed completely. Fix the cause (disk space? a read-only folder?) and re-run."; exit 1; }
done
if [ "$HAVE_POLICY" = 1 ]; then publish_file "${RUNTIME_POLICY}" || note "  (the baseline policy could not be put in place — configuration assessment runs without it)"; fi
rm -rf "$STAGE"
note "all ${INSTALLED_JS.length} files in $INSTALL_DIR"`;
}

/** Thrown by generateInstaller("windows") when no MSI can be produced. Carries
 *  the operator-facing reason so the route can put it in a response header and
 *  the Agents page can say why a .ps1 arrived under an MSI label. */
export class MsiUnavailableError extends Error {
  /** "no-server-trust": the cached package cannot carry the server's
   *  certificate, so neither a baked nor the generic MSI would connect. */
  constructor(public readonly reason: string, public readonly code?: "no-server-trust") { super(reason); this.name = "MsiUnavailableError"; }
}

/**
 * The filename each installer is offered as. ONE source of truth: the UI's
 * option table, the generated artifact and the docs all read this, so they
 * cannot drift the way a per-OS literal in three places would.
 */
export function installerFilename(os: InstallerOs): string {
  switch (os) {
    case "windows":     return "ExSIEMAgent.msi";
    case "windows-exe": return "ExSIEMAgent.exe";
    case "windows-ps1": return "exsiem-agent-install-windows.ps1";
    case "linux":       return "exsiem-agent-install-linux.sh";
    case "debian":      return "exsiem-agent.deb";
    case "macos":       return "exsiem-agent-install-macos.command";
    case "macos-pkg":   return PKG_DOWNLOAD_FILENAME;
    case "docker":      return "docker-compose.yml";
  }
}

/**
 * The one credential an installer carries, resolved once so every per-OS builder
 * agrees on which of the two it is. Throwing on "neither" and on "both" is
 * deliberate: an installer with no credential produces an agent that exits on
 * first boot, and one with both would leave a redundant fleet-wide token sitting
 * on an endpoint that already has its own key.
 */
export function resolveInstallerCredential(opts: InstallerOpts): { kind: "apiKey" | "enrollToken"; value: string } {
  const hasKey = typeof opts.apiKey === "string" && opts.apiKey.length > 0;
  const hasTok = typeof opts.enrollToken === "string" && opts.enrollToken.length > 0;
  if (hasKey && hasTok) throw new Error("Installer cannot carry both an apiKey and an enrollToken");
  if (hasKey) return { kind: "apiKey", value: opts.apiKey as string };
  if (hasTok) return { kind: "enrollToken", value: opts.enrollToken as string };
  // A bootstrap script legitimately has no credential at generation time — it
  // collects one from --token at run time. The empty value is never emitted;
  // buildLinuxSh branches on opts.bootstrap before using it.
  if (opts.bootstrap) return { kind: "enrollToken", value: "" };
  throw new Error("Installer requires either an apiKey or an enrollToken");
}

export interface RuntimeFile {
  /** path relative to the agent install dir, e.g. "exsiem-agent.js" */
  name: string;
  content: Buffer;
}

export interface GeneratedInstaller {
  filename: string;
  contentType: string;
  body: Buffer;
}

// ── Value escaping ────────────────────────────────────────────────────────────
// baseUrl is derived from the Host header, so treat it as untrusted and keep
// only a plausible scheme://host[:port][/path]. apiKey is server-generated
// (`exs_` + hex) but escaped anyway for defense in depth.
function sanitizeBaseUrl(url: string): string {
  const cleaned = String(url).trim().replace(/\/+$/, "");
  if (!/^https?:\/\/[A-Za-z0-9.\-:_/]+$/.test(cleaned)) {
    throw new Error("Unsafe base URL for installer generation");
  }
  return cleaned;
}

// Strip control characters (notably CR/LF) from free-text values that get
// interpolated into generated installer comment lines. Without this, an agent
// name containing a newline could terminate the comment and inject a command
// that runs when the installer is executed as root/SYSTEM. The agent name is
// only ever used for display, so replacing control chars with a space is safe
// and lossless for legitimate names.
function safeText(v: string): string {
  return String(v ?? "").replace(/[\x00-\x1f\x7f]/g, " ").slice(0, 200);
}

// Escape for embedding inside a double-quoted shell string (also strips
// control chars first so escaping can't be bypassed with an embedded newline).
function shDq(v: string): string {
  return safeText(v).replace(/(["\\$`])/g, "\\$1");
}

// Escape for embedding inside a double-quoted PowerShell string.
function psDq(v: string): string {
  return safeText(v).replace(/(["`$])/g, "`$1");
}

// The three shapes the baked signing key takes. Each is empty when there is no
// key, so the generated file is byte-for-byte what it was before this setting
// existed. The key is a validated canonical base64 string (A-Z a-z 0-9 + / =):
// nothing in it expands in an unquoted heredoc, a PowerShell double-quoted
// string or a YAML double-quoted scalar.
/**
 * The `exsiem-console` command (agent/exsiem-console.js): the agent console's
 * address, or the same overview in the terminal. Written by the Linux and
 * macOS install scripts; the .deb ships it as /usr/bin/exsiem-console.
 */
export const CONSOLE_COMMAND = "/usr/local/bin/exsiem-console";
function shConsoleCommand(): string {
  return `mkdir -p /usr/local/bin
cat > ${CONSOLE_COMMAND} <<EOF
#!/bin/sh
# ExSIEM agent console — see $INSTALL_DIR/exsiem-console.js. Run it with sudo.
exec "$NODE_BIN" "$INSTALL_DIR/exsiem-console.js" "\\$@"
EOF
chmod 755 ${CONSOLE_COMMAND}
note "wrote ${CONSOLE_COMMAND} — run 'sudo exsiem-console' for the agent console (status, modules, settings, log, debug tools)"`;
}

function signingKeyJsonLine(): string {
  const key = installerSigningKey();
  return key ? `,\n  "serverSigningKey": "${key}"` : "";
}
function signingKeyPsEntry(): string {
  const key = installerSigningKey();
  return key ? `; serverSigningKey = "${key}"` : "";
}
function signingKeyComposeLine(): string {
  const key = installerSigningKey();
  return key ? `\n      EXSIEM_SERVER_SIGNING_KEY: "${key}"` : "";
}

/**
 * The `--url` block a CREDENTIAL-BEARING script carries.
 *
 * A per-agent installer used to hard-code its address with no way to change it:
 * `EXSIEM_URL="…"` and nothing that read an argument. When the server baked the
 * wrong address — which it did, for every download made while an administrator
 * was browsing on the ExSIEM box — the file was simply scrap, and the operator's
 * only recourse was to hand-edit agent-config.json on each endpoint AFTER a
 * failed install. The address is not a secret and not a credential; there is no
 * reason it cannot be corrected at run time by the person holding the file.
 *
 * TLS_VERIFY is derived here rather than baked, for the reason the bootstrap
 * script already documents: a script generated over http that is then pointed
 * at the real https endpoint must not keep tlsVerify=false.
 */
function shUrlOverrideBlock(defaultUrl: string, scriptName: string): string {
  return `
# The address this agent will dial. Baked in at download time; override it here
# when this file was generated from a different address than your endpoints use
# (e.g. you downloaded it while browsing ExSIEM on the server itself).
EXSIEM_URL="\${EXSIEM_URL:-${shDq(defaultUrl)}}"

while [ $# -gt 0 ]; do
  case "$1" in
    --url)
      [ $# -ge 2 ] || { echo "--url requires a value" >&2; exit 1; }
      EXSIEM_URL="$2"; shift 2 ;;
    -h|--help)
      cat >&2 <<'USAGE'
ExSIEM endpoint agent installer

  --url <https://...>   Address this endpoint should reach ExSIEM at. Defaults
                        to the address baked in when this file was downloaded.
  -h, --help            Show this message.

This installer already carries its own agent credential; only the address is
adjustable. The EXSIEM_URL environment variable is honoured too.
USAGE
      exit 0 ;;
    *) echo "Unknown option: $1 (try ${scriptName} --help)" >&2; exit 1 ;;
  esac
done

case "$EXSIEM_URL" in
  http://*|https://*) ;;
  *) echo "--url must start with http:// or https:// (got: $EXSIEM_URL)" >&2; exit 1 ;;
esac

# These two are written into agent-config.json between double quotes. A quote,
# a backslash or a control character in one produced a file that was not JSON —
# or was JSON with a setting of the caller's choosing added to it.
case "$EXSIEM_URL" in
  *[\\\\\\"[:cntrl:][:space:]]*) echo "--url contains a quote, a backslash, a space or a control character — refusing to write it into the agent's configuration." >&2; exit 1 ;;
esac

# Derived from the URL actually in force, never baked: a file generated over
# http and re-pointed at https with --url must verify that certificate.
case "$EXSIEM_URL" in
  https://*) TLS_VERIFY=true ;;
  *)         TLS_VERIFY=false ;;
esac
`;
}

// ── Linux (systemd) ───────────────────────────────────────────────────────────
function buildLinuxSh(opts: InstallerOpts): GeneratedInstaller {
  const url = sanitizeBaseUrl(opts.baseUrl);
  const cred = resolveInstallerCredential(opts);
  const body = `#!/usr/bin/env bash
# ExSIEM endpoint agent installer (Linux / systemd) for "${shDq(opts.agentName)}"
set -euo pipefail
${shReporterBlock()}
${opts.bootstrap ? `# Credential-free by design: this script is served unauthenticated, so it must
# never contain a secret. It takes one at run time.
#
#   curl -fsSL ${shDq(url)}/install-agent.sh | sudo bash -s -- --token exse_…
#
# The token is a FLEET enrollment token: this machine exchanges it for its own
# unique agent key on first boot and then deletes it from its config.
EXSIEM_URL="\${EXSIEM_URL:-${shDq(url)}}"
EXSIEM_CREDENTIAL=""
CRED_KIND="enrollToken"

usage() {
  cat >&2 <<'USAGE'
ExSIEM endpoint agent installer (Linux / systemd)

  --token <exse_...>    Fleet enrollment token (recommended). This host enrolls
                        for its own unique key on first start.
  --api-key <exs_...>   A single agent's own key, instead of a fleet token.
  --url <https://...>   ExSIEM server URL. Defaults to the server this script
                        was downloaded from.
  -h, --help            Show this message.

Environment variables EXSIEM_ENROLL_TOKEN, EXSIEM_API_KEY and EXSIEM_URL are
honoured too, for cloud-init / Ansible / golden images where passing flags
through a pipe is awkward. Pass them across sudo by name:

  ... | sudo env EXSIEM_ENROLL_TOKEN="$EXSIEM_ENROLL_TOKEN" EXSIEM_URL="$EXSIEM_URL" bash

\`sudo -E\` is not enough: sudo-rs, the default sudo since Ubuntu 25.10,
ignores it and the variables never arrive.
USAGE
}

# Env first, flags override — flags are the more specific statement of intent.
if [ -n "\${EXSIEM_ENROLL_TOKEN:-}" ]; then EXSIEM_CREDENTIAL="$EXSIEM_ENROLL_TOKEN"; CRED_KIND="enrollToken"; fi
if [ -n "\${EXSIEM_API_KEY:-}" ]; then EXSIEM_CREDENTIAL="$EXSIEM_API_KEY"; CRED_KIND="apiKey"; fi

while [ $# -gt 0 ]; do
  case "$1" in
    --token|--enroll-token)
      [ $# -ge 2 ] || { echo "$1 requires a value" >&2; exit 1; }
      EXSIEM_CREDENTIAL="$2"; CRED_KIND="enrollToken"; shift 2 ;;
    --api-key)
      [ $# -ge 2 ] || { echo "$1 requires a value" >&2; exit 1; }
      EXSIEM_CREDENTIAL="$2"; CRED_KIND="apiKey"; shift 2 ;;
    --url)
      [ $# -ge 2 ] || { echo "$1 requires a value" >&2; exit 1; }
      EXSIEM_URL="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [ -z "$EXSIEM_CREDENTIAL" ]; then
  echo "No credential supplied." >&2
  echo "" >&2
  usage
  exit 1
fi

case "$EXSIEM_URL" in
  http://*|https://*) ;;
  *) echo "--url must start with http:// or https:// (got: $EXSIEM_URL)" >&2; exit 1 ;;
esac

# These two are written into agent-config.json between double quotes. A quote,
# a backslash or a control character in one produced a file that was not JSON —
# or was JSON with a setting of the caller's choosing added to it.
case "$EXSIEM_URL" in
  *[\\\\\\"[:cntrl:][:space:]]*) echo "--url contains a quote, a backslash, a space or a control character — refusing to write it into the agent's configuration." >&2; exit 1 ;;
esac
case "$EXSIEM_CREDENTIAL" in
  *[\\\\\\"[:cntrl:][:space:]]*) echo "The credential contains a quote, a backslash, a space or a control character — that is not an ExSIEM token; refusing to write it into the agent's configuration." >&2; exit 1 ;;
esac

# Derived from the URL actually in force, NOT baked at generation time. The
# baked form was wrong in the dangerous direction: a bootstrap script generated
# while the server was reached over http bakes tlsVerify=false, and an operator
# who then points it at the real https endpoint with --url gets an agent that
# skips certificate verification on every request — while carrying a fleet
# enrollment token.
case "$EXSIEM_URL" in
  https://*) TLS_VERIFY=true ;;
  *)         TLS_VERIFY=false ;;
esac
` : `EXSIEM_CREDENTIAL="${shDq(cred.value)}"
${shUrlOverrideBlock(url, "exsiem-agent-install-linux.sh")}`}INSTALL_DIR="/opt/exsiem-agent"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (e.g. curl -fsSL ${shDq(url)}/install-agent.sh | sudo bash -s -- --token exse_...)." >&2
  exit 1
fi
${shTrustBlock(opts.serverTrust, "linux")}

${shInstallPathCheck()}
# The install directory first, so install.log can hold everything said below.
install_path_is_trusted "$INSTALL_DIR" || exit 1
mkdir -p "$INSTALL_DIR/sca-policies"
chown 0:0 "$INSTALL_DIR" "$INSTALL_DIR/sca-policies" && chmod go-w "$INSTALL_DIR" "$INSTALL_DIR/sca-policies"
INSTALL_LOG="$INSTALL_DIR/install.log"
if printf '\\n==== %s  ExSIEM agent ${AGENT_VERSION} install ====\\n' "$(date '+%Y-%m-%d %H:%M:%S')" >> "$INSTALL_LOG" 2>/dev/null; then
  chmod 600 "$INSTALL_LOG" 2>/dev/null || true
else
  INSTALL_LOG=""
fi
say "ExSIEM endpoint agent ${AGENT_VERSION} — installing \\"${shDq(opts.agentName)}\\" (Linux / systemd)"
note "server   $EXSIEM_URL"
note "folder   $INSTALL_DIR"
[ -n "$INSTALL_LOG" ] && note "log      $INSTALL_LOG"

step "Checking this machine"
SD_MARKER="\${EXSIEM_SYSTEMD_MARKER_DIR:-/run/systemd/system}"
HAS_SYSTEMD=0
if command -v systemctl >/dev/null 2>&1 && [ -d "$SD_MARKER" ]; then HAS_SYSTEMD=1; fi
if [ "$HAS_SYSTEMD" = 1 ]; then note "$(uname -s) $(uname -m), systemd"; else note "$(uname -s) $(uname -m), no systemd — the files will be installed but the service cannot be started here"; fi
if command -v curl >/dev/null 2>&1; then note "downloads with curl"; elif command -v wget >/dev/null 2>&1; then note "downloads with wget (curl not found)"; else say "Neither curl nor wget is installed — install curl and re-run."; exit 1; fi
case "$EXSIEM_TRUST" in
  anchor) note "trust    the server certificate this installer carries" ;;
  pin)    note "trust    the server certificate pinned in this installer (sha256 $(printf '%s' "$EXSIEM_SERVER_PIN" | cut -c1-16)...)" ;;
  *)      case "$EXSIEM_URL" in https://*) note "trust    public certificate authorities only (this installer carries no certificate for the server)" ;; *) note "trust    none — plain http" ;; esac ;;
esac

step "Checking the connection to $EXSIEM_URL"
probe_server

step "Node.js runtime"
# Ensure a usable Node 18+. Prefer one already on PATH; otherwise download the
# official prebuilt Node from nodejs.org into the agent dir and use that — the
# operator no longer has to install Node by hand.
NODE_BIN=""
${shTrustHelpers()}
ensure_node() {
  local cand major
  cand=$(command -v node 2>/dev/null || true)
  if [ -n "$cand" ]; then
    # Only adopt a PATH node that root alone controls — the file, every link
    # on the way to it, and every directory above them. This binary runs as
    # root in the service; nvm/volta/Homebrew installs live in user-writable
    # directories, so adopting one let any code running as that user replace
    # node and become root. It is decided BEFORE the binary is run: the version
    # check used to execute the PATH node as root first (AGT-13).
    if node_is_trusted "$cand"; then
      # "|| true": under set -e and pipefail a node that cannot even print its
      # version ended the whole install here, before the private copy was tried.
      major=$("$cand" -v 2>/dev/null | sed 's/v//' | cut -d. -f1) || true
      if [ "\${major:-0}" -ge 18 ]; then NODE_BIN="$cand"; note "found $NODE_BIN $("$cand" -v), root-owned — using it"; return; fi
      note "found Node $("$cand" -v) at $cand but the agent needs 18+ — installing a private copy"
    else
      note "found $cand on PATH, but it (or a link or directory on the way to it) is not root's alone — not running it; installing a private copy for the service"
    fi
  fi
  # A private copy already there gets the SAME test as a PATH node, before it is
  # run: it used to be adopted on sight — whoever owned it, whatever version.
  if [ -e "$INSTALL_DIR/node" ] || [ -L "$INSTALL_DIR/node" ]; then
    cand="$INSTALL_DIR/node/bin/node"
    if [ -x "$cand" ] && node_is_trusted "$cand"; then
      # "|| true": under set -e and pipefail a node that cannot even print its
      # version ended the whole install here, before the private copy was tried.
      major=$("$cand" -v 2>/dev/null | sed 's/v//' | cut -d. -f1) || true
      if [ "\${major:-0}" -ge 18 ] 2>/dev/null; then NODE_BIN="$cand"; note "using the private copy already at $NODE_BIN ($("$NODE_BIN" -v)), root-owned"; return; fi
      note "the private copy at $cand is not a working Node 18+ — replacing it"
    else
      note "the private copy at $INSTALL_DIR/node is not root's alone (or is incomplete) — not running it; replacing it"
    fi
    rm -rf "$INSTALL_DIR/node"
  fi
  note "no usable Node.js on this machine — downloading a private copy for the agent (from the ExSIEM server if it has one, else nodejs.org)"
  local nv="${NODE_DIST_VERSION}" arch narch tarball base tmp want got
  arch=$(uname -m)
  case "$arch" in
    x86_64|amd64)  narch=x64;;
    aarch64|arm64) narch=arm64;;
    armv7l)        narch=armv7l;;
    ppc64le)       narch=ppc64le;;
    s390x)         narch=s390x;;
    *) say "No prebuilt Node for architecture '$arch'. Install Node 18+ manually and re-run."; exit 1;;
  esac
  tarball="node-$nv-linux-$narch.tar.gz"
  base="https://nodejs.org/dist/$nv"
  tmp="$(mktemp -d)"
  note "$tarball (a 30–45 MB download; progress below)"
  # Prefer the ExSIEM server's self-hosted Node cache (reachable on air-gapped
  # networks), fall back to nodejs.org.
  fetch_node() {
    if DL "$EXSIEM_URL/downloads/node/$1" "$2" 2>/dev/null; then return 0; fi
    PUB_DL "$base/$1" "$2"
  }
  # A runtime that cannot be verified is not installed (AGT-14): it used to be
  # unpacked and run as root, unverified, on a host without sha256sum. Checked
  # before the 30–45 MB download, so the operator learns it at once.
  if ! have_sha256; then
    say "This machine has no SHA-256 tool (sha256sum, shasum or openssl), so a downloaded Node runtime cannot be verified."
    say "Refusing to install an unverified Node runtime that would run as root. Install coreutils (sha256sum) or openssl, or a root-owned Node 18+, and re-run."
    exit 1
  fi
  with_progress "$tmp/$tarball" fetch_node "$tarball" "$tmp/$tarball" || { say "Failed to download Node ($tarball) from the ExSIEM server or nodejs.org"; exit 1; }
  note "received $(( $(wc -c < "$tmp/$tarball" 2>/dev/null | tr -d ' ' || echo 0) / 1048576 )) MB"
  # Every branch below FAILS CLOSED, and so does a host with no SHA-256 tool
  # (checked before the download, above). It used to fail open in two places, and this
  # binary is unpacked and then run as root by the systemd unit, so "unverified"
  # is the same as "attacker-supplied" for anyone able to influence the download
  # (a plain-http install, a proxy, or the ExSIEM server's own node-dist path):
  #   * a SHASUMS256.txt that could not be fetched skipped verification entirely;
  #   * a SHASUMS256.txt with NO LINE for this tarball left $want empty, and
  #     the old test "-n want AND want != got" is FALSE when want is empty —
  #     so a tampered checksum file needed only to DELETE one line to disable the
  #     check, which is strictly easier than forging a matching hash.
  fetch_node "SHASUMS256.txt" "$tmp/SHASUMS256.txt" || {
    say "Could not fetch SHASUMS256.txt from the ExSIEM server or nodejs.org."
    say "Refusing to install an unverified Node runtime that would run as root."
    exit 1; }
  want=$(awk -v f="$tarball" '$2==f {print $1}' "$tmp/SHASUMS256.txt")
  got=$(sha256_of "$tmp/$tarball") || got=""
  if [ -z "$want" ]; then
    say "SHASUMS256.txt carries no entry for $tarball — refusing to install an unverified Node."
    exit 1
  fi
  if [ -z "$got" ] || [ "$want" != "$got" ]; then
    say "Node download checksum mismatch — aborting for safety."; exit 1
  fi
  note "checksum verified against SHASUMS256.txt"
  note "unpacking to $INSTALL_DIR/node"
  mkdir -p "$INSTALL_DIR/node"
  # The tarball's files belong to its builder's uid. Unpacked by root they kept
  # it, so the binary this service runs as root belonged to whichever local
  # account has that uid. Root owns them, and nobody else may write them.
  tar -xzf "$tmp/$tarball" -C "$INSTALL_DIR/node" --strip-components=1 --no-same-owner
  chown -R 0:0 "$INSTALL_DIR/node"
  chmod -R go-w "$INSTALL_DIR/node"
  rm -rf "$tmp"
  NODE_BIN="$INSTALL_DIR/node/bin/node"
  note "Node ready: $("$NODE_BIN" -v) (private copy)"
}
ensure_node

step "Downloading the agent (${INSTALLED_JS.length} files from $EXSIEM_URL)"
finish_trust
${shDownloadRuntime(`# The running agent is stopped before its files are replaced; it is started
# again on the new ones below.
if [ "$HAS_SYSTEMD" = 1 ] && systemctl is-active --quiet exsiem-agent 2>/dev/null; then
  note "stopping the running agent while its files are replaced"
  systemctl stop exsiem-agent || say "systemctl could not stop the running agent — its files are replaced underneath it and it is restarted below"
fi`)}

step "Configuring and registering the service"
# Written ASIDE, root-only from its first byte, then renamed into place. It was
# first written with the default mode and chmod'ed afterwards (world-readable
# in between); then emptied in place and filled — so a reinstall that stopped
# between those two left an agent with no address and no key. The rename puts
# the whole file there or leaves the old one, and replaces a link left at that
# name instead of writing through it.
CONFIG_NEW="$INSTALL_DIR/.agent-config.json.new"
rm -f "$CONFIG_NEW"
( umask 077; : > "$CONFIG_NEW" )
cat > "$CONFIG_NEW" <<EOF
{
  "url": "$EXSIEM_URL",
  "${opts.bootstrap ? "$CRED_KIND" : cred.kind}": "$EXSIEM_CREDENTIAL",
  "tlsVerify": $TLS_VERIFY$TRUST_JSON${signingKeyJsonLine()}
}
EOF
chmod 600 "$CONFIG_NEW"
if [ -d "$INSTALL_DIR/agent-config.json" ] && [ ! -L "$INSTALL_DIR/agent-config.json" ]; then rm -rf "$INSTALL_DIR/agent-config.json"; fi
mv -f "$CONFIG_NEW" "$INSTALL_DIR/agent-config.json"
note "wrote $INSTALL_DIR/agent-config.json (${opts.bootstrap ? "$CRED_KIND" : cred.kind}; TLS verification $TLS_VERIFY) — readable by root only"
[ "$EXSIEM_TRUST" = anchor ] && note "wrote $INSTALL_DIR/server-ca.pem — the agent verifies the server against it"
${shConsoleCommand()}

cat > /etc/systemd/system/exsiem-agent.service <<EOF
[Unit]
Description=ExSIEM Endpoint Agent
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
ExecStart=$NODE_BIN $INSTALL_DIR/exsiem-boot.js
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
note "wrote /etc/systemd/system/exsiem-agent.service (runs $NODE_BIN $INSTALL_DIR/exsiem-boot.js — the bootstrap that loads exsiem-agent.js — as root; restarts on failure)"

step "Starting the agent"
if [ "$HAS_SYSTEMD" = 1 ]; then
  systemctl daemon-reload
  if systemctl enable exsiem-agent >/dev/null 2>&1; then note "enabled at boot"; else say "systemctl enable failed — the agent will NOT start at boot"; fi
  systemctl restart exsiem-agent
  # Read the state back rather than trust the exit code: "restart" can return
  # 0 for a unit that has already died.
  waited=0; state=""
  while [ "$waited" -lt 15 ]; do
    state=$(systemctl is-active exsiem-agent 2>/dev/null || true)
    [ "$state" = "active" ] && break
    sleep 1; waited=$((waited + 1))
  done
  if [ "$state" = "active" ]; then
    note "systemd: active (running) after \${waited}s"
    if command -v journalctl >/dev/null 2>&1; then
      journalctl -u exsiem-agent -n 3 --no-pager -o cat 2>/dev/null | while IFS= read -r l; do note "  │ $l"; done || true
    fi
    say ""
    say "DONE — ExSIEM agent ${AGENT_VERSION} installed and running ($(( SECONDS - INSTALL_T0 ))s)."
    note "it appears on the Agents page within a minute or two"
    note "check:   systemctl status exsiem-agent"
    note "follow:  journalctl -u exsiem-agent -f"
  else
    say ""
    say "INSTALLED, but the agent is NOT running (systemd reports: \${state:-unknown})."
    note "diagnose:  systemctl status exsiem-agent; journalctl -u exsiem-agent -n 50"
    exit 1
  fi
else
  say "systemd is not managing this system, so the agent was NOT started."
  note "start it with your init system, or run:  $NODE_BIN $INSTALL_DIR/exsiem-boot.js"
  say ""
  say "ExSIEM agent ${AGENT_VERSION} files installed ($(( SECONDS - INSTALL_T0 ))s); the service was not started (no systemd)."
fi
`;
  return { filename: "exsiem-agent-install-linux.sh", contentType: "text/x-shellscript; charset=utf-8", body: Buffer.from(body, "utf8") };
}

// ── macOS (launchd) ───────────────────────────────────────────────────────────
function buildMacCommand(opts: InstallerOpts): GeneratedInstaller {
  const url = sanitizeBaseUrl(opts.baseUrl);
  const cred = resolveInstallerCredential(opts);
  const body = `#!/bin/bash
# ExSIEM endpoint agent installer (macOS / launchd) for "${shDq(opts.agentName)}"
# Run it from Terminal:   bash ~/Downloads/exsiem-agent-install-macos.command
# (It asks for your Mac password, because the agent runs as a system daemon.)
# Double-clicking does not work: a browser saves the file without permission to
# run, and macOS blocks a downloaded script that is not signed by Apple.
set -euo pipefail
${shReporterBlock()}
EXSIEM_CREDENTIAL="${shDq(cred.value)}"
${shUrlOverrideBlock(url, "exsiem-agent-install-macos.command")}
INSTALL_DIR="/opt/exsiem-agent"
PLIST="/Library/LaunchDaemons/com.exsiem.agent.plist"

if [ "$(id -u)" -ne 0 ]; then
  echo "Elevating with sudo (enter your Mac password)..." >&2
  exec sudo bash "$0" "$@"
fi
${shTrustBlock(opts.serverTrust, "macos")}

${shInstallPathCheck()}
# The install directory first, so install.log can hold everything said below.
install_path_is_trusted "$INSTALL_DIR" || exit 1
mkdir -p "$INSTALL_DIR/sca-policies"
chown 0:0 "$INSTALL_DIR" "$INSTALL_DIR/sca-policies" && chmod go-w "$INSTALL_DIR" "$INSTALL_DIR/sca-policies"
INSTALL_LOG="$INSTALL_DIR/install.log"
if printf '\\n==== %s  ExSIEM agent ${AGENT_VERSION} install ====\\n' "$(date '+%Y-%m-%d %H:%M:%S')" >> "$INSTALL_LOG" 2>/dev/null; then
  chmod 600 "$INSTALL_LOG" 2>/dev/null || true
else
  INSTALL_LOG=""
fi
say "ExSIEM endpoint agent ${AGENT_VERSION} — installing \\"${shDq(opts.agentName)}\\" (macOS / launchd)"
note "server   $EXSIEM_URL"
note "folder   $INSTALL_DIR"
[ -n "$INSTALL_LOG" ] && note "log      $INSTALL_LOG"

step "Checking this machine"
note "$(sw_vers -productName 2>/dev/null || uname -s) $(sw_vers -productVersion 2>/dev/null || uname -r), $(uname -m)"
command -v curl >/dev/null 2>&1 || { say "curl is required."; exit 1; }
case "$EXSIEM_TRUST" in
  anchor) note "trust    the server certificate this installer carries" ;;
  pin)    note "trust    the server certificate pinned in this installer (sha256 $(printf '%s' "$EXSIEM_SERVER_PIN" | cut -c1-16)...)" ;;
  *)      case "$EXSIEM_URL" in https://*) note "trust    public certificate authorities only (this installer carries no certificate for the server)" ;; *) note "trust    none — plain http" ;; esac ;;
esac

step "Checking the connection to $EXSIEM_URL"
probe_server

step "Node.js runtime"
# Ensure a usable Node 18+. Prefer one already on PATH; otherwise download the
# official prebuilt Node for macOS from nodejs.org into the agent dir.
NODE_BIN=""
${shTrustHelpers()}
ensure_node() {
  local cand major
  cand=$(command -v node 2>/dev/null || true)
  if [ -n "$cand" ]; then
    # Only adopt a PATH node that root alone controls — the file, every link
    # on the way to it, and every directory above them. This binary runs as
    # root in the service; nvm/volta/Homebrew installs live in user-writable
    # directories, so adopting one let any code running as that user replace
    # node and become root. It is decided BEFORE the binary is run: the version
    # check used to execute the PATH node as root first (AGT-13).
    if node_is_trusted "$cand"; then
      # "|| true": under set -e and pipefail a node that cannot even print its
      # version ended the whole install here, before the private copy was tried.
      major=$("$cand" -v 2>/dev/null | sed 's/v//' | cut -d. -f1) || true
      if [ "\${major:-0}" -ge 18 ]; then NODE_BIN="$cand"; note "found $NODE_BIN $("$cand" -v), root-owned — using it"; return; fi
      note "found Node $("$cand" -v) at $cand but the agent needs 18+ — installing a private copy"
    else
      note "found $cand on PATH, but it (or a link or directory on the way to it) is not root's alone — not running it; installing a private copy for the service"
    fi
  fi
  # A private copy already there gets the SAME test as a PATH node, before it is
  # run: it used to be adopted on sight — whoever owned it, whatever version.
  if [ -e "$INSTALL_DIR/node" ] || [ -L "$INSTALL_DIR/node" ]; then
    cand="$INSTALL_DIR/node/bin/node"
    if [ -x "$cand" ] && node_is_trusted "$cand"; then
      # "|| true": under set -e and pipefail a node that cannot even print its
      # version ended the whole install here, before the private copy was tried.
      major=$("$cand" -v 2>/dev/null | sed 's/v//' | cut -d. -f1) || true
      if [ "\${major:-0}" -ge 18 ] 2>/dev/null; then NODE_BIN="$cand"; note "using the private copy already at $NODE_BIN ($("$NODE_BIN" -v)), root-owned"; return; fi
      note "the private copy at $cand is not a working Node 18+ — replacing it"
    else
      note "the private copy at $INSTALL_DIR/node is not root's alone (or is incomplete) — not running it; replacing it"
    fi
    rm -rf "$INSTALL_DIR/node"
  fi
  note "no usable Node.js on this machine — downloading a private copy for the agent (from the ExSIEM server if it has one, else nodejs.org)"
  local nv="${NODE_DIST_VERSION}" arch narch tarball base tmp want got
  arch=$(uname -m)
  case "$arch" in
    arm64)  narch=arm64;;
    x86_64) narch=x64;;
    *) say "No prebuilt Node for architecture '$arch'. Install Node 18+ (e.g. 'brew install node') and re-run."; exit 1;;
  esac
  tarball="node-$nv-darwin-$narch.tar.gz"
  base="https://nodejs.org/dist/$nv"
  tmp="$(mktemp -d)"
  note "$tarball (a 30–45 MB download; progress below)"
  # Prefer the ExSIEM server's self-hosted Node cache (reachable on air-gapped
  # networks), fall back to nodejs.org.
  fetch_node() {
    if DL "$EXSIEM_URL/downloads/node/$1" "$2" 2>/dev/null; then return 0; fi
    PUB_DL "$base/$1" "$2"
  }
  # A runtime that cannot be verified is not installed (AGT-14): it used to be
  # unpacked and run as root, unverified, on a host without sha256sum. Checked
  # before the 30–45 MB download, so the operator learns it at once.
  if ! have_sha256; then
    say "This machine has no SHA-256 tool (sha256sum, shasum or openssl), so a downloaded Node runtime cannot be verified."
    say "Refusing to install an unverified Node runtime that would run as root. Install coreutils (sha256sum) or openssl, or a root-owned Node 18+, and re-run."
    exit 1
  fi
  with_progress "$tmp/$tarball" fetch_node "$tarball" "$tmp/$tarball" || { say "Failed to download Node ($tarball) from the ExSIEM server or nodejs.org"; exit 1; }
  note "received $(( $(wc -c < "$tmp/$tarball" 2>/dev/null | tr -d ' ' || echo 0) / 1048576 )) MB"
  # Fails closed on all three of: no checksum file, no entry for this tarball,
  # and a mismatch. See the Linux builder for why an empty $want was the easier
  # attack than forging a hash.
  fetch_node "SHASUMS256.txt" "$tmp/SHASUMS256.txt" || {
    say "Could not fetch SHASUMS256.txt from the ExSIEM server or nodejs.org."
    say "Refusing to install an unverified Node runtime that would run as root."
    exit 1; }
  want=$(awk -v f="$tarball" '$2==f {print $1}' "$tmp/SHASUMS256.txt")
  got=$(sha256_of "$tmp/$tarball") || got=""
  if [ -z "$want" ]; then
    say "SHASUMS256.txt carries no entry for $tarball — refusing to install an unverified Node."
    exit 1
  fi
  if [ -z "$got" ] || [ "$want" != "$got" ]; then
    say "Node download checksum mismatch — aborting for safety."; exit 1
  fi
  note "checksum verified against SHASUMS256.txt"
  note "unpacking to $INSTALL_DIR/node"
  mkdir -p "$INSTALL_DIR/node"
  # The tarball's files belong to its builder's uid. Unpacked by root they kept
  # it, so the binary this service runs as root belonged to whichever local
  # account has that uid. Root owns them, and nobody else may write them.
  tar -xzf "$tmp/$tarball" -C "$INSTALL_DIR/node" --strip-components=1 --no-same-owner
  chown -R 0:0 "$INSTALL_DIR/node"
  chmod -R go-w "$INSTALL_DIR/node"
  rm -rf "$tmp"
  NODE_BIN="$INSTALL_DIR/node/bin/node"
  note "Node ready: $("$NODE_BIN" -v) (private copy)"
}
ensure_node

step "Downloading the agent (${INSTALLED_JS.length} files from $EXSIEM_URL)"
finish_trust
${shDownloadRuntime(`# The running agent is stopped before its files are replaced; it is loaded
# again on the new ones below.
if [ -f /Library/LaunchDaemons/com.exsiem.agent.plist ]; then
  launchctl unload /Library/LaunchDaemons/com.exsiem.agent.plist 2>/dev/null && note "stopped the running agent while its files are replaced" || true
fi`)}

step "Configuring and registering the launchd daemon"
# Written ASIDE, root-only from its first byte, then renamed into place. It was
# first written with the default mode and chmod'ed afterwards (world-readable
# in between); then emptied in place and filled — so a reinstall that stopped
# between those two left an agent with no address and no key. The rename puts
# the whole file there or leaves the old one, and replaces a link left at that
# name instead of writing through it.
CONFIG_NEW="$INSTALL_DIR/.agent-config.json.new"
rm -f "$CONFIG_NEW"
( umask 077; : > "$CONFIG_NEW" )
cat > "$CONFIG_NEW" <<EOF
{
  "url": "$EXSIEM_URL",
  "${cred.kind}": "$EXSIEM_CREDENTIAL",
  "tlsVerify": $TLS_VERIFY$TRUST_JSON${signingKeyJsonLine()}
}
EOF
chmod 600 "$CONFIG_NEW"
if [ -d "$INSTALL_DIR/agent-config.json" ] && [ ! -L "$INSTALL_DIR/agent-config.json" ]; then rm -rf "$INSTALL_DIR/agent-config.json"; fi
mv -f "$CONFIG_NEW" "$INSTALL_DIR/agent-config.json"
note "wrote $INSTALL_DIR/agent-config.json (${cred.kind}; TLS verification $TLS_VERIFY) — readable by root only"
[ "$EXSIEM_TRUST" = anchor ] && note "wrote $INSTALL_DIR/server-ca.pem — the agent verifies the server against it"
${shConsoleCommand()}

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.exsiem.agent</string>
  <key>ProgramArguments</key>
  <array><string>$NODE_BIN</string><string>$INSTALL_DIR/exsiem-boot.js</string></array>
  <key>WorkingDirectory</key><string>$INSTALL_DIR</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
EOF
note "wrote $PLIST (com.exsiem.agent: runs $NODE_BIN at boot, kept alive)"

step "Starting the agent"
launchctl unload "$PLIST" 2>/dev/null || true
launchctl load "$PLIST"
note "launchd loaded com.exsiem.agent"
# launchctl list prints "PID Status Label"; a number in the first column is
# the agent running. Checked briefly — launchd may need a moment.
waited=0; agent_pid=""
while [ "$waited" -lt 5 ]; do
  agent_pid=$(launchctl list 2>/dev/null | awk '$3 == "com.exsiem.agent" && $1 != "-" { print $1 }' || true)
  [ -n "$agent_pid" ] && break
  sleep 1; waited=$((waited + 1))
done
say ""
if [ -n "$agent_pid" ]; then
  say "DONE — ExSIEM agent ${AGENT_VERSION} installed and running as pid $agent_pid ($(( SECONDS - INSTALL_T0 ))s)."
else
  say "DONE — ExSIEM agent ${AGENT_VERSION} installed and loaded by launchd ($(( SECONDS - INSTALL_T0 ))s); it has not reported a pid yet."
fi
note "it appears on the Agents page within a minute or two"
note "check:  sudo launchctl list | grep com.exsiem.agent"
`;
  return { filename: "exsiem-agent-install-macos.command", contentType: "text/x-shellscript; charset=utf-8", body: Buffer.from(body, "utf8") };
}

// ── Windows (scheduled task as SYSTEM) ────────────────────────────────────────
function buildWindowsPs1(opts: InstallerOpts): GeneratedInstaller {
  const url = sanitizeBaseUrl(opts.baseUrl);
  const cred = resolveInstallerCredential(opts);
  const trust = bakedTrust(opts.serverTrust);
  const body = `# ExSIEM endpoint agent installer (Windows) for "${psDq(opts.agentName)}"
# Run in an elevated PowerShell:  powershell -ExecutionPolicy Bypass -File exsiem-agent-install-windows.ps1
# Supported: Windows 10 / 11 and Windows Server 2016 / 2019 / 2022 / 2025
# (Windows PowerShell 5.1+; the ScheduledTasks module ships with all of these).
#
# -Url overrides the address baked in at download time. Use it when this file
# was generated from an address your endpoints do not share — a loopback address
# baked in while browsing ExSIEM on the server itself resolves, on this machine,
# to this machine:
#   powershell -ExecutionPolicy Bypass -File .\\exsiem-agent-install-windows.ps1 -Url https://siem.example.com
param(
  [string]$Url = "${psDq(url)}"
)
$ErrorActionPreference = "Stop"

# -- Saying what is happening ---------------------------------------------------
# An installer that downloads a Node runtime and twenty files and prints three
# lines in total is indistinguishable from one that has hung. Every step is
# announced below, and everything said is written to install.log beside the
# agent at the end - on failure too, naming the step that failed.
$script:ExsiemLog = New-Object System.Collections.Generic.List[string]
$script:ExsiemStep = 0
$ExsiemSteps = 6
$ExsiemStarted = Get-Date
function Say([string]$line) { [void]$script:ExsiemLog.Add($line); Write-Host $line }
function Note([string]$line) { Say ("      " + $line) }
function Step([string]$title) { $script:ExsiemStep++; Say ""; Say ("[" + $script:ExsiemStep + "/" + $ExsiemSteps + "] " + $title) }
function Write-InstallLog {
  try {
    if ($InstallDir -and (Test-Path -LiteralPath $InstallDir)) {
      $stamp = "==== " + (Get-Date -Format "yyyy-MM-dd HH:mm:ss") + "  ExSIEM agent ${AGENT_VERSION} install ===="
      [System.IO.File]::AppendAllText((Join-Path $InstallDir "install.log"), ($stamp + "\`r\`n" + ($script:ExsiemLog -join "\`r\`n") + "\`r\`n"), (New-Object System.Text.UTF8Encoding $false))
    }
  } catch { }
}
trap {
  Say ""
  Say ("ExSIEM agent install FAILED at step " + $script:ExsiemStep + "/" + $ExsiemSteps + ": " + $_.Exception.Message)
  Say "Fix the cause above and run this installer again - it is safe to re-run."
  Write-InstallLog
  exit 1
}

# Windows Server 2016 and older Windows 10 builds run PowerShell 5.1, whose
# .NET default negotiates only TLS 1.0/1.1 — so Invoke-WebRequest to a modern
# HTTPS server (TLS 1.2+) fails outright. Force TLS 1.2 (and 1.3 where the
# runtime supports it) before any download. Uses the numeric protocol values so
# it never throws on a runtime missing a named enum member.
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 -bor 12288
} catch {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
}

$ExsiemUrl = $Url.Trim().TrimEnd("/")
if ($ExsiemUrl -notmatch '^https?://') {
  throw "-Url must start with http:// or https:// (got: $ExsiemUrl)"
}
$ExsiemCredential = "${psDq(cred.value)}"
# Derived from the URL in force, never baked: a script generated over http and
# re-pointed at https with -Url must verify that certificate.
$ExsiemTlsVerify = $ExsiemUrl.ToLower().StartsWith("https://")
$InstallDir = "C:\\ExSIEM-Agent"

# THE SERVER'S CERTIFICATE, as the server saw it when this file was generated
# (server/lib/serverTrustAnchor.ts): a CA or self-signed certificate to verify
# against (base64 DER, comma-separated), or a self-signed certificate to pin
# (sha256). Without them, a server using ExSIEM's default self-signed
# certificate refused this script's downloads and then the agent itself --
# Node, which the agent runs on, never reads the Windows certificate store.
$ExsiemServerCa = "${trust.caB64}"
$ExsiemServerPin = "${trust.pin}"
$ExsiemHttps = $ExsiemUrl.ToLower().StartsWith("https://")
$global:ExsiemAnchors = @()
$global:ExsiemPin = ""
if ($ExsiemHttps -and $ExsiemServerCa) {
  foreach ($b in $ExsiemServerCa.Split(",")) {
    if ($b) { $global:ExsiemAnchors += [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($b)) }
  }
}
if ($ExsiemHttps -and $ExsiemServerPin) { $global:ExsiemPin = $ExsiemServerPin.ToLower(); $ExsiemTlsVerify = $false }
if ($global:ExsiemAnchors.Count -gt 0 -or $global:ExsiemPin) {
  # The check below is a Windows PowerShell (5.1) mechanism; PowerShell 7
  # ignores it. Re-run under Windows PowerShell rather than fail the download.
  if ($PSVersionTable.PSEdition -eq "Core") {
    & (Join-Path $env:SystemRoot "System32\\WindowsPowerShell\\v1.0\\powershell.exe") -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath -Url $ExsiemUrl
    exit $LASTEXITCODE
  }
  # Accept what Windows already trusts; otherwise only this server's own
  # certificate -- by pin, or by a chain that ends at the carried CA and names
  # the host dialled. Every other certificate is still refused.
  [System.Net.ServicePointManager]::ServerCertificateValidationCallback = {
    param($sender, $certificate, $chain, $errors)
    if ($errors -eq [System.Net.Security.SslPolicyErrors]::None) { return $true }
    if ($null -eq $certificate) { return $false }
    $leaf = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certificate)
    if ($global:ExsiemPin) {
      $sha = [System.Security.Cryptography.SHA256]::Create()
      $hex = -join ($sha.ComputeHash($leaf.RawData) | ForEach-Object { $_.ToString("x2") })
      return ($hex -eq $global:ExsiemPin)
    }
    if (($errors -band [System.Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) -ne 0) { return $false }
    $c = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $c.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    $c.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::AllowUnknownCertificateAuthority
    foreach ($a in $global:ExsiemAnchors) { [void]$c.ChainPolicy.ExtraStore.Add($a) }
    if (-not $c.Build($leaf)) { return $false }
    $top = $c.ChainElements[$c.ChainElements.Count - 1].Certificate
    foreach ($a in $global:ExsiemAnchors) { if ($top.Thumbprint -eq $a.Thumbprint) { return $true } }
    return $false
  }
}

# Harden the install directory BEFORE anything is written into it.
#
# A directory created directly under C:\\ inherits the drive-root DACL, which
# grants BUILTIN\\Users read+execute AND create-folders. So a STANDARD USER can
# create C:\\ExSIEM-Agent before an admin ever runs this installer, becoming
# CREATOR OWNER with inherited Full Control; the elevated installer would then
# populate that user-owned folder and register a scheduled task that runs
# exsiem-agent.js from it as SYSTEM at startup. Overwriting exsiem-agent.js --
# or node\\node.exe, which Ensure-Node adopts unverified whenever it already
# exists -- is then a straight path to SYSTEM. Even without the pre-creation
# trick, the inherited Users:(OI)(CI)(RX) made agent-config.json (which holds
# the enrollment apiKey) readable by every local user, while the Linux, macOS
# and .deb paths all chmod 600 it.
function Initialize-SecureInstallDir($path) {
  $sysSid   = "S-1-5-18"      # NT AUTHORITY\\SYSTEM
  $adminSid = "S-1-5-32-544"  # BUILTIN\\Administrators
  # A REPARSE POINT anywhere above the install directory redirects the whole
  # subtree, and the drive-root DACL that lets a standard user pre-create
  # C:\\ExSIEM-Agent lets them create it as a JUNCTION just as easily. Owning
  # the directory is then unnecessary: the elevated installer follows the link
  # and populates somewhere else entirely, and the SYSTEM task launches from
  # there. Checked before the owner, because an untrusted target's owner is
  # the wrong question.
  $probe = $path
  while ($probe) {
    if (Test-Path -LiteralPath $probe) {
      $it = Get-Item -LiteralPath $probe -Force
      if ([int]($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$probe on the way to $path is a reparse point (a junction or symbolic link). A redirected install directory decides what the SYSTEM agent task launches. Remove it, then re-run this installer."
      }
    }
    $parent = Split-Path -Parent $probe
    if ($parent -eq $probe) { break }
    $probe = $parent
  }
  if (Test-Path $path) {
    $owner = (Get-Acl $path).Owner
    $ownerSid = $owner
    try {
      $ownerSid = (New-Object System.Security.Principal.NTAccount($owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch { }
    # Trusted owners: SYSTEM, the Administrators group, the elevated operator
    # running this installer (the usual owner after a previous run, since modern
    # Windows makes the object CREATOR the owner), or any member of the local
    # Administrators group. Anything else means an unprivileged account got there
    # first, and adopting its directory is what hands away SYSTEM.
    $meSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    $trusted = ($ownerSid -eq $sysSid -or $ownerSid -eq $adminSid -or $ownerSid -eq $meSid)
    if (-not $trusted) {
      try {
        foreach ($m in (Get-LocalGroupMember -SID $adminSid -ErrorAction Stop)) {
          if ($m.SID.Value -eq $ownerSid) { $trusted = $true }
        }
      } catch { }
    }
    if (-not $trusted) {
      throw "$path already exists and is owned by '$owner', which is not SYSTEM, an administrator, or you. An unprivileged user may have pre-created it to capture the SYSTEM agent. Inspect and remove it, then re-run this installer."
    }
  } else {
    New-Item -ItemType Directory -Force -Path $path | Out-Null
  }
  # Explicit, inheritance-free DACL: SYSTEM + Administrators only. Well-known
  # SIDs rather than localized names, so this works on any language of Windows.
  & icacls $path /inheritance:r /grant:r ("*" + $sysSid + ":(OI)(CI)F") ("*" + $adminSid + ":(OI)(CI)F") | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Failed to secure $path (icacls exit $LASTEXITCODE)" }
  # The account running this installer gets an explicit ACE of its own when it
  # creates the directory (the parent's CREATOR OWNER entry, materialised), and
  # /inheritance:r leaves it because it is not inherited. Strip it by SID unless
  # the installer is SYSTEM itself, so the DACL is exactly the two lines above.
  $installerSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
  if ($installerSid -ne $sysSid -and $installerSid -ne $adminSid) {
    & icacls $path /remove:g ("*" + $installerSid) | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to remove the installer's own ACE from $path (icacls exit $LASTEXITCODE)" }
  }
  # READ IT BACK. Applying a DACL and verifying one are different claims, and
  # only the second is worth making about the directory a SYSTEM task launches
  # from: an icacls that returns 0 and leaves a Users ACE in place is
  # indistinguishable from one that worked, which is exactly the "green over
  # nothing" this installer has shipped before.
  # icacls prefixes the PATH to its first entry, and on a runner that path is
  # under C:\\Users — which would match the "Users" test below and fail a
  # correctly-secured directory. Strip it, exactly as tests/_platform.ts does.
  $aces = @(& icacls $path | ForEach-Object {
      $line = $_.Trim()
      if ($line.StartsWith($path, [System.StringComparison]::OrdinalIgnoreCase)) { $line = $line.Substring($path.Length).Trim() }
      $line
    } | Where-Object { $_ -like "*:(*" })
  if ($aces.Count -eq 0) { throw "$path reported no access-control entries at all after hardening" }
  foreach ($ace in $aces) {
    if ($ace -match 'Users|Everyone|Authenticated|INTERACTIVE|S-1-1-0|S-1-5-11|S-1-5-32-545') {
      throw "$path is still accessible to '$ace' after hardening. Only SYSTEM and Administrators may modify the directory the SYSTEM agent task launches from."
    }
    if ($ace -notmatch 'SYSTEM|S-1-5-18|Administrators|S-1-5-32-544') {
      throw "$path carries an unexpected access-control entry after hardening: '$ace'"
    }
    if ($ace -match '\\(I\\)') {
      throw "$path still carries an INHERITED entry ('$ace') — /inheritance:r did not take, so the parent's DACL still governs it."
    }
  }
}
Say "ExSIEM endpoint agent ${AGENT_VERSION} - installing '${psDq(opts.agentName)}' (Windows / scheduled task)"
Note "server   $ExsiemUrl"
Note "folder   $InstallDir"

Step "Checking this machine"
$ExsiemIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$ExsiemIsAdmin = (New-Object Security.Principal.WindowsPrincipal($ExsiemIdentity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $ExsiemIsAdmin) {
  throw "this installer needs an elevated PowerShell (right-click PowerShell, Run as administrator): it writes $InstallDir and registers a task that runs as SYSTEM."
}
Note ("Windows " + [Environment]::OSVersion.Version.ToString() + ", PowerShell " + $PSVersionTable.PSVersion.ToString() + ", " + $env:PROCESSOR_ARCHITECTURE + ", running as " + $ExsiemIdentity.Name)
if ($global:ExsiemAnchors.Count -gt 0) { Note "trust    the server certificate this installer carries" }
elseif ($global:ExsiemPin) { Note ("trust    the server certificate pinned in this installer (sha256 " + $global:ExsiemPin.Substring(0, 16) + "...)") }
elseif ($ExsiemHttps) { Note "trust    certificates Windows already trusts (this installer carries none for the server)" }
else { Note "trust    none - plain http" }

# BEFORE anything is written: a wrong address or a changed certificate leaves
# the machine untouched and is named here, instead of surfacing as a failed
# download later or as an agent that installs and then reports nothing.
Step "Checking the connection to $ExsiemUrl"
try {
  $ExsiemHealth = Invoke-WebRequest -UseBasicParsing -Uri "$ExsiemUrl/api/health" -TimeoutSec 45
  Note ("reached - ExSIEM answered (HTTP " + $ExsiemHealth.StatusCode + ")")
} catch {
  if ($_.Exception.Response) {
    Note ("reached - but $ExsiemUrl/api/health answered an HTTP error (" + $_.Exception.Message + "); is that address really an ExSIEM server? Continuing.")
  } else {
    throw ("could not reach $ExsiemUrl from this machine: " + $_.Exception.Message + " Nothing was installed. Check the address (-Url), DNS, firewall or proxy, then run this installer again.")
  }
}

Step "Securing the install folder $InstallDir"
Initialize-SecureInstallDir $InstallDir
Note "access   SYSTEM and Administrators only, read back from the folder's DACL"

# Ensure a usable Node 18+. Prefer one already on PATH; otherwise download the
# official prebuilt Node for Windows from nodejs.org into the install dir and
# use that node.exe — the operator no longer has to install Node by hand.
function Ensure-Node {
  $existing = Get-Command node -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($existing) {
    try {
      $ver = (& node -v) -replace '[^0-9.]',''
      if ([int]($ver.Split('.')[0]) -ge 18) {
        # Only adopt a node.exe under a machine-wide, Administrators-owned
        # location. nvm-windows / scoop / volta install under the user's
        # profile, and this task runs as SYSTEM: adopting one of those let
        # any code running as that user replace node.exe and run as SYSTEM.
        $src = $existing.Source
        $trusted = @($env:ProgramFiles, \${env:ProgramFiles(x86)}, $env:SystemRoot) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\\') + '\\' }
        $inTrusted = $false
        foreach ($t in $trusted) { if ($src.StartsWith($t, [System.StringComparison]::OrdinalIgnoreCase)) { $inTrusted = $true } }
        if ($inTrusted) { Note ("found Node v" + $ver + " at " + $src + " - using it"); return $src }
        Note "found Node v$ver at $src but it is outside Program Files/Windows - installing a private copy for the SYSTEM task"
      } else {
        Note "found Node v$ver but the agent needs 18+ - installing a private copy"
      }
    } catch { }
  }
  $localNode = Join-Path $InstallDir "node\\node.exe"
  if (Test-Path $localNode) { Note ("using the private copy already at " + $localNode); return $localNode }

  Note "no usable Node.js on this machine - downloading a private copy for the agent (from the ExSIEM server if it has one, else nodejs.org)"
  switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { $narch = "x64" }
    "ARM64" { $narch = "arm64" }
    "x86"   { $narch = "x86" }
    default { $narch = "x64" }
  }
  $nv = "${NODE_DIST_VERSION}"
  $zip = "node-$nv-win-$narch.zip"
  Note "$zip (about 30 MB; PowerShell shows the download's progress)"
  $base = "https://nodejs.org/dist/$nv"
  $tmp = Join-Path $env:TEMP ("exsiem-node-" + [System.Guid]::NewGuid().ToString())
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null
  # Prefer the ExSIEM server's self-hosted Node cache (reachable on air-gapped
  # networks), fall back to nodejs.org.
  function Get-NodeFile($name, $out) {
    try { Invoke-WebRequest -UseBasicParsing -Uri "$ExsiemUrl/downloads/node/$name" -OutFile $out; return } catch { }
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $out
  }
  Get-NodeFile $zip "$tmp\\$zip"
  # FAILS CLOSED on every branch. This previously failed open twice over: the
  # outer catch swallowed a FAILED SHASUMS256.txt download, and the "if line"
  # test skipped verification when the file carried no entry for this zip. Node is
  # unpacked and then run as SYSTEM by the scheduled task, so an unverified
  # download is an attacker-supplied SYSTEM binary for anyone who can influence
  # it — and deleting one line from a checksum file is far easier than forging a
  # SHA-256.
  try {
    Get-NodeFile "SHASUMS256.txt" "$tmp\\SHASUMS256.txt"
  } catch {
    throw "Could not fetch SHASUMS256.txt from the ExSIEM server or nodejs.org. Refusing to install an unverified Node runtime that would run as SYSTEM."
  }
  $line = (Select-String -Path "$tmp\\SHASUMS256.txt" -Pattern ([regex]::Escape($zip)) | Select-Object -First 1).Line
  if (-not $line) {
    throw "SHASUMS256.txt carries no entry for $zip — refusing to install an unverified Node."
  }
  $wantHash = ($line -split '\\s+')[0]
  $gotHash = (Get-FileHash -Algorithm SHA256 "$tmp\\$zip").Hash
  if (-not $wantHash) {
    throw "SHASUMS256.txt entry for $zip has no hash — refusing to install an unverified Node."
  }
  if ($wantHash.ToLower() -ne $gotHash.ToLower()) {
    throw "Node download checksum mismatch — aborting for safety."
  }
  Note "checksum verified against SHASUMS256.txt"
  Note ("unpacking to " + (Join-Path $InstallDir "node"))
  $unzip = Join-Path $InstallDir "node-tmp"
  if (Test-Path $unzip) { Remove-Item -Recurse -Force $unzip }
  Expand-Archive -Path "$tmp\\$zip" -DestinationPath $unzip -Force
  $extracted = Join-Path $unzip "node-$nv-win-$narch"
  $target = Join-Path $InstallDir "node"
  if (Test-Path $target) { Remove-Item -Recurse -Force $target }
  Move-Item -Force $extracted $target
  Remove-Item -Recurse -Force $unzip
  Remove-Item -Recurse -Force $tmp
  Note ("Node ready: " + (& (Join-Path $target "node.exe") -v) + " (private copy)")
  return (Join-Path $InstallDir "node\\node.exe")
}
Step "Node.js runtime"
$nodePath = Ensure-Node
Note ("using " + $nodePath)

Step "Downloading the agent (${INSTALLED_JS.length} files from $ExsiemUrl)"
New-Item -ItemType Directory -Force -Path "$InstallDir\\sca-policies" | Out-Null
# -UseBasicParsing: required on Server Core / freshly-imaged hosts where the IE
# engine Invoke-WebRequest otherwise depends on has never been initialized (it
# is the default and harmless on Windows 10/11 and Server 2019+).
# Each file is named as it is fetched: this is the stretch that used to be
# silent, and the one an operator most wants to see moving.
$ExsiemFiles = @(${INSTALLED_JS.map((f) => JSON.stringify(f)).join(", ")})
$ExsiemI = 0
foreach ($f in @($ExsiemFiles)) {
  $ExsiemI++
  Note ("[" + $ExsiemI + "/" + $ExsiemFiles.Count + "] " + $f)
  Invoke-WebRequest -UseBasicParsing -Uri "$ExsiemUrl/downloads/agent/$f" -OutFile "$InstallDir\\$f"
}
Note "[policy] ${RUNTIME_POLICY_WINDOWS}"
try { Invoke-WebRequest -UseBasicParsing -Uri "$ExsiemUrl/downloads/agent/${RUNTIME_POLICY_WINDOWS}" -OutFile "$InstallDir\\${RUNTIME_POLICY_WINDOWS.replace("/", "\\")}" }
catch { Note "  (not on this server - configuration assessment runs without a baseline policy)" }
Note ("all " + $ExsiemFiles.Count + " files in " + $InstallDir)

Step "Configuring and registering the scheduled task"
$cfg = @{ url = $ExsiemUrl; ${cred.kind} = $ExsiemCredential; tlsVerify = $ExsiemTlsVerify${signingKeyPsEntry()} }
# The carried CA, where the agent reads it: the server's certificate plus the
# roots compiled into the agent's Node, so a later move to a public certificate
# keeps working. A pin needs no file.
$caFile = Join-Path $InstallDir "server-ca.pem"
if ($global:ExsiemAnchors.Count -gt 0) {
  $pems = @($global:ExsiemAnchors | ForEach-Object {
    "-----BEGIN CERTIFICATE-----\`n" + [Convert]::ToBase64String($_.RawData, [Base64FormattingOptions]::InsertLineBreaks) + "\`n-----END CERTIFICATE-----"
  })
  $roots = (& $nodePath -e "process.stdout.write(require('tls').rootCertificates.join('\\n'))") -join "\`n"
  [System.IO.File]::WriteAllText($caFile, (($pems + $roots) -join "\`n") + "\`n", (New-Object System.Text.UTF8Encoding $false))
  $cfg.serverCaPath = $caFile
  Note ("wrote " + $caFile + " - the agent verifies the server against it")
} elseif (Test-Path -LiteralPath $caFile) {
  Remove-Item -LiteralPath $caFile -Force
}
if ($global:ExsiemPin) { $cfg.serverFingerprint = $global:ExsiemPin }
$config = $cfg | ConvertTo-Json
# Inherits the SYSTEM+Administrators-only DACL applied by
# Initialize-SecureInstallDir above -- the Windows equivalent of the chmod 600
# the Linux/macOS/.deb paths apply to this same file. It holds the apiKey.
# BOM-less on purpose: under Windows PowerShell 5.1 (the interpreter the run
# line above invokes) 'Set-Content -Encoding UTF8' prefixes a byte-order mark,
# JSON.parse in the agent refused the file, and every host this script set up
# exited "EXSIEM_URL is required" and never registered.
[System.IO.File]::WriteAllText("$InstallDir\\agent-config.json", $config, (New-Object System.Text.UTF8Encoding $false))
Note "wrote $InstallDir\\agent-config.json (${cred.kind}; TLS verification $ExsiemTlsVerify) - readable by SYSTEM and Administrators only"

$action = New-ScheduledTaskAction -Execute $nodePath -Argument "$InstallDir\\exsiem-boot.js" -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
# Robustness for a long-lived agent across every Windows edition:
#  - ExecutionTimeLimit 0  → disable the DEFAULT 72-hour limit, which would
#    otherwise make Windows STOP the agent after 3 days of uptime.
#  - AllowStartIfOnBatteries / DontStopIfGoingOnBatteries → keep it running on
#    Windows 10/11 laptops (default task settings kill tasks on battery).
#  - RestartCount/Interval → auto-recover from a crash without a reboot.
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName "ExSIEM Agent" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Note "registered scheduled task 'ExSIEM Agent' (SYSTEM, at startup, restarts on failure, no 72-hour limit)"

Step "Starting the agent"
Start-ScheduledTask -TaskName "ExSIEM Agent"
# Read the task's state back rather than trust Start-ScheduledTask: the
# scheduler accepting a task is not the agent running. Up to 20 seconds, saying
# so every few, because twenty silent seconds here is the stall this file
# exists to prevent.
$ExsiemDeadline = (Get-Date).AddSeconds(20)
$ExsiemState = ""
$ExsiemPolls = 0
while ((Get-Date) -lt $ExsiemDeadline) {
  $ExsiemState = [string](Get-ScheduledTask -TaskName "ExSIEM Agent" -ErrorAction SilentlyContinue).State
  if ($ExsiemState -eq "Running") { break }
  $ExsiemPolls++
  if ($ExsiemPolls % 3 -eq 0) { Note ("still waiting (" + [int]((Get-Date) - $ExsiemStarted).TotalSeconds + "s) - task state " + $ExsiemState) }
  Start-Sleep -Seconds 2
}
$ExsiemTook = [int]((Get-Date) - $ExsiemStarted).TotalSeconds
if ($ExsiemState -eq "Running") {
  Note "scheduled task 'ExSIEM Agent': Running"
  Say ""
  Say ("DONE - ExSIEM agent ${AGENT_VERSION} installed and running (" + $ExsiemTook + "s).")
  Note "it appears on the Agents page within a minute or two"
  Note "check:  Get-ScheduledTask 'ExSIEM Agent' | Select-Object State; Get-ScheduledTaskInfo 'ExSIEM Agent'"
  Write-InstallLog
} else {
  Say ""
  Say ("INSTALLED, but the scheduled task is not running (state: " + $ExsiemState + ", after " + $ExsiemTook + "s).")
  Note "diagnose:  Get-ScheduledTaskInfo 'ExSIEM Agent' (LastTaskResult), then run the agent by hand to see its output:"
  Note ("           & '" + $nodePath + "' '" + $InstallDir + "\\exsiem-boot.js'")
  Write-InstallLog
  exit 1
}
`;
  return { filename: installerFilename("windows-ps1"), contentType: "application/octet-stream", body: windowsPowerShellText(body) };
}

/**
 * Windows PowerShell 5.1 — the PowerShell every Windows ships with — reads a
 * script that carries no byte-order mark as ANSI, and its parser treats the
 * smart quote that an em-dash's UTF-8 bytes decode to (0x94 in cp1252 is U+201D)
 * as a string terminator. The Windows lane's first parse of these installers
 * failed on exactly that: every `throw "… — refusing …"` ended its string at
 * the dash. So the script goes out with a UTF-8 BOM, which 5.1 honours, and
 * with ASCII dashes, so a copy that lost the mark (pasted into a console,
 * re-saved by an editor) still parses. A quotation mark outside ASCII is
 * refused outright rather than translated: translated, it would open or close
 * a string exactly as 5.1 would read it.
 */
export function windowsPowerShellText(script: string): Buffer {
  const ascii = script.replace(/[\u2013\u2014]/g, "-");
  const smart = /[\u2018\u2019\u201c\u201d]/.exec(ascii);
  if (smart) throw new Error(`a Windows PowerShell installer must not contain the quotation mark ${JSON.stringify(smart[0])}: Windows PowerShell 5.1 parses it as a quote`);
  return Buffer.from("\uFEFF" + ascii, "utf8");
}

// ── Docker ────────────────────────────────────────────────────────────────────
// Docker was the ONE target of five that created sca-policies/ and then left it
// empty. Linux, macOS and Windows fetch RUNTIME_POLICY; the .deb ships it in the
// package. So enabling SCA — a documented feature, and one the package
// description advertises as "configuration assessment" — worked everywhere
// except Docker, where the agent logged "[sca] Policy file not found" and
// assessed nothing. (It warns rather than reporting a clean pass, so this was a
// packaging inconsistency, not false compliance.)
//
// Fetched best-effort (`|| true`), matching the other three. That matters more
// here than anywhere else: this is a single `&&` chain that ends in `node
// exsiem-agent.js`, so an unconditional wget failure would abort the boot
// command, and `restart: unless-stopped` would turn one missing file into a
// permanent restart loop for an agent that is otherwise fully functional.
function buildDockerCompose(opts: InstallerOpts): GeneratedInstaller {
  const url = sanitizeBaseUrl(opts.baseUrl);
  const cred = resolveInstallerCredential(opts);
  const dl = INSTALLED_JS.map((f) => `wget -qO /app/${f} ${url}/downloads/agent/${f}`).join(" && ");
  const body = `# ExSIEM endpoint agent (Docker) for "${safeText(opts.agentName)}"
# Save as docker-compose.yml and run:  docker compose up -d
services:
  exsiem-agent:
    image: node:20-alpine
    container_name: exsiem-agent
    restart: unless-stopped
    network_mode: host
    environment:
      EXSIEM_URL: "${url}"
      ${cred.kind === "apiKey" ? "EXSIEM_API_KEY" : "EXSIEM_ENROLL_TOKEN"}: "${cred.value}"
      TLS_VERIFY: "${url.startsWith("https://") ? "true" : "false"}"${signingKeyComposeLine()}
    volumes:
      - /var/log:/var/log:ro
    working_dir: /app
    command:
      - sh
      - -c
      - "mkdir -p /app/sca-policies && ${dl} && (wget -qO /app/${RUNTIME_POLICY} ${url}/downloads/agent/${RUNTIME_POLICY} || true) && node exsiem-boot.js"
`;
  return { filename: "docker-compose.yml", contentType: "application/x-yaml; charset=utf-8", body: Buffer.from(body, "utf8") };
}

// ── Debian .deb (minimal ar + ustar tar + gzip, no deps) ──────────────────────
function tarHeader(name: string, size: number, mode: number, typeflag: string): Buffer {
  const h = Buffer.alloc(512, 0);
  const put = (str: string, off: number, len: number) => { h.write(str.slice(0, len), off, "utf8"); };
  put(name, 0, 100);
  put(mode.toString(8).padStart(7, "0") + "\0", 100, 8);
  put("0000000\0", 108, 8); // uid
  put("0000000\0", 116, 8); // gid
  put(size.toString(8).padStart(11, "0") + "\0", 124, 12);
  put("00000000000\0", 136, 12); // mtime 0 (deterministic)
  h.write("        ", 148, 8, "ascii"); // checksum placeholder (8 spaces)
  put(typeflag, 156, 1);
  put("ustar\0", 257, 6);
  put("00", 263, 2);
  put("root", 265, 32);
  put("root", 297, 32);
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += h[i];
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
  return h;
}

interface TarEntry { name: string; content?: Buffer; mode: number; dir?: boolean; }

function buildTarGz(entries: TarEntry[]): Buffer {
  const chunks: Buffer[] = [];
  for (const e of entries) {
    if (e.dir) {
      chunks.push(tarHeader(e.name.endsWith("/") ? e.name : e.name + "/", 0, e.mode, "5"));
    } else {
      const data = e.content ?? Buffer.alloc(0);
      chunks.push(tarHeader(e.name, data.length, e.mode, "0"));
      chunks.push(data);
      const pad = (512 - (data.length % 512)) % 512;
      if (pad) chunks.push(Buffer.alloc(pad, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0)); // two zero blocks = end of archive
  return gzipSync(Buffer.concat(chunks));
}

function arMember(name: string, data: Buffer, mode: string): Buffer {
  const header = Buffer.alloc(60, 0x20); // space-filled
  header.write(name.padEnd(16, " "), 0, 16, "ascii");
  header.write("0".padEnd(12, " "), 16, 12, "ascii");       // mtime
  header.write("0".padEnd(6, " "), 28, 6, "ascii");          // uid
  header.write("0".padEnd(6, " "), 34, 6, "ascii");          // gid
  header.write(mode.padEnd(8, " "), 40, 8, "ascii");         // mode
  header.write(String(data.length).padEnd(10, " "), 48, 10, "ascii"); // size
  header.write("`\n", 58, 2, "ascii");                       // magic
  const out = [header, data];
  if (data.length % 2 === 1) out.push(Buffer.from("\n", "ascii")); // even-align
  return Buffer.concat(out);
}

function buildDeb(opts: InstallerOpts, runtimeFiles: RuntimeFile[]): GeneratedInstaller {
  const cred = resolveInstallerCredential(opts);
  const url = sanitizeBaseUrl(opts.baseUrl);

  const control =
    `Package: exsiem-agent\n` +
    `Version: ${AGENT_VERSION}\n` +
    `Section: admin\n` +
    `Priority: optional\n` +
    `Architecture: all\n` +
    `Depends: nodejs (>= 18)\n` +
    `Maintainer: ExSIEM <noreply@exsiem.local>\n` +
    `Description: ExSIEM Endpoint Agent\n` +
    ` Lightweight endpoint agent for log collection, file integrity monitoring,\n` +
    ` configuration assessment, and asset inventory.\n`;

  // The config — and the API key inside it — ships as a 0600 conffile in
  // data.tar, NOT inside postinst. dpkg keeps maintainer scripts at
  // /var/lib/dpkg/info/<pkg>.postinst with mode 0755 for the life of the
  // package, so an apiKey written there was world-readable to every local
  // user (forge this host's logs/heartbeats, read pushed rules, acknowledge
  // pending containment actions). Listing it in `conffiles` makes dpkg
  // preserve an operator-edited copy on upgrade instead of overwriting it.
  const signingKey = installerSigningKey();
  // The server's certificate (see shellTrust). The package is built here, so
  // the bundle is too: the carried CA, then the public roots Node ships with,
  // so the agent keeps working if the server later moves to a public CA.
  const trust = url.startsWith("https://") ? shellTrust(opts.serverTrust) : shellTrust(undefined);
  const caFile = "/opt/exsiem-agent/server-ca.pem";
  const configJson = JSON.stringify({
    url,
    [cred.kind]: cred.value,
    // The agent checks serverFingerprint only when tlsVerify is off.
    tlsVerify: url.startsWith("https://") && trust.mode !== "pin",
    ...(trust.mode === "anchor" ? { serverCaPath: caFile } : {}),
    ...(trust.mode === "pin" ? { serverFingerprint: trust.pin } : {}),
    ...(signingKey ? { serverSigningKey: signingKey } : {}),
  }, null, 2) + "\n";
  const conffiles = "/opt/exsiem-agent/agent-config.json\n";

  const postinst = `#!/bin/sh
set -e
CONFIG="/opt/exsiem-agent/agent-config.json"
chmod 600 "$CONFIG" 2>/dev/null || true
echo "ExSIEM agent: files unpacked to /opt/exsiem-agent"
cat > /etc/systemd/system/exsiem-agent.service <<EOF
[Unit]
Description=ExSIEM Endpoint Agent
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/exsiem-agent
ExecStart=/usr/bin/node /opt/exsiem-agent/exsiem-boot.js
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
echo "ExSIEM agent: wrote /etc/systemd/system/exsiem-agent.service"
# ── Activation ───────────────────────────────────────────────────────────────
# Every step used to end in "|| true" and the script ended in "exit 0", so dpkg
# reported a clean install even when daemon-reload, enable and restart had ALL
# failed. An operator then had a package apt calls installed, a fleet console
# with no agent, and nothing anywhere saying so — the worst shape for a security
# agent, because the gap looks like coverage.
#
# The distinction that matters is "systemd is not the init system here"
# (containers, chroots, WSL — legitimate, and the package should still install)
# versus "systemd is present and refused" (a real failure). Only the first is
# tolerated, and it is stated rather than hidden.
# EXSIEM_SYSTEMD_MARKER_DIR exists ONLY so the packaging test can exercise the
# no-systemd branch on a systemd host without touching the real /run (B41
# P4-01) — unset in every real install, where the default below applies.
# /run/systemd/system is systemd's own sd_booted() test and the one Debian
# maintainer scripts use. "systemctl is-system-running" is NOT a substitute: it
# exits non-zero when the system is merely DEGRADED — a normal state on a host
# with one unrelated failed unit — which would misread a live systemd as absent
# and skip activation in silence, reintroducing this defect through the check
# meant to fix it.
SD_MARKER="\${EXSIEM_SYSTEMD_MARKER_DIR:-/run/systemd/system}"
if ! command -v systemctl >/dev/null 2>&1 || [ ! -d "$SD_MARKER" ]; then
  echo "ExSIEM agent: files installed. systemd is not managing this system, so the agent was NOT started."
  echo "ExSIEM agent: start it with your init system, or run: /usr/bin/node /opt/exsiem-agent/exsiem-boot.js"
  exit 0
fi

echo "ExSIEM agent: enabling and starting the service..."
activation_failed=0
systemctl daemon-reload   || { echo "ExSIEM agent: systemctl daemon-reload FAILED" >&2; activation_failed=1; }
systemctl enable exsiem-agent  || { echo "ExSIEM agent: systemctl enable FAILED — the agent will NOT start at boot" >&2; activation_failed=1; }
systemctl restart exsiem-agent || { echo "ExSIEM agent: systemctl restart FAILED — the agent is NOT running" >&2; activation_failed=1; }

# Asking systemd what it actually did, rather than trusting that the commands
# returned 0: "enable" and "restart" can each succeed and still leave a unit that
# is not enabled or has already died.
systemctl is-enabled exsiem-agent >/dev/null 2>&1 || { echo "ExSIEM agent: unit is not enabled — it will NOT start at boot" >&2; activation_failed=1; }
systemctl is-active  exsiem-agent >/dev/null 2>&1 || { echo "ExSIEM agent: unit is not active — no telemetry is being sent" >&2; activation_failed=1; }

if [ "$activation_failed" -ne 0 ]; then
  echo "ExSIEM agent: INSTALL INCOMPLETE — the package is unpacked but the agent is not running." >&2
  echo "ExSIEM agent: diagnose with: systemctl status exsiem-agent; journalctl -u exsiem-agent -n 50" >&2
  exit 1
fi

echo "ExSIEM agent installed and started. Check: systemctl status exsiem-agent"
exit 0
`;

  // Removal. There was no prerm or postrm: `apt remove exsiem-agent` deleted
  // the files under a service that kept running and stayed enabled, with its
  // unit file (written by postinst, so not dpkg's to remove) left behind.
  // An upgrade is not a removal — postinst restarts the service on the new files.
  const prerm = `#!/bin/sh
set -e
case "$1" in remove|deconfigure) ;; *) exit 0 ;; esac
SD_MARKER="\${EXSIEM_SYSTEMD_MARKER_DIR:-/run/systemd/system}"
if command -v systemctl >/dev/null 2>&1 && [ -d "$SD_MARKER" ]; then
  echo "ExSIEM agent: stopping and disabling the service..."
  systemctl disable --now exsiem-agent || echo "ExSIEM agent: systemctl could not stop/disable exsiem-agent — check: systemctl status exsiem-agent" >&2
  # The files must not be taken from under a running service: this only warned
  # and went on, so dpkg deleted the runtime of an agent that was still up.
  # A failing prerm makes dpkg stop the removal and leave the package installed.
  if systemctl is-active --quiet exsiem-agent; then
    echo "ExSIEM agent: the service is still running, so the package is NOT being removed. Stop it (systemctl stop exsiem-agent) and run the removal again." >&2
    exit 1
  fi
fi
exit 0
`;
  const postrm = `#!/bin/sh
set -e
case "$1" in
  remove|purge)
    rm -f /etc/systemd/system/exsiem-agent.service
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
    ;;
esac
# purge also takes what the agent wrote beside its files: state, spool, log.
if [ "$1" = purge ]; then rm -rf /opt/exsiem-agent; fi
exit 0
`;

  const controlTar = buildTarGz([
    { name: "./control", content: Buffer.from(control, "utf8"), mode: 0o644 },
    { name: "./conffiles", content: Buffer.from(conffiles, "utf8"), mode: 0o644 },
    { name: "./postinst", content: Buffer.from(postinst, "utf8"), mode: 0o755 },
    { name: "./prerm", content: Buffer.from(prerm, "utf8"), mode: 0o755 },
    { name: "./postrm", content: Buffer.from(postrm, "utf8"), mode: 0o755 },
  ]);

  const dataEntries: TarEntry[] = [
    { name: "./opt/", mode: 0o755, dir: true },
    { name: "./opt/exsiem-agent/", mode: 0o755, dir: true },
    { name: "./opt/exsiem-agent/sca-policies/", mode: 0o755, dir: true },
    { name: "./opt/exsiem-agent/agent-config.json", content: Buffer.from(configJson, "utf8"), mode: 0o600 },
    { name: "./usr/", mode: 0o755, dir: true },
    { name: "./usr/bin/", mode: 0o755, dir: true },
    { name: "./usr/bin/exsiem-console", content: Buffer.from('#!/bin/sh\n# ExSIEM agent console — see /opt/exsiem-agent/exsiem-console.js. Run it with sudo.\nexec /usr/bin/node /opt/exsiem-agent/exsiem-console.js "$@"\n', "utf8"), mode: 0o755 },
    ...(trust.mode === "anchor"
      ? [{ name: `.${caFile}`, content: Buffer.from(trust.caPem + tlsRootCertificates.join("\n") + "\n", "utf8"), mode: 0o644 }]
      : []),
  ];
  for (const f of runtimeFiles) {
    dataEntries.push({ name: `./opt/exsiem-agent/${f.name}`, content: f.content, mode: 0o644 });
  }
  const dataTar = buildTarGz(dataEntries);

  const deb = Buffer.concat([
    Buffer.from("!<arch>\n", "ascii"),
    arMember("debian-binary", Buffer.from("2.0\n", "ascii"), "100644"),
    arMember("control.tar.gz", controlTar, "100644"),
    arMember("data.tar.gz", dataTar, "100644"),
  ]);

  return { filename: "exsiem-agent.deb", contentType: "application/vnd.debian.binary-package", body: deb };
}

// ── Dispatch ──────────────────────────────────────────────────────────────────
// ── Windows (MSI, properties baked) ───────────────────────────────────────────
function buildWindowsMsi(opts: InstallerOpts): GeneratedInstaller {
  const url = sanitizeBaseUrl(opts.baseUrl);
  const cred = resolveInstallerCredential(opts);
  if (opts.bootstrap) {
    // A credential-free MSI is just the generic package; nothing to bake. The
    // fleet route serves that file directly, so reaching here is a caller bug.
    throw new MsiUnavailableError("The MSI has no bootstrap mode — serve the generic package for a credential-free install");
  }
  if (!opts.msiSourcePath) {
    throw new MsiUnavailableError(windowsMsiCapability().reason ?? "The Windows MSI is not available on this server");
  }
  const cap = windowsMsiCapability();
  if (!cap.bakeable) throw new MsiUnavailableError(cap.reason ?? "The Windows MSI cannot be customised on this server");
  // The signing key rides along like every other installer's serverSigningKey:
  // packaging/msi/msi-configure.js writes it into agent-config.json, so an
  // MSI-installed agent verifies from its first poll instead of pinning
  // whatever key answers its first request. Absent (no master secret) the
  // property is simply not baked and the agent falls back to first-contact.
  const signingKey = installerSigningKey();
  // The server's certificate trust (see bakedTrust). An MSI property holds at
  // most 4000 characters; a bundle that does not fit is cut to its LAST
  // certificate, which in a file that lists a chain is the root.
  const trust = bakedTrust(opts.serverTrust);
  let caB64 = trust.caB64;
  if (caB64.length > 4000) caB64 = caB64.split(",").pop() || "";
  if (caB64.length > 4000) caB64 = "";
  // A package built before EXSIEM_SERVER_CA existed takes the baked rows and
  // never hands them to msi-configure.js: the install "succeeds" and the agent
  // refuses its server. Refuse here instead, so the route serves the
  // PowerShell installer — which does carry the certificate — and says why.
  if ((trust.caB64 || trust.pin) && !msiPassesServerTrust(opts.msiSourcePath)) {
    throw new MsiUnavailableError(
      "The cached MSI predates server-certificate support and would install an agent that refuses this server's " +
      "certificate. Use the Windows .exe (built on this server), or fetch the current package " +
      "(bash tools/fetch-agent-msi.sh — from the public release repository once CI has signed it).",
      "no-server-trust",
    );
  }
  const body = bakeMsiProperties(opts.msiSourcePath, {
    EXSIEM_URL: url,
    ...(cred.kind === "apiKey" ? { EXSIEM_API_KEY: cred.value } : { EXSIEM_ENROLL_TOKEN: cred.value }),
    ...(signingKey ? { EXSIEM_SERVER_SIGNING_KEY: signingKey } : {}),
    ...(caB64 ? { EXSIEM_SERVER_CA: caB64 } : {}),
    ...(trust.pin ? { EXSIEM_SERVER_FINGERPRINT: trust.pin } : {}),
  });
  return { filename: installerFilename("windows"), contentType: MSI_CONTENT_TYPE, body };
}

// ── Dispatch ──────────────────────────────────────────────────────────────────
export function generateInstaller(
  os: InstallerOs,
  opts: InstallerOpts,
  runtimeFiles: RuntimeFile[],
): GeneratedInstaller {
  switch (os) {
    case "linux":       return buildLinuxSh(opts);
    case "macos":       return buildMacCommand(opts);
    // The same script, inside an Installer package this server builds
    // (server/agentPkg.ts) — so the two Mac paths cannot drift apart.
    case "macos-pkg":   return { filename: PKG_DOWNLOAD_FILENAME, contentType: PKG_CONTENT_TYPE, body: buildMacPkg(buildMacCommand(opts).body, AGENT_VERSION) };
    case "windows-exe":
      // Built by server/agentExe.ts, which is ASYNC (it may fetch the base
      // binary) — the route awaits it. Reaching here is a caller that forgot.
      throw new MsiUnavailableError("The Windows .exe is built asynchronously — call buildWindowsExe() from the route, not generateInstaller()");
    case "windows":     return buildWindowsMsi(opts);
    case "windows-ps1": return buildWindowsPs1(opts);
    case "docker":      return buildDockerCompose(opts);
    case "debian":      return buildDeb(opts, runtimeFiles);
    default: throw new Error(`Unsupported installer OS: ${os}`);
  }
}

export const INSTALLER_OS_LIST: InstallerOs[] = ["windows-exe", "windows", "windows-ps1", "linux", "debian", "macos", "macos-pkg", "docker"];
