/**
 * The self-signed certificate must name EVERY address this host answers on.
 *
 * WHAT WENT WRONG. `setup_self_signed_tls` built its subjectAltName list from
 * one IP — `ip route get 8.8.8.8`, the source address the kernel picks to leave
 * the network. On a single-NIC host that is every address it has. On a host
 * with two (wired and Wi-Fi, a VPN, a second VLAN) it is half of them, and the
 * half left out fails in the two ways that matter most:
 *
 *   • a browser opened at the other address reports ERR_CERT_COMMON_NAME_INVALID
 *     — which some browsers will not let you click through, and which reads,
 *     correctly, as interception;
 *   • an agent pointed at the other address fails TLS verification HARD. Not a
 *     warning: no logs arrive, and the cause is a field inside a certificate.
 *
 * Neither is fixable without re-minting, and re-minting cuts off every agent
 * that pinned the old fingerprint — so the bill arrives months later.
 *
 * HOW THIS TESTS IT. The real `_self_signed_san` and `_host_global_ipv4s`
 * bodies are lifted out of install.sh byte for byte and run against shimmed
 * `ip` and `hostname` commands describing a two-NIC host. Reading the script
 * for substrings would pass on a script that never calls them.
 *
 * Run:
 *   npx tsx tests/self-signed-cert-covers-every-address.test.ts
 */
import { execFileSync } from "child_process";
import { mkdtempSync, writeFileSync, chmodSync, rmSync, readFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const script = readFileSync(join(here, "..", "install.sh"), "utf8");

/** Lift one function out of install.sh, which would install a SIEM if sourced. */
function extractFunction(name: string): string {
  const start = script.indexOf(`${name}() {`);
  if (start < 0) throw new Error(`${name}() not found in install.sh`);
  let depth = 0, i = script.indexOf("{", start);
  const from = i;
  for (; i < script.length; i++) {
    if (script[i] === "{") depth++;
    else if (script[i] === "}") { depth--; if (depth === 0) break; }
  }
  return `${name}() ${script.slice(from, i + 1)}`;
}

const bodies = ["_host_global_ipv4s", "_self_signed_san"].map(extractFunction).join("\n\n");
ok(bodies.length > 400, "extracted _host_global_ipv4s() and _self_signed_san() from install.sh");

/**
 * A host on two networks: wired 192.168.1.133 (the LAN the agents are on) and
 * Wi-Fi 192.168.12.191, with the default route out through the wired NIC. The
 * exact shape reported from a live install.
 */
function runSan(opts: { serverName?: string; routeSrc?: string; addrs: string[]; withIp?: boolean } ): string {
  const dir = mkdtempSync(join(tmpdir(), "san-"));
  try {
    const addrLines = opts.addrs
      .map((a, i) => `${i + 1}: eth${i}    inet ${a}/24 brd 192.168.1.255 scope global eth${i}\\       valid_lft forever`)
      .join("\n");
    writeFileSync(join(dir, "ip"), `#!/usr/bin/env bash
if [[ "$1" == "route" && "$2" == "get" ]]; then
  ${opts.routeSrc ? `echo "8.8.8.8 via 192.168.1.1 dev eth0 src ${opts.routeSrc} uid 0"` : "exit 2"}
  exit 0
fi
if [[ "$1" == "-4" ]]; then
  cat <<'ADDRS'
${addrLines}
ADDRS
  exit 0
fi
exit 1
`);
    writeFileSync(join(dir, "hostname"), `#!/usr/bin/env bash
case "$1" in
  -f) echo "siem.lan" ;;
  -s) echo "siem" ;;
  -I) echo "${opts.addrs.join(" ")} " ;;
  *)  echo "siem" ;;
esac
`);
    chmodSync(join(dir, "ip"), 0o755);
    chmodSync(join(dir, "hostname"), 0o755);
    // A PATH holding ONLY the shims for `ip`/`hostname`, with the real system
    // path after it, so awk/sed/tr are the genuine tools.
    const prog = `#!/usr/bin/env bash
set -euo pipefail
export PATH="${dir}:$PATH"
TLS_SERVER_NAME="${opts.serverName ?? ""}"
${opts.withIp === false ? `ip() { command -p ip "$@"; }\n` : ""}${bodies}
_self_signed_san
echo
`;
    const f = join(dir, "run.sh");
    writeFileSync(f, prog);
    return execFileSync("bash", [f], { encoding: "utf8" }).trim();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log("\n=== a host on two networks is reachable, and verifiable, at both ===");
{
  const san = runSan({ routeSrc: "192.168.1.133", addrs: ["192.168.1.133", "192.168.12.191"] });
  console.log(`  SAN: ${san}`);
  ok(san.includes("IP:192.168.1.133"), "the routed address is in the certificate");

  // THE ASSERTION THAT MATTERS. This is the one that was missing: the address
  // the kernel does NOT route out through is still an address an administrator
  // browses to and an agent dials.
  ok(san.includes("IP:192.168.12.191"),
    "the OTHER address is in the certificate too — a browser there gets no name mismatch, an agent there verifies");

  ok(san.includes("DNS:siem.lan"), "the FQDN is named");
  ok(san.includes("DNS:siem"), "the short hostname is named");
  ok(san.includes("DNS:localhost") && san.includes("IP:127.0.0.1"),
    "administering from the box itself still works");

  // The routed address appears once, not twice: _host_global_ipv4s emits it
  // first AND it appears again in the interface list.
  const occurrences = san.split(",").filter((n) => n === "IP:192.168.1.133").length;
  ok(occurrences === 1, `the routed address is listed once, not ${occurrences} times — openssl rejects a duplicated SAN`);

  // Order matters for the clients that show only the first name.
  const ips = san.split(",").filter((n) => n.startsWith("IP:"));
  ok(ips[0] === "IP:192.168.1.133", "the routed address leads the address list");
}

console.log("\n=== the ordinary single-NIC host is unchanged ===");
{
  const san = runSan({ routeSrc: "192.168.1.50", addrs: ["192.168.1.50"] });
  console.log(`  SAN: ${san}`);
  ok(san === "DNS:siem.lan,DNS:siem,IP:192.168.1.50,DNS:localhost,IP:127.0.0.1",
    "one NIC yields exactly the list it always did, in the same order");
}

console.log("\n=== TLS_SERVER_NAME, when the operator states one, comes first ===");
{
  const san = runSan({ serverName: "siem.corp.example", routeSrc: "10.0.0.5", addrs: ["10.0.0.5"] });
  ok(san.startsWith("DNS:siem.corp.example,"), "the configured server name leads");
  ok(san.includes("IP:10.0.0.5"), "…and the address is still there, for anyone browsing by IP");
}

console.log("\n=== a host with no default route still gets a usable certificate ===");
{
  // An air-gapped install. `ip route get` fails; the interface list is all there is.
  const san = runSan({ addrs: ["10.10.0.9", "10.10.1.9"] });
  console.log(`  SAN: ${san}`);
  ok(san.includes("IP:10.10.0.9") && san.includes("IP:10.10.1.9"),
    "both addresses are named even with no route out — this is exactly when one cannot be preferred");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of fails) console.log(`  - ${f}`);
  process.exit(1);
}
