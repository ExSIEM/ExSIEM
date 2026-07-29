// Round 396 hardening: isPrivateHost must normalize mixed-radix dotted IPv4
// (per-octet hex `0x7f.0.0.1` and octal `0177.0.0.1`), which a resolver accepts
// but the plain-decimal regexes did not — a defence-in-depth gap in the SSRF
// literal-parse layer. Pure primitive test (no DB).
import { isPrivateHost } from "../server/lib/ssrfGuard";

let passed = 0;
let failed = 0;
function ok(cond: boolean, label: string) {
  if (cond) { passed++; }
  else { failed++; console.error("  ✗ " + label); }
}

// --- The gap this round closes: per-octet hex/octal loopback + private forms ---
ok(isPrivateHost("0x7f.0.0.1") === true, "hex first octet loopback 0x7f.0.0.1 is private");
ok(isPrivateHost("0X7F.0.0.1") === true, "hex is case-insensitive 0X7F.0.0.1");
ok(isPrivateHost("0x7f.0x0.0x0.0x1") === true, "all-hex loopback 0x7f.0x0.0x0.0x1 is private");
ok(isPrivateHost("0177.0.0.1") === true, "octal first octet loopback 0177.0.0.1 is private");
ok(isPrivateHost("0xa9.0xfe.0x0.0x1") === true, "hex link-local 169.254.0.1 is private");
ok(isPrivateHost("0xc0.0xa8.0x1.0x1") === true, "hex RFC1918 192.168.1.1 is private");
ok(isPrivateHost("0x0a.0.0.0x1") === true, "hex 10.0.0.1 is private");

// --- Must NOT over-block a genuine public address in any radix form ---
ok(isPrivateHost("0x08.0x08.0x08.0x08") === false, "hex public 8.8.8.8 stays public");
ok(isPrivateHost("8.8.8.8") === false, "plain public 8.8.8.8 stays public");
ok(isPrivateHost("0x01.0x01.0x01.0x01") === false, "hex public 1.1.1.1 stays public");

// --- Existing behavior preserved (regression guard on the untouched paths) ---
ok(isPrivateHost("127.0.0.1") === true, "plain loopback still private");
ok(isPrivateHost("192.168.1.1") === true, "plain RFC1918 still private");
ok(isPrivateHost("2130706433") === true, "pure-integer loopback still private");
ok(isPrivateHost("0x7f000001") === true, "pure-hex-integer loopback still private");
ok(isPrivateHost("169.254.169.254") === true, "cloud metadata still private");
ok(isPrivateHost("::1") === true, "IPv6 loopback still private");
ok(isPrivateHost("example.com") === false, "public hostname stays public");
ok(isPrivateHost("93.184.216.34") === false, "public dotted stays public");

console.log(`\n=== ssrf-guard-hex-octet-ipv4: ${passed} passed, ${failed} failed ===`);
if (failed === 0) console.log("isPrivateHost normalizes mixed-radix dotted IPv4 without over-blocking public addresses.");
process.exit(failed === 0 ? 0 : 1);
