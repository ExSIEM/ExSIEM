/**
 * The Mobile App page must not publish a QR code a phone cannot use (B54-UX-006).
 *
 * Build 54 built its QR destination as `${window.location.origin}/mobile` with
 * no branch for what that origin was. In the ordinary first-run self-hosted
 * case — an administrator opening ExSIEM at http://127.0.0.1:5003 — the page
 * advertised, displayed and encoded exactly that. A phone scanning it resolves
 * 127.0.0.1 to ITSELF, so the entire flow was non-functional by construction,
 * with no warning, no LAN guidance and no secure-context check. It then told
 * the operator to enable offense push alerts, which phone browsers refuse
 * outside a secure context regardless of reachability.
 *
 * Two questions were being conflated, and are tested separately here:
 *
 *   • REACHABILITY — can another device route to this host at all? Loopback and
 *     the unspecified address cannot leave the machine; a private LAN address
 *     can, from that network only.
 *   • SECURE CONTEXT — will the phone grant service workers, install and push?
 *     HTTPS only. The browsers' localhost exemption is worthless for a scanned
 *     QR code precisely because the phone is not the machine serving it.
 *
 * The classifier is exercised directly over the origins a real deployment
 * produces, and source invariants pin the two pages to it: the install page
 * must not render a QR for an unusable address, and the mobile dashboard must
 * preflight push instead of offering a button that cannot succeed.
 *
 * Usage: npx tsx tests/mobile-install-origin-guard.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const { classifyHost, assessMobileUrl, mobileDestination } =
  await import("../client/src/lib/deploymentOrigin");

console.log("\n=== hosts are classified by what another device can do with them ===");
{
  const cases: Array<[string, string]> = [
    ["127.0.0.1", "loopback"],
    ["127.1.2.3", "loopback"],
    ["localhost", "loopback"],
    ["::1", "loopback"],
    ["[::1]", "loopback"],
    ["0.0.0.0", "unspecified"],
    ["::", "unspecified"],
    ["10.0.5.4", "private-lan"],
    ["192.168.1.10", "private-lan"],
    ["172.16.0.1", "private-lan"],
    ["172.31.255.254", "private-lan"],
    ["169.254.10.1", "private-lan"],
    ["exsiem.local", "private-lan"],
    ["exsiem-box", "private-lan"],
    ["172.32.0.1", "public"],      // just outside RFC1918 — a real routable host
    ["siem.example.com", "public"],
    ["203.0.113.7", "public"],
    ["", "invalid"],
  ];
  for (const [host, expected] of cases) {
    const got = classifyHost(host);
    ok(got === expected, `${host || "(empty)"} → ${expected}${got === expected ? "" : `  [got ${got}]`}`);
  }
}

console.log("\n=== the loopback origin that shipped in Build 54 is refused ===");
{
  const a = assessMobileUrl("http://127.0.0.1:5003");
  ok(a.originClass === "loopback", "http://127.0.0.1:5003 is loopback");
  ok(a.usableForQr === false, "…so it is NOT encoded into a QR code — this is the exact defect");
  ok(a.reachableFromAnotherDevice === false, "…because no other device can route to it");
  ok(a.problems.some((p) => /resolves 127\.0\.0\.1 to ITSELF/i.test(p)),
    "…and the page explains what the phone actually does with it");
  ok(a.guidance.some((g) => /LAN IP|reverse proxy|public hostname/i.test(g)),
    "…and says what address to use instead");
  ok(assessMobileUrl("http://localhost:5000").usableForQr === false, "localhost is refused the same way");
  ok(assessMobileUrl("http://0.0.0.0:5000").usableForQr === false,
    "0.0.0.0 — a bind address — is refused too");
  ok(assessMobileUrl("http://[::1]:5000").usableForQr === false, "…as is the IPv6 loopback");
}

console.log("\n=== private LAN over HTTP: usable, but not installable ===");
{
  const a = assessMobileUrl("http://192.168.1.10:5000");
  ok(a.usableForQr === true, "a LAN address is a legitimate QR destination — the phone can reach it");
  ok(a.pwaCapable === false, "…but plain HTTP is not a secure context, so install/push are unavailable");
  ok(a.problems.some((p) => /service workers|push/i.test(p)),
    "…and the page states that before the operator is told to enable offense alerts");
  ok(a.guidance.some((g) => /HTTPS|PUBLIC_BASE_URL/.test(g)), "…with the durable fix named");
  ok(a.guidance.some((g) => /same network|Wi-Fi/i.test(g)),
    "…plus the caveat that the phone must be on that network");
}

console.log("\n=== public HTTPS: the state the page is designed for ===");
{
  const a = assessMobileUrl("https://siem.example.com");
  ok(a.usableForQr === true && a.pwaCapable === true, "reachable and a secure context");
  ok(a.problems.length === 0, "…nothing to warn about");
  ok(mobileDestination(a.origin!) === "https://siem.example.com/mobile", "…and the QR encodes /mobile on it");
  ok(mobileDestination("https://siem.example.com/") === "https://siem.example.com/mobile",
    "a trailing slash on a configured base URL does not produce a double slash");
  // HTTPS on a LAN address is reachable AND secure — a common reverse-proxy setup.
  const lanTls = assessMobileUrl("https://192.168.1.10");
  ok(lanTls.usableForQr && lanTls.pwaCapable, "HTTPS on a LAN address is fully usable");
}

console.log("\n=== garbage in is refused, not encoded ===");
{
  for (const bad of ["", "   ", "not a url", "ftp://siem.example.com", "javascript:alert(1)"]) {
    const a = assessMobileUrl(bad);
    ok(a.usableForQr === false && a.origin === null, `"${bad}" is refused rather than turned into a QR code`);
    ok(a.problems.length > 0, "…with something to show the operator");
  }
}

console.log("\n=== the pages are pinned to the guard ===");
{
  const install = readFileSync(join(ROOT, "client", "src", "pages", "mobile-install.tsx"), "utf8");
  ok(!/QRCode\.toDataURL\(\s*`\$\{window\.location\.origin\}/.test(install),
    "the install page no longer encodes the raw browser origin");
  ok(install.includes("assessMobileUrl"), "…it assesses the candidate address first");
  ok(/if \(!assessment\.usableForQr[\s\S]{0,80}setQrDataUrl\(""\)/.test(install),
    "…and generates no QR at all for an address another device cannot reach");
  ok(install.includes("/api/mobile/install-config"),
    "…reads the deployment's configured public URL rather than assuming the browser origin");
  ok(install.includes("data-testid=\"mobile-base-url\"") && install.includes("Test address"),
    "…offers a copyable/editable external address with a reachability test");
  ok(install.includes("assessment.pwaCapable ?"),
    "…and defers the Enable Offense Alerts instruction until push can actually work");

  const mobileRoutes = readFileSync(join(ROOT, "server", "mobileRoutes.ts"), "utf8");
  ok(mobileRoutes.includes("'/install-config'") && mobileRoutes.includes("PUBLIC_BASE_URL"),
    "the server publishes its configured public base URL for the page to prefer");

  const dash = readFileSync(join(ROOT, "client", "src", "pages", "mobile-dashboard.tsx"), "utf8");
  ok(dash.includes("function pushPrerequisites"), "the mobile dashboard preflights push prerequisites");
  ok(dash.includes("window.isSecureContext === false"),
    "…including the secure context, which is what a plain-HTTP QR code lands the phone in");
  ok(/handleEnableNotifications[\s\S]{0,300}pushPrerequisites\(\)/.test(dash),
    "…before requesting permission, so the button cannot fail silently into 'unknown'");
  ok(dash.includes("Offense alerts need a secure connection"),
    "…and says why, instead of hiding the section as if the feature did not exist");

  const env = readFileSync(join(ROOT, ".env.example"), "utf8");
  ok(/^# PUBLIC_BASE_URL=/m.test(env), "PUBLIC_BASE_URL is documented in .env.example as the durable fix");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
