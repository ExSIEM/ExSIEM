/**
 * NetFlow horizontal-scan detection (single/few service port swept across many
 * distinct INTERNAL hosts — the classic subnet-recon pattern, e.g. probing
 * tcp/445 or tcp/22 across a /24).
 *
 * The `horizontal-scan` tag previously fired ONLY when one source hit ≥5 distinct
 * PORTS AND ≥5 distinct hosts (a *block* scan). A real horizontal scan sweeps ONE
 * port across many hosts, so dstPorts.size == 1 — it matched neither the port-scan
 * branch (needs ≥15 ports) nor the block-scan branch, and produced NO signal at
 * all, despite the tag being named for exactly that pattern.
 *
 * The fix adds an internal-destination-host fan-out branch (≥15 distinct RFC1918
 * dst hosts), scoped to RFC1918 destinations so ordinary high-fanout browsing
 * (many EXTERNAL CDN hosts on 443) can't false-positive.
 *
 * DB-free (pool created, never queried). Trackers are module-level, so each case
 * uses its own src IP. Run: npx tsx tests/netflow-horizontal-scan.test.ts
 */
process.env.DATABASE_URL ||= "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
process.env.SESSION_SECRET ||= "x".repeat(48);

const { computeThreatScore } = await import("../server/netflowCollector.ts");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const NOW = 1_800_000_000_000;

function flow(srcIp: string, dstIp: string, dstPort: number, eventTimeMs: number) {
  return {
    srcIp, dstIp, srcPort: 50_000, dstPort,
    protocol: 6, bytes: 512, packets: 4, durationMs: 100, tcpFlags: 0x02,
    eventTimeMs,
  };
}

console.log("\n=== single-port sweep across many INTERNAL hosts tags horizontal-scan ===");
{
  // One source → tcp/445 on 15 distinct internal hosts inside the live 60s window.
  // dstPorts.size == 1, so the block-scan branch (≥5 ports) can NEVER fire; only the
  // internal-host fan-out branch catches this. Fails when the fix is reverted.
  let fired = false;
  for (let i = 1; i <= 15; i++) {
    const { tags } = computeThreatScore(flow("10.50.0.1", `10.50.9.${i}`, 445, NOW - 40_000 + i * 1000), NOW);
    if (tags.includes("horizontal-scan")) fired = true;
  }
  ok(fired, "15 internal hosts on a single port (tcp/445) in the live window tags horizontal-scan");
}

console.log("\n=== two-port sweep across many internal hosts also fires ===");
{
  let fired = false;
  for (let i = 1; i <= 16; i++) {
    const port = i % 2 === 0 ? 445 : 139; // 2 distinct ports, still < 5
    const { tags } = computeThreatScore(flow("10.50.1.1", `10.50.8.${i}`, port, NOW - 40_000 + i * 1000), NOW);
    if (tags.includes("horizontal-scan")) fired = true;
  }
  ok(fired, "16 internal hosts on 2 service ports tags horizontal-scan (dstPorts < 5)");
}

console.log("\n=== high-fanout browsing to EXTERNAL hosts does NOT false-positive ===");
{
  // A browser opening ≥15 external CDN hosts on 443 in a minute is normal. External
  // destinations are excluded from the internal-host count, so no horizontal-scan.
  const tagsSeen = new Set<string>();
  for (let i = 1; i <= 20; i++) {
    const { tags } = computeThreatScore(flow("10.50.2.1", `93.184.216.${i}`, 443, NOW - 40_000 + i * 500), NOW);
    tags.forEach((t: string) => tagsSeen.add(t));
  }
  ok(!tagsSeen.has("horizontal-scan"), "20 external hosts on 443 (normal browsing) is not tagged horizontal-scan");
  ok(!tagsSeen.has("port-scan"), "…nor port-scan (one port)");
}

console.log("\n=== low internal fan-out (< 15 hosts) stays quiet ===");
{
  const tagsSeen = new Set<string>();
  for (let i = 1; i <= 8; i++) {
    const { tags } = computeThreatScore(flow("10.50.3.1", `10.50.7.${i}`, 445, NOW - 40_000 + i * 1000), NOW);
    tags.forEach((t: string) => tagsSeen.add(t));
  }
  ok(!tagsSeen.has("horizontal-scan"), "8 internal hosts on one port is below the fan-out threshold");
}

console.log("\n=== block scan (≥5 ports × ≥5 hosts) still tags horizontal-scan (back-compat) ===");
{
  let fired = false;
  // 6 hosts × 6 ports = 36 flows; dstPorts reaches 6 (< 15), intHosts reaches 6 (< 15),
  // so only the legacy block-scan branch can fire.
  for (let h = 1; h <= 6; h++) {
    for (let p = 0; p < 6; p++) {
      const { tags } = computeThreatScore(
        flow("10.50.4.1", `10.50.6.${h}`, 8000 + p, NOW - 40_000 + (h * 6 + p) * 200), NOW,
      );
      if (tags.includes("horizontal-scan")) fired = true;
    }
  }
  ok(fired, "6 internal hosts × 6 ports still tags horizontal-scan via the block-scan branch");
}

console.log("\n=== a vertical port scan is still port-scan, not horizontal ===");
{
  let portScan = false;
  for (let p = 0; p < 16; p++) {
    const { tags } = computeThreatScore(flow("10.50.5.1", "10.50.5.9", 20_000 + p, NOW - 40_000 + p * 1000), NOW);
    if (tags.includes("port-scan")) portScan = true;
  }
  ok(portScan, "16 ports on ONE host tags port-scan (vertical), unaffected by the new branch");
}

console.log(`\n=== netflow-horizontal-scan: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ NetFlow horizontal-scan detector catches single-port internal sweeps without false-positiving on external browsing.");
process.exit(0);
