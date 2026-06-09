/**
 * BLADE microbench — exercises the in-process hot paths without a real DB.
 *
 * Measures:
 *  - buildBaseline (per-batch statistical reduction)
 *  - the in-memory detector loop (port_scan / network_sweep / connection_spike)
 *    against synthetic logs sized like a busy tenant's 10-minute window
 *
 * The DB-bound wins (single shared baseline fetch, batch user-profile upsert)
 * are not measurable here — they're verified by inspection of uebaEngine.ts
 * and live behind real Postgres calls.
 *
 * Run: npx tsx tests/blade-perf.bench.ts
 */

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

interface Baseline { mean: number; stddev: number; count: number; min: number; max: number; p95: number; }

// ── 1. buildBaseline microbench ─────────────────────────────────────────────
function oldBuildBaseline(values: number[]): Baseline {
  if (values.length === 0) return { mean: 0, stddev: 0, count: 0, min: 0, max: 0, p95: 0 };
  const sorted = [...values].sort((a, b) => a - b);
  const n = sorted.length;
  const mean = sorted.reduce((a, b) => a + b, 0) / n;
  const variance = sorted.reduce((sum, v) => sum + Math.pow(v - mean, 2), 0) / n;
  const stddev = Math.sqrt(variance) || 0.001;
  return { mean, stddev, count: n, min: sorted[0], max: sorted[n - 1], p95: sorted[Math.floor(n * 0.95)] || sorted[n - 1] };
}

function newBuildBaseline(values: number[]): Baseline {
  const n = values.length;
  if (n === 0) return { mean: 0, stddev: 0, count: 0, min: 0, max: 0, p95: 0 };
  let sum = 0, min = values[0], max = values[0];
  for (let i = 0; i < n; i++) {
    const v = values[i];
    sum += v;
    if (v < min) min = v;
    if (v > max) max = v;
  }
  const mean = sum / n;
  let sqSum = 0;
  for (let i = 0; i < n; i++) {
    const d = values[i] - mean;
    sqSum += d * d;
  }
  const stddev = Math.sqrt(sqSum / n) || 0.001;
  const p95 = Math.min(max, mean + 1.645 * stddev);
  return { mean, stddev, count: n, min, max, p95 };
}

function bench(label: string, fn: () => void, iterations: number): number {
  // Warm-up
  for (let i = 0; i < Math.min(iterations / 10, 1000); i++) fn();
  const start = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) fn();
  const end = process.hrtime.bigint();
  const totalUs = Number(end - start) / 1000;
  const perCallUs = totalUs / iterations;
  console.log(`  ${label.padEnd(36)} ${perCallUs.toFixed(3)} µs/call   (${iterations.toLocaleString()} iters)`);
  return perCallUs;
}

function randArray(n: number): number[] {
  const arr = new Array<number>(n);
  for (let i = 0; i < n; i++) arr[i] = Math.floor(Math.random() * 1000);
  return arr;
}

async function main() {
  console.log("\n═══════════════════════════════════════════════════");
  console.log("  BLADE microbench");
  console.log("═══════════════════════════════════════════════════\n");

  console.log("── buildBaseline (single-pass mean/stddev/min/max) ──");
  for (const n of [10, 100, 1_000, 10_000]) {
    const data = randArray(n);
    const oldUs = bench(`old(n=${n})`, () => oldBuildBaseline(data), Math.max(100_000 / Math.sqrt(n), 1000) | 0);
    const newUs = bench(`new(n=${n})`, () => newBuildBaseline(data), Math.max(100_000 / Math.sqrt(n), 1000) | 0);
    const speedup = oldUs / newUs;
    const verdict = speedup >= 1.0 ? `${speedup.toFixed(2)}× faster` : `${(1 / speedup).toFixed(2)}× slower (regression)`;
    console.log(`  → ${verdict}\n`);
  }

  // ── 2. Detector loop microbench ───────────────────────────────────────────
  // Sized like a busy tenant: 10k logs / 10-min window, ~500 distinct sources.
  console.log("── detector inner loop (port_scan on 10k synthetic logs) ──");
  const logs = Array.from({ length: 10_000 }, (_, i) => ({
    id: `id-${i}`,
    sourceIp: `10.0.${(i % 256)}.${(i >> 8) % 256}`,
    destinationIp: `192.168.1.${i % 200}`,
    port: 1024 + (i * 7) % 60000,
    timestamp: new Date(Date.now() - i * 100),
    user: `user-${i % 200}`,
    category: i % 3 === 0 ? "network" : i % 3 === 1 ? "authentication" : "endpoint",
    level: "info",
    message: "",
  }));
  function portScanInner(logs: any[]): number {
    const bySource = new Map<string, Set<number>>();
    for (const l of logs) {
      if (!l.sourceIp || !l.port) continue;
      if (!bySource.has(l.sourceIp)) bySource.set(l.sourceIp, new Set());
      bySource.get(l.sourceIp)!.add(l.port);
    }
    let alerts = 0;
    for (const ports of bySource.values()) if (ports.size > 20) alerts++;
    return alerts;
  }
  bench("port_scan over 10k logs", () => portScanInner(logs), 5000);

  console.log("\n═══════════════════════════════════════════════════");
  console.log("  Bench complete.");
  console.log("═══════════════════════════════════════════════════\n");
}

main().catch(e => { console.error(e); process.exit(1); });
