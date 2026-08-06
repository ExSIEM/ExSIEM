/**
 * Community Threat Network — synthetic data is honestly labeled (trust fix).
 *
 * The community feed ships a SIMULATED dataset (500 sample IOCs + a small batch of
 * synthetic "new sightings" every 30-min sync) for out-of-box demo value. Left
 * unlabeled, an analyst sees realistic IOCs with 50–2000 "community sightings" and
 * could act on sample data as if it were live intelligence. Now every synthetic
 * row is flagged is_simulated=TRUE and surfaced in the feed API, and
 * COMMUNITY_SIMULATE_FEED=false disables the simulation entirely (real-data-only).
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { simulationEnabled } = await import("../server/communityThreatNetwork.ts");

console.log("\n=== simulationEnabled flag ===");
{
  delete process.env.COMMUNITY_SIMULATE_FEED;
  // OPT-IN, not opt-out. This assertion used to require the opposite, back when
  // simulation defaulted ON — which meant a production install silently carried
  // invented IOCs (fabricated IPs, invented malware families, random first-seen
  // dates) that the UI could not distinguish from intelligence contributed by
  // real peers. Threat intel is what operators BLOCK on, so a fabricated
  // indicator is a fabricated block. A deployment that says nothing must get
  // nothing invented.
  ok(simulationEnabled() === false, "default OFF — simulation requires an explicit opt-in");
  process.env.COMMUNITY_SIMULATE_FEED = "false";
  ok(simulationEnabled() === false, "COMMUNITY_SIMULATE_FEED=false → real-data-only");
  process.env.COMMUNITY_SIMULATE_FEED = "true";
  ok(simulationEnabled() === true, "explicit true → ON");
  delete process.env.COMMUNITY_SIMULATE_FEED;
}

console.log("\n=== communityThreatNetwork.ts: honesty marker wired ===");
{
  const src = read("server/communityThreatNetwork.ts");
  ok(/isSimulated: boolean\("is_simulated"\)/.test(src), "drizzle table has an is_simulated column");
  ok(/is_simulated BOOLEAN DEFAULT FALSE/.test(src), "CREATE TABLE defines is_simulated");
  ok(/ADD COLUMN IF NOT EXISTS is_simulated/.test(src), "existing installs get is_simulated via idempotent ALTER");
  ok(/isSimulated: true, \/\/ built-in sample data/.test(src), "seeded sample rows are flagged is_simulated=true");
  ok(/source_anonymized_id, is_simulated[\s\S]*\$\{anonId\}, TRUE/.test(src), "synthetic sync 'sightings' insert is_simulated=TRUE");
  // Both synthetic producers are gated on the flag.
  ok(/if \(!simulationEnabled\(\)\)[\s\S]*skipping sample IOC seeding/.test(src), "seeding skipped when simulation disabled");
  ok(/if \(!simulationEnabled\(\)\)[\s\S]*return \{ received: 0 \}/.test(src), "sync fabricates nothing (received:0) when simulation disabled");
}

console.log("\n=== communityRoutes.ts: feed exposes the flag ===");
{
  const routes = read("server/communityRoutes.ts");
  ok(/source_anonymized_id, is_simulated, created_at/.test(routes), "feed SELECT includes is_simulated");
  ok(/isSimulated: r\.is_simulated === true/.test(routes), "feed response maps isSimulated so the UI can badge demo IOCs");
}

console.log(`\n=== community-simulated-label: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Synthetic community IOCs are labeled and disable-able — analysts can't mistake demo data for real intel.");
process.exit(0);
