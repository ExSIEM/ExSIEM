/**
 * Child probe for tests/b48-purple-team-durable-runs.test.ts.
 *
 * Runs in a SEPARATE Node process with an empty in-memory run Map — exactly the
 * position of a sibling cluster worker serving the browser's poll after another
 * worker accepted the POST. Everything it can see, it can only see through the
 * durable purple_team_runs store.
 *
 * argv: <runId> <tenantId>. Prints one JSON line with what it observed.
 */
import { getSimulationRun, getRecentRuns, countRuns, hasActiveSimulation } from "../server/purpleTeamEngine";

const [runId, tenantId] = process.argv.slice(2);

async function main() {
  const run = await getSimulationRun(runId);
  const recent = await getRecentRuns(tenantId, 20);
  const total = await countRuns(tenantId);
  const active = await hasActiveSimulation(tenantId);
  console.log(JSON.stringify({
    found: !!run,
    status: run?.status ?? null,
    resultCount: run?.results?.length ?? 0,
    coverage: run?.overallCoverageScore ?? null,
    inList: recent.some((r) => r.id === runId),
    total,
    active,
  }));
}

main()
  .then(() => process.exit(0))
  .catch((err) => { console.error(String(err?.stack ?? err)); process.exit(1); });
