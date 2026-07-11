/**
 * Read-replica routing + failover (Tier 2 HA).
 *
 * Off by default: with no DATABASE_REPLICA_URL, reads go to the primary — this
 * pins the pure decision + failover algorithm so the routing can't regress:
 *   - chooseReadTarget: replica only when configured AND healthy
 *   - isConnectionError: connection-class errors trigger failover; query-logic
 *     errors (constraint/syntax) do NOT
 *   - runReadWithFailover: replica runs, a connection error retries on primary
 *     (and flags unhealthy), a query error propagates and never retries, a
 *     "primary" target never touches the replica exec.
 *
 * No DB needed — these are pure functions. A stub DATABASE_URL lets db.ts import
 * (it constructs the primary pool lazily and never connects here).
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
delete process.env.DATABASE_REPLICA_URL; // ensure "off by default" path

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { chooseReadTarget, isConnectionError, runReadWithFailover, isReplicaConfigured, isReplicaHealthy, readDb, db } =
    await import("../server/db.ts");

  console.log("\n=== chooseReadTarget ===");
  ok(chooseReadTarget({ configured: true, healthy: true }) === "replica", "configured + healthy → replica");
  ok(chooseReadTarget({ configured: true, healthy: false }) === "primary", "configured but unhealthy → primary");
  ok(chooseReadTarget({ configured: false, healthy: true }) === "primary", "not configured → primary (even if 'healthy')");
  ok(chooseReadTarget({ configured: false, healthy: false }) === "primary", "not configured + unhealthy → primary");

  console.log("\n=== isConnectionError: connection failures trigger failover ===");
  for (const code of ["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "EPIPE", "ENOTFOUND", "57P01", "08006"]) {
    ok(isConnectionError({ code }) === true, `code ${code} → connection error`);
  }
  ok(isConnectionError({ message: "connection terminated unexpectedly" }) === true, "message 'connection terminated' → connection error");
  ok(isConnectionError({ message: "the database system is shutting down" }) === true, "message 'shutting down' → connection error");

  console.log("\n=== isConnectionError: query-logic errors do NOT trigger failover ===");
  ok(isConnectionError({ code: "23505", message: "duplicate key value violates unique constraint" }) === false, "unique violation → NOT a connection error");
  ok(isConnectionError({ code: "42601", message: "syntax error at or near" }) === false, "syntax error → NOT a connection error");
  ok(isConnectionError({ code: "23503" }) === false, "FK violation → NOT a connection error");
  ok(isConnectionError({}) === false, "empty error → NOT a connection error");

  console.log("\n=== runReadWithFailover ===");
  {
    // primary target: replica exec is never called.
    let replicaCalls = 0, primaryCalls = 0, flagged = 0;
    const r = await runReadWithFailover("primary",
      async () => { replicaCalls++; return "R"; },
      async () => { primaryCalls++; return "P"; },
      () => { flagged++; });
    ok(r === "P" && replicaCalls === 0 && primaryCalls === 1 && flagged === 0, "primary target runs primary only");
  }
  {
    // replica target, replica succeeds: primary never called.
    let replicaCalls = 0, primaryCalls = 0, flagged = 0;
    const r = await runReadWithFailover("replica",
      async () => { replicaCalls++; return "R"; },
      async () => { primaryCalls++; return "P"; },
      () => { flagged++; });
    ok(r === "R" && replicaCalls === 1 && primaryCalls === 0 && flagged === 0, "replica target runs replica when healthy");
  }
  {
    // replica target, replica throws CONNECTION error: retries on primary + flags unhealthy.
    let primaryCalls = 0, flagged = 0;
    const r = await runReadWithFailover("replica",
      async () => { throw { code: "ECONNRESET", message: "connection reset" }; },
      async () => { primaryCalls++; return "P"; },
      () => { flagged++; });
    ok(r === "P" && primaryCalls === 1 && flagged === 1, "replica connection error → failover to primary + mark unhealthy");
  }
  {
    // replica target, replica throws QUERY error: propagates, no failover.
    let primaryCalls = 0, flagged = 0, threw = false;
    try {
      await runReadWithFailover("replica",
        async () => { throw { code: "23505", message: "duplicate key" }; },
        async () => { primaryCalls++; return "P"; },
        () => { flagged++; });
    } catch (e: any) { threw = e?.code === "23505"; }
    ok(threw && primaryCalls === 0 && flagged === 0, "replica query error propagates and does NOT fail over");
  }

  console.log("\n=== off-by-default wiring ===");
  ok(isReplicaConfigured() === false, "no DATABASE_REPLICA_URL → replica not configured");
  ok(isReplicaHealthy() === false, "replica reported unhealthy when unconfigured");
  ok(readDb() === db, "readDb() returns the primary db when no replica is configured (zero behavior change)");

  console.log(`\n=== db-replica-routing: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Read routing defaults to primary; replica is used only when configured + healthy, with failover.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
