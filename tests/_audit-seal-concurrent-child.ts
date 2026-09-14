/**
 * Child worker for tests/audit-seal-concurrent-sealers.test.ts: one "node"
 * calling sealAuditLog() in a loop. Two of these run at once to model the two
 * real callers of the seal protocol — the leader's periodic timer and the
 * admin seal route on another cluster worker/node — which share no in-process
 * state. Not a test by itself (the underscore keeps the aggregate runner away).
 */
process.env.AUDIT_SEAL_SETTLE_MS = process.env.AUDIT_SEAL_SETTLE_MS || "1";

const rounds = parseInt(process.env.SEAL_ROUNDS || "40", 10);
// Wall-clock barrier: both children sleep to the same SEAL_SYNC_MS boundary
// before each round, so their read-last → write-checkpoint windows OVERLAP
// instead of drifting apart. The unprotected window is only a few
// milliseconds on a fast machine; unaligned loops can miss it for hundreds of
// rounds and report a race-free protocol that is nothing of the kind.
const syncMs = parseInt(process.env.SEAL_SYNC_MS || "0", 10);
const { sealAuditLog } = await import("../server/auditSeal");

let sealed = 0;
for (let i = 0; i < rounds; i++) {
  if (syncMs > 0) {
    const wait = syncMs - (Date.now() % syncMs);
    await new Promise((r) => setTimeout(r, wait));
  }
  // The parent watches for this marker to know the child has entered the
  // protocol (deterministic-interleave section).
  console.log(`child: seal round ${i} starting`);
  const cp = await sealAuditLog();
  if (cp) sealed++;
}
console.log(`child sealed ${sealed} checkpoints`);
process.exit(0);
