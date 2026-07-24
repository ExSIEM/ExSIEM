/**
 * Single-process supervision advisory (server/cluster.ts assessSupervision).
 *
 * The in-process self-healing harness (crash-respawn / heap-recycle / hung-worker
 * watchdog) lives in the cluster PRIMARY and only exists when CLUSTER_WORKERS>1.
 * A single-process production run has NO supervisor — a fatal crash exits and
 * nothing restarts it. This proves the boot-time advisory fires exactly when that
 * gap is real (production + single-process + no detected supervisor + not silenced)
 * and stays quiet otherwise, so operators aren't lulled into believing a bare
 * `node dist/index.js` self-heals.
 *
 * Pure helper — no env mutation, no imports of the live server. tsc-checked via CI.
 * Run: npx tsx tests/supervision-advisory.test.ts
 */
import { assessSupervision } from "../server/cluster";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅", m); } else { failed++; failures.push(m); console.log("  ❌", m); } };

// A minimal env that would trigger the warning; individual cases override keys.
const bare = (over: Record<string, string | undefined> = {}): NodeJS.ProcessEnv =>
  ({ NODE_ENV: "production", ...over } as NodeJS.ProcessEnv);

function main() {
  // 1. The core gap: production + single-process + nothing supervising → WARN.
  const warn = assessSupervision({ env: bare(), workerCount: 1 });
  ok(warn.shouldWarn === true, "production single-process with no supervisor WARNS");
  ok(warn.supervisor === null, "  ...and reports no supervisor detected");
  ok(typeof warn.message === "string" && /UNSUPERVISED/.test(warn.message!), "  ...with an actionable UNSUPERVISED message");
  ok(/CLUSTER_WORKERS/.test(warn.message!) && /systemd|restart/i.test(warn.message!), "  ...naming both fixes (CLUSTER_WORKERS>1 or an external supervisor)");

  // 2. Clustering supervises its own workers → no single-process warning.
  const clustered = assessSupervision({ env: bare(), workerCount: 4 });
  ok(clustered.shouldWarn === false && clustered.message === null, "cluster mode (workers>1) does NOT warn — the primary supervises");

  // 3. Each external supervisor signal suppresses the warning and is named.
  const supervisors: Array<[string, Record<string, string>]> = [
    ["systemd", { INVOCATION_ID: "abc" }],
    ["systemd", { NOTIFY_SOCKET: "/run/x" }],
    ["systemd", { JOURNAL_STREAM: "8:123" }],
    ["kubernetes", { KUBERNETES_SERVICE_HOST: "10.0.0.1" }],
    ["pm2", { PM2_HOME: "/root/.pm2" }],
    ["pm2", { pm_id: "0" }],
    ["nomad", { NOMAD_ALLOC_ID: "xyz" }],
    ["supervisord", { SUPERVISOR_ENABLED: "1" }],
  ];
  for (const [name, sig] of supervisors) {
    const a = assessSupervision({ env: bare(sig), workerCount: 1 });
    ok(a.supervisor === name && a.shouldWarn === false, `${name} signal (${Object.keys(sig)[0]}) detected → no warning`);
  }

  // 4. Explicit silence flag overrides the warning (operator confirmed supervision).
  for (const v of ["off", "0", "false", "no", "OFF"]) {
    const a = assessSupervision({ env: bare({ SUPERVISION_ADVISORY: v }), workerCount: 1 });
    ok(a.shouldWarn === false, `SUPERVISION_ADVISORY=${v} silences the notice`);
  }

  // 5. Development single-process is expected — never warns.
  const dev = assessSupervision({ env: bare({ NODE_ENV: "development" }), workerCount: 1 });
  ok(dev.shouldWarn === false && dev.message === null, "development single-process does NOT warn (expected mode)");
  const noEnv = assessSupervision({ env: bare({ NODE_ENV: undefined }), workerCount: 1 });
  ok(noEnv.shouldWarn === false, "unset NODE_ENV (non-production) does NOT warn");

  // 6. pm_id="" (empty but present) still counts as pm2 — presence, not truthiness.
  const pmEmpty = assessSupervision({ env: bare({ pm_id: "" }), workerCount: 1 });
  ok(pmEmpty.supervisor === "pm2" && pmEmpty.shouldWarn === false, "pm_id present-but-empty still detects pm2 (presence check)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Supervision advisory: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ The boot advisory fires exactly when a crash would go un-restarted, and stays quiet otherwise.");
  process.exit(0);
}

main();
