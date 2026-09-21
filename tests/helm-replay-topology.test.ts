/**
 * A multi-pod Helm install can never be mistaken for a replay-safe singleton.
 *
 * Audit 2.1339.0 L-05. `server/authReplayGuard.ts` refuses a one-time
 * authentication artifact (TOTP code, SAML assertion id, OIDC `jti`) when the
 * shared replay store cannot answer — unless the process is *provably alone*,
 * where the in-process Map is the whole record. That proof read three
 * declarations, and all three DEFAULT to the singleton answer: one worker,
 * `EXSIEM_MODE` absent → "standalone", `DB_CLUSTER_NODE_COUNT` absent → 1.
 *
 * The chart rendered none of them. So a supported topology —
 * `replicaCount: 2` (the chart's own production example) with
 * `config.clusterWorkers: "1"` — gave EVERY pod the defaults that satisfy the
 * proof. During a replay-store failure each pod would accept the same captured
 * artifact once: a fleet-wide single-use guarantee degraded to once-per-pod.
 *
 * Fixed from both ends, and this gate tests both:
 *
 *   runtime  A process running under a container orchestrator never INFERS the
 *            proof. Kubernetes injects KUBERNETES_SERVICE_HOST into every pod,
 *            and under it a process genuinely cannot know it is alone: a
 *            RollingUpdate with maxSurge 1 — what this chart picks for a
 *            ReadWriteMany volume — runs the new pod beside the old one even at
 *            `replicas: 1`.
 *   chart    The ConfigMap now ALWAYS renders DB_CLUSTER_NODE_COUNT from the
 *            most pods the release can run (the autoscaler's ceiling when it is
 *            in charge), so the fleet size is declared rather than guessed —
 *            which server/db.ts also needs for the connection budget.
 *
 * The headline case is the audit's requested regression, run for real: TWO
 * processes, one worker each, the Helm environment, an unreachable replay
 * store, and the SAME artifact presented to both. The fallback map is
 * per-process, so only separate processes can prove this.
 *
 * Kubernetes itself is not available here, so the pods are real processes
 * carrying a pod's environment rather than real pods; and `helm` is not on
 * PATH, so the render assertions below are structural unless HELM is set (CI's
 * ubuntu runners ship it).
 *
 * RED-PROOF: in server/authReplayGuard.ts delete the `if (t.orchestrated) return false;`
 * line and the two-pod regression goes red (both pods accept). Remove the
 * DB_CLUSTER_NODE_COUNT line from deploy/helm/exsiem/templates/configmap.yaml
 * and the chart assertions go red.
 *
 * Usage: npx tsx tests/helm-replay-topology.test.ts
 */
process.env.DATABASE_URL ||= "postgresql://gate:gate@127.0.0.1:1/helm_replay_gate_unreachable";
process.env.SESSION_SECRET ||= "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
process.env.EXSIEM_OFFLINE = "true";
process.env.LOG_LEVEL ||= "error";

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { load as loadYaml, loadAll as loadAllYaml } from "js-yaml";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CHART = join(ROOT, "deploy", "helm", "exsiem");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const {
  isVerifiedSingleWorker, currentReplayGuardTopology, runningUnderOrchestrator,
} = await import("../server/authReplayGuard");

// ── The predicate, with the clause the audit asked for ──────────────────────
console.log("\n=== an orchestrated process never infers that it is alone ===");
{
  const single = { workerCount: 1, mode: "standalone", declaredNodeCount: 1 };
  ok(isVerifiedSingleWorker(single) === true,
    "a bare-metal / Compose single-worker standalone process is still verified (no new lockout for the one deployment where the local map IS the record)");
  ok(isVerifiedSingleWorker({ ...single, orchestrated: true }) === false,
    "…the same process under an orchestrator is NOT — pod count is not its to know, and a rolling update overlaps pods even at one replica");

  // The env a Helm pod actually gets: kubelet injects these, the operator does not.
  const podEnv = { KUBERNETES_SERVICE_HOST: "10.96.0.1", KUBERNETES_SERVICE_PORT: "443" } as any;
  ok(runningUnderOrchestrator(podEnv) === true, "KUBERNETES_SERVICE_HOST marks a pod — kubelet sets it in every container, so nothing has to be remembered");
  ok(runningUnderOrchestrator({ KUBERNETES_PORT: "tcp://10.96.0.1:443" } as any) === true, "…and KUBERNETES_PORT is read as the same signal");
  ok(runningUnderOrchestrator({} as any) === false, "a plain host is not orchestrated");
  ok(currentReplayGuardTopology(podEnv).orchestrated === true,
    "the live topology reads it, so nothing depends on the operator declaring anything");
  ok(currentReplayGuardTopology({} as any).orchestrated === false,
    "…and reads false off a plain host (the existing three-field behaviour is untouched)");
  // The chart's other half: a declared node count refuses on its own, so an
  // operator running these images outside Kubernetes is covered too.
  ok(isVerifiedSingleWorker({ ...single, declaredNodeCount: 2 }) === false,
    "a rendered DB_CLUSTER_NODE_COUNT=2 refuses on its own — the chart half of the fix does not depend on the runtime half");
}

// ── The audit's regression: two replicas, one worker each, store down ───────
console.log("\n=== two 1-worker pods, shared replay store failing, SAME artifact ===");
{
  const probe = join(ROOT, "tests", "_replay-pod.ts");
  const key = `totp:helm-l05-${process.pid}:424242`;
  // Exactly what the chart used to give a pod: one worker, and neither
  // EXSIEM_MODE nor DB_CLUSTER_NODE_COUNT rendered. Plus what Kubernetes gives
  // it whether or not the chart says anything.
  const podEnv = (name: string) => ({
    ...process.env,
    POD_NAME: name,
    ARTIFACT_KEY: key,
    CLUSTER_WORKERS: "1",
    NODE_ENV: "production",
    EXSIEM_MODE: undefined,
    DB_CLUSTER_NODE_COUNT: undefined,
    KUBERNETES_SERVICE_HOST: "10.96.0.1",
    KUBERNETES_SERVICE_PORT: "443",
    DATABASE_URL: `postgresql://pod:pod@127.0.0.1:1/helm_l05_${process.pid}_unreachable`,
    LOG_LEVEL: "silent",
  }) as any;

  const runPod = (name: string) => {
    const r = spawnSync(process.execPath, ["--import", "tsx", probe], {
      cwd: ROOT, encoding: "utf8", env: podEnv(name), timeout: 180_000,
    });
    const m = (r.stdout ?? "").match(/__POD_RESULT__(\{.*\})/);
    if (!m) {
      console.log(`    (pod ${name} produced no verdict; exit ${r.status})\n${(r.stderr ?? "").slice(0, 900)}`);
      return null;
    }
    return JSON.parse(m[1]) as { pod: string; accepted: boolean; verified: boolean; topology: any };
  };

  const a = runPod("pod-a");
  const b = runPod("pod-b");
  ok(a !== null && b !== null, `both pods ran and reported a verdict${a && b ? ` (${a.pod}, ${b.pod})` : ""}`);
  if (a && b) {
    ok(a.topology.workerCount === 1 && b.topology.workerCount === 1,
      `each pod resolves ONE worker — the configuration that used to qualify (${a.topology.workerCount}, ${b.topology.workerCount})`);
    ok(a.topology.mode === "standalone" && a.topology.declaredNodeCount === 1,
      `…and neither EXSIEM_MODE nor DB_CLUSTER_NODE_COUNT is declared, exactly as the old ConfigMap left them (mode ${a.topology.mode}, nodes ${a.topology.declaredNodeCount})`);
    ok(a.verified === false && b.verified === false,
      `…yet NEITHER pod counts as a verified singleton (${a.verified}, ${b.verified})`);
    ok(a.accepted === false && b.accepted === false,
      `…so with the shared store down, NEITHER pod accepts the one-time artifact (${a.pod}: ${a.accepted}, ${b.pod}: ${b.accepted}) — before the fix both did, once each`);
  }
}

// ── The chart declares the topology instead of leaving it to be inferred ────
console.log("\n=== the chart renders an authoritative pod count ===");
{
  const cm = readFileSync(join(CHART, "templates", "configmap.yaml"), "utf8");
  const helpers = readFileSync(join(CHART, "templates", "_helpers.tpl"), "utf8");
  const values = loadYaml(readFileSync(join(CHART, "values.yaml"), "utf8")) as any;
  const example = loadYaml(readFileSync(join(CHART, "values-example.yaml"), "utf8")) as any;

  const line = cm.split("\n").find((l) => /^\s*DB_CLUSTER_NODE_COUNT:/.test(l)) ?? "";
  ok(line !== "", "configmap.yaml renders DB_CLUSTER_NODE_COUNT");
  ok(/include "exsiem\.maxPods"/.test(line),
    `…from the exsiem.maxPods helper — "${line.trim()}"`);
  // The key must be rendered at EVERY replica count. A `{{- if gt … }}` guard
  // would put the fleet back to inferring its topology at one replica, which is
  // where the rolling-update overlap lives.
  const cmLines = cm.split("\n");
  const at = cmLines.findIndex((l) => /^\s*DB_CLUSTER_NODE_COUNT:/.test(l));
  const preceding = cmLines.slice(Math.max(0, at - 3), at).join("\n");
  ok(!/\{\{-?\s*if\b/.test(preceding) && !/\{\{-?\s*with\b/.test(preceding),
    "…unconditionally: no {{ if }} / {{ with }} guard above it, so one replica declares one node rather than declaring nothing");

  ok(/define "exsiem\.maxPods"/.test(helpers), "_helpers.tpl defines exsiem.maxPods");
  const helper = helpers.slice(helpers.indexOf('define "exsiem.maxPods"'), helpers.indexOf('define "exsiem.maxPods"') + 400);
  ok(/\.Values\.autoscaling\.enabled/.test(helper) && /\.Values\.autoscaling\.maxReplicas/.test(helper),
    "…and uses the AUTOSCALER'S CEILING when it is in charge — a topology that only fits at minReplicas fails at the moment of scale-out");
  ok(/\.Values\.replicaCount/.test(helper), "…and the fixed replica count otherwise");

  ok(Number(example.replicaCount) > 1,
    `the chart's own production example is multi-pod (replicaCount ${example.replicaCount}) — this is a supported topology, not a hypothetical`);
  ok(values.config && "clusterWorkers" in values.config,
    "…and config.clusterWorkers stays operator-configurable, so one worker per pod remains reachable (it is no longer a replay proof)");

  // The chart README must say what the new key does, or an operator meeting a
  // "refusing to start / raise max_connections" boot failure has nothing to read.
  const readme = readFileSync(join(CHART, "README.md"), "utf8");
  ok(readme.includes("DB_CLUSTER_NODE_COUNT"),
    "the chart README names DB_CLUSTER_NODE_COUNT — it now changes both the replay-store failure policy and the connection budget");
}

// ── With a real helm binary: render it and feed it back to the guard ────────
const HELM = process.env.HELM || "helm";
const helmVersion = spawnSync(HELM, ["version", "--short"], { encoding: "utf8" });
if (helmVersion.status === 0) {
  console.log(`\n=== rendered chart → the replay guard's own predicate (${helmVersion.stdout.trim()}) ===`);
  const chartDir = join("deploy", "helm", "exsiem");
  const template = (...extra: string[]) => spawnSync(
    HELM, ["template", "exsiem", chartDir, "--kube-version", "1.28.0", ...extra],
    { encoding: "utf8", cwd: ROOT, env: { ...process.env, HELM_CACHE_HOME: "/tmp/helm-cache", HELM_CONFIG_HOME: "/tmp/helm-config", HELM_DATA_HOME: "/tmp/helm-data" } },
  );
  const configMapOf = (out: string) => (loadAllYaml(out) as any[]).filter(Boolean).find((d) => d.kind === "ConfigMap");
  // The guard's own reader, over the ConfigMap the chart actually produced —
  // so this is the rendered chart being judged, not a copy of its intent.
  const topologyFromConfigMap = (data: Record<string, string>, orchestrated: boolean) =>
    currentReplayGuardTopology({ ...data, KUBERNETES_SERVICE_HOST: orchestrated ? "10.96.0.1" : undefined } as any);

  {
    // The audit's exact topology: two replicas, one worker per pod.
    const r = template("--set", "replicaCount=2", "--set", "config.clusterWorkers=1");
    ok(r.status === 0, `helm template renders replicaCount=2, clusterWorkers=1${r.status ? `\n${r.stderr}` : ""}`);
    if (r.status === 0) {
      const data = configMapOf(r.stdout)?.data ?? {};
      ok(data.DB_CLUSTER_NODE_COUNT === "2", `…declaring DB_CLUSTER_NODE_COUNT=2  [${data.DB_CLUSTER_NODE_COUNT}]`);
      ok(data.CLUSTER_WORKERS === "1", `…with one worker per pod  [${data.CLUSTER_WORKERS}]`);
      ok(isVerifiedSingleWorker(topologyFromConfigMap(data, false)) === false,
        "…and a pod booting on that ConfigMap is NOT a verified singleton even off Kubernetes");
      ok(isVerifiedSingleWorker(topologyFromConfigMap(data, true)) === false, "…nor on it");
    }
  }
  {
    const r = template("--set", "autoscaling.enabled=true", "--set", "autoscaling.maxReplicas=5", "--set", "config.clusterWorkers=1");
    ok(r.status === 0, `helm template renders with autoscaling${r.status ? `\n${r.stderr}` : ""}`);
    if (r.status === 0) {
      const data = configMapOf(r.stdout)?.data ?? {};
      ok(data.DB_CLUSTER_NODE_COUNT === "5", `an autoscaled release declares its CEILING, not its floor  [${data.DB_CLUSTER_NODE_COUNT}]`);
      ok(isVerifiedSingleWorker(topologyFromConfigMap(data, true)) === false, "…and no pod of it is a verified singleton");
    }
  }
  {
    // One replica: the count is still DECLARED (1), and the pod still refuses,
    // because a rolling update overlaps pods.
    const r = template("--set", "config.clusterWorkers=1");
    ok(r.status === 0, `helm template renders the single-replica default${r.status ? `\n${r.stderr}` : ""}`);
    if (r.status === 0) {
      const data = configMapOf(r.stdout)?.data ?? {};
      ok(data.DB_CLUSTER_NODE_COUNT === "1", `one replica DECLARES one node rather than declaring nothing  [${data.DB_CLUSTER_NODE_COUNT}]`);
      ok(isVerifiedSingleWorker(topologyFromConfigMap(data, true)) === false,
        "…and the pod still refuses the fallback: a RollingUpdate runs the new pod beside the old one");
    }
  }
  {
    const r = template("-f", join(chartDir, "values-example.yaml"));
    ok(r.status === 0, `helm template renders values-example.yaml${r.status ? `\n${r.stderr}` : ""}`);
    if (r.status === 0) {
      const data = configMapOf(r.stdout)?.data ?? {};
      ok(data.DB_CLUSTER_NODE_COUNT === "2", `the shipped production example declares its two pods  [${data.DB_CLUSTER_NODE_COUNT}]`);
    }
  }
} else {
  console.log("\n=== rendered chart → the replay guard's own predicate ===");
  console.log("  – helm is not on PATH (set HELM=/path/to/helm): the render half was NOT exercised here; the structural and two-pod halves above were. GitHub's ubuntu runners ship helm, so CI runs it.");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) console.log("Failures:\n  - " + fails.join("\n  - "));
process.exit(failed ? 1 : 0);
