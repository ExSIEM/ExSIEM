/**
 * The Helm chart in deploy/helm/exsiem must describe the product that ships.
 *
 * A chart drifts in the same quiet ways the install documents did (see
 * tests/first-run-docs-coverage.test.ts): a value gets renamed in values.yaml
 * and a template keeps reading the old name, so an operator's override is a
 * silent no-op; a new first-run setting reaches .env.example and never the
 * Secret or ConfigMap; appVersion sits fifty releases behind VERSION because
 * Helm cannot read a file at template time and nobody remembered the literal;
 * a password gets templated into the ConfigMap "for now". None of that is
 * visible in a review of the one file that changed, and none of it needs a
 * cluster to detect.
 *
 * Two layers, because the environment decides which is available:
 *
 *   • With `helm` on PATH (GitHub's ubuntu runners ship it; set HELM to point
 *     at another binary): `helm lint` and `helm template` with the default
 *     values and with values-example.yaml, asserting the rendered objects —
 *     Deployment, Services, Secret, ConfigMap — and that a planted secret
 *     value reaches the Secret and never the ConfigMap.
 *   • Always: structural reads of the chart files. Every `.Values.x.y` a
 *     template references exists in values.yaml and every values.yaml leaf is
 *     read by some template; every key values-example.yaml sets exists in
 *     values.yaml; Chart.yaml appVersion equals the repo VERSION file; every
 *     [first-run] setting in .env.example reaches the Secret/ConfigMap
 *     templates or the chart README; the readiness probe is /api/readiness and
 *     really is the endpoint carrying the readiness contract; the ConfigMap
 *     template reads nothing secret-bearing; the chart README names every
 *     top-level value.
 *
 * Substituting Go-template stubs to YAML-parse the templates without helm was
 * considered and rejected: the stubs would pass or fail on their own fidelity,
 * not on the chart's.
 *
 * Run: npx tsx tests/helm-chart.test.ts
 */
import { existsSync, readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { spawnSync } from "child_process";
import { load as loadYaml, loadAll as loadAllYaml } from "js-yaml";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CHART = join(ROOT, "deploy", "helm", "exsiem");
const TEMPLATES = join(CHART, "templates");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => readFileSync(p, "utf8");

// ── Chart files ──────────────────────────────────────────────────────────────
const chartYaml = loadYaml(read(join(CHART, "Chart.yaml"))) as Record<string, any>;
const values = loadYaml(read(join(CHART, "values.yaml"))) as Record<string, any>;
const example = loadYaml(read(join(CHART, "values-example.yaml"))) as Record<string, any>;
const chartReadme = read(join(CHART, "README.md"));
const templateFiles = readdirSync(TEMPLATES).filter((f) => /\.(yaml|tpl|txt)$/.test(f)).sort();
// Go-template comments (the {{- /* … */ -}} form) talk ABOUT values; they do
// not read them, so they are removed before any scan below.
const stripTemplateComments = (s: string) => s.replace(/\{\{-?\s*\/\*[\s\S]*?\*\/\s*-?\}\}/g, "");
const templates = new Map(templateFiles.map((f) => [f, stripTemplateComments(read(join(TEMPLATES, f)))] as const));
const repoVersion = read(join(ROOT, "VERSION")).trim();

/** Every dotted path under an object, leaves only; arrays and empty maps are leaves. */
function leafPaths(obj: any, prefix = ""): string[] {
  if (obj === null || typeof obj !== "object" || Array.isArray(obj) || Object.keys(obj).length === 0) return prefix ? [prefix] : [];
  return Object.entries(obj).flatMap(([k, v]) => leafPaths(v, prefix ? `${prefix}.${k}` : k));
}
/** Walk `path` through `obj`; true when every segment is a key on the way. */
function pathExists(obj: any, path: string): boolean {
  let cur = obj;
  for (const seg of path.split(".")) {
    if (cur === null || typeof cur !== "object" || Array.isArray(cur) || !(seg in cur)) return false;
    cur = cur[seg];
  }
  return true;
}
function valueAt(obj: any, path: string): any {
  return path.split(".").reduce((c, s) => (c && typeof c === "object" ? c[s] : undefined), obj);
}

/** `.Values.a.b.c` references across every template (also `$.Values.` / `$root.Values.`). */
const valueRefs = new Map<string, Set<string>>(); // path → files
for (const [file, text] of templates) {
  for (const m of text.matchAll(/\.Values((?:\.[A-Za-z0-9_]+)+)/g)) {
    const path = m[1].slice(1);
    if (!valueRefs.has(path)) valueRefs.set(path, new Set());
    valueRefs.get(path)!.add(file);
  }
}

console.log("\n=== Chart.yaml ===");
{
  ok(chartYaml.apiVersion === "v2" && chartYaml.name === "exsiem" && chartYaml.type === "application",
    `Chart.yaml is a v2 application chart named exsiem  [apiVersion ${chartYaml.apiVersion}, name ${chartYaml.name}]`);
  ok(/^\d+\.\d+\.\d+$/.test(String(chartYaml.version)), `chart version is semver  [${chartYaml.version}]`);
  // Helm has no way to read VERSION at template time, so appVersion is a
  // literal. tools/release-notes.mjs, the only writer of VERSION, stamps it in
  // the same pass (tests/release-hygiene.test.ts proves that on a sandbox);
  // this is the check that nothing bypassed the tool.
  ok(String(chartYaml.appVersion) === repoVersion,
    `Chart.yaml appVersion matches the repo VERSION file — the image tag and the version label default to it  [appVersion ${chartYaml.appVersion}, VERSION ${repoVersion}]`);
  ok(/appVersion/.test(chartReadme) && /VERSION/.test(chartReadme),
    "the chart README says appVersion tracks VERSION and that this gate checks it");
}

console.log("\n=== templates present ===");
{
  for (const f of ["_helpers.tpl", "deployment.yaml", "service.yaml", "service-ingest.yaml", "ingress.yaml",
    "secret.yaml", "configmap.yaml", "serviceaccount.yaml", "hpa.yaml", "pvc.yaml", "NOTES.txt"]) {
    ok(templates.has(f), `templates/${f} exists`);
  }
  ok(existsSync(join(CHART, "values-example.yaml")) && existsSync(join(CHART, "README.md")),
    "values-example.yaml and README.md ship with the chart");
}

console.log("\n=== every template value reference exists in values.yaml ===");
{
  const missing = [...valueRefs].filter(([p]) => !pathExists(values, p));
  ok(valueRefs.size > 40, `templates reference ${valueRefs.size} distinct value paths (the scan is reading something)`);
  ok(missing.length === 0,
    `every .Values path a template reads is declared in values.yaml — an undeclared one renders as empty and an operator override of the spelling in values.yaml changes nothing${
      missing.length ? `  [${missing.slice(0, 8).map(([p, fs]) => `${p} (${[...fs].join(", ")})`).join("; ")}]` : ""}`);
}

console.log("\n=== every values.yaml leaf is read by some template ===");
{
  // A leaf counts as read when it or any prefix of it is referenced (a block
  // handed to toYaml, e.g. .Values.resources, covers resources.requests.cpu).
  const refs = [...valueRefs.keys()];
  const covered = (leaf: string) => refs.some((r) => leaf === r || leaf.startsWith(r + "."));
  const dead = leafPaths(values).filter((l) => !covered(l));
  ok(dead.length === 0,
    `no values.yaml setting is dead — a documented value nothing reads is an override that silently does nothing${
      dead.length ? `  [${dead.slice(0, 8).join(", ")}]` : ""}`);
  const top = Object.keys(values);
  ok(top.length >= 30, `values.yaml declares ${top.length} top-level keys`);
}

console.log("\n=== values-example.yaml only sets keys the chart declares ===");
{
  // Descend the example; stop where values.yaml holds a free-form map ({}) or
  // a list, since those are the operator's to shape.
  const bad: string[] = [];
  const walk = (ex: any, base: string) => {
    if (ex === null || typeof ex !== "object" || Array.isArray(ex)) return;
    for (const [k, v] of Object.entries(ex)) {
      const p = base ? `${base}.${k}` : k;
      if (!pathExists(values, p)) { bad.push(p); continue; }
      const ref = valueAt(values, p);
      if (ref && typeof ref === "object" && !Array.isArray(ref) && Object.keys(ref).length > 0) walk(v, p);
    }
  };
  walk(example, "");
  ok(bad.length === 0,
    `every key values-example.yaml sets exists in values.yaml${bad.length ? `  [${bad.join(", ")}]` : ""}`);
  ok(example.secrets?.existingSecret && !example.postgresql?.externalUrl,
    "the example keeps secrets out of the values file (existingSecret, no inline DATABASE_URL)");
  ok(Number(example.replicaCount) > 1 && example.ingress?.enabled === true && Array.isArray(example.ingress?.tls) && example.ingress.tls.length > 0,
    "the example is a realistic install: more than one replica, Ingress with TLS");
}

console.log("\n=== first-run settings reach the chart ===");
{
  // Same parse as tests/first-run-docs-coverage.test.ts: a `[first-run]`
  // section in .env.example declares what an operator must decide early.
  const lines = read(join(ROOT, ".env.example")).split("\n");
  const firstRun: string[] = [];
  let inFirstRun = false;
  for (const line of lines) {
    const header = line.match(/^#\s*──\s*(.+?)\s*─*\s*$/);
    if (header) { inFirstRun = /\[first-run\]/.test(header[1]); continue; }
    if (!inFirstRun) continue;
    const decl = line.match(/^#?\s*([A-Z][A-Z0-9_]{2,})=/);
    if (decl && !firstRun.includes(decl[1])) firstRun.push(decl[1]);
  }
  ok(firstRun.includes("DATABASE_URL") && firstRun.length >= 3,
    `.env.example declares ${firstRun.length} first-run setting(s): ${firstRun.join(", ")}`);
  const secretTpl = templates.get("secret.yaml") ?? "";
  const cmTpl = templates.get("configmap.yaml") ?? "";
  for (const name of firstRun) {
    const inTemplates = new RegExp(`^\\s*${name}:`, "m").test(secretTpl) || new RegExp(`^\\s*${name}:`, "m").test(cmTpl);
    const inReadme = chartReadme.includes(name);
    ok(inTemplates || inReadme,
      inTemplates ? `${name} is written by the Secret/ConfigMap template`
        : inReadme ? `${name} is documented in the chart README`
        : `${name} is a first-run setting and the chart neither sets nor documents it`);
  }
  // The Mobile App's web-push key pair. Naming it in the chart README alone
  // satisfies the loop above, while every pod still mints its own pair at each
  // start — so phones lose offense alerts after a restart, and with replicas
  // work only with the pod they enrolled on. The chart carries it as values.
  ok(/with \.Values\.secrets\.vapidPublicKey \}\}\s*VAPID_PUBLIC_KEY:/.test(secretTpl) && /with \.Values\.secrets\.vapidPrivateKey \}\}\s*VAPID_PRIVATE_KEY:/.test(secretTpl),
    "the Secret writes VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY from secrets.vapidPublicKey / .vapidPrivateKey");
  ok(/with \.Values\.config\.vapidEmail \}\}\s*VAPID_EMAIL:/.test(cmTpl), "the ConfigMap writes VAPID_EMAIL from config.vapidEmail");
  const notes = templates.get("NOTES.txt") ?? "";
  ok(/if and \(not \.Values\.secrets\.existingSecret\) \(not \(and \.Values\.secrets\.vapidPublicKey \.Values\.secrets\.vapidPrivateKey\)\)/.test(notes) && /generate-vapid-keys/.test(notes),
    "NOTES.txt warns when the chart writes the Secret without both push keys, and says how to mint them");
}

console.log("\n=== the ConfigMap carries nothing secret ===");
{
  const cm = templates.get("configmap.yaml") ?? "";
  const secretRefs = [...cm.matchAll(/\.Values\.(secrets(?:\.[A-Za-z0-9_]+)*|postgresql(?:\.[A-Za-z0-9_]+)*|clickhouse\.password)/g)].map((m) => m[1]);
  ok(secretRefs.length === 0,
    `configmap.yaml reads no value from .Values.secrets, .Values.postgresql or clickhouse.password${secretRefs.length ? `  [${secretRefs.join(", ")}]` : ""}`);
  const keys = [...cm.matchAll(/^\s{2}([A-Z][A-Z0-9_]+):/gm)].map((m) => m[1]);
  const suspicious = keys.filter((k) => /(SECRET|PASSWORD|PASSWD|TOKEN|_KEY$|DATABASE_URL|API_KEY)/.test(k));
  ok(keys.length >= 10 && suspicious.length === 0,
    `none of the ${keys.length} ConfigMap keys is secret-shaped${suspicious.length ? `  [${suspicious.join(", ")}]` : ""}`);
  const secret = templates.get("secret.yaml") ?? "";
  ok(/existingSecret/.test(secret) && /^\s*DATABASE_URL:/m.test(secret) && /^\s*SESSION_SECRET:/m.test(secret) && /^\s*FIELD_ENCRYPTION_KEY:/m.test(secret),
    "secret.yaml honours secrets.existingSecret and otherwise writes DATABASE_URL, SESSION_SECRET and FIELD_ENCRYPTION_KEY");
}

console.log("\n=== the Deployment probes and runs as it should ===");
{
  const dep = templates.get("deployment.yaml") ?? "";
  const resolve = (raw: string) => {
    const ref = raw.match(/\{\{-?\s*\.Values((?:\.[A-Za-z0-9_]+)+)\s*-?\}\}/);
    return ref ? valueAt(values, ref[1].slice(1)) : raw.trim();
  };
  const probePath = (probe: string) => {
    const at = dep.indexOf(`${probe}:`);
    if (at < 0) return undefined;
    const m = dep.slice(at).match(/\n\s+path:\s*(.+)/);
    return m ? String(resolve(m[1])) : undefined;
  };
  // EXSIEM-106-005: this used to REQUIRE /api/health, which answers 200 while
  // the database answers and ingest is not critical — and nothing else. The
  // readiness CONTRACT lives in /api/readiness: 503 until the built-in
  // correlation rules are loaded (F-001) and 503 when ingest is critical.
  // F-001's own words are that telemetry accepted before the rules load is
  // "persisted but never correlated", so a readiness gate that does not check
  // it puts every rollout's new pods into rotation inside that window. The gate
  // was pinning the weaker probe.
  ok(probePath("readinessProbe") === "/api/readiness",
    `the readiness probe is /api/readiness — 503 until correlation rules are loaded and while ingest is critical  [${probePath("readinessProbe")}]`);
  // Pinning the PATH alone would survive the contract moving out of that
  // handler, so read the handlers: readinessCheck must carry both checks and
  // healthCheck must carry neither, or the path is pointing at the wrong one.
  {
    const health = stripComments(readFileSync(join(ROOT, "server", "routes", "health.ts"), "utf8"));
    const body = (fn: string) => {
      const at = health.indexOf(`export async function ${fn}(`);
      if (at < 0) return "";
      const next = health.slice(at + 1).search(/\nexport (async )?function /);
      return next < 0 ? health.slice(at) : health.slice(at, at + 1 + next);
    };
    const readyFn = body("readinessCheck");
    const healthFn = body("healthCheck");
    ok(readyFn.length > 200 && healthFn.length > 200,
      `both handlers were located before anything is asserted about them  [${readyFn.length}/${healthFn.length} chars]`);
    ok(/areRulesReady\(\)/.test(readyFn) && /isIngestReady\(/.test(readyFn),
      "…readinessCheck is the handler that refuses while rules load and while ingest is critical");
    ok(!/areRulesReady\(\)/.test(healthFn),
      "…and healthCheck is not, which is why the probe must not point at it");
  }
  ok(probePath("livenessProbe") === "/api/liveness",
    `the liveness probe is /api/liveness — alive even when degraded, so a database outage drains the pod rather than restarting it  [${probePath("livenessProbe")}]`);
  ok(/\.Values\.podSecurityContext/.test(dep) && values.podSecurityContext?.runAsNonRoot === true && Number(values.podSecurityContext?.runAsUser) > 0,
    `the pod runs non-root by default  [runAsNonRoot ${values.podSecurityContext?.runAsNonRoot}, runAsUser ${values.podSecurityContext?.runAsUser}]`);
  ok(/secretRef:/.test(dep) && /configMapRef:/.test(dep),
    "the container takes its env from the Secret and the ConfigMap");
  ok(/persistentVolumeClaim:/.test(dep) && /INGEST_SPOOL_DIR/.test(templates.get("configmap.yaml") ?? "") && /BACKUP_DIR/.test(templates.get("configmap.yaml") ?? ""),
    "a PVC backs the ingest spool and BACKUP_DIR");
  ok(/\.Values\.replicaCount/.test(dep) && /\.Values\.resources/.test(dep),
    "replicas and resources are configurable");
}

console.log("\n=== the chart README documents every top-level value ===");
{
  const undocumented = Object.keys(values).filter((k) => !chartReadme.includes(`\`${k}\``) && !chartReadme.includes(`\`${k}.`));
  ok(undocumented.length === 0,
    `every top-level values.yaml key appears in the chart README${undocumented.length ? `  [${undocumented.join(", ")}]` : ""}`);
}

console.log("\n=== CI runs this gate by name ===");
{
  const ci = read(join(ROOT, ".github", "workflows", "ci.yml"));
  ok(/npx tsx tests\/helm-chart\.test\.ts/.test(ci), "ci.yml names tests/helm-chart.test.ts (the unwired lane would still catch it, but the DB-free job is where it belongs)");
}

// ── With a real helm binary ──────────────────────────────────────────────────
const HELM = process.env.HELM || "helm";
const helmVersion = spawnSync(HELM, ["version", "--short"], { encoding: "utf8" });
if (helmVersion.status === 0) {
  console.log(`\n=== helm lint + template (${helmVersion.stdout.trim()}) ===`);
  // No cluster here or in CI: pin the API version helm renders against, so the
  // result does not depend on helm's offline default (v1.20 at the time of writing).
  const helm = (...args: string[]) => spawnSync(HELM, [...args, ...(args[0] === "template" ? ["--kube-version", "1.28.0"] : [])],
    { encoding: "utf8", cwd: ROOT, env: { ...process.env, HELM_CACHE_HOME: "/tmp/helm-cache", HELM_CONFIG_HOME: "/tmp/helm-config", HELM_DATA_HOME: "/tmp/helm-data" } });
  const kinds = (out: string) => (loadAllYaml(out) as any[]).filter(Boolean).map((d) => `${d.kind}/${d.metadata?.name}`);
  const docs = (out: string) => (loadAllYaml(out) as any[]).filter(Boolean);
  const chartDir = join("deploy", "helm", "exsiem");
  const exampleValues = join(chartDir, "values-example.yaml");

  const lintDefault = helm("lint", chartDir);
  ok(lintDefault.status === 0, `helm lint (default values) passes${lintDefault.status ? `\n${lintDefault.stdout}${lintDefault.stderr}` : ""}`);
  const lintExample = helm("lint", chartDir, "-f", exampleValues);
  ok(lintExample.status === 0, `helm lint (values-example.yaml) passes${lintExample.status ? `\n${lintExample.stdout}${lintExample.stderr}` : ""}`);

  // Default values, with a planted secret so "never in the ConfigMap" can fail.
  const PLANT = { pw: "PLANTED-DB-PASSWORD-9f3a", session: "PLANTED-SESSION-SECRET-1c2b", fek: "PLANTED-FIELD-KEY-7d8e", vapid: "PLANTED-VAPID-PRIVATE-4e6f" };
  const def = helm("template", "exsiem", chartDir,
    "--set", `postgresql.externalUrl=postgresql://exsiem:${PLANT.pw}@pg:5432/exsiem`,
    "--set", `secrets.sessionSecret=${PLANT.session}`,
    "--set", `secrets.fieldEncryptionKey=${PLANT.fek}`,
    "--set", `secrets.vapidPublicKey=BPlantedPublicKey`,
    "--set", `secrets.vapidPrivateKey=${PLANT.vapid}`);
  ok(def.status === 0, `helm template renders with default values${def.status ? `\n${def.stderr}` : ""}`);
  if (def.status === 0) {
    const k = kinds(def.stdout);
    for (const want of ["Deployment/exsiem", "Service/exsiem", "Service/exsiem-ingest", "Secret/exsiem", "ConfigMap/exsiem", "ServiceAccount/exsiem", "PersistentVolumeClaim/exsiem"]) {
      ok(k.includes(want), `default render contains ${want}`);
    }
    ok(!k.some((x) => x.startsWith("Ingress/")) && !k.some((x) => x.startsWith("HorizontalPodAutoscaler/")),
      "Ingress and HPA are off by default");
    const d = docs(def.stdout);
    const cm = d.find((x) => x.kind === "ConfigMap");
    const cmText = JSON.stringify(cm?.data ?? {});
    ok(!Object.values(PLANT).some((v) => cmText.includes(v)),
      "no planted secret value appears anywhere in the rendered ConfigMap");
    const secret = d.find((x) => x.kind === "Secret");
    ok(secret?.stringData?.SESSION_SECRET === PLANT.session && secret?.stringData?.FIELD_ENCRYPTION_KEY === PLANT.fek && String(secret?.stringData?.DATABASE_URL).includes(PLANT.pw)
      && secret?.stringData?.VAPID_PRIVATE_KEY === PLANT.vapid && secret?.stringData?.VAPID_PUBLIC_KEY === "BPlantedPublicKey",
      "…and every planted value reaches the rendered Secret (the web-push key pair included)");
    const dep = d.find((x) => x.kind === "Deployment");
    const c = dep?.spec?.template?.spec?.containers?.[0];
    ok(c?.readinessProbe?.httpGet?.path === "/api/readiness", `rendered readiness probe is /api/readiness  [${c?.readinessProbe?.httpGet?.path}]`);
    ok(dep?.spec?.template?.spec?.securityContext?.runAsNonRoot === true, "rendered pod is runAsNonRoot");
    ok(dep?.spec?.strategy?.type === "Recreate", `a ReadWriteOnce data volume forces Recreate  [${dep?.spec?.strategy?.type}]`);
    ok(cm?.data?.CLUSTER_LEADER_ELECTION === "false", `one replica → CLUSTER_LEADER_ELECTION=false  [${cm?.data?.CLUSTER_LEADER_ELECTION}]`);
    ok((c?.ports ?? []).some((p: any) => p.name === "syslog-udp" && p.protocol === "UDP" && p.containerPort === 5514)
      && (c?.ports ?? []).some((p: any) => p.name === "syslog-tcp" && p.protocol === "TCP" && p.containerPort === 5514),
      "the container exposes syslog 5514 on UDP and TCP");
    const ingest = d.find((x) => x.kind === "Service" && x.metadata?.name === "exsiem-ingest");
    ok(ingest?.spec?.type === "LoadBalancer" && ingest?.spec?.externalTrafficPolicy === "Local"
      && (ingest?.spec?.ports ?? []).some((p: any) => p.protocol === "UDP") && (ingest?.spec?.ports ?? []).some((p: any) => p.protocol === "TCP"),
      "the ingest Service is a LoadBalancer with externalTrafficPolicy Local carrying UDP and TCP");
    ok(dep?.spec?.template?.spec?.initContainers?.some((i: any) => i.name === "migrate"), "a migrate init container runs the schema push");
  }

  const ex = helm("template", "exsiem", chartDir, "-f", exampleValues);
  ok(ex.status === 0, `helm template renders with values-example.yaml${ex.status ? `\n${ex.stderr}` : ""}`);
  if (ex.status === 0) {
    const d = docs(ex.stdout);
    const k = kinds(ex.stdout);
    ok(k.includes("Ingress/exsiem") && k.includes("Deployment/exsiem") && k.includes("Service/exsiem-ingest"), "example render has an Ingress, the Deployment and the ingest Service");
    ok(!k.some((x) => x.startsWith("Secret/")), "example render creates no Secret (existingSecret)");
    const dep = d.find((x) => x.kind === "Deployment");
    ok(dep?.spec?.replicas === 2, `example renders 2 replicas  [${dep?.spec?.replicas}]`);
    ok(dep?.spec?.strategy?.type === "RollingUpdate", `a ReadWriteMany volume allows RollingUpdate  [${dep?.spec?.strategy?.type}]`);
    const cm = d.find((x) => x.kind === "ConfigMap");
    ok(cm?.data?.CLUSTER_LEADER_ELECTION === "true" && cm?.data?.INGEST_QUEUE_MODE === "pg",
      `two replicas → leader election on, durable queue on  [${cm?.data?.CLUSTER_LEADER_ELECTION}, ${cm?.data?.INGEST_QUEUE_MODE}]`);
    ok(cm?.data?.PUBLIC_BASE_URL === "https://siem.example.com" && cm?.data?.CLICKHOUSE_URL === "http://clickhouse.db.svc:8123",
      "PUBLIC_BASE_URL and CLICKHOUSE_URL reach the ConfigMap");
    const envFrom = dep?.spec?.template?.spec?.containers?.[0]?.envFrom ?? [];
    ok(envFrom.some((e: any) => e.secretRef?.name === "exsiem-secrets"), "the container reads the operator's existing Secret");
    const ing = d.find((x) => x.kind === "Ingress");
    ok(ing?.spec?.tls?.[0]?.secretName === "exsiem-tls" && ing?.spec?.rules?.[0]?.host === "siem.example.com", "the Ingress carries TLS for the example host");
  }

  const split = helm("template", "exsiem", chartDir, "--set", "ingestService.mixedProtocol=false");
  ok(split.status === 0 && kinds(split.stdout).includes("Service/exsiem-ingest-udp") && kinds(split.stdout).includes("Service/exsiem-ingest-tcp"),
    "mixedProtocol=false renders separate UDP and TCP ingest Services");
  const hpa = helm("template", "exsiem", chartDir, "--set", "autoscaling.enabled=true");
  if (hpa.status === 0) {
    const d = docs(hpa.stdout);
    ok(d.some((x) => x.kind === "HorizontalPodAutoscaler") && d.find((x) => x.kind === "Deployment")?.spec?.replicas === undefined
      && d.find((x) => x.kind === "ConfigMap")?.data?.CLUSTER_LEADER_ELECTION === "true",
      "autoscaling renders an HPA, drops the fixed replica count and turns leader election on");
  } else {
    ok(false, `helm template with autoscaling.enabled=true renders\n${hpa.stderr}`);
  }
} else {
  console.log("\n=== helm lint + template ===");
  console.log("  – helm is not on PATH (set HELM=/path/to/helm): structural checks only. GitHub's ubuntu runners ship helm, so CI runs the render.");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
