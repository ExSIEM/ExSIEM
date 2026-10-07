/**
 * A fresh install downloads a database worth of Linux advisories, without being asked.
 *
 * WHAT THIS PINS. "Ready to detect vulnerabilities" used to mean "register a Linux
 * host, wait for its first scan, and the first Ubuntu sync begins then". The ask was
 * that an install fetch the database itself, so detection is ready when the first
 * agent registers. That is a default, and a default lives in several files that have
 * to agree — the installer's .env, two Compose stacks, the images, the Helm chart —
 * so each is held here, and the CODE's own default is held lean, so that nothing but
 * an install ever starts a gigabyte download:
 *
 *   1. install.sh writes OSV_MIRROR_ECOSYSTEMS=auto,starter into BOTH the standalone
 *      and the manager .env, keeps an operator's own value on a re-run (spaces inside
 *      "Rocky Linux:9" survive), and carries OSV_MIRROR_ENABLED=false through. The
 *      snippet is EXECUTED in bash against real .env files, not grepped;
 *   2. the installer creates the air-gap import directory for the service user, and
 *      its closing summary tells the operator what is happening to the database — a
 *      different sentence for switched-off, offline and downloading;
 *   3. both Compose stacks default to enabled + auto,starter, point the import dir at
 *      a named volume that carries the ownership marker, and both images create it;
 *   4. the Helm chart carries the value into the ConfigMap;
 *   5. the CI install smoke turns the download OFF (a two-minute job must not pull a
 *      gigabyte from a third party) — and the gate proves that is deliberate;
 *   6. the code's default stays "auto": a developer's `npm run dev` or a test run
 *      never downloads a distribution because the server started; `starter` is a
 *      keyword the install opts into, and the first look is soon after boot, not
 *      after a day.
 *
 * RED-PROOF (each run, then restored): install.sh's default changed to plain `auto`
 * (4 fail), `${_vuln_data_block}` dropped from the manager template (1), the reader
 * made to strip the space inside "Rocky Linux" (1), the volume mount removed from
 * the deploy stack (1), the root stack's default flipped to off (2), the mkdir
 * removed from either image (1 each), the key removed from the Helm ConfigMap (1),
 * the smoke job's `OSV_MIRROR_ENABLED=false` removed (1), the code's default made
 * `starter` (1) or the first look moved to a quarter hour (1).
 *
 * Run: npx tsx tests/osv-mirror-install-defaults.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import yaml from "js-yaml";
import { FIRST_TICK_MS, STARTER_PREFIXES, readOsvMirrorConfig } from "../server/osvMirrorConfig";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const RESET = ["sequence", "mapping", "scalar"].map((kind) => new yaml.Type("!reset", { kind: kind as any, construct: (d: any) => d }));
const SCHEMA = yaml.DEFAULT_SCHEMA.extend(RESET);
const load = (p: string): any => yaml.load(read(p), { schema: SCHEMA });
function envMap(entries: unknown): Map<string, string> {
  const out = new Map<string, string>();
  const put = (k: string, v: string) => {
    const m = v.match(/^\$\{[A-Z0-9_]+(?::-([^}]*))?\}$/);
    out.set(k, m ? (m[1] ?? "") : v);
  };
  if (Array.isArray(entries)) for (const e of entries) { const i = String(e).indexOf("="); put(String(e).slice(0, i), String(e).slice(i + 1)); }
  else if (entries && typeof entries === "object") for (const [k, v] of Object.entries(entries as Record<string, unknown>)) put(k, String(v));
  return out;
}

const installer = read("install.sh");
const bashCode = installer.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");

// ── 1. install.sh ───────────────────────────────────────────────────────────
console.log("\n── 1. the installer writes the starter default, keeps the operator's choice ──");
const startMark = installer.indexOf("_vuln_data_block=\"# ── Vulnerability database");
const caseAt = installer.indexOf('case "$DEPLOY_MODE" in', startMark);
const blockSrc = startMark > 0 && caseAt > startMark ? installer.slice(startMark, caseAt) : "";
ok(blockSrc.length > 0, "the vulnerability-database block is found between its header and the .env templates");

const readerLines = installer.split("\n").filter((l) => /existing_osv_(ecosystems|enabled)=\$\(grep/.test(l));
ok(readerLines.length === 2, "an existing .env's OSV_MIRROR_ECOSYSTEMS and OSV_MIRROR_ENABLED are both read on a re-run");

const dir = mkdtempSync(join(tmpdir(), "osv-install-"));
function runBlock(envFile: string | null): string {
  // The very lines install.sh runs: the two readers, then the block. INSTALL_DIR is a
  // directory holding (or not holding) a .env, exactly as on a reinstall.
  if (envFile !== null) writeFileSync(join(dir, ".env"), envFile);
  else rmSync(join(dir, ".env"), { force: true });
  const script = [
    `INSTALL_DIR=${JSON.stringify(dir)}`,
    "existing_osv_ecosystems=''; existing_osv_enabled=''",
    `if [[ -f "$INSTALL_DIR/.env" ]]; then`,
    ...readerLines,
    "fi",
    blockSrc,
    'printf "%s" "$_vuln_data_block"',
  ].join("\n");
  return execFileSync("bash", ["-c", script], { encoding: "utf8" });
}
const lines = (s: string) => s.split("\n").filter((l) => /^[A-Z_]+=/.test(l));
try {
  const fresh = runBlock(null);
  ok(lines(fresh).join("|") === "OSV_MIRROR_ECOSYSTEMS=auto,starter", `a fresh install writes exactly OSV_MIRROR_ECOSYSTEMS=auto,starter (${lines(fresh).join(" | ")})`);
  ok(/about 1 GB/.test(fresh) && /osv-import/.test(fresh), "…under a comment that says how big it is and where an air-gapped manager is fed");

  const kept = lines(runBlock("OSV_MIRROR_ECOSYSTEMS=auto\nOTHER=1\n"));
  ok(kept.join("|") === "OSV_MIRROR_ECOSYSTEMS=auto", `a re-run keeps an operator's lean "auto" (${kept.join(" | ")})`);

  const spaced = lines(runBlock("OSV_MIRROR_ECOSYSTEMS=  Rocky Linux:9, Debian:12  \n"));
  ok(spaced.join("|") === "OSV_MIRROR_ECOSYSTEMS=Rocky Linux:9, Debian:12", `…trimmed at the ends only: the space inside "Rocky Linux" is the name (${spaced.join(" | ")})`);

  const off = lines(runBlock("OSV_MIRROR_ENABLED=false\n"));
  ok(off.includes("OSV_MIRROR_ENABLED=false") && off.includes("OSV_MIRROR_ECOSYSTEMS=auto,starter"), `a mirror the operator switched off stays off on a re-run (${off.join(" | ")})`);

  const on = lines(runBlock("OSV_MIRROR_ENABLED=true\n"));
  ok(!on.some((l) => l.startsWith("OSV_MIRROR_ENABLED")), "…and an explicit true is not rewritten (the code's own default is on)");

  const blank = lines(runBlock("OSV_MIRROR_ECOSYSTEMS=\n"));
  ok(blank.join("|") === "OSV_MIRROR_ECOSYSTEMS=auto,starter", "an empty value is no choice: the starter default is written");
} finally { rmSync(dir, { recursive: true, force: true }); }

/** A top-level shell function's body: from its definition line to the `}` in column 0. */
function shellFunction(name: string): string {
  const at = installer.indexOf(`\n${name}() {`);
  const end = at < 0 ? -1 : installer.slice(at + 1).search(/^}$/m);
  return at < 0 || end < 0 ? "" : installer.slice(at + 1, at + 1 + end + 1);
}
const createEnv = shellFunction("create_env_config");
const caseAtEnv = createEnv.indexOf('case "$DEPLOY_MODE" in\n\n        # ── Standalone');
const standaloneAt = createEnv.indexOf('standalone|"")', caseAtEnv);
const managerAt = createEnv.indexOf("        manager)", standaloneAt);
const ingestAt = createEnv.indexOf("        ingest)", managerAt);
const standaloneArm = standaloneAt > 0 && managerAt > standaloneAt ? createEnv.slice(standaloneAt, managerAt) : "";
const managerArm = managerAt > 0 && ingestAt > managerAt ? createEnv.slice(managerAt, ingestAt) : "";
ok(standaloneArm.length > 0 && managerArm.length > 0, "both .env templates are located inside create_env_config");
ok(standaloneArm.includes("${_vuln_data_block}"), "the standalone .env template carries the block");
ok(managerArm.includes("${_vuln_data_block}"), "the manager .env template carries the block");

console.log("\n── 2. the import directory and the closing summary ──");
const setupBackup = shellFunction("setup_backup");
ok(/_osv_import_dir="\/var\/lib\/exsiem\/osv-import"/.test(setupBackup) && /mkdir -p "\$_osv_import_dir"/.test(setupBackup), "setup_backup creates /var/lib/exsiem/osv-import (the code's default OSV_MIRROR_IMPORT_DIR)");
ok(/chown "\$SERVICE_USER":"\$SERVICE_USER" "\$_osv_import_dir"/.test(setupBackup) && /chmod 750 "\$_osv_import_dir"/.test(setupBackup), "…owned by the service user, 0750: dropping an archive in is all an air-gapped operator does");
ok(readOsvMirrorConfig({}).importDir === "/var/lib/exsiem/osv-import", "…and that is the directory the server reads by default");
const summary = shellFunction("display_summary");
ok(/Vulnerability database/.test(summary), "the closing summary has a Vulnerability database section");
ok(/OSV_MIRROR_ENABLED=false[^\n]*\n[\s\S]*?Switched off/.test(summary) || /Switched off \(OSV_MIRROR_ENABLED=false\)/.test(summary), "…that says so when the mirror is switched off");
ok(/Offline install: nothing is downloaded/.test(summary) && /osv-import/.test(summary), "…says nothing is downloaded on an offline install and where to put the archives");
ok(/Downloading in the background \(about 1 GB/.test(summary) && /Vulnerabilities → Overview/.test(summary), "…and otherwise says a download is under way, how big, and where to watch it");

console.log("\n── 3. both Compose stacks and both images ──");
for (const [file, label, volume, owner] of [
  ["deploy/docker-compose.yml", "deploy stack", "osv_import", "exsiem"],
  ["docker-compose.yml", "root stack", "exsiem_osv_import", "exsiem"],
] as const) {
  const doc = load(file);
  const svc = Object.values(doc.services as Record<string, any>).find((s: any) => envMap(s.environment).has("OSV_MIRROR_ECOSYSTEMS")) as any;
  ok(!!svc, `${label}: an app service passes OSV_MIRROR_ECOSYSTEMS`);
  const env = svc ? envMap(svc.environment) : new Map<string, string>();
  ok(env.get("OSV_MIRROR_ECOSYSTEMS") === "auto,starter", `${label}: it defaults to auto,starter (${env.get("OSV_MIRROR_ECOSYSTEMS")})`);
  ok(env.get("OSV_MIRROR_ENABLED") === "true", `${label}: and the mirror defaults to on (${env.get("OSV_MIRROR_ENABLED")})`);
  ok(/\$\{OSV_MIRROR_ECOSYSTEMS:-auto,starter\}/.test(read(file)) && /\$\{OSV_MIRROR_ENABLED:-true\}/.test(read(file)), `${label}: an operator's own .env value still wins (both are \${VAR:-default})`);
  const importDir = env.get("OSV_MIRROR_IMPORT_DIR");
  ok(importDir === "/var/lib/exsiem/osv-import", `${label}: OSV_MIRROR_IMPORT_DIR is the directory the image creates (${importDir})`);
  const mount = ((svc?.volumes ?? []) as string[]).find((v) => v.split(":")[1] === importDir);
  ok(mount === `${volume}:${importDir}`, `${label}: that path is the mount target of the ${volume} named volume (${mount ?? "no mount"})`);
  ok(Object.keys(doc.volumes ?? {}).includes(volume), `${label}: ${volume} is declared under top-level volumes`);
  ok(JSON.stringify(doc.volumes?.[volume]?.labels) === JSON.stringify(doc.volumes?.[Object.keys(doc.volumes).find((k) => k !== volume && doc.volumes[k]?.labels) as string]?.labels),
    `${label}: ${volume} carries the same ownership labels as its sibling volumes (uninstall.sh removes only what carries the marker)`);
  void owner;
}
for (const [file, chmodRe] of [["deploy/Dockerfile", /chmod 750 \/var\/lib\/exsiem\/osv-import/], ["Dockerfile", /chmod 750 \/var\/lib\/exsiem\/osv-import/]] as const) {
  const df = read(file).replace(/\\\n\s*/g, " ");
  const mk = df.match(/RUN mkdir -p ([^&]+)&&/g)?.join(" ") ?? "";
  ok(/\/var\/lib\/exsiem\/osv-import/.test(mk), `${file}: mkdir -p creates /var/lib/exsiem/osv-import`);
  ok(chmodRe.test(df), `${file}: …0750 (a fresh named volume copies the image directory's ownership and mode on first mount)`);
  const chownAt = df.search(/chown -R (?:exsiem:exsiem|node:node) [^&]*\/var\/lib\/exsiem/);
  const userAt = df.search(/\nUSER |^USER /m);
  ok(chownAt > 0 && df.indexOf("osv-import") < userAt, `${file}: created, and owned by the runtime user, before USER drops root`);
}

console.log("\n── 4. the Helm chart ──");
const values = load("deploy/helm/exsiem/values.yaml");
ok(values?.config?.osvMirrorEcosystems === "auto,starter", `values.yaml: config.osvMirrorEcosystems defaults to auto,starter (${values?.config?.osvMirrorEcosystems})`);
ok(/OSV_MIRROR_ECOSYSTEMS: \{\{ \.Values\.config\.osvMirrorEcosystems \| quote \}\}/.test(read("deploy/helm/exsiem/templates/configmap.yaml")), "the ConfigMap passes it to the pod as OSV_MIRROR_ECOSYSTEMS");
ok(/OSV_MIRROR_IMPORT_DIR: \{\{ printf "%s\/osv-import" \(include "exsiem\.dataDir" \.\) \| quote \}\}/.test(read("deploy/helm/exsiem/templates/configmap.yaml")), "…and points the import directory at a path under the data volume");
const deployment = read("deploy/helm/exsiem/templates/deployment.yaml");
ok(/mkdir -p [^\n]*"\$d\/osv-import"/.test(deployment) && /chmod 750 "\$d\/osv-import"/.test(deployment), "the init container creates that directory (0750) as the app's own uid, so an air-gapped operator can copy archives into it");
ok(/config\.osvMirrorEcosystems/.test(read("deploy/helm/exsiem/README.md")), "the chart README documents the value");

console.log("\n── 5. the CI install smoke does not pull a gigabyte ──");
const ci = read(".github/workflows/ci.yml");
const smokeAt = ci.indexOf("\n  container-install-smoke:\n");
const smokeEnd = ci.slice(smokeAt + 10).search(/\n  [a-z][a-z0-9-]*:\n/);
const smoke = smokeAt < 0 ? "" : ci.slice(smokeAt, smokeEnd < 0 ? undefined : smokeAt + 10 + smokeEnd);
ok(smoke.length > 0 && smoke.includes("Build deploy/Dockerfile"), "the container-install-smoke job is located, and its slice ends at the next job");
ok(smokeAt > 0 && /echo "OSV_MIRROR_ENABLED=false" >> \.env/.test(smoke), "container-install-smoke writes OSV_MIRROR_ENABLED=false into the stack's .env");
ok(/tests\/osv-mirror-install-defaults\.test\.ts/.test(smoke), "…with a comment naming this gate, so the exception cannot be mistaken for the default");

console.log("\n── 6. the code's own default stays lean ──");
const cfg = readOsvMirrorConfig({});
ok(cfg.enabled === true && cfg.auto === true && cfg.starter === false, `with nothing set the server mirrors only what the fleet runs (enabled=${cfg.enabled} auto=${cfg.auto} starter=${cfg.starter})`);
const installed = readOsvMirrorConfig({ OSV_MIRROR_ECOSYSTEMS: "auto,starter" });
ok(installed.starter === true && installed.auto === true, "auto,starter turns the starter set on and keeps auto");
ok(STARTER_PREFIXES.includes("Ubuntu:22.04") && STARTER_PREFIXES.includes("Ubuntu:24.04") && STARTER_PREFIXES.includes("Debian") && STARTER_PREFIXES.includes("Red Hat"), "the starter set carries the mainstream supported releases (Ubuntu LTS, Debian, Red Hat family)");
ok(FIRST_TICK_MS <= 120_000, `the first look is soon after boot, not after a sync interval (${FIRST_TICK_MS / 1000} s)`);
ok(/OSV_MIRROR_ECOSYSTEMS=\$\{existing_osv_ecosystems:-auto,starter\}/.test(bashCode) && !/["']auto,starter["']/.test(read("server/osvMirrorConfig.ts").split("\n").filter((l) => !/^\s*(\*|\/\/|\/\*)/.test(l)).join("\n")), "the starter default is the installer's to write; the server's own default is not that string");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log(fails.map((f) => `  - ${f}`).join("\n")); process.exit(1); }
process.exit(0);
