/**
 * Every setting `.env.example` offers is documented and is read by something.
 *
 * `.env.example` is the file an operator copies. Two ways it lied:
 *   - 22 of its 114 declarations had no entry in docs/CONFIGURATION.md, the
 *     file CLAUDE.md names as the reference where every setting gets an entry
 *     (CLUSTER_KEY, EXSIEM_MODE, TRUSTED_PROXY_HOPS, COOKIE_SECURE, …);
 *   - four of them were read by nothing at all: HOST (the listen host is
 *     fixed by worker role), SLACK_BOT_TOKEN and SLACK_CHANNEL (Slack is
 *     driven by SLACK_WEBHOOK_URL, which the example did not offer) and
 *     KAFKA_TOPIC (the topic name is fixed). The installer's generated .env
 *     carried the same lines.
 * tests/first-run-docs-coverage.test.ts covers the [first-run] sections
 * across the install guides; this covers the whole file against the
 * reference, and against the code.
 *
 * Usage: npx tsx tests/env-example-documented.test.ts
 */
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

// Same declaration shape tests/first-run-docs-coverage.test.ts reads.
const declared: string[] = [];
for (const line of readFileSync(join(ROOT, ".env.example"), "utf8").split("\n")) {
  const m = line.match(/^#?\s*([A-Z][A-Z0-9_]{2,})=/);
  if (m && !declared.includes(m[1])) declared.push(m[1]);
}
ok(declared.length >= 100, `.env.example declares a plausible number of settings (${declared.length})`);

// ── 1. Documented: an entry in the reference ──────────────────────────────
const reference = readFileSync(join(ROOT, "docs/CONFIGURATION.md"), "utf8");
const undocumented = declared.filter((n) => !new RegExp(`\\b${n}\\b`).test(reference));
ok(undocumented.length === 0, `every .env.example setting has an entry in docs/CONFIGURATION.md${undocumented.length ? " — missing: " + undocumented.join(", ") : ""}`);

// ── 2. Consumed: read somewhere that runs ─────────────────────────────────
// Sources that can consume a setting: the server, the Go lane, the agent, the
// AI microservice and the other deployables, the tools, and the installer.
// Not tests, not docs, not the example itself: a name that appears only there
// is a promise nobody keeps.
const ROOTS = ["server", "go-processor", "agent", "shared", "deploy", "tools", "client/src"];
const FILES = ["install.sh", "uninstall.sh", "docker-compose.yml", "Dockerfile"];
const chunks: string[] = [];
const walk = (dir: string) => {
  let names: string[];
  try { names = readdirSync(join(ROOT, dir)); } catch { return; }
  for (const name of names.sort()) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    const rel = `${dir}/${name}`;
    if (statSync(join(ROOT, rel)).isDirectory()) { walk(rel); continue; }
    if (/\.(ts|tsx|js|mjs|cjs|go|py|sh|ya?ml|json|tpl|toml|env)$/.test(name) && !name.endsWith(".test.ts") && !name.endsWith(".md")) chunks.push(readFileSync(join(ROOT, rel), "utf8"));
  }
};
for (const r of ROOTS) walk(r);
for (const f of FILES) { try { chunks.push(readFileSync(join(ROOT, f), "utf8")); } catch { /* optional */ } }
const corpus = chunks.join("\n");
ok(corpus.length > 1_000_000, `the consuming sources were read (${(corpus.length / 1e6).toFixed(1)} MB)`);
// The installer writes an .env of its own, so a name it merely echoes into
// that file does not count as consumed: strip its heredoc bodies first.
const installer = (() => { try { return readFileSync(join(ROOT, "install.sh"), "utf8"); } catch { return ""; } })();
const installerCode = installer.replace(/cat >>? "\$INSTALL_DIR\/\.env" <<'?EOF'?\n[\s\S]*?\nEOF\n/g, "\n");
const corpusMinusEnvWrites = corpus.replace(installer, installerCode);
const unread = declared.filter((n) => !new RegExp(`\\b${n}\\b`).test(corpusMinusEnvWrites));
ok(unread.length === 0, `every .env.example setting is read by something that runs${unread.length ? " — read nowhere: " + unread.join(", ") : ""}`);

// ── 3. The installer's generated .env offers nothing the example does not ──
const installerDecls = new Set<string>();
for (const m of installer.matchAll(/^#?\s*([A-Z][A-Z0-9_]{2,})=/gm)) installerDecls.add(m[1]);
// DB_NODE_IP lives in the pure-database-node record file (EXSIEM_MODE=database,
// no application on that host); it is written for the operator, read by nothing.
const installerOnly = [...installerDecls].filter((n) => !declared.includes(n) && !/^(DB_USER|DB_PASSWORD|DB_HOST|DB_PORT|DB_NAME|APP_PORT|INSTALL_DIR|SERVICE_USER|NODE_MAJOR|PG_VERSION|CLICKHOUSE_VERSION|GO_VERSION|REPO_URL|BRANCH|DB_NODE_IP)$/.test(n));
const installerUnread = installerOnly.filter((n) => !new RegExp(`\\b${n}\\b`).test(corpusMinusEnvWrites));
ok(installerUnread.length === 0, `the installer's .env template offers no setting nothing reads${installerUnread.length ? " — " + installerUnread.join(", ") : ""}`);

// ── 4. The environment the auth modules read is documented too ─────────────
// .env.example does not offer the SSO settings (per-tenant SSO on the console
// is the usual path), yet the environment-sourced provider is supported and its
// twelve SAML_* names plus the OIDC ones were documented nowhere. Every
// process.env read in these modules must have a reference entry.
const AUTH_MODULES = ["server/auth.ts", "server/samlAuth.ts", "server/ssoConfig.ts", "server/ssoLogin.ts"];
const authReads = new Set<string>();
for (const rel of AUTH_MODULES) {
  for (const m of readFileSync(join(ROOT, rel), "utf8").matchAll(/process\.env\.([A-Z][A-Z0-9_]{2,})/g)) authReads.add(m[1]);
}
ok(authReads.size >= 25, `the auth modules read a plausible number of settings (${authReads.size})`);
const authUndocumented = [...authReads].filter((n) => !new RegExp(`\\b${n}\\b`).test(reference)).sort();
ok(authUndocumented.length === 0, `every setting the auth modules read has an entry in docs/CONFIGURATION.md${authUndocumented.length ? " — missing: " + authUndocumented.join(", ") : ""}`);

// ── 5. The reference documents nothing that is read by nothing ─────────────
// The inverse of section 2. Its Notifications table listed six variables no
// code read, and its Security Headers table five more (rate-limit "knobs"
// that were fixed literals, a CSP nonce that is per-response, a CORS list
// under the wrong name). An operator who sets one of those waits for an
// effect that never comes.
const documentedNames = [...new Set([...reference.matchAll(/^\| `([A-Z][A-Z0-9_]{2,})`/gm)].map((m) => m[1]))];
ok(documentedNames.length >= 150, `the reference documents a plausible number of settings (${documentedNames.length})`);
const phantom = documentedNames.filter((n) => !new RegExp(`\\b${n}\\b`).test(corpusMinusEnvWrites)).sort();
ok(phantom.length === 0, `every documented setting is read by something that runs${phantom.length ? " — read nowhere: " + phantom.join(", ") : ""}`);

// ── 6. A setting read by two or more server files is documented ─────────────
// One file's private knob may stay that file's business; a name read from two
// places is a setting operators will meet (INGEST_SPOOL_*, EXSIEM_LICENSE_KEY,
// RETENTION_TENANT_CAP, …). 41 such names had no entry.
const readers = new Map<string, Set<string>>();
const walkServer = (dir: string) => {
  for (const name of readdirSync(join(ROOT, dir)).sort()) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    const rel = `${dir}/${name}`;
    if (statSync(join(ROOT, rel)).isDirectory()) { walkServer(rel); continue; }
    if (!name.endsWith(".ts") || name.endsWith(".test.ts") || name.endsWith(".d.ts")) continue;
    for (const m of readFileSync(join(ROOT, rel), "utf8").matchAll(/process\.env\.([A-Z][A-Z0-9_]{2,})/g)) {
      if (!readers.has(m[1])) readers.set(m[1], new Set());
      readers.get(m[1])!.add(rel);
    }
  }
};
walkServer("server");
const INTERNAL = new Set(["NODE_ENV", "HOME", "PATH", "TZ", "LANG", "CI", "PWD", "USER", "TMPDIR"]);
const shared = [...readers.entries()].filter(([n, files]) => files.size >= 2 && !INTERNAL.has(n)).map(([n]) => n);
ok(shared.length >= 40, `a plausible number of settings are read by two or more server files (${shared.length})`);
const sharedUndocumented = shared.filter((n) => !new RegExp(`\\b${n}\\b`).test(reference)).sort();
ok(sharedUndocumented.length === 0, `every setting read by two or more server files has an entry in docs/CONFIGURATION.md${sharedUndocumented.length ? " — missing: " + sharedUndocumented.join(", ") : ""}`);

// ── 7. The deployables set nothing that nothing reads ───────────────────────
// deploy/docker-compose.yml set MODEL_ENDPOINT on the AI microservice (from an
// AI_MODEL_ENDPOINT the production env template offered); the service reads
// neither. Every name a compose file or the production env template sets on a
// service built from this repository must be read by something that runs.
// Third-party images (Postgres, ClickHouse, Redis, Kafka, …) own their own
// names and are skipped by prefix.
const THIRD_PARTY = /^(POSTGRES_|PG|CLICKHOUSE_|REDIS_|KAFKA_|REDPANDA_|MINIO_|GRAFANA_|PROMETHEUS_|NGINX_|OTEL_|CERTBOT_|GOMAXPROCS$|GOGC$)/;
const RUNNERS = (() => { try { return readdirSync(join(ROOT, "art-runner")).filter((f) => f.endsWith(".sh")).map((f) => readFileSync(join(ROOT, "art-runner", f), "utf8")).join("\n"); } catch { return ""; } })();
const deployCorpus = corpusMinusEnvWrites + "\n" + RUNNERS;
const deployFiles = ["deploy/docker-compose.yml", "docker-compose.yml", "docker-compose.art-test.yml", "deploy/.env.production"].filter((f) => existsSync(join(ROOT, f)));
ok(deployFiles.length >= 3, `the deployables were found (${deployFiles.join(", ")})`);
const deployUnread: string[] = [];
for (const f of deployFiles) {
  const text = readFileSync(join(ROOT, f), "utf8");
  const names = new Set<string>();
  for (const m of text.matchAll(/^\s*-\s*([A-Z][A-Z0-9_]{2,})\s*=/gm)) names.add(m[1]);
  for (const m of text.matchAll(/^\s+([A-Z][A-Z0-9_]{2,}):\s/gm)) names.add(m[1]);
  if (f.endsWith(".env.production")) for (const m of text.matchAll(/^#?\s*([A-Z][A-Z0-9_]{2,})=/gm)) names.add(m[1]);
  for (const n of names) {
    if (THIRD_PARTY.test(n) || INTERNAL.has(n) || n === "PORT") continue;
    if (!new RegExp(`\\b${n}\\b`).test(deployCorpus)) deployUnread.push(`${f}: ${n}`);
  }
}
ok(deployUnread.length === 0, `every name the deployables set is read by something that runs${deployUnread.length ? " — " + deployUnread.join(", ") : ""}`);

console.log(`\n  .env.example documented and consumed: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n  - " + fails.join("\n  - ")); process.exit(1); }
