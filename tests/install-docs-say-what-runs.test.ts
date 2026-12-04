/** ExSIEM — release regression test. */
/**
 * The install documents describe commands that run (2026-10-12 install audit).
 *
 * Every item below was a user-facing failure a reader following the document
 * would hit, reproduced in source before it was fixed:
 *   • the quick-start compose listed `environment:` explicitly with no env_file,
 *     so PUBLIC_BASE_URL, the AI keys and every other ".env" setting the guides
 *     name never reached the container;
 *   • its header said `cp .env.example .env && docker compose up -d`, which
 *     fails: the template declares no POSTGRES/CLICKHOUSE/REDIS password;
 *   • ecosystem.config.js was CommonJS in a "type": "module" package (pm2 could
 *     not load it) and ran the TypeScript source with no env file;
 *   • GETTING_STARTED posted `username` to a login that reads `email`, sent a
 *     browser cookie to a machine-only ingest route, named SYSLOG_UDP_PORT
 *     (does not exist), exec'd curl in a container called `exsiem` (it is
 *     exsiem-app, and the image has no curl), and said Node 20+;
 *   • four documents said FIELD_ENCRYPTION_KEY "falls back to SESSION_SECRET";
 *     production refuses to boot in that case;
 *   • deploy/.env.production shipped OIDC placeholders under "(REQUIRED)" — a
 *     non-empty OIDC_DOMAINS switches SSO on, against your-auth-provider.com;
 *   • the "How to send logs" card reported TCP on SYSLOG_PORT whatever
 *     SYSLOG_TCP_PORT held, Beats as off (it defaults on) and a syslog TLS port
 *     no listener serves.
 *
 * Run: npx tsx tests/install-docs-say-what-runs.test.ts   (no DB)
 */
import { readFileSync, existsSync } from "fs";
import { createRequire } from "module";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the quick-start compose passes the documented .env settings through ===");
{
  const compose = read("docker-compose.yml");
  const app = compose.slice(compose.indexOf("container_name: exsiem-app"), compose.indexOf("labels: *exsiem-owner", compose.indexOf("container_name: exsiem-app")));
  for (const name of ["PUBLIC_BASE_URL", "EXSIEM_ALLOW_REMOTE_REGISTRATION", "COOKIE_SECURE", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OLLAMA_BASE_URL",
    "SENDGRID_API_KEY", "SYSLOG_TRUSTED_NETWORKS", "SYSLOG_REQUIRE_SOURCE_MATCH", "GEOIP_PUBLIC_FALLBACK", "GEOIP_PROVIDER_URL", "EXSIEM_OFFLINE", "HTTPS_PROXY"]) {
    ok(new RegExp(`\\n\\s+${name}: \\$\\{${name}:-\\}`).test(app), `the exsiem service passes ${name} through from .env`);
  }
  ok(!/cp \.env\.example \.env && docker compose up -d/.test(compose), "the header no longer claims .env.example alone starts the stack");
  ok(/bash scripts\/quickstart\.sh/.test(compose), "…it points at scripts/quickstart.sh, which writes the passwords the file requires");
  const deployment = read("DEPLOYMENT.md");
  ok(/\| \*\*Lab \/ quick start \(HTTP\)\*\* \| `bash scripts\/quickstart\.sh`/.test(deployment), "DEPLOYMENT.md's lab row runs quickstart.sh, not a bare docker compose up on a fresh clone");
}

console.log("\n=== 2. the PM2 file loads and runs the build with .env ===");
{
  ok(!existsSync(join(ROOT, "ecosystem.config.js")) && existsSync(join(ROOT, "ecosystem.config.cjs")), "ecosystem.config.cjs (CommonJS in an ESM package needs the .cjs extension)");
  const pkg = JSON.parse(read("package.json"));
  ok(pkg.type === "module", "…because package.json is \"type\": \"module\"");
  const cfg = createRequire(import.meta.url)(join(ROOT, "ecosystem.config.cjs"));
  ok(cfg?.apps?.[0]?.script === "dist/index.js", `it runs the built server (${cfg?.apps?.[0]?.script})`);
  ok(/--env-file-if-exists=\.env/.test(String(cfg?.apps?.[0]?.node_args)), "…with the same env-file flag npm start uses, so .env is read");
  ok(/pm2 start ecosystem\.config\.cjs/.test(read("DEPLOYMENT.md")), "DEPLOYMENT.md starts the .cjs file");
}

console.log("\n=== 3. GETTING_STARTED's commands match the server ===");
{
  const gs = read("GETTING_STARTED.md");
  ok(/-d '\{"email":"your@email\.com","password":"yourpassword"\}'/.test(gs) && !/"username":"your@email/.test(gs), "the curl login posts `email` (the field localAuth reads)");
  const auth = read("server/localAuth.ts");
  ok(/const \{ email, password \} = req\.body;/.test(auth), "…which is what the login handler destructures");
  ok(!/SYSLOG_UDP_PORT/.test(gs) && /SYSLOG_PORT=5515 npm start/.test(gs), "the syslog port example names SYSLOG_PORT (SYSLOG_UDP_PORT is read by nothing)");
  ok(!/docker exec exsiem curl/.test(gs) && /docker exec exsiem-app wget/.test(gs), "the container health check names exsiem-app and uses wget (the image has no curl)");
  ok(/container_name: exsiem-app/.test(read("docker-compose.yml")), "…and that is the container's name");
  ok(/X-API-Key: <log source API key>/.test(gs) && !/curl -b cookies\.txt -X POST http:\/\/localhost:5000\/api\/logs\/ingest/.test(gs), "the REST ingest example authenticates with an API key, not a browser cookie");
  ok(/Node\.js 22\.20\+/.test(gs) && !/Node\.js 20\+/.test(gs), "the prerequisite says Node 22.20+ (engines.node: --env-file-if-exists, and OpenSSL 3.5 for post-quantum TLS)");
  ok(/^# Set DATABASE_URL, SESSION_SECRET and FIELD_ENCRYPTION_KEY/m.test(gs) && !/# Fill in DATABASE_URL and SESSION_SECRET\n/.test(gs), "Option 3 names FIELD_ENCRYPTION_KEY, BACKUP_DIR and PUBLIC_BASE_URL (the exact drift CLAUDE.md cites)");
  ok(!/falls back to SESSION_SECRET/.test(gs), "…and no longer says the key falls back to SESSION_SECRET");
  ok(/Generates random `POSTGRES_PASSWORD`, `CLICKHOUSE_PASSWORD`, `REDIS_PASSWORD`, `SESSION_SECRET` and `FIELD_ENCRYPTION_KEY`/.test(gs) && !/green success box/.test(gs), "the quickstart description lists what the script generates and no longer promises a green box or a health wait");
}

console.log("\n=== 4. no install document says the encryption key falls back to the session secret ===");
{
  for (const doc of ["DEPLOYMENT.md", "GETTING_STARTED.md", "deploy/helm/exsiem/README.md", "deploy/helm/exsiem/values.yaml"]) {
    const t = read(doc);
    ok(!/falls back to `?SESSION_SECRET`?/.test(t), `${doc} does not claim a SESSION_SECRET fallback (production refuses to boot: securityHardening.ts)`);
  }
  const sh = read("server/securityHardening.ts");
  ok(/FIELD_ENCRYPTION_KEY is not set\. It must be a dedicated key/.test(sh) && /FIELD_ENCRYPTION_KEY is identical to SESSION_SECRET/.test(sh), "…which is what the boot check enforces");
  const dep = read("DEPLOYMENT.md");
  ok(/CREATE DATABASE exsiem OWNER exsiem_user;/.test(dep), "DEPLOYMENT.md creates the database with OWNER (PostgreSQL 15+ refuses table creation in public to a non-owner)");
  const envBlock = dep.slice(dep.indexOf("Essential production configuration:"), dep.indexOf("```", dep.indexOf("Essential production configuration:") + 60));
  ok(/\nBACKUP_DIR=/.test(envBlock), "…its VM env block sets BACKUP_DIR (a first-run setting the block omitted)");
  ok(/^# OIDC_DOMAINS=/m.test(envBlock) && !/^OIDC_DOMAINS=/m.test(envBlock), "…and OIDC is optional there, not 'essential'");
  ok(!/\/etc\/postgresql\/12\//.test(dep) && !/curl-format\.txt/.test(dep) && !/`\/security`\n/.test(dep), "…no PostgreSQL 12 path, no missing curl-format.txt, no /security route");
}

console.log("\n=== 5. templates: OIDC stays off until configured; the AI keys sit under the AI header ===");
{
  const prod = read("deploy/.env.production");
  ok(!/^OIDC_DOMAINS=/m.test(prod) && !/AUTHENTICATION \(REQUIRED\)/.test(prod), "deploy/.env.production ships no active OIDC_DOMAINS (a non-empty value enables SSO: server/auth.ts)");
  ok(/const OIDC_ENABLED = !!\(process\.env\.OIDC_DOMAINS\);/.test(read("server/auth.ts")), "…which is exactly how the server decides");
  const ex = read(".env.example");
  const aiHeader = ex.indexOf("# ── AI (add at least one");
  const key = ex.indexOf("# ANTHROPIC_API_KEY=");
  const tls = ex.indexOf("# ── Reverse proxy / TLS");
  const micro = ex.indexOf("# ── Optional AI microservice");
  ok(aiHeader > 0 && key > aiHeader && key < tls && key < micro, ".env.example lists ANTHROPIC_API_KEY under the AI header, before the TLS and microservice sections (it sat under 'Not used by the application')");
  const ubuntu = read("docs/UBUNTU_DEPLOYMENT.md");
  ok(/cp deploy\/\.env\.production deploy\/\.env/.test(ubuntu) && /YOUR_FIELD_ENCRYPTION_KEY_HERE\/\$FIELD_ENCRYPTION_KEY/.test(ubuntu) && /change_me_clickhouse\/\$CLICKHOUSE_PASSWORD/.test(ubuntu),
    "docs/UBUNTU_DEPLOYMENT.md writes deploy/.env (where Compose reads it) and replaces the key and ClickHouse placeholders too");
  const dd = read("docs/DEPLOYMENT.md");
  ok(/ExecStart=\/usr\/bin\/node dist\/index\.js/.test(dd) && !/dist\/server\/index\.js/.test(dd) && /npm run build/.test(dd) && !/npm install --production/.test(dd),
    "docs/DEPLOYMENT.md builds, and its unit runs dist/index.js (the build's real output)");
}

console.log("\n=== 6. the 'How to send logs' card reports the ports that are bound ===");
{
  const rr = read("server/readinessRoutes.ts");
  ok(/const syslogTcpPort = parseInt\(env\.SYSLOG_TCP_PORT \?\? "", 10\) \|\| syslogPort;/.test(rr) && /udp: syslogPort, tcp: syslogTcpPort,/.test(rr), "TCP is SYSLOG_TCP_PORT when set (syslogServer.ts binds it there)");
  ok(/beats: \{ enabled: on\(env\.BEATS_ENABLED, true\)/.test(rr), "Beats defaults ON, as beatsReceiver.ts does");
  ok(/tls: null as number \| null/.test(rr) && !/SYSLOG_TLS_ENABLED/.test(rr), "no syslog TLS port is advertised (no such listener exists)");
  ok(/const BEATS_ENABLED = process\.env\.BEATS_ENABLED !== "false";/.test(read("server/beatsReceiver.ts")), "…matching the receiver's own default");
  ok(/\| `SYSLOG_TCP_PORT` \|/.test(read("docs/CONFIGURATION.md")) && /\| `EXSIEM_ALLOW_REMOTE_REGISTRATION` \|/.test(read("docs/CONFIGURATION.md")), "docs/CONFIGURATION.md documents SYSLOG_TCP_PORT and EXSIEM_ALLOW_REMOTE_REGISTRATION");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} install-docs-say-what-runs: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
