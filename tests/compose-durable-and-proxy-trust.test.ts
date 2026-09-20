/**
 * In the Compose stack, backups and the durable ingest spool land on volumes,
 * and the TLS overlay trusts its one proxy.
 *
 * Three findings from one audit, all in deploy/:
 *   • M-08 — the app's BACKUP_DIR default, /var/lib/exsiem/backups, was neither
 *     created for uid 1001 in the image nor mounted, so the in-app backup
 *     failed its write preflight (EACCES/ENOENT) or vanished on recreate.
 *   • M-09 — the durable ingest spool (INGEST_SPOOL_ENABLED is on in
 *     production) defaulted to <cwd>/.ingest-spool = /app/.ingest-spool, the
 *     container's writable layer: events the node had ALREADY ACKNOWLEDGED to
 *     their sender were discarded by an ordinary `up --force-recreate`.
 *   • M-01 — the Caddy overlay left TRUSTED_PROXY_HOPS at the base stack's 0,
 *     so behind Caddy every client was Caddy: one shared rate-limit bucket,
 *     API-key IP allowlists matching the proxy, and the first-admin
 *     registration gate open to the internet because a bridge address is
 *     private. (The auditor's cookie claim did not reproduce: express-session
 *     runs with proxy:true, so the Secure flag follows X-Forwarded-Proto on
 *     its own. The comments in both files say exactly that.)
 *
 * Both compose files are PARSED, not grepped: an env entry has to resolve to a
 * mount target of a declared volume, and the overlay's value has to be the one
 * Compose's merge (by key, override wins) would leave on the app service.
 *
 * Red-proof: drop the app_backups mount (2 fails), point INGEST_SPOOL_DIR
 * somewhere unmounted (2 fails), remove the mkdir from the Dockerfile
 * (2 fails), or delete the overlay's environment block (2 fails).
 *
 * Run: npx tsx tests/compose-durable-and-proxy-trust.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import yaml from "js-yaml";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

// Compose's `!reset` tag is not YAML core; js-yaml needs to be told it exists.
const RESET = ["sequence", "mapping", "scalar"].map((kind) => new yaml.Type("!reset", { kind: kind as any, construct: (d: any) => d }));
const SCHEMA = yaml.DEFAULT_SCHEMA.extend(RESET);
const load = (p: string): any => yaml.load(read(p), { schema: SCHEMA });

/** `KEY=value` / `KEY=${VAR:-default}` / `KEY=${VAR}` → [key, resolved-with-default] */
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

const base = load("deploy/docker-compose.yml");
const tls = load("deploy/docker-compose.tls.yml");
const app = base.services.exsiem;
const env = envMap(app.environment);
const mounts = new Map<string, string>(); // target → volume name
for (const v of app.volumes as string[]) { const [src, target] = v.split(":"); mounts.set(target, src); }
const declared = Object.keys(base.volumes ?? {});

console.log("\n── 1. BACKUP_DIR and INGEST_SPOOL_DIR are volume mount targets (M-08 / M-09) ──");
for (const [key, want] of [["BACKUP_DIR", "app_backups"], ["INGEST_SPOOL_DIR", "ingest_spool"]]) {
  const path = env.get(key);
  ok(!!path && path.startsWith("/var/lib/exsiem/"), `${key} resolves to a path under /var/lib/exsiem (${path})`);
  const vol = path ? mounts.get(path) : undefined;
  ok(vol === want, `…which is the mount target of the ${want} named volume (got ${vol ?? "no mount"})`);
  ok(declared.includes(want), `…and ${want} is declared under top-level volumes`);
}

console.log("\n── 2. the image creates both paths for the runtime user before dropping root ──");
const df = read("deploy/Dockerfile").replace(/\\\n\s*/g, " "); // join continuation lines
const prod = df.slice(df.indexOf("AS production"));
const userAt = prod.indexOf("USER exsiem");
const mkdir = prod.match(/RUN mkdir -p ([^&]+)&&/);
const mkdirPaths = mkdir ? mkdir[1].trim().split(/\s+/) : [];
for (const p of ["/var/lib/exsiem/backups", "/var/lib/exsiem/ingest-spool"]) {
  ok(mkdirPaths.includes(p), `mkdir -p creates ${p}`);
}
const chownAt = prod.search(/chown -R exsiem:exsiem [^\n]*\/var\/lib\/exsiem/);
ok(chownAt > 0, "chown -R exsiem:exsiem covers /var/lib/exsiem");
ok(chownAt > 0 && userAt > chownAt, "…and runs before USER exsiem (a fresh named volume copies the image directory's ownership on first mount)");
ok(/chmod 700 \/var\/lib\/exsiem\/backups \/var\/lib\/exsiem\/ingest-spool/.test(prod), "both directories are 0700 (a backup is the whole tenant; the spool holds acknowledged events)");

console.log("\n── 3. proxy trust: 0 in the base stack, 1 behind Caddy (M-01) ──");
ok(env.get("TRUSTED_PROXY_HOPS") === "0", `base stack passes TRUSTED_PROXY_HOPS with default 0 (both entry points are loopback-published) [${env.get("TRUSTED_PROXY_HOPS")}]`);
const overlayEnv = envMap(tls.services?.exsiem?.environment);
ok(overlayEnv.get("TRUSTED_PROXY_HOPS") === "1", `the TLS overlay sets TRUSTED_PROXY_HOPS with default 1 on the app service [${overlayEnv.get("TRUSTED_PROXY_HOPS") ?? "absent"}]`);
// Compose merges `environment` by key with the override winning (the Compose
// spec's merge rules for environment/labels/volumes); reproduce that here so
// the assertion is about the merged app service, not the overlay in isolation.
const merged = new Map([...env, ...overlayEnv]);
ok(merged.get("TRUSTED_PROXY_HOPS") === "1", "merged base + overlay app service trusts exactly one hop");
ok(/\$\{TRUSTED_PROXY_HOPS:-1\}/.test(read("deploy/docker-compose.tls.yml")), "…while an operator's own deploy/.env value still wins (a load balancer in front of Caddy)");
ok(/header_up X-Forwarded-Proto \{scheme\}/.test(read("deploy/Caddyfile")), "Caddy forwards X-Forwarded-Proto (what the Secure cookie decision actually reads)");
ok(!/the app runs with TRUSTED_PROXY_HOPS=1 behind this single proxy/.test(read("deploy/Caddyfile")), "the Caddyfile no longer asserts a hop count the compose files did not set");
const tlsCode = read("deploy/docker-compose.tls.yml").split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
ok(/ports:\s*!reset\s*\[\]/.test(tlsCode), "the overlay still resets the bundled nginx ports (unchanged invariant)");

console.log("\n── 4. the documents name what was added ──");
const dep = read("DEPLOYMENT.md"), conf = read("docs/CONFIGURATION.md");
ok(/`app_backups`/.test(dep) && /`ingest_spool`/.test(dep), "DEPLOYMENT.md names the app_backups and ingest_spool volumes");
ok(/app_backups/.test(conf) && /ingest_spool/.test(conf), "docs/CONFIGURATION.md's Backups and Ingest spool entries name them");
ok(/proxy: true/.test(dep) && /req\.ip/.test(dep), "DEPLOYMENT.md's Caddy paragraph states what the hop count governs (req.ip) and what it does not (the Secure cookie)");

console.log(`\n═══════════════════════════════════════════════════\n  Compose durability + proxy trust: ${passed} passed, ${failed} failed\n═══════════════════════════════════════════════════`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
