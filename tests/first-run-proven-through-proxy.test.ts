/**
 * CI proves first-run THROUGH the bundled proxy, not only against Node.
 *
 * Three external audits failed at installation. container-install-smoke
 * built deploy/Dockerfile and booted the Compose stack — but never started
 * the nginx service, and deploy/nginx.conf could not even parse (rate=20r/h,
 * since the initial commit) without anyone noticing. http-integration ran
 * the browser journey — against Node directly, on a port no customer uses.
 *
 * Now both jobs exercise the file a customer actually talks to:
 *
 *  - http-integration runs tests/first-run-journey.mjs a second time through
 *    deploy/nginx.conf in the nginx:alpine image the stack ships, against a
 *    second virgin database, reading the bootstrap token from the server log;
 *  - container-install-smoke brings up the compose `nginx` service, polls
 *    /health through it, asserts a virgin stack reports firstInstall through
 *    the proxy, and asserts the bootstrap-token banner is readable from
 *    `docker compose logs` — the only place a Compose operator can read it.
 *
 * This gate pins those steps in ci.yml so they cannot be quietly removed, and
 * pins the two contracts they rely on: the journey still accepts a server-log
 * path and still reads the token with the regex the banner is printed for,
 * and the banner is printed with console.warn (production's log level drops
 * log.warn, which would leave `docker compose logs` without it).
 *
 * Run: npx tsx tests/first-run-proven-through-proxy.test.ts
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const ci: any = loadYaml(readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8"));
const stepsOf = (job: string): any[] => ci.jobs?.[job]?.steps ?? [];
const runOf = (s: any) => String(s?.run ?? "");

console.log("\n=== http-integration: the browser journey runs through deploy/nginx.conf ===");
{
  const steps = stepsOf("http-integration");
  const direct = steps.find((s) => /first-run-journey\.mjs http:\/\/127\.0\.0\.1:5210 firstrun-server\.log/.test(runOf(s)));
  ok(!!direct, "the direct journey (against Node) is still there");
  // `docker run … \` continues onto the line that names the image.
  const proxied = steps.find((s) => /docker run [\s\S]*?nginx:alpine/.test(runOf(s)) && /first-run-journey\.mjs/.test(runOf(s)));
  ok(!!proxied, "a step runs the journey with an nginx:alpine container in the path");
  const run = runOf(proxied);
  ok(/deploy\/nginx\.conf/.test(run), "…fronted by the shipped deploy/nginx.conf");
  ok(/sed 's\/server exsiem:5000;\/server exsiem:\d+;\/' deploy\/nginx\.conf/.test(run), "…with only the upstream port rewritten (the one thing that legitimately differs from Compose)");
  ok(/--add-host exsiem:host-gateway/.test(run), "…reaching the host's server through host-gateway");
  ok(/CREATE DATABASE exsiem_it_firstrun_proxy/.test(run), "…against its own virgin database (the first-run path only exists once per database)");
  ok(/first-run-journey\.mjs http:\/\/127\.0\.0\.1:\d+ firstrun-proxy-server\.log/.test(run), "…reading the bootstrap token from that server's log");
  ok(/curl -sf -o \/dev\/null http:\/\/127\.0\.0\.1:\d+\/health/.test(run) && /never answered \/health/.test(run), "…and fails loudly if nginx never answers /health (the pre-fix config's exact failure)");
  ok(steps.indexOf(proxied) > steps.indexOf(direct), "the proxied journey runs after the direct one");
}

console.log("\n=== container-install-smoke: the compose nginx comes up and first-run is probed through it ===");
{
  const run = stepsOf("container-install-smoke").map(runOf).join("\n");
  ok(/docker compose up -d nginx/.test(run), "the compose `nginx` service is started");
  ok(/curl -fsS http:\/\/127\.0\.0\.1\/health/.test(run) && /never answered \/health/.test(run), "/health is polled through the proxy and a timeout fails the job");
  ok(/curl -fsS http:\/\/127\.0\.0\.1\/api\/auth\/setup-status/.test(run) && /"firstInstall":true/.test(run), "setup-status through the proxy must report a virgin install");
  ok(/docker compose logs --no-log-prefix exsiem \| grep -q "FIRST-ADMIN BOOTSTRAP TOKEN"/.test(run),
    "the bootstrap-token banner must be readable from `docker compose logs` (--no-log-prefix, so the token line is not prefixed with the service name)");
  const i = run.indexOf("setup-status"), j = run.indexOf("FIRST-ADMIN BOOTSTRAP TOKEN");
  ok(i !== -1 && j !== -1 && i < j, "…and the probe precedes the grep: the token is generated on that first GET");
  // 2026-10-06: the banner is written by console.warn while the GET is being
  // answered and lands in the json-file log a moment after the response; a
  // single grep raced it and went red with the banner printed in the very
  // next step. The read must retry, bounded, like the health probes above.
  ok(/for i in \$\(seq 1 \d+\); do\s*\n\s*docker compose logs --no-log-prefix exsiem \| grep -q "FIRST-ADMIN BOOTSTRAP TOKEN" && break/.test(run),
    "…and the grep is retried in a bounded loop (the log driver delivers the banner after the GET returns; one immediate grep raced it)");
  ok(/nginx -t/.test(run) && /nginx:alpine/.test(run), "deploy/nginx.conf is also parsed with the shipped image before the stack starts");
}

console.log("\n=== the contracts those steps rely on ===");
{
  const journey = readFileSync(join(ROOT, "tests/first-run-journey.mjs"), "utf8");
  ok(/SERVER_LOG = process\.argv\[3\]/.test(journey), "the journey takes the server-log path as its 3rd argument");
  ok(/FIRST-ADMIN BOOTSTRAP TOKEN\[\^\\n\]\*\\n\+\\s\*\(\\S\+\)/.test(journey), "…and reads the token with the regex the banner is printed for");
  const auth = readFileSync(join(ROOT, "server/localAuth.ts"), "utf8");
  ok(/console\.warn\([^;]*FIRST-ADMIN BOOTSTRAP TOKEN/.test(auth), "the banner is printed with console.warn (log.warn is dropped by production's console transport)");
  ok(!/prod-startup-smoke.*supplies both/.test(journey), "the journey's header no longer credits a job that does not run it");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("✅ first-run is proven through the bundled proxy in both CI jobs, and the contracts they rely on hold.");
