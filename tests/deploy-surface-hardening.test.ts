/**
 * Deployment-surface invariants that an external audit found broken at once:
 *
 *  - release.yml could be driven by a fork PR: `workflow_run` + `branches:
 *    [main]` filters on the triggering run's HEAD branch, so a fork branch
 *    named `main` matched, and the job checked out the fork commit and
 *    published a release targeting it with contents:write.
 *  - The root Dockerfile (README quick start) ran as `node` but owned nothing:
 *    /var/log/exsiem and /app/logs were unwritable (the logger's fallback
 *    error is swallowed) and the durable ingest spool could not be written, so
 *    acked events were lost on SIGTERM.
 *  - deploy/docker-compose.yml lists the app environment explicitly and never
 *    passed FIELD_ENCRYPTION_KEY, so the server fell back to SESSION_SECRET —
 *    the cookie-signing key became the at-rest master key.
 *  - docker-compose.art-test.yml healthchecked with curl, which the image
 *    does not contain, so art-runner (service_healthy) never started.
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");

console.log("\n── release.yml only releases a push to this repository's main ──");
const rel = read(".github/workflows/release.yml");
const job = rel.slice(rel.indexOf("jobs:"));
const cond = job.slice(job.indexOf("if:"), job.indexOf("runs-on:"));
ok(/workflow_run\.event == 'push'/.test(cond), "job `if` requires workflow_run.event == 'push'");
ok(/workflow_run\.head_branch == 'main'/.test(cond), "…and head_branch == 'main'");
ok(/workflow_run\.head_repository\.full_name == github\.repository/.test(cond), "…and head_repository == this repository (no fork)");

console.log("\n── root Dockerfile: runtime directories exist and belong to the runtime user ──");
const df = read("Dockerfile");
const userAt = df.indexOf("USER node");
const chownAt = df.indexOf("chown -R node:node /app /var/log/exsiem");
ok(chownAt > 0 && chownAt < userAt, "chown -R node:node /app /var/log/exsiem runs before USER node");
for (const d of ["/var/log/exsiem", "/app/logs", "/app/.ingest-spool"]) {
  ok(new RegExp(`mkdir -p[^\\n]*${d.replace(/[.\\/]/g, "\\$&")}`).test(df), `mkdir -p ${d}`);
}

console.log("\n── deploy compose passes the at-rest master key ──");
const dc = read("deploy/docker-compose.yml");
ok(/- FIELD_ENCRYPTION_KEY=\$\{FIELD_ENCRYPTION_KEY:\?/.test(dc), "FIELD_ENCRYPTION_KEY is required and passed to the app service");

console.log("\n── ART test topology can reach its runner ──");
const art = read("docker-compose.art-test.yml");
ok(!/"curl"/.test(art), "no curl healthcheck (the image has no curl)");
ok(/"wget", "--spider"/.test(art), "wget --spider healthcheck, like the root compose");

console.log(`\n  Deploy surface hardening: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
