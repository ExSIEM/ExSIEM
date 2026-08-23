/**
 * The documented production deployment must terminate TLS exactly once.
 *
 * Following the Ubuntu guide literally produced a broken or plaintext install.
 * Step 4 started deploy/docker-compose.yml, whose bundled nginx published host
 * ports 80 and 443 — with its TLS listener commented out and its HTTP→HTTPS
 * redirect commented out, so it served logins, session cookies and every API
 * call over plaintext HTTP. Step 5 then told the operator to `apt install nginx`
 * and copy the same file to /etc/nginx/nginx.conf, which cannot work twice over:
 * the host nginx competes with the container for port 80, and the copied config
 * proxies to `exsiem` and `ai-service` — names that resolve only inside the
 * Compose network. The "Using Docker Compose (Recommended)" section then
 * repeated the base command with no TLS overlay at all.
 *
 * A correct Caddy overlay already existed and was well built; it was simply not
 * what the guide told anyone to run.
 *
 * Two things changed, and this gate pins both: the guide's production commands
 * always include the TLS overlay, and the base stack's HTTP-only proxy binds to
 * LOOPBACK by default — so base-alone is a lab topology that is reachable from
 * the host and nowhere else, rather than a plaintext listener on whatever
 * network the host sits on. Prose can be re-edited; the bind cannot be
 * misunderstood.
 *
 * Usage: npx tsx tests/deployment-tls-topology.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
/** Drop comment LINES so an assertion cannot be satisfied by the prose
 *  describing the defect it replaced. */
const code = (p: string) => read(p).split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const base = code("deploy/docker-compose.yml");
const tls = code("deploy/docker-compose.tls.yml");
const guide = read("docs/UBUNTU_DEPLOYMENT.md");

console.log("\n1. The base stack cannot publish plaintext HTTP to a network by accident");
{
  const nginxSvc = base.slice(base.indexOf("\n  nginx:"), base.indexOf("\n  ai-service:"));
  ok(nginxSvc.length > 100, "located the bundled nginx service");
  const published = [...nginxSvc.matchAll(/-\s*"([^"]+)"/g)].map((m) => m[1]).filter((p) => /:\d+:\d+$|^\d+:\d+$/.test(p));
  ok(published.length >= 2, `it publishes ports (${published.join(", ")})`);
  for (const p of published) {
    ok(/^\$\{EXSIEM_HTTP_BIND:-127\.0\.0\.1\}:/.test(p),
      `${p} binds to loopback unless EXSIEM_HTTP_BIND is set deliberately`);
  }
  // The reason it must: this proxy has no TLS.
  const conf = code("deploy/nginx.conf");
  ok(!/listen\s+443\s+ssl/.test(conf), "…because this proxy has no active TLS listener (its 443 block is commented out)");
}

console.log("\n2. Exactly one process terminates TLS and owns 80/443");
{
  ok(/ports:\s*!reset\s*\[\]/.test(tls),
    "the TLS overlay RESETS the base proxy's ports (a plain `ports: []` merges, leaving 80/443 published and colliding with Caddy)");
  const caddy = tls.slice(tls.indexOf("caddy:"));
  ok(/-\s*"80:80"/.test(caddy) && /-\s*"443:443"/.test(caddy), "…and Caddy publishes 80/443 itself");
  ok(/reverse_proxy exsiem:5000/.test(read("deploy/Caddyfile")),
    "…proxying straight to the app, so it does not depend on the nginx it replaced");
}

console.log("\n3. The guide's production commands include the overlay");
{
  // Every `docker compose ... up` in the guide that is presented as production
  // must name both files. A base-only `up` is the defect.
  const ups = [...guide.matchAll(/^.*docker compose .*\bup\b.*$/gm)].map((m) => m[0].trim());
  ok(ups.length > 0, `found ${ups.length} compose up command(s) in the guide`);
  const baseOnly = ups.filter((c) => !c.includes("docker-compose.tls.yml"));
  ok(baseOnly.length === 0,
    `no production command starts the base stack without TLS${baseOnly.length ? ` — ${baseOnly.join(" | ")}` : ""}`);
}

console.log("\n4. The guide no longer tells the operator to run a second nginx");
{
  ok(!/sudo cp deploy\/nginx\.conf \/etc\/nginx\/nginx\.conf/.test(guide),
    "it does not copy the Docker-network nginx.conf onto a host nginx (it references `exsiem`/`ai-service`, unresolvable from the host)");
  // `apt install nginx` may still appear inside the documented host-proxy
  // alternative, but only where the container proxy is stopped first.
  const aptNginx = [...guide.matchAll(/apt install[^\n]*\bnginx\b/g)];
  for (const m of aptNginx) {
    const context = guide.slice(Math.max(0, m.index! - 1200), m.index! + 400);
    // The caveat may be worded either as the warning ("Do not also install…")
    // or as the scoped alternative ("only if you chose the host-proxy
    // alternative" / "not part of the documented deployment"). What must never
    // happen is a host-nginx command with no caveat near it at all.
    const CAVEAT = /Do not also install|stop nginx|host-proxy alternative|not part of the documented\s+deployment|Choose ONE reverse proxy/i;
    ok(CAVEAT.test(context),
      `the host-nginx instruction at offset ${m.index} sits inside the documented single-terminator alternative`);
  }
  ok(/one\s+process terminates TLS/i.test(guide) || /exactly one TLS terminator/i.test(guide) || /Choose ONE reverse proxy/i.test(guide),
    "the single-terminator invariant is stated, not implied");
}

console.log(`\n${failed === 0 ? "PASS" : "FAIL"}: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
process.exit(0);
