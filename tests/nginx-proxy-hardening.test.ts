/**
 * The reverse proxy only upgrades genuine WebSocket handshakes and forwards a
 * canonical Host when one is configured (EX-NET-007).
 *
 * Both nginx configurations ExSIEM ships — the two templates install.sh writes
 * (plain and TLS) and deploy/nginx.conf for the Compose stack — forwarded the
 * client's Upgrade header verbatim (`proxy_set_header Upgrade $http_upgrade`)
 * and, in the Compose file, hardcoded `Connection 'upgrade'` on every request.
 * That is the precondition for h2c smuggling: whatever Upgrade value a client
 * sends reaches the backend. Nothing exploitable was demonstrated against the
 * current Node stack; this is defence in depth for a security appliance, and
 * cheap: a map that admits only "websocket".
 *
 * install.sh also now forwards the configured TLS_SERVER_NAME as Host instead of
 * whatever the client sent, when one is configured.
 *
 * Checks the templates at the source, then — when an nginx binary is on PATH —
 * renders the installer's templates exactly as install.sh does and runs
 * `nginx -t` on them, so a typo in the map regex cannot ship.
 *
 * Run: npx tsx tests/nginx-proxy-hardening.test.ts
 */
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const install = readFileSync(join(ROOT, "install.sh"), "utf8");
const compose = readFileSync(join(ROOT, "deploy/nginx.conf"), "utf8");

// The two heredocs install.sh writes to $NGINX_AVAILABLE/exsiem.
const templates = [...install.matchAll(/cat > "\$NGINX_AVAILABLE\/exsiem" <<NGINX\n([\s\S]*?)\nNGINX\n/g)].map(m => m[1]);

console.log("\n=== install.sh templates ===");
ok(templates.length === 2, `install.sh writes two nginx templates (TLS and plain) [found ${templates.length}]`);
for (const [i, t] of templates.entries()) {
  const label = i === 0 ? "TLS template" : "plain template";
  ok(/map \\\$http_upgrade \\\$upstream_upgrade \{\s*default\s+'';\s*"~\*\^websocket\\\$"\s+\\\$http_upgrade;\s*\}/.test(t),
    `${label}: Upgrade is filtered through a map that admits only "websocket"`);
  ok(/map \\\$http_upgrade \\\$connection_upgrade \{\s*default\s+'';\s*"~\*\^websocket\\\$"\s+upgrade;\s*\}/.test(t),
    `${label}: Connection is "upgrade" only for a WebSocket handshake, empty otherwise (keepalive stays usable)`);
  ok(/proxy_set_header\s+Upgrade\s+\\\$upstream_upgrade;/.test(t) && !/proxy_set_header\s+Upgrade\s+\\\$http_upgrade;/.test(t),
    `${label}: the backend receives the filtered value, never the raw client header`);
  ok(/proxy_set_header\s+Host\s+\$\{_proxy_host\};/.test(t), `${label}: Host is the installer-chosen \${_proxy_host}`);
  ok(!/default upgrade;/.test(t), `${label}: no map defaults to "upgrade"`);
}
ok(/local _proxy_host='\$host'\n\s*\[\[ "\$_server_name" != "_" \]\] && _proxy_host="\$_server_name"/.test(install),
  "install.sh forwards the configured TLS_SERVER_NAME as Host, and the client's only when no name is configured");

console.log("\n=== deploy/nginx.conf (Compose stack) ===");
ok(/map \$http_upgrade \$upstream_upgrade \{\s*default\s+'';\s*"~\*\^websocket\$"\s+\$http_upgrade;\s*\}/.test(compose), "Upgrade map admits only \"websocket\"");
ok(/map \$http_upgrade \$connection_upgrade \{\s*default\s+'';\s*"~\*\^websocket\$"\s+upgrade;\s*\}/.test(compose), "Connection map: upgrade only for WebSocket");
ok(/proxy_set_header Upgrade \$upstream_upgrade;/.test(compose) && !/proxy_set_header Upgrade \$http_upgrade;/.test(compose), "the app location forwards the filtered Upgrade");
ok(!/proxy_set_header Connection 'upgrade';/.test(compose), "the hardcoded Connection 'upgrade' on every request is gone");

console.log("\n=== the rendered installer templates parse (nginx -t) ===");
const nginxBin = spawnSync("sh", ["-c", "command -v nginx"], { encoding: "utf8" }).stdout.trim();
if (!nginxBin) {
  console.log("  ⏭  nginx not on PATH — syntax check skipped here (CI installs nginx for this step)");
} else {
  const dir = mkdtempSync(join(tmpdir(), "exsiem-nginx-"));
  try {
    // Render both heredocs the way install.sh does: bash expands ${APP_PORT},
    // ${_server_name}, ${_proxy_host}; nginx's own $vars are backslash-escaped.
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "server.key"),
      "-out", join(dir, "server.crt"), "-days", "1", "-subj", "/CN=exsiem.test"], { stdio: "ignore" });
    const cases = [
      { name: "tls-named", idx: 0, server: "siem.example.com", host: "siem.example.com" },
      { name: "plain-default", idx: 1, server: "_", host: "$host" },
    ];
    for (const c of cases) {
      const t = templates[c.idx].replace(/\/etc\/exsiem\/tls\/server\.(crt|key)/g, join(dir, "server.$1"));
      const render = `APP_PORT=5000; _server_name='${c.server}'; _proxy_host='${c.host}'; cat <<NGINX\n${t}\nNGINX\n`;
      // install.sh writes these through an UNQUOTED heredoc, deliberately, so
      // that ${APP_PORT} and ${_proxy_host} expand. That also makes bash run any
      // backtick or $() in the text — as root, on the installing host. It did:
      // a comment reading "`add_header` appends" executed `add_header`, printing
      // "add_header: command not found" during every install.sh run and writing
      // the comment with the word DELETED. Harmless in a comment and a live
      // command-substitution hazard in a template, and nothing saw it because
      // the render's stderr went to the terminal and the config still parsed.
      const r0 = spawnSync("bash", ["-c", render], { encoding: "utf8" });
      ok(r0.status === 0 && (r0.stderr ?? "").trim() === "",
        `${c.name}: rendering the template executes NOTHING and writes no stderr${(r0.stderr ?? "").trim() ? " — got: " + (r0.stderr ?? "").trim().split("\n")[0] : ""}`);
      const rendered = r0.stdout;
      ok(/`add_header` appends/.test(rendered),
        `${c.name}: the backticked text survives rendering — an executed backtick silently deletes the word it wraps`);
      const site = join(dir, `${c.name}.conf`);
      // `nginx -t` OPENS the listen sockets, so a config with `listen 80` fails
      // with EACCES for any non-root user — which is every CI runner:
      // "bind() to 0.0.0.0:80 failed (13: Permission denied)". The ports are not
      // what this checks; the Upgrade/Connection maps and proxy_set_header lines
      // are, and they are untouched. Without this the step could only ever fail
      // in CI, which it did on every run for weeks.
      // Likewise `nginx -t` OPENS every access_log file to prove it can write
      // it. The templates log to /var/log/nginx/exsiem.access.log (the path-only
      // format that keeps a ?token= out of the log), which a non-root runner
      // cannot create: "open() failed (13: Permission denied)". The path is not
      // what this checks either; the log FORMAT and its use are pinned by
      // tests/credential-in-query-string-never-logged on the template text.
      writeFileSync(site, rendered
        .replace(/^(\s*listen\s+)80(\s*;)/gm, "$18080$2")
        .replace(/^(\s*listen\s+)443(\s|;)/gm, "$18443$2")
        .replace(/\/var\/log\/nginx\//g, `${dir}/`));
      const wrapper = join(dir, `${c.name}-main.conf`);
      writeFileSync(wrapper, `pid ${dir}/${c.name}.pid;\nerror_log ${dir}/${c.name}.err;\nevents {}\nhttp {\n  access_log off;\n  include ${site};\n}\n`);
      const r = spawnSync(nginxBin, ["-t", "-c", wrapper, "-p", dir], { encoding: "utf8" });
      ok(r.status === 0, `${c.name}: rendered template passes nginx -t${r.status === 0 ? "" : " — " + (r.stderr || r.stdout).trim().split("\n").slice(-2).join(" | ")}`);
      ok(/proxy_set_header\s+Host\s+(siem\.example\.com|\$host);/.test(rendered), `${c.name}: Host renders as ${c.host}`);
      const dump = spawnSync(nginxBin, ["-T", "-c", wrapper, "-p", dir], { encoding: "utf8" }).stdout;
      ok(/"~\*\^websocket\$"\s+\$http_upgrade;/.test(dump), `${c.name}: nginx's own dump shows the websocket-only Upgrade map`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("✅ the reverse proxy upgrades only WebSocket handshakes and forwards a canonical Host when configured.");
