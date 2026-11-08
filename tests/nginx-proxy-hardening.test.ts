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

console.log("\n=== the templates stay inside the nginx the OLDEST supported release ships ===");
{
  // `nginx -t` below runs against whatever nginx this machine has — 1.24 on a
  // 24.04 runner — which accepts everything an older nginx does and more. So it
  // cannot catch a directive that is only valid on a NEWER nginx than the
  // oldest release install.sh accepts. Ubuntu 22.04 ships nginx 1.18, where
  // `http2 on;` is not a directive at all and the whole config is refused; the
  // installer uses the `listen … ssl http2` form, which parses everywhere.
  const supportedBlock = /local -a supported=\(([^)]*)\)/.exec(install)?.[1] ?? "";
  const supported = [...supportedBlock.matchAll(/"(\d+\.\d+)"/g)].map((m) => m[1]);
  ok(supported.length > 0, `install.sh's supported-release list is readable (${supported.join(", ") || "none"})`);

  // The nginx each supported release ships. An unlisted release fails here, so
  // widening check_ubuntu cannot silently skip this check.
  const NGINX_BY_RELEASE: Record<string, string> = { "22.04": "1.18.0", "24.04": "1.24.0", "26.04": "1.28.0" };
  const unmapped = supported.filter((r) => !(r in NGINX_BY_RELEASE));
  ok(unmapped.length === 0, `every supported release has a known nginx (${unmapped.join(", ") || "all mapped"})`);
  const cmp = (a: string, b: string) =>
    a.split(".").map(Number).reduce((acc, n, i) => acc || n - Number(b.split(".")[i] ?? 0), 0);
  const oldest = supported.filter((r) => r in NGINX_BY_RELEASE)
    .sort((a, b) => cmp(NGINX_BY_RELEASE[a], NGINX_BY_RELEASE[b]))[0];
  const floor = NGINX_BY_RELEASE[oldest] ?? "1.18.0";
  ok(floor !== "", `oldest supported release is Ubuntu ${oldest}, nginx ${floor}`);

  // Directives nginx gained after 1.18, each with the version that introduced
  // it. A template may use one only once the floor has moved past it.
  const SINCE: Array<[string, RegExp, string]> = [
    ["http2 on", /^\s*http2\s+(on|off)\s*;/m, "1.25.1"],
    ["http3", /^\s*http3\s+(on|off)\s*;/m, "1.25.0"],
    ["listen … quic", /^\s*listen\s[^;]*\bquic\b/m, "1.25.0"],
    ["ssl_reject_handshake", /^\s*ssl_reject_handshake\s/m, "1.19.4"],
    ["ssl_conf_command", /^\s*ssl_conf_command\s/m, "1.19.4"],
    ["proxy_ssl_conf_command", /^\s*proxy_ssl_conf_command\s/m, "1.19.4"],
    ["proxy_cookie_flags", /^\s*proxy_cookie_flags\s/m, "1.19.3"],
    ["keepalive_time", /^\s*keepalive_time\s/m, "1.19.10"],
    ["mp4_start_key_frame", /^\s*mp4_start_key_frame\s/m, "1.21.4"],
  ];
  for (const [i, t] of templates.entries()) {
    const label = i === 0 ? "TLS template" : "plain template";
    const tooNew = SINCE.filter(([, re, since]) => re.test(t) && cmp(since, floor) > 0);
    ok(tooNew.length === 0,
      `${label}: no directive newer than nginx ${floor}${tooNew.length ? " — " + tooNew.map(([n, , v]) => `${n} (${v}+)`).join(", ") : ""}`);
  }
  // …and the form that IS used must still be there, or the check above passes
  // because the TLS listener stopped speaking HTTP/2 altogether.
  ok(/listen\s+443\s+ssl\s+http2\s*;/.test(templates[0] ?? ""),
    `the TLS template keeps the \`listen 443 ssl http2\` form, which parses on nginx ${floor} and newer`);
}

console.log("\n=== every shell variable a template expands is one this render sets ===");
// install.sh writes the templates through an UNQUOTED heredoc, so every
// ${VAR} in them is a shell expansion. One the render below does not set
// expands to NOTHING — and the failure then surfaces far from its cause: when
// b2113cb7 made the backend protocol-aware (${_backend_scheme}, ${_proxy_tls}),
// this render still set only three variables, rendered "proxy_pass
// ://exsiem_backend", and nginx -t failed with "invalid URL prefix" on every
// CI run. Name the variable instead.
// The proxy-TLS block install.sh assigns when the app serves HTTPS, read from
// install.sh itself so a change there is what this test renders.
const proxyTlsBlock = /_proxy_tls="(\n[\s\S]*?)"\n/.exec(install)?.[1] ?? "";
ok(proxyTlsBlock.includes("proxy_ssl_trusted_certificate"), "install.sh's proxy-TLS block is found (what the https-backend render uses)");
const RENDER_SETS = new Set(["APP_PORT", "_server_name", "_proxy_host", "_backend_scheme", "_proxy_tls"]);
for (const [i, t] of templates.entries()) {
  const used = [...new Set([...t.matchAll(/(?<!\\)\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/g)].map((m) => m[1]))]
    .filter((v) => /^[A-Z_][A-Z0-9_]*$/.test(v) || v.startsWith("_"));
  const unset = used.filter((v) => !RENDER_SETS.has(v));
  ok(unset.length === 0, `template ${i}: every shell variable it expands is set by the render${unset.length ? ` — not set: ${unset.join(", ")}` : ""}`);
}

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
      { name: "tls-named", idx: 0, server: "siem.example.com", host: "siem.example.com", scheme: "http" },
      { name: "plain-default", idx: 1, server: "_", host: "$host", scheme: "http" },
      // With cluster TLS the app's own port is HTTPS and nginx proxies over TLS,
      // verifying the app's certificate against the cluster CA (INS-03).
      { name: "tls-named-https-backend", idx: 0, server: "siem.example.com", host: "siem.example.com", scheme: "https" },
      { name: "plain-default-https-backend", idx: 1, server: "_", host: "$host", scheme: "https" },
    ];
    for (const c of cases) {
      const t = templates[c.idx].replace(/\/etc\/exsiem\/tls\/server\.(crt|key)/g, join(dir, "server.$1"));
      // The variables install.sh sets before it writes the heredoc — all of them
      // (see the check above); the https backend gets install.sh's own TLS block
      // with the cluster CA pointed at a certificate that exists here.
      const proxyTls = c.scheme === "https" ? proxyTlsBlock.replace(/\/etc\/exsiem\/tls\/cluster-ca\.crt/g, join(dir, "server.crt")) : "";
      const render = `APP_PORT=5000; _server_name='${c.server}'; _proxy_host='${c.host}'; _backend_scheme='${c.scheme}'; _proxy_tls='${proxyTls}'; cat <<NGINX\n${t}\nNGINX\n`;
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
      const passes = [...rendered.matchAll(/proxy_pass\s+(\S+?);/g)].map((m) => m[1]);
      ok(passes.length > 0 && passes.every((u) => u === `${c.scheme}://exsiem_backend`),
        `${c.name}: every proxy_pass is ${c.scheme}://exsiem_backend [${[...new Set(passes)].join(", ")}]`);
      if (c.scheme === "https") ok(/proxy_ssl_verify\s+on;/.test(rendered), `${c.name}: the https backend is verified (proxy_ssl_verify on)`);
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
