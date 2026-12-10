/** ExSIEM — release regression test. */
/**
 * Traffic recorded today can be decrypted once a large quantum computer exists
 * ("harvest now, decrypt later"). TLS answers that with a hybrid key exchange,
 * X25519MLKEM768: ML-KEM-768 (FIPS 203) combined with X25519, so a session is
 * safe unless BOTH break.
 *
 * ExSIEM sets no group list anywhere, so it gets the hybrid wherever the TLS
 * library offers it by default: OpenSSL 3.5+ (Node 22.20+, nginx on a 3.5
 * system), Go 1.24+ (go-processor, add-ons), Caddy. Nothing pinned that, and
 * package.json allowed Node 22.9, whose OpenSSL 3.0 cannot offer it. This
 * gate holds what can be held from the tree:
 *
 *   1. engines.node is at least the first Node 22 on OpenSSL 3.5 (22.20.0),
 *      and the installer's fallback build meets it;
 *   2. the Node running this test negotiates the hybrid with default options,
 *      both as a client and as a server — real handshakes, not a version check;
 *   3. no TLS configuration in the tree pins a group list without the hybrid
 *      (that would silently switch it off);
 *   4. the server says at boot which it got, and install.sh reports nginx's;
 *   5. docs/CRYPTOGRAPHY.md records all this, and README points at it.
 *
 * Run: npx tsx tests/post-quantum-key-exchange.test.ts
 */
import tls from "node:tls";
import { execFileSync } from "node:child_process";
import { readFileSync, existsSync, mkdtempSync, rmSync, writeFileSync, mkdirSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PQ_HYBRID_GROUP, postQuantumKeyExchangeAvailable, describeKeyExchange } from "../server/lib/postQuantumTls";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

// The first Node 22 release built on OpenSSL 3.5 (nodejs.org/dist/index.json:
// v22.19.0 ships 3.0.17, v22.20.0 ships 3.5.2).
const FIRST_NODE22_ON_OPENSSL_35 = [22, 20, 0];
const parse = (v: string) => v.replace(/^[^\d]*/, "").split(".").map((n) => parseInt(n, 10) || 0);
const atLeast = (v: number[], min: number[]) => { for (let i = 0; i < 3; i++) { if ((v[i] ?? 0) !== min[i]) return (v[i] ?? 0) > min[i]; } return true; };

console.log("\n1. the version floor");
const pkg = JSON.parse(read("package.json"));
const floor = String(pkg.engines?.node ?? "");
ok(/^>=\s*\d+\.\d+\.\d+$/.test(floor) && atLeast(parse(floor), FIRST_NODE22_ON_OPENSSL_35),
  `package.json engines.node (${floor}) is at least 22.20.0, the first Node 22 on OpenSSL 3.5`);
const lock = JSON.parse(read("package-lock.json"));
ok(lock.packages?.[""]?.engines?.node === pkg.engines?.node, `package-lock.json's root engines.node agrees (${lock.packages?.[""]?.engines?.node})`);
const install = read("install.sh");
const tarball = install.match(/nodejs\.org\/dist\/(v\d+\.\d+\.\d+)\/node-\1-linux-x64\.tar\.xz/);
ok(!!tarball && atLeast(parse(tarball[1]), FIRST_NODE22_ON_OPENSSL_35),
  `install.sh's checksummed nodejs.org fallback (${tarball?.[1] ?? "not found"}) meets the floor`);
ok(!!tarball && install.includes(`mv /opt/node-${tarball[1]}-linux-x64 /opt/node22`), "…and unpacks the directory that version's tarball contains");
ok(/_node_at_least_22_20\(\)/.test(install) && /if ! _node_at_least_22_20; then[\s\S]{0,400}nodejs\.org build instead/.test(install),
  "a distribution Node older than 22.20 (RHEL's AppStream) is replaced by the nodejs.org build, as one older than 22 already was");

console.log("\n2. this Node negotiates the hybrid with default options");
console.log(`   node ${process.version}, OpenSSL ${process.versions.openssl}`);
const { cert, key } = (() => {
  // A throwaway P-256 certificate; the key exchange is independent of it.
  const dir = mkdtempSync(join(tmpdir(), "exsiem-pq-"));
  try {
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
      "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"), "-days", "1", "-subj", "/CN=localhost"], { stdio: "ignore" });
    return { key: readFileSync(join(dir, "k.pem"), "utf8"), cert: readFileSync(join(dir, "c.pem"), "utf8") };
  } finally { rmSync(dir, { recursive: true, force: true }); }
})();
function handshake(server: tls.TlsOptions, client: tls.ConnectionOptions): Promise<string> {
  return new Promise((resolve) => {
    let srv: tls.Server;
    try { srv = tls.createServer({ cert, key, ...server }, (s) => s.end()); }
    catch (e: any) { resolve(`server refused the options: ${e.code ?? e.message}`); return; }
    srv.on("tlsClientError", () => {});
    srv.listen(0, "127.0.0.1", () => {
      const port = (srv.address() as any).port;
      let c: tls.TLSSocket;
      try { c = tls.connect({ host: "127.0.0.1", port, rejectUnauthorized: false, ...client }); }
      catch (e: any) { srv.close(); resolve(`client refused the options: ${e.code ?? e.message}`); return; }
      c.on("secureConnect", () => { const p = c.getProtocol(); c.end(); srv.close(); resolve(`ok ${p}`); });
      c.on("error", (e: any) => { srv.close(); resolve(`failed: ${e.code ?? e.message}`); });
    });
  });
}
// A server offering ONLY the hybrid completes a handshake with a default client
// only if the default client offers it; and the reverse.
const asClient = await handshake({ ecdhCurve: PQ_HYBRID_GROUP }, {});
ok(asClient === "ok TLSv1.3", `as a client, with no ecdhCurve set, Node offers ${PQ_HYBRID_GROUP} — outbound feeds, AI providers, webhooks  [${asClient}]`);
const asServer = await handshake({}, { ecdhCurve: PQ_HYBRID_GROUP });
ok(asServer === "ok TLSv1.3", `as a server, with no ecdhCurve set, Node accepts ${PQ_HYBRID_GROUP} — the Beats receiver, a server run without a proxy  [${asServer}]`);
ok(postQuantumKeyExchangeAvailable() && describeKeyExchange().startsWith("hybrid post-quantum"),
  `server/lib/postQuantumTls.ts agrees: "${describeKeyExchange()}"`);

console.log("\n3. nothing in the tree pins a group list without the hybrid");
const files = execFileSync("git", ["ls-files", "-z", "--", "server", "shared", "agent", "go-processor", "agent-addons", "deploy", "install.sh", "uninstall.sh", "helm"],
  { cwd: ROOT, encoding: "utf8" }).split("\0").filter((f) => f && existsSync(join(ROOT, f)) && /\.(ts|js|mjs|cjs|go|sh|conf|ya?ml)$|Caddyfile|install\.sh$/.test(f));
const pins: string[] = [];
const PATTERNS: Array<[RegExp, (m: string) => boolean]> = [
  [/ecdhCurve\s*:\s*([^,}\n]+)/g, (v) => /X25519MLKEM768|PQ_HYBRID_GROUP/.test(v) || /^\s*["']auto["']/.test(v)],
  [/\bssl_ecdh_curve\s+([^;\n]+)/g, (v) => /X25519MLKEM768/i.test(v) || /^\s*auto\b/.test(v)],
  [/\bCurvePreferences\s*:\s*([^\n]+)/g, (v) => /X25519MLKEM768/.test(v)],
  [/^\s*curves\s+([^\n]+)/gm, (v) => /x25519mlkem768/i.test(v)],
  [/--tls-groups[= ]([^\s]+)/g, (v) => /X25519MLKEM768/i.test(v)],
];
for (const f of files) {
  if (f === "server/lib/postQuantumTls.ts") continue;
  const text = read(f);
  for (const [re, fine] of PATTERNS) {
    for (const m of text.matchAll(re)) {
      const line = text.slice(0, m.index).split("\n").length;
      const before = text.slice(text.lastIndexOf("\n", m.index) + 1, m.index);
      if (/^\s*(#|\/\/|\*)/.test(before)) continue; // a comment, not configuration
      if (!fine(m[1])) pins.push(`${f}:${line} ${m[0].trim().slice(0, 100)}`);
    }
  }
}
ok(pins.length === 0, `no ecdhCurve / ssl_ecdh_curve / CurvePreferences / Caddy curves without ${PQ_HYBRID_GROUP} (${files.length} files)${pins.length ? ` — ${pins.join("; ")}` : ""}`);

console.log("\n4. what a running install says");
const index = read("server/index.ts");
ok(/import \{ describeKeyExchange \} from "\.\/lib\/postQuantumTls"/.test(index) && /log\(`TLS key exchange: \$\{describeKeyExchange\(\)\}`\)/.test(index),
  "the server logs at boot whether its own TLS is post-quantum");
const reportFn = install.match(/_report_pq_key_exchange\(\) \{[\s\S]*?\n\}/)?.[0] ?? "";
ok(/openssl s_client -connect "\$\{_host\}:\$\{_port\}" -groups X25519MLKEM768/.test(reportFn),
  "install.sh probes nginx's HTTPS with the hybrid group only, using the system OpenSSL nginx is linked against");
ok(/print_success "Nginx HTTPS verified[^\n]*\n\s*_report_pq_key_exchange 127\.0\.0\.1 443/.test(install),
  "…once port 443 is verified, so the install summary says which key exchange browsers get");
ok(/sort -V[\s\S]{0,400}supports X25519MLKEM768, but this host's configuration does not offer it/.test(reportFn),
  "…and a classical result on OpenSSL 3.5+ (Rocky/AlmaLinux 9, measured) is put down to the host's configuration, not to the library");

console.log("\n5. the documents");
ok(existsSync(join(ROOT, "docs/CRYPTOGRAPHY.md")), "docs/CRYPTOGRAPHY.md exists");
const doc = existsSync(join(ROOT, "docs/CRYPTOGRAPHY.md")) ? read("docs/CRYPTOGRAPHY.md") : "";
for (const term of ["X25519MLKEM768", "FIPS 203", "ML-DSA", "FN-DSA", "22.20", "Ed25519"]) {
  ok(doc.includes(term), `docs/CRYPTOGRAPHY.md covers ${term}`);
}
const readme = read("README.md");
ok(/\]\(docs\/CRYPTOGRAPHY\.md\)/.test(readme), "README links docs/CRYPTOGRAPHY.md");
// The front door states, per supported system, what browsers get — the measured
// result docs/CRYPTOGRAPHY.md records, not a promise.
const pqRow = readme.match(/^\| \*\*Post-quantum HTTPS\*\*[^\n]*$/m)?.[0] ?? "";
ok(/\*\*26\.04: yes\.\*\* 22\.04 and 24\.04: no/.test(pqRow) && /\*\*10: yes\.\*\* 9: no/.test(pqRow),
  "README's supported-installations table says which systems give browsers post-quantum HTTPS (26.04, RHEL-family 10) and which do not (22.04, 24.04, RHEL-family 9)");
ok(/\| Ubuntu 26\.04 LTS \| 3\.5\.5 \| \*\*hybrid\*\*/.test(doc) && /\| Rocky Linux 9, AlmaLinux 9 \| 3\.5\.9 \| classical/.test(doc),
  "…matching the measured table in docs/CRYPTOGRAPHY.md");
ok(/Node\.js 22\.20\+/.test(read("GETTING_STARTED.md")), "GETTING_STARTED.md's prerequisite says Node.js 22.20+");

// RHEL 9: the installer names the one command that turns the hybrid on, and
// never runs it. Measured on Rocky/AlmaLinux 9.9 (installer-rhel.yml, the
// subpolicy measurement): DEFAULT is classical, DEFAULT:PQ is hybrid.
{
  const work = mkdtempSync(join(tmpdir(), "exsiem-pq-hint-"));
  try {
    const bin = join(work, "bin"); mkdirSync(bin);
    const stub = (name: string, body: string) => { writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`); chmodSync(join(bin, name), 0o755); };
    const setLog = join(work, "set.log");
    // OpenSSL 3.5.9 whose handshake with the hybrid fails: the RHEL 9 case.
    stub("openssl", 'case "$1" in version) echo "OpenSSL 3.5.9 29 Sep 2026";; s_client) exit 1;; esac');
    stub("update-crypto-policies", `case "$1" in --show) cat "${join(work, "policy")}";; --set) echo "$2" >> "${setLog}";; esac`);
    const mods = join(work, "modules");
    const run = (policy: string, withModule: boolean) => {
      writeFileSync(join(work, "policy"), policy + "\n");
      rmSync(mods, { recursive: true, force: true }); mkdirSync(mods);
      if (withModule) writeFileSync(join(mods, "PQ.pmod"), "# stub\n");
      return execFileSync("bash", ["-c", `source "${join(ROOT, "install.sh")}" >/dev/null 2>&1; set +e; _report_pq_key_exchange 127.0.0.1 1`], {
        env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, EXSIEM_CRYPTO_POLICY_MODULES: mods }, encoding: "utf8",
      }).replace(/\x1b\[[0-9;]*m/g, "");
    };
    const a = run("DEFAULT", true);
    ok(/sudo update-crypto-policies --set DEFAULT:PQ && sudo systemctl restart nginx/.test(a) && /whole host, SSH included/.test(a),
      "RHEL 9 with the PQ subpolicy shipped: the installer prints the exact command and says it changes the whole host");
    ok(/--set FIPS:OSPP:PQ/.test(run("FIPS:OSPP", true)), "…keeping the administrator's current policy and subpolicies");
    ok(!/update-crypto-policies --set/.test(run("DEFAULT:PQ", true)), "…and says nothing when PQ is already applied");
    ok(!/update-crypto-policies --set/.test(run("DEFAULT", false)), "…or when the host ships no PQ subpolicy");
    ok(!existsSync(setLog), "the installer never changes the crypto policy itself");
  } finally { rmSync(work, { recursive: true, force: true }); }
}

console.log(`\n  Post-quantum key exchange: ${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
