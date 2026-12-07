/** ExSIEM — release regression test. */
/**
 * System → Certificates manages three certificates with fixed lifetimes — the
 * HTTPS certificate, the internal CA and the code-signing certificate — and
 * nothing renews any of them on its own. The maintenance monitor must say so
 * before they lapse:
 *
 *   - the TLS probe reads the certificate nginx actually serves. install.sh
 *     never sets SSL_CERT_PATH, and the probe read only that variable, so on a
 *     default install it reported "disabled" for a certificate that existed —
 *     the one this screen writes — right up to the day it expired;
 *   - a new probe judges the internal CA (warns 90 days out: replacing it means
 *     redeploying trust) and the code-signing certificate (30 days out), the
 *     worse of the two deciding the status;
 *   - a row it cannot read is "unknown", never "no certificate".
 *
 * Needs openssl. Standalone: npx tsx tests/certificates-warn-before-they-expire.test.ts
 */
import { execFileSync } from "child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

process.env.DATABASE_URL ??= "postgresql://placeholder:placeholder@127.0.0.1:1/placeholder";
process.env.SESSION_SECRET ??= "test-session-secret-not-used-for-anything-0123456789";
process.env.FIELD_ENCRYPTION_KEY ??= "test-field-key-for-the-certificate-expiry-gate-0123";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}

const work = mkdtempSync(join(tmpdir(), "exsiem-cert-expiry-"));
const sh = (args: string[]) => execFileSync("openssl", args, { cwd: work, stdio: ["ignore", "pipe", "pipe"] }).toString();

/** openssl's YYMMDDHHMMSSZ, `days` from now (negative: in the past). */
const stamp = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z";

/**
 * A self-signed certificate valid from `fromDays` to `toDays` (relative to
 * now). `openssl req -x509` on OpenSSL 3.0 cannot back-date, so `openssl ca
 * -selfsign` with explicit dates it is.
 */
let serial = 1;
function cert(name: string, fromDays: number, toDays: number, ext: string): string {
  const dir = join(work, name);
  mkdirSync(dir);
  writeFileSync(join(dir, "index.txt"), "");
  writeFileSync(join(dir, "serial"), String(serial++).padStart(2, "0") + "\n");
  writeFileSync(join(dir, "ext.cnf"), `[ext]\n${ext}\n`);
  writeFileSync(join(dir, "ca.cnf"), [
    "[ca]", "default_ca = d", "[d]", `dir = ${dir}`, "database = $dir/index.txt", "serial = $dir/serial",
    "new_certs_dir = $dir", "default_md = sha256", "policy = p", "copy_extensions = none", "[p]", "commonName = supplied",
  ].join("\n") + "\n");
  sh(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "k.pem"), "-out", join(dir, "r.csr"), "-subj", `/CN=${name}`]);
  sh(["ca", "-batch", "-config", join(dir, "ca.cnf"), "-selfsign", "-keyfile", join(dir, "k.pem"), "-in", join(dir, "r.csr"),
      "-startdate", stamp(fromDays), "-enddate", stamp(toDays), "-extfile", join(dir, "ext.cnf"), "-extensions", "ext",
      "-out", join(dir, "c.pem"), "-notext"]);
  return readFileSync(join(dir, "c.pem"), "utf8");
}
const CA_EXT = "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign";
const CS_EXT = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning";

const C = await import("../server/certificates");
const { encryptField } = await import("../server/security");
const mon = await import("../server/maintenanceMonitor");
const probe = (key: string) => (mon.MAINTENANCE_PROBES as any[]).find((p) => p.key === key);

C._useMemoryStoreForTest(true);
const store = C._memoryStoreForTest()!;
const put = (key: string, value: unknown) =>
  store.set(key, encryptField(JSON.stringify(value), `system_settings:${key}`));
const putCa = (pem: string) => put(C.CERT_SETTING_KEYS.ca, { certPem: pem, keyPem: "unused", createdAt: new Date().toISOString() });
const putSigning = (pem: string) => put(C.CERT_SETTING_KEYS.signing, {
  source: "uploaded", pfxB64: "", password: "", certPem: pem, chainPem: pem, createdAt: new Date().toISOString(),
});

try {
  console.log("\n── The internal CA and code-signing probe ──");
  const p = probe("signing_certificates");
  ok(p && mon.MAINTENANCE_CHECKS.some((c: any) => c.key === "signing_certificates"), "the probe is registered, so it runs and can be switched off like the others");

  let r = await p.run();
  ok(r.status === "disabled", `nothing configured → "disabled", not a green tile  [${r.status}]`);

  putCa(cert("ca-healthy", -1, 2000, CA_EXT));
  r = await p.run();
  ok(r.status === "ok" && /internal CA is valid/.test(r.message), `a CA with years left → ok  [${r.status}: ${r.message}]`);

  store.clear(); putCa(cert("ca-60", -1, 60, CA_EXT));
  r = await p.run();
  ok(r.status === "warning" && /internal CA expires in (59|60) day/.test(r.message) && /System → Certificates/.test(r.message),
    `a CA 60 days from expiry warns (90-day window: replacing it means redeploying trust), and says where to renew  [${r.status}: ${r.message}]`);

  store.clear(); putCa(cert("ca-dead", -400, -2, CA_EXT));
  r = await p.run();
  ok(r.status === "critical" && /internal CA expired/.test(r.message), `an expired CA is critical  [${r.status}: ${r.message}]`);

  store.clear(); putSigning(cert("cs-60", -1, 60, CS_EXT));
  r = await p.run();
  ok(r.status === "ok", `a code-signing certificate 60 days out is still ok (30-day window)  [${r.status}: ${r.message}]`);

  store.clear(); putSigning(cert("cs-20", -1, 20, CS_EXT));
  r = await p.run();
  ok(r.status === "warning" && /code-signing certificate expires in (19|20) day/.test(r.message),
    `a code-signing certificate 20 days out warns  [${r.status}: ${r.message}]`);

  store.clear(); putSigning(cert("cs-dead", -400, -1, CS_EXT));
  r = await p.run();
  ok(r.status === "critical" && /Windows rejects installers/.test(r.message), `an expired code-signing certificate is critical, and says what that breaks  [${r.status}: ${r.message}]`);

  store.clear(); putCa(cert("ca-both", -1, 2000, CA_EXT)); putSigning(cert("cs-both", -1, 10, CS_EXT));
  r = await p.run();
  ok(r.status === "warning" && /internal CA is valid/.test(r.message) && /code-signing certificate expires/.test(r.message),
    `with both, the worse decides the status and both are named  [${r.status}: ${r.message}]`);

  store.clear(); store.set(C.CERT_SETTING_KEYS.signing, "not-a-ciphertext");
  r = await p.run();
  ok(r.status === "unknown", `a row that cannot be read is "unknown" — not "no certificate"  [${r.status}]`);
  store.clear();

  console.log("\n── The TLS probe reads what nginx serves ──");
  const monitorSrc = readFileSync(join(ROOT, "server/maintenanceMonitor.ts"), "utf8");
  const tlsProbe = monitorSrc.slice(monitorSrc.indexOf('key: "certificate"'), monitorSrc.indexOf('key: "signing_certificates"'));
  ok(/process\.env\.SSL_CERT_PATH \|\| \(existsSync\(defaultPath\) \? defaultPath : undefined\)/.test(tlsProbe) && /resolveCertPaths\(\)\.certPath/.test(tlsProbe),
    "with SSL_CERT_PATH unset it falls back to the default path System → Certificates writes (tlsCert.resolveCertPaths)");
  const installSh = readFileSync(join(ROOT, "install.sh"), "utf8");
  ok(!/SSL_CERT_PATH=/.test(installSh), "…which matters because install.sh does not set SSL_CERT_PATH (if it starts to, this fallback is belt and braces)");

  const tls = probe("certificate");
  const saved = process.env.SSL_CERT_PATH;
  try {
    process.env.SSL_CERT_PATH = join(work, "near.pem");
    writeFileSync(process.env.SSL_CERT_PATH, cert("tls-10", -1, 10, "basicConstraints=CA:FALSE"));
    r = await tls.run();
    ok(r.status === "warning", `an HTTPS certificate 10 days out warns  [${r.status}: ${r.message}]`);

    delete process.env.SSL_CERT_PATH;
    const { resolveCertPaths } = await import("../server/tlsCert");
    const def = resolveCertPaths().certPath;
    if (existsSync(def)) {
      r = await tls.run();
      ok(r.status !== "disabled" && r.details?.path === def, `the certificate at ${def} is checked with SSL_CERT_PATH unset  [${r.status}: ${r.message}]`);
    } else {
      let wrote = false;
      try { mkdirSync(dirname(def), { recursive: true }); writeFileSync(def, cert("tls-default", -1, 10, "basicConstraints=CA:FALSE")); wrote = true; } catch { /* not root */ }
      if (wrote) {
        try {
          r = await tls.run();
          ok(r.status === "warning" && r.details?.path === def, `the certificate at ${def} is checked with SSL_CERT_PATH unset  [${r.status}: ${r.message}]`);
        } finally { rmSync(def, { force: true }); }
      } else {
        console.log(`  ·  not exercised: cannot write ${def} as this user — the source check above holds the fallback`);
      }
      r = await tls.run();
      ok(r.status === "disabled" && /no certificate at/.test(r.message), `nothing there and SSL_CERT_PATH unset → still "disabled"  [${r.status}]`);
    }
  } finally {
    if (saved === undefined) delete process.env.SSL_CERT_PATH; else process.env.SSL_CERT_PATH = saved;
  }
} finally {
  C._useMemoryStoreForTest(false);
  rmSync(work, { recursive: true, force: true });
}

console.log(`\n  Certificate expiry gate: ${passed} passed, ${failed} failed`);
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
process.exit(0);
