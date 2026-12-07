/** ExSIEM — release regression test. */
/**
 * System → Certificates → Let's Encrypt: a publicly trusted HTTPS certificate,
 * issued over ACME (server/acme.ts) and renewed by the server
 * (server/certificates.ts, server/routes/certificates.ts).
 *
 * The first half needs nothing. The second runs real orders against Pebble —
 * Let's Encrypt's own test CA — which validates every HTTP-01 challenge by
 * fetching it from this process, answered by acmeKeyAuthorization (what
 * GET /.well-known/acme-challenge/:token serves). Pebble also rejects a share
 * of nonces on purpose (PEBBLE_WFE_NONCEREJECT), so the retry path runs too.
 *
 * Holds:
 *   - the protocol: RFC 7638 thumbprints, an order for several names, a chain
 *     whose key is the one generated here, the account key reused;
 *   - what may be ordered: DNS names only (no IPs, no wildcards), https://
 *     directories, the CA's terms agreed, never while EXSIEM_OFFLINE;
 *   - the challenge route is the file's one unauthenticated route, answers
 *     only published tokens, and no honeypot can take its path;
 *   - a change away from a private root is confirmed BEFORE anything is ordered;
 *   - renewal: only the certificate it issued, while it is the one served, a
 *     third of its life before expiry; never ordered when it could not be
 *     installed; after a failure, 1, 2, then 4 days apart;
 *   - a name that fails validation is refused by name, and nothing is left
 *     published.
 *
 * Pebble: PEBBLE_BIN names a directory holding pebble and pebble-challtestsrv
 * (CI: go install github.com/letsencrypt/pebble/v2/cmd/...@v2.8.0). With
 * EXSIEM_REQUIRE_PEBBLE=1 (CI) their absence fails the gate instead of
 * skipping the second half.
 *
 * Standalone: npx tsx tests/certificates-lets-encrypt.test.ts
 */
import { execFileSync, spawn, spawnSync, type ChildProcess } from "child_process";
import { X509Certificate, createPrivateKey } from "crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { createServer, type Server } from "http";
import { createServer as createNetServer } from "net";
import { homedir, tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

process.env.DATABASE_URL ??= "postgresql://placeholder:placeholder@127.0.0.1:1/placeholder";
process.env.SESSION_SECRET ??= "test-session-secret-not-used-for-anything-0123456789";
process.env.FIELD_ENCRYPTION_KEY ??= "test-field-key-for-the-lets-encrypt-gate-0123456789";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SELF = fileURLToPath(import.meta.url);

// ── Find Pebble; Node reads NODE_EXTRA_CA_CERTS only at start, so re-run
//    this file with Pebble's test root trusted if it is not yet. ──────────────
function pebbleDir(): string | null {
  const candidates = [process.env.PEBBLE_BIN, join(homedir(), "go", "bin")];
  try { candidates.push(join(execFileSync("go", ["env", "GOPATH"], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim(), "bin")); } catch { /* no go */ }
  for (const d of candidates) if (d && existsSync(join(d, "pebble")) && existsSync(join(d, "pebble-challtestsrv"))) return d;
  return null;
}
function pebbleModuleDir(): string | null {
  try {
    const cache = execFileSync("go", ["env", "GOMODCACHE"], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    const d = join(cache, "github.com", "letsencrypt", "pebble", "v2@v2.8.0");
    return existsSync(join(d, "test", "certs", "pebble.minica.pem")) ? d : null;
  } catch { return null; }
}
const PEBBLE = pebbleDir();
const PEBBLE_MOD = PEBBLE ? pebbleModuleDir() : null;
const MINICA = PEBBLE_MOD ? join(PEBBLE_MOD, "test", "certs", "pebble.minica.pem") : null;
if (MINICA && process.env.NODE_EXTRA_CA_CERTS !== MINICA) {
  const r = spawnSync(process.execPath, [...process.execArgv, SELF, ...process.argv.slice(2)], {
    stdio: "inherit", env: { ...process.env, NODE_EXTRA_CA_CERTS: MINICA },
  });
  process.exit(r.status ?? 1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
async function rejects(p: Promise<unknown>, re: RegExp, msg: string): Promise<any> {
  try { await p; ok(false, `${msg} (did not throw)`); return null; }
  catch (e: any) { ok(re.test(String(e?.message)), `${msg}${re.test(String(e?.message)) ? "" : ` (got: ${e?.message})`}`); return e; }
}
function throwsSync(fn: () => unknown, re: RegExp, msg: string) {
  try { fn(); ok(false, `${msg} (did not throw)`); }
  catch (e: any) { ok(re.test(String(e?.message)), `${msg}${re.test(String(e?.message)) ? "" : ` (got: ${e?.message})`}`); }
}

const A = await import("../server/acme");
const C = await import("../server/certificates");
const { decryptField } = await import("../server/security");
const { validateCertKey } = await import("../server/tlsCert");
C._useMemoryStoreForTest(true);
const store = C._memoryStoreForTest()!;
const stored = (key: string): any => {
  const v = store.get(key);
  return v ? JSON.parse(decryptField(v, `system_settings:${key}`)) : null;
};
const work = mkdtempSync(join(tmpdir(), "exsiem-acme-test-"));
const children: ChildProcess[] = [];
let challengeServer: Server | null = null;

try {
  console.log("\n── The protocol pieces ──");
  // RFC 7638 §3.1's example key and thumbprint.
  ok(A.jwkThumbprint({
    kty: "RSA", e: "AQAB",
    n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
  }) === "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", "the JWK thumbprint matches RFC 7638's worked example");
  const k = createPrivateKey(A.newAccountKeyPem());
  const jwk = A.publicJwk(k);
  ok(jwk.kty === "EC" && jwk.crv === "P-256" && !("d" in jwk), "account keys are P-256, and the JWK sent carries no private member");

  console.log("\n── What may be ordered ──");
  throwsSync(() => C.normaliseAcmeNames(["siem.example.com", "10.0.0.5"]), /IP address/, "an IP address is refused, by name");
  throwsSync(() => C.normaliseAcmeNames(["*.example.com"]), /wildcard/, "a wildcard is refused (HTTP-01 cannot validate one)");
  ok(C.normaliseAcmeNames(["SIEM.example.com ", "siem.example.com", "www.example.com"]).join() === "siem.example.com,www.example.com", "names are lower-cased and de-duplicated");
  ok(C.acmeDirectoryUrl("letsencrypt") === A.LETS_ENCRYPT_DIRECTORY && C.acmeDirectoryUrl(undefined) === A.LETS_ENCRYPT_DIRECTORY, "Let's Encrypt is the default");
  ok(C.acmeDirectoryUrl("letsencrypt-staging") === A.LETS_ENCRYPT_STAGING_DIRECTORY, "staging is a preset");
  throwsSync(() => C.acmeDirectoryUrl("custom", "http://ca.example.com/dir"), /https:\/\//, "a custom directory must be https://");
  throwsSync(() => C.acmeDirectoryUrl("nope"), /Unknown/, "an unknown preset is refused");
  await rejects(C.issueHttpsFromAcme({ hostnames: ["siem.example.com"] }), /terms of service/, "nothing is ordered until the CA's terms are agreed");
  await rejects(C.issueHttpsFromAcme({ hostnames: ["siem.example.com"], agreeTos: true, email: "not-an-email" }), /not an email/, "a malformed email is refused");
  process.env.EXSIEM_OFFLINE = "true";
  const off = await rejects(C.issueHttpsFromAcme({ hostnames: ["siem.example.com"], agreeTos: true }), /offline/, "an offline server does not try (EXSIEM_OFFLINE=true)");
  ok(off?.status === 409, `…answered 409  [${off?.status}]`);
  delete process.env.EXSIEM_OFFLINE;
  store.clear();

  console.log("\n── The challenge route ──");
  const routes = readFileSync(join(ROOT, "server/routes/certificates.ts"), "utf8");
  const decls = [...routes.matchAll(/app\.(get|post|put|patch|delete)\("([^"]+)"([^\n]*)/g)];
  const open = decls.filter((d) => !/isAuthenticated/.test(d[3]));
  ok(open.length === 1 && open[0][2] === "/.well-known/acme-challenge/:token" && open[0][1] === "get",
    `the challenge GET is the file's one unauthenticated route  [${open.map((d) => d[2]).join(", ")}]`);
  ok(/acmeKeyAuthorization\(String\(req\.params\.token/.test(routes) && /status\(404\)/.test(routes), "…it answers from acmeKeyAuthorization, 404 otherwise");
  const acmeRoute = decls.find((d) => d[2] === "/api/certificates/https/acme" && d[1] === "post");
  ok(acmeRoute && /requireSuperAdmin/.test(acmeRoute[3]), "ordering is superadmin-only");
  const { isReservedHoneypotPath } = await import("../server/deceptionEngine");
  ok(isReservedHoneypotPath("/.well-known/acme-challenge/abc"), "no honeypot can be placed on the challenge path");
  ok(await C.acmeKeyAuthorization("../../etc/passwd") === null && await C.acmeKeyAuthorization("short") === null, "a malformed token answers nothing");
  const tok = "AbCdEfGhIjKlMnOpQrStUvWxYz012345";
  ok(await C.acmeKeyAuthorization(tok) === null, "an unpublished token answers nothing");
  // Published by ANOTHER node: only in the shared row, not this process.
  store.set(C.CERT_SETTING_KEYS.acmeChallenges, (await import("../server/security")).encryptField(JSON.stringify({ [tok]: `${tok}.thumb` }), `system_settings:${C.CERT_SETTING_KEYS.acmeChallenges}`));
  ok(await C.acmeKeyAuthorization(tok) === `${tok}.thumb`, "a token another node published is answered here (the shared row)");
  store.clear();

  console.log("\n── A private root is confirmed before anything is ordered ──");
  const selfSigned = (() => {
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(work, "ss.key"), "-out", join(work, "ss.crt"), "-days", "30", "-subj", "/CN=old"], { stdio: "ignore" });
    return readFileSync(join(work, "ss.crt"), "utf8");
  })();
  ok(/trust its root/.test(C.rootChangeWarningForPublic(selfSigned) ?? ""), "a self-signed certificate being served → the warning, before the order");
  ok(C.rootChangeWarningForPublic(null) === null, "nothing served → no warning");
  const ri = routes.indexOf('"/api/certificates/https/acme"');
  const body = routes.slice(ri, routes.indexOf("}));", ri));
  ok(body.indexOf("rootChangeWarningForPublic") > 0 && body.indexOf("rootChangeWarningForPublic") < body.indexOf("issueHttpsFromAcme"), "the route asks before it calls the CA");

  console.log("\n── Renewal timing ──");
  const day = 86_400_000;
  const at = (fromDays: number, toDays: number) => C.acmeRenewAt({ validFrom: new Date(fromDays * day).toISOString(), validTo: new Date(toDays * day).toISOString() });
  ok(at(0, 90).getTime() === 60 * day, "a 90-day certificate renews with 30 days left");
  ok(at(0, 45).getTime() === 30 * day, "a 45-day certificate renews with 15 days left");
  ok(at(0, 2).getTime() === 1 * day, "never later than a day before expiry");
  ok([1, 2, 3, 4, 9].map((n) => C.acmeBackoffMs(n) / day).join() === "1,2,4,4,4", "after failures: 1, 2, then 4 days apart");
  ok(/sudo bash install\.sh --enable-cert-ui|--enable-cert-ui/.test(C.ACME_CANNOT_INSTALL), "a renewal that cannot install says what fixes it");

  // ── Against Pebble ───────────────────────────────────────────────────────
  if (!PEBBLE || !MINICA) {
    if (process.env.EXSIEM_REQUIRE_PEBBLE === "1") ok(false, "Pebble is required here (EXSIEM_REQUIRE_PEBBLE=1) but pebble/pebble-challtestsrv were not found");
    else console.log("\n  ·  not exercised: Pebble not found (set PEBBLE_BIN, or go install github.com/letsencrypt/pebble/v2/cmd/...@v2.8.0)");
  } else {
    console.log("\n── Real orders, against Pebble ──");
    const freePort = () => new Promise<number>((res) => { const s = createNetServer().listen(0, "127.0.0.1", () => { const p = (s.address() as any).port; s.close(() => res(p)); }); });
    const [acmePort, mgmtPort, httpPort, dnsPort, ctsMgmt] = [await freePort(), await freePort(), await freePort(), await freePort(), await freePort()];
    const refuse = new Set<string>();
    challengeServer = createServer((req, res) => {
      const host = String(req.headers.host ?? "").replace(/:\d+$/, "");
      const m = /^\/\.well-known\/acme-challenge\/([^/?]+)$/.exec(req.url ?? "");
      void (m && !refuse.has(host) ? C.acmeKeyAuthorization(m[1]) : Promise.resolve(null)).then((answer) => {
        if (answer) { res.writeHead(200, { "content-type": "text/plain" }); res.end(answer); }
        else { res.writeHead(404); res.end("not found"); }
      });
    }).listen(httpPort, "127.0.0.1");
    writeFileSync(join(work, "pebble.json"), JSON.stringify({ pebble: {
      listenAddress: `127.0.0.1:${acmePort}`, managementListenAddress: `127.0.0.1:${mgmtPort}`,
      certificate: join(PEBBLE_MOD!, "test/certs/localhost/cert.pem"), privateKey: join(PEBBLE_MOD!, "test/certs/localhost/key.pem"),
      httpPort, tlsPort: await freePort(), externalAccountBindingRequired: false, retryAfter: { authz: 1, order: 1 },
    } }));
    const logOf: Record<string, string[]> = { cts: [], pebble: [] };
    const run = (name: string, bin: string, args: string[], env: Record<string, string> = {}) => {
      const c = spawn(join(PEBBLE, bin), args, { cwd: work, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
      c.stdout?.on("data", (b) => logOf[name].push(String(b)));
      c.stderr?.on("data", (b) => logOf[name].push(String(b)));
      children.push(c);
    };
    run("cts", "pebble-challtestsrv", ["-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-dns01", `127.0.0.1:${dnsPort}`,
      "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "", "-management", `127.0.0.1:${ctsMgmt}`]);
    run("pebble", "pebble", ["-config", join(work, "pebble.json"), "-dnsserver", `127.0.0.1:${dnsPort}`],
      { PEBBLE_VA_NOSLEEP: "1", PEBBLE_WFE_NONCEREJECT: "15" });
    const directoryUrl = `https://127.0.0.1:${acmePort}/dir`;
    let up = false;
    for (let i = 0; i < 60 && !up; i++) { try { up = (await fetch(directoryUrl)).ok; } catch { await new Promise((r) => setTimeout(r, 250)); } }
    ok(up, `Pebble is serving its directory  [${up ? directoryUrl : logOf.pebble.join("").slice(-300)}]`);

    const names = ["exsiem.test", "www.exsiem.test"];
    const first = await C.issueHttpsFromAcme({ hostnames: names, email: "ops@example.test", directory: "custom", directoryUrl, agreeTos: true });
    const chain = C.splitPem(first.certPem);
    const leaf = new X509Certificate(chain[0]);
    ok(chain.length >= 2 && /Pebble Intermediate/.test(leaf.issuer), `a chain came back, leaf first  [${chain.length} certificates; ${leaf.issuer.replace(/\n/g, ", ")}]`);
    ok(names.every((n) => leaf.subjectAltName?.includes(`DNS:${n}`)), `for every name ordered  [${leaf.subjectAltName}]`);
    ok(validateCertKey(first.certPem, first.keyPem).keyMatches, "its key is the one generated on this server (the install path's own check passes)");
    ok(!store.has(C.CERT_SETTING_KEYS.acmeChallenges) && await C.acmeKeyAuthorization("x".repeat(43)) === null, "nothing is left published after the order");
    const cfg1 = stored(C.CERT_SETTING_KEYS.acme);
    ok(cfg1 && /BEGIN PRIVATE KEY/.test(cfg1.accountKeyPem) && cfg1.accountUrl && !String(store.get(C.CERT_SETTING_KEYS.acme)).includes("PRIVATE KEY"),
      "the account (and its key) is kept — encrypted at rest");

    console.log("\n── Renewal ──");
    await C.recordAcmeInstalled(first.certPem);
    const s1 = await C.acmeStatus(first.certPem, false);
    ok(s1.configured && s1.renewing && s1.renewsAt === C.acmeRenewAt(leaf).toISOString() && s1.installsAutomatically === false,
      `served and issued here → renewing, from ${s1.configured ? s1.renewsAt : "?"}`);
    ok((await C.renewAcmeIfDue(first.certPem, { canInstall: async () => true, install: async () => ({ written: true }) })) === "not-due", "not due yet → nothing ordered");
    const due = new Date(C.acmeRenewAt(leaf).getTime() + 60_000);

    let installs = 0;
    const noInstall = { canInstall: async () => false, install: async () => { installs++; return { written: true }; } };
    ok((await C.renewAcmeIfDue(first.certPem, noInstall, due)) === "failed" && installs === 0, "due, but it could not be installed → failed, nothing ordered");
    const cfg2 = stored(C.CERT_SETTING_KEYS.acme);
    ok(cfg2.lastError === C.ACME_CANNOT_INSTALL && cfg2.failures === 1, "…and the reason is kept for the screen");
    ok((await C.renewAcmeIfDue(first.certPem, noInstall, new Date(due.getTime() + 3_600_000))) === "not-due", "an hour later it waits (backing off a day)");

    let installed: { certPem: string; keyPem: string } | null = null;
    const later = new Date(due.getTime() + C.acmeBackoffMs(1) + 60_000);
    const renewed = await C.renewAcmeIfDue(first.certPem, {
      canInstall: async () => true,
      install: async (certPem, keyPem) => { installed = { certPem, keyPem }; return { written: true }; },
    }, later);
    ok(renewed === "renewed" && installed !== null, `after the back-off, with installing possible → renewed  [${renewed}]`);
    const got = installed as { certPem: string; keyPem: string } | null;
    const leaf2 = got ? new X509Certificate(C.splitPem(got.certPem)[0]) : null;
    ok(leaf2 && leaf2.fingerprint256 !== leaf.fingerprint256 && validateCertKey(got!.certPem, got!.keyPem).keyMatches, "…a new certificate and its own key were handed to the installer");
    const cfg3 = stored(C.CERT_SETTING_KEYS.acme);
    ok(cfg3.accountUrl === cfg1.accountUrl && !cfg3.lastError && !cfg3.failures, "the same account was reused; the failure is cleared");
    ok((await C.renewAcmeIfDue(first.certPem, { canInstall: async () => true, install: async () => ({ written: true }) }, later)) === "not-served",
      "the old certificate is no longer what renewal manages");
    ok((await C.renewAcmeIfDue(selfSigned, { canInstall: async () => true, install: async () => ({ written: true }) }, later)) === "not-served",
      "a certificate installed some other way is never renewed over");

    console.log("\n── A name that cannot be validated ──");
    refuse.add("broken.exsiem.test");
    const e = await rejects(C.issueHttpsFromAcme({ hostnames: ["broken.exsiem.test"], directory: "custom", directoryUrl, agreeTos: true }),
      /broken\.exsiem\.test/, "refused, naming the name that failed");
    ok(e?.status === 502, `…as 502 (the CA said no; nothing here broke)  [${e?.status}]`);
    ok(/broken\.exsiem\.test/.test(stored(C.CERT_SETTING_KEYS.acme)?.lastError ?? ""), "the reason is kept for the screen");
    ok(!store.has(C.CERT_SETTING_KEYS.acmeChallenges), "nothing is left published after a failed order");
  }
} catch (e: any) {
  // A protocol failure mid-run (e.g. a nonce rejection with no retry) is a
  // failed check with its message, not a crash with a stack.
  ok(false, `unexpected error: ${e?.message ?? String(e)}`);
} finally {
  challengeServer?.close();
  for (const c of children) { try { c.kill("SIGKILL"); } catch { /* gone */ } }
  C._useMemoryStoreForTest(false);
  rmSync(work, { recursive: true, force: true });
}

console.log(`\n  Let's Encrypt gate: ${passed} passed, ${failed} failed`);
if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
process.exit(0);
