/**
 * Certificate-pinned auth — agent-side tests (agent/exsiem-mtls.js).
 *
 * Exercises the client-cert handler with injected fs / crypto / openssl:
 *   - fingerprint computation from a fixture cert (via crypto.X509Certificate
 *     AND via the openssl fallback path),
 *   - load-from-disk vs generate-on-first-use,
 *   - graceful degradation when cert files are absent AND openssl is absent,
 *   - TLS-options vs header selection by URL scheme,
 *   - fingerprint normalization.
 * No real host, no real cert, no real openssl required.
 */

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

import { createRequire } from "module";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "fs";
import { spawnSync } from "child_process";
import { tmpdir } from "os";
import { join } from "path";
const requireCjs = createRequire(import.meta.url);

const FIXTURE_PEM = `-----BEGIN CERTIFICATE-----
MIIDDTCCAfWgAwIBAgIUUf+2FS74sUJxPq7IB4eShXLyfUIwDQYJKoZIhvcNAQEL
BQAwFjEUMBIGA1UEAwwLZXhzaWVtLXRlc3QwHhcNMjYwNzAzMDQ1NjUzWhcNMzYw
NjMwMDQ1NjUzWjAWMRQwEgYDVQQDDAtleHNpZW0tdGVzdDCCASIwDQYJKoZIhvcN
AQEBBQADggEPADCCAQoCggEBANhjNGih2ad4Jx2rTbjzo9xbu9FgtCeBBEmY1Itj
SKEq66GPdtBnzMnPkKHfQNXnIdyq1q/mb4XpwFyJUjPOxcKCnBehApVltnKQSObI
PclDLEI5ig1uIkBXvVkdAqiu/58TnOpTxcXm9F59ARmpcqZK8zzEHuronkpCspQl
Y3u8C7xBEMwHYr+NnylQ+ti06Fi3Uw4XS1jKiH4cS0RlXcf8wlwuwC3zLBG3hcOm
r6X/AEMGp9qohhFgwxUXwiSPJ/HeZ64cs+bAsH8xSYpX2QZmoZGut+/XIdMR+bld
ADRyoGkc88Rfy41Ktnn2eK/dbf6fFjNLTb8uIBD+BF0Iu48CAwEAAaNTMFEwHQYD
VR0OBBYEFPVyL2rxJUbpHQ5qPG2AODFTGGkHMB8GA1UdIwQYMBaAFPVyL2rxJUbp
HQ5qPG2AODFTGGkHMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEB
AFQAnUMjzxlc69AHO+MHHzcFBx7TLqUS9uOClWemr5p1S9D2eHIZcvEETDG8ecXl
m8DOIHuKFASmFE3DwHii65YTCBKapK8LCes22N3XE8MpGx1ghls+UvvgwPqRX9fF
t46P7S+CGr40kvtB3u4pKX0BB09tWeyk9WMJU9ICzE1MA7bezjAdA4W0dlUf4Nhs
vkyPEhkkNgCisfoLfI5ip+1RRl41Ps27KWLEKAESZBzPAvzIEIKKhu/5Cb+v+Mkh
U4Dbx8v6I4b2i4d6I9wQK6u8MnMt/Ea4zQ2JbsX5MmIbRAM6tCCvZWdTcy4uwO2c
ov5AnbTYPru2Bh8Cmi0FjKk=
-----END CERTIFICATE-----`;
const FIXTURE_FP_COLON = "DA:B2:44:B7:DC:19:A1:E9:C6:AE:FF:A9:BC:D3:5F:BA:79:89:66:18:C4:11:08:F6:7D:01:56:E5:6B:12:D8:24";
const FIXTURE_FP = "DAB244B7DC19A1E9C6AEFFA9BCD35FBA79896618C41108F67D0156E56B12D824";
const DUMMY_KEY = "-----BEGIN PRIVATE KEY-----\nMIIdummy\n-----END PRIVATE KEY-----";

// An in-memory fs mock backing the cert/key paths.
function makeFs(seed: Record<string, string> = {}) {
  const store: Record<string, string> = { ...seed };
  return {
    _store: store,
    existsSync: (p: string) => Object.prototype.hasOwnProperty.call(store, p),
    readFileSync: (p: string) => {
      if (!(p in store)) { const e: any = new Error("ENOENT"); e.code = "ENOENT"; throw e; }
      return Buffer.from(store[p]);
    },
    writeFileSync: (p: string, data: any) => { store[p] = String(data); },
    chmodSync: (_p: string, _m: number) => {},
  };
}

const CERT = "/tmp/agent-client-cert.pem";
const KEY = "/tmp/agent-client-key.pem";

async function main() {
  const { createMtls, normalizeFingerprint, isValidFingerprint } = requireCjs("../agent/exsiem-mtls.js");

  // ── normalizeFingerprint / isValidFingerprint ──────────────────────────────
  section("normalizeFingerprint / isValidFingerprint");
  assert(normalizeFingerprint(FIXTURE_FP_COLON) === FIXTURE_FP, "colon form → canonical uppercase");
  assert(isValidFingerprint(FIXTURE_FP_COLON) === true && isValidFingerprint("abc") === false, "64-hex validity");

  // ── computeFingerprint via crypto.X509Certificate ──────────────────────────
  section("computeFingerprint (crypto.X509Certificate path)");
  {
    const m = createMtls({ fs: makeFs(), certPath: CERT, keyPath: KEY });
    assert(m.computeFingerprint(FIXTURE_PEM) === FIXTURE_FP, "computes the fixture cert fingerprint via crypto");
    assert(m.computeFingerprint("garbage") === null, "garbage cert → null");
  }

  // ── computeFingerprint via openssl fallback ────────────────────────────────
  section("computeFingerprint (openssl fallback when crypto throws)");
  {
    // Force the crypto path to throw so the openssl fallback is exercised.
    const throwingCrypto: any = { X509Certificate: function () { throw new Error("no x509"); } };
    let opensslArgs: string[] | null = null;
    const execFileSync = (bin: string, args: string[], _opts: any) => {
      opensslArgs = args;
      if (args[0] === "x509") return Buffer.from(`SHA256 Fingerprint=${FIXTURE_FP_COLON}\n`);
      return Buffer.from("");
    };
    const m = createMtls({ fs: makeFs(), crypto: throwingCrypto, execFileSync, certPath: CERT, keyPath: KEY });
    assert(m.computeFingerprint(FIXTURE_PEM) === FIXTURE_FP, "openssl fallback parses -fingerprint -sha256 output");
    assert(!!opensslArgs && (opensslArgs as any)[0] === "x509", "invoked `openssl x509` for the fallback");
  }

  // ── loadFromDisk (cert already present) ────────────────────────────────────
  section("ensureCert — load existing cert from disk");
  {
    const fs = makeFs({ [CERT]: FIXTURE_PEM, [KEY]: DUMMY_KEY });
    const m = createMtls({ fs, certPath: CERT, keyPath: KEY });
    const st = m.ensureCert();
    assert(st.ready === true, "cert files present → ready");
    assert(st.fingerprint === FIXTURE_FP, "fingerprint computed from the on-disk cert");
    assert(m.isReady() === true && m.getFingerprint() === FIXTURE_FP, "handler reports ready + fingerprint");
  }

  // ── generate-on-first-use (openssl present, no files) ──────────────────────
  section("ensureCert — generate when absent + openssl present");
  {
    const fs = makeFs(); // empty
    let genCalled = false;
    const execFileSync = (bin: string, args: string[], _opts: any) => {
      if (args[0] === "version") return Buffer.from("OpenSSL 3.0.0");
      if (args[0] === "req") {
        // Simulate openssl writing the cert+key to disk.
        genCalled = true;
        fs.writeFileSync(CERT, FIXTURE_PEM);
        fs.writeFileSync(KEY, DUMMY_KEY);
        return Buffer.from("");
      }
      return Buffer.from("");
    };
    const m = createMtls({ fs, execFileSync, certPath: CERT, keyPath: KEY });
    const st = m.ensureCert();
    assert(genCalled === true, "openssl req invoked to generate a self-signed cert");
    assert(st.ready === true && st.fingerprint === FIXTURE_FP, "generated cert loaded + fingerprinted");
    assert(fs._store[CERT] === FIXTURE_PEM, "cert persisted to disk next to config");
  }

  // ── graceful degradation (no files, no openssl) ────────────────────────────
  section("ensureCert — degrade honestly when openssl absent");
  {
    const fs = makeFs(); // empty
    const logs: string[] = [];
    const execFileSync = (_bin: string, _args: string[], _opts: any) => {
      const e: any = new Error("ENOENT: openssl not found"); e.code = "ENOENT"; throw e;
    };
    const m = createMtls({ fs, execFileSync, certPath: CERT, keyPath: KEY, log: (s: string) => logs.push(s) });
    const st = m.ensureCert();
    assert(st.ready === false, "no cert + no openssl → not ready");
    assert(m.getReason() === "openssl-absent", "reason is 'openssl-absent'");
    assert(logs.some((l) => /Bearer-only/.test(l)), "logged the honest degradation once");
    assert(m.getFingerprint() === null, "no fingerprint when not ready (nothing to enroll/send)");
  }

  // ── no-paths degradation ───────────────────────────────────────────────────
  section("ensureCert — no cert/key paths configured");
  {
    const m = createMtls({ fs: makeFs(), certPath: null as any, keyPath: null as any });
    const st = m.ensureCert();
    assert(st.ready === false && m.getReason() === "no-paths", "missing paths → not ready ('no-paths')");
  }

  // ── TLS options vs header selection by URL scheme ──────────────────────────
  section("getTlsOptions — present cert only over https");
  {
    const fs = makeFs({ [CERT]: FIXTURE_PEM, [KEY]: DUMMY_KEY });
    const m = createMtls({ fs, certPath: CERT, keyPath: KEY });
    m.ensureCert();
    const httpsOpts = m.getTlsOptions("https://siem.example:443/api/agents/heartbeat");
    assert(!!httpsOpts.cert && !!httpsOpts.key, "https URL → {cert, key} attached");
    assert(httpsOpts.cert!.toString() === FIXTURE_PEM, "attaches the loaded cert PEM");
    const httpOpts = m.getTlsOptions("http://siem.example:80/api/agents/heartbeat");
    assert(!httpOpts.cert && !httpOpts.key, "http URL → no TLS options (falls back to header)");
  }

  // getTlsOptions is empty when the cert isn't ready even for https.
  {
    const m = createMtls({ fs: makeFs(), certPath: CERT, keyPath: KEY });
    const opts = m.getTlsOptions("https://siem.example/x");
    assert(!opts.cert, "not-ready handler → no TLS options even over https");
  }

  // ── a load failure NEVER replaces the material on disk ─────────────────────
  // ensureCert() generated whenever loadFromDisk() returned false — for ANY
  // reason. A transient EACCES on the key, or a certificate Node's parser
  // rejected while openssl was on hand, was answered by writing a fresh pair
  // over the old one. The old fingerprint is what the server pinned, so from
  // then on it refused everything this agent sent — including the enrol call
  // that could have re-pinned. Real files in a real temp dir. The "openssl" is
  // a stub that behaves like a PRESENT one: answers `version`, cannot parse
  // garbage, and on `req` writes a new pair to the real paths as the real tool
  // would — so an overwrite shows up on disk, where it matters.
  section("ensureCert — a load failure never replaces the material on disk");
  {
    const realFs = requireCjs("fs");
    const NEW_KEY = "-----BEGIN PRIVATE KEY-----\nREGENERATED\n-----END PRIVATE KEY-----";
    const tempCase = (label: string) => {
      const dir = mkdtempSync(join(tmpdir(), `exsiem-mtls-${label}-`));
      const cert = join(dir, "agent-client-cert.pem");
      const key = join(dir, "agent-client-key.pem");
      let reqCalls = 0;
      const execFileSync = (_bin: string, args: string[]) => {
        if (args[0] === "version") return Buffer.from("OpenSSL 3.0.0");
        if (args[0] === "x509") { const e: any = new Error("unable to load certificate"); e.status = 1; throw e; }
        if (args[0] === "req") {
          reqCalls++;
          realFs.writeFileSync(key, NEW_KEY);
          realFs.writeFileSync(cert, FIXTURE_PEM); // a perfectly good NEW identity — the harm is that it is new
          return Buffer.from("");
        }
        return Buffer.from("");
      };
      const logs: string[] = [];
      return {
        dir, cert, key, execFileSync, logs,
        reqCalls: () => reqCalls,
        log: (line: string) => logs.push(line),
        read: (p: string) => (existsSync(p) ? readFileSync(p, "utf8") : null),
        cleanup: () => { try { rmSync(dir, { recursive: true, force: true }); } catch {} },
      };
    };

    // (a) the certificate exists but cannot be parsed, openssl present
    {
      const c = tempCase("malformed");
      writeFileSync(c.cert, "not a certificate at all");
      writeFileSync(c.key, DUMMY_KEY);
      const m = createMtls({ execFileSync: c.execFileSync, certPath: c.cert, keyPath: c.key, log: c.log });
      const st = m.ensureCert();
      assert(st.ready === false && m.getReason() === "compute-failed", `malformed cert → not ready, reason compute-failed (${m.getReason()})`);
      assert(c.reqCalls() === 0, "openssl req was NOT invoked — a pair that exists is never regenerated");
      assert(c.read(c.cert) === "not a certificate at all" && c.read(c.key) === DUMMY_KEY, "the files on disk are byte-for-byte what they were");
      assert(c.logs.some((l) => /untouched/.test(l) && /Bearer-only/.test(l)), "the log line says the files were left alone, and what to do");
      c.cleanup();
    }
    // (b) the certificate exists but cannot be read — a real EISDIR from the real fs
    {
      const c = tempCase("unreadable");
      mkdirSync(c.cert); // a directory where the cert should be: exists, unreadable
      writeFileSync(c.key, DUMMY_KEY);
      const m = createMtls({ execFileSync: c.execFileSync, certPath: c.cert, keyPath: c.key, log: c.log });
      const st = m.ensureCert();
      assert(st.ready === false && m.getReason() === "read-failed", `unreadable cert → reason read-failed (${m.getReason()})`);
      assert(c.reqCalls() === 0 && c.read(c.key) === DUMMY_KEY && statSync(c.cert).isDirectory(), "nothing regenerated, nothing overwritten");
      assert(c.logs.some((l) => /EISDIR/.test(l) && /untouched/.test(l)), "the log line carries the error code");
      c.cleanup();
    }
    // (c) a transient permission error on the key. Tests run as root here,
    // which ignores mode bits, so EACCES is injected over the real fs.
    {
      const c = tempCase("eacces");
      writeFileSync(c.cert, FIXTURE_PEM);
      writeFileSync(c.key, DUMMY_KEY);
      const fs = {
        ...realFs,
        readFileSync: (p: any, ...rest: any[]) => {
          if (p === c.key) { const e: any = new Error("EACCES: permission denied"); e.code = "EACCES"; throw e; }
          return realFs.readFileSync(p, ...rest);
        },
      };
      const m = createMtls({ fs, execFileSync: c.execFileSync, certPath: c.cert, keyPath: c.key, log: c.log });
      const st = m.ensureCert();
      assert(st.ready === false && m.getReason() === "read-failed", `EACCES on the key → read-failed (${m.getReason()})`);
      assert(c.reqCalls() === 0 && c.read(c.cert) === FIXTURE_PEM && c.read(c.key) === DUMMY_KEY, "…and the pinned identity on disk is untouched");
      assert(c.logs.some((l) => /EACCES/.test(l)), "…the log names EACCES");
      c.cleanup();
    }
    // (d) half a pair
    {
      const c = tempCase("half");
      writeFileSync(c.key, DUMMY_KEY);
      const m = createMtls({ execFileSync: c.execFileSync, certPath: c.cert, keyPath: c.key, log: c.log });
      m.ensureCert();
      assert(m.getReason() === "incomplete" && c.reqCalls() === 0 && c.read(c.key) === DUMMY_KEY && !existsSync(c.cert),
        "a lone key is reported as incomplete and left alone, not silently replaced");
      assert(c.logs.some((l) => /certificate missing/.test(l)), "…and the log says which file is missing");
      c.cleanup();
    }
    // (e) generate() itself refuses
    {
      const c = tempCase("refuse");
      writeFileSync(c.cert, FIXTURE_PEM);
      writeFileSync(c.key, DUMMY_KEY);
      const m = createMtls({ execFileSync: c.execFileSync, certPath: c.cert, keyPath: c.key });
      assert(m.generate() === false && m.getReason() === "exists" && c.reqCalls() === 0 && c.read(c.key) === DUMMY_KEY,
        "generate() called directly refuses to overwrite an existing pair");
      c.cleanup();
    }
    // (f) both absent → generation still happens, with the REAL openssl when there is one
    {
      const c = tempCase("absent");
      const hasOpenssl = spawnSync("openssl", ["version"], { stdio: "ignore" }).status === 0;
      if (hasOpenssl) {
        const m = createMtls({ certPath: c.cert, keyPath: c.key, days: 1, log: c.log });
        const st = m.ensureCert();
        assert(st.ready === true && isValidFingerprint(st.fingerprint),
          `with no files at all the real openssl generates a pair (fingerprint ${String(st.fingerprint).slice(0, 12)}…)`);
        assert(existsSync(c.cert) && existsSync(c.key), "…written to the configured paths");
        const again = createMtls({ certPath: c.cert, keyPath: c.key });
        assert(again.ensureCert().fingerprint === st.fingerprint, "…and a second start loads the same identity rather than making another");
      } else {
        console.log("  (openssl not on PATH here — real generation not exercised)");
      }
      c.cleanup();
    }
  }

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  Agent mTLS tests: ${passed} passed, ${failed} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ All agent mTLS tests passed!");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(2); });
