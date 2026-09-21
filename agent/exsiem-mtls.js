/**
 * ExSIEM agent client-certificate handling (mTLS-style defense-in-depth).
 *
 * Loads (or, if absent, generates via the `openssl` CLI) a client certificate +
 * private key, computes its SHA-256 fingerprint, and hands the agent the TLS
 * options needed to PRESENT that cert on its HTTPS requests. The agent then
 * self-enrolls the fingerprint with the SIEM (POST /api/agents/enroll-cert), so
 * the server pins it and thereafter rejects any request that doesn't present a
 * matching client cert — a stolen Bearer key alone becomes useless.
 *
 * ── HONEST SCOPE / DEGRADATION ────────────────────────────────────────────────
 *  - The real client-cert TLS handshake happens at the transport layer: over an
 *    https:// URL the agent attaches {cert, key} so a Node HTTPS server started
 *    with requestCert (or a reverse proxy verifying client certs) sees the peer
 *    cert. Over http:// (dev / proxy-terminated TLS) there is no handshake, so
 *    the agent instead sends the fingerprint in the X-SSL-Client-Fingerprint
 *    header — which the server only trusts when TRUSTED_PROXY_CERT_HEADER=true.
 *  - If enableMtls is on but no cert files exist AND openssl is not installed,
 *    the module degrades honestly: it logs once and the agent stays Bearer-only
 *    (nothing is pinned, so authentication is unchanged).
 *  - A pair that EXISTS is never replaced. Generation happens only when neither
 *    file is there; an unreadable or unparseable pair is reported and left as
 *    it is, because its fingerprint is the identity the server pinned.
 *
 * Zero dependencies. All I/O (fs, crypto, openssl exec) is injectable through
 * createMtls() so the whole thing is unit-testable without a real host, a real
 * cert, or a real openssl (same pattern as exsiem-actions.js / exsiem-netmon.js).
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const nodeCrypto = require("crypto");
const nodeFs = require("fs");
const { execFileSync: nodeExecFileSync } = require("child_process");

/** Canonicalize a fingerprint to colon-free uppercase hex. */
function normalizeFingerprint(s) {
  if (typeof s !== "string") return "";
  let v = s.trim().replace(/^sha-?256\s*(fingerprint)?\s*[:=]\s*/i, "");
  v = v.replace(/[^0-9a-fA-F]/g, "");
  return v.toUpperCase();
}

/** True when a fingerprint normalizes to exactly 64 hex chars (SHA-256). */
function isValidFingerprint(s) {
  return /^[0-9A-F]{64}$/.test(normalizeFingerprint(s));
}

function createMtls(opts = {}) {
  const fs = opts.fs || nodeFs;
  const crypto = opts.crypto || nodeCrypto;
  const execFileSync = opts.execFileSync || nodeExecFileSync;
  const log = typeof opts.log === "function" ? opts.log : () => {};
  const certPath = opts.certPath || null;
  const keyPath = opts.keyPath || null;
  const opensslBin = opts.openssl || "openssl";
  const subject = opts.subject || "/CN=exsiem-agent";
  const days = String(opts.days || 3650);

  // state.reason explains why the cert isn't ready (for a single honest log line):
  //   "no-paths"        no cert/key path configured
  //   "absent"          neither file exists — the one state that generates
  //   "incomplete"      exactly one of the two files exists; never overwritten
  //   "read-failed"     both exist but could not be read (EACCES, EIO, a directory)
  //   "compute-failed"  both read, but no fingerprint could be computed
  //   "openssl-absent" | "openssl-failed"   generation was needed and failed
  //   "exists"          generate() was asked to overwrite material and refused
  //   "unavailable"     anything else
  let state = { cert: null, key: null, fingerprint: null, ready: false, reason: null };
  // What went wrong behind read-failed / incomplete, for the log line.
  let detail = null;

  function opensslAvailable() {
    try {
      execFileSync(opensslBin, ["version"], { stdio: "ignore" });
      return true;
    } catch {
      return false;
    }
  }

  // Compute a cert's SHA-256 fingerprint. Prefers crypto.X509Certificate (Node
  // 16+); falls back to `openssl x509 -fingerprint -sha256` if that throws.
  function computeFingerprint(pem) {
    try {
      const cert = new crypto.X509Certificate(pem);
      const fp = normalizeFingerprint(cert.fingerprint256);
      if (isValidFingerprint(fp)) return fp;
    } catch {
      /* fall through to openssl */
    }
    try {
      const out = execFileSync(opensslBin, ["x509", "-noout", "-fingerprint", "-sha256"], {
        input: pem,
        stdio: ["pipe", "pipe", "ignore"], // silence openssl's stderr on bad input
      });
      const fp = normalizeFingerprint(String(out));
      if (isValidFingerprint(fp)) return fp;
    } catch {
      /* no fingerprint */
    }
    return null;
  }

  // Load the pair from disk. Returns false with state.reason set to WHY, and
  // that distinction matters: only "absent" may be answered by generating.
  function loadFromDisk() {
    if (!certPath || !keyPath) {
      state.reason = "no-paths";
      return false;
    }
    const hasCert = fs.existsSync(certPath);
    const hasKey = fs.existsSync(keyPath);
    if (!hasCert && !hasKey) {
      state.reason = "absent";
      return false;
    }
    if (!hasCert || !hasKey) {
      state.reason = "incomplete";
      detail = hasCert ? `key missing: ${keyPath}` : `certificate missing: ${certPath}`;
      return false;
    }
    let cert;
    let key;
    try {
      cert = fs.readFileSync(certPath);
      key = fs.readFileSync(keyPath);
    } catch (err) {
      state.reason = "read-failed";
      detail = (err && (err.code || err.message)) || "unknown error";
      return false;
    }
    const fp = computeFingerprint(cert);
    if (!fp) {
      state.reason = "compute-failed";
      return false;
    }
    state = { cert, key, fingerprint: fp, ready: true, reason: null };
    return true;
  }

  // Generate a self-signed client cert + key via openssl, then load it.
  function generate() {
    if (!certPath || !keyPath) {
      state.reason = "no-paths";
      return false;
    }
    // NEVER over material that exists. The fingerprint of the pair on disk is
    // what the server pinned; replacing it changes this agent's identity, and
    // the server then refuses every request from it — including the enrol call
    // that could have re-pinned. A failure to LOAD is not a reason to REPLACE.
    if (fs.existsSync(certPath) || fs.existsSync(keyPath)) {
      state.reason = "exists";
      return false;
    }
    if (!opensslAvailable()) {
      state.reason = "openssl-absent";
      return false;
    }
    try {
      execFileSync(
        opensslBin,
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
          "-keyout", keyPath, "-out", certPath, "-days", days, "-subj", subject],
        { stdio: "ignore" },
      );
      try { fs.chmodSync(keyPath, 0o600); } catch { /* best effort */ }
      return loadFromDisk();
    } catch {
      state.reason = "openssl-failed";
      return false;
    }
  }

  // Load an existing cert; if there is NONE, generate one. Returns a snapshot.
  //
  // Generation used to follow ANY load failure. A transient EACCES on the key,
  // or a certificate Node's parser rejected while openssl was on hand, was
  // answered by silently writing a fresh pair over the old one — and the old
  // fingerprint was the one the server had pinned, so from then on it refused
  // everything this agent sent, the enrol call that could have re-pinned
  // included. Now only "absent" generates; every other failure is reported and
  // leaves the files exactly as they were.
  function ensureCert() {
    if (loadFromDisk()) return snapshot();
    if (state.reason === "absent" && generate()) return snapshot();
    state.ready = false;
    if (!state.reason || state.reason === "absent") state.reason = "unavailable";
    if (state.reason === "read-failed") {
      log(`[mtls] Client certificate files exist but could not be read (${detail}); leaving them untouched and staying Bearer-only. ` +
        "If the server has this agent's certificate pinned it refuses requests until the files are readable again.");
    } else if (state.reason === "incomplete") {
      log(`[mtls] Client certificate material is incomplete (${detail}); nothing is overwritten, staying Bearer-only. ` +
        "Restore the missing file, or delete the remaining one to generate a fresh pair (the server must then re-pin the new fingerprint).");
    } else if (state.reason === "compute-failed") {
      log(`[mtls] Could not compute the client certificate fingerprint from ${certPath}; leaving the files untouched and staying Bearer-only. ` +
        "To enrol a fresh identity delete BOTH files (the server must then re-pin the new fingerprint).");
    } else {
      log(`[mtls] Client certificate not ready (${state.reason}); staying Bearer-only.`);
    }
    return snapshot();
  }

  // TLS options to attach to an HTTPS request so the client cert is presented.
  // Empty over http:// (no TLS handshake) or when the cert isn't ready.
  function getTlsOptions(url) {
    if (state.ready && typeof url === "string" && url.startsWith("https://")) {
      return { cert: state.cert, key: state.key };
    }
    return {};
  }

  function snapshot() {
    return {
      ready: state.ready,
      fingerprint: state.fingerprint,
      reason: state.reason,
    };
  }

  return {
    normalizeFingerprint,
    isValidFingerprint,
    opensslAvailable,
    computeFingerprint,
    loadFromDisk,
    generate,
    ensureCert,
    getTlsOptions,
    getFingerprint: () => state.fingerprint,
    isReady: () => state.ready,
    getReason: () => state.reason,
  };
}

module.exports = { createMtls, normalizeFingerprint, isValidFingerprint };
