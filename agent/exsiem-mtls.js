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
  //   "no-paths" | "openssl-absent" | "openssl-failed" | "compute-failed" | "unavailable"
  let state = { cert: null, key: null, fingerprint: null, ready: false, reason: null };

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

  function loadFromDisk() {
    if (!certPath || !keyPath) return false;
    try {
      if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) return false;
      const cert = fs.readFileSync(certPath);
      const key = fs.readFileSync(keyPath);
      const fp = computeFingerprint(cert);
      if (!fp) {
        state.reason = "compute-failed";
        return false;
      }
      state = { cert, key, fingerprint: fp, ready: true, reason: null };
      return true;
    } catch {
      return false;
    }
  }

  // Generate a self-signed client cert + key via openssl, then load it.
  function generate() {
    if (!certPath || !keyPath) {
      state.reason = "no-paths";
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

  // Load an existing cert; if none, generate one. Returns a snapshot of state.
  function ensureCert() {
    if (loadFromDisk()) return snapshot();
    if (generate()) return snapshot();
    state.ready = false;
    if (!state.reason) state.reason = "unavailable";
    if (state.reason !== "compute-failed") {
      log(`[mtls] Client certificate not ready (${state.reason}); staying Bearer-only.`);
    } else {
      log(`[mtls] Could not compute the client certificate fingerprint; staying Bearer-only.`);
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
