#!/usr/bin/env node
/**
 * ExSIEM license minting tool.
 *
 * Signs a license payload with the Ed25519 PRIVATE key and prints the
 * EXS2-... license string. The matching public key is compiled into
 * server/licenseService.ts so any install can verify, but only this
 * tool (and whoever holds the private key) can issue.
 *
 * The private key never leaves the operator's machine. Lose it and you
 * have to rotate the public key in the source and reissue every license.
 *
 * ExSIEM issues exactly ONE kind of key, and it is entirely optional: a
 * short-lived SUPPORT ACCESS grant a customer activates when they want help with
 * their install. It unlocks nothing — the product is AGPLv3 and fully functional
 * with no key, forever. The only paid ExSIEM offering is managed hosting on
 * ExSIEM Cloud, which is metered by that infrastructure, not by this key.
 *
 * The commercial tiers (enterprise / professional / starter / airgap) and the
 * entitlement fields (--features, --max-tenants, --max-eps) have been removed:
 * nothing in the product ever read them, so minting them promised something the
 * code did not deliver.
 *
 * Usage:
 *   node tools/mint-license.cjs --key ~/.exsiem-license-private.pem \
 *     --company "Acme support call #4711" --hours 24
 *
 * Flags:
 *   --key      path to Ed25519 PEM (PKCS8) private key. Required.
 *   --company  human-readable label shown in the support-access status
 *   --hours    validity in hours. default: 24. Max 168 (7 days) — a support
 *              grant must always expire, so there is no perpetual option.
 *   --out      write the key to a file as well as stdout
 */

const fs = require("fs");
const path = require("path");
const { createPrivateKey, sign: ed25519Sign } = require("crypto");

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const k = a.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) { out[k] = next; i++; }
      else { out[k] = true; }
    }
  }
  return out;
}

function die(msg) { console.error(`error: ${msg}`); process.exit(1); }

const args = parseArgs(process.argv);

const keyPath = args.key;
if (!keyPath) die("--key <path-to-private-pem> is required");
if (!fs.existsSync(keyPath)) die(`private key not found at ${keyPath}`);

// Support access is the only key type, so there is no --type flag to get wrong.
const MAX_SUPPORT_HOURS = 168; // 7 days — a support grant must always expire.
const hours = args.hours != null ? parseInt(String(args.hours), 10) : 24;
if (!Number.isFinite(hours) || hours <= 0) die("--hours must be a positive number");
if (hours > MAX_SUPPORT_HOURS) die(`--hours must be <= ${MAX_SUPPORT_HOURS} (7 days)`);

const payload = {
  type: "support",
  iat: Date.now(),
  exp: Date.now() + hours * 3600 * 1000,
};
if (args.company) payload.company = String(args.company);

const privKeyPem = fs.readFileSync(keyPath, "utf8");
const privKey = createPrivateKey({ key: privKeyPem, format: "pem" });

const payloadJson = JSON.stringify(payload);
const payloadB64 = Buffer.from(payloadJson).toString("base64url");
const payloadBuf = Buffer.from(payloadB64, "utf8");
const sig = ed25519Sign(null, payloadBuf, privKey);
const sigB64 = sig.toString("base64url");
const license = `EXS2-${payloadB64}.${sigB64}`;

console.log(license);

if (args.out) {
  fs.writeFileSync(path.resolve(args.out), license + "\n", { mode: 0o600 });
  console.error(`License written to ${path.resolve(args.out)}`);
}

console.error("");
console.error("Payload:", JSON.stringify(payload, null, 2));
// payload.exp is always set (a support grant must always expire), but keep the
// perpetual branch harmless. Referencing the bare identifier `exp` here threw a
// ReferenceError AFTER the license was already printed/written — so the tool
// exited non-zero on every successful mint and never printed the expiry line.
if (payload.exp) console.error(`Expires: ${new Date(payload.exp).toISOString()}`);
else             console.error("Expires: never");
