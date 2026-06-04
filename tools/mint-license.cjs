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
 * Usage:
 *   node tools/mint-license.cjs \
 *     --key ~/.exsiem-license-private.pem \
 *     --type enterprise \
 *     --company "Acme Corp" \
 *     --days 365 \
 *     --features siem,soar,ueba \
 *     --max-tenants 50 \
 *     --max-eps 100000
 *
 *   node tools/mint-license.cjs --key ~/.exsiem-license-private.pem \
 *     --type support --company "Acme support call #4711" --hours 24
 *
 * Flags:
 *   --key      path to Ed25519 PEM (PKCS8) private key. Required.
 *   --type     support|enterprise|professional|starter|airgap  default: enterprise
 *   --company  human-readable label that appears in the license status
 *   --days     validity in days. 0 = perpetual. default: 365
 *   --hours    validity in hours (overrides --days). support licenses
 *              default to 24h if neither is set.
 *   --features comma-separated feature flags
 *   --max-tenants  numeric cap
 *   --max-eps      numeric cap
 *   --out      write the license to a file as well as stdout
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

const type = (args.type || "enterprise").toLowerCase();
const validTypes = ["support", "enterprise", "professional", "starter", "airgap"];
if (!validTypes.includes(type)) die(`--type must be one of: ${validTypes.join(", ")}`);

let exp = null;
if (args.hours) {
  exp = Date.now() + parseInt(args.hours, 10) * 3600 * 1000;
} else if (args.days != null) {
  const days = parseInt(args.days, 10);
  exp = days === 0 ? null : Date.now() + days * 86400 * 1000;
} else if (type === "support") {
  exp = Date.now() + 24 * 3600 * 1000;
} else {
  exp = Date.now() + 365 * 86400 * 1000;
}

const payload = {
  type,
  iat: Date.now(),
  exp,
};
if (args.company) payload.company = String(args.company);
if (args.features) payload.features = String(args.features).split(",").map(s => s.trim()).filter(Boolean);
if (args["max-tenants"]) payload.maxTenants = parseInt(args["max-tenants"], 10);
if (args["max-eps"]) payload.maxEps = parseInt(args["max-eps"], 10);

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
if (exp) console.error(`Expires: ${new Date(exp).toISOString()}`);
else     console.error("Expires: never");
