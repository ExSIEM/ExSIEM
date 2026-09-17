/**
 * "Anonymized" must mean the value cannot be read back.
 *
 * `community_shares` stored two things about every indicator it shared: the
 * anonymized `ioc_value`, and `ioc_value_hash` — a bare SHA-256 of the RAW
 * value, written on every row whatever the tenant's anonymization level. Both
 * were an encoding, not anonymisation:
 *
 *   • IPv4 is 2^32 values. A complete reverse table is minutes of work. This
 *     gate builds a slice of one and reads an address back out, so the claim is
 *     demonstrated rather than asserted.
 *   • Domains and emails fall to a public list or a breach corpus, which need no
 *     computation at all.
 *
 * So an operator on the default "partial" setting saw `1.2.x.x` in `ioc_value`
 * while the column beside it gave the last two octets away, and one on "full"
 * saw the whole thing handed back. The field exists to be shared with other
 * installs, which is the direction this gets worse in.
 *
 * The digest is now an HMAC under a key derived from this install's
 * FIELD_ENCRYPTION_KEY: the same properties the dedup index needs, and nothing a
 * reader without the key can reverse.
 *
 * Run: npx tsx tests/community-indicator-digest.test.ts   (no DB required)
 */
import { readFileSync } from "fs";
import { resolve } from "path";
import { createHash } from "crypto";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

process.env.FIELD_ENCRYPTION_KEY ??= "0".repeat(64);
// Importing the module pulls in server/db, which refuses to load without a URL.
// Nothing here queries — the digest is pure — so a placeholder is enough.
process.env.DATABASE_URL ??= "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
process.env.SESSION_SECRET ??= "test-secret-for-community-digest-gate";
const src = readFileSync(resolve(process.cwd(), "server", "communityThreatNetwork.ts"), "utf8");

console.log("\n── demonstrated: a bare SHA-256 of an IP is not anonymisation ──");
{
  // A real reverse table over the whole of IPv4 is 2^32 entries. One /16 is
  // 65,536 — enough to make the point in a test, and the same arithmetic.
  const secret = "203.0.113.42";
  const sha = (v: string) => createHash("sha256").update(v.toLowerCase().trim()).digest("hex");
  const target = sha(secret);

  const t0 = Date.now();
  let recovered: string | null = null;
  outer:
  for (let a = 0; a < 256; a++) {
    for (let b = 0; b < 256; b++) {
      const cand = `203.0.${a}.${b}`;
      if (sha(cand) === target) { recovered = cand; break outer; }
    }
  }
  const ms = Date.now() - t0;
  console.log(`     recovered ${recovered} from its SHA-256 in ${ms} ms by hashing one /16`);
  ok(recovered === secret, "the raw address comes straight back out of its digest");
  ok(ms < 60_000, `…in a time nobody would call protection (${ms} ms for 65,536 candidates)`);
}

async function main() {
  console.log("\n── the keyed digest gives nothing back ──");
  const { indicatorDigest } = await import("../server/communityThreatNetwork");
  const secret = "203.0.113.42";
  const sha = (v: string) => createHash("sha256").update(v.toLowerCase().trim()).digest("hex");

  const keyed = indicatorDigest(secret);
  ok(keyed !== sha(secret), "the digest is not the plain hash the table would be reversed against");
  ok(keyed === indicatorDigest(secret), "…it is deterministic, so the dedup index still works");
  ok(indicatorDigest("203.0.113.43") !== keyed, "…and distinct values stay distinct");
  ok(indicatorDigest("203.0.113.42") === indicatorDigest("  203.0.113.42  "),
    "…with the same normalisation the old digest used, so dedup behaviour is unchanged");

  // The whole /16 sweep above, now against the keyed digest.
  let found: string | null = null;
  for (let a = 0; a < 256 && !found; a++) {
    for (let b = 0; b < 256; b++) {
      if (sha(`203.0.${a}.${b}`) === keyed) { found = `203.0.${a}.${b}`; break; }
    }
  }
  ok(found === null, "…and the same sweep that broke the old digest finds nothing");

  console.log("\n── every indicator that gets stored uses it ──");
  ok(/const INDICATOR_DIGEST_INFO = "exsiem-community-indicator-v1"/.test(src) &&
     /hkdfSync\("sha256", raw, "", INDICATOR_DIGEST_INFO, 32\)/.test(src),
    "the key is derived from the install master, not the master itself");
  ok(/createHmac\("sha256", indicatorKey\(\)\)/.test(src), "…and the digest is an HMAC");
  ok(/if \(level === "full"\) return indicatorDigest\(value\);/.test(src),
    "'full' anonymisation returns the keyed digest, not a reversible one");
  ok(/if \(level === "full"\) return indicatorDigest\(ip\);/.test(src), "…including for IP addresses");
  ok((src.match(/iocValueHash: indicatorDigest\(/g) ?? []).length +
     (src.match(/const valueHash = indicatorDigest\(/g) ?? []).length === 3,
    "…and all three ioc_value_hash writers use it");
  ok(!/ioc_value_hash is\s*\n\s*\/\/ sha256 of the RAW value/.test(src),
    "…the comment claiming ioc_value_hash is a raw sha256 is gone with the behaviour");

  console.log("\n── a pre-upgrade row is still matched, and a source id identifies a source ──");
  ok(/const legacyHash = sha256\(iocValue\);/.test(src) && /ioc_value_hash IN \(\$\{hash\}, \$\{legacyHash\}\)/.test(src),
    "enrichment matches the legacy digest too — the raw value is not stored, so old rows cannot be re-digested");
  ok(/sourceAnonymizedId: DEMO_SOURCE_IDS\[/.test(src),
    "the demo corpus's source id comes from a pool of contributors…");
  ok(!/sourceAnonymizedId: `src-\$\{sha256\(`anon-/.test(src),
    "…not from a reversible digest of the indicator it is attached to");

  console.log(`\nCommunity indicator digest: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
