/**
 * Prototype-pollution hardening of the ingest log normalizer (server/logNormalizer.ts).
 *
 * A log record can arrive as parsed JSON, and `JSON.parse('{"__proto__":{…}}')`
 * materializes an OWN enumerable `__proto__` key. Copying such a key into a plain
 * object with bracket assignment (`obj[k] = v`) triggers the `[[Set]]` prototype
 * trap — poisoning that object's prototype chain. The normalizer then reads fields
 * by probing alias keys (getNestedValue/pick), which traverse the chain, so a
 * poisoned prototype would surface as SPOOFED normalized fields (a fake src_ip /
 * user / action written into the stored, searchable event) — an ingest
 * data-integrity/injection vector.
 *
 * This asserts the `_DANGEROUS_KEYS` guard: `__proto__` / `constructor` /
 * `prototype` keys in an attacker-controlled record never (a) pollute
 * Object.prototype, nor (b) inject spoofed fields into the normalized output —
 * while legitimate fields still normalize correctly (no over-blocking).
 *
 * Self-contained (dummy env; no live DB). Run: npx tsx tests/normalizer-proto-pollution.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.NORMALIZE_HOT_PATH = "on";

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log("  ✅", msg); }
  else { failed++; failures.push(msg); console.log("  ❌", msg); }
};

async function main() {
  const { normalizeLog, normalizeParsedLine } = await import("../server/logNormalizer");

  // ── 1. Global Object.prototype is never polluted ───────────────────────────
  console.log("\n── no global prototype pollution ──");
  const evilBodies = [
    '{"__proto__":{"polluted":"yes"}}',
    '{"__proto__":{"src_ip":"6.6.6.6","user":"attacker"}}',
    '{"constructor":{"prototype":{"polluted":"yes"}}}',
    '{"a":1,"__proto__":"stringval","action":"allow"}',
  ];
  for (const body of evilBodies) {
    const rec = JSON.parse(body);
    normalizeLog(rec);
    normalizeParsedLine({ message: "hi" } as any, JSON.parse(body), "user=bob action=allow");
  }
  ok(({} as any).polluted === undefined, "Object.prototype.polluted not set by any malicious body");
  ok(({} as any).src_ip === undefined, "Object.prototype.src_ip not set");
  ok(Object.getPrototypeOf({}) === Object.prototype, "base object prototype intact");

  // ── 2. No spoofed-field injection via a poisoned prototype (extraRaw path) ──
  console.log("\n── attacker __proto__ does not inject normalized fields ──");
  {
    // Include a benign field so `np` is populated — otherwise an empty result would
    // pass the anti-injection assertions vacuously.
    const extraRaw = JSON.parse('{"__proto__":{"src_ip":"6.6.6.6","user":"attacker","action":"allow"},"hostname":"host-1"}');
    const np: any = normalizeParsedLine({ message: "legit" } as any, extraRaw, "just a message");
    ok(np && (np.host?.name === "host-1" || np.hostname === "host-1" || JSON.stringify(np).includes("host-1")), "benign field present → np is populated (assertions non-vacuous)");
    ok(np.source?.ip !== "6.6.6.6", "src_ip from __proto__ is NOT injected as source.ip");
    ok(np.user?.name !== "attacker", "user from __proto__ is NOT injected as user.name");
    ok(np.event?.action !== "allow", "action from __proto__ is NOT injected as event.action");
  }
  {
    const extraRaw = JSON.parse('{"constructor":{"src_ip":"7.7.7.7"},"hostname":"host-2"}');
    const np: any = normalizeParsedLine({ message: "legit" } as any, extraRaw, "msg");
    ok(np && np.source?.ip !== "7.7.7.7", "constructor key does not inject source.ip");
  }

  // ── 3. normalizeLog reachable JSON path is safe too ────────────────────────
  console.log("\n── normalizeLog(JSON body) is pollution-safe ──");
  {
    const rec = JSON.parse('{"__proto__":{"src_ip":"9.9.9.9"},"action":"deny","src_ip":"10.0.0.5"}');
    const res: any = normalizeLog(rec);
    const np = res?.normalizedPayload ?? res;
    // The real own src_ip must win; the __proto__-nested one must never appear.
    ok(np?.source?.ip !== "9.9.9.9", "nested __proto__ src_ip not surfaced by normalizeLog");
    ok(({} as any).src_ip === undefined, "still no global pollution after normalizeLog");
  }

  // ── 4. Legitimate fields still normalize (guard does not over-block) ───────
  console.log("\n── legitimate fields still normalize ──");
  {
    const np: any = normalizeParsedLine({ message: "ok" } as any, { src_ip: "10.1.2.3", user: "alice", action: "block" }, "msg");
    ok(np?.source?.ip === "10.1.2.3", "legit src_ip normalizes to source.ip");
    ok(np?.user?.name === "alice", "legit user normalizes to user.name");
    ok(np?.event?.action === "block", "legit action normalizes to event.action");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Normalizer prototype-pollution guard: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ Log normalizer is hardened against prototype pollution / field injection!");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
