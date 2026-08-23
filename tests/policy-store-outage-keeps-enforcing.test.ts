/**
 * A policy store that cannot be read has not decided to turn the policy off.
 *
 * Two controls answered a read failure by disabling themselves.
 *
 * `getSessionPolicy()` returned DEFAULT_SESSION_POLICY — idle timeout off,
 * concurrent-session limit off, IP binding off. A tenant that had deliberately
 * enabled all three lost all three during a partial policy-table failure, and
 * lost them silently: every session became unbounded, unlimited and unpinned at
 * exactly the moment the store was misbehaving.
 *
 * `passesIpAccessGate()` returned allow on any exception. That is right for the
 * case it was written for — an IP-rules bug must never lock a tenant out of
 * their own SIEM — but "allow everything" is the wrong answer to "I could not
 * read the policy" when the tenant HAS one: a partial store failure widened
 * access precisely when the control was expected to hold.
 *
 * Both now serve the LAST POLICY THEY ACTUALLY READ, past the cache TTL, and
 * report the degradation once per outage at error level. The availability
 * guarantee survives — a tenant with no rules still gets no gate,
 * /api/ip-access-rules is still never gated so a locked-out admin can always
 * self-recover, and a tenant this process has never read stays permissive
 * rather than hard-locking — but a configured control is no longer switched off
 * by an error.
 *
 * This is the third time this shape has been fixed here: the AI model/task ACL
 * (aiAclState.ts) and the RBAC role lookup (rbac.ts) each learned that an
 * unanswered authorization question is a third state, not a permissive one.
 *
 * Behavioural: the real store is made to throw and the real exported functions
 * are asked what they decide.
 *
 * Usage: npx tsx tests/policy-store-outage-keeps-enforcing.test.ts
 */
process.env.SESSION_SECRET ||= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ||= "y".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://u:u@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const dbMod: any = await import("../server/db");
const sessionPolicy: any = await import("../server/sessionPolicy");
const storage: any = await import("../server/storage");

const TENANT = "policy-outage-gate";
const RESTRICTIVE = { idleTimeoutMinutes: 15, maxConcurrentSessions: 2, ipBinding: true };

console.log("\n=== session policy: a configured control survives a read failure (EX63-008) ===");
{
  const realExecute = dbMod.db.execute;
  sessionPolicy._resetSessionPolicyState();

  // 1. A successful read establishes the tenant's policy.
  dbMod.db.execute = async () => ({ rows: [{
    idle_timeout_minutes: RESTRICTIVE.idleTimeoutMinutes,
    max_concurrent_sessions: RESTRICTIVE.maxConcurrentSessions,
    ip_binding: RESTRICTIVE.ipBinding,
  }] });
  const fresh = await sessionPolicy.getSessionPolicy(TENANT);
  ok(fresh.idleTimeoutMinutes === 15 && fresh.maxConcurrentSessions === 2 && fresh.ipBinding === true,
    "the tenant's restrictive policy is read and enforced");

  // 2. The store breaks, and the cache is past its TTL (invalidate = expiry).
  dbMod.db.execute = async () => { throw new Error("terminating connection due to administrator command"); };
  sessionPolicy.invalidateSessionPolicy(TENANT);
  const during = await sessionPolicy.getSessionPolicy(TENANT);
  ok(during.idleTimeoutMinutes === 15, `idle timeout stays enforced during the outage [${during.idleTimeoutMinutes}m]`);
  ok(during.maxConcurrentSessions === 2, `…as does the concurrent-session limit [${during.maxConcurrentSessions}]`);
  ok(during.ipBinding === true, "…as does IP binding");
  const deg = sessionPolicy.degradedSessionPolicyTenants();
  ok(deg.some((d: any) => d.tenantId === TENANT), "…and the tenant is reported as degraded, not silently fine");

  // 3. Recovery clears the degraded flag and returns to live reads.
  dbMod.db.execute = async () => ({ rows: [{ idle_timeout_minutes: 30, max_concurrent_sessions: 5, ip_binding: false }] });
  sessionPolicy.invalidateSessionPolicy(TENANT);
  const after = await sessionPolicy.getSessionPolicy(TENANT);
  ok(after.idleTimeoutMinutes === 30, "a recovered store is read live again, not pinned to the stale policy");
  ok(!sessionPolicy.degradedSessionPolicyTenants().some((d: any) => d.tenantId === TENANT),
    "…and the degraded flag clears");

  // 4. A tenant never read in this process still gets the permissive default —
  //    the availability guarantee that motivated the original fail-open.
  dbMod.db.execute = async () => { throw new Error("still down"); };
  sessionPolicy._resetSessionPolicyState();
  const unknown = await sessionPolicy.getSessionPolicy("never-seen-tenant");
  ok(unknown.idleTimeoutMinutes === 0 && unknown.maxConcurrentSessions === 0 && unknown.ipBinding === false,
    "a tenant with no previously-read policy is not hard-locked (there is nothing to keep enforcing)");

  dbMod.db.execute = realExecute;
  sessionPolicy._resetSessionPolicyState();
}

console.log("\n=== IP access rules: a configured policy survives a read failure (EX63-007) ===");
{
  const security: any = await import("../server/security");
  const realGet = storage.storage.getActiveIpAccessRules;
  security._resetIpRulesState();

  // A restrictive allow-list: only 203.0.113.9 may in.
  const RULES = [{ id: "r1", ruleType: "allow", ipAddress: "203.0.113.9", cidrRange: null, isActive: true }];
  const req = (ip: string, path = "/api/alerts"): any => ({ path, ip, socket: { remoteAddress: ip } });

  storage.storage.getActiveIpAccessRules = async () => RULES;
  ok(await security.passesIpAccessGate(req("203.0.113.9"), TENANT) === true,
    "the allowed address passes while the store is healthy");
  ok(await security.passesIpAccessGate(req("198.51.100.7"), TENANT) === false,
    "…and a non-allowed address is blocked, so the policy is genuinely in force");

  // The store breaks. The 30s rule cache is cleared, so the next call must read.
  storage.storage.getActiveIpAccessRules = async () => { throw new Error("policy table unreadable"); };
  // Expire the 30s TTL cache but KEEP the last-known rules — that distinction is
  // the invariant. Clearing everything would test a cold process instead.
  security._expireIpRulesCache();
  const blockedDuringOutage = await security.passesIpAccessGate(req("198.51.100.7"), TENANT);
  ok(blockedDuringOutage === false,
    "a non-allowed address is STILL blocked during the outage (it was allowed — the policy switched itself off)");
  ok(await security.passesIpAccessGate(req("203.0.113.9"), TENANT) === true,
    "…and the allowed address still passes, so this is enforcement, not a hard lock");
  ok(security.degradedIpPolicyTenants().some((d: any) => d.tenantId === TENANT),
    "…and the tenant is reported as enforcing from a stale read");

  // Self-recovery is never gated, even mid-outage.
  ok(await security.passesIpAccessGate(req("198.51.100.7", "/api/ip-access-rules"), TENANT) === true,
    "the rule-management route stays reachable, so a locked-out admin can always delete the rule");

  // A tenant this process never read stays permissive — the availability
  // guarantee the original fail-open existed for.
  security._resetIpRulesState();
  ok(await security.passesIpAccessGate(req("198.51.100.7"), "never-seen-tenant") === true,
    "a tenant with no previously-read rules is not hard-locked");

  storage.storage.getActiveIpAccessRules = realGet;
  security._resetIpRulesState();
}

console.log("\n=== the shape is pinned in source, on both controls ===");
{
  const { readFileSync } = await import("fs");
  const { dirname, join } = await import("path");
  const { fileURLToPath } = await import("url");
  const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
  const strip = (p: string) =>
    readFileSync(join(ROOT, p), "utf8").split("\n").filter((l) => !/^\s*(\/\/|\/\*|\*)/.test(l)).join("\n");

  const sp = strip("server/sessionPolicy.ts");
  ok(/lastKnownGood/.test(sp), "sessionPolicy keeps a last-known-good policy");
  ok(/lastKnownGood\.set\(tenantId, policy\)/.test(sp), "…written on every successful read");
  const catchBlock = sp.slice(sp.indexOf("} catch (err: any) {", sp.indexOf("getSessionPolicy")));
  ok(/const stale = lastKnownGood\.get\(tenantId\)/.test(catchBlock) && catchBlock.indexOf("return stale;") > 0,
    "…and returned from the catch, before DEFAULT_SESSION_POLICY is considered");
  ok(catchBlock.indexOf("return stale;") < catchBlock.indexOf("return DEFAULT_SESSION_POLICY;"),
    "…in that order, so a known policy always wins over the disabled default");

  const sec = strip("server/security.ts");
  ok(/ipRulesLastKnown/.test(sec), "the IP gate keeps a last-known rule set");
  ok(/status: "stale"/.test(sec) && /status: "unavailable"/.test(sec),
    "…and distinguishes 'served stale' from 'never known' rather than collapsing both to allow");
  ok(/ipRulesLastKnown\.set\(tenantId, rules\)/.test(sec), "…written on every successful read");
  ok(/degradedIpPolicyTenants/.test(sec) && /degradedSessionPolicyTenants/.test(sp),
    "both controls expose which tenants are being enforced from a stale read");
  // The availability guarantees that motivated the original fail-open must survive.
  ok(/req\.path\.startsWith\("\/api\/ip-access-rules"\)/.test(sec),
    "…and the self-recovery route is still never gated, so a bad rule can always be deleted");
  ok(/IP_ACCESS_RULES_ENFORCE === "0"/.test(sec), "…and the kill switch still disables enforcement entirely");
}

console.log(`\n${failed === 0 ? "PASS" : "FAIL"}: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
process.exit(0);
