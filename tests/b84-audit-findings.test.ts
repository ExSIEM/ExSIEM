/**
 * Build 84 external audit — the findings that still reproduce at 2.1245.0.
 *
 * The audit was written against v2.1199.0. Forty-six releases later most of it
 * still stands, but not all of it: EX84-002 (the FortiWeb verdict-fidelity gate
 * it calls a live CI regression) was fixed in the interim and now passes 22/22,
 * so it is asserted here as FIXED rather than remediated. Saying which findings
 * did not reproduce is part of answering an audit honestly.
 *
 * ── EX84-005 — revoked tenant grants survived on other workers ───────────────
 *
 * `tenantGrants` caches, per worker, the set of tenants an MSSP analyst may
 * switch into. `invalidateGrantCache()` dropped only the calling worker's Map,
 * and the module header recorded the 30-second cross-worker window as an
 * accepted cost. It is not one: that cache decides `userMayViewTenant()`, so
 * after an admin revoked cross-tenant access the analyst kept READING the
 * customer's tenant on every worker that had cached the grant. With N workers,
 * landing on a stale one is the common case, not the unlucky one.
 *
 * This runs REAL forked workers over REAL cluster IPC, because that is the only
 * thing the defect was ever about — a single-process test passes against the
 * broken code. The primary's forwarding rule lives inside cluster.ts's
 * setupPrimaryMetrics (which only runs in a real server boot), so it is asserted
 * at source below and applied here by the test primary, exactly as
 * b47-live-log-cluster does for the live log bus.
 *
 * Run: npx tsx tests/b84-audit-findings.test.ts
 */
import cluster from "cluster";
import { readFileSync } from "fs";

const GRANT_TENANT = "b84-grant-tenant";   // the CUSTOMER tenant the grant points at
const GRANT_HOME_TENANT = "b84-home-tenant"; // the analyst's OWN tenant
const GRANT_USER = "b84-grant-user";

// ── Worker role ──────────────────────────────────────────────────────────────
if (!cluster.isPrimary) {
  void (async () => {
    const grants: any = await import("../server/tenantGrants.ts");
    process.on("message", async (m: any) => {
      if (m?.type === "ASK") {
        // The question the middleware asks. Answered from cache when warm.
        const may = await grants.userMayViewTenant(GRANT_USER, GRANT_TENANT);
        process.send?.({ type: "ANSWER", role: process.env.ROLE, may });
      } else if (m?.type === "REVOKE_LOCALLY") {
        // Stands in for the grant-management endpoint's invalidate call.
        grants.invalidateGrantCache(GRANT_USER);
        process.send?.({ type: "REVOKED" });
      }
    });
    process.send?.({ type: "READY", role: process.env.ROLE });
  })();
} else {
  let passed = 0, failed = 0;
  const fails: string[] = [];
  const ok = (c: boolean, l: string) => {
    if (c) { passed++; console.log(`  ✅ ${l}`); } else { failed++; fails.push(l); console.log(`  ❌ ${l}`); }
  };
  const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");
  // Assertions about CODE must not match the comment that explains the code —
  // a gate in this repo has already matched its own explanatory prose.
  const decomment = (s: string) =>
    s.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

  void (async () => {
    console.log("=== EX84-005: the invalidation leaves the worker that served the write ===");
    {
      const src = decomment(read("server/tenantGrants.ts"));
      ok(/process\.send\?\.\(\{\s*type:\s*"TENANT_GRANTS_INVALIDATE"/.test(src),
        "invalidateGrantCache tells the primary, not just its own Map");
      ok(/process\.on\("message"/.test(src) && /TENANT_GRANTS_INVALIDATE/.test(src.slice(src.indexOf('process.on("message"'))),
        "…and the worker side applies a relayed invalidation");
      // Exactly-once / no bounce: the listener must drop locally, never re-broadcast.
      const listener = src.slice(src.indexOf('process.on("message"'));
      ok(!/process\.send/.test(listener),
        "…and never re-relays, so an invalidation cannot bounce between workers");
      ok(/function dropLocalGrantCache/.test(src),
        "the local drop is a named helper shared by both paths, not duplicated");

      const clusterSrc = decomment(read("server/cluster.ts"));
      ok(/msg\?\.type === "TENANT_GRANTS_INVALIDATE"/.test(clusterSrc),
        "the primary relays TENANT_GRANTS_INVALIDATE");
      const relay = clusterSrc.slice(
        clusterSrc.indexOf('msg?.type === "TENANT_GRANTS_INVALIDATE"'),
        clusterSrc.indexOf('msg?.type === "TENANT_GRANTS_INVALIDATE"') + 420);
      ok(/w\.process\.pid !== worker\.process\.pid/.test(relay),
        "…to every OTHER worker, excluding the origin that already dropped it");
    }

    console.log("\n=== EX84-005: the TTL is a backstop, not the mechanism ===");
    {
      const src = decomment(read("server/tenantGrants.ts"));
      ok(/GRANT_CACHE_TTL_MS\s*=\s*30_000/.test(src),
        "the 30s TTL still exists (a worker that missed the message still recovers)");
      // Ground truth rather than a pinned copy: the TTL must still be the
      // expiry test inside the lookup, so the backstop is wired, not merely declared.
      ok(/Date\.now\(\)\s*-\s*cached\.at\s*<\s*GRANT_CACHE_TTL_MS/.test(src),
        "…and it is still the expiry check in getGrantedTenantIds, not a dead constant");
    }

    // ── Behavioural run over REAL cluster IPC ────────────────────────────────
    console.log("\n=== EX84-005: a revoked grant dies on EVERY worker, at once ===");

    const { db } = await import("../server/db.ts");
    const { sql } = await import("drizzle-orm");

    // FK order: tenants and users before the grant, and the reverse on cleanup.
    //
    // Both tenants are seeded here rather than assuming one exists. The first
    // version gave the user tenant_id 'default', which passes locally — the
    // sandbox boots the server once, and that seeds 'default' — and fails in CI
    // against a schema-only database with
    //   users_tenant_id_tenants_id_fk / Key (tenant_id)=(default) is not present.
    // A gate must carry its own fixtures; borrowing a row some other process
    // happens to create is how a test passes on one machine and not the next.
    const cleanup = async () => {
      await db.execute(sql`DELETE FROM user_tenant_grants WHERE user_id = ${GRANT_USER}`);
      await db.execute(sql`DELETE FROM users WHERE id = ${GRANT_USER}`);
      await db.execute(sql`DELETE FROM tenants WHERE id IN (${GRANT_TENANT}, ${GRANT_HOME_TENANT})`);
    };
    await cleanup();
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email)
      VALUES (${GRANT_TENANT}, 'B84 grant probe', 'b84-tenant@example.test')`);
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email)
      VALUES (${GRANT_HOME_TENANT}, 'B84 grant home', 'b84-home@example.test')`);
    await db.execute(sql`INSERT INTO users (id, email, role, tenant_id)
      VALUES (${GRANT_USER}, 'b84-grant@example.test', 'analyst', ${GRANT_HOME_TENANT})`);
    await db.execute(sql`INSERT INTO user_tenant_grants (user_id, tenant_id)
      VALUES (${GRANT_USER}, ${GRANT_TENANT})`);

    const fork = (role: string) => cluster.fork({ ROLE: role, NODE_OPTIONS: process.env.NODE_OPTIONS ?? "" });
    const answers: Record<string, boolean> = {};
    let ready = 0, revoked = false;

    // The primary's forwarding rule, applied here exactly as cluster.ts does it.
    cluster.on("message", (worker, msg: any) => {
      if (msg?.type === "TENANT_GRANTS_INVALIDATE") {
        for (const id in cluster.workers) {
          const w = cluster.workers[id];
          if (w && w.process.pid !== worker.process.pid) { try { w.send(msg); } catch { /* dying */ } }
        }
        return;
      }
      if (msg?.type === "READY") ready++;
      if (msg?.type === "REVOKED") revoked = true;
      if (msg?.type === "ANSWER") answers[msg.role] = msg.may;
    });

    const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
    const until = async (p: () => boolean, ms = 20000) => {
      const t0 = Date.now();
      while (!p() && Date.now() - t0 < ms) await wait(50);
      return p();
    };
    const askAll = async () => {
      for (const k of Object.keys(answers)) delete answers[k];
      for (const id in cluster.workers) { try { cluster.workers[id]?.send({ type: "ASK" }); } catch {} }
      await until(() => Object.keys(answers).length === 2);
      return { ...answers };
    };

    fork("origin");   // the worker that will serve the revoke
    fork("sibling");  // the worker that used to keep answering yes
    await until(() => ready === 2);

    // 1. Both workers see the grant, and both now hold it in cache.
    const before = await askAll();
    ok(before.origin === true && before.sibling === true,
      `both workers grant access while the row exists (origin=${before.origin}, sibling=${before.sibling})`);

    // 2. The grant is revoked in the database…
    await db.execute(sql`DELETE FROM user_tenant_grants
      WHERE user_id = ${GRANT_USER} AND tenant_id = ${GRANT_TENANT}`);

    // …and WITHOUT any invalidation both are still answering from cache. This
    // is what makes the assertion below meaningful rather than vacuous: it
    // proves the cache is genuinely in the way, so a passing result after the
    // invalidation cannot be a database read that would have succeeded anyway.
    const stale = await askAll();
    ok(stale.origin === true && stale.sibling === true,
      `the cache really is in the way — both still say yes on the deleted row (origin=${stale.origin}, sibling=${stale.sibling})`);

    // 3. The revoke lands on ONE worker, as a real request would.
    cluster.workers[Object.keys(cluster.workers)[0] as any]?.send({ type: "REVOKE_LOCALLY" });
    await until(() => revoked);
    await wait(300); // let the fan-out land

    const after = await askAll();
    ok(after.origin === false,
      `the worker that served the revoke denies access (origin=${after.origin})`);
    ok(after.sibling === false,
      `THE OTHER WORKER DENIES ACCESS TOO — no 30s window (sibling=${after.sibling})`);

    for (const id in cluster.workers) cluster.workers[id]?.kill();
    await cleanup();

    // ── EX84-006 / EX84-007 — compliance evidence ────────────────────────────
    const { computeEndpointHardening, EVIDENCE_ROW_CAP } =
      await import("../server/endpointHardeningPosture.ts");

    const SOC2 = { SOC2: ["CC6.1"] };
    const emit = async (tenant: string, host: string, checkId: string, result: string,
                        opts: { reason?: string; agoMs?: number } = {}) => {
      const payload = JSON.stringify({
        policyId: "linux-baseline", checkId, title: `title of ${checkId}`, result,
        ...(opts.reason ? { reason: opts.reason } : {}), controls: SOC2,
      });
      await db.execute(sql`INSERT INTO security_logs
        (tenant_id, source, level, category, message, raw_payload, source_agent_id, timestamp)
        VALUES (${tenant}, 'agent', 'info', 'compliance-sca', 'sca',
                ${payload}::jsonb, ${host}, ${new Date(Date.now() - (opts.agoMs ?? 0))})`);
    };
    const mkTenant = async (id: string) => {
      await db.execute(sql`INSERT INTO tenants (id, name, contact_email)
        VALUES (${id}, 'b84 probe', 'b84@example.test') ON CONFLICT (id) DO NOTHING`);
    };

    console.log("\n=== EX84-006: a clean sweep with evidence missing is not `compliant` ===");
    const T6 = "b84-posture-" + Math.random().toString(36).slice(2, 8);
    await mkTenant(T6);
    // Two hosts pass the check; a third could not evaluate it at all.
    await emit(T6, "host-a", "ssh-root-login", "passed");
    await emit(T6, "host-b", "ssh-root-login", "passed");
    await emit(T6, "host-c", "ssh-root-login", "error", { reason: "sshd_config unreadable" });
    {
      const p: any = await computeEndpointHardening("SOC2", T6);
      const c = p.controls.find((x: any) => x.controlId === "CC6.1");
      ok(!!c && c.passRate === 100,
        `the pass rate over DECIDED results is still 100 (got ${c?.passRate})`);
      ok(!!c && c.hostsUnevaluated === 1,
        `…with the unevaluated host reported beside it (got ${c?.hostsUnevaluated})`);
      ok(!!c && c.status === "partial",
        `…and the status is PARTIAL, not compliant — the label now agrees with the evidence (got ${c?.status})`);
    }

    console.log("\n=== EX84-006: complete evidence still reads `compliant` ===");
    const T6B = "b84-posture-ok-" + Math.random().toString(36).slice(2, 8);
    await mkTenant(T6B);
    await emit(T6B, "host-a", "ssh-root-login", "passed");
    await emit(T6B, "host-b", "ssh-root-login", "passed");
    {
      const p: any = await computeEndpointHardening("SOC2", T6B);
      const c = p.controls.find((x: any) => x.controlId === "CC6.1");
      ok(!!c && c.status === "compliant",
        `a control with nothing unevaluated is still compliant — the fix does not just delete the label (got ${c?.status})`);
      ok(p.truncated === false,
        "…and a small evidence set is not flagged truncated");
    }

    console.log("\n=== EX84-007: the cap falls AFTER the de-duplication, not before ===");
    // The discriminator. One (host, check) pair carries more raw rows than the
    // whole cap, all of them the NEWEST rows; five other pairs are older. The
    // old code took the newest EVIDENCE_ROW_CAP raw rows and de-duplicated
    // afterwards, so it saw ONLY the noisy pair and silently lost the other
    // five. Reducing first sees all six regardless of how loud one host is.
    const T7 = "b84-cap-" + Math.random().toString(36).slice(2, 8);
    await mkTenant(T7);
    const noisy = JSON.stringify({
      policyId: "linux-baseline", checkId: "noisy-check", title: "noisy", result: "passed", controls: SOC2,
    });
    await db.execute(sql`
      INSERT INTO security_logs
        (tenant_id, source, level, category, message, raw_payload, source_agent_id, timestamp)
      SELECT ${T7}, 'agent', 'info', 'compliance-sca', 'sca', ${noisy}::jsonb, 'host-loud',
             NOW() - (g || ' seconds')::interval
        FROM generate_series(1, ${EVIDENCE_ROW_CAP + 50}) AS g`);
    for (const n of [1, 2, 3, 4, 5]) {
      await emit(T7, "host-quiet", `quiet-check-${n}`, "passed", { agoMs: 20 * 24 * 60 * 60 * 1000 });
    }
    {
      const p: any = await computeEndpointHardening("SOC2", T7);
      ok(p.totalResults === 6,
        `all six host/check pairs survive a single host shouting past the cap (got ${p.totalResults}; pre-fix this was 1)`);
      ok(p.truncated === false,
        "…and the reduced set is well under the cap, so nothing is flagged truncated");
    }

    console.log("\n=== EX84-007: an evidence set that IS over the cap says so ===");
    const T7B = "b84-cap-over-" + Math.random().toString(36).slice(2, 8);
    await mkTenant(T7B);
    // EVIDENCE_ROW_CAP + 1 DISTINCT (host, check) pairs — a genuinely oversized fleet.
    await db.execute(sql`
      INSERT INTO security_logs
        (tenant_id, source, level, category, message, raw_payload, source_agent_id, timestamp)
      SELECT ${T7B}, 'agent', 'info', 'compliance-sca', 'sca',
             jsonb_build_object('policyId','linux-baseline','checkId','chk-' || g,
                                'title','t','result','passed',
                                'controls', jsonb_build_object('SOC2', jsonb_build_array('CC6.1'))),
             'host-' || g, NOW()
        FROM generate_series(1, ${EVIDENCE_ROW_CAP + 1}) AS g`);
    {
      const p: any = await computeEndpointHardening("SOC2", T7B);
      ok(p.truncated === true,
        "an oversized evidence set is reported as truncated rather than quietly cut");
      ok(/EVIDENCE TRUNCATED/.test(p.caveat),
        "…and the caveat carried into the exported artifact says so in words");
    }

    for (const t of [T6, T6B, T7, T7B]) {
      await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${t}`);
      await db.execute(sql`DELETE FROM tenants WHERE id = ${t}`);
    }

    console.log("\n=== EX84-003: an unmatched syslog sender is trusted by network, not by default ===");
    {
      const trust: any = await import("../server/syslogSourceTrust.ts");
      // Accepted: the private/reserved space a collector actually lives in.
      for (const ip of ["10.1.2.3", "192.168.4.5", "172.16.9.9", "127.0.0.1", "fd00::1", "169.254.1.1"]) {
        ok(trust.syslogSenderTrusted(ip) === true, `a collector at ${ip} still ingests without a Log Sources row`);
      }
      // Refused: the case an attacker can actually reach.
      for (const ip of ["8.8.8.8", "203.0.113.9", "2001:db8::1"]) {
        ok(trust.syslogSenderTrusted(ip) === false, `an unmatched sender at ${ip} is refused`);
      }
      ok(trust.syslogSenderTrusted("not-an-ip") === false,
        "an unparseable sender address is refused rather than trusted by accident");

      const src = decomment(read("server/syslogServer.ts"));
      ok(/syslogSenderTrusted\(sourceIp\)/.test(src),
        "the syslog path consults the trust policy for unmatched senders");
      // Loud, not silent — the property that makes this default safe to ship.
      ok(/untrustedSourceDropped/.test(src) && /noteUntrustedSyslogSender\(/.test(src),
        "…and a refusal is both counted and reported, never a silent drop");
      ok(/untrustedDropped=\$\{syslogDropStats\.untrustedSourceDropped\}/.test(src),
        "…with the counter surfaced in the periodic [Syslog diag] line an operator reads");
      // A configured source must never be subject to the network check.
      const check = src.slice(src.indexOf("syslogSenderTrusted(sourceIp)") - 200,
                              src.indexOf("syslogSenderTrusted(sourceIp)") + 60);
      ok(/!srcCfg\s*&&\s*!syslogSenderTrusted/.test(check),
        "a sender WITH a Log Sources row is authenticated by that row and skips the check");

      const inst = read("install.sh");
      ok(/SYSLOG_TRUSTED_NETWORKS/.test(inst) && /5514 is open/.test(inst),
        "install.sh warns that opening 5514 exposes it, and names the two ways to admit a sender");
    }

    console.log("\n=== EX84-004: one transport policy, obeyed by every GeoIP path ===");
    {
      // Behavioural: with no GEOIP_* env set, policy must refuse the call.
      const policy: any = await import("../server/geoProviderPolicy.ts");
      ok(policy.publicGeoFallbackEnabled() === false,
        "the public fallback is OFF by default — no local MaxMind means no geo, not a plaintext lookup");
      ok(policy.publicGeoUrl("8.8.8.8", "status,country") === null,
        "…so a caller asking for a URL is told there isn't one, rather than getting an http:// one");

      // No path may reach the provider except through the policy. This is the
      // assertion that would have caught the original defect: the switch existed
      // and two of the three call sites simply did not consult it.
      const callers = ["server/alertEnrichmentPipeline.ts", "server/ipReputationEngine.ts", "server/routes.ts"];
      for (const f of callers) {
        const src = decomment(read(f));
        ok(/publicGeoUrl\(/.test(src), `${f.split("/").pop()} builds its GeoIP URL through the shared policy`);
        ok(!/fetch\(\s*[`"']https?:\/\/ip-api\.com/.test(src),
          `…and has no hard-coded ip-api.com fetch of its own`);
      }
      const rep = decomment(read("server/ipReputationEngine.ts"));
      ok(!/process\.env\.GEOIP_PUBLIC_FALLBACK/.test(rep),
        "the reputation engine no longer re-reads the env var behind the policy's back");
    }

    console.log("\n=== EX84-002: reported as a live CI regression, already fixed ===");
    {
      const vf = read("tests/verdict-fidelity.test.ts");
      ok(/fortiweb-attack[\s\S]{0,120}parser:\s*"fortiweb-syslog"/.test(vf),
        "verdict-fidelity expects the vendor parser, not the kv-generic fallback the audit found");
      ok(!/fortiweb-attack[\s\S]{0,120}parser:\s*"kv-generic"/.test(vf),
        "…and the stale expectation is gone");
    }

    console.log(`\nb84-audit-findings: ${passed} passed, ${failed} failed`);
    if (failed) { console.log("\nFAILED:"); fails.forEach((f) => console.log(`  ✗ ${f}`)); }
    process.exit(failed ? 1 : 0);
  })().catch((e) => { console.error(e); process.exit(1); });
}
