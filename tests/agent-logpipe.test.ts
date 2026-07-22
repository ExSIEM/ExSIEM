/**
 * Agent edge-log-pipeline tests
 *
 * Exercises agent/exsiem-logpipe.js — the pure, injectable drop/sample/redact/
 * enrich engine that runs inside enqueue() before events ship — with an
 * injected clock so no real timers are touched:
 *  - match by source / category / level / messageRegex / field-regex
 *  - deterministic sampling: same key → same decision; ~rate over many keys;
 *    rate=0 drops all; rate=1 keeps all
 *  - redaction: built-in sets (email/ipv4/credit-card/jwt/aws-key/secret) +
 *    custom regex; masks message + string metadata; non-string fields untouched
 *  - enrich: tags/fields added; existing keys not clobbered unless overwrite
 *  - rule ordering + drop / sampled-out short-circuit
 *  - FAIL-OPEN: a throwing rule leaves the event unchanged; garbage rules are
 *    rejected at load, not crashed on
 *  - agent-own-event bypass (health signals never filtered)
 *  - stats counting + bounded rule cap
 *
 * Same standalone style as tests/agent-threatscan.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createLogPipeline,
  validatePipelineRule,
  isAgentOwnEvent,
  sampleKeep,
  fnv1a,
  BUILTIN_REDACTION_NAMES,
} = requireCjs("../agent/exsiem-logpipe.js");

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

function ev(over: any = {}) {
  return { message: "hello world", source: "app", level: "info", category: "endpoint", metadata: {}, ...over };
}

function main() {
  // ── Match dimensions ────────────────────────────────────────────────────────
  section("Match: drop by each dimension");
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "d", match: { source: "nginx" }, action: { type: "drop" } }] });
    assert(p.applyPipeline(ev({ source: "nginx" })) === null, "drop by source matches");
    assert(p.applyPipeline(ev({ source: "app" })) !== null, "drop by source misses other source");
  }
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "d", match: { category: "web" }, action: { type: "drop" } }] });
    assert(p.applyPipeline(ev({ category: "web" })) === null, "drop by category");
  }
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "d", match: { level: "debug" }, action: { type: "drop" } }] });
    assert(p.applyPipeline(ev({ level: "debug" })) === null, "drop by level");
    assert(p.applyPipeline(ev({ level: "error" })) !== null, "keeps non-debug");
  }
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "d", match: { messageRegex: "health(check)?" }, action: { type: "drop" } }] });
    assert(p.applyPipeline(ev({ message: "GET /healthcheck 200" })) === null, "drop by messageRegex");
    assert(p.applyPipeline(ev({ message: "GET /login 200" })) !== null, "keeps non-matching message");
  }
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "d", match: { field: { name: "path", regex: "^/ping$" } }, action: { type: "drop" } }] });
    assert(p.applyPipeline(ev({ metadata: { path: "/ping" } })) === null, "drop by field regex");
    assert(p.applyPipeline(ev({ metadata: { path: "/api" } })) !== null, "keeps non-matching field");
    assert(p.applyPipeline(ev({ metadata: {} })) !== null, "missing field does not match");
  }
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "all", match: {}, action: { type: "drop" } }] });
    assert(p.applyPipeline(ev()) === null, "empty match = matches all");
  }

  // ── Deterministic sampling ──────────────────────────────────────────────────
  section("Deterministic sampling");
  {
    const a = sampleKeep({ message: "x", source: "s" }, 0.5);
    const b = sampleKeep({ message: "x", source: "s" }, 0.5);
    assert(a === b, "same key → same keep/drop decision");
    assert(typeof fnv1a("abc") === "number" && fnv1a("abc") === fnv1a("abc"), "fnv1a stable");
    assert([0, 1, 2, 3].every((i) => !sampleKeep({ message: "k" + i, source: "s" }, 0)), "rate=0 drops all");
    assert([0, 1, 2, 3].every((i) => sampleKeep({ message: "k" + i, source: "s" }, 1)), "rate=1 keeps all");
    let keep = 0;
    const N = 5000;
    for (let i = 0; i < N; i++) if (sampleKeep({ message: "req-" + i, source: "nginx" }, 0.3)) keep++;
    const frac = keep / N;
    assert(frac > 0.26 && frac < 0.34, `~rate over many keys (got ${frac.toFixed(3)} for 0.3)`);
  }
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "s", match: { source: "nginx" }, action: { type: "sample", rate: 0 } }] });
    assert(p.applyPipeline(ev({ source: "nginx" })) === null, "sample rate=0 drops matching event");
    assert(p.applyPipeline(ev({ source: "app" })) !== null, "sample leaves non-matching event");
    assert(p.getStats().sampledOut === 1, "sampled-out counted");
  }

  // ── Redaction ───────────────────────────────────────────────────────────────
  section("Redaction");
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "r", action: { type: "redact", patterns: ["email", "aws-key", "secret"] } }] });
    const e = ev({ message: "u=bob@acme.com key=AKIAIOSFODNN7EXAMPLE password=hunter2", metadata: { email: "c@d.com", count: 5, note: "no secrets here" } });
    const out = p.applyPipeline(e);
    assert(out.message.indexOf("bob@acme.com") === -1, "email masked in message");
    assert(out.message.indexOf("AKIAIOSFODNN7EXAMPLE") === -1, "aws key masked in message");
    assert(/password=\*\*\*/.test(out.message), "secret assignment masks value, keeps key");
    assert(out.metadata.email === "***", "string metadata field redacted");
    assert(out.metadata.count === 5, "non-string metadata untouched");
    assert(out.metadata.note === "no secrets here", "non-matching string metadata unchanged");
    assert(p.getStats().redacted === 1, "redacted counted");
  }
  {
    // Bearer/scheme-prefixed and JSON-quoted credentials must have the VALUE
    // masked, not just the scheme keyword — a leaked JWT is the whole secret.
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "r", action: { type: "redact", patterns: ["secret"] } }] });
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.abc123SIGNATURE";
    const out = p.applyPipeline(ev({ message: `GET /x Authorization: Bearer ${jwt} done` }));
    assert(out.message.indexOf(jwt) === -1, "bearer JWT value masked, not just the scheme word");
    const out2 = p.applyPipeline(ev({ message: `body {"password":"hunter2","user":"bob"}` }));
    assert(out2.message.indexOf("hunter2") === -1, "JSON-quoted password value masked");
    assert(out2.message.indexOf("bob") !== -1, "adjacent non-secret JSON fields preserved");
  }
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "r", action: { type: "redact", patterns: ["\\bSSN-\\d{9}\\b"], replacement: "[redacted]" } }] });
    const out = p.applyPipeline(ev({ message: "user SSN-123456789 flagged" }));
    assert(out.message === "user [redacted] flagged", "custom regex + custom replacement");
  }
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "r", action: { type: "redact", patterns: ["credit-card", "jwt", "ipv4"] } }] });
    const out = p.applyPipeline(ev({ message: "card 4111 1111 1111 1111 ip 10.0.0.5 tok eyJhbGc.eyJzdWI.sIg" }));
    assert(out.message.indexOf("4111 1111 1111 1111") === -1, "credit-card masked");
    assert(out.message.indexOf("10.0.0.5") === -1, "ipv4 masked");
    assert(out.message.indexOf("eyJhbGc") === -1, "jwt masked");
    assert(BUILTIN_REDACTION_NAMES.length >= 6, "built-in redaction sets exported");
  }

  // ── Enrich ──────────────────────────────────────────────────────────────────
  section("Enrich");
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "e", action: { type: "enrich", tags: { environment: "prod" }, fields: { dc: "us-east" } } }] });
    const out = p.applyPipeline(ev({ metadata: { existing: 1 } }));
    assert(out.metadata.tags.environment === "prod", "tag added under metadata.tags");
    assert(out.metadata.dc === "us-east", "field added to metadata");
    assert(out.metadata.existing === 1, "existing metadata preserved");
    assert(p.getStats().enriched === 1, "enriched counted");
  }
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "e", action: { type: "enrich", fields: { dc: "new" } } }] });
    const out = p.applyPipeline(ev({ metadata: { dc: "old" } }));
    assert(out.metadata.dc === "old", "existing field NOT clobbered without overwrite");
  }
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "e", action: { type: "enrich", fields: { dc: "new" }, overwrite: true } }] });
    const out = p.applyPipeline(ev({ metadata: { dc: "old" } }));
    assert(out.metadata.dc === "new", "overwrite=true replaces existing field");
  }

  // ── Ordering + short-circuit ────────────────────────────────────────────────
  section("Rule ordering + short-circuit");
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [
      { id: "redact-first", action: { type: "redact", patterns: ["email"] } },
      { id: "then-enrich", action: { type: "enrich", tags: { seen: "yes" } } },
      { id: "drop-debug", match: { level: "debug" }, action: { type: "drop" } },
    ] });
    const kept = p.applyPipeline(ev({ message: "x a@b.com", level: "info" }));
    assert(kept && kept.message.indexOf("a@b.com") === -1 && kept.metadata.tags.seen === "yes", "redact then enrich both applied when not dropped");
    // A drop earlier short-circuits later rules (no enrich after drop).
    const p2 = createLogPipeline();
    p2.load({ logPipelineRules: [
      { id: "drop", match: { source: "noise" }, action: { type: "drop" } },
      { id: "enrich", action: { type: "enrich", tags: { seen: "yes" } } },
    ] });
    assert(p2.applyPipeline(ev({ source: "noise" })) === null, "drop short-circuits remaining rules");
  }

  // ── Fail-open ───────────────────────────────────────────────────────────────
  section("Fail-open");
  {
    // A rule whose field getter throws at match time must not lose the event.
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "boom", match: { field: { name: "boom", regex: "." } }, action: { type: "drop" } }] });
    const e: any = ev({ message: "keepme", metadata: {} });
    Object.defineProperty(e.metadata, "boom", { get() { throw new Error("nope"); }, enumerable: true });
    const out = p.applyPipeline(e);
    assert(out !== null && out.message === "keepme", "throwing rule → event passes through unchanged (fail-open)");
    assert(p.getStats().errors === 1, "engine error counted");
  }
  {
    // Garbage rules are rejected at load (validated), not crashed on.
    const p = createLogPipeline();
    const summary = p.load({ logPipelineRules: [
      { id: "bad-regex", match: { messageRegex: "(" }, action: { type: "drop" } },
      42,
      { id: "no-action" },
      { id: "bad-action", action: { type: "explode" } },
      { id: "ok", action: { type: "drop" } },
    ] });
    assert(summary.ruleCount === 1 && summary.warnings.length >= 3, "garbage rules skipped with warnings, valid one loaded");
    assert(!validatePipelineRule({ id: "x", action: { type: "sample", rate: 2 } }).ok, "validator rejects rate out of range");
    assert(!validatePipelineRule({ id: "x", action: { type: "redact", patterns: [] } }).ok, "validator rejects empty redact patterns");
    assert(validatePipelineRule({ id: "x", action: { type: "enrich", tags: { a: "b" } } }).ok, "validator accepts a good enrich rule");
    assert(!validatePipelineRule({ action: { type: "drop" } }).ok, "validator requires id");
  }
  {
    // ReDoS guard: a compilable but catastrophic pattern from a malicious/MITM
    // server must be rejected at load (would freeze the agent's event loop),
    // including the polynomial/overlap classes the earlier heuristic missed.
    const p = createLogPipeline();
    const evil = ["(a+)+$", "(\\d+)*$", ".*a.*a.*b", "\\d+\\d+\\d+x", "[a-z]+[a-z]+x", ".*.*.*z"];
    for (const rx of evil) {
      assert(!validatePipelineRule({ id: "e", match: { messageRegex: rx }, action: { type: "drop" } }).ok, `agent rejects ReDoS messageRegex: ${rx}`);
      assert(!validatePipelineRule({ id: "e", action: { type: "redact", patterns: [rx] } }).ok, `agent rejects ReDoS redact pattern: ${rx}`);
    }
    // Legit patterns (incl. \s*[class]+) still load.
    for (const rx of ["user=(\\w+)", "token[:=]\\s*[A-Za-z0-9._-]+", "password=\\S+"]) {
      assert(validatePipelineRule({ id: "g", match: { messageRegex: rx }, action: { type: "drop" } }).ok, `agent accepts legit regex: ${rx}`);
    }
    // A ReDoS rule mixed into a load is skipped, valid siblings survive.
    const summary = p.load({ logPipelineRules: [
      { id: "redos", match: { messageRegex: "(a+)+$" }, action: { type: "drop" } },
      { id: "fine", action: { type: "drop" }, match: { source: "nginx" } },
    ] });
    assert(summary.ruleCount === 1, "agent load skips the ReDoS rule, keeps the valid one");
  }

  // ── Agent-own bypass ────────────────────────────────────────────────────────
  section("Agent-own-event bypass");
  {
    const p = createLogPipeline();
    p.load({ logPipelineRules: [{ id: "dropall", match: {}, action: { type: "drop" } }] });
    // Even a match-all drop must NOT touch the agent's own events.
    assert(p.applyPipeline({ source: "agent-queue", category: "agent-health", message: "spool", metadata: {} }) !== null, "agent-queue health event bypasses drop-all");
    assert(p.applyPipeline({ source: "agent-selfprotect", message: "tamper", metadata: {} }) !== null, "self-protect event bypasses");
    assert(p.applyPipeline({ source: "live-query", message: "rows", metadata: {} }) !== null, "live-query event bypasses");
    assert(isAgentOwnEvent({ source: "agent-upgrade" }) && isAgentOwnEvent({ category: "agent-health" }), "isAgentOwnEvent recognizes own signals");
    assert(!isAgentOwnEvent({ source: "nginx", category: "web" }), "collected events are not treated as agent-own");
    assert(p.getStats().bypassed >= 3, "bypassed events counted");
  }

  // ── Bounded rule cap ────────────────────────────────────────────────────────
  section("Bounded rule cap");
  {
    const p = createLogPipeline({ maxRules: 5 });
    const many = [];
    for (let i = 0; i < 50; i++) many.push({ id: "r" + i, action: { type: "enrich", tags: { i: String(i) } } });
    const summary = p.load({ logPipelineRules: many });
    assert(summary.ruleCount === 5, "rule set truncated at cap");
    assert(summary.warnings.some((w: string) => /truncated/.test(w)), "truncation warned");
  }

  // ── Passthrough default ─────────────────────────────────────────────────────
  section("Passthrough when no rules");
  {
    const p = createLogPipeline();
    const e = ev();
    assert(p.applyPipeline(e) === e && !p.isActive(), "no rules loaded → passthrough, isActive false");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Agent log-pipeline tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════\n");
  if (failed > 0) {
    console.log("Failures:\n" + failures.map((f) => `  - ${f}`).join("\n"));
    process.exit(1);
  }
  console.log("✅ All agent log-pipeline tests passed!");
}

main();
