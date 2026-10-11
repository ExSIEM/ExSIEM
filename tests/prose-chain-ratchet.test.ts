// ── The prose-chain count may shrink. It may not grow. ──────────────────────
//
// `npm run rules:prose` counts the rules whose every top-level branch is a
// multi-wildcard chain — `browser.*cookie.*steal`, `wannacry.*spread`,
// `known…C2…IP…connect`. A rule shaped like that assumes three things at once:
// that all the words appear, that they appear IN THAT ORDER, and that the
// product chose those words at all. Real records satisfy roughly none of it,
// which is why every rule rewritten in this repo over the last several releases
// had exactly this shape and was found one vendor line at a time.
//
// 354 rules carry it today. Failing the build on that number would mean a red
// build until all 354 are rewritten, and a gate nobody can satisfy is a gate
// somebody disables. So this is a RATCHET: it fails only when the number goes
// UP. Shrinking is work; not growing is a rule.
//
// When you rewrite a rule out of the class, lower BASELINE to the new number in
// the same commit. That is the only edit this file should ever need, and a
// commit that raises it is the one worth arguing about.
//
// Run: tsx tests/prose-chain-ratchet.test.ts
// DATABASE_URL must be SET for the library modules to import (any value; it is
// never dialled) — the count comes from source, not from a database.

import { execFileSync } from "child_process";

// The count as of this batch: 285 → 283. Two left the class and one was withdrawn, and
// the interesting one is a rule that was named for the right finding and asked the
// wrong source for it. `DMARC/SPF/DKIM Failure on Internal Domain Spoof` wanted
// `SPF.*fail.*corporate.*sender`; a mail gateway has no idea which domain is
// "corporate". The discriminator was inside the record all along — the From domain
// EQUALS the recipient domain, which a back-reference compares — so the rule that
// separates somebody impersonating this business from a supplier's misconfigured mail
// server needs no list of the customer's domains. Its sibling wanted a proxy to say
// `homograph`, when `xn--` is right there; the third wanted a string distance against
// domains this product does not hold, and had no observable half at all.
//
// Before that: 287 → 285. Two left the class, and two more went with
// them for a reason the audit cannot see: the library held FOUR rules for OAuth
// consent and TWO for token replay, and on eleven real Entra ID and Microsoft 365
// records two of the consent rules and both token rules fired on nothing. One wanted a
// judgement in English; the other wanted the literal string `OAuth`, which an Entra
// consent record does not contain at all — it writes `Consent to application` with the
// scopes in `ConsentAction.Permissions`. Requiring a vocabulary the vendor does not use
// is the same defect as requiring a conclusion it does not reach, and harder to see.
//
// Before that: 291 → 287. Four left the class, and the two headline
// rules are opposite failures of one kind — a pattern that looks like it reads a field
// and does not. `ModifySnapshotAttribute.*add.*userId` was satisfied by
// `sourceIPAddress` ("add") and `userIdentity` ("userId"), two fields present on EVERY
// CloudTrail record, so it fired on the envelope and on the revocation; while
// `AKIA[0-9A-Z]{16}` matched the key id AWS stamps on every API call, turning a plain
// `DescribeInstances` into two criticals. The other two asked for words no record
// carries: that a snapshot copy was "external", and that a key had been used from a
// "new" country.
//
// Before that: 294 → 291. Three left the class, all three because the
// rule asked a record to state a fact that exists only OUTSIDE the record: that an
// access was beyond a vendor's CONTRACT (no vendor register is ingested, and a
// contract is a document in somebody's drawer), and that a sign-in was AFTER HOURS
// (`ruleLogic.timeCondition` has no reader in the correlator, which is why
// `Off-Hours Access to Sensitive Systems` ships disabled). Two were renamed onto the
// half the record carries — an identity the log itself marks external taking data,
// and an administrator signing in to the finance system — and the third, six chains
// about an "anomaly" whose description said it existed to trigger a SOAR review, was
// withdrawn.
//
// Before that: 300 → 294. Six left the class, and five of those six
// were one finding written three times plus two questions this engine cannot answer:
// somebody being made an ADMINISTRATOR in a business application reached no rule at
// all across Confluence, Jira, Zendesk, GitHub and GitLab, while three prose rules
// claimed to cover it. A platform-neutral survivor reads all five records now.
//
// Before that: 306 → 300, and the pattern behind it is worth naming.
// Four of the six were THRESHOLD rules whose own regex demanded the conclusion the
// threshold exists to compute — "volume spike", "above baseline", "high volume POST",
// "beaconing detected" — so each could fire only on records that made it redundant.
// Two were fixed to count ordinary records; two were withdrawn, one of them because
// interval regularity is the finding and this engine has no inter-arrival analysis.
//
// Before that: 312 → 306. Six left the class — the phishing-delivery
// family. Three were rewritten onto what a mail gateway states (the subject line, the
// authentication result, the attachment type, a scanner's open-relay verdict) and
// three were withdrawn: two that were the same finding written twice, and one that
// asked a log to say a message had been written by a model.
//
// Before that: 316 → 312. Four left the class, three of them because
// a second condition was added to tell the attack from the remediation — a
// multi-condition rule is out of scope for this audit, which is the point, since two
// ANDed facts are what a rewrite looks like.
//
// Worth recording alongside the number: six critical prose-chain rules were probed
// against real records this batch and FIVE FIRED. The audit reports a SHAPE, and the
// shape is a lead rather than a verdict — `comsvcs.*dll.*MiniDump` and
// `Microsoft\.Insights.*DiagnosticSettings.*delete` happen to be chains of the exact
// artefacts a product writes. The defects found were different in kind: a rule that
// tested a registry path and never its VALUE, so it fired on the hardening, and one
// that read only the Safe Mode variant the crews do not use.
//
// Before that: one left the class — "DLP Policy Triggered - Credit
// Card Numbers in Email", five wildcard chains that fired on none of nine real DLP
// records from six vendors. It was not rewritten as a card rule, which would have
// duplicated one that works; it was moved onto the finding the same corpus showed
// nobody owned — the DLP block a human UNDOES.
//
// Before that, in 2.1355.0: two left the class — the first-time-country rule and
// the device-compliance rule, both rewritten from questions about HISTORY (which
// this engine keeps none of) onto the verdict the identity provider publishes — and
// one more prose rule was withdrawn as a duplicate of coverage that already works.
//
// Before that, in 2.1351.0: two left the class — the exposed-internal-service
// rule, rewritten from `internal.*service.*exposed.*internet` onto the Kubernetes
// audit record (once the parser stopped discarding the request spec), and the
// personal-accounts rule, rewritten onto the app-instance tag both proxies write.
//
// Before that, in 2.1349.0: two left the class — the data-store rule, rewritten
// from `cassandra.*no.*auth` onto the audit record that GRANTS anonymous access,
// and the database rule, rewritten from `database.*connection.*non-whitelisted`
// onto the peer address every server names when it accepts a connection.
//
// Before that, in 2.1347.0: one left the class — the git-exfiltration rule,
// rewritten from `github.*push.*sensitive` onto the audit records that state a
// repository has stopped being private.
//
// Before that, in 2.1345.0: one left the class — the exposed-management-
// interface rule, rewritten from `mgmt.*interface.*public.*ip` onto six vendors'
// spellings of an administrative login plus a test on the peer address — and one
// more prose rule was withdrawn as a duplicate of a rule that fires.
//
// Before that, in 2.1343.0: one left the class — the retired-credential rule,
// rewritten from `contractor.*account.*expired.*active` onto the status codes a
// platform actually writes — and two more prose rules were withdrawn because
// their premise was a fact no log carries: who had resigned, and who was on a
// disciplinary process.
//
// Before that, in 2.1338.0: the tenant-wide auto-forward switch and the
// anti-forensics tool list, both rewritten onto evidence, and one prose rule
// withdrawn as a duplicate.
//
// Before that, in 2.1335.0: the malicious browser
// extension install and the USB mass-storage transfer, both rewritten onto
// evidence — and "Browser Extension Persistence Installation", a third prose
// rule, was withdrawn outright rather than rewritten.
const BASELINE = 283;

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, what: string) {
  if (cond) { passed++; console.log(`  ✓ ${what}`); }
  else { failed++; fails.push(what); console.log(`  ✗ FAIL: ${what}`); }
}

const out = execFileSync("npx", ["tsx", "tools/rule-prose-chain-audit.mjs", "--json"],
  { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });
// Anchored on the report's own first key, not on the first `{` in the stream:
// importing the pipeline prints startup lines that themselves contain JSON, and
// slicing from the first brace parsed a logger message instead of the report.
const marker = out.lastIndexOf('{\n  "total"');
if (marker < 0) { console.error("the audit printed no JSON report:\n" + out.slice(-800)); process.exit(2); }
const report = JSON.parse(out.slice(marker));

// The audit refuses below 200 rules rather than reporting a zero it has not
// earned; if that floor ever moved, this ratchet would pass on an empty library.
ok(report.total >= 200,
  `the library loaded, so the count below means something  [${report.total} rules]`);

ok(report.prose <= BASELINE,
  `prose chains did not grow  [${report.prose} vs baseline ${BASELINE}]`);

if (report.prose < BASELINE) {
  console.log(`\n  ${BASELINE - report.prose} rule(s) left the class since the baseline was set.`);
  console.log(`  Lower BASELINE in this file to ${report.prose} in the same commit.`);
}

// The audit must keep skipping multi-condition rules, or a rewrite — which
// produces exactly that shape — would be counted as the defect it fixes and the
// ratchet would fight the work it exists to encourage.
{
  const src = execFileSync("cat", ["tools/rule-prose-chain-audit.mjs"], { encoding: "utf8" });
  ok(/pos\.length !== 1\) continue/.test(src),
    "…and a rule with SEVERAL conditions is still out of scope, because two ANDed facts are what a rewrite looks like");
  ok(/bs\.length < 2\) continue/.test(src),
    "…and a single-branch pattern is out of scope, because an alternation of one is not a chain");
  // The count must be a property of the repository, not of a database. The
  // first version read the pipeline's compiled snapshot: 354 in the session
  // that set the baseline (1,332 rules in its database), 357 in the next one
  // (1,340 rules, none of them new), and a crash in the CI job, which has no
  // database. The seeder's modules are the shipped library.
  ok(!/realtimePipeline/.test(src) && /resolveRuleLibrary\(OUT_OF_BOX_RULES/.test(src),
    "…and the library is read from source (outOfBoxRules/cloud/AI), not from whichever database is reachable");
}

console.log(`\nprose-chain ratchet: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:\n  - " + fails.join("\n  - "));
  console.log("\nA rule was added whose every branch is a wildcard prose chain. Read");
  console.log("`npm run rules:prose` — the new rule is in that list. Write it against");
  console.log("what the product records instead, or say in the commit why this one");
  console.log("genuinely needs the log to state the conclusion.");
  process.exit(1);
}
console.log("The library is not getting proser.");
