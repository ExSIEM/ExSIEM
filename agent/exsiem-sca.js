/**
 * ExSIEM Configuration Assessment (SCA) interpreter.
 *
 * Evaluates small, declarative JSON policy files against the local host and
 * reports a pass/fail/error/not_applicable result per check. Policy content
 * lives in sca-policies/ next to this file — see agent/README.md for the format.
 *
 * Zero dependencies (no npm packages, JSON instead of a hand-rolled YAML
 * parser) so this ships alongside exsiem-agent.js with nothing to install.
 *
 * WHY RULES ARE TRI-STATE. Every rule used to be a boolean, and every failure
 * to evaluate one — command not found, permission denied, a Linux policy
 * running on Windows — was caught and returned as `false`. Combined with
 * `condition: "none"` (which passes when every rule is false) that turned "I
 * could not check this" into "this host is compliant". A Windows host handed
 * the Linux baseline reported /etc/shadow permissions, telnet, and the log
 * directory as PASSED while having none of those controls.
 *
 * So a rule now returns true, false, or null, where null means UNEVALUATABLE —
 * the check could not be performed, which is not the same as the check failing.
 * A definitive answer still short-circuits (one true satisfies `any`; one true
 * fails `none`), but an otherwise-undecided check whose rules could not run
 * reports "error" and carries the reason. An unevaluatable check can never
 * report passed.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const fs = require("fs");
const { execSync } = require("child_process");

// Rule mini-language, one string per rule:
//   f:<path>                 — file exists
//   f:<path> -> r:<regex>    — file content matches regex (multiline)
//   d:<path>                 — directory exists
//   p:<name>                 — a running process's command line contains <name>
//   c:<command> -> r:<regex> — command output matches regex
function parseRule(rule) {
  const arrowIdx = rule.indexOf("->");
  const left = (arrowIdx === -1 ? rule : rule.slice(0, arrowIdx)).trim();
  const right = arrowIdx === -1 ? null : rule.slice(arrowIdx + 2).trim();
  const pattern = right && right.startsWith("r:") ? right.slice(2).trim() : right;
  const type = left.charAt(0);
  const target = left.slice(2).trim(); // strip the "x:" prefix
  return { type, target, pattern };
}

// A rule outcome. `value` is true/false for a definitive answer, or null when
// the rule could not be evaluated at all — in which case `reason` says why.
function decided(value) { return { value, reason: null }; }
function undecided(reason) { return { value: null, reason }; }

// opts.listProcesses: () => Array<{pid, cmd}> — injected by the caller
// (exsiem-agent.js) so this module doesn't need its own ps/tasklist logic
// or a require() cycle back into the main agent file.
function evaluateRuleDetailed(rule, opts) {
  const { type, target, pattern } = parseRule(rule);
  switch (type) {
    case "f":
    case "d": {
      // Existence is a real answer: a file that genuinely is not there is a
      // false rule, not an unevaluatable one. Only an access error is undecided.
      let stat;
      try {
        if (!fs.existsSync(target)) return decided(false);
        stat = fs.statSync(target);
      } catch (e) {
        return undecided(`cannot stat ${target}: ${e.code || e.message}`);
      }
      if (type === "d") return decided(stat.isDirectory());
      if (!stat.isFile()) return decided(false);
      if (!pattern) return decided(true);
      let content;
      try {
        content = fs.readFileSync(target, "utf8");
      } catch (e) {
        // The file exists but we cannot read it — typically EACCES when the
        // agent is not running as root. Reporting that as "does not match" is
        // exactly the lie this module is here to stop telling.
        return undecided(`cannot read ${target}: ${e.code || e.message}`);
      }
      return decided(safeRegexTest(pattern, content));
    }
    case "p": {
      if (!opts || typeof opts.listProcesses !== "function") {
        return undecided("no process lister available");
      }
      let processes;
      try {
        processes = opts.listProcesses();
      } catch (e) {
        return undecided(`process list failed: ${e.message}`);
      }
      if (!Array.isArray(processes)) return undecided("process list unavailable");
      // An empty list means the enumeration produced nothing — on a running
      // host that is not credible, and treating it as "the process is absent"
      // would pass every `none`-conditioned service check.
      if (processes.length === 0) return undecided("process list was empty");
      const needle = target.toLowerCase();
      return decided(processes.some((proc) => proc.cmd && proc.cmd.toLowerCase().includes(needle)));
    }
    case "c": {
      let out;
      try {
        out = execSync(target, { encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"] });
      } catch (e) {
        // A command that ran and exited non-zero can still have said something
        // useful on stdout (grep, yum check-update), so judge that output. A
        // command that produced NOTHING did not run — missing binary, wrong
        // platform, timeout — and the rule is undecided rather than false.
        const partial = e && typeof e.stdout === "string" ? e.stdout : "";
        if (!partial) {
          const why = e && e.signal ? `timed out (${e.signal})` : (e && e.code) || `exit ${e && e.status}`;
          return undecided(`command produced no output: ${target} (${why})`);
        }
        out = partial;
      }
      return decided(pattern ? safeRegexTest(pattern, out) : true);
    }
    default:
      return undecided(`unknown rule type "${type}"`);
  }
}

// A malformed pattern in a policy file is an authoring error, not a host
// finding — it must not read as "the host does not comply".
function safeRegexTest(pattern, text) {
  try {
    return new RegExp(pattern, "m").test(text);
  } catch {
    return null;
  }
}

// Back-compatible boolean form. Anything that could not be evaluated reads as
// false here, so callers that need the distinction must use the detailed form.
function evaluateRule(rule, opts) {
  const r = evaluateRuleDetailed(rule, opts);
  return r.value === true;
}

// Definitive answers short-circuit; only an otherwise-undecided check is an
// error. `all` is failed by one false, `any` is passed by one true, and `none`
// is failed by one true — in each case the unevaluated rules cannot change it.
function evaluateCondition(condition, results) {
  const values = results.map((r) => (r && typeof r === "object" && "value" in r ? r.value : r === true ? true : r === false ? false : null));
  const hasUnknown = values.some((v) => v === null);
  switch (condition) {
    case "any":
      if (values.some((v) => v === true)) return "passed";
      return hasUnknown ? "error" : "failed";
    case "none":
      if (values.some((v) => v === true)) return "failed";
      return hasUnknown ? "error" : "passed";
    case "all":
    default:
      if (values.some((v) => v === false)) return "failed";
      return hasUnknown ? "error" : "passed";
  }
}

function runScaPolicy(policy, opts) {
  const results = [];
  for (const check of policy.checks || []) {
    if (!check.rules || check.rules.length === 0) {
      results.push({ checkId: check.id, title: check.title, result: "not_applicable", reason: "no rules defined", controls: check.controls || null });
      continue;
    }
    const ruleResults = check.rules.map((rule) => evaluateRuleDetailed(rule, opts));
    const result = evaluateCondition(check.condition, ruleResults);
    const reason = result === "error"
      ? ruleResults.filter((r) => r.value === null).map((r) => r.reason).filter(Boolean).join("; ") || "could not be evaluated"
      : null;
    results.push({ checkId: check.id, title: check.title, result, reason, controls: check.controls || null });
  }
  return { policyId: policy.id, policyTitle: policy.title, results };
}

function loadPolicyFile(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

module.exports = {
  runScaPolicy, loadPolicyFile,
  evaluateRule, evaluateRuleDetailed, evaluateCondition, parseRule,
};
