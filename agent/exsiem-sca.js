/**
 * ExSIEM Configuration Assessment (SCA) interpreter.
 *
 * Evaluates small, declarative JSON policy files against the local host and
 * reports a pass/fail/not_applicable result per check. Policy content lives
 * in sca-policies/ next to this file — see agent/README.md for the format.
 *
 * Zero dependencies (no npm packages, JSON instead of a hand-rolled YAML
 * parser) so this ships alongside exsiem-agent.js with nothing to install.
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

// opts.listProcesses: () => Array<{pid, cmd}> — injected by the caller
// (exsiem-agent.js) so this module doesn't need its own ps/tasklist logic
// or a require() cycle back into the main agent file.
function evaluateRule(rule, opts) {
  const { type, target, pattern } = parseRule(rule);
  try {
    switch (type) {
      case "f": {
        if (!fs.existsSync(target) || !fs.statSync(target).isFile()) return false;
        if (!pattern) return true;
        return new RegExp(pattern, "m").test(fs.readFileSync(target, "utf8"));
      }
      case "d":
        return fs.existsSync(target) && fs.statSync(target).isDirectory();
      case "p": {
        const processes = (opts && opts.listProcesses) ? opts.listProcesses() : [];
        const needle = target.toLowerCase();
        return processes.some((proc) => proc.cmd && proc.cmd.toLowerCase().includes(needle));
      }
      case "c": {
        const out = execSync(target, { encoding: "utf8", timeout: 5000 });
        return pattern ? new RegExp(pattern, "m").test(out) : true;
      }
      default:
        return false;
    }
  } catch {
    // Missing file, unreadable path, command not found, etc. — treat as a
    // failed/false rule rather than throwing, same defensive style as the
    // rest of the agent's collectors.
    return false;
  }
}

function evaluateCondition(condition, results) {
  switch (condition) {
    case "any": return results.some(Boolean);
    case "none": return results.every((r) => !r);
    case "all":
    default: return results.every(Boolean);
  }
}

function runScaPolicy(policy, opts) {
  const results = [];
  for (const check of policy.checks || []) {
    if (!check.rules || check.rules.length === 0) {
      results.push({ checkId: check.id, title: check.title, result: "not_applicable" });
      continue;
    }
    const ruleResults = check.rules.map((rule) => evaluateRule(rule, opts));
    const passed = evaluateCondition(check.condition, ruleResults);
    results.push({ checkId: check.id, title: check.title, result: passed ? "passed" : "failed" });
  }
  return { policyId: policy.id, policyTitle: policy.title, results };
}

function loadPolicyFile(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

module.exports = { runScaPolicy, loadPolicyFile, evaluateRule, evaluateCondition, parseRule };
