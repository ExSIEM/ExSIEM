/**
 * Regression: the Observability page reported a 100% AI success rate that no
 * request had ever produced, and the health score punished AI-less installs.
 *
 * DEFECT A (server/enterpriseRoutes.ts, GET /api/enterprise/observability):
 *   successRate: aiStats.totalRequests > 0 ? (...).toFixed(1) : '100'
 * Zero requests — the rate is unmeasured — was reported as the string '100',
 * and the client compounded it with `successRate || "100"`. The card then read
 * "AI SUCCESS RATE 100% — 4/4 models healthy" on an install whose only enabled
 * "models" were leftover mock rows and which had never made a single request.
 *
 * DEFECT B (same file, health score):
 *   if (aiStats.healthyModels === 0) score -= 30;
 * An install with NO AI models configured — a legitimate configuration — lost
 * 30 health points for a fault it could not have.
 *
 * FIX: successRate is null until at least one request exists; the card renders
 * an em dash with "No AI requests yet" / "No AI models configured"; the health
 * deduction applies only when models are configured but none are healthy.
 *
 * Run:
 *   npx tsx tests/observability-unmeasured-ai-rate.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const server = readFileSync(join(here, "..", "server", "enterpriseRoutes.ts"), "utf8");
const page = readFileSync(join(here, "..", "client", "src", "pages", "observability.tsx"), "utf8");

const stripComments = (s: string) =>
  s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "").replace(/\{\/\*[\s\S]*?\*\/\}/g, "");
const serverCode = stripComments(server);
const pageCode = stripComments(page);

// ── DEFECT A ────────────────────────────────────────────────────────────────
ok(!/:\s*'100'/.test(serverCode),
  "the server no longer substitutes the literal '100' for an unmeasured success rate");
ok(/successRate: aiStats\.totalRequests > 0\s*\?[\s\S]{0,120}?:\s*null/.test(serverCode),
  "successRate is null until at least one request has been made");
ok(!/successRate \|\| "100"/.test(pageCode),
  "the client fallback that rendered 100% is gone");
ok(/successRate == null \? "—"/.test(pageCode),
  "an unmeasured rate renders as an em dash");
ok(/No AI requests yet/.test(pageCode),
  "the card explains that no requests have been made");
ok(/No AI models configured/.test(pageCode),
  "an install without AI models is described as such, not graded");

// ── DEFECT B ────────────────────────────────────────────────────────────────
ok(!/if \(aiStats\.healthyModels === 0\) score -= 30/.test(serverCode),
  "the unconditional 30-point deduction for zero healthy models is gone");
ok(/if \(aiStats\.activeModels > 0 && aiStats\.healthyModels === 0\) score -= 30/.test(serverCode),
  "the deduction applies only when models are configured but none are healthy");

// ── Replicate both derivations ──────────────────────────────────────────────
const rate = (total: number, okCount: number): string | null =>
  total > 0 ? ((okCount / total) * 100).toFixed(1) : null;
ok(rate(0, 0) === null, "zero requests yields null, never '100'");
ok(rate(200, 197) === "98.5", "a measured rate is still reported exactly");

const aiPenalty = (active: number, healthy: number) => (active > 0 && healthy === 0 ? 30 : 0);
ok(aiPenalty(0, 0) === 0,
  "an AI-less install loses no health points — the case the old formula got wrong");
ok(aiPenalty(3, 0) === 30, "three configured models all unhealthy still costs 30 points");
ok(aiPenalty(3, 1) === 0, "one healthy model out of three costs nothing under this rule");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
