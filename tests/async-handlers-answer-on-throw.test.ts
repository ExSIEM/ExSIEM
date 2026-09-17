/**
 * Every async Express handler answers when it throws.
 *
 * Express 4 does not catch a rejected handler promise: an `await` that throws
 * outside a try leaves the request open until the client gives up, logs
 * nothing the operator can find, and surfaces as an unhandled rejection at
 * process level (or nowhere). The lint rule that would name this
 * (no-misused-promises) is baselined at 1,947 sites, almost all of them
 * handlers that DO wrap their body in a try; the ratchet cannot tell those
 * from the ones that do not. This walks the AST of every route registration
 * under server/ (the route corpus and every module that mounts its own
 * router) and names the handlers whose body can reject:
 *
 *   - an `await` (or `for await`) that is not inside a try block, or
 *   - a `throw` inside a catch clause with nothing above it to catch it
 *     (`if (!(e instanceof X)) throw e;` re-raises everything else).
 *
 * Synchronous-only bodies (`res.json(CONST)`, a redirect) cannot reject and
 * are not counted. The list must be empty.
 *
 * Usage: npx tsx tests/async-handlers-answer-on-throw.test.ts
 */
import ts from "typescript";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

/**
 * Every server source file, not only the route corpus: a third of the
 * registrations live in modules that mount their own router or take `app`
 * (mobileRoutes, ssoLogin, updateService, scimRoutes, …). Files that register
 * nothing contribute nothing to the walk.
 */
function serverSourceFiles(): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(join(ROOT, dir)).sort()) {
      if (name === "node_modules" || name.startsWith(".")) continue;
      const rel = `${dir}/${name}`;
      if (statSync(join(ROOT, rel)).isDirectory()) walk(rel);
      else if (name.endsWith(".ts") && !name.endsWith(".d.ts") && !name.endsWith(".test.ts")) out.push(rel);
    }
  };
  walk("server");
  return out;
}
const FILES = serverSourceFiles();
const VERBS = new Set(["get", "post", "put", "patch", "delete", "all"]);
const RECEIVERS = new Set(["app", "router", "r"]);

let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

/** True when `node` is inside a try block (not its catch/finally) that sits within `fn`. */
function inTryBlock(node: ts.Node, fn: ts.Node): boolean {
  for (let p = node.parent; p && p !== fn; p = p.parent) {
    if (ts.isTryStatement(p.parent) && p === p.parent.tryBlock) return true;
    if (ts.isFunctionLike(p)) return true; // a nested function's rejection is its own concern (a .catch there is checked by the lint rule)
  }
  return false;
}
/** True when `node` is inside a catch clause that is itself inside a try block within `fn`. */
function inCoveredCatch(node: ts.Node, fn: ts.Node): boolean {
  for (let p = node.parent; p && p !== fn; p = p.parent) {
    if (ts.isCatchClause(p)) return inTryBlock(p.parent, fn);
    if (ts.isFunctionLike(p)) return true;
  }
  return false;
}

// Delegates whose callee opens with a try and answers on both paths: the await
// here cannot reject. Named, with the reason, rather than pattern-matched.
const ALLOWED: Record<string, string> = {
  'server/routes.ts POST "/api/offenses/:id/export-forensic"':
    "handleForensicExportRequest (server/forensicExporter.ts) wraps its whole body in try and writes the response on both paths",
};
let handlers = 0; const escapes: string[] = [];
for (const rel of FILES) {
  const src = readFileSync(join(ROOT, rel), "utf8");
  const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)
        && VERBS.has(node.expression.name.text) && RECEIVERS.has(node.expression.expression.getText(sf))) {
      const first = node.arguments[0];
      if (first && (ts.isStringLiteralLike(first) || ts.isArrayLiteralExpression(first))) {
        for (const a of node.arguments.slice(1)) {
          if (!(ts.isArrowFunction(a) || ts.isFunctionExpression(a))) continue;
          if (!a.modifiers?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword)) continue;
          handlers++;
          const where = `${rel}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}  ${node.expression.name.text.toUpperCase()} ${first.getText(sf).slice(0, 50)}`;
          const reasons: string[] = [];
          const walk = (n: ts.Node) => {
            if (n !== a && ts.isFunctionLike(n)) return;                       // nested functions: their own concern
            // `await x.catch(...)` cannot reject: the operand settles itself.
            const settled = (e: ts.Expression) => ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === "catch";
            if (ts.isAwaitExpression(n) && !settled(n.expression) && !inTryBlock(n, a)) reasons.push(`await outside try at line ${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`);
            if (ts.isForOfStatement(n) && n.awaitModifier && !inTryBlock(n, a)) reasons.push(`for await outside try at line ${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`);
            if (ts.isThrowStatement(n)) {
              let inCatch = false;
              for (let p = n.parent; p && p !== a; p = p.parent) { if (ts.isCatchClause(p)) { inCatch = true; break; } if (ts.isFunctionLike(p)) break; }
              if (inCatch && !inCoveredCatch(n, a)) reasons.push(`throw inside a catch with nothing above it at line ${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`);
            }
            ts.forEachChild(n, walk);
          };
          walk(a.body);
          const key = `${rel} ${node.expression.name.text.toUpperCase()} ${first.getText(sf)}`;
          if (reasons.length && ALLOWED[key]) { console.log(`  · allowed: ${key} — ${ALLOWED[key]}`); continue; }
          if (reasons.length) escapes.push(`${where}\n        ${[...new Set(reasons)].join("\n        ")}`);
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

console.log(`\n── ${handlers} async handlers across ${FILES.length} server files ──`);
ok(handlers > 1000, `the walk found the handlers (${handlers})`);
ok(escapes.length === 0, `every async handler answers when it throws — ${escapes.length} can leave the request hanging${escapes.length ? ":\n    " + escapes.join("\n    ") : ""}`);

console.log(`\n  Async handlers answer on throw: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFAILURES:\n  - " + fails.map((f) => f.split("\n")[0]).join("\n  - ")); process.exit(1); }
