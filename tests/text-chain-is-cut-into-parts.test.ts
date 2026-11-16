/** ExSIEM — release regression test. */
/**
 * The text parser chain is cut into parts small enough for the engine to compile.
 *
 * WHERE THIS CAME FROM. parseLogLineInternal (server/logParsers.ts) was one
 * function of some 8,800 lines: a single try block holding 2,446 statements,
 * one vendor gate after another. A function that size is never handed to the
 * optimising compiler, so a line that walks the whole chain — one no vendor
 * parser claims — walked it interpreted. Measured on the bundled server
 * (2026-11-16, same machine, same line): 350 µs as one function, 160 µs cut
 * into parts of sixty statements. Lines claimed early were unchanged.
 *
 * The parts are closures in the same scope, in the same order, each returning
 * undefined when nothing in it claimed the line:
 *     const _tpNN = (): NormalizedLog | undefined => { …; return undefined; };
 *     { const r = _tpNN(); if (r !== undefined) return r; }
 * The cut changed no result: 8,594 corpus strings parsed byte-identically
 * before and after.
 *
 * WHAT IT HOLDS.
 *   1. The chain is in parts, and no part (nor what is left outside them) has
 *      grown back into a function too large to compile.
 *   2. Every part is called exactly once, straight after it is declared, in order.
 *   3. No part contains a bare `return` or `return undefined` of its own — in the
 *      one function those ended the parse, in a part they would fall through.
 *   4. A line nothing claims still reaches the end, and one claimed late is
 *      still claimed.
 *
 * Adding a parser: put it inside the part where it belongs in the order. When
 * a part passes the limit, close it and open the next `_tpNN`.
 *
 * Run: npx tsx tests/text-chain-is-cut-into-parts.test.ts
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { parseLogLine } from "../server/logParsers";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MAX_STATEMENTS_PER_PART = 120;
const MAX_LOOSE_STATEMENTS = 60;
let passed = 0, failed = 0;
const check = (name: string, ok: boolean, detail = "") => {
  if (ok) { passed++; console.log(`  ✓ ${name}`); } else { failed++; console.log(`  ✗ ${name}${detail ? " — " + detail : ""}`); }
};

const file = path.join(ROOT, "server/logParsers.ts");
const sf = ts.createSourceFile(file, fs.readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
let fn: ts.FunctionDeclaration | undefined;
sf.forEachChild((n) => { if (ts.isFunctionDeclaration(n) && n.name?.text === "parseLogLineInternal") fn = n; });
check("parseLogLineInternal is found", !!fn?.body);
const tryStmt = fn?.body?.statements.find(ts.isTryStatement);
check("its body is one try block", !!tryStmt);
const top = tryStmt ? [...tryStmt.tryBlock.statements] : [];

type Part = { name: string; index: number; body: ts.Block };
const parts: Part[] = [];
top.forEach((s, index) => {
  if (!ts.isVariableStatement(s)) return;
  const d = s.declarationList.declarations[0];
  if (d && ts.isIdentifier(d.name) && /^_tp\d+$/.test(d.name.text) && d.initializer && ts.isArrowFunction(d.initializer) && ts.isBlock(d.initializer.body)) {
    parts.push({ name: d.name.text, index, body: d.initializer.body });
  }
});

// 1 — size
check("the chain is cut into at least twenty parts", parts.length >= 20, `${parts.length} parts`);
const biggest = parts.reduce((m, p) => Math.max(m, p.body.statements.length), 0);
const over = parts.filter((p) => p.body.statements.length > MAX_STATEMENTS_PER_PART).map((p) => `${p.name}=${p.body.statements.length}`);
check(`no part holds more than ${MAX_STATEMENTS_PER_PART} statements (largest ${biggest})`, parts.length > 0 && over.length === 0, over.join(", "));
const loose = top.length - parts.length * 2;
check(`at most ${MAX_LOOSE_STATEMENTS} statements sit outside the parts (${loose})`, parts.length > 0 && loose <= MAX_LOOSE_STATEMENTS);

// 2 — called once, at once, in order
const callShape = (s: ts.Statement | undefined, name: string) =>
  !!s && ts.isBlock(s) && s.getText().replace(/\s+/g, " ") === `{ const r = ${name}(); if (r !== undefined) return r; }`;
const notCalled = parts.filter((p) => !callShape(top[p.index + 1], p.name)).map((p) => p.name);
check("every part is called straight after it is declared", parts.length > 0 && notCalled.length === 0, notCalled.join(", "));
const text = tryStmt?.tryBlock.getText() ?? "";
const multi = parts.filter((p) => (text.match(new RegExp(`\\b${p.name}\\(`, "g")) ?? []).length !== 1).map((p) => p.name);
check("every part is called exactly once", parts.length > 0 && multi.length === 0, multi.join(", "));
const nums = parts.map((p) => Number(p.name.slice(3)));
check("the parts are numbered in the order they run", nums.every((n, i) => i === 0 || n > nums[i - 1]));

// 3 — no early exit that used to end the parse
const earlyExits: string[] = [];
for (const p of parts) {
  const last = p.body.statements[p.body.statements.length - 1];
  const visit = (n: ts.Node) => {
    if (ts.isFunctionLike(n)) return;
    if (ts.isReturnStatement(n) && n !== last && (!n.expression || n.expression.getText() === "undefined")) earlyExits.push(`${p.name}@${sf.getLineAndCharacterOfPosition(n.getStart()).line + 1}`);
    ts.forEachChild(n, visit);
  };
  p.body.statements.forEach(visit);
  if (!last || !ts.isReturnStatement(last) || last.expression?.getText() !== "undefined") earlyExits.push(`${p.name} does not end with return undefined`);
}
check("no part exits early with nothing to return", parts.length > 0 && earlyExits.length === 0, earlyExits.slice(0, 5).join(", "));

// 4 — behaviour at both ends of the chain
const unclaimed = parseLogLine("2026-11-16 09:00:01 worker-7 finished batch 9912 in 41ms rows=1200 ok");
check("a line nothing claims still comes back as unknown", unclaimed?.source === "unknown", String(unclaimed?.source));
const sshd = parseLogLine("<38>Nov 16 09:00:01 web01 sshd[1234]: Accepted password for alice from 10.0.0.5 port 4242 ssh2");
check("an sshd line is still claimed", sshd?.source === "sshd", String(sshd?.source));

console.log(`\n${failed === 0 ? "✅" : "❌"} text-chain-is-cut-into-parts: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
