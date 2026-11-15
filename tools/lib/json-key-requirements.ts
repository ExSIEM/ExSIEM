/**
 * Which top-level keys a JSON vendor parser cannot match without — read from
 * the parser's own source.
 *
 * The JSON dispatcher (server/parsers/jsonDispatch.ts) offers a parsed document
 * to ~880 vendor parsers in order. Nearly every one opens with a guard such as
 *
 *     if (!obj?.headline || !obj?.account_name) return null;
 *
 * so a document with no `headline` key cannot be claimed by it. This module
 * derives that fact — "returns null unless the document has key K" — from the
 * guard, so the dispatcher can test `K.has("headline")` (one Set lookup)
 * instead of calling the parser.
 *
 * SOUNDNESS. A requirement is only ever a NECESSARY condition. It is derived by
 * three small rules over the syntax tree, each of which only answers when it is
 * certain and otherwise answers "nothing known":
 *
 *   D(e)  — if `e` is not `undefined`, then …
 *   T(e)  — if `e` is truthy, then …
 *   F(e)  — if `e` is falsy, then …
 *
 * and `…` is a list of clauses, each "the document has at least one of these
 * keys". `obj.a.b` not being undefined needs key `a`; `!x` swaps T and F;
 * `a || b` being truthy needs (T(a) or T(b)); and so on. Anything not
 * understood — a function call on the document, a regular expression, a ternary
 * whose arms disagree — yields no clause, which means no gate.
 *
 * Only the guards a successful return is certain to have passed are read: the
 * leading run of `const` declarations and `if (…) return null;` statements, up
 * to the first statement of any other kind. A parser that assigns to its
 * parameter, or hands the whole document to another function before its guard,
 * is not gated at all.
 *
 * One deliberate difference from the ungated chain: a parser that would THROW
 * on a document lacking its key (`obj.a.b` with no `a`) is skipped instead.
 * The ungated chain turned that throw into "abandon every later parser and file
 * the record as generic JSON"; skipping lets the later parsers see it.
 *
 * Used by tools/json-key-gates.ts (writes the gates) and
 * tests/json-dispatch-is-key-gated.test.ts (recomputes them from source).
 */
import ts from "typescript";
import fs from "node:fs";
import path from "node:path";

/** A conjunction of clauses; each clause is "has at least one of these keys". [] = nothing known. */
export type Req = string[][];

const UNKNOWN: Req = [];
/** A clause no document satisfies — the identity for `or`. */
const NEVER: Req = [[]];

// Reading these names off ANY object answers something without the key being
// the document's own, so they can never stand as a requirement.
const PROTO_NAMES = new Set(Object.getOwnPropertyNames(Object.prototype));

const MAX_CLAUSES = 12;

function norm(r: Req): Req {
  const seen = new Set<string>();
  const out: Req = [];
  for (const c of r) {
    const k = [...new Set(c)].sort();
    const id = k.join("\u0000");
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(k);
  }
  return out.slice(0, MAX_CLAUSES); // dropping a clause only weakens the requirement
}
const and = (a: Req, b: Req): Req => norm([...a, ...b]);
function or(a: Req, b: Req): Req {
  if (a.length === 0 || b.length === 0) return UNKNOWN;
  const out: Req = [];
  for (const x of a) for (const y of b) out.push([...x, ...y]);
  return norm(out);
}

interface Alias { D: Req; T: Req; F: Req }

class Deriver {
  constructor(private readonly param: string, private readonly env: Map<string, Alias>) {}

  private strip(e: ts.Expression): ts.Expression {
    for (;;) {
      if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e) || ts.isTypeAssertionExpression(e) || ts.isSatisfiesExpression(e)) e = e.expression;
      else return e;
    }
  }
  private isParam(e: ts.Expression): boolean {
    const s = this.strip(e);
    return ts.isIdentifier(s) && s.text === this.param;
  }
  /** `undefined`, `null`, or neither. */
  private nullish(e: ts.Expression): "undefined" | "null" | null {
    const s = this.strip(e);
    if (s.kind === ts.SyntaxKind.NullKeyword) return "null";
    if (ts.isIdentifier(s) && s.text === "undefined") return "undefined";
    if (ts.isVoidExpression(s)) return "undefined";
    return null;
  }
  /** A literal that is neither null nor undefined: its truthiness, else null. */
  private literalTruth(e: ts.Expression): boolean | null {
    const s = this.strip(e);
    if (ts.isStringLiteral(s) || ts.isNoSubstitutionTemplateLiteral(s)) return s.text.length > 0;
    if (ts.isNumericLiteral(s)) return Number(s.text) !== 0;
    if (s.kind === ts.SyntaxKind.TrueKeyword) return true;
    if (s.kind === ts.SyntaxKind.FalseKeyword) return false;
    if (ts.isObjectLiteralExpression(s) || ts.isArrayLiteralExpression(s) || ts.isRegularExpressionLiteral(s)) return true;
    return null;
  }
  private isValueLiteral(e: ts.Expression): boolean { return this.literalTruth(e) !== null; }

  /** If `e` is not undefined, then … */
  D(e0: ts.Expression): Req {
    const e = this.strip(e0);
    if (ts.isIdentifier(e)) {
      if (e.text === "undefined") return NEVER;
      if (e.text === this.param) return UNKNOWN;
      return this.env.get(e.text)?.D ?? UNKNOWN;
    }
    if (ts.isPropertyAccessExpression(e)) {
      if (this.isParam(e.expression)) return PROTO_NAMES.has(e.name.text) ? UNKNOWN : [[e.name.text]];
      return this.D(e.expression);
    }
    if (ts.isElementAccessExpression(e)) {
      const arg = this.strip(e.argumentExpression);
      if (this.isParam(e.expression)) {
        if ((ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) && !PROTO_NAMES.has(arg.text)) return [[arg.text]];
        return UNKNOWN;
      }
      return this.D(e.expression);
    }
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.QuestionQuestionToken) return or(this.D(e.left), this.D(e.right));
      // a && b is `a` when a is falsy, else `b`.
      if (op === ts.SyntaxKind.AmpersandAmpersandToken) return or(this.D(e.left), this.D(e.right));
      return UNKNOWN;
    }
    if (ts.isConditionalExpression(e)) return or(this.D(e.whenTrue), this.D(e.whenFalse));
    // x.method(…) gave something: x was there to call it on.
    if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(this.strip(e.expression))) {
      const callee = this.strip(e.expression) as ts.PropertyAccessExpression;
      if (this.isParam(callee.expression)) return UNKNOWN;
      return this.D(callee.expression);
    }
    return UNKNOWN;
  }

  /** If `e` is truthy, then … */
  T(e0: ts.Expression): Req {
    const e = this.strip(e0);
    const lit = this.literalTruth(e);
    if (lit !== null) return lit ? UNKNOWN : NEVER;
    if (this.nullish(e)) return NEVER;
    if (ts.isIdentifier(e)) {
      if (e.text === this.param) return UNKNOWN;
      return this.env.get(e.text)?.T ?? UNKNOWN;
    }
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) return this.F(e.operand);
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) return this.D(e);
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      if (op === ts.SyntaxKind.AmpersandAmpersandToken) return and(this.T(e.left), this.T(e.right));
      if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.QuestionQuestionToken) return or(this.T(e.left), this.T(e.right));
      if (op === ts.SyntaxKind.InKeyword) {
        const l = this.strip(e.left);
        if (this.isParam(e.right) && ts.isStringLiteral(l)) return [[l.text]];
        return UNKNOWN;
      }
      const eq = op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken;
      const ne = op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken;
      if (eq || ne) return this.equality(e, eq, /* wantTrue */ true);
      if (op === ts.SyntaxKind.LessThanToken || op === ts.SyntaxKind.GreaterThanToken || op === ts.SyntaxKind.LessThanEqualsToken || op === ts.SyntaxKind.GreaterThanEqualsToken) {
        // undefined on either side compares false.
        return and(this.D(e.left), this.D(e.right));
      }
      return UNKNOWN;
    }
    if (ts.isConditionalExpression(e)) return or(this.T(e.whenTrue), this.T(e.whenFalse));
    if (ts.isCallExpression(e)) {
      const callee = this.strip(e.expression);
      if (ts.isPropertyAccessExpression(callee)) {
        const on = this.strip(callee.expression);
        if (ts.isIdentifier(on) && on.text === "Array" && callee.name.text === "isArray" && e.arguments.length === 1) return this.D(e.arguments[0]);
        if (this.isParam(on)) return UNKNOWN;
        return this.D(callee.expression);
      }
      if (ts.isIdentifier(callee) && callee.text === "Boolean" && e.arguments.length === 1) return this.T(e.arguments[0]);
    }
    return UNKNOWN;
  }

  /** If `e` is falsy, then … */
  F(e0: ts.Expression): Req {
    const e = this.strip(e0);
    const lit = this.literalTruth(e);
    if (lit !== null) return lit ? NEVER : UNKNOWN;
    if (ts.isIdentifier(e)) {
      if (e.text === this.param) return UNKNOWN;
      return this.env.get(e.text)?.F ?? UNKNOWN;
    }
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) return this.T(e.operand);
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      if (op === ts.SyntaxKind.BarBarToken) return and(this.F(e.left), this.F(e.right));
      // a ?? b is falsy only when `a` is: either a is nullish, or a is the falsy result.
      if (op === ts.SyntaxKind.QuestionQuestionToken) return this.F(e.left);
      if (op === ts.SyntaxKind.AmpersandAmpersandToken) return or(this.F(e.left), this.F(e.right));
      const eq = op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken;
      const ne = op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken;
      if (eq || ne) return this.equality(e, eq, /* wantTrue */ false);
    }
    return UNKNOWN;
  }

  /** What a comparison holding (or failing) says. `isEq`: the operator is == / ===. */
  private equality(e: ts.BinaryExpression, isEq: boolean, wantTrue: boolean): Req {
    const strict = e.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken || e.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken;
    // The two sides are EQUAL when (== and true) or (!= and false).
    const sidesEqual = isEq === wantTrue;
    const sides: Array<[ts.Expression, ts.Expression]> = [[e.left, e.right], [e.right, e.left]];
    for (const [x, other] of sides) {
      const o = this.strip(other);
      // typeof x  vs  "string"
      const sx = this.strip(x);
      if (ts.isTypeOfExpression(sx) && ts.isStringLiteral(o)) {
        const isUndef = o.text === "undefined";
        // typeof x is "string"  → x defined.   typeof x is not "undefined" → x defined.
        if (sidesEqual && !isUndef) return this.D(sx.expression);
        if (!sidesEqual && isUndef) return this.D(sx.expression);
        return UNKNOWN;
      }
      const n = this.nullish(other);
      if (n) {
        // x differs from undefined (strict) / from null-or-undefined (loose) → x defined.
        if (!sidesEqual && (n === "undefined" || !strict)) return this.D(x);
        return UNKNOWN;
      }
      // x equals a real value → x defined.
      if (sidesEqual && this.isValueLiteral(other)) return this.D(x);
    }
    return UNKNOWN;
  }
}

/** Does `n` hand the bare parameter to a call, or write through it? */
function touchesParam(n: ts.Node, param: string): boolean {
  let hit = false;
  const isP = (e: ts.Node) => ts.isIdentifier(e) && e.text === param;
  const visit = (c: ts.Node) => {
    if (hit) return;
    if (ts.isCallExpression(c) || ts.isNewExpression(c)) {
      for (const a of c.arguments ?? []) if (isP(a) || (ts.isSpreadElement(a) && isP(a.expression))) { hit = true; return; }
    }
    if (ts.isBinaryExpression(c) && c.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && c.operatorToken.kind <= ts.SyntaxKind.LastAssignment) { hit = true; return; }
    if (ts.isDeleteExpression(c)) { hit = true; return; }
    ts.forEachChild(c, visit);
  };
  visit(n);
  return hit;
}

/** Anywhere in the function: is the parameter itself reassigned, or its top level written to? */
export function mutatesParam(fn: ts.FunctionLikeDeclaration, param: string): string | null {
  let why: string | null = null;
  const isP = (e: ts.Node) => ts.isIdentifier(e) && e.text === param;
  const rootIsParam = (e: ts.Expression): boolean => {
    let c: ts.Expression = e;
    while (ts.isParenthesizedExpression(c) || ts.isNonNullExpression(c) || ts.isAsExpression(c)) c = c.expression;
    return (ts.isPropertyAccessExpression(c) || ts.isElementAccessExpression(c)) && isP(c.expression);
  };
  const visit = (c: ts.Node) => {
    if (why) return;
    if (ts.isBinaryExpression(c) && c.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && c.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
      if (isP(c.left)) { why = "reassigns its parameter"; return; }
      if (rootIsParam(c.left)) { why = "writes a top-level key of the document"; return; }
    }
    if (ts.isDeleteExpression(c) && rootIsParam(c.expression)) { why = "deletes a top-level key of the document"; return; }
    if (ts.isCallExpression(c)) {
      const callee = c.expression;
      if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && callee.expression.text === "Object"
          && (callee.name.text === "assign" || callee.name.text === "defineProperty") && c.arguments.length > 0 && isP(c.arguments[0])) {
        why = "Object.assign onto the document"; return;
      }
    }
    ts.forEachChild(c, visit);
  };
  if (fn.body) visit(fn.body);
  return why;
}

/** `document`: the parser is handed the parsed document. `line`: it is handed the raw line and parses it itself. */
export interface Derivation { req: Req; kind: "document" | "line"; note?: string }

const isReturnNull = (st: ts.Statement): boolean =>
  ts.isReturnStatement(st) && !!st.expression && st.expression.kind === ts.SyntaxKind.NullKeyword;

/**
 * A line-taking parser's document: `const X = _parseJsonMemo(line)` as the
 * first statement of `try { … } catch { return null }` (or of the body itself).
 * Returns the name X and the statements that follow it, or null when the
 * function is not of that shape.
 */
function lineRoot(fn: ts.FunctionLikeDeclaration, param: string): { name: string; rest: ts.Statement[] } | null {
  if (!fn.body || !ts.isBlock(fn.body)) return null;
  let block: readonly ts.Statement[] = fn.body.statements;
  if (block.length >= 1 && ts.isTryStatement(block[0])) {
    const t = block[0];
    if (t.finallyBlock || !t.catchClause) return null;
    // Whatever the try does on a throw must also be "no match".
    if (!t.catchClause.block.statements.every(isReturnNull)) return null;
    if (t.catchClause.block.statements.length === 0 && !(block.length === 2 && isReturnNull(block[1]))) return null;
    if (block.length > 2 || (block.length === 2 && !isReturnNull(block[1]))) return null;
    block = t.tryBlock.statements;
  }
  const first = block[0];
  if (!first || !ts.isVariableStatement(first) || (first.declarationList.flags & ts.NodeFlags.Const) === 0) return null;
  if (first.declarationList.declarations.length !== 1) return null;
  const decl = first.declarationList.declarations[0];
  if (!ts.isIdentifier(decl.name) || !decl.initializer || !ts.isCallExpression(decl.initializer)) return null;
  const call = decl.initializer;
  const callee = call.expression.getText();
  if (callee !== "_parseJsonMemo") return null;
  if (call.arguments.length !== 1 || !ts.isIdentifier(call.arguments[0]) || call.arguments[0].text !== param) return null;
  return { name: decl.name.text, rest: block.slice(1) };
}

/** The name the function knows its document by: its parameter, or the `const X = _parseJsonMemo(line)` of a line-taking parser. */
export function documentName(fn: ts.FunctionLikeDeclaration): string | null {
  const p0 = fn.parameters[0];
  if (!p0 || !ts.isIdentifier(p0.name)) return null;
  return lineRoot(fn, p0.name.text)?.name ?? p0.name.text;
}

/** The clauses every non-null return of `fn` is certain to have satisfied. */
export function deriveRequirement(fn: ts.FunctionLikeDeclaration): Derivation {
  const p0 = fn.parameters[0];
  if (!p0 || !ts.isIdentifier(p0.name)) return { req: UNKNOWN, kind: "document", note: "no plain first parameter" };
  let param = p0.name.text;
  if (!fn.body || !ts.isBlock(fn.body)) return { req: UNKNOWN, kind: "document", note: "no block body" };
  let statements: readonly ts.Statement[] = fn.body.statements;
  let kind: "document" | "line" = "document";
  const lr = lineRoot(fn, param);
  if (lr) { kind = "line"; param = lr.name; statements = lr.rest; }
  const mut = mutatesParam(fn, param);
  if (mut) return { req: UNKNOWN, kind, note: mut };

  const env = new Map<string, Alias>();
  const d = new Deriver(param, env);
  let req: Req = [];

  for (const st of statements) {
    if (ts.isVariableStatement(st)) {
      const isConst = (st.declarationList.flags & ts.NodeFlags.Const) !== 0;
      let stop = false;
      for (const decl of st.declarationList.declarations) {
        if (decl.initializer && touchesParam(decl.initializer, param)) { stop = true; break; }
        if (!isConst || !decl.initializer) continue;
        if (ts.isIdentifier(decl.name)) {
          env.set(decl.name.text, { D: d.D(decl.initializer), T: d.T(decl.initializer), F: d.F(decl.initializer) });
        } else if (ts.isObjectBindingPattern(decl.name)) {
          const init = decl.initializer;
          const fromParam = ts.isIdentifier(init) && init.text === param;
          for (const el of decl.name.elements) {
            if (!fromParam || el.dotDotDotToken || el.initializer || !ts.isIdentifier(el.name)) continue;
            const key = el.propertyName ? (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName) ? el.propertyName.text : null) : el.name.text;
            if (!key || PROTO_NAMES.has(key)) continue;
            env.set(el.name.text, { D: [[key]], T: [[key]], F: UNKNOWN });
          }
        }
      }
      if (stop) break;
      continue;
    }
    if (ts.isIfStatement(st) && !st.elseStatement) {
      const body = ts.isBlock(st.thenStatement) && st.thenStatement.statements.length === 1 ? st.thenStatement.statements[0] : st.thenStatement;
      if (ts.isReturnStatement(body) && body.expression && body.expression.kind === ts.SyntaxKind.NullKeyword && !touchesParam(st.expression, param)) {
        req = and(req, d.F(st.expression));
        continue;
      }
    }
    break; // anything else: stop reading. What follows may return, or change what the guards see.
  }

  // A clause nothing can satisfy would mean "this parser never matches" — not
  // something to act on; treat the whole derivation as unknown.
  if (req.some((c) => c.length === 0)) return { req: UNKNOWN, kind, note: "derivation produced an unsatisfiable clause" };
  return { req, kind };
}

const usableClauses = (req: Req): Req =>
  req.filter((c) => c.length > 0 && c.length <= 6 && c.every((k) => /^[\x20-\x7e]+$/.test(k) && !k.includes('"') && !k.includes("\\")));

/**
 * The few most selective clauses, as the expression the dispatcher carries.
 * `commonness` says how many parsers name each key: a clause is as common as
 * its most common key, and the rarest clause goes FIRST — it is the one most
 * likely to fail, and the one the part index is built from (readParts).
 */
export function gateExpression(req: Req, set: "K" | "L" = "K", commonness: Map<string, number> = new Map()): string | null {
  const usable = usableClauses(req);
  if (usable.length === 0) return null;
  const score = (c: string[]) => Math.max(...c.map((k) => commonness.get(k) ?? 0));
  const total = (c: string[]) => c.reduce((n, k) => n + (commonness.get(k) ?? 0), 0);
  const picked = [...usable].sort((a, b) => score(a) - score(b) || total(a) - total(b) || a.length - b.length || a.join().localeCompare(b.join())).slice(0, 3);
  const clause = (c: string[]) => {
    const parts = c.map((k) => `${set}.has("${k}")`);
    return parts.length === 1 ? parts[0] : `(${parts.join("||")})`;
  };
  return picked.map(clause).join("&&");
}

// ── reading the dispatcher and the parsers it calls ───────────────────────────

export const DISPATCH = "server/parsers/jsonDispatch.ts";

function parseFile(file: string): ts.SourceFile {
  return ts.createSourceFile(file, fs.readFileSync(file, "utf8"), ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
}

function functionsOf(sf: ts.SourceFile): Map<string, ts.FunctionLikeDeclaration> {
  const out = new Map<string, ts.FunctionLikeDeclaration>();
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name) out.set(st.name.text, st);
    else if (ts.isVariableStatement(st)) {
      for (const decl of st.declarationList.declarations) {
        if (ts.isIdentifier(decl.name) && decl.initializer && (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))) out.set(decl.name.text, decl.initializer);
      }
    }
  }
  return out;
}

/** Every function the dispatcher can call by name → its declaration. */
export function loadParserFunctions(root: string): Map<string, ts.FunctionLikeDeclaration> {
  const dispatchPath = path.join(root, DISPATCH);
  const sf = parseFile(dispatchPath);
  const out = new Map<string, ts.FunctionLikeDeclaration>(functionsOf(sf));
  const cache = new Map<string, Map<string, ts.FunctionLikeDeclaration>>();
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue;
    const spec = st.moduleSpecifier.text;
    if (!spec.startsWith(".")) continue;
    const file = path.resolve(path.dirname(dispatchPath), spec) + ".ts";
    if (!fs.existsSync(file)) continue;
    if (!cache.has(file)) cache.set(file, functionsOf(parseFile(file)));
    const fns = cache.get(file)!;
    const named = st.importClause?.namedBindings;
    if (!named || !ts.isNamedImports(named)) continue;
    for (const el of named.elements) {
      const original = (el.propertyName ?? el.name).text;
      const fn = fns.get(original);
      if (fn) out.set(el.name.text, fn);
    }
  }
  return out;
}

/**
 * A dispatcher line of the form the tool owns: a parser handed the document
 * (`obj`, gated on K) or the raw line (`line`, gated on L), optionally already
 * carrying a literal prefilter (`NG.has(…)`, written by hand long before this
 * tool and left exactly as it is).
 */
const KG = String.raw`\((\(*[KL]\.has\([^;]*?)\)`;
const NGG = String.raw`(\((?:NG\.has\(\d+\)\|\|)*NG\.has\(\d+\)\))`;
export const SITE_RE = new RegExp(String.raw`^(\s*)const (\w+) = (?:(?:${KG} (?:&& ${NGG} )?|${NGG} )\? )?(parse\w+)\((obj|line)\)(?: : null)?;(?: \/\*key\*\/)?(.*)$`);

export interface Site { lineNo: number; indent: string; variable: string; parser: string; arg: "obj" | "line"; gate: string | null; ng: string | null; rest: string }

export function readSites(src: string): Site[] {
  const sites: Site[] = [];
  src.split("\n").forEach((line, i) => {
    const m = SITE_RE.exec(line);
    if (!m) return;
    sites.push({ lineNo: i + 1, indent: m[1], variable: m[2], gate: m[3] ?? null, ng: m[4] ?? m[5] ?? null, parser: m[6], arg: m[7] as "obj" | "line", rest: m[8] ?? "" });
  });
  return sites;
}

export function renderSite(s: Site, gate: string | null): string {
  const call = `${s.parser}(${s.arg})`;
  if (gate && s.ng) return `${s.indent}const ${s.variable} = (${gate}) && ${s.ng} ? ${call} : null; /*key*/${s.rest}`;
  if (gate) return `${s.indent}const ${s.variable} = (${gate}) ? ${call} : null; /*key*/${s.rest}`;
  if (s.ng) return `${s.indent}const ${s.variable} = ${s.ng} ? ${call} : null;${s.rest}`;
  return `${s.indent}const ${s.variable} = ${call};${s.rest}`;
}

// ── parts ─────────────────────────────────────────────────────────────────────
// The chain is cut into parts (`const _partNN = () => { … }`) so that each is
// small enough for the engine to compile, and so that a part made ONLY of
// key-gated sites can be skipped whole when the document carries none of the
// keys any of its gates names. Which parts those are, and their keys, is read
// here from the dispatcher's text and written to KEYS_FILE.

export const KEYS_FILE = "server/parsers/jsonDispatchPartKeys.ts";

export interface Part { id: number; pure: boolean; keys: string[]; statements: number; why?: string }

export function readParts(src: string): Part[] {
  const sf = ts.createSourceFile("jsonDispatch.ts", src, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  const parts: Part[] = [];
  const visit = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && /^_part\d+$/.test(n.name.text) && n.initializer && ts.isArrowFunction(n.initializer) && ts.isBlock(n.initializer.body)) {
      const id = Number(n.name.text.slice(5));
      const sts = n.initializer.body.statements;
      const keys = new Set<string>();
      const gatedVars = new Set<string>();
      let why: string | undefined;
      sts.forEach((st, i) => {
        if (why) return;
        if (i === sts.length - 1 && ts.isReturnStatement(st) && st.expression?.getText() === "undefined") return;
        const text = st.getText();
        // const x = (K.has(…)…) [&& (NG.has…)] ? parseX(obj|line) : null;
        if (ts.isVariableStatement(st) && st.declarationList.declarations.length === 1) {
          const d = st.declarationList.declarations[0];
          const init = d.initializer;
          if (ts.isIdentifier(d.name) && init && ts.isConditionalExpression(init) && init.whenFalse.kind === ts.SyntaxKind.NullKeyword) {
            const cond = init.condition.getText();
            const m = /^\((\(*[KL]\.has\(.*?)\)(?: && \((?:NG\.has\(\d+\)\|\|)*NG\.has\(\d+\)\))?$/.exec(cond);
            // The key part must be nothing but has() tests joined by && and ||.
            if (m && /^(?:[KL]\.has\("[^"\\]*"\)|[()]|&&|\|\|)+$/.test(m[1])) {
              // One clause is enough to rule a site out, so the part is indexed by
              // each site's FIRST clause — the rarest, by construction.
              const first = /^(?:\((?:[KL]\.has\("[^"\\]*"\)\|\|)*[KL]\.has\("[^"\\]*"\)\)|[KL]\.has\("[^"\\]*"\))/.exec(m[1]);
              if (!first) { why = text.slice(0, 80); return; }
              for (const k of first[0].matchAll(/[KL]\.has\("([^"\\]*)"\)/g)) keys.add(k[1]);
              gatedVars.add(d.name.text);
              return;
            }
          }
        }
        // if (x) return x;   — for an x declared by a gated site above
        const r = /^if \((\w+)\) return (\w+);$/.exec(text);
        if (r && r[1] === r[2] && gatedVars.has(r[1])) return;
        why = text.slice(0, 80).replace(/\s+/g, " ");
      });
      parts.push({ id, pure: !why && keys.size > 0, keys: [...keys].sort(), statements: sts.length, why });
      return;
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return parts.sort((a, b) => a.id - b.id);
}

export function renderKeysFile(parts: Part[]): string {
  const pure = parts.filter((p) => p.pure);
  const rows = pure.map((p) => `  [${p.id}, ${JSON.stringify(p.keys)}],`).join("\n");
  return `/**
 * GENERATED by tools/json-key-gates.ts --write. Do not edit by hand:
 * tests/json-dispatch-is-key-gated.test.ts recomputes it from the dispatcher.
 *
 * Each row is a part of the JSON dispatch chain (server/parsers/jsonDispatch.ts,
 * \`_partNN\`) made ONLY of key-gated parser sites, with every key any of its
 * gates names. A document carrying none of a part's keys cannot pass a single
 * gate in it, so the part is not entered. Parts not listed here always run.
 */
export const JSON_PART_COUNT = ${parts.length};
export const JSON_PART_KEYS: ReadonlyArray<readonly [part: number, keys: readonly string[]]> = [
${rows}
];
`;
}

/** The dispatcher as the tool would write it, and what it found on the way. */
export function regenerate(root: string): { text: string; current: string; keysText: string; keysCurrent: string; parts: Part[]; gated: number; ungated: Array<{ parser: string; why: string }>; sites: number } {
  const current = fs.readFileSync(path.join(root, DISPATCH), "utf8");
  const fns = loadParserFunctions(root);
  const lines = current.split("\n");
  const ungated: Array<{ parser: string; why: string }> = [];
  let gated = 0;
  const sites = readSites(current);
  // Pass 1: what each site's parser demands.
  const derived = sites.map((s) => {
    const fn = fns.get(s.parser);
    if (!fn) return { req: [] as Req, why: "declaration not found" };
    const d = deriveRequirement(fn);
    const wants = s.arg === "obj" ? "document" : "line";
    if (d.kind !== wants) return { req: [] as Req, why: `site passes ${s.arg} but the parser reads a ${d.kind}` };
    return { req: usableClauses(d.req), why: d.note ?? "no guard this reader understands" };
  });
  // How many sites name each key — "severity" is everywhere, "headline" is one vendor's.
  const commonness = new Map<string, number>();
  for (const d of derived) for (const k of new Set(d.req.flat())) commonness.set(k, (commonness.get(k) ?? 0) + 1);
  // Pass 2: write each gate, rarest clause first.
  sites.forEach((s, i) => {
    const gate = gateExpression(derived[i].req, s.arg === "obj" ? "K" : "L", commonness);
    if (gate) gated++; else ungated.push({ parser: s.parser, why: derived[i].why });
    lines[s.lineNo - 1] = renderSite(s, gate);
  });
  const text = lines.join("\n");
  const parts = readParts(text);
  const keysPath = path.join(root, KEYS_FILE);
  return {
    text, current, parts,
    keysText: renderKeysFile(parts), keysCurrent: fs.existsSync(keysPath) ? fs.readFileSync(keysPath, "utf8") : "",
    gated, ungated, sites: sites.length,
  };
}
