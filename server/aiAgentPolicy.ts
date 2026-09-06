/**
 * ExSIEM — the declarative policy engine for the AI investigator.
 *
 * `aiAgentIdentity.ts` decides "was this capability granted to this run?" and
 * `aiAgentRevocation.ts` decides "is this run still allowed to exist?". Neither
 * can express the thing an operator actually wants to write down:
 *
 *     "the investigator may open tickets for analysts, but block_ip is admin-only,
 *      and in tenant X it may never touch 10.20.0.0/16 at all."
 *
 * That is this module. It evaluates a set of declarative `PolicyRule`s (the shape
 * lives in aiAgentContract.ts and is NOT redefined here) against one action in one
 * context, and returns a `PolicyDecision` the gateway can act on and the audit
 * record can quote.
 *
 * ── THE DECISION ALGEBRA, exactly ───────────────────────────────────────────
 *   1. DEFAULT DENY. No matching rule => deny. Least privilege is the floor, not
 *      something a rule set has to remember to state.
 *   2. DENY BEATS EVERYTHING. Any matching deny wins over any allow or escalate,
 *      at any priority. Priority orders rules WITHIN an effect; it never lets an
 *      allow outrank a deny.
 *   3. ESCALATE BEATS ALLOW. A matching escalate downgrades an otherwise-allowed
 *      action to human review; it loses to deny.
 *   4. Within one effect, higher `priority` wins; ties break on the lexicographically
 *      smallest rule id, so the same rule set and context always name the same rule
 *      in the audit trail.
 *
 * ── FAIL-CLOSED, and what that means precisely ──────────────────────────────
 * There are two distinct kinds of "cannot evaluate", and they must not be
 * collapsed, because collapsing them is how a malformed rule widens authority:
 *
 *   DATA conditions (the field is absent, or holds a value the constraint can be
 *   decided against and simply is not the named one)
 *     => the constraint does NOT match. A missing field can never satisfy a
 *        constraint, so an allow gated on it does not apply.
 *   UNEVALUABLE — two sources, one outcome:
 *     (a) RULE-AUTHORING defects (unparseable/ReDoS-shaped regex, malformed CIDR in
 *         the rule, empty `in` list, unknown `minRole`, non-array `actions`);
 *     (b) an ARGUMENT this engine refuses to decide on — a `matches` subject over
 *         MAX_REGEX_SUBJECT_LENGTH, or a `cidr_in`/`cidr_not_in` param that is
 *         present but is not a parseable address.
 *     => For an allow/escalate rule that means the rule does not match (it grants
 *        nothing). For a DENY rule it means the deny APPLIES: we cannot demonstrate
 *        that the deny does not cover this action, and a deny must never become a
 *        hole. Source (b) is CALLER-controlled, which is exactly why it has to land
 *        here and not in "does not match" — otherwise sending a 1025-byte argument,
 *        or `"127.1"` instead of `"127.0.0.1"`, is a way to disarm a deny.
 *
 * A rule whose `effect` is missing or unrecognised is treated as a possible deny
 * and denies the whole evaluation — we cannot prove it was not one.
 *
 * ── WHAT THIS MODULE DOES NOT DO ────────────────────────────────────────────
 * It is pure: rules in, decision out. It does not read the database, does not know
 * whether the caller's attestation token is valid, does not check revocation, and
 * does not execute anything. A policy `allow` is one input to the gateway's
 * decision, never the decision itself. It also cannot tell whether the *agent* was
 * prompt-injected into requesting this action — it only sees the action and its
 * params, so a plausibly-shaped malicious action inside policy is indistinguishable
 * from a legitimate one here. That detection, such as it is, lives in
 * aiAgentBehavior.ts and is bounded and heuristic.
 */
import { createHash } from "crypto";
import { isIP } from "net";
import { createChildLogger } from "./logger";
import type {
  PolicyRule, PolicyConstraint, PolicyDecision, PolicyEffect,
} from "./aiAgentContract";
import { AI_AGENT_TYPE, SIDE_EFFECT_CAPABILITIES } from "./aiAgentIdentity";

const log = createChildLogger("ai-agent-policy");

// ── Bounds ──────────────────────────────────────────────────────────────────
// Every ceiling here exists because this runs on the per-action decision path.
// Exceeding a ceiling is never "evaluate the first N" — silently ignoring rules
// can drop a deny, which widens authority — so an oversized rule set denies.

/** Rules evaluated per decision. 500 x 32 constraints = 16k cheap checks, worst case. */
export const MAX_POLICY_RULES = 500;
export const MAX_CONSTRAINTS_PER_RULE = 32;
export const MAX_ACTIONS_PER_RULE = 64;
export const MAX_IN_LIST_LENGTH = 256;
export const MAX_FIELD_PATH_DEPTH = 8;
export const MAX_FIELD_PATH_LENGTH = 200;
export const MAX_RULE_ID_LENGTH = 200;

/**
 * ReDoS bounds for `matches` / `not_matches`.
 *
 * A pattern with k unbounded quantifiers backtracks on the order of n^k on a
 * non-matching subject. With k capped at 2 and the subject capped at 1024 bytes,
 * the measured worst case here (`^.*a.*b$` against 1024 'a's, no match) is ~1.2 ms
 * per evaluation. That is the ceiling this module accepts, and it is per
 * constraint, so a rule with 32 such constraints costs ~40 ms — slow but bounded.
 * Raising either bound is not free: k=3 at n=1024 is ~100x worse and stalls the
 * event loop for every tenant on this node, so both are held low rather than
 * tuned to whatever a rule author happens to want.
 */
export const MAX_REGEX_PATTERN_LENGTH = 200;
export const MAX_REGEX_SUBJECT_LENGTH = 1024;
const MAX_UNBOUNDED_QUANTIFIERS = 2;
const MAX_TOTAL_QUANTIFIERS = 8;
/** Largest single bounded repetition `{n,m}` accepted. */
const MAX_BOUNDED_REPEAT = 32;
/**
 * Bounded repetition nested inside bounded repetition is not automatically safe:
 * `(X{a,b}){c,d}` backtracks like b^d, so `(.{1,50}){1,50}` is as catastrophic as
 * `(a+)+`. What IS safe is a small product, which is what the legitimate cases look
 * like — the dotted-quad form `(\d{1,3}\.){3}` is 3x3 = 9. Same threshold as the
 * shared gate in customParserEngine.hasNestedQuantifier, for the same reason.
 */
const MAX_NESTED_REPEAT_PRODUCT = 64;

// ── Role ranking ────────────────────────────────────────────────────────────
/**
 * Kept identical to the (unexported) ladder in aiAgentIdentity.ts, so `minRole`
 * in a policy rule means exactly what CAPABILITY_MIN_ROLE means there. Two facts
 * worth stating rather than discovering:
 *   • An UNKNOWN role ranks -1 and therefore satisfies no `minRole` — fail closed.
 *     rbac.ts's roleAtLeast() defaults unknown roles to `viewer` instead, which is
 *     fine for a UI guard and is NOT what an authorization core should do.
 *   • `content_developer` (a real rbac.ts role) is deliberately absent here, as it
 *     is in aiAgentIdentity.ts. Consequence, stated plainly: a content_developer
 *     satisfies no minRole and so can grant the agent nothing. That is the
 *     conservative direction, but it is a gap, not a design victory — adding the
 *     role means adding it in BOTH files at once.
 *
 * A Map, not an object literal, and every lookup goes through the two helpers
 * below. An object literal inherits from Object.prototype, so `ROLE_RANK["constructor"]`
 * is the Object FUNCTION and `ROLE_RANK["__proto__"]` is a prototype object — neither
 * is `undefined`, so a `?? -1` fallback never fires, and the resulting `rank < need`
 * comparison is NaN-false, i.e. "the minimum is satisfied". A principal whose stored
 * role string happened to be `constructor` would have passed every minRole gate in the
 * rule set. A Map has no prototype keys at all.
 */
const ROLE_RANK = new Map<string, number>([
  ["viewer", 0], ["readonly", 0], ["user", 1], ["analyst", 2], ["admin", 3], ["superadmin", 4],
]);
const KNOWN_ROLES = [...ROLE_RANK.keys()];

function normaliseRole(role: unknown): string {
  return String(role ?? "").trim().toLowerCase();
}

/** Rank of a principal's role. Anything not on the ladder ranks -1 and satisfies nothing. */
function rankOf(role: string | null | undefined): number {
  const r = ROLE_RANK.get(normaliseRole(role));
  return typeof r === "number" ? r : -1;
}

/** Rank a `minRole` demands, or null when the rule names no role this ladder knows. */
function requiredRank(minRole: unknown): number | null {
  const r = ROLE_RANK.get(normaliseRole(minRole));
  return typeof r === "number" ? r : null;
}

// ── Context ─────────────────────────────────────────────────────────────────

export interface PolicyContext {
  /** Agent type family, e.g. AI_AGENT_TYPE. Required — a decision without one is denied. */
  agentFamily: string;
  /** The accountable principal's role. Unknown/absent satisfies no minRole. */
  role: string | null;
  /** Required. Every decision is tenant-scoped; a blank tenant is denied. */
  tenantId: string;
  /** The action name being attempted. */
  action: string;
  /** The action's arguments. Attacker-influenced — never echoed into a reason string. */
  params: Record<string, any>;
}

// ── Decision helpers ────────────────────────────────────────────────────────

const deny = (reason: string, ruleId: string | null = null): PolicyDecision =>
  ({ effect: "deny", ruleId, reason });

/**
 * Rule ids reach the audit log and operator UIs. They are operator-authored, not
 * attacker-authored, but they are still free text, so control characters are
 * stripped and the length is capped before a reason string quotes one.
 */
function safeId(id: string): string {
  const cleaned = id.replace(/[^\x20-\x7e]/g, "?");
  return cleaned.length > 120 ? `${cleaned.slice(0, 117)}...` : cleaned;
}

// ── Regex safety gate ───────────────────────────────────────────────────────
/**
 * This is a LOCAL, deliberately stricter gate rather than a call to
 * customParserEngine.isSafeRegex(). That module imports ./db, which throws at
 * import time when DATABASE_URL is unset, and the policy decision core is pure by
 * design so it can be evaluated in a unit test and in any process. The cost of
 * that choice is real and is stated here: this gate does NOT automatically inherit
 * hardening added to the shared one.
 *
 * It is tighter on the axes it shares with the other gate (2 unbounded quantifiers
 * vs 3, 200-char patterns vs 500, `(x+){2,}` rejected outright vs a bounded outer
 * up to 4, plus no lookarounds and no backreferences at all). It is NOT a subset:
 * the two gates use different heuristics, and this one accepts shapes
 * customParserEngine.isSafeRegex rejects — `.*.*` (its REDOS_PATTERNS bans adjacent
 * `.*`), `(a)(b)(c)` (three consecutive groups), `\d+\d+x` (adjacent overlapping
 * greedy classes). Those are accepted here because the bound that actually caps the
 * cost on this path is MAX_REGEX_SUBJECT_LENGTH (1024 bytes), not the 16 KB ingest
 * line the shared gate has to survive. So do not read this as "anything allowed here
 * is allowed there"; read it as "this path is bounded by pattern shape AND subject
 * length together".
 */
function isPolicyRegexSafe(pattern: string): boolean {
  if (pattern.length === 0 || pattern.length > MAX_REGEX_PATTERN_LENGTH) return false;
  // Backreferences and lookarounds both multiply backtracking cost in ways the
  // structural walk below cannot account for, and no policy constraint needs them.
  if (/\\[1-9]/.test(pattern)) return false;
  if (/\(\?<?[=!]/.test(pattern)) return false;

  let unbounded = 0;
  let quantifiers = 0;
  // Per open group: `risky` = it contains an unbounded quantifier or an
  // alternation, so quantifying it is the classic exponential shape `(a+)+`;
  // `innerMax` = the largest BOUNDED repetition directly inside it, which
  // multiplies with an outer bounded repetition. The paren walk sees both however
  // deeply they are wrapped — `((a+))+` too.
  const stack: Array<{ risky: boolean; innerMax: number }> = [];
  const markRisky = () => { if (stack.length) stack[stack.length - 1].risky = true; };
  const markInner = (max: number) => {
    if (stack.length && max > stack[stack.length - 1].innerMax) stack[stack.length - 1].innerMax = max;
  };

  // Parse `{n}` / `{n,}` / `{n,m}` at index j (pointing at `{`).
  const brace = (j: number): { ok: boolean; unbounded: boolean; max: number; end: number } => {
    let k = j + 1, body = "";
    while (k < pattern.length && pattern[k] !== "}") { body += pattern[k]; k++; }
    if (k >= pattern.length) return { ok: false, unbounded: false, max: 1, end: j };
    const m = /^(\d+)(,)?(\d+)?$/.exec(body);
    if (!m) return { ok: false, unbounded: false, max: 1, end: j };  // a literal `{`
    const open = !!m[2] && m[3] === undefined;
    const max = open ? Infinity : Number(m[3] ?? m[1]);
    return { ok: true, unbounded: open, max, end: k };
  };

  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === "\\") { i++; continue; }
    if (c === "[") {                                     // character class: no groups inside
      i++;
      if (i < pattern.length && pattern[i] === "^") i++;
      if (i < pattern.length && pattern[i] === "]") i++; // a leading ] is a literal member
      while (i < pattern.length && pattern[i] !== "]") { if (pattern[i] === "\\") i++; i++; }
      continue;
    }
    if (c === "(") {
      stack.push({ risky: false, innerMax: 1 });
      if (pattern[i + 1] === "?") {
        if (pattern[i + 2] === ":") { i += 2; }
        else if (pattern[i + 2] === "<") {              // named group; lookbehind already rejected
          let k = i + 3;
          while (k < pattern.length && pattern[k] !== ">") k++;
          if (k >= pattern.length) return false;
          i = k;
        } else return false;                            // unknown group modifier — refuse
      }
      continue;
    }
    if (c === ")") {
      const grp = stack.pop() ?? { risky: false, innerMax: 1 };
      const n1 = pattern[i + 1];
      let outerUnbounded = n1 === "*" || n1 === "+";
      let outerMax = outerUnbounded ? Infinity : 1;
      if (n1 === "{") {
        const b = brace(i + 1);
        if (b.ok) { outerUnbounded = b.unbounded; outerMax = b.max; }
      }
      const repeats = outerUnbounded || outerMax > 1;
      if (grp.risky && repeats) return false;            // (a+)+ / (a|b)* / (x+){2,} …
      if (!grp.risky && grp.innerMax * outerMax > MAX_NESTED_REPEAT_PRODUCT) return false;
      // Propagate upward: an unbounded/alternating inner keeps the enclosing group
      // risky however deeply it is wrapped, otherwise the bounded product carries.
      if (grp.risky || outerUnbounded) markRisky();
      else markInner(grp.innerMax * outerMax);
      continue;
    }
    if (c === "|") { markRisky(); continue; }
    if (c === "*" || c === "+") { unbounded++; quantifiers++; markRisky(); continue; }
    if (c === "?") { quantifiers++; continue; }          // `x?` adds no repetition
    if (c === "{") {
      const b = brace(i);
      if (!b.ok) continue;                               // literal brace
      quantifiers++;
      if (b.unbounded) { unbounded++; markRisky(); }
      else if (b.max > MAX_BOUNDED_REPEAT) return false;
      else markInner(b.max);
      i = b.end;
      continue;
    }
  }
  if (stack.length !== 0) return false;                  // unbalanced — RegExp would throw anyway
  if (unbounded > MAX_UNBOUNDED_QUANTIFIERS) return false;
  if (quantifiers > MAX_TOTAL_QUANTIFIERS) return false;
  return true;
}

/**
 * Compile-and-cache. Rejections are cached too, so a rule set containing a bad
 * pattern does not re-run the gate on every action. The cache is cleared wholesale
 * when full rather than evicted LRU — crude, but the working set is the current
 * rule set and clearing costs one recompile per pattern.
 */
const REGEX_CACHE_MAX = 256;
const regexCache = new Map<string, RegExp | null>();

function compilePolicyRegex(pattern: unknown): RegExp | null {
  if (typeof pattern !== "string") return null;
  const hit = regexCache.get(pattern);
  if (hit !== undefined) return hit;
  let compiled: RegExp | null = null;
  if (isPolicyRegexSafe(pattern)) {
    try { compiled = new RegExp(pattern); } catch { compiled = null; }
  }
  if (regexCache.size >= REGEX_CACHE_MAX) regexCache.clear();
  regexCache.set(pattern, compiled);
  return compiled;
}

// ── IP / CIDR ───────────────────────────────────────────────────────────────
// Node crypto/net only. `isIP` validates the textual form (and rejects zone ids
// like `fe80::1%eth0`); the arithmetic below converts to a BigInt so v4 and v6
// share one containment test.

export interface ParsedIp { version: 4 | 6; value: bigint }

function ipv4ToBigInt(s: string): bigint | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  let v = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    v = (v << 8n) | BigInt(n);
  }
  return v;
}

function ipv6ToBigInt(raw: string): bigint | null {
  let s = raw;
  // IPv4-mapped tail (`::ffff:10.0.0.1`) — fold the dotted quad into two hextets.
  if (s.includes(".")) {
    const lastColon = s.lastIndexOf(":");
    if (lastColon < 0) return null;
    const v4 = ipv4ToBigInt(s.slice(lastColon + 1));
    if (v4 === null) return null;
    s = `${s.slice(0, lastColon + 1)}${((v4 >> 16n) & 0xffffn).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  let groups: string[];
  if (halves.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return null;                       // `::` stands for at least one group
    groups = [...head, ...new Array(fill).fill("0"), ...tail];
  } else {
    groups = head;
  }
  if (groups.length !== 8) return null;
  let v = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    v = (v << 16n) | BigInt(parseInt(g, 16));
  }
  return v;
}

/** Parse an address. Anything unparseable returns null and the caller fails closed. */
export function parseIpAddress(raw: unknown): ParsedIp | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  if (!s || s.length > 45) return null;
  const v = isIP(s);
  if (v === 4) { const value = ipv4ToBigInt(s); return value === null ? null : { version: 4, value }; }
  if (v === 6) { const value = ipv6ToBigInt(s); return value === null ? null : { version: 6, value }; }
  return null;
}

export interface ParsedCidr { version: 4 | 6; base: bigint; bits: number }

/**
 * Parse `addr/len`. An explicit prefix length is REQUIRED — a bare address in a
 * cidr_in list is ambiguous (host route? typo?) and guessing /32 for one author
 * and /24 for another is exactly the kind of silent widening this engine exists to
 * prevent. Host bits in a non-normalised value (`10.0.0.5/8`) are masked off.
 */
export function parseCidr(raw: unknown): ParsedCidr | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  const slash = s.lastIndexOf("/");
  if (slash <= 0) return null;
  const ip = parseIpAddress(s.slice(0, slash));
  if (!ip) return null;
  const lenStr = s.slice(slash + 1);
  if (!/^\d{1,3}$/.test(lenStr)) return null;
  const bits = Number(lenStr);
  const total = ip.version === 4 ? 32 : 128;
  if (bits > total) return null;
  const shift = BigInt(total - bits);
  return { version: ip.version, base: (ip.value >> shift) << shift, bits };
}

/**
 * Containment. Address families are kept strictly separate: `::ffff:10.0.0.1` is
 * NOT inside `10.0.0.0/8` here. Mapping v6-encoded v4 into v4 space would make a
 * deny list quietly match more than it says, and an allow list quietly match less;
 * a rule set that must cover both writes both.
 */
export function cidrContains(cidr: ParsedCidr, ip: ParsedIp): boolean {
  if (cidr.version !== ip.version) return false;
  const shift = BigInt((ip.version === 4 ? 32 : 128) - cidr.bits);
  return (ip.value >> shift) === (cidr.base >> shift);
}

// ── Field access ────────────────────────────────────────────────────────────

const FORBIDDEN_PATH_SEGMENTS = new Set(["__proto__", "prototype", "constructor"]);

function splitFieldPath(field: unknown): string[] | null {
  if (typeof field !== "string") return null;
  const f = field.trim();
  if (!f || f.length > MAX_FIELD_PATH_LENGTH) return null;
  const parts = f.split(".");
  if (parts.length > MAX_FIELD_PATH_DEPTH) return null;
  for (const p of parts) if (!p || FORBIDDEN_PATH_SEGMENTS.has(p)) return null;
  return parts;
}

/**
 * Read a dot path out of params. Own properties only — a constraint must never be
 * satisfied by something inherited from Object.prototype. `null`/`undefined` are
 * reported as ABSENT, so "the field is explicitly null" and "the field is missing"
 * both fail a constraint rather than one of them sneaking through as a value.
 */
function readField(params: any, path: string[]): { present: boolean; value: any } {
  let cur: any = params;
  for (const seg of path) {
    if (cur === null || typeof cur !== "object") return { present: false, value: undefined };
    if (!Object.prototype.hasOwnProperty.call(cur, seg)) return { present: false, value: undefined };
    cur = cur[seg];
  }
  if (cur === undefined || cur === null) return { present: false, value: undefined };
  return { present: true, value: cur };
}

function isScalar(v: any): boolean {
  const t = typeof v;
  return t === "string" || t === "boolean" || (t === "number" && Number.isFinite(v));
}

/**
 * Scalar equality is compared on the canonical STRING form, so 8080 and "8080"
 * are the same value and so are true and "true". Deliberate: params arrive as JSON
 * of varying shape, and a type mismatch silently disarming a `deny` rule is a far
 * worse failure than an allow rule matching a numeric string.
 */
function scalarEquals(a: any, b: any): boolean {
  return String(a) === String(b);
}

// ── Constraint evaluation ───────────────────────────────────────────────────

/**
 * Three outcomes, not two. See the header: "no_match" is a decided fact about the
 * DATA, "unevaluable" is "this constraint cannot be decided here" — either a defect
 * in the RULE or an argument this engine refuses to judge — and only the second one
 * can make a deny fire that would otherwise not have.
 */
type ConstraintOutcome = "match" | "no_match" | "unevaluable";

const KNOWN_OPS = new Set([
  "equals", "not_equals", "in", "not_in", "matches", "not_matches",
  "cidr_in", "cidr_not_in", "max_length",
]);

/** Normalise a cidr_in/cidr_not_in value to a list; null = the rule is defective. */
function toCidrList(value: any): ParsedCidr[] | null {
  const raw = Array.isArray(value) ? value : [value];
  if (raw.length === 0 || raw.length > MAX_IN_LIST_LENGTH) return null;
  const out: ParsedCidr[] = [];
  for (const entry of raw) {
    const c = parseCidr(entry);
    if (!c) return null;                    // one bad CIDR poisons the whole constraint
    out.push(c);
  }
  return out;
}

/** Normalise an in/not_in value to a scalar list; null = the rule is defective. */
function toScalarList(value: any): any[] | null {
  if (!Array.isArray(value)) return null;
  if (value.length === 0 || value.length > MAX_IN_LIST_LENGTH) return null;
  for (const v of value) if (!isScalar(v)) return null;
  return value;
}

export function evaluateConstraint(
  constraint: PolicyConstraint,
  params: Record<string, any>,
): ConstraintOutcome {
  if (!constraint || typeof constraint !== "object") return "unevaluable";
  const op = String((constraint as any).op ?? "");
  if (!KNOWN_OPS.has(op)) return "unevaluable";
  const path = splitFieldPath((constraint as any).field);
  if (!path) return "unevaluable";

  const { present, value } = readField(params, path);
  const target = (constraint as any).value;

  switch (op) {
    case "equals":
    case "not_equals": {
      if (!isScalar(target)) return "unevaluable";
      // An absent or non-scalar field asserts nothing — including for not_equals.
      // "the field I am not allowed to set to X is missing" is not proof it is not X.
      if (!present || !isScalar(value)) return "no_match";
      const eq = scalarEquals(value, target);
      return (op === "equals" ? eq : !eq) ? "match" : "no_match";
    }

    case "in":
    case "not_in": {
      const list = toScalarList(target);
      if (!list) return "unevaluable";
      if (!present || !isScalar(value)) return "no_match";
      const found = list.some((v) => scalarEquals(value, v));
      return (op === "in" ? found : !found) ? "match" : "no_match";
    }

    case "matches":
    case "not_matches": {
      const re = compilePolicyRegex(target);
      if (!re) return "unevaluable";           // unsafe shape, too long, or would not compile
      if (!present) return "no_match";
      // Strings and finite numbers only. A boolean/object/array field cannot be
      // pattern-matched meaningfully, and stringifying one would invent a subject —
      // so this is UNEVALUABLE, not "does not match". Reporting no_match would mean
      // a caller disarms `deny when command matches /rm -rf/` by sending
      // `command: ["rm","-rf","/"]`, which the constraint then declares clean.
      const t = typeof value;
      if (t !== "string" && !(t === "number" && Number.isFinite(value))) return "unevaluable";
      const subject = String(value);
      // Over the cap we refuse to run the regex at all rather than truncate —
      // truncating changes what `^…$` means and would silently alter the decision.
      // Refusing is UNEVALUABLE for the same reason as above: as "no_match" it would
      // be a length oracle on every deny — a 1024-byte argument trips the deny and
      // the same argument padded to 1025 bytes sails past it.
      if (subject.length > MAX_REGEX_SUBJECT_LENGTH) return "unevaluable";
      re.lastIndex = 0;
      const hit = re.test(subject);
      return (op === "matches" ? hit : !hit) ? "match" : "no_match";
    }

    case "cidr_in":
    case "cidr_not_in": {
      const cidrs = toCidrList(target);
      if (!cidrs) return "unevaluable";
      if (!present) return "no_match";
      // Present, but not an address this module can parse: `"127.1"`, `"0x7f000001"`,
      // `"0177.0.0.1"`, a number, an object. Containment is genuinely UNDECIDED, so
      // it is unevaluable rather than false. As "no_match" it was a straight bypass
      // of every cidr deny — including the shipped loopback guard — because the
      // firewall/EDR downstream of the gateway resolves the shorthand forms that
      // net.isIP rejects, so `block_ip("127.1")` would have been allowed and then
      // blocked loopback anyway.
      const ip = typeof value === "string" ? parseIpAddress(value) : null;
      if (!ip) return "unevaluable";
      const inside = cidrs.some((c) => cidrContains(c, ip));
      return (op === "cidr_in" ? inside : !inside) ? "match" : "no_match";
    }

    case "max_length": {
      if (typeof target !== "number" || !Number.isInteger(target) || target < 0) return "unevaluable";
      if (!present) return "no_match";
      // Only things with a defined length. A number has no length; asking for one
      // would mean picking a rendering, and the rule author did not pick it.
      if (typeof value === "string") return value.length <= target ? "match" : "no_match";
      if (Array.isArray(value)) return value.length <= target ? "match" : "no_match";
      return "no_match";
    }
  }
  return "unevaluable";
}

// ── Rule matching ───────────────────────────────────────────────────────────

function matchRule(rule: PolicyRule, ctx: PolicyContext): ConstraintOutcome {
  // Tenant scoping first — it is the isolation boundary, and getting it wrong is a
  // critical defect, so it is not buried under the cheaper checks.
  const ruleTenant = (rule as any).tenantId;
  if (ruleTenant !== undefined && ruleTenant !== null) {
    if (typeof ruleTenant !== "string") return "unevaluable";
    const scoped = ruleTenant.trim();
    // An empty string is not "platform-wide" — that is spelled `null`/absent. A
    // rule that meant to name a tenant and named nothing is a defect.
    if (!scoped) return "unevaluable";
    if (scoped !== ctx.tenantId) return "no_match";
  }

  const family = (rule as any).agentFamily;
  if (family !== undefined && family !== null) {
    if (typeof family !== "string" || !family.trim()) return "unevaluable";
    if (family.trim() !== ctx.agentFamily) return "no_match";
  }

  const actions = (rule as any).actions;
  if (actions !== undefined && actions !== null) {
    if (!Array.isArray(actions) || actions.length === 0 || actions.length > MAX_ACTIONS_PER_RULE) {
      return "unevaluable";
    }
    // Exact names only. There is no wildcard in the contract, and inventing one
    // here would mean a rule set written against the contract could be read more
    // broadly than it was written. "Any action" is spelled by omitting `actions`.
    let hit = false;
    for (const a of actions) {
      if (typeof a !== "string") return "unevaluable";
      if (a === ctx.action) hit = true;
    }
    if (!hit) return "no_match";
  }

  const minRole = (rule as any).minRole;
  if (minRole !== undefined && minRole !== null) {
    if (typeof minRole !== "string") return "unevaluable";
    const need = requiredRank(minRole);
    if (need === null) return "unevaluable";            // an unknown minRole is a defect
    if (rankOf(ctx.role) < need) return "no_match";
  }

  const constraints = (rule as any).constraints;
  if (constraints !== undefined && constraints !== null) {
    if (!Array.isArray(constraints) || constraints.length > MAX_CONSTRAINTS_PER_RULE) {
      return "unevaluable";
    }
    // Constraints are conjunctive. Every one is evaluated rather than
    // short-circuiting on the first no_match, because an unevaluable constraint
    // later in the list must still be seen — it is what makes a broken deny fire.
    let sawNoMatch = false;
    let sawUnevaluable = false;
    for (const c of constraints) {
      const outcome = evaluateConstraint(c as PolicyConstraint, ctx.params);
      if (outcome === "unevaluable") sawUnevaluable = true;
      else if (outcome === "no_match") sawNoMatch = true;
    }
    if (sawUnevaluable) return "unevaluable";
    if (sawNoMatch) return "no_match";
  }

  return "match";
}

// ── The decision ────────────────────────────────────────────────────────────

interface Candidate { rule: PolicyRule; id: string; priority: number; viaDefect: boolean }

function priorityOf(rule: PolicyRule): number {
  const p = (rule as any).priority;
  return typeof p === "number" && Number.isFinite(p) ? p : 0;
}

/** Higher priority first; ties on the lexicographically smallest id, so the rule
 *  named in the audit record is reproducible for a given rule set and context. */
function pickBest(cands: Candidate[]): Candidate | null {
  let best: Candidate | null = null;
  for (const c of cands) {
    if (!best) { best = c; continue; }
    if (c.priority > best.priority) { best = c; continue; }
    if (c.priority === best.priority && c.id < best.id) best = c;
  }
  return best;
}

/**
 * Evaluate a rule set against one action in one context.
 *
 * Pure and synchronous: no I/O, no clock, no global state. The same rules and the
 * same context always produce the same decision, which is what makes the decision
 * reproducible from the audit record.
 */
export function evaluatePolicy(
  rules: PolicyRule[] | null | undefined,
  ctx: PolicyContext | null | undefined,
): PolicyDecision {
  if (!ctx || typeof ctx !== "object") return deny("no policy context");
  const tenantId = typeof ctx.tenantId === "string" ? ctx.tenantId.trim() : "";
  if (!tenantId) return deny("no tenant scope on the request");
  const action = typeof ctx.action === "string" ? ctx.action.trim() : "";
  if (!action) return deny("no action named");
  const agentFamily = typeof ctx.agentFamily === "string" ? ctx.agentFamily.trim() : "";
  if (!agentFamily) return deny("no agent family on the request");

  if (!Array.isArray(rules)) return deny("policy rule set is unavailable");
  if (rules.length > MAX_POLICY_RULES) {
    // Not "evaluate the first 500": dropping rules can drop a deny.
    return deny(`policy rule set exceeds ${MAX_POLICY_RULES} rules — refusing to evaluate a truncated set`);
  }

  const normalised: PolicyContext = {
    agentFamily,
    role: typeof ctx.role === "string" ? ctx.role : null,
    tenantId,
    action,
    // A non-object params blob becomes {}: every field then reads as absent, so
    // any constraint-gated allow fails and any allow-all rule is unaffected.
    params: (ctx.params && typeof ctx.params === "object") ? ctx.params : {},
  };

  const denies: Candidate[] = [];
  const escalates: Candidate[] = [];
  const allows: Candidate[] = [];

  for (const rule of rules) {
    if (!rule || typeof rule !== "object") {
      // A non-object entry could have been a deny. We cannot show it was not.
      return deny("policy rule set contains an entry that is not a rule");
    }
    const effect = (rule as any).effect as PolicyEffect | undefined;
    const rawId = (rule as any).id;
    const id = typeof rawId === "string" ? rawId.trim() : "";

    // Deny rules are handled by the second pass below, so the "a deny is never
    // skipped" rule lives in exactly one place.
    if (effect === "deny") continue;
    if (effect !== "allow" && effect !== "escalate") {
      // An unrecognised or missing effect could have been a deny, and we cannot
      // show that it was not. Skipping it is the one failure mode that widens
      // authority, so the whole evaluation denies instead. validatePolicyRule()
      // exists so this is caught while an operator is looking at the rule.
      return deny("policy rule set contains a rule with an unrecognised effect", null);
    }
    // A well-formed effect with an unusable id grants nothing: dropping an allow
    // can only narrow authority, and a decision must be able to name its rule.
    if (!id) continue;

    const outcome = matchRule(rule, normalised);
    if (outcome === "no_match") continue;
    if (outcome === "unevaluable") continue;             // allow/escalate only, grants nothing
    (effect === "allow" ? allows : escalates).push({ rule, id, priority: priorityOf(rule), viaDefect: false });
  }

  // Second pass: deny rules only. Kept separate so a deny is never skipped by an
  // early `continue` in the loop above, and so "an id-less deny denies the whole
  // evaluation" and "an unevaluable deny applies" are each stated once.
  for (const rule of rules) {
    const effect = (rule as any)?.effect;
    if (effect !== "deny") continue;
    const rawId = (rule as any).id;
    const id = typeof rawId === "string" && rawId.trim() ? rawId.trim() : "";
    if (!id) return deny("policy rule set contains a deny rule with no usable id", null);
    const outcome = matchRule(rule, normalised);
    if (outcome === "no_match") continue;
    denies.push({ rule, id, priority: priorityOf(rule), viaDefect: outcome === "unevaluable" });
  }

  // DENY BEATS EVERYTHING, at any priority.
  const d = pickBest(denies);
  if (d) {
    return {
      effect: "deny",
      ruleId: d.id,
      reason: d.viaDefect
        ? `denied by rule "${safeId(d.id)}" — the rule could not be fully evaluated and a deny is not allowed to fail open`
        : `denied by rule "${safeId(d.id)}"`,
    };
  }

  // ESCALATE BEATS ALLOW.
  const e = pickBest(escalates);
  if (e) return { effect: "escalate", ruleId: e.id, reason: `escalated to human review by rule "${safeId(e.id)}"` };

  const a = pickBest(allows);
  if (a) return { effect: "allow", ruleId: a.id, reason: `allowed by rule "${safeId(a.id)}"` };

  // DEFAULT DENY.
  return deny("no policy rule allows this action");
}

// ── Rule set hash ───────────────────────────────────────────────────────────

/**
 * Bumping this invalidates every outstanding attestation token by construction.
 *
 * v2: the `actions` list is JSON-quoted per entry instead of comma-joined raw. v1
 * joined on a bare comma, and validatePolicyRule permits a comma inside an action
 * name, so `actions: ["a,b"]` and `actions: ["a","b"]` canonicalised to the same
 * bytes — two rule sets with different authority hashing identically, which is the
 * one substitution the policyHash exists to prevent. The other delimiters here are
 * already unambiguous (\x01/\x02 inside a constraint, and every `|`-joined rule
 * field carries a fixed label, so no value can impersonate a following field).
 */
const POLICY_HASH_VERSION = "aiAgentPolicy.setHash.v2";

/** JSON-quote a value's string form so it is self-delimiting in a concatenation. */
const q = (v: unknown): string => JSON.stringify(String(v ?? ""));

function canonicalJson(v: any, depth = 0): string {
  if (depth > 8) return '"__depth_exceeded__"';
  if (v === null || v === undefined) return "null";
  const t = typeof v;
  if (t === "string" || t === "boolean") return JSON.stringify(v);
  if (t === "number") return Number.isFinite(v) ? JSON.stringify(v) : '"__nonfinite__"';
  if (Array.isArray(v)) {
    // Sorted: for `in`/`not_in`/cidr lists the order carries no meaning, so two
    // rule sets that differ only in list order are the same policy and must hash
    // the same — otherwise a cosmetic edit would invalidate every live token.
    return `[${v.map((x) => canonicalJson(x, depth + 1)).sort().join(",")}]`;
  }
  if (t === "object") {
    const keys = Object.keys(v).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k], depth + 1)}`).join(",")}}`;
  }
  return '"__unsupported__"';   // function / symbol / bigint — never valid in a rule
}

function canonicalConstraint(c: any): string {
  return [
    q(c?.field),
    q(c?.op),
    canonicalJson(c?.value),
  ].join("\x01");
}

function canonicalRule(rule: any): string {
  // ABSENT and EMPTY are different policies and must hash differently: an absent
  // `actions` means "any action", an empty one is a defect that makes the rule
  // unevaluable; an absent `tenantId` is platform-wide, an empty string is a defect.
  // Flattening either pair to "" would let an operator swap one for the other under
  // a token that had already committed to the hash. canonicalJson renders
  // undefined/null as `null` and "" as `""`, so the two stay distinguishable.
  const actions = Array.isArray(rule?.actions)
    ? `[${[...rule.actions].map((a) => q(a)).sort().join(",")}]`
    : canonicalJson(rule?.actions);
  const constraints = Array.isArray(rule?.constraints)
    ? `[${rule.constraints.map(canonicalConstraint).sort().join("\x02")}]`
    : canonicalJson(rule?.constraints);
  return [
    `id=${q(rule?.id)}`,
    `effect=${q(rule?.effect)}`,
    `family=${canonicalJson(rule?.agentFamily)}`,
    `minRole=${canonicalJson(rule?.minRole)}`,
    `tenant=${canonicalJson(rule?.tenantId)}`,
    `priority=${typeof rule?.priority === "number" && Number.isFinite(rule.priority) ? String(rule.priority) : "0"}`,
    `actions=${actions}`,
    `constraints=${constraints}`,
  ].join("|");
}

/**
 * Stable, ORDER-INDEPENDENT hash of a whole rule set — the `policyHash` an
 * attestation token commits to, so any semantic policy change invalidates every
 * outstanding token rather than letting a token minted under the old set keep
 * authorising under the new one.
 *
 * Order independence comes from hashing each rule and sorting the digests, so
 * re-ordering rows (a `SELECT` without an `ORDER BY`, an operator dragging a rule
 * up a list) does not churn the hash and mass-invalidate tokens.
 *
 * `description` is deliberately EXCLUDED: it is documentation, it changes no
 * decision, and including it would mean fixing a typo in a comment logs every
 * running agent out. Everything that can change a decision IS included, INCLUDING
 * the absent-vs-empty distinction (an absent `actions` is "any action", an empty one
 * is a defect) which the two render differently.
 *
 * One bounded exception, stated rather than hidden: canonicalJson stops at depth 8
 * and renders anything below it as a constant. Two constraint `value`s that differ
 * only below depth 8 hash the same — but no operator here reads a value nested that
 * deep (every op wants a scalar, a list of scalars, or a string), so both are
 * unevaluable whatever they contain, and the decision is identical either way.
 *
 * A non-array argument hashes as the empty set. That is not silent: the empty-set
 * hash will not equal the hash the token committed to, so verification fails —
 * losing the rule set denies rather than authorises.
 */
export function computePolicySetHash(rules: PolicyRule[] | null | undefined): string {
  const list = Array.isArray(rules) ? rules : [];
  const digests = list
    .map((r) => createHash("sha256").update(canonicalRule(r), "utf8").digest("hex"))
    .sort();
  return createHash("sha256")
    .update(`${POLICY_HASH_VERSION}|${digests.length}|${digests.join(",")}`, "utf8")
    .digest("hex");
}

// ── Write-time validation ───────────────────────────────────────────────────

/**
 * Everything a rule can get wrong that would otherwise make it silently never
 * match (or, worse, make a deny unevaluable). Called at write time so a bad rule
 * is rejected while an operator is looking at it, instead of at 03:00 by an agent.
 *
 * This is a syntactic check. It cannot tell whether a rule is the rule you MEANT —
 * an `equals` on a field the action never sets is well-formed and useless, and no
 * validator here will notice.
 */
export function validatePolicyRule(rule: PolicyRule | null | undefined): string[] {
  const problems: string[] = [];
  if (!rule || typeof rule !== "object") return ["rule is not an object"];
  const r = rule as any;

  if (typeof r.id !== "string" || !r.id.trim()) problems.push("id must be a non-empty string");
  else if (r.id.length > MAX_RULE_ID_LENGTH) problems.push(`id exceeds ${MAX_RULE_ID_LENGTH} characters`);

  if (r.effect !== "allow" && r.effect !== "deny" && r.effect !== "escalate") {
    problems.push('effect must be one of "allow", "deny", "escalate"');
  }

  if (r.description !== undefined && r.description !== null) {
    if (typeof r.description !== "string") problems.push("description must be a string");
    else if (r.description.length > 500) problems.push("description exceeds 500 characters");
  }

  if (r.agentFamily !== undefined && r.agentFamily !== null) {
    if (typeof r.agentFamily !== "string" || !r.agentFamily.trim()) {
      problems.push("agentFamily must be a non-empty string when present (omit it for any family)");
    } else if (r.agentFamily.length > 100) problems.push("agentFamily exceeds 100 characters");
  }

  if (r.tenantId !== undefined && r.tenantId !== null) {
    if (typeof r.tenantId !== "string" || !r.tenantId.trim()) {
      problems.push("tenantId must be a non-empty string when present (use null for platform-wide)");
    } else if (r.tenantId.length > 100) problems.push("tenantId exceeds 100 characters");
  }

  if (r.minRole !== undefined && r.minRole !== null) {
    if (typeof r.minRole !== "string" || requiredRank(r.minRole) === null) {
      problems.push(`minRole must be one of: ${KNOWN_ROLES.join(", ")}`);
    }
  }

  if (r.priority !== undefined && r.priority !== null) {
    if (typeof r.priority !== "number" || !Number.isFinite(r.priority) || !Number.isInteger(r.priority)) {
      problems.push("priority must be a finite integer");
    } else if (Math.abs(r.priority) > 1_000_000) problems.push("priority must be within +/-1000000");
  }

  if (r.actions !== undefined && r.actions !== null) {
    if (!Array.isArray(r.actions)) problems.push("actions must be an array (omit it for any action)");
    else if (r.actions.length === 0) problems.push("actions must not be empty (omit it for any action)");
    else if (r.actions.length > MAX_ACTIONS_PER_RULE) problems.push(`actions exceeds ${MAX_ACTIONS_PER_RULE} entries`);
    else {
      for (const a of r.actions) {
        if (typeof a !== "string" || !a.trim()) { problems.push("every action must be a non-empty string"); break; }
        if (a.length > 100) { problems.push("action names must be 100 characters or fewer"); break; }
        // matchRule compares action names EXACTLY, against a context action that has
        // already been trimmed. `"block_ip "` therefore matches nothing, ever — and
        // on a deny rule that is a silent hole, not a cosmetic slip. agentFamily and
        // tenantId are trim-compared at match time so they do not have this problem;
        // actions are not, so the surrounding whitespace has to be refused here.
        if (a !== a.trim()) {
          problems.push(`action "${a.trim()}" has leading or trailing whitespace — action names are matched exactly and would never match`);
          break;
        }
      }
    }
  }

  if (r.constraints !== undefined && r.constraints !== null) {
    if (!Array.isArray(r.constraints)) problems.push("constraints must be an array");
    else if (r.constraints.length > MAX_CONSTRAINTS_PER_RULE) {
      problems.push(`constraints exceeds ${MAX_CONSTRAINTS_PER_RULE} entries`);
    } else {
      r.constraints.forEach((c: any, i: number) => {
        const at = `constraints[${i}]`;
        if (!c || typeof c !== "object") { problems.push(`${at} is not an object`); return; }
        if (!splitFieldPath(c.field)) {
          problems.push(`${at}.field must be a dot path of at most ${MAX_FIELD_PATH_DEPTH} non-empty segments and must not traverse __proto__/prototype/constructor`);
        }
        const op = String(c.op ?? "");
        if (!KNOWN_OPS.has(op)) { problems.push(`${at}.op "${op}" is not a supported operator`); return; }
        switch (op) {
          case "equals":
          case "not_equals":
            if (!isScalar(c.value)) problems.push(`${at}.value must be a string, finite number, or boolean`);
            break;
          case "in":
          case "not_in":
            if (!toScalarList(c.value)) {
              problems.push(`${at}.value must be a non-empty array of at most ${MAX_IN_LIST_LENGTH} scalars`);
            }
            break;
          case "matches":
          case "not_matches":
            if (typeof c.value !== "string") problems.push(`${at}.value must be a regex string`);
            else if (!compilePolicyRegex(c.value)) {
              problems.push(`${at}.value is not a safe regex — patterns are capped at ${MAX_REGEX_PATTERN_LENGTH} characters, ${MAX_UNBOUNDED_QUANTIFIERS} unbounded quantifiers, no nested quantifiers, no backreferences, no lookarounds`);
            }
            break;
          case "cidr_in":
          case "cidr_not_in":
            if (!toCidrList(c.value)) {
              problems.push(`${at}.value must be a CIDR string (or array of them) with an explicit prefix length, e.g. "10.0.0.0/8" or "2001:db8::/32"`);
            }
            break;
          case "max_length":
            if (typeof c.value !== "number" || !Number.isInteger(c.value) || c.value < 0) {
              problems.push(`${at}.value must be a non-negative integer`);
            }
            break;
        }
      });
    }
  }

  return problems;
}

/** Validate a whole set. Returns per-rule problems; an empty result means installable. */
export function validatePolicyRuleSet(rules: PolicyRule[] | null | undefined): Array<{ index: number; ruleId: string | null; problems: string[] }> {
  if (!Array.isArray(rules)) return [{ index: -1, ruleId: null, problems: ["rule set is not an array"] }];
  const out: Array<{ index: number; ruleId: string | null; problems: string[] }> = [];
  if (rules.length > MAX_POLICY_RULES) {
    out.push({ index: -1, ruleId: null, problems: [`rule set exceeds ${MAX_POLICY_RULES} rules`] });
  }
  const seen = new Set<string>();
  rules.forEach((rule, index) => {
    const problems = validatePolicyRule(rule);
    const id = typeof (rule as any)?.id === "string" ? (rule as any).id.trim() : "";
    // Duplicate ids break the tie-break's reproducibility and make an audit record
    // ambiguous about which rule actually decided.
    if (id) {
      if (seen.has(id)) problems.push(`duplicate rule id "${id}"`);
      seen.add(id);
    }
    if (problems.length) out.push({ index, ruleId: id || null, problems });
  });
  return out;
}

// ── Default rule set ────────────────────────────────────────────────────────

/**
 * The starter set. It encodes exactly what aiAgentIdentity.CAPABILITY_MIN_ROLE
 * already enforces — create_ticket at analyst, block_ip / isolate_host /
 * run_playbook at admin — so turning the policy engine on changes no behaviour on
 * day one. Everything else in the ~22-action catalogue is covered by DEFAULT DENY,
 * which is why there is no catch-all deny rule here.
 *
 * The admin action list is derived from SIDE_EFFECT_CAPABILITIES rather than typed
 * out, so a NEW side-effecting capability lands at admin by default instead of
 * falling through to the default deny with nobody noticing it was never policied.
 */
const ADMIN_ACTIONS: string[] = (SIDE_EFFECT_CAPABILITIES as readonly string[])
  .filter((c) => c !== "create_ticket");

export const DEFAULT_POLICY_RULES: PolicyRule[] = [
  {
    id: "default-deny-block-loopback",
    description: "Never blocklist loopback, the unspecified address, or the broadcast address.",
    agentFamily: AI_AGENT_TYPE,
    actions: ["block_ip"],
    tenantId: null,
    // A narrow footgun guard, NOT a safe-list. It does not cover RFC1918 space,
    // this tenant's own egress addresses, its DNS resolvers, or its VPN
    // concentrator — blocking any of those is still permitted by this set and
    // must be denied by a tenant-scoped rule the operator writes.
    constraints: [{
      field: "ip",
      op: "cidr_in",
      value: ["127.0.0.0/8", "::1/128", "0.0.0.0/32", "255.255.255.255/32"],
    }],
    effect: "deny",
    priority: 100,
  },
  {
    id: "default-allow-create-ticket",
    description: "Opening an offense/ticket from findings is ordinary analyst work.",
    agentFamily: AI_AGENT_TYPE,
    actions: ["create_ticket"],
    minRole: "analyst",
    tenantId: null,
    effect: "allow",
    priority: 10,
  },
  {
    id: "default-allow-response-actions",
    description: "Containment actions change the world; admin only.",
    agentFamily: AI_AGENT_TYPE,
    actions: ADMIN_ACTIONS,
    minRole: "admin",
    tenantId: null,
    effect: "allow",
    priority: 10,
  },
];

// ── Active rule set ─────────────────────────────────────────────────────────
// A process-local holder so the gateway has one place to ask "what policy is in
// force, and what is its hash?". It is NOT a distributed rule store: whoever loads
// rules from the database installs them here, and until they do, the defaults are
// what is in force. Stated because an in-memory set that looks authoritative but is
// per-process is exactly the drift this codebase keeps removing.

let activeRules: PolicyRule[] = [...DEFAULT_POLICY_RULES];
let activeHash: string = computePolicySetHash(activeRules);

/**
 * A COPY. `readonly` is a compile-time annotation only: returning the live array let
 * any caller — routes.ts hands this straight to a JSON response — do
 * `(getActivePolicyRules() as PolicyRule[]).push(someAllowRule)` and install a rule
 * that activeHash does not cover. Every outstanding attestation token would keep
 * verifying against the old hash while the new allow was already in force, which is
 * exactly the "token cannot outlive the policy it was issued under" property the
 * hash exists to provide. The rule objects themselves are still shared; a caller
 * that mutates one is out of contract, but it can no longer change the SET.
 */
export function getActivePolicyRules(): readonly PolicyRule[] { return [...activeRules]; }
export function getActivePolicyHash(): string { return activeHash; }

/**
 * Install a rule set. Validation is total and the install is ALL-OR-NOTHING: a set
 * containing one bad rule is refused entirely rather than partially applied,
 * because a partially applied set is a policy nobody wrote. On refusal the previous
 * set stays in force.
 */
export function setActivePolicyRules(rules: PolicyRule[] | null | undefined): {
  installed: boolean;
  hash: string;
  problems: Array<{ index: number; ruleId: string | null; problems: string[] }>;
} {
  const problems = validatePolicyRuleSet(rules);
  if (problems.length > 0) {
    log.warn(`policy rule set refused: ${problems.length} rule(s) invalid — previous set (${activeRules.length} rules) stays in force`);
    return { installed: false, hash: activeHash, problems };
  }
  activeRules = [...(rules as PolicyRule[])];
  activeHash = computePolicySetHash(activeRules);
  log.info(`policy rule set installed: ${activeRules.length} rules, hash ${activeHash.slice(0, 12)}`);
  return { installed: true, hash: activeHash, problems: [] };
}

/** Evaluate against whatever set is currently in force. */
export function evaluateActivePolicy(ctx: PolicyContext | null | undefined): PolicyDecision {
  return evaluatePolicy(activeRules, ctx);
}

// ── Test hooks ──────────────────────────────────────────────────────────────
// evaluatePolicy/computePolicySetHash/validatePolicyRule are pure and need no
// hook. These exist only for the module-level active set, so a test can drive
// evaluateActivePolicy() without a database or a route.

export function __setPolicyRulesForTests(rules: PolicyRule[]): void {
  activeRules = [...rules];
  activeHash = computePolicySetHash(activeRules);
  regexCache.clear();
}

export function __resetPolicyRulesForTests(): void {
  activeRules = [...DEFAULT_POLICY_RULES];
  activeHash = computePolicySetHash(activeRules);
  regexCache.clear();
}
