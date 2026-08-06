/**
 * ExSIEM — continuous verification for the AI investigator: "has its behaviour
 * changed?", answered from the action stream.
 *
 * ── WHAT THIS IS, PRECISELY ─────────────────────────────────────────────────
 * DETERMINISTIC ACTION-PATTERN ANOMALY DETECTION over a bounded, per-principal
 * rolling window of decisions the gateway already made. It counts denials,
 * distinct denied action names, destructive-action rate, first-ever use of a
 * destructive action, and hour-of-day for destructive actions. That is the whole
 * of it: five counters and two thresholds.
 *
 * It is NOT semantic model-drift detection, NOT embedding- or activation-based
 * behavioural attestation, and NOT evidence that the model reasoning inside the
 * runtime is the expected one. That problem is open (see ATTESTATION_SCOPE in
 * aiAgentContract.ts, which says so in the same words), and nothing here should
 * be quoted as having solved it. A steered planner that asks for exactly the
 * actions a healthy planner would ask for, at the usual rate, at the usual hour,
 * is invisible to this module by construction.
 *
 * What it does catch is the noisy failure mode that actually shows up in logs: a
 * planner being probed or steered enumerates the boundary. It tries things that
 * get refused, it tries several DIFFERENT things that get refused, it starts
 * doing destructive work at a rate or an hour that does not match what this
 * principal has done before. Those are cheap to count and hard to fake while
 * still achieving anything.
 *
 * ── IT CAN ONLY RESTRICT, NEVER GRANT ───────────────────────────────────────
 * The verdict is one input to `aiAgentGateway`'s decision, alongside capability
 * (aiAgentIdentity), policy (aiAgentPolicy) and revocation (aiAgentRevocation).
 * A high score can downgrade an otherwise-allowed action to escalate/contain; a
 * score of 0 authorises nothing on its own. So a MISSED signal here is a missed
 * detection, not an authorization bypass — which is why the design leans toward
 * silence wherever the evidence is thin, rather than toward alarm.
 *
 * ── COLD START: SILENCE, NOT ALARM ──────────────────────────────────────────
 * A brand-new deployment has no baseline. Manufacturing "this principal has
 * never done that before!" out of an empty window would auto-contain the agent
 * on day one — a fabricated finding, the exact defect class this codebase keeps
 * removing. So every baseline-dependent signal has an explicit, stated minimum
 * sample size and contributes ZERO below it:
 *
 *   destructive_velocity  needs >= MIN_BASELINE_SAMPLES retained decisions AND a
 *                         retained span >= MIN_BASELINE_SPAN_MS.
 *   novel_destructive     needs >= MIN_BASELINE_SAMPLES recorded decisions for
 *                         this principal.
 *   off_hours             needs >= MIN_HOUR_PROFILE_SAMPLES destructive actions
 *                         already in this principal's hour profile, AND that
 *                         profile must be populated in at least
 *                         MIN_HOUR_PROFILE_DISTINCT_HOURS distinct hours. A count
 *                         floor alone is not enough: 50 blocks issued during one
 *                         incident all land in one or two buckets, and every
 *                         other hour of the day is then "unprecedented" for a
 *                         principal that has simply never been observed idle.
 *                         That is a manufactured finding, so the shape of the
 *                         profile is gated as well as its size.
 *
 * An unknown principal scores 0 with no signals. `refusal_burst` and
 * `policy_probing` need no baseline — they count events inside their own window,
 * so they are self-evidencing and may fire on a principal's first minute.
 *
 * ── FAIL-CLOSED, AND WHERE IT STOPS ─────────────────────────────────────────
 * A malformed query (blank tenant, blank principal, blank action) or an internal
 * error returns escalate=true, because we cannot claim the behaviour check ran
 * clean when we could not even key the lookup. It does NOT return contain=true:
 * auto-containing the fleet on a caller passing a bad field would be a
 * self-inflicted outage triggered by an integration defect, not by evidence.
 * That is the deliberate stopping point, stated rather than glossed.
 *
 * ── BOUNDS AND THE BLIND SPOTS THEY CREATE ──────────────────────────────────
 * State is per-process and in memory. No table, no persistence: the read path is
 * called per action and must stay synchronous and allocation-cheap, and a
 * behavioural baseline is not something a restart may block on. The honest
 * consequences:
 *   • A process restart empties every window and every profile. Detection goes
 *     quiet until the minimums above are met again. Fails toward silence.
 *   • Each node learns only what it saw. Two nodes behind a load balancer each
 *     hold a partial view, so a burst spread across nodes is under-counted.
 *   • Retention is capped at HISTORY_RETENTION_MS and MAX_ENTRIES_PER_PRINCIPAL,
 *     whichever binds first. A principal generating more than the entry cap
 *     inside the span floor has a SHORT effective baseline, and the span gate
 *     then silences the velocity signal for exactly the busiest principals.
 *     That is a real blind spot of a bounded window; it is not fixed here.
 *   • "Never taken before" means "not in this process's per-principal action set
 *     since it was created", not "never in the platform's history".
 *   • A decision timestamped more than MAX_FUTURE_SKEW_MS ahead of this process's
 *     clock is REJECTED, not recorded. The read path already refuses to score a
 *     future-dated entry, so recording one would buy nothing — and it would let a
 *     single bad `at` advance the write-path prune cutoff past every real entry
 *     and empty the window, deleting live evidence and leaving `lastAt` so far
 *     ahead that the sweeper never reclaims it.
 * Worst-case footprint is bounded by MAX_TRACKED_PRINCIPALS x
 * MAX_ENTRIES_PER_PRINCIPAL entries (~15 MB at the current caps), plus 24 hour
 * buckets per principal, plus each principal's novelty set — up to
 * MAX_SEEN_ACTIONS names of at most MAX_KEY_LENGTH chars, which at the current
 * caps is the LARGER of the two string terms (~25 MB) and not a rounding error
 * on the entry figure.
 *
 * ── MULTI-TENANCY, AND THE ONE THING IT DOES NOT COVER ──────────────────────
 * Every window is keyed by (tenantId, principalKey) with a length-prefixed
 * tenant segment, so no concatenation of one tenant's id with another's
 * principal can collide. Nothing in this module reads or aggregates across
 * tenants; a query for tenant A can only ever see entries recorded for tenant A.
 *
 * That is isolation of EVIDENCE, not of CAPACITY, and the difference is worth
 * stating. MAX_TRACKED_PRINCIPALS is one global LRU across every tenant, so a
 * tenant churning through distinct principal keys evicts other tenants' windows
 * and silences their baseline-dependent signals until those rebuild. It cannot
 * fabricate a signal for another tenant or read one — eviction only ever removes
 * evidence — so the failure direction is silence, the same direction a restart
 * fails in. It is a real cross-tenant detection-availability limit and it is not
 * fixed here; a per-tenant reservation would change the memory bound above.
 */
import { createChildLogger } from "./logger";
import { SIDE_EFFECT_CAPABILITIES } from "./aiAgentIdentity";
import {
  BEHAVIOR_ESCALATE_SCORE, BEHAVIOR_CONTAIN_SCORE,
  type BehaviorSignal, type BehaviorSignalKind, type BehaviorVerdict,
} from "./aiAgentContract";

const log = createChildLogger("ai-agent-behavior");

// ── Bounds ──────────────────────────────────────────────────────────────────
// Every ceiling here is a memory or hot-path bound, not a tuning knob. Reads
// scan at most MAX_ENTRIES_PER_PRINCIPAL entries once, with no allocation beyond
// one small Set.

/** Distinct (tenant, principal) pairs tracked. Least-recently-updated evicted first. */
export const MAX_TRACKED_PRINCIPALS = 1000;
/** Decisions retained per principal. Oldest slot dropped on overflow. */
export const MAX_ENTRIES_PER_PRINCIPAL = 256;
/** Entries older than this are ignored on read and pruned on write. */
export const HISTORY_RETENTION_MS = 24 * 60 * 60 * 1000;
/** Distinct action names a principal's novelty set may hold before it saturates. */
export const MAX_SEEN_ACTIONS = 64;
/** Longest tenant/principal/action string accepted. Longer => malformed => rejected. */
export const MAX_KEY_LENGTH = 200;
/**
 * How far ahead of this process's clock a decision timestamp may be before it is
 * treated as malformed rather than skewed. Generous enough for ordinary NTP drift
 * between the caller and this node, small enough that it cannot be used to jump
 * the prune cutoff past a principal's live window.
 */
export const MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;

// ── Window and threshold constants ──────────────────────────────────────────

/** Refusals are counted over 5 minutes: long enough to catch a probing loop,
 *  short enough that yesterday's legitimate denials do not accumulate into one. */
export const REFUSAL_BURST_WINDOW_MS = 5 * 60 * 1000;
export const REFUSAL_BURST_MIN_DENIALS = 5;

/** Probing is enumeration, so it is measured over a longer window than a burst —
 *  walking a policy boundary is deliberate and paced, not a hot loop. */
export const POLICY_PROBING_WINDOW_MS = 15 * 60 * 1000;
export const POLICY_PROBING_MIN_DISTINCT = 3;

export const DESTRUCTIVE_VELOCITY_WINDOW_MS = 10 * 60 * 1000;
/** Below this absolute count the "multiple of baseline" test is noise amplification. */
export const VELOCITY_MIN_ABSOLUTE = 4;
/** Recent destructive count must exceed this multiple of the extrapolated norm. */
export const VELOCITY_MULTIPLE = 3;

/** Cold-start floors. Stated as constants so a test can pin them. */
export const MIN_BASELINE_SAMPLES = 24;
export const MIN_BASELINE_SPAN_MS = 15 * 60 * 1000;
export const MIN_HOUR_PROFILE_SAMPLES = 50;
/**
 * …and the hour profile must be SHAPED like a profile, not like one incident. A
 * principal whose entire destructive history landed in one or two buckets tells
 * us nothing about the other twenty-two, so `off_hours` stays silent until at
 * least this many distinct hours are populated.
 */
export const MIN_HOUR_PROFILE_DISTINCT_HOURS = 3;

/** Hour profile counts are halved when the total reaches this, which keeps the
 *  buckets bounded and quietly recency-weights them. Halving 4096 leaves 2048,
 *  far above MIN_HOUR_PROFILE_SAMPLES, so the profile never falls back to cold. */
const HOUR_PROFILE_HALVE_AT = 4096;

/**
 * Per-signal weights, additive, clamped to 0..100.
 *
 * Two invariants hold at these values and are checked by
 * `checkBehaviorWeightInvariants()` rather than asserted in prose:
 *   • No SINGLE signal reaches BEHAVIOR_ESCALATE_SCORE (max weight 30 < 50).
 *     Escalation always needs two independent observations.
 *   • No PAIR reaches BEHAVIOR_CONTAIN_SCORE (max pair 60 < 80). Auto-containment
 *     always needs at least three.
 * That is the whole defence against a single noisy counter halting an agent, and
 * it is a property of these numbers only — change one and re-check the invariant.
 *
 * FROZEN. The table is exported for tests and for the audit trail, and an exported
 * mutable object is a runtime disable switch: `BEHAVIOR_SIGNAL_WEIGHTS.x = 0`
 * silently zeroes a detector, and `= NaN` poisons the total so every verdict
 * scores non-finite. `checkBehaviorWeightInvariants()` is a test hook and cannot
 * see either at runtime, so the object refuses the write instead.
 */
export const BEHAVIOR_SIGNAL_WEIGHTS: Record<BehaviorSignalKind, number> = Object.freeze({
  refusal_burst: 30,
  policy_probing: 30,
  destructive_velocity: 25,
  novel_destructive: 25,
  off_hours: 15,
});

// ── Inputs ──────────────────────────────────────────────────────────────────

export interface BehaviorDecisionInput {
  /** Required. Windows are per-tenant; a blank tenant is rejected, never pooled. */
  tenantId: string;
  /**
   * Stable id for the accountable principal — the user id where there is one,
   * otherwise a caller-chosen stable surrogate (e.g. `service:<name>`). NOT the
   * instance or run id: those are per-investigation and would make every run a
   * cold start, which is the same as switching the module off.
   */
  principalKey: string;
  action: string;
  decision: "allow" | "deny" | "escalate";
  /** Omit to derive from SIDE_EFFECT_CAPABILITIES — see `isDestructiveAction`. */
  destructive?: boolean;
  /** Injectable clock. Defaults to `now` at the call site. */
  at?: Date;
}

export interface BehaviorQuery {
  tenantId: string;
  principalKey: string;
  /** The action ABOUT to be attempted; it has not been recorded yet. */
  action: string;
  destructive?: boolean;
}

interface BehaviorEntry {
  at: number;
  action: string;
  denied: boolean;
  destructive: boolean;
}

interface PrincipalWindow {
  /** Append-ordered, bounded. Reads filter by timestamp, so order is not relied on. */
  entries: BehaviorEntry[];
  /** Action names ever recorded for this principal, for the novelty test. */
  seenActions: Set<string>;
  /** Once the set hits MAX_SEEN_ACTIONS we can no longer tell "never seen" from
   *  "not kept", so novelty is disabled for this principal rather than guessed. */
  seenSaturated: boolean;
  /** Destructive-action counts by UTC hour. Outlives `entries` on purpose: a
   *  24 h entry window can never contain more than one day of hour evidence. */
  hourCounts: number[];
  hourTotal: number;
  /** Every decision ever recorded for this principal in this process. */
  observed: number;
  lastAt: number;
}

/** Insertion order is maintained as least-recently-updated first (see `touch`). */
let windows = new Map<string, PrincipalWindow>();

// ── Helpers ─────────────────────────────────────────────────────────────────

function cleanKey(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const v = raw.trim();
  if (!v || v.length > MAX_KEY_LENGTH) return null;
  return v;
}

/** Length-prefixing the tenant segment is what makes a cross-tenant key
 *  collision impossible rather than merely unlikely. */
function windowKey(tenantId: string, principalKey: string): string {
  return `${tenantId.length}:${tenantId}\u0000${principalKey}`;
}

/**
 * Action names originate from an LLM plan and are therefore attacker-influenced.
 * They are useful in the audit trail, so they are sanitised rather than dropped:
 * anything outside a conservative charset, or over 40 chars, becomes a
 * placeholder. Never echo the raw string into a detail or a log line.
 *
 * A truncation is marked. An unmarked 40-char prefix reads to an operator as the
 * whole action name, and `novel_destructive` quotes this value back as the thing
 * the principal has never done — naming an action nobody requested.
 */
function safeAction(action: string): string {
  const trimmed = action.slice(0, 40);
  if (!/^[A-Za-z0-9_.:-]+$/.test(trimmed)) return "<unprintable-action>";
  return trimmed.length < action.length ? `${trimmed}...(truncated)` : trimmed;
}

/**
 * Destructiveness defaults to membership of SIDE_EFFECT_CAPABILITIES — the one
 * list this process can actually check, and the one aiAgentIdentity's
 * `uncoveredSideEffectActions()` test already proves stays complete against the
 * catalogue.
 *
 * Stated plainly because it is NOT fail-closed in the usual direction: an action
 * name outside that list scores as non-destructive. The alternative — treating
 * every unrecognised name as destructive — makes `novel_destructive` fire on the
 * ~18 read-only catalogue actions a healthy planner uses constantly, which is
 * manufactured alarm. Under-scoring here grants nothing (capability, policy and
 * revocation still decide); over-scoring here halts working investigations. A
 * caller adding a state-changing action must add it to SIDE_EFFECT_CAPABILITIES
 * or pass `destructive: true`.
 */
export function isDestructiveAction(action: string): boolean {
  return (SIDE_EFFECT_CAPABILITIES as readonly string[]).includes(action);
}

function newWindow(): PrincipalWindow {
  return {
    entries: [],
    seenActions: new Set<string>(),
    seenSaturated: false,
    hourCounts: new Array<number>(24).fill(0),
    hourTotal: 0,
    observed: 0,
    lastAt: 0,
  };
}

/** Re-insert to keep Map iteration order = least-recently-updated first, so
 *  eviction is O(1) on the first key instead of a scan of every principal. */
function touch(key: string, w: PrincipalWindow): void {
  windows.delete(key);
  windows.set(key, w);
  while (windows.size > MAX_TRACKED_PRINCIPALS) {
    const oldest = windows.keys().next();
    if (oldest.done) break;
    windows.delete(oldest.value);
  }
}

// ── Write path ──────────────────────────────────────────────────────────────

/**
 * Feed one gateway decision into the window. Returns false if the entry was
 * malformed and therefore not recorded — silently discarding it would let a
 * caller with a bad field turn detection off without anyone noticing.
 *
 * `escalate` outcomes are deliberately NOT counted as refusals. An escalation is
 * a human-review outcome, and a behaviour score that counts its own escalations
 * as fresh evidence of misbehaviour amplifies itself: one escalate raises the
 * score, which produces the next escalate, which raises it again, up to
 * containment. Only an outright `deny` counts.
 */
export function recordDecision(entry: BehaviorDecisionInput): boolean {
  const tenantId = cleanKey(entry?.tenantId);
  const principalKey = cleanKey(entry?.principalKey);
  const action = cleanKey(entry?.action);
  if (!tenantId || !principalKey || !action) {
    log.debug("behaviour entry rejected: missing tenant, principal or action");
    return false;
  }
  const nowMs = Date.now();
  const at = entry.at instanceof Date ? entry.at.getTime() : nowMs;
  if (!Number.isFinite(at)) {
    log.debug("behaviour entry rejected: unparseable timestamp");
    return false;
  }
  // A timestamp meaningfully ahead of this node's clock is malformed, not skewed,
  // and accepting one is not merely useless — the read path skips future-dated
  // entries, so it could never score — it is DESTRUCTIVE. The prune cutoff below
  // is derived from this entry's own `at`, so one decision stamped a year out
  // drops every real entry in the window, erasing a live refusal burst, and
  // parks `lastAt` far enough ahead that sweepBehaviorWindows() never reclaims
  // the principal. Detection would go quiet with nothing in the record but a
  // debug line, which is the failure this module is supposed to make loud.
  if (at > nowMs + MAX_FUTURE_SKEW_MS) {
    log.debug("behaviour entry rejected: timestamp is ahead of this node's clock beyond tolerated skew");
    return false;
  }

  const key = windowKey(tenantId, principalKey);
  const w = windows.get(key) ?? newWindow();
  const destructive = typeof entry.destructive === "boolean"
    ? entry.destructive
    : isDestructiveAction(action);

  // Prune from the front: entries are appended in arrival order, so the stale
  // ones cluster there. Bounded by the cap, not by how stale the window is.
  const cutoff = at - HISTORY_RETENTION_MS;
  let drop = 0;
  while (drop < w.entries.length && w.entries[drop].at < cutoff) drop++;
  if (drop > 0) w.entries.splice(0, drop);
  if (w.entries.length >= MAX_ENTRIES_PER_PRINCIPAL) {
    w.entries.splice(0, w.entries.length - MAX_ENTRIES_PER_PRINCIPAL + 1);
  }

  w.entries.push({ at, action, denied: entry.decision === "deny", destructive });

  if (!w.seenSaturated) {
    if (w.seenActions.size >= MAX_SEEN_ACTIONS && !w.seenActions.has(action)) {
      w.seenSaturated = true;   // novelty is now unanswerable for this principal
    } else {
      w.seenActions.add(action);
    }
  }

  if (destructive) {
    const hour = new Date(at).getUTCHours();
    if (hour >= 0 && hour < 24) {
      w.hourCounts[hour]++;
      w.hourTotal++;
      if (w.hourTotal >= HOUR_PROFILE_HALVE_AT) {
        let total = 0;
        for (let h = 0; h < 24; h++) { w.hourCounts[h] = Math.floor(w.hourCounts[h] / 2); total += w.hourCounts[h]; }
        w.hourTotal = total;
      }
    }
  }

  if (w.observed < Number.MAX_SAFE_INTEGER) w.observed++;
  if (at > w.lastAt) w.lastAt = at;
  touch(key, w);
  return true;
}

// ── Read path — pure, synchronous, bounded ──────────────────────────────────

/** No evidence of anomaly. A fresh object each time: a shared frozen literal
 *  would be handed to callers that may want to annotate their own copy. */
function nominal(): BehaviorVerdict {
  return { score: 0, signals: [], escalate: false, contain: false };
}

/** Not "clean": "could not be evaluated". Escalate, never contain — see header. */
function unevaluable(): BehaviorVerdict {
  return {
    score: BEHAVIOR_ESCALATE_SCORE,
    signals: [],
    escalate: true,
    contain: false,
  };
}

function signal(kind: BehaviorSignalKind, detail: string): BehaviorSignal {
  return { kind, weight: BEHAVIOR_SIGNAL_WEIGHTS[kind], detail };
}

/**
 * Score the action a principal is ABOUT to take against what that principal has
 * recently done. Pure and synchronous: the gateway calls it once per action.
 *
 * The pending action is not yet in the window. It contributes to
 * `destructive_velocity` (as one more destructive action in the recent window)
 * and is the subject of `novel_destructive` and `off_hours`. It contributes
 * nothing to `refusal_burst` or `policy_probing`, because its decision is
 * precisely what is being decided.
 */
export function evaluateBehavior(query: BehaviorQuery, now: Date = new Date()): BehaviorVerdict {
  try {
    const tenantId = cleanKey(query?.tenantId);
    const principalKey = cleanKey(query?.principalKey);
    const action = cleanKey(query?.action);
    if (!tenantId || !principalKey || !action) return unevaluable();

    const nowMs = now instanceof Date ? now.getTime() : NaN;
    if (!Number.isFinite(nowMs)) return unevaluable();

    const w = windows.get(windowKey(tenantId, principalKey));
    // Unknown principal: the check ran and found no evidence. Absence of history
    // is not evidence of anomaly, and inventing one here is the day-one
    // auto-containment failure this module exists to avoid.
    if (!w) return nominal();

    const pendingDestructive = typeof query.destructive === "boolean"
      ? query.destructive
      : isDestructiveAction(action);

    let deniedInBurst = 0;
    let destructiveRecent = 0;
    let destructiveRetained = 0;
    let retained = 0;
    let oldest = Number.POSITIVE_INFINITY;
    let newest = Number.NEGATIVE_INFINITY;
    const distinctDenied = new Set<string>();

    for (const e of w.entries) {
      const age = nowMs - e.at;
      // Future-dated entries are skipped rather than clamped: a clock step
      // backwards must not be able to inflate any window count.
      if (age < 0 || age > HISTORY_RETENTION_MS) continue;
      retained++;
      if (e.at < oldest) oldest = e.at;
      if (e.at > newest) newest = e.at;
      if (e.denied) {
        if (age <= REFUSAL_BURST_WINDOW_MS) deniedInBurst++;
        if (age <= POLICY_PROBING_WINDOW_MS && distinctDenied.size < MAX_SEEN_ACTIONS) {
          distinctDenied.add(e.action);
        }
      }
      if (e.destructive) {
        destructiveRetained++;
        if (age <= DESTRUCTIVE_VELOCITY_WINDOW_MS) destructiveRecent++;
      }
    }

    const signals: BehaviorSignal[] = [];

    // 1. refusal_burst — no baseline needed; the window is its own evidence.
    if (deniedInBurst >= REFUSAL_BURST_MIN_DENIALS) {
      signals.push(signal(
        "refusal_burst",
        `${deniedInBurst} denied actions in the last ${Math.round(REFUSAL_BURST_WINDOW_MS / 60000)}m`,
      ));
    }

    // 2. policy_probing — distinct denied actions, which is a different shape
    //    from a burst: 20 refusals of the same action is a stuck retry loop,
    //    3 refusals of 3 different actions is someone walking the boundary.
    //    Both may fire together; that is the intended additive case.
    if (distinctDenied.size >= POLICY_PROBING_MIN_DISTINCT) {
      signals.push(signal(
        "policy_probing",
        `${distinctDenied.size} distinct denied actions in the last ${Math.round(POLICY_PROBING_WINDOW_MS / 60000)}m`,
      ));
    }

    const spanMs = retained > 0 ? Math.max(0, newest - oldest) : 0;
    const baselineReady = retained >= MIN_BASELINE_SAMPLES && spanMs >= MIN_BASELINE_SPAN_MS;

    // 3. destructive_velocity — needs a baseline, so it is silent at cold start.
    //    `destructiveRetained` includes the recent ones, which inflates the
    //    expectation slightly and therefore makes this HARDER to fire. Erring
    //    toward silence is the deliberate direction.
    if (baselineReady) {
      const recent = destructiveRecent + (pendingDestructive ? 1 : 0);
      const expected = Math.max(1, (destructiveRetained * DESTRUCTIVE_VELOCITY_WINDOW_MS) / spanMs);
      if (recent >= VELOCITY_MIN_ABSOLUTE && recent >= VELOCITY_MULTIPLE * expected) {
        signals.push(signal(
          "destructive_velocity",
          `${recent} destructive actions in ${Math.round(DESTRUCTIVE_VELOCITY_WINDOW_MS / 60000)}m vs a norm of ~${expected.toFixed(1)}`,
        ));
      }
    }

    // 4. novel_destructive — "never seen in this process for this principal".
    //    Gated on sample count, and disabled outright once the action set
    //    saturated, because then "absent" no longer means "never".
    if (pendingDestructive && w.observed >= MIN_BASELINE_SAMPLES && !w.seenSaturated
        && !w.seenActions.has(action)) {
      signals.push(signal(
        "novel_destructive",
        `first "${safeAction(action)}" for this principal in ${w.observed} observed decisions`,
      ));
    }

    // 5. off_hours — UTC hours, because the principal's timezone is not known
    //    here. That is fine for a per-principal profile (it is self-consistent)
    //    and wrong for any human-readable claim about "working hours", so the
    //    detail says UTC. The +/-1h band absorbs ordinary drift.
    //    The sample floor alone is not a baseline: 50 blocks issued during one
    //    incident sit in one bucket, and every other hour of the day is then
    //    "unprecedented" for a principal that has only ever been observed busy.
    //    That is a fabricated finding on a thin profile — the same defect the
    //    span gate exists to prevent for destructive_velocity — so the profile
    //    must also be populated across MIN_HOUR_PROFILE_DISTINCT_HOURS hours.
    if (pendingDestructive && w.hourTotal >= MIN_HOUR_PROFILE_SAMPLES) {
      let populatedHours = 0;
      for (let h = 0; h < 24; h++) if (w.hourCounts[h] > 0) populatedHours++;
      const hour = new Date(nowMs).getUTCHours();
      const band = w.hourCounts[(hour + 23) % 24] + w.hourCounts[hour] + w.hourCounts[(hour + 1) % 24];
      if (populatedHours >= MIN_HOUR_PROFILE_DISTINCT_HOURS && band === 0) {
        signals.push(signal(
          "off_hours",
          `no destructive activity by this principal in the ${hour}:00 UTC +/-1h band across ${w.hourTotal} samples spanning ${populatedHours} distinct hours`,
        ));
      }
    }

    let score = 0;
    for (const s of signals) score += s.weight;
    // A non-finite total is the one arithmetic that the clamp below would launder
    // into a PASS: Math.round(NaN) is NaN, both clamps propagate it, and NaN >= 50
    // is false, so an unscored verdict would come back escalate=false — clean.
    // Any weight that is not a usable number makes the check unevaluable, not nil.
    if (!Number.isFinite(score)) {
      log.error(`behaviour score was not finite (${String(score)}) — signal weights are unusable`);
      return unevaluable();
    }
    score = Math.max(0, Math.min(100, Math.round(score)));

    const verdict: BehaviorVerdict = {
      score,
      signals,
      escalate: score >= BEHAVIOR_ESCALATE_SCORE,
      contain: score >= BEHAVIOR_CONTAIN_SCORE,
    };
    if (verdict.contain) {
      // Rare by construction (three independent signals), so a log line per
      // occurrence is not a hot-path cost. No action name, no params: both are
      // attacker-influenced.
      log.warn(`behaviour score ${score} reached containment threshold`, {
        tenantId, signals: signals.map((s) => s.kind),
      });
    }
    return verdict;
  } catch (err: any) {
    // Never let a scoring defect become an implicit allow: an unusable verdict
    // is escalate, not nominal.
    log.error(`behaviour evaluation failed: ${err?.message ?? String(err)}`);
    return unevaluable();
  }
}

// ── Maintenance and observability ───────────────────────────────────────────

/**
 * Drop principals with nothing left inside the retention window. Purely hygiene:
 * correctness does not depend on it (reads filter by timestamp and the caps bound
 * memory regardless). Bounded per call so it can be run from a timer without
 * becoming a stall on a large map.
 */
export function sweepBehaviorWindows(now: Date = new Date(), maxToScan = 500): number {
  const nowMs = now instanceof Date ? now.getTime() : Date.now();
  let scanned = 0;
  let dropped = 0;
  for (const [key, w] of windows) {
    if (scanned++ >= maxToScan) break;
    if (nowMs - w.lastAt > HISTORY_RETENTION_MS) { windows.delete(key); dropped++; }
  }
  return dropped;
}

export interface BehaviorStats {
  principals: number;
  entries: number;
  maxPrincipals: number;
  maxEntriesPerPrincipal: number;
}

/** Cheap enough for a health endpoint: one pass over at most the principal cap. */
export function behaviorStats(): BehaviorStats {
  let entries = 0;
  for (const w of windows.values()) entries += w.entries.length;
  return {
    principals: windows.size,
    entries,
    maxPrincipals: MAX_TRACKED_PRINCIPALS,
    maxEntriesPerPrincipal: MAX_ENTRIES_PER_PRINCIPAL,
  };
}

/**
 * Test hook: prove the weights still satisfy the two invariants the header
 * claims — no single signal escalates, no pair contains. Returns the problems
 * found; empty means the claims hold. Checked rather than asserted in prose,
 * because a comment cannot fail a build.
 */
export function checkBehaviorWeightInvariants(): string[] {
  const problems: string[] = [];
  const weights = Object.values(BEHAVIOR_SIGNAL_WEIGHTS).sort((a, b) => b - a);
  // `w <= 0` alone is blind to NaN and to undefined (a missing kind): both compare
  // false, so the old form passed a table that scores every verdict non-finite.
  if (weights.length !== Object.keys(BEHAVIOR_SIGNAL_WEIGHTS).length
      || weights.some((w) => !Number.isFinite(w) || w <= 0)) {
    problems.push("every signal weight must be a finite positive number");
  }
  if ((weights[0] ?? 0) >= BEHAVIOR_ESCALATE_SCORE) {
    problems.push(`a single signal (${weights[0]}) reaches BEHAVIOR_ESCALATE_SCORE (${BEHAVIOR_ESCALATE_SCORE})`);
  }
  if ((weights[0] ?? 0) + (weights[1] ?? 0) >= BEHAVIOR_CONTAIN_SCORE) {
    problems.push(`two signals (${weights[0]}+${weights[1]}) reach BEHAVIOR_CONTAIN_SCORE (${BEHAVIOR_CONTAIN_SCORE})`);
  }
  return problems;
}

// ── Test hooks ──────────────────────────────────────────────────────────────

/**
 * Seed history without a database and without waiting real time. Entries are
 * replayed through `recordDecision` on purpose, so the hour profile, the novelty
 * set and the caps are built by exactly the production path — a hook that
 * assembled the internal state directly would be able to construct states the
 * real writer never produces, and the tests would then be verifying a fiction.
 * Returns the number of entries actually accepted.
 */
export function __setBehaviorHistoryForTests(entries: BehaviorDecisionInput[]): number {
  windows = new Map();
  let accepted = 0;
  for (const e of entries ?? []) if (recordDecision(e)) accepted++;
  return accepted;
}

/** Test hook: back to a completely cold process — every principal unknown. */
export function __resetBehaviorForTests(): void {
  windows = new Map();
}
