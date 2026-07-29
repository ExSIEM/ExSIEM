/**
 * Shared per-destination circuit breaker (server/lib/circuitBreaker.ts).
 *
 * Every outbound integration already carries a per-request TIMEOUT (2.519.0 audit),
 * so no single call hangs forever. What was missing is a BREAKER: when a third-party
 * endpoint is persistently down, every alert still re-hits it, waits out the full
 * timeout, and fails — burning latency and connections on a destination we already
 * know is dead. A breaker short-circuits that: after N consecutive failures it OPENS
 * and calls are skipped instantly until a cooldown elapses, then a single HALF-OPEN
 * probe decides whether to CLOSE (endpoint recovered) or re-OPEN (still down).
 *
 * This is a generic, key-keyed registry so any subsystem (notification senders,
 * cloud pollers, feed fetchers) can share it. It is OPT-IN: `breakerEnabled()` reads
 * OUTBOUND_BREAKER_ENABLED (default off) so wiring it in is byte-for-byte no-op until
 * an operator turns it on — a breaker that wrongly opens must never be able to
 * silence alerting without an explicit choice.
 *
 * The class is deterministic and side-effect-free (no timers, no Date.now baked in —
 * every method takes `now`, defaulting to Date.now() only at the call boundary), so
 * the full state machine is unit-testable with a virtual clock.
 *
 * #StumpIndustriesLLC;)
 */

export type BreakerState = "closed" | "open" | "half_open";

export interface BreakerOptions {
  /** Consecutive failures required to trip the breaker open. */
  failureThreshold?: number;
  /** How long the breaker stays open before allowing a half-open probe (ms). */
  cooldownMs?: number;
  /** Max concurrent probes allowed while half-open. */
  halfOpenMax?: number;
}

export interface BreakerSnapshot {
  key: string;
  state: BreakerState;
  consecutiveFailures: number;
  openedAt: number | null;
}

const DEFAULTS: Required<BreakerOptions> = {
  failureThreshold: 5,
  cooldownMs: 30_000,
  halfOpenMax: 1,
};

export class CircuitBreaker {
  readonly key: string;
  private readonly opts: Required<BreakerOptions>;
  private state: BreakerState = "closed";
  private consecutiveFailures = 0;
  private openedAt: number | null = null;
  private halfOpenInFlight = 0;

  constructor(key: string, opts: BreakerOptions = {}) {
    this.key = key;
    this.opts = {
      failureThreshold: Math.max(1, opts.failureThreshold ?? DEFAULTS.failureThreshold),
      cooldownMs: Math.max(0, opts.cooldownMs ?? DEFAULTS.cooldownMs),
      halfOpenMax: Math.max(1, opts.halfOpenMax ?? DEFAULTS.halfOpenMax),
    };
  }

  /**
   * Should a call be attempted right now? Advances open → half_open once the
   * cooldown has elapsed and reserves a probe slot. Never throws.
   */
  allow(now: number = Date.now()): boolean {
    if (this.state === "closed") return true;
    if (this.state === "open") {
      if (this.openedAt !== null && now - this.openedAt >= this.opts.cooldownMs) {
        // Cooldown elapsed — enter half-open and let this call be the probe.
        this.state = "half_open";
        this.halfOpenInFlight = 1;
        return true;
      }
      return false;
    }
    // half_open: allow up to halfOpenMax concurrent probes, reject the rest.
    if (this.halfOpenInFlight < this.opts.halfOpenMax) {
      this.halfOpenInFlight++;
      return true;
    }
    return false;
  }

  /** Record a successful call: resets failures and closes the breaker. */
  onSuccess(): void {
    this.consecutiveFailures = 0;
    this.halfOpenInFlight = 0;
    this.openedAt = null;
    this.state = "closed";
  }

  /** Record a failed call: trips open at the threshold, re-opens from half-open. */
  onFailure(now: number = Date.now()): void {
    this.consecutiveFailures++;
    if (this.state === "half_open") {
      // The probe failed — back to open, restart the cooldown.
      this.state = "open";
      this.openedAt = now;
      this.halfOpenInFlight = 0;
      return;
    }
    if (this.state === "closed" && this.consecutiveFailures >= this.opts.failureThreshold) {
      this.state = "open";
      this.openedAt = now;
    }
  }

  snapshot(): BreakerSnapshot {
    return { key: this.key, state: this.state, consecutiveFailures: this.consecutiveFailures, openedAt: this.openedAt };
  }
}

// ── Registry ────────────────────────────────────────────────────────────────
const _registry = new Map<string, CircuitBreaker>();

/** Get (or lazily create) the breaker for a destination key. */
export function getBreaker(key: string, opts?: BreakerOptions): CircuitBreaker {
  let b = _registry.get(key);
  if (!b) {
    b = new CircuitBreaker(key, opts);
    _registry.set(key, b);
  }
  return b;
}

/** OUTBOUND_BREAKER_ENABLED gate — default OFF (pure passthrough) unless opted in. */
export function breakerEnabled(): boolean {
  return /^(1|true|on|yes)$/i.test(process.env.OUTBOUND_BREAKER_ENABLED ?? "");
}

/** All breaker states — for /metrics and operator visibility. */
export function allBreakerSnapshots(): BreakerSnapshot[] {
  return Array.from(_registry.values(), (b) => b.snapshot());
}

/** Count breakers currently open or half-open (i.e. actively short-circuiting). */
export function trippedBreakerCount(): { open: number; halfOpen: number } {
  let open = 0, halfOpen = 0;
  for (const b of _registry.values()) {
    const s = b.snapshot().state;
    if (s === "open") open++;
    else if (s === "half_open") halfOpen++;
  }
  return { open, halfOpen };
}

/** Test-only: clear the registry so cases don't leak state into each other. */
export function _resetBreakersForTest(): void {
  _registry.clear();
}
