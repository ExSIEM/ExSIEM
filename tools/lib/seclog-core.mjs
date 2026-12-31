/**
 * seclog-core — the clock, the seeded RNG and the known-bad indicator pool
 * shared by the synthetic estate (seclog-estate.mjs) and its facade
 * (seclog-events.mjs). No events here: just the state every generator reads.
 *
 * Module state is shared, so one run at a time per process — the CLI is its
 * own process, and the server runs one simulation at a time.
 */

// ── Clock ─────────────────────────────────────────────────────────────────────
let _clock = () => new Date();
let _skew = 0;   // ms added to the clock: set only while spread() runs
let _step = 0;
/** Replace the clock every generated timestamp is read from; null restores real time. */
export function setClock(fn) { _clock = typeof fn === "function" ? fn : () => new Date(); }
export const now = () => new Date(_clock().getTime() + _skew);

/**
 * A generator calls this once a line's header is written: inside spread(), the
 * next line is stamped one step later. Outside it, a no-op.
 */
export function framed() { if (_step) _skew += _step; }

/**
 * Run a campaign so its lines are `stepMs` apart and the last one is stamped
 * now — an attack unfolds over minutes, and a burst stamped in one second reads
 * as a sender's retries (the syslog gate collapses byte-identical failed
 * logins) and squeezes every threshold window to nothing. The campaign runs
 * twice from one RNG state: once to count its lines, once to stamp them.
 */
export function spread(fn, stepMs = 1000) {
  const state = _t;
  const at = _clock().getTime();
  const saved = _clock;
  _clock = () => new Date(at);
  try {
    const n = fn().length;
    _t = state;
    _skew = -Math.max(0, n - 1) * stepMs;
    _step = stepMs;
    return fn();
  } finally {
    _skew = 0; _step = 0; _clock = saved;
  }
}

// ── Deterministic RNG (mulberry32) ────────────────────────────────────────────
// Always mulberry32, so spread() can replay a campaign: unseeded runs start it
// from Math.random.
let _t = (Math.random() * 4294967296) >>> 0;
/** Make generation deterministic from `seed`; null or undefined starts from a random state. */
export function seedRng(seed) {
  _t = seed === null || seed === undefined ? (Math.random() * 4294967296) >>> 0 : seed >>> 0;
}
function _rand() {
  _t = (_t + 0x6d2b79f5) >>> 0;
  let x = Math.imul(_t ^ (_t >>> 15), 1 | _t);
  x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x;
  return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
}
export const rnd = () => _rand();
export const ri = (min, max) => Math.floor(rnd() * (max - min + 1)) + min;
export const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
export const chance = (p) => rnd() < p;

// Documentation ranges (RFC 5737) so synthetic traffic can never be confused
// with, or attributed to, a real external host.
export const externalIp = () => pick([
  `203.0.113.${ri(1, 254)}`, `198.51.100.${ri(1, 254)}`, `192.0.2.${ri(1, 254)}`,
]);


export const hexHash = (len) => Array.from({ length: len }, () => "0123456789abcdef"[ri(0, 15)]).join("");

// Known-bad indicator pool. Populated at startup; when --iocs is used these
// exact values are also pushed into the IOC store so matching fires.
export const IOC_POOL = { ip: [], domain: [], hash: [], url: [] };

export function buildIocPool(count) {
  for (const k of Object.keys(IOC_POOL)) IOC_POOL[k] = [];
  const tlds = ["top", "xyz", "click", "cc", "ru", "su"];
  const words = ["secure", "update", "cdn", "login", "cloud", "verify", "portal", "sync",
                 "delivery", "invoice", "cache", "node"];
  const nIp = Math.max(4, Math.round(count * 0.4));
  const nDom = Math.max(3, Math.round(count * 0.3));
  const nHash = Math.max(2, Math.round(count * 0.2));
  const nUrl = Math.max(1, count - nIp - nDom - nHash);
  for (let i = 0; i < nIp; i++) IOC_POOL.ip.push(externalIp());
  for (let i = 0; i < nDom; i++) {
    IOC_POOL.domain.push(`${pick(words)}-${pick(words)}${ri(10, 99)}.${pick(tlds)}`);
  }
  for (let i = 0; i < nHash; i++) IOC_POOL.hash.push(hexHash(64));
  for (let i = 0; i < nUrl; i++) {
    IOC_POOL.url.push(`http://${pick(IOC_POOL.domain)}/${pick(["gate.php", "panel/upload", "c2/beacon", "pay/inv.exe"])}`);
  }
  // De-duplicate: the API enforces a per-tenant unique (type,value) and a dupe
  // would otherwise be reported as a seeding failure.
  for (const k of Object.keys(IOC_POOL)) IOC_POOL[k] = [...new Set(IOC_POOL[k])];
}

export const badIp     = () => pick(IOC_POOL.ip);
export const badDomain = () => pick(IOC_POOL.domain);
export const badHash   = () => pick(IOC_POOL.hash);
export const badUrl    = () => pick(IOC_POOL.url);
