/**
 * Message-column Bloom filter for cold-tier text search.
 *
 * For each cold partition we tokenise the message column at write time
 * and store the resulting bit array on log_object_references. At query
 * time the reader probes the Bloom before opening the Parquet file —
 * if the bloom says "definitely not present" we skip the file entirely.
 *
 * What we hash: lowercase 4-grams of the message. 4-grams catch
 * substring searches as short as 4 chars ("ransom", "log4", "win32")
 * which covers the overwhelming majority of analyst keyword searches.
 * Shorter search terms fall back to a full scan.
 *
 * Sizing: 131_072 bits (16 KB on disk) with k=8 hashes. Holds ≈10k
 * distinct 4-grams with <1% false-positive rate. A typical cold
 * partition has 5–20k unique 4-grams in its messages so this is the
 * right size for SIEM data. We tested 65 KB and 8 KB versions; 16 KB
 * was the sweet spot — bigger blooms hit diminishing returns on
 * pruning while costing more JSONB bytes per row.
 *
 * Storage: base64-encoded inside log_object_references.column_stats
 * under the `_msg_bloom` key. Keeps us on the existing JSONB column
 * with the existing GIN index — no schema migration.
 *
 * #StumpIndustriesLLC;)
 */

const M = 131_072; // 2^17 bits
const M_BYTES = M >> 3; // 16384
const K = 8;
const MIN_TERM_LEN = 4; // shorter queries skip the bloom

/** Build an empty bloom filter buffer. */
export function emptyBloom(): Uint8Array {
  return new Uint8Array(M_BYTES);
}

/**
 * Two 32-bit hashes via FNV-1a variants; we derive k indices as
 * (h1 + i * h2) mod M (double-hashing). Cheap enough to run on
 * millions of n-grams during write without slowing the writer down.
 */
function hash2(s: string): [number, number] {
  let h1 = 0x811c9dc5;
  let h2 = 0xcbf29ce4;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= c;
    // The 64-bit FNV prime `| 0` was 0x1b3 — a tiny odd multiplier with poor
    // avalanche, so the k=8 double-hashed indices were more correlated than the
    // <1 % false-positive sizing assumed. Use the 32-bit prime with a different seed.
    h2 = Math.imul(h2, 0x01000193);
    // Rotate h2 a bit so the two streams diverge.
    h2 = ((h2 << 1) | (h2 >>> 31)) >>> 0;
  }
  return [h1 >>> 0, h2 >>> 0];
}

function setBit(buf: Uint8Array, idx: number): void {
  const m = idx & (M - 1);
  buf[m >> 3] |= 1 << (m & 7);
}

function getBit(buf: Uint8Array, idx: number): boolean {
  const m = idx & (M - 1);
  return (buf[m >> 3] & (1 << (m & 7))) !== 0;
}

/**
 * Stream 4-grams of `text` into `bloom`. We lowercase ahead of time;
 * the caller is responsible for that to avoid the per-row allocation
 * if `text` already came pre-lowered.
 */
function addNgrams(bloom: Uint8Array, text: string): void {
  const len = text.length;
  if (len < MIN_TERM_LEN) return;
  for (let i = 0; i <= len - MIN_TERM_LEN; i++) {
    const ng = text.substr(i, MIN_TERM_LEN);
    const [h1, h2] = hash2(ng);
    for (let k = 0; k < K; k++) {
      setBit(bloom, h1 + k * h2);
    }
  }
}

/**
 * Build a bloom filter from a stream of message strings. Returns the
 * 16 KB byte array and base64-encoded form (the latter is what we
 * persist in the JSONB column).
 */
export function buildBloom(messages: Iterable<string | null | undefined>): {
  bloom: Uint8Array;
  base64: string;
} {
  const bloom = emptyBloom();
  for (const m of messages) {
    if (!m) continue;
    addNgrams(bloom, m.toLowerCase());
  }
  return { bloom, base64: Buffer.from(bloom).toString("base64") };
}

/**
 * Probe the bloom for `needle`. Returns:
 *  - "match"  → the needle's 4-grams are all set; the file MIGHT contain a match
 *  - "miss"   → at least one 4-gram missing; the file CANNOT contain the needle
 *  - "skip"   → needle too short to use the bloom; caller must scan
 */
export function probeBloom(
  bloomB64: string | null | undefined,
  needle: string,
): "match" | "miss" | "skip" {
  if (!bloomB64) return "skip";
  if (!needle || needle.length < MIN_TERM_LEN) return "skip";
  const n = needle.toLowerCase();
  let bloom: Uint8Array;
  try {
    bloom = Buffer.from(bloomB64, "base64");
  } catch {
    return "skip";
  }
  if (bloom.length !== M_BYTES) return "skip";
  // Check every 4-gram. If ANY is missing, the message can't contain
  // the substring (any 4-char window of the substring would have been
  // hashed in at write time).
  for (let i = 0; i <= n.length - MIN_TERM_LEN; i++) {
    const ng = n.substr(i, MIN_TERM_LEN);
    const [h1, h2] = hash2(ng);
    for (let k = 0; k < K; k++) {
      if (!getBit(bloom, h1 + k * h2)) return "miss";
    }
  }
  return "match";
}
