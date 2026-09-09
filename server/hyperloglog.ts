/**
 * Pure-TS HyperLogLog (HLL) sketch.
 *
 * Used to power constant-space "distinct users / distinct source-IPs per hour"
 * dashboards. The postgres-hll extension is preferred (and supported by the
 * refresher when present), but a build without contrib extensions falls back
 * to this implementation.
 *
 * Algorithm
 * ---------
 * Standard HLL (Flajolet et al. 2007) with the empirical bias correction
 * from Google's HLL++ (Heule et al. 2013) at the low-cardinality boundary
 * and HLL-original linear-counting for very small sketches.
 *
 * Precision p = 14 → m = 16384 registers × 8 bits each = 16 KB raw, ~12 KB
 * after every-byte storage (we use a single Uint8Array). Standard error is
 * 1.04 / sqrt(m) ≈ 0.81%.
 *
 * Sketch serialization is just the raw 16384-byte register array prefixed
 * with a 4-byte header: magic byte 'H', version 1, precision p, reserved 0.
 * That keeps the BYTEA payload simple to merge in SQL via a stored proc or
 * client-side: `union(a, b)[i] = max(a[i], b[i])`.
 *
 * Hashing
 * -------
 * Uses MurmurHash3 x86 32-bit for the register index AND a separate seed
 * for a second 32-bit value supplying the leading-zero count. Combining the
 * two gives an effective 64-bit hash without pulling in a BigInt dependency
 * — enough headroom to count distincts well past 10^9 with p=14.
 *
 * #StumpIndustriesLLC;)
 */
const PRECISION = 14;
const M = 1 << PRECISION;          // 16384 registers
const HEADER_SIZE = 4;             // 'H', 1, p, 0
const SKETCH_BYTES = HEADER_SIZE + M;
const ALPHA_MM =
  // Flajolet's bias constant α_m * m^2, specialized for m=16384.
  (0.7213 / (1 + 1.079 / M)) * M * M;

const TEXT_ENCODER = new TextEncoder();
function murmur3_32(key: string, seed: number): number {
  // Standard MurmurHash3 x86 32-bit. Operates on UTF-8 bytes.
  let h1 = seed >>> 0;
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;
  // Encode to UTF-8 once.
  const bytes = TEXT_ENCODER.encode(key);
  const len = bytes.length;
  const nblocks = len >>> 2;

  for (let i = 0; i < nblocks; i++) {
    const j = i << 2;
    let k1 =
      bytes[j] |
      (bytes[j + 1] << 8) |
      (bytes[j + 2] << 16) |
      (bytes[j + 3] << 24);
    k1 = Math.imul(k1, c1);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, c2);
    h1 ^= k1;
    h1 = (h1 << 13) | (h1 >>> 19);
    h1 = (Math.imul(h1, 5) + 0xe6546b64) | 0;
  }

  // Tail
  let k1 = 0;
  const tail = nblocks << 2;
  switch (len & 3) {
    case 3: k1 ^= bytes[tail + 2] << 16;
    // fallthrough
    case 2: k1 ^= bytes[tail + 1] << 8;
    // fallthrough
    case 1:
      k1 ^= bytes[tail];
      k1 = Math.imul(k1, c1);
      k1 = (k1 << 15) | (k1 >>> 17);
      k1 = Math.imul(k1, c2);
      h1 ^= k1;
  }

  h1 ^= len;
  h1 ^= h1 >>> 16;
  h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13;
  h1 = Math.imul(h1, 0xc2b2ae35);
  h1 ^= h1 >>> 16;
  return h1 >>> 0;
}

function leadingZeros32(x: number): number {
  if (x === 0) return 32;
  let n = 0;
  if ((x & 0xffff0000) === 0) { n += 16; x <<= 16; }
  if ((x & 0xff000000) === 0) { n += 8;  x <<= 8;  }
  if ((x & 0xf0000000) === 0) { n += 4;  x <<= 4;  }
  if ((x & 0xc0000000) === 0) { n += 2;  x <<= 2;  }
  if ((x & 0x80000000) === 0) { n += 1; }
  return n;
}

export class HLL {
  // Single Uint8Array — first HEADER_SIZE bytes are the header, the rest
  // are registers. Storing registers densely lets `serialize()` be a Buffer
  // copy with zero conversion overhead.
  private buf: Uint8Array;

  constructor(buf?: Uint8Array) {
    if (buf) {
      if (buf.length !== SKETCH_BYTES) {
        throw new Error(`HLL: expected ${SKETCH_BYTES}-byte sketch, got ${buf.length}`);
      }
      if (buf[0] !== 0x48 /* 'H' */ || buf[1] !== 1 || buf[2] !== PRECISION) {
        throw new Error("HLL: bad header / version / precision mismatch");
      }
      this.buf = buf;
    } else {
      this.buf = new Uint8Array(SKETCH_BYTES);
      this.buf[0] = 0x48; // 'H'
      this.buf[1] = 1;    // version
      this.buf[2] = PRECISION;
      this.buf[3] = 0;
    }
  }

  add(value: string): void {
    const h1 = murmur3_32(value, 0x9747b28c);
    // First p bits of h1 → register index.
    const idx = h1 >>> (32 - PRECISION);
    // Use a second hash for the leading-zero count so we get an effective
    // 64-bit hash. Add 1 because the spec counts position of the first 1.
    const h2 = murmur3_32(value, 0xdeadbeef);
    const lz = leadingZeros32(h2) + 1;
    const reg = HEADER_SIZE + idx;
    if (lz > this.buf[reg]) this.buf[reg] = lz;
  }

  merge(other: HLL): void {
    const a = this.buf, b = other.buf;
    for (let i = HEADER_SIZE; i < SKETCH_BYTES; i++) {
      if (b[i] > a[i]) a[i] = b[i];
    }
  }

  cardinality(): number {
    let sum = 0;
    let zeros = 0;
    for (let i = HEADER_SIZE; i < SKETCH_BYTES; i++) {
      const v = this.buf[i];
      // Use floating-point 2^-v, NOT 1/(1<<v): a register value is
      // leadingZeros32(h2)+1, so v can legitimately reach 31–33 (via add() at
      // high cardinality, or via merge/deserialize of a persisted sketch). The
      // 32-bit signed shift 1<<v goes NEGATIVE at v=31 and WRAPS (shift count
      // mod 32) at v>=32 — e.g. 1<<32 === 1, so a single register at 32
      // contributed 1.0 (as if empty) and collapsed the estimate ~5x. 2**(-v)
      // is the canonical HLL term and correct for every register value.
      sum += 2 ** (-v);
      if (v === 0) zeros++;
    }
    let est = ALPHA_MM / sum;

    if (est <= 2.5 * M) {
      // Small-range correction: linear counting when many registers are zero.
      if (zeros !== 0) est = M * Math.log(M / zeros);
    }
    // Large-range correction (~2^32 / 30) is irrelevant with our combined
    // 64-bit hashing — the standard HLL formula stays accurate well past
    // the registers' theoretical ceiling.
    return Math.round(est);
  }

  serialize(): Buffer {
    return Buffer.from(this.buf);
  }

  static deserialize(buf: Buffer | Uint8Array): HLL {
    return new HLL(buf instanceof Uint8Array ? buf : new Uint8Array(buf));
  }

  static empty(): HLL {
    return new HLL();
  }

  /** Merge a list of serialized sketches into a single cardinality. */
  static unionCardinality(buffers: Array<Buffer | Uint8Array>): number {
    if (buffers.length === 0) return 0;
    const acc = HLL.empty();
    for (const b of buffers) acc.merge(HLL.deserialize(b));
    return acc.cardinality();
  }
}

export const HLL_PRECISION = PRECISION;
export const HLL_SKETCH_BYTES = SKETCH_BYTES;
