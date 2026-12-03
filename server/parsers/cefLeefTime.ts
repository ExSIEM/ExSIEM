/**
 * Event time for CEF `rt=` / `end=` and LEEF `devTime=`.
 *
 * The ArcSight CEF spec lists nine shapes for a time field: epoch millis, and
 * `MMM dd [yyyy] HH:mm:ss[.SSS] [zzz]` — the year is OPTIONAL, and so is a
 * zone. Both parsers handed the string to `vendorTime`, which understands the
 * yeared, zoneless form only, so:
 *
 *   rt=Nov 14 22:13:20          -> new Date() -> 2001-11-14 (V8's default year)
 *   rt=Nov 14 2025 22:13:20 CET -> Invalid Date -> ingest time
 *
 * A record dated 2001 is outside every time window, every retention pass and
 * every dashboard. The year is inferred exactly as RFC-3164 does it
 * (`_yearlessUtcMs`: the most recent occurrence not meaningfully in the
 * future) — one rule, not a second one.
 *
 * Zones. A numeric offset, `GMT+01:00`/`UTC-5` (Java's `zzz` for a zone with no
 * short name), UTC/GMT/Z and the short names in `_ZONE_ABBR` are honoured. A
 * name not in that table — `IST` is India, Ireland or Israel; `BST` is British
 * Summer or Bangladesh — is NOT guessed: the wall clock is read with the
 * configured syslog offset, as if no zone were written, which is what the same
 * record without the suffix gets. Before, any unrecognised suffix (CET
 * included) discarded the device time altogether. The US names (CST included,
 * though China uses it too) keep the meaning V8 already gave them on the yeared
 * form, so a stream does not change meaning between two releases.
 *
 * LEEF `devTimeFormat` is a Java SimpleDateFormat pattern and was ignored:
 * `devTime=14/11/2025 22:13:20 devTimeFormat=dd/MM/yyyy HH:mm:ss` became ingest
 * time. `leefDevTime` honours the pattern letters below and falls back to the
 * CEF reading for a pattern using anything else (week numbers, era, …).
 */
import { _RFC3164_MONTHS, _syslogOffsetMin, _yearlessUtcMs, vendorTime } from "./common";

/** Short zone names with one meaning, in minutes east of UTC. */
const _ZONE_ABBR: Record<string, number> = {
  UTC: 0, UT: 0, GMT: 0, Z: 0, WET: 0, WEST: 60,
  CET: 60, CEST: 120, MET: 60, MEST: 120, EET: 120, EEST: 180, MSK: 180,
  EST: -300, EDT: -240, CST: -360, CDT: -300, MST: -420, MDT: -360, PST: -480, PDT: -420,
  AKST: -540, AKDT: -480, HST: -600,
  JST: 540, KST: 540, HKT: 480, SGT: 480, AWST: 480, ACST: 570, ACDT: 630, AEST: 600, AEDT: 660,
  NZST: 720, NZDT: 780,
};

/** Minutes east of UTC for a zone token, or undefined when it is not understood. */
export function cefZoneOffsetMin(z: string): number | undefined {
  const t = z.trim();
  if (Object.prototype.hasOwnProperty.call(_ZONE_ABBR, t.toUpperCase())) return _ZONE_ABBR[t.toUpperCase()];
  const m = t.match(/^(?:GMT|UTC)?([+-])(\d{1,2})(?::?(\d{2}))?$/i);
  if (!m) return undefined;
  const h = +m[2], mi = m[3] ? +m[3] : 0;
  if (h > 14 || mi > 59) return undefined;
  return (m[1] === "-" ? -1 : 1) * (h * 60 + mi);
}

function _build(
  year: number | undefined, mon: number, day: number, hh: number, mi: number, ss: number, ms: number,
  zone: string | undefined,
): Date | null {
  if (mon < 0 || mon > 11 || day < 1 || day > 31 || hh > 23 || mi > 59 || ss > 59) return null;
  const stated = zone ? cefZoneOffsetMin(zone) : undefined;
  const off = stated ?? _syslogOffsetMin();
  let t: number;
  if (year === undefined) {
    t = _yearlessUtcMs(mon, day, hh, mi, ss, ms, off);
  } else {
    const base = new Date(Date.UTC(year, mon, day, hh, mi, ss, ms));
    // Date.UTC rolls Feb 30 forward to Mar 2 — decline instead of inventing.
    if (base.getUTCMonth() !== mon || base.getUTCDate() !== day) return null;
    t = base.getTime() - off * 60_000;
  }
  const d = new Date(t);
  return isNaN(d.getTime()) ? null : d;
}

const _CEF_SHAPE =
  /^([A-Za-z]{3})\s+(\d{1,2})(?:\s+(\d{4}))?\s+(\d{1,2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:\s+([A-Za-z]{1,5}|(?:GMT|UTC)?[+-]\d{1,2}(?::?\d{2})?))?$/;

/** A CEF time field (string or number). Invalid Date when nothing reads it. */
export function cefDeviceTime(v: unknown): Date {
  if (typeof v === "number") return new Date(v);
  const s = String(v ?? "").trim();
  // Epoch millis per the spec; ten digits is epoch SECONDS from an emitter
  // that read the spec loosely (millis would put it in January 1970).
  if (/^\d+$/.test(s)) return new Date(s.length === 10 ? +s * 1000 : +s);
  const m = s.match(_CEF_SHAPE);
  if (m) {
    const mon = _RFC3164_MONTHS[m[1][0].toUpperCase() + m[1].slice(1).toLowerCase()];
    if (mon !== undefined) {
      const d = _build(m[3] ? +m[3] : undefined, mon, +m[2], +m[4], +m[5], +m[6],
        m[7] ? Number(m[7].slice(0, 3).padEnd(3, "0")) : 0, m[8]);
      if (d) return d;
    }
  }
  return vendorTime(s);
}

/**
 * A Java SimpleDateFormat pattern as a regex with named slots, or null when it
 * uses a letter this does not implement.
 */
function _patternRegex(fmt: string): { re: RegExp; slots: string[] } | null {
  let src = "^";
  const slots: string[] = [];
  let i = 0;
  while (i < fmt.length) {
    const c = fmt[i];
    if (c === "'") {
      const end = fmt.indexOf("'", i + 1);
      if (end < 0) return null;
      src += end === i + 1 ? "'" : fmt.slice(i + 1, end).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      i = end + 1;
      continue;
    }
    if (!/[A-Za-z]/.test(c)) {
      src += /\s/.test(c) ? "\\s+" : c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      i++;
      continue;
    }
    let n = 1;
    while (fmt[i + n] === c) n++;
    i += n;
    switch (c) {
      case "y": src += n === 2 ? "(\\d{2})" : "(\\d{4})"; slots.push(n === 2 ? "yy" : "y"); break;
      case "M": src += n >= 3 ? "([A-Za-z]{3,9})" : "(\\d{1,2})"; slots.push(n >= 3 ? "MMM" : "M"); break;
      case "d": src += "(\\d{1,2})"; slots.push("d"); break;
      case "H": src += "(\\d{1,2})"; slots.push("H"); break;
      case "h": src += "(\\d{1,2})"; slots.push("h"); break;
      case "a": src += "([AaPp][Mm])"; slots.push("a"); break;
      case "m": src += "(\\d{1,2})"; slots.push("m"); break;
      case "s": src += "(\\d{1,2})"; slots.push("s"); break;
      case "S": src += "(\\d{1,9})"; slots.push("S"); break;
      case "E": src += "[A-Za-z]{3,9}"; break;
      case "z": case "Z": case "X":
        src += "(Z|[A-Za-z]{1,5}|(?:GMT|UTC)?[+-]\\d{1,2}(?::?\\d{2})?)"; slots.push("z"); break;
      default: return null;
    }
  }
  return { re: new RegExp(src + "$"), slots };
}

function _byPattern(value: string, fmt: string): Date | null {
  if (fmt.length > 64) return null;
  const p = _patternRegex(fmt);
  if (!p) return null;
  const m = value.trim().match(p.re);
  if (!m) return null;
  let year: number | undefined, mon = -1, day = 1, hh = 0, mi = 0, ss = 0, ms = 0;
  let pm: boolean | undefined, h12: number | undefined, zone: string | undefined;
  p.slots.forEach((slot, k) => {
    const g = m[k + 1];
    switch (slot) {
      case "y": year = +g; break;
      case "yy": year = 2000 + +g; break;
      case "M": mon = +g - 1; break;
      case "MMM": mon = _RFC3164_MONTHS[g.slice(0, 3)[0].toUpperCase() + g.slice(1, 3).toLowerCase()] ?? -1; break;
      case "d": day = +g; break;
      case "H": hh = +g; break;
      case "h": h12 = +g; break;
      case "a": pm = /^p/i.test(g); break;
      case "m": mi = +g; break;
      case "s": ss = +g; break;
      case "S": ms = Number(g.slice(0, 3).padEnd(3, "0")); break;
      case "z": zone = g; break;
    }
  });
  if (h12 !== undefined) {
    if (h12 < 1 || h12 > 12) return null;
    hh = (h12 % 12) + (pm ? 12 : 0);
  }
  return _build(year, mon, day, hh, mi, ss, ms, zone);
}

/** LEEF `devTime`, read through `devTimeFormat` when the record names one. */
export function leefDevTime(value: string, devTimeFormat?: string): Date {
  const s = String(value).trim();
  if (/^\d+$/.test(s)) return new Date(parseInt(s, 10));   // epoch millis, as before
  if (devTimeFormat) {
    const d = _byPattern(s, devTimeFormat.trim());
    if (d) return d;
  }
  return cefDeviceTime(s);
}
