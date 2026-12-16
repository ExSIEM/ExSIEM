/**
 * Calendar dates as analysts type them, rewritten to ISO (2026-12-07) before
 * the time rules in nlHeuristicTranslator.ts read the question.
 *
 * Only ISO dates were understood. "show all logs from December 7th 2026"
 * became `December OR 7th OR 2026 last 24h`: the last day's events containing
 * one of those words, which is nothing (2026-12-16).
 *
 * Read: "December 7th 2026", "Dec 7, 2026", "Dec. 7", "7 December 2026",
 * "the 7th of December", "12/7/2026", "2026/12/07". A slash date needs a year
 * ("1/2" is as often a fraction or a path), and is month-first unless the
 * first number cannot be a month (25/12/2026). A date with no year is the most
 * recent one that is not in the future. Calendar days are UTC, as the
 * engine's `today` is. Anything that is not a real day (February 30th) is
 * left as typed.
 */

const MONTHS: Array<[RegExp, number]> = [
  [/^jan/i, 1], [/^feb/i, 2], [/^mar/i, 3], [/^apr/i, 4], [/^may/i, 5], [/^jun/i, 6],
  [/^jul/i, 7], [/^aug/i, 8], [/^sep/i, 9], [/^oct/i, 10], [/^nov/i, 11], [/^dec/i, 12],
];
const MONTH = String.raw`(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?`;
const DAY = String.raw`(\d{1,2})(?:st|nd|rd|th)?`;
const YEAR_TAIL = String.raw`(?:,?\s+(\d{4}))?`;
/** "December 7th 2026", "Dec. 7, 2026", "December 7". */
const MONTH_DAY_RE = new RegExp(String.raw`\b${MONTH}\s+${DAY}\b${YEAR_TAIL}(?![\d:])`, "gi");
/** "7 December 2026", "the 7th of December". */
const DAY_MONTH_RE = new RegExp(String.raw`\b(?:the\s+)?${DAY}\s+(?:of\s+)?${MONTH}(?![a-z])${YEAR_TAIL}(?![\d:])`, "gi");
/** "12/7/2026", "25/12/2026" — a year is required. */
const SLASH_RE = /(?<![\w/.:-])(\d{1,2})\/(\d{1,2})\/(\d{4})(?![\w/.:-])/g;
/** "2026/12/07". */
const YMD_SLASH_RE = /(?<![\w/.:-])(\d{4})\/(\d{1,2})\/(\d{1,2})(?![\w/.:-])/g;

/** "December 2026", "in December": the whole month. Without a year it needs a preposition ("may" is a word). */
const MONTH_YEAR_RE = new RegExp(String.raw`\b${MONTH}\s+(\d{4})\b`, "gi");
const IN_MONTH_RE = new RegExp(String.raw`\b(in|during|from|for|throughout)\s+${MONTH}(?![a-z\d]|\s+\d)`, "gi");

const monthNumber = (name: string): number => MONTHS.find(([re]) => re.test(name))?.[1] ?? 0;

/** The ISO day, or null when it is not a real day. */
function isoDay(y: number, m: number, d: number): string | null {
  if (m < 1 || m > 12 || d < 1 || d > 31) return null;
  const t = new Date(Date.UTC(y, m - 1, d));
  if (t.getUTCMonth() !== m - 1) return null;
  return t.toISOString().slice(0, 10);
}

/** With no year: this year's, unless that is still ahead, then last year's. */
function withYear(m: number, d: number, year: string | undefined, now: Date): string | null {
  if (year) return isoDay(parseInt(year, 10), m, d);
  const y = now.getUTCFullYear();
  const thisYear = isoDay(y, m, d);
  const today = now.toISOString().slice(0, 10);
  return thisYear && thisYear <= today ? thisYear : isoDay(y - 1, m, d);
}

export function normalizeCalendarDates(q: string, now: Date = new Date()): string {
  return q
    .replace(YMD_SLASH_RE, (all, y: string, m: string, d: string) => isoDay(+y, +m, +d) ?? all)
    .replace(SLASH_RE, (all, a: string, b: string, y: string) => (+a > 12 ? isoDay(+y, +b, +a) : isoDay(+y, +a, +b)) ?? all)
    .replace(MONTH_DAY_RE, (all, mon: string, d: string, y?: string) => withYear(monthNumber(mon), +d, y, now) ?? all)
    .replace(DAY_MONTH_RE, (all, d: string, mon: string, y?: string) => withYear(monthNumber(mon), +d, y, now) ?? all)
    .replace(MONTH_YEAR_RE, (_, mon: string, y: string) => wholeMonth(+y, monthNumber(mon)))
    .replace(IN_MONTH_RE, (all, prep: string, mon: string) => {
      if (/^may$/i.test(mon)) return all;
      const m = monthNumber(mon), y = now.getUTCFullYear();
      return `${prep} ${wholeMonth(m <= now.getUTCMonth() + 1 ? y : y - 1, m)}`;
    });
}

/** The engine's `between` includes its end day: the 1st to the month's last day. */
function wholeMonth(y: number, m: number): string {
  return `between ${isoDay(y, m, 1)} and ${new Date(Date.UTC(y, m, 0)).toISOString().slice(0, 10)}`;
}
