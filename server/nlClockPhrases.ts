/**
 * The clock, in plain English: "outside business hours", "on weekends",
 * "between 10pm and 6am" → `hour:` / `day:` (server/exqlTimeOfDay.ts).
 *
 * The built-in translator dropped these phrases without a word, so "logins
 * outside business hours" searched every login of the day and said nothing.
 *
 * Only phrases that can mean nothing else are read. "over the weekend" is a
 * span of dates (last Saturday and Sunday) and stays one; "on weekends" is a
 * habit and becomes `day:weekend`. "between 10 and 20" is a count, so a span of
 * hours needs am/pm, a colon, "noon" or "midnight" on both ends. "after 6pm"
 * could mean since six this evening, so it is left alone.
 */

const NOT = String.raw`(?:not|except|excluding|but\s+not|other\s+than)\s+`;
const WORK = String.raw`(?:normal\s+|regular\s+|standard\s+|usual\s+)?(?:business|working|work|office)\s+hours`;
const TIME = String.raw`(\d{1,2})(?::(\d{2}))?\s*(am|pm|a\.m\.|p\.m\.)|(\d{1,2}):(\d{2})|(midnight|noon|midday)`;
const DAYS = String.raw`(?:mon|tues|wednes|thurs|fri|satur|sun)days`;

/** "10pm", "6:30 am", "22:00", "midnight" → "22", "6:30", "22", "0"; null when it is not a time of day. */
function hourToken(m: Array<string | undefined>, at: number): string | null {
  const [h12, m12, ap, h24, m24, word] = m.slice(at, at + 6);
  if (word) return /midnight/i.test(word) ? "0" : "12";
  let h: number, mi: number;
  if (h12 !== undefined) {
    h = Number(h12); mi = Number(m12 ?? 0);
    if (h < 1 || h > 12) return null;
    h = (h % 12) + (/^p/i.test(ap ?? "") ? 12 : 0);
  } else { h = Number(h24); mi = Number(m24 ?? 0); if (h > 23) return null; }
  if (mi > 59) return null;
  return mi ? `${h}:${String(mi).padStart(2, "0")}` : String(h);
}

export interface ClockPhrases { tokens: string[]; rest: string }

/** Take the clock phrases out of a question. `rest` is the question without them. */
export function readClockPhrases(text: string): ClockPhrases {
  const tokens: string[] = [];
  let rest = text;
  const take = (re: RegExp, emit: (m: RegExpMatchArray) => string | null) => {
    for (let i = 0; i < 4; i++) {
      const m = rest.match(re);
      if (!m) return;
      const t = emit(m);
      if (t === null) return;
      if (!tokens.includes(t)) tokens.push(t);
      rest = rest.replace(m[0], " ");
    }
  };

  // Hours. The negated and "outside" forms first, or "during business hours" would take their tail.
  take(new RegExp(String.raw`\b(?:outside|out\s+of|${NOT}(?:during|in|within)?)\s*(?:of\s+)?${WORK}\b`, "i"), () => "hour:off");
  take(/\b(?:after|off)[\s-]?hours\b|\bafterhours\b|\bout[\s-]of[\s-]hours\b/i, () => "hour:off");
  take(new RegExp(String.raw`\b(?:(?:during|in|within)\s+)?${WORK}\b`, "i"), () => "hour:business");
  take(new RegExp(String.raw`\b(${NOT})?(?:between\s+(?:${TIME})\s+and\s+(?:${TIME})|from\s+(?:${TIME})\s+(?:to|until|till|through)\s+(?:${TIME}))\b`, "i"), (m) => {
    // Groups: 1 = NOT; then 6 per time, for the "between" pair (2–13) or the "from" pair (14–25).
    const base = m[2] !== undefined || m[5] !== undefined || m[7] !== undefined ? 2 : 14;
    const from = hourToken(m, base), to = hourToken(m, base + 6);
    return from === null || to === null || from === to ? null : `${m[1] ? "NOT " : ""}hour:${from}-${to}`;
  });

  // Days. "on weekends" is a habit; "over the weekend" is a date range and is not touched here.
  take(new RegExp(String.raw`\b(${NOT})?(?:(?:on|at|during)\s+(?:the\s+)?weekends|on\s+a\s+weekend|weekends\s+only)\b`, "i"), (m) => `${m[1] ? "NOT " : ""}day:weekend`);
  take(new RegExp(String.raw`\b(${NOT})?(?:(?:on|during)\s+weekdays|on\s+a\s+weekday|weekdays\s+only|(?:on|during)\s+(?:business|working|work)\s+days)\b`, "i"), (m) => `${m[1] ? "NOT " : ""}day:weekday`);
  take(new RegExp(String.raw`\b(${NOT})?on\s+(${DAYS})((?:\s*(?:,|and|or)\s*(?:${DAYS}))*)\b`, "i"), (m) => {
    const names = `${m[2]} ${m[3] ?? ""}`.toLowerCase().match(new RegExp(DAYS, "g")) ?? [];
    return `${m[1] ? "NOT " : ""}day:${[...new Set(names.map((n) => n.slice(0, 3)))].join(",")}`;
  });
  return { tokens, rest };
}
