/**
 * THE RULE A VALUE MUST SATISFY TO ENTER ITS COLUMN — IN ONE PLACE, FOR BOTH
 * READ SITES.
 *
 * Six columns were empty on every corpus record until 2.1382.0, and the fix
 * harvested them out of the raw line with a shape or vocabulary guard on each,
 * because every one of their keys is also used for something else:
 * `queryName=jdoe` is a user, `SubjectUserSid=S-1-0-0` is Windows saying there
 * was no subject, `CVSS=3.1/AV:N/…` is a vector string and not a score,
 * `project_id={` is a JSON opener. Those guards are right and they are the
 * reason the columns are trustworthy.
 *
 * THEY WERE APPLIED TO THE HARVEST ONLY. `doNormalize` reads the same keys off
 * the raw record for the JSON ingress routes — which is the path most real
 * traffic takes — with a bare `str(pick(…))`, so every trap the harvest
 * refuses walked straight into the column. Measured at that read site before
 * this module:
 *
 *   { query_name: "jdoe" }                      → dns.question.name "jdoe"
 *   { query_name: "Suspicious-Domain.Example.com." }
 *                                               → kept verbatim: the root dot
 *                                                 and the case, so ONE name is
 *                                                 three grouping keys across
 *                                                 the two paths
 *   { SubjectUserSid: "S-1-0-0" }               → user.id "S-1-0-0", the NULL
 *                                                 SID: one user that groups
 *                                                 every failed logon on the
 *                                                 estate
 *   { user_sid: "jdoe@corp.example" }           → user.id, not a SID at all
 *   { base_score: "50126" }                     → vulnerability.score.base
 *                                                 50126, on a 0–10 scale
 *   { project_id: "{" }                         → cloud.project.id "{"
 *
 * So the rule lives here and both sites call it. A guard that exists twice is a
 * guard that will be applied once — this is the third commit in a row on that
 * same shape (the RR-type registry, the rcode registry, and now these).
 */

/** The well-known SIDs that name no particular account. */
const NULL_SIDS = new Set(["S-1-0-0", "S-1-0", "S-1-5-7"]);
/** Keys whose NAME says the value is a Windows SID, so a non-SID is a mis-map. */
const SID_KEYS = new Set(["subjectusersid", "targetusersid", "user_sid", "usersid", "sidstring"]);

/** A well-formed SID that names an account, or undefined. */
export function usableSid(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const s = v.trim().replace(/-+$/, "");
  if (!/^S-1-\d+(?:-\d+)*$/.test(s)) return undefined;
  return NULL_SIDS.has(s.toUpperCase()) ? undefined : s;
}

/**
 * The first candidate that may be a `user.id`.
 *
 * KEY-AWARE, because this column's ingest list is three SID spellings plus the
 * canonical ECS name, and the two are not the same rule. A value under a key
 * that NAMES a SID must be one — `user_sid=jdoe@corp.example` is a mis-mapped
 * field, which is what the harvest already refuses. Under the canonical
 * `user.id` a non-SID is perfectly ordinary: ECS `user.id` is a generic
 * identifier and a cloud IAM id or a POSIX uid lands there legitimately, so
 * refusing it would lose real data. A value that LOOKS like a SID is held to
 * the SID rule under every key, so the NULL SID cannot arrive by the back door.
 */
export function firstUserId(pairs: readonly (readonly [string, unknown])[]): string | undefined {
  for (const [key, v] of pairs) {
    if (typeof v !== "string" && typeof v !== "number") continue;
    const s = String(v).trim();
    if (!s) continue;
    if (/^S-1-/i.test(s)) {
      const sid = usableSid(s);
      if (sid) return sid;
      continue;
    }
    if (SID_KEYS.has(key.toLowerCase())) continue;
    return s;
  }
  return undefined;
}

/**
 * A DNS question name: lower-cased, with the root dot removed, and dotted.
 *
 * The trailing root dot Route 53 Resolver writes is the zone separator rather
 * than part of the name, and leaving it on made one name two grouping keys. The
 * case is folded for the same reason — DNS names are case-insensitive, so
 * `Example.com` and `example.com` are one question and must be one key. The dot
 * requirement is what keeps `queryName=jdoe` out; a single-label question
 * (`wpad`, `localhost`) is refused with it, which is the harvest's existing
 * call on its own corpus evidence and not a new one.
 */
export function dnsQuestionName(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const raw = v.trim();
  if (!raw.includes(".")) return undefined;
  const n = raw.replace(/\.+$/, "").toLowerCase();
  return n.includes(".") ? n : undefined;
}

/** A CVSS base score is a number on the 0.0–10.0 scale and nothing else. */
export function cvssBaseScore(v: unknown): number | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const n = Number(String(v).trim());
  return Number.isFinite(n) && n >= 0 && n <= 10 ? n : undefined;
}

/**
 * A cloud project identifier's shape — at least three characters, starting
 * alphanumeric. This is the rule `_RAW_CLOUD_PROJECT`'s own capture encodes;
 * it excludes the corpus's `project_id=42` and a bare JSON opener.
 */
export function cloudProjectId(v: unknown): string | undefined {
  if (typeof v !== "string" && typeof v !== "number") return undefined;
  const s = String(v).trim();
  return /^[A-Za-z0-9][A-Za-z0-9._-]{2,62}$/.test(s) ? s : undefined;
}
