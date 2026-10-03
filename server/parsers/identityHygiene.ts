/**
 * One principal is one grouping key, and one machine is one asset.
 *
 * WHY THIS IS ITS OWN MODULE. server/logParsers.ts is capped by the
 * module-size ratchet (tests/module-size-ratchet.test.ts, M-15): its recorded
 * line count may only go down. This normalisation keeps growing, because every
 * audit finds another way the same person arrives under two names — and the
 * reasoning for each refusal has to travel with the code or the next session
 * re-litigates it. Fifth such move, after the headered-CSV helpers, the generic
 * key=value fallback, the CEF pack and the JSON fallback's field reads.
 *
 * WHAT IT IS. Pure normalisation of the identity fields on one parsed record,
 * applied once at the END of parseLogLine — after the key=value harvest, the
 * actor fallback and the syslog-header backfill, each of which SUPPLIES one of
 * these fields. It ran before all three for as long as it existed, which is why
 * a Veeam line whose user the harvest supplied as `user='bob',` reached storage
 * as `'bob'`: the defect this code exists to prevent, live on the path that
 * needed it most.
 *
 * #StumpIndustriesLLC;)
 */
import type { NormalizedLog } from "./common";

// Vendors wrap the principal in punctuation — "(user=svc_backup)",
// "user='bob',", 'user="alice";' — and the extraction sites across ~900
// parsers use char classes that happily swallow the closing delimiter. That
// produced usernames like `svc_backup)`, measured live by
// tools/bench-threshold-false-positives.ts.
//
// This is not cosmetic. `user` is a GROUPING entity: a threshold rule counting
// "N events for one account" splits `bob` and `bob)` into two groups, so a
// source that emits both spellings never reaches the threshold and the rule
// silently fails to fire — the same detection-loss shape as the case-folding
// bug already fixed in resolveGroupKey. Normalising once here fixes every
// parser at once, and a parser added tomorrow inherits it.
const stripEdges = (v: unknown): string | undefined => {
  if (typeof v !== "string") return v as undefined;
  // Leading/trailing quotes, brackets and separators only. Interior characters
  // are never touched: "CORP\\bob", "bob@corp.com" and "s-1-5-21-…" are all
  // legitimate principals and must survive intact.
  let out = v.replace(/^[\s'"`(\[{<]+/, "");
  // Trailing junk comes off one character at a time so a closer that BALANCES
  // an opener still inside the value survives. GitHub principals are literally
  // `dependabot[bot]`, `github-actions[bot]`, `renovate[bot]`, and blindly
  // stripping the `]` produced `dependabot[bot` — a different grouping key
  // from the one every other system uses, which is precisely the threshold-
  // splitting failure this normalisation exists to prevent.
  const OPENER: Record<string, string> = { ")": "(", "]": "[", "}": "{", ">": "<" };
  for (;;) {
    const last = out[out.length - 1];
    if (last === undefined) break;
    const opener = OPENER[last];
    if (opener !== undefined) {
      if (out.includes(opener)) break;   // balanced — part of the name
      out = out.slice(0, -1);
      continue;
    }
    if (/[\s'"`,;:.]/.test(last)) { out = out.slice(0, -1); continue; }
    break;
  }
  return out.length ? out : undefined;
};
// RUN AT THE END OF THIS FUNCTION, not here, and that is the point.
//
// The comment above says this normalisation "fixes every parser at once".
// It did not, because three later steps SUPPLY the identity it was cleaning:
// the key=value harvest fills `user` for the ~482 parsers that return a tidy
// message and no field, the "…changed by CORP\user" actor fallback fills it
// from the message, and the syslog-header backfill fills `hostname` for 858
// records across 783 parsers. All three land after this block, so for exactly
// the records that depend on them the hygiene never ran.
//
// Measured: a Veeam line whose user the harvest supplies as `user='bob',`
// reached storage as `'bob'` — a different grouping key from `bob`, which is
// the whole defect this block exists to prevent, still live on the path that
// needs it most. A WatchGuard ProxyDeny kept `CORP\Jane Roe` for the same
// reason, and the actor fallback REQUIRES a domain separator, so every
// principal it recovers was qualified and none of them were ever split.
export function applyIdentityHygiene(result: NormalizedLog): void {
  for (const k of ["user", "targetUser", "hostname"] as const) {
    const v = (result as any)[k];
    if (typeof v === "string") {
      const cleaned = stripEdges(v);
      if (cleaned === undefined) delete (result as any)[k];
      else if (cleaned !== v) (result as any)[k] = cleaned;
    }
  }
  splitPrincipal(result, "user", "userDomain");
  splitPrincipal(result, "targetUser", "targetDomain");
}
// …and the SAME argument, one step further than it was taken. stripEdges
// above exists because `bob` and `bob)` are two grouping keys for one person;
// `CORP\bob` and `bob` are two grouping keys for one person in exactly the
// same way, and that one is not a vendor's punctuation slip — it is half the
// products in the estate reporting the domain while the other half do not.
//
// Measured over the corpus: of 2,042 records carrying a user, 66 are
// domain-qualified, and ELEVEN principals appear BOTH ways across products —
// amcguire, jdoe, svc_backup, asmith, m.okafor, jrivera, svc_deploy, admin,
// mrivera, mallory, jsmith. `CORP\mallory` from Tanium and Varonis never
// joins `mallory` from anywhere else. 82 shipped rules group by `user` and 4
// more count distinct users, so for those eleven people each of those rules
// sees two half-sized groups and neither half reaches its threshold.
//
// Normalised HERE, at the one place every parser passes through, rather than
// in resolveGroupKey: the threshold path narrows its candidate fetch in SQL
// with `lower(col) = groupVal` and counts in memory, so a transformation
// applied only to the in-memory key would make the SQL narrow exclude the
// rows the count needs — the undercount its own comment warns about for
// case-folding. One value at ingest keeps storage, the SQL narrow and the
// in-memory grouping in agreement by construction.
//
// The domain is not thrown away: it moves to the field that means it, and
// logNormalizer's ingest list already routes `userDomain` to ECS
// `user.domain` and `targetDomain` to `user.target.domain`. Nothing that was
// in a column leaves one — the domain was embedded in another field's value,
// and it ends up searchable under its own name.
//
// DELIBERATELY NARROW. Exactly one backslash, a NetBIOS- or DNS-shaped label
// in front of it, and something left after it:
//   · a forward slash is never touched — `host/app/frontend` is a Conjur host
//     identity and `arn:aws:iam::111:user/mallory` an AWS principal, and
//     neither has a "domain" to lift off. 20 corpus records are this shape.
//   · a UPN or email is never touched. `jdoe@corp.example` and
//     `jdoe@partner.example` are two different people; collapsing them to
//     `jdoe` would MERGE two principals, and a wrong merge is worse than a
//     split — the split is at least visible as two groups. 200 corpus records
//     are this shape, and they all stay as they are.
//   · two or more backslashes are left alone: safeUser already collapses the
//     transport-doubled form, so a value still carrying them did not come
//     from there and is not understood.
// The domain label allows ONE internal space, because the most common
// qualified principal on a Windows estate is `NT AUTHORITY\SYSTEM` — and
// `SYSTEM` is a grouping key that matters: it is what every service and
// scheduled task runs as. One space-separated second word, not arbitrary
// whitespace, so a sentence fragment that happens to contain a backslash
// cannot present itself as a domain.
// The NAME side excludes only a second backslash. `CORP\SUB\bob` is refused
// because nothing says which part is the directory, while `CORP\jdoe@corp.example`
// splits like any other qualified principal — its grouping key was the whole
// string before, which matched nothing anywhere.
const DOMAIN_QUALIFIED = /^([A-Za-z0-9][A-Za-z0-9._-]{0,30}(?: [A-Za-z0-9._-]{1,30})?)\\([^\\]+)$/;
function splitPrincipal(result: NormalizedLog, k: "user" | "targetUser", domainKey: string): void {
  const v = k === "user" ? result.user : (result.fields?.[k] as string | undefined);
  if (typeof v !== "string") return;
  const m = DOMAIN_QUALIFIED.exec(v);
  if (!m) return;
  const name = m[2].trim();
  if (!name) return;
  if (k === "user") result.user = name;
  else (result.fields as Record<string, string | number>)[k] = name;
  result.fields = result.fields ?? {};
  if (result.fields[domainKey] === undefined) result.fields[domainKey] = m[1];
}
