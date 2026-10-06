/**
 * LEEF identSrc must NOT be treated as a user name.
 *
 * Per the IBM QRadar / Juniper Secure Analytics LEEF spec, `identSrc` is
 * "an extra IPv4 or IPv6 address" that ties an event to a true user/host
 * identity — an ADDRESS, not a user name. The username attribute is `usrName`.
 *
 * The LEEF parser used to read `user: usrName || identSrc || user`, so a LEEF
 * identity event that carried identSrc without usrName wrote the IP address into
 * the `user` field — poisoning user-keyed UEBA / identity correlation / allowlist
 * matching with an IP. This test locks in:
 *   1. identSrc never lands in `user`.
 *   2. identSrc is a last-resort source IP (used only when src/srcip/sourceAddress absent).
 *   3. a real `usrName` still populates `user` (no regression).
 *
 * Run:  npx tsx tests/leef-identsrc-user.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { parseLogLine } from "../server/logParsers";

let pass = 0, fail = 0;
function check(label: string, cond: boolean, detail: string) {
  if (cond) { pass++; }
  else { fail++; console.log(`FAIL ${label}: ${detail}`); }
}

const IDENT_IP = "192.168.50.77";

// (1) Identity event with identSrc + identHostName but NO usrName. identSrc is an
// IP — it must not be mislabeled as the user. src is the real source IP.
{
  const line =
    "LEEF:1.0|Microsoft|Active Directory|2016|4624|" +
    `src=10.0.0.5\tdst=10.0.0.20\tidentSrc=${IDENT_IP}\tidentHostName=CORP-LAPTOP-42\tdstPort=445`;
  const r = parseLogLine(line);
  check("routes to leef", r.parserUsed === "leef", `parserUsed=${r.parserUsed}`);
  // The core defect assertion: reverting the fix puts the IP back into `user`.
  check("user is NOT the identSrc IP", r.user !== IDENT_IP, `user=${JSON.stringify(r.user)}`);
  check("user has no value (only usrName would set it)", r.user == null, `user=${JSON.stringify(r.user)}`);
  check("sourceIp stays the real src", r.sourceIp === "10.0.0.5", `sourceIp=${JSON.stringify(r.sourceIp)}`);
  check("identHostName -> hostname", r.hostname === "CORP-LAPTOP-42", `hostname=${JSON.stringify(r.hostname)}`);
}

// (2) identSrc-only event (no src/srcip/sourceAddress): identSrc is a valid
// last-resort SOURCE IP — it should surface there, still never in `user`.
{
  const line =
    "LEEF:1.0|Microsoft|Active Directory|2016|4776|" +
    `identSrc=${IDENT_IP}\tidentHostName=CORP-LAPTOP-42\tdstPort=88`;
  const r = parseLogLine(line);
  check("identSrc-only -> sourceIp", r.sourceIp === IDENT_IP, `sourceIp=${JSON.stringify(r.sourceIp)}`);
  check("identSrc-only: user still unset", r.user == null, `user=${JSON.stringify(r.user)}`);
}

// (3) Regression guard: a real usrName still becomes the user (Cortex XDR style).
// A domain-qualified principal is split at the end of parseLogLine
// (server/parsers/identityHygiene.ts): `corp\wpayne` and `wpayne` were two
// grouping keys for one person, so `user` carries the account and the domain
// moves to fields.userDomain. The point of this case is that the account
// reaches `user` at all — it did not when identSrc won.
{
  const line =
    "LEEF:2.0|Palo Alto Networks|Cortex XDR|3.0|Malware|" +
    "cat=Malware\tsev=8\tsrc=10.60.13.5\tusrName=corp\\wpayne\tresource=WIN10-XDR-22";
  const r = parseLogLine(line);
  check("usrName -> user (account part)", r.user === "wpayne", `user=${JSON.stringify(r.user)}`);
  check("…and the domain is kept in fields.userDomain", r.fields?.userDomain === "corp", `userDomain=${JSON.stringify(r.fields?.userDomain)}`);
  check("src -> sourceIp", r.sourceIp === "10.60.13.5", `sourceIp=${JSON.stringify(r.sourceIp)}`);
}

console.log(`\nleef-identsrc-user: ${pass} passed, ${fail} failed`);
if (fail > 0) process.exit(1);
