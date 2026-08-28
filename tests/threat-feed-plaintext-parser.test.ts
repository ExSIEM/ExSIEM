/**
 * The plain-list parser: right values, and the RIGHT PUBLISHER on each one.
 *
 * Every text feed used to go through parseAbuseCHCSV, which hardcodes
 * `source: "abusech"`, `tags: ["abuse.ch", …]`, `confidence: 80` and
 * `threatLevel: "high"`. Correct for the two abuse.ch feeds it was written for;
 * a fabrication for anything else. Adding a dozen feeds through it would have
 * filed Spamhaus, Blocklist.de and the Tor Project under abuse.ch's name with a
 * confidence nobody assessed — and in a SIEM the provenance IS the evidence.
 *
 * The line formats below are the ones these specific feeds publish, including
 * the three different comment conventions that broke the CSV parser.
 *
 * Run: npx tsx tests/threat-feed-plaintext-parser.test.ts
 */
process.env.NODE_ENV ||= "test";
process.env.DATABASE_URL ||= "postgresql://postgres@127.0.0.1:5432/exsiem_test";
process.env.SESSION_SECRET ||= "test-only-0123456789abcdef0123456789abcdef";
// threatIntelHub's module graph reaches server/db, which throws at module scope
// without a URL. A static import hoists above the defaults above; a dynamic one
// does not. No connection is opened — the pool is lazy and this gate is pure.
const { parsePlainList, parseFeedBody } = await import("../server/threatIntelHub");

let pass = 0, fail = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { pass++; console.log("  ✓ " + m); }
  else { fail++; fails.push(m); console.log("  ✗ FAIL: " + m); }
};

const ATTR = {
  feedName: "Blocklist.de (reported attacker IPs)",
  source: "blocklist.de",
  indicator: "ip" as const,
  confidence: 60,
  threatLevel: "medium" as const,
  tags: ["bruteforce", "scanner"],
};

console.log("\n=== a bare one-per-line list ===");
{
  const out = parsePlainList("203.0.113.10\n198.51.100.7\n192.0.2.44\n", ATTR);
  ok(out.length === 3, `three addresses parsed (got ${out.length})`);
  ok(out.every((i) => i.type === "ip"), "each classified as an IP");
  ok(out[0]?.value === "203.0.113.10", "values are the addresses themselves");
}

console.log("\n=== the three comment conventions these feeds actually use ===");
{
  // abuse.ch and FireHOL use '#'; Spamhaus DROP writes '<cidr> ; SBL123'.
  const hash = parsePlainList("# Blocklist.de export\n# updated hourly\n203.0.113.10\n", ATTR);
  ok(hash.length === 1 && hash[0].value === "203.0.113.10", "a '#' header block is skipped");

  const drop = parsePlainList(
    "; Spamhaus DROP List\n192.0.2.0/24 ; SBL212803\n198.51.100.0/22 ; SBL180457\n",
    { ...ATTR, source: "The Spamhaus Project", indicator: "cidr", confidence: 95, threatLevel: "critical", tags: ["hijacked"] },
  );
  ok(drop.length === 2, `DROP's two networks parsed (got ${drop.length})`);
  ok(drop.every((i) => i.type === "cidr"), "…as CIDR, not as broken strings");
  ok(drop[0]?.value === "192.0.2.0/24", `the ';' SBL reference is stripped from the value (got "${drop[0]?.value ?? "none"}")`);

  const slashes = parsePlainList("// generated\n203.0.113.10\n", ATTR);
  ok(slashes.length === 1, "a '//' comment is skipped");

  const inline = parsePlainList("203.0.113.10  # ssh bruteforce\n", ATTR);
  ok(inline.length === 1 && inline[0].value === "203.0.113.10", "an INLINE '#' comment is stripped from the value");

  const tabbed = parsePlainList("203.0.113.10\t2026-08-27\n198.51.100.7,2026-08-26\n", ATTR);
  ok(tabbed.length === 2 && tabbed[0].value === "203.0.113.10" && tabbed[1].value === "198.51.100.7",
    "a trailing tab- or comma-delimited date column is not glued onto the indicator");
}

console.log("\n=== a URL feed survives the comment stripper ===");
{
  // The bug this gate found on its first run: splitting on the bare "//"
  // delimiter cut every URL at its scheme, leaving "https:" — which classifies
  // as nothing, inherited the feed's fallback type, and was ingested as a
  // column of bogus "IP" indicators. A URL feed is most of the point of a
  // malware-distribution list, so this must stay red if it regresses.
  const urls = parsePlainList(
    "# OpenPhish\nhttps://bad.example.org/payload.bin\nhttp://evil.example.net/login\n",
    { ...ATTR, source: "OpenPhish", indicator: "url", tags: ["phishing"] },
  );
  ok(urls.length === 2, `both URLs parsed (got ${urls.length})`);
  ok(urls.every((i) => i.type === "url"), `…classified as URLs (${urls.map((i) => i.type).join(", ")})`);
  ok(urls[0]?.value === "https://bad.example.org/payload.bin", `…with the scheme intact (got "${urls[0]?.value ?? "none"}")`);
  const frag = parsePlainList("http://evil.example.net/a#b\n", { ...ATTR, indicator: "url" });
  ok(frag[0]?.value === "http://evil.example.net/a#b", `a URL fragment is not mistaken for a comment (got "${frag[0]?.value}")`);
  const semi = parsePlainList("http://evil.example.net/a;jsessionid=1\n", { ...ATTR, indicator: "url" });
  ok(semi[0]?.value === "http://evil.example.net/a;jsessionid=1", `a ';' inside a path is not mistaken for a comment (got "${semi[0]?.value}")`);
}

console.log("\n=== provenance is the publisher's, not the parser's ===");
{
  const out = parsePlainList("203.0.113.10\n", ATTR);
  ok(out[0]?.source === "blocklist.de", `source is the PUBLISHER (got "${out[0]?.source ?? "none"}")`);
  ok(out[0]?.source !== "abusech", "…and specifically not abuse.ch, which the old path stamped on everything");
  ok(!out[0]?.tags?.some((t) => /abuse\.ch/i.test(t)), "no abuse.ch tag is attached to another publisher's indicator");
  ok(out[0]?.confidence === 60, `confidence is the feed's own (got ${out[0]?.confidence ?? "none"}, not the old flat 80)`);
  ok(out[0]?.threatLevel === "medium", `threat level is the feed's own (got "${out[0]?.threatLevel ?? "none"}", not the old flat "high")`);
  ok(out[0]?.feedName === ATTR.feedName, "the feed name is carried for display");
  ok(out[0]?.tags?.includes("bruteforce"), "the feed's own tags are carried");
}

console.log("\n=== mixed and awkward content ===");
{
  const mixed = parsePlainList(
    "203.0.113.10\nevil.example.com\nhttps://bad.example.org/payload.bin\n" +
    "44d88612fea8a8f36de82e1278abb02f\n192.0.2.0/24\n",
    ATTR,
  );
  const types = mixed.map((i) => i.type);
  ok(types.includes("ip") && types.includes("domain") && types.includes("url") && types.includes("hash_md5") && types.includes("cidr"),
    `each line is classified on its own value, not forced to the feed's kind (${types.join(", ")})`);

  const dupes = parsePlainList("203.0.113.10\n203.0.113.10\n203.0.113.10\n", ATTR);
  ok(dupes.length === 1, `a repeated line yields one indicator (got ${dupes.length})`);

  const blanks = parsePlainList("\n\n   \n203.0.113.10\n\n", ATTR);
  ok(blanks.length === 1, "blank and whitespace-only lines are ignored");

  ok(parsePlainList("", ATTR).length === 0, "an empty body yields nothing");
  ok(parsePlainList("# only comments\n; and more\n", ATTR).length === 0, "a comments-only body yields nothing");
}

console.log("\n=== an unclassifiable line falls back to the feed's declared kind ===");
{
  // URLhaus-style scheme-less entries, and hostnames a strict detector rejects.
  const out = parsePlainList("some-weird-entry\n", { ...ATTR, indicator: "url" });
  ok(out.length === 1 && out[0].type === "url", "the declared kind is the fallback, so a single-purpose list still ingests");
}

console.log("\n=== dispatch: a plaintext feed gets the plain parser and real attribution ===");
{
  // A catalogued URL must pick up the publisher's attribution automatically.
  const drop = parseFeedBody(
    { type: "plaintext", url: "https://www.spamhaus.org/drop/drop.txt", name: "Spamhaus DROP (hijacked networks)" },
    "; DROP\n192.0.2.0/24 ; SBL212803\n",
  );
  ok(drop.length === 1, "a catalogued plaintext feed parses through the dispatcher");
  ok(drop[0]?.source === "The Spamhaus Project", `…with the catalogue's publisher (got "${drop[0]?.source ?? "no indicator parsed"}")`);
  ok(drop[0]?.confidence === 95, `…and the catalogue's confidence (got ${drop[0]?.confidence ?? "none"})`);
  ok(drop[0]?.threatLevel === "critical", `…and its threat level (got "${drop[0]?.threatLevel ?? "none"}")`);

  // A feed the catalogue does not know must NOT inherit a trusted name or score.
  const custom = parseFeedBody(
    { type: "plaintext", url: "https://intel.example.invalid/list.txt", name: "My internal list" },
    "203.0.113.10\n",
  );
  ok(custom.length === 1, "an unknown plaintext feed still parses");
  ok(custom[0]?.source === "My internal list", `…attributed to itself, not to a catalogued publisher (got "${custom[0]?.source ?? "no indicator parsed"}")`);
  ok((custom[0]?.confidence ?? 100) <= 50, `…at a modest confidence nobody has to un-believe later (got ${custom[0]?.confidence ?? "none"})`);
}

console.log("\n=== an HTML error page is not a pile of indicators ===");
{
  // The failure mode isPlausibleIndicator exists for: a feed that 200s with a
  // login or error page must ingest nothing, not hundreds of bogus "IPs".
  const html = parseFeedBody(
    { type: "plaintext", url: "https://lists.blocklist.de/lists/all.txt", name: "Blocklist.de (reported attacker IPs)" },
    "<!DOCTYPE html>\n<html><head><title>403 Forbidden</title></head>\n<body><h1>Forbidden</h1></body></html>\n",
  );
  ok(html.length === 0, `an HTML error page yields zero indicators (got ${html.length})`);
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
