/**
 * The GeoIP archive reader: what it decompresses, and what it refuses.
 *
 * This replaced adm-zip. GHSA-vwc7-r8mq-g2x9 covers adm-zip >= 0.5.9 <= 0.6.0
 * with NO patched version, so no version of it could satisfy the production
 * audit gate. Being honest about the finding: it is in extractAllTo /
 * extractAllToAsync / extractEntryTo — writing to disk through a destination
 * symlink — and this loader never called them. It read entries out of a buffer
 * and parsed CSV. The advisory did NOT reproduce here. The swap is still right,
 * because fflate has no API that writes to disk at all, so the class is
 * structurally absent rather than merely unused.
 *
 * The behaviour that has to survive the swap, and is checked here against real
 * archives built for the purpose rather than against the source text:
 *
 *   • the two CSV families a GeoLite2 bundle carries are returned, byte-exact;
 *   • everything else in the archive is NOT decompressed — a GeoLite2 zip also
 *     carries COPYRIGHT.txt, LICENSE.txt and (in some editions) the .mmdb, and
 *     decompressing them is wasted memory on a ~60 MB archive;
 *   • an entry over the per-entry cap is refused BEFORE it is decompressed.
 *     The old shape read the header, then called getData(); the cap now runs in
 *     the unzip filter, so the refusal happens with nothing allocated.
 *
 * Run: npx tsx tests/geoip-archive-unzip.test.ts
 */
import { zipSync, strToU8 } from "fflate";
import { readWantedCsvEntries } from "../server/maxmindService";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};

const LOCATIONS = "geoname_id,locale_code,country_iso_code,country_name,city_name\n2643743,en,GB,United Kingdom,London\n5128581,en,US,United States,New York\n";
const BLOCKS_V4 = "network,geoname_id,registered_country_geoname_id,latitude,longitude,accuracy_radius\n81.2.69.0/24,2643743,2643743,51.5074,-0.1278,10\n";
const BLOCKS_V6 = "network,geoname_id,registered_country_geoname_id,latitude,longitude,accuracy_radius\n2001:db8::/32,5128581,5128581,40.7128,-74.0060,20\n";

// Shaped like a real GeoLite2-City-CSV bundle: a dated top-level directory,
// the two CSV families, and the licence files that come with it.
const archive = Buffer.from(zipSync({
  "GeoLite2-City-CSV_20260101/GeoLite2-City-Locations-en.csv": strToU8(LOCATIONS),
  "GeoLite2-City-CSV_20260101/GeoLite2-City-Locations-de.csv": strToU8(LOCATIONS),
  "GeoLite2-City-CSV_20260101/GeoLite2-City-Blocks-IPv4.csv": strToU8(BLOCKS_V4),
  "GeoLite2-City-CSV_20260101/GeoLite2-City-Blocks-IPv6.csv": strToU8(BLOCKS_V6),
  "GeoLite2-City-CSV_20260101/COPYRIGHT.txt": strToU8("(c) MaxMind"),
  "GeoLite2-City-CSV_20260101/LICENSE.txt": strToU8("CC BY-SA 4.0"),
}));

console.log("\n── a GeoLite2-shaped archive ──");
{
  const files = readWantedCsvEntries(archive);
  const names = Object.keys(files).sort();

  ok(names.length === 4, `exactly the four CSVs are decompressed — got ${names.length}: ${names.map((n) => n.split("/").pop()).join(", ")}`);
  ok(names.every((n) => /\.csv$/.test(n)),
    "…and nothing else: COPYRIGHT.txt and LICENSE.txt are never decompressed (a filtered entry costs nothing on a ~60 MB archive)");

  const loc = names.find((n) => /Locations-en\.csv$/.test(n))!;
  ok(Buffer.from(files[loc]).toString("utf8") === LOCATIONS,
    "the Locations CSV round-trips byte-exact");
  const v4 = names.find((n) => /Blocks-IPv4\.csv$/.test(n))!;
  const v6 = names.find((n) => /Blocks-IPv6\.csv$/.test(n))!;
  ok(Buffer.from(files[v4]).toString("utf8") === BLOCKS_V4 && Buffer.from(files[v6]).toString("utf8") === BLOCKS_V6,
    "both Blocks CSVs round-trip byte-exact (v4 and v6 are loaded in one pass)");

  // The loader prefers the English locale and falls back to any other. Both
  // must therefore be present for that choice to be possible.
  ok(names.some((n) => /Locations-de\.csv$/.test(n)),
    "a non-English Locations file is kept too — the loader falls back to it when Locations-en is absent");
}

console.log("\n── the per-entry cap ──");
{
  let threw: unknown = null;
  try { readWantedCsvEntries(archive, 10); } catch (e) { threw = e; }
  ok(threw instanceof Error, "an entry larger than the cap is refused");
  const msg = threw instanceof Error ? threw.message : "";
  ok(/possible zip bomb/.test(msg) && /Locations|Blocks/.test(msg),
    `…and the refusal names the offending entry — got: ${msg}`);

  // Under the cap, the same archive reads fine: the refusal is the size, not
  // the archive.
  ok(Object.keys(readWantedCsvEntries(archive, LOCATIONS.length + 1)).length === 4,
    "a cap above every entry admits all four again");
}

console.log("\n── a non-CSV entry cannot smuggle itself past the cap ──");
{
  // The filter checks the NAME first, so a huge non-matching entry is never
  // decompressed and never trips the cap either — it is simply not read.
  const withBigJunk = Buffer.from(zipSync({
    "GeoLite2-City-CSV_20260101/GeoLite2-City-Locations-en.csv": strToU8(LOCATIONS),
    "GeoLite2-City-CSV_20260101/GeoLite2-City-Blocks-IPv4.csv": strToU8(BLOCKS_V4),
    // 4 MB of zeros: compresses to almost nothing, would be 4 MB in memory.
    "GeoLite2-City-CSV_20260101/GeoLite2-City.mmdb": new Uint8Array(4 * 1024 * 1024),
  }));
  const files = readWantedCsvEntries(withBigJunk, 1024 * 1024);
  ok(Object.keys(files).length === 2 && !Object.keys(files).some((n) => /\.mmdb$/.test(n)),
    "a 4 MB .mmdb beside the CSVs is neither decompressed nor counted against the cap — the name filter runs first");
}

console.log(`\n  GeoIP archive: ${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("✅ The GeoIP loader reads exactly the CSVs it needs and refuses an oversized entry before decompressing it.");
