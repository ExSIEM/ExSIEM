/** ExSIEM — release regression test. */
/**
 * The two post-parse sweeps disagreed about what they read, and a CVE fell in
 * the gap.
 *
 * `_extractDetectionFields` is handed `line || result.rawLine` and reads the
 * RAW record first. `_extractIOCsFromMessage` is handed `result.message` and
 * sees only the sentence the parser composed. So an indicator the parser did
 * not repeat in its message was invisible to `iocs` — the column threat-intel
 * enrichment and IOC-blocklist matching run on, and whose own comment says it
 * exists "so detection rules and threat-intel enrichment can pivot on them
 * without a LIKE scan of message".
 *
 * Measured: 24 corpus records name a CVE in their raw line and TEN did not
 * carry it in `iocs` — a PAN-OS CEF threat record, Nuclei twice, a Jira issue,
 * Trivy, Grype, Anchore, Snyk twice and Tenable, CVE-2021-44228 among them. On
 * a vulnerability finding the CVE *is* the indicator, and a finding whose CVE
 * is not in that column cannot be joined to a CVE watchlist.
 *
 * WHY CVE-ONLY, which is the half of this change that needs defending. The raw
 * line is full of things shaped like indicators that are not, and the composed
 * message is what filters them out today. Over the same corpus, 73 URL-shaped
 * and 29 hash-shaped strings sit in raw lines and are correctly absent from
 * `iocs`: XML namespace URIs (`http://schemas.microsoft.com/…`,
 * `http://schemas.xmlsoap.org/…`, `http://schemas.dmtf.org/…`), a tenant's own
 * SharePoint and Key Vault URLs, S3 bucket-owner canonical ids, a GuardDuty
 * detector id, Docker image digests — 32 and 64 hex characters wide, none of
 * them a file hash — and Suricata's JA3 fingerprint, which the sweep already
 * excludes by name. Filling the column with those would be worse than leaving
 * it short: an IOC column full of strings that can never match makes every real
 * hit harder to see and every blocklist join slower.
 *
 * A CVE id has no such twin. `CVE-\d{4}-\d{4,7}` is not a container digest, a
 * namespace, a bucket owner or a hostname. That is the entire reason this is
 * CVE-only, and section 2 is what keeps it that way.
 *
 * Usage: npx tsx tests/an-indicator-the-record-names-reaches-the-ioc-column.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { _mergeRawCveIocs, _IOC_MAX } = await import("../server/parsers/common");
const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const iocsOf = (r: any): string[] => (Array.isArray(r?.iocs) ? r.iocs.map(String) : []);
const hasCve = (r: any, cve: string): boolean => iocsOf(r).some((x) => x.toUpperCase() === `CVE:${cve.toUpperCase()}`);

console.log("\nan indicator the record names reaches the ioc column\n");

// ── 1. A CVE the record names reaches the column, message or no message ────
{
  const CASES: Array<[string, string, string]> = [
    ["a Trivy container finding",
     '{"SchemaVersion":2,"ArtifactName":"registry.example.com/platform/checkout-api:1.9.3","Results":[{"Target":"alpine","Vulnerabilities":[{"VulnerabilityID":"CVE-2023-45853","PkgName":"zlib","InstalledVersion":"1.2.12","Severity":"CRITICAL","Title":"zlib integer overflow"}]}]}',
     "CVE-2023-45853"],
    ["a Nuclei template result",
     '{"template-id":"CVE-2021-44228","info":{"name":"Log4j RCE","severity":"critical"},"host":"https://app.example.com","matched-at":"https://app.example.com/api"}',
     "CVE-2021-44228"],
    ["a PAN-OS CEF threat record",
     'CEF:0|Palo Alto Networks|PAN-OS|11.1.2|THREAT|vulnerability|8|rt=1786198951000 src=203.0.113.9 dst=10.0.0.8 dpt=443 act=reset-both cs1Label=cve cs1=CVE-2021-44228 msg=Apache Log4j Remote Code Execution Vulnerability',
     "CVE-2021-44228"],
    ["a Snyk open-source finding",
     '{"vulnerabilities":[{"id":"SNYK-JS-LODASH-567746","title":"Prototype Pollution","severity":"high","packageName":"lodash","identifiers":{"CVE":["CVE-2020-8203"]}}],"projectName":"web"}',
     "CVE-2020-8203"],
  ];
  for (const [name, line, cve] of CASES) {
    const r: any = parseLogLine(line);
    ok(hasCve(r, cve), `1: ${name} — ${cve} reaches iocs (parser=${r?.parserUsed}, iocs=${JSON.stringify(iocsOf(r)).slice(0, 110)})`);
  }
}

// ── 2. What must NOT become an indicator ───────────────────────────────────
// Each of these sits in the raw line of a real corpus record and is correctly
// absent today. This section is the brake on section 1: if someone widens the
// raw-line sweep beyond CVE ids, these go red.
{
  const CASES: Array<[string, string, string]> = [
    ["an XML namespace URI (ADFS/Azure claims)",
     '{"EventID":1200,"Computer":"adfs-01","Message":"Issued token for http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn to jsmith","AuthenticationProtocol":"WSFed"}',
     "schemas.xmlsoap.org"],
    ["a tenant's own Key Vault URL",
     '{"resourceId":"/SUBSCRIPTIONS/X/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/PROD-KV","operationName":"SecretGet","resultType":"Success","callerIpAddress":"10.1.2.3","requestUri":"https://prod-kv.vault.azure.net/secrets/db-password/abc"}',
     "prod-kv.vault.azure.net"],
    ["a Docker image digest, 64 hex wide and not a file hash",
     '{"status":"pull","id":"9f2e4b7c1a3d5e6f7a8b9c0d1e2f30415263748596a7b8c9d0e1f2a3b4c5d6e7f","from":"registry.example.com/app:2.1","Type":"image","Action":"pull","Actor":{"ID":"9f2e4b7c1a3d5e6f7a8b9c0d1e2f30415263748596a7b8c9d0e1f2a3b4c5d6e7f"}}',
     "9f2e4b7c1a3d5e6f7a8b9c0d1e2f30415263748596a7b8c9d0e1f2a3b4c5d6e7f"],
    ["Suricata's JA3 fingerprint, which the sweep excludes by name",
     '{"timestamp":"2026-07-02T14:23:15.000000-0700","flow_id":555666777,"event_type":"tls","src_ip":"10.1.1.5","dest_ip":"93.184.216.34","tls":{"sni":"www.example.com","version":"TLS 1.3","ja3":{"hash":"a0e9f5d64349fb13191bc781f81f42e1"}}}',
     "a0e9f5d64349fb13191bc781f81f42e1"],
  ];
  for (const [name, line, needle] of CASES) {
    const r: any = parseLogLine(line);
    ok(line.includes(needle), `2: ${name} — the probe line really contains it`);
    const leaked = iocsOf(r).some((x) => x.toLowerCase().includes(needle.toLowerCase()));
    ok(!leaked, `2: ${name} — does not become an indicator (iocs=${JSON.stringify(iocsOf(r)).slice(0, 110)})`);
  }
}

// ── 3. The merge itself ────────────────────────────────────────────────────
{
  ok(_mergeRawCveIocs(undefined, "no indicators here at all") === undefined,
    "3: a raw line naming no CVE changes nothing");
  ok(_mergeRawCveIocs(["cve:CVE-2021-44228"], "…CVE-2021-44228…") === undefined,
    "3: a CVE already present is not added twice");
  const once = _mergeRawCveIocs([], "CVE-2021-44228 and again CVE-2021-44228 and cve-2021-44228");
  ok(once?.length === 1 && once[0] === "cve:CVE-2021-44228",
    `3: the same CVE named three ways yields one entry, upper-cased (${JSON.stringify(once)})`);
  const kept = _mergeRawCveIocs(["sha256:" + "a".repeat(64)], "…CVE-2023-45853…");
  ok(kept?.length === 2 && kept[0].startsWith("sha256:"),
    `3: what the parser already published comes first and is kept (${JSON.stringify(kept)?.slice(0, 90)})`);
  // The cap is the existing one, and it is not exceeded.
  const full = Array.from({ length: _IOC_MAX }, (_, i) => `cve:CVE-2000-${1000 + i}`);
  ok(_mergeRawCveIocs(full, "CVE-2021-44228") === undefined,
    "3: a full column is left alone rather than grown past its cap");
  const nearly = Array.from({ length: _IOC_MAX - 1 }, (_, i) => `cve:CVE-2000-${1000 + i}`);
  const capped = _mergeRawCveIocs(nearly, "CVE-2021-44228 CVE-2021-44229 CVE-2021-44230");
  ok(capped !== undefined && capped.length === _IOC_MAX,
    `3: …and a nearly-full one is filled to exactly the cap (${capped?.length})`);
  // Type safety: `iocs` is whatever ~900 parsers put there.
  for (const v of [undefined, null, "cve:CVE-2021-44228", 42, {}]) {
    let threw = "";
    try { _mergeRawCveIocs(v, "…CVE-2021-44228…"); } catch (e: any) { threw = String(e?.message).slice(0, 60); }
    ok(threw === "", `3: a non-array iocs (${JSON.stringify(v)}) does not throw (${threw})`);
  }
}

// ── 4. Trellix ATD reports three digests, and all three are indicators ─────
// The parser read md5 and sha256 and never sha1, and because the post-parse
// sweep reads this parser's MESSAGE, the sample's sha1 never reached `iocs`
// either — so a blocklist distributed by sha1 could not match a sample this
// product had already fully identified.
{
  const line = JSON.stringify({
    Summary: {
      JobId: 88213, Subject: {
        Name: "invoice_08082026.exe", Type: "PE32 executable, for MS Windows",
        md5: "9c1b0ff6f0a97e5a4c2b3d4e5f60718a",
        sha1: "4d1e2f3a4b5c6d7e8f90a1b2c3d4e5f60718293a",
        sha256: "3b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4",
      },
      Verdict: { Severity: 5, Description: "Malicious" },
      MalwareName: "GenericRXAA-AA!9C1B0FF6F0A9",
    },
  });
  const r: any = parseLogLine(line);
  ok(r?.parserUsed === "parseTrellixATDJson", `4: the record reaches the ATD parser (${r?.parserUsed})`);
  for (const [kind, h] of [["md5", "9c1b0ff6f0a97e5a4c2b3d4e5f60718a"],
                           ["sha1", "4d1e2f3a4b5c6d7e8f90a1b2c3d4e5f60718293a"],
                           ["sha256", "3b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4"]] as const) {
    ok(iocsOf(r).includes(`${kind}:${h}`),
      `4: the sample's ${kind} is an indicator (iocs=${JSON.stringify(iocsOf(r)).slice(0, 120)})`);
  }
}

// ── 5. Measured over the corpus, both directions ───────────────────────────
// Ground truth read off the raw lines the rest of the suite runs on: every CVE
// named must be in the column (ceiling 0), and the indicator-shaped strings
// that are NOT indicators must stay out (floor, so a widening shows up).
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  const CVE = /\bCVE-\d{4}-\d{4,7}\b/gi;
  const URLISH = /\bhttps?:\/\/[^\s"'<>\\|)\]}]{4,}/gi;
  const HEXISH = /\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{64}\b/g;
  let named = 0; const lostCves: string[] = [];
  let urlish = 0, urlishAbsent = 0, hexish = 0, hexishAbsent = 0;
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let p: any;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      const got = new Set(iocsOf(p).map((x) => x.toLowerCase()));
      const bare = new Set(iocsOf(p).map((x) => x.replace(/^[a-z0-9]+:/i, "").toLowerCase()));
      CVE.lastIndex = 0;
      for (let m = CVE.exec(line); m; m = CVE.exec(line)) {
        named++;
        if (!got.has(`cve:${m[0].toLowerCase()}`)) lostCves.push(`${p.parserUsed}:${m[0]}`);
      }
      URLISH.lastIndex = 0;
      for (let m = URLISH.exec(line); m; m = URLISH.exec(line)) {
        urlish++;
        if (![...bare].some((x) => x.includes(m![0].toLowerCase()) || m![0].toLowerCase().includes(x))) urlishAbsent++;
      }
      HEXISH.lastIndex = 0;
      for (let m = HEXISH.exec(line); m; m = HEXISH.exec(line)) {
        hexish++;
        if (!bare.has(m[0].toLowerCase())) hexishAbsent++;
      }
    }
  }
  ok(named >= 20, `5: the corpus names ${named} CVEs across its raw lines`);
  ok(lostCves.length === 0,
    `5: every CVE a record names is in its iocs (${lostCves.length} missing: ${lostCves.slice(0, 3).join(", ")})`);
  // The brake, as numbers. These were 73 and 29 when this was written; they are
  // asserted as floors, so widening the raw sweep to URLs or bare hex drops
  // them and this says so.
  ok(urlish >= 70 && urlishAbsent >= 60,
    `5: URL-shaped strings in raw lines stay out of the column (${urlishAbsent} of ${urlish} absent)`);
  ok(hexish >= 25 && hexishAbsent >= 20,
    `5: …and so do bare 32/64-hex strings that are not file hashes (${hexishAbsent} of ${hexish} absent)`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ an indicator the record names reaches the IOC column, and a lookalike does not");
