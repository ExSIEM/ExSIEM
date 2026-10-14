/** ExSIEM — release regression test. */
/**
 * The whole ECS `cloud.*` section was empty, and the account id was a hostname.
 *
 * Measured over the 3,255-line corpus before this change:
 *
 *     cloud.provider  0      cloud.region  0      cloud.instance.id  0
 *     cloud.account.id  9     cloud.service.name  2
 *
 * It is not that nobody states them. 36 records name an account id, 32 a
 * region, 23 a service and 4 an instance, across some twenty parsers covering
 * AWS, Azure, GCP, Alibaba, Tencent, Dropbox, Zoom, OneLogin and Jira — and
 * the ExNorm ingest lists for those five fields already name the exact keys
 * those records use. The values were a single key-name away from columns that
 * work: the normalizer builds its alias record from the parser's flat columns
 * and `fields` map, and no parser handed these over. Same shape as the source
 * port one release ago, same one-place fix.
 *
 * `cloud.account.id` is the TENANCY dimension of a cloud log — which AWS
 * account, which Azure subscription, which GCP project this happened in. The
 * field catalogue advertises it to every rule author and dashboard, and it
 * resolved to "" on 3,246 of 3,255 records.
 *
 * AND THE ACCOUNT ID WAS A HOSTNAME. The CloudTrail parser promoted
 * `recipientAccountId` to `hostname` "so cross-account abuse is visible in the
 * standard field" — written when no column meant an account. The cost was
 * eleven records whose `host.hostname` and `host.name` were an AWS account
 * number, so every asset view, every "which machine" query and every host-keyed
 * correlation carried an account id as a machine. A CloudTrail API call has no
 * host, which an empty host column states honestly.
 *
 * Intune had the same shape with a different id: `device_id` fell back into
 * `hostname`, putting `9001` in the asset column of a record whose real
 * emitting host its own syslog header names.
 *
 * Two values were in the wrong column rather than missing:
 *
 *   • `ServiceName: "PSEXESVC"` on a Windows 7045 service-installation event
 *     was stored as the CLOUD service, because `serviceName` is in that
 *     column's ingest list. That record is the PsExec lateral-movement signal,
 *     and it sat in a cloud facet.
 *   • `event.severity` is the source's own NUMBER (ECS is explicit that it is
 *     not normalised across vendors). The normalizer already wrote it; no
 *     parser ever handed it one, so it was empty on every record while 38 name
 *     a numeric severity. Words stay out: 1,627 records name a severity WORD
 *     and 1,492 of those are one fixture's boilerplate, and putting a word in
 *     an integer column would mean inventing a scale that Suricata (1-3),
 *     GuardDuty (1-8.9), CEF (0-10) and Nessus (0-4) do not share.
 *
 * Usage: npx tsx tests/a-cloud-record-names-its-tenant.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine } = await import("../server/logNormalizer");
const { _rawCloudFields: _rawCloudFieldsLive } = await import("../server/parsers/common");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\na cloud record names its tenant\n");

// The corpus, read once. `line` is the FULL fixture line — not the parser's
// `rawLine`, which several parsers truncate at 500 characters, so a check that
// compares a stored value against `rawLine` can report a real value as
// untraceable purely because the copy it read was cut short.
type Rec = { file: string; line: string; p: any; np: any };
const records: Rec[] = [];
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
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
      let np: any;
      try { np = normalizeParsedLine(p, undefined, line); } catch { np = undefined; }
      records.push({ file: f, line, p, np });
    }
  }
}
ok(records.length > 3000, `0: the corpus parsed (${records.length} records)`);

const read = (line: string) => {
  const p = parseLogLine(line);
  return { p, np: normalizeParsedLine(p!, undefined, line) as any };
};

// ── 1. The cloud columns are populated ─────────────────────────────────────
//
// Floors, not pins: a new cloud parser or fixture should push these UP. They
// may only be raised, for the reason the parser-universe ratchets exist.
{
  const n = (path: string) => records.filter((r) => {
    let cur: any = r.np;
    for (const seg of path.split(".")) cur = cur?.[seg];
    return cur !== undefined && cur !== "";
  }).length;
  ok(n("cloud.provider") >= 22, `1: cloud.provider on ${n("cloud.provider")} records (floor 22, was 0)`);
  ok(n("cloud.account.id") >= 45, `1: cloud.account.id on ${n("cloud.account.id")} records (floor 45, was 9)`);
  ok(n("cloud.region") >= 31, `1: cloud.region on ${n("cloud.region")} records (floor 31, was 0)`);
  ok(n("cloud.service.name") >= 20, `1: cloud.service.name on ${n("cloud.service.name")} records (floor 20, was 2)`);
  ok(n("cloud.instance.id") >= 4, `1: cloud.instance.id on ${n("cloud.instance.id")} records (floor 4, was 0)`);
}

// ── 2. Every stored value is one the record itself states ──────────────────
//
// The probe keys are read off the ExNorm ingest lists, independently of the
// harvest regexes, so this checks the data and not the regex against itself.
{
  const KEYS: Record<string, RegExp> = {
    "cloud.account.id": /(?:recipientAccountId|accountId|account_id|aws_account_id|subscriptionId|subscription_id|project_?[iI]d)/,
    "cloud.region": /(?:awsRegion|aws_region|cloud_region|region)/,
    "cloud.service.name": /(?:eventSource|serviceName|cloud_service)/,
    "cloud.instance.id": /(?:instanceId|instance_id|InstanceId|vm_id)/,
  };
  let checked = 0, untraceable = 0;
  const ex: string[] = [];
  for (const r of records) {
    for (const [field, keyRe] of Object.entries(KEYS)) {
      let v: any = r.np;
      for (const seg of field.split(".")) v = v?.[seg];
      if (v === undefined || v === "") continue;
      checked++;
      const lit = String(v).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      // Key-adjacency is the strong form and is what the harvest produces. One
      // value in the corpus is lifted from a RESOURCE PATH instead — gcp-scc
      // reads the project out of
      // `//compute.googleapis.com/projects/acme-prod/zones/…` — which is still
      // the record stating it, so plain containment in the record's own line is
      // accepted as the weaker form. Either way a value the record does not
      // contain at all is a fabrication, which is what this catches.
      if (!new RegExp(`${keyRe.source}"?\\s*[=:]\\s*"?${lit}`).test(r.line)
          && !r.line.includes(String(v))) {
        untraceable++;
        if (ex.length < 5) ex.push(`${r.p.parserUsed} (${r.file}): ${field}=${JSON.stringify(v)}`);
      }
    }
  }
  ok(checked >= 95, `2: ${checked} stored cloud values to trace`);
  ok(untraceable === 0, `2: every one is stated by its own record (${untraceable} not)\n      ${ex.join("\n      ")}`);
}

// ── 3. Each key is reused for something that is not the thing ─────────────
//
// Every refusal below is a value the corpus actually carries under that key.
{
  const regionLine = (v: string) => `2026-07-02T14:23:11Z gw-01 vendorapp: user=jdoe region=${v} action=allow`;
  for (const bad of ["Colorado", "''EU''"]) {
    const r = read(regionLine(bad));
    ok(r.np?.cloud?.region === undefined, `3: region=${bad} is not a cloud region (got ${JSON.stringify(r.np?.cloud?.region)})`);
  }
  // …and the four real forms the corpus carries all resolve: AWS, Azure's
  // compact name, Alibaba/Tencent and GCP.
  for (const good of ["us-east-1", "eastus", "cn-hangzhou", "us-central1"]) {
    const r = read(regionLine(good));
    ok(r.np?.cloud?.region === good, `3: region=${good} is one (got ${JSON.stringify(r.np?.cloud?.region)})`);
  }
  // A WINDOWS LOG NAME arriving under `eventSource` on an RFC5424 line, and a
  // bare word under `serviceName`. A cloud service is a dotted API identifier.
  for (const bad of ["Application", "guardduty", "clusters"]) {
    const r = read(`2026-07-02T14:23:11Z gw-01 vendorapp: serviceName=${bad} user=jdoe`);
    ok(r.np?.cloud?.service?.name === undefined,
      `3: serviceName=${bad} is not a cloud service (got ${JSON.stringify(r.np?.cloud?.service?.name)})`);
  }
  const svc = read("2026-07-02T14:23:11Z gw-01 vendorapp: serviceName=compute.googleapis.com user=jdoe");
  ok(svc.np?.cloud?.service?.name === "compute.googleapis.com",
    `3: a dotted API identifier is (got ${JSON.stringify(svc.np?.cloud?.service?.name)})`);
  // Pinned at BOTH layers, because each does something the other does not and
  // an assertion that only one of them satisfies cannot fail for the other.
  // The harvest refusal keeps the bare word out of `fields` — and therefore out
  // of the residual label bag — and withholds the provider derivation; the
  // normalizer's refusal (section 8) also covers a value a PARSER put there.
  ok(_rawCloudFieldsLive("x serviceName=Application y") === undefined,
    `3: the harvest itself refuses a bare word as a service (got ${JSON.stringify(_rawCloudFieldsLive("x serviceName=Application y"))})`);
  ok(_rawCloudFieldsLive("x region=Colorado y") === undefined,
    `3: …and a place as a region (got ${JSON.stringify(_rawCloudFieldsLive("x region=Colorado y"))})`);
  ok(_rawCloudFieldsLive("x serviceName=compute.googleapis.com y")?.cloud_service === "compute.googleapis.com",
    `3: …while the real forms pass it (got ${JSON.stringify(_rawCloudFieldsLive("x serviceName=compute.googleapis.com y"))})`);
  // The synthetic placeholder the fixtures use for an unknown value.
  const ph = read("2026-07-02T14:23:11Z gw-01 vendorapp: accountId=v1 user=jdoe");
  ok(ph.np?.cloud?.account?.id === undefined, `3: accountId=v1 is not an account (got ${JSON.stringify(ph.np?.cloud?.account?.id)})`);
  // Vendor account ids that are NOT numeric are kept as they are stated.
  for (const good of ["dbid:AABBCCDDEEFF", "712020:9f3c1a44-8e0d-4b21-9c77-2a5e1f0b3d64", "aBcD1234EfGh"]) {
    const r = read(`2026-07-02T14:23:11Z gw-01 vendorapp: account_id=${good} user=jdoe`);
    ok(r.np?.cloud?.account?.id === good, `3: ${good} is an account id (got ${JSON.stringify(r.np?.cloud?.account?.id)})`);
  }
}

// ── 4. The provider is read off the KEY, never off the value ──────────────
//
// `awsRegion` once set `cloud.provider = "us-east-1"`. The key names the
// provider; the value is the region.
{
  const aws = read('{"eventSource":"s3.amazonaws.com","awsRegion":"us-east-1","recipientAccountId":"123456789012","eventName":"GetObject","eventTime":"2026-07-02T14:23:11Z","userIdentity":{"userName":"alice","type":"IAMUser"},"eventVersion":"1.08"}');
  ok(aws.np?.cloud?.provider === "aws", `4: AWS's own keys name AWS (got ${JSON.stringify(aws.np?.cloud?.provider)})`);
  ok(aws.np?.cloud?.region === "us-east-1", `4: …and the region is the region (got ${JSON.stringify(aws.np?.cloud?.region)})`);
  const az = read("2026-07-02T14:23:11Z gw-01 vendorapp: subscriptionId=9f3c1b2d-8e7a-4b21-9c77-2a5e1f0b3d64 user=jdoe");
  ok(az.np?.cloud?.provider === "azure", `4: subscriptionId names Azure (got ${JSON.stringify(az.np?.cloud?.provider)})`);
  const gcp = read("2026-07-02T14:23:11Z gw-01 vendorapp: serviceName=compute.googleapis.com user=jdoe");
  ok(gcp.np?.cloud?.provider === "gcp", `4: a googleapis service names GCP (got ${JSON.stringify(gcp.np?.cloud?.provider)})`);
  // A record whose keys name no provider gets an EMPTY provider, not a guess.
  const none = read("2026-07-02T14:23:11Z gw-01 vendorapp: account_id=BDR-9981 region=us-east-1 user=jdoe");
  ok(none.np?.cloud?.provider === undefined,
    `4: a record naming no provider gets none (got ${JSON.stringify(none.np?.cloud?.provider)})`);
  ok(none.np?.cloud?.account?.id === "BDR-9981", `4: …while its account id still lands (got ${JSON.stringify(none.np?.cloud?.account?.id)})`);
}

// ── 5. An account id is not a hostname ─────────────────────────────────────
{
  const ct = '{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","principalId":"AIDAJ45Q7YFFAREXAMPLE",'
    + '"arn":"arn:aws:iam::123456789012:user/alice","accountId":"123456789012","userName":"alice"},'
    + '"eventTime":"2026-06-30T14:22:11Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin",'
    + '"awsRegion":"us-east-1","sourceIPAddress":"203.0.113.45","userAgent":"Mozilla/5.0",'
    + '"eventID":"9f4b2c1a-3d5e-4f6a-8b7c-1d2e3f4a5b6c","eventType":"AwsConsoleSignIn","recipientAccountId":"123456789012"}';
  const r = read(ct);
  ok(String(r.p?.parserUsed) === "cloudtrail", `5: the probe reaches the CloudTrail parser (${r.p?.parserUsed})`);
  ok(r.np?.cloud?.account?.id === "123456789012",
    `5: the account id is the cloud account (got ${JSON.stringify(r.np?.cloud?.account?.id)})`);
  ok(r.np?.host?.hostname === undefined && r.np?.host?.name === undefined,
    `5: …and not the host (got ${JSON.stringify(r.np?.host)})`);
  ok(r.np?.user?.name === "alice" && r.np?.source?.ip === "203.0.113.45",
    `5: …and the actor and address are unchanged (${r.np?.user?.name} / ${r.np?.source?.ip})`);
  // Swept over the corpus: no record's host may be an AWS account number.
  const hosts = records
    .map((x) => ({ p: x.p.parserUsed, h: x.np?.host?.hostname }))
    .filter((x) => typeof x.h === "string" && /^\d{10,14}$/.test(x.h));
  ok(hosts.length === 0,
    `5: no record stores an account number as its host (${hosts.length}: ${hosts.slice(0, 4).map((x) => `${x.p}=${x.h}`).join(", ")})`);
  ok(records.filter((x) => x.np?.host?.hostname).length > 1200,
    `5: …and the records that DO name a host still have one (${records.filter((x) => x.np?.host?.hostname).length})`);
}

// ── 6. A device id is not a hostname either ────────────────────────────────
{
  const line = "2026-08-01T10:00:00 mdm-relay-02 intune: device_id=9001 user=jdoe compliance=NonCompliant policy=\"Require encryption\" action=blocked";
  const r = read(line);
  ok(String(r.p?.parserUsed) === "parseMSIntuneSyslog", `6: the probe reaches the Intune parser (${r.p?.parserUsed})`);
  ok(r.p?.hostname !== "9001", `6: a numeric device id is not the hostname (got ${JSON.stringify(r.p?.hostname)})`);
  ok(r.np?.host?.hostname === "mdm-relay-02",
    `6: …the emitting host its own header names is (got ${JSON.stringify(r.np?.host?.hostname)})`);
  ok(r.np?.host?.id === "9001", `6: …and the device id is the host id (got ${JSON.stringify(r.np?.host?.id)})`);
  // A device_id that IS a hostname still fills the hostname column, which is
  // what the fallback was for.
  const named = read("2026-08-01T10:00:00 mdm-relay-02 intune: device_id=LAPTOP-RL01 user=jdoe compliance=Compliant policy=\"Baseline\"");
  ok(named.p?.hostname === "LAPTOP-RL01", `6: a hostname-shaped device id still is one (got ${JSON.stringify(named.p?.hostname)})`);
}

// ── 7. The severity column holds the source's own number ──────────────────
{
  const sev = (v: string) => read(`2026-07-02T14:23:11Z ids-01 suricata: {"event_type":"alert","src_ip":"10.0.0.5","dest_ip":"8.8.8.8","alert":{"severity":${v},"signature":"ET TROJAN"}}`);
  ok(sev("2").np?.event?.severity === 2, `7: a numeric severity is stored as the number (got ${JSON.stringify(sev("2").np?.event?.severity)})`);
  // A WORD is not a number and must not be coerced onto an invented scale.
  const word = read('2026-07-02T14:23:11Z gw-01 vendorapp: user=jdoe severity=high action=blocked');
  ok(word.np?.event?.severity === undefined,
    `7: a severity word does not reach the integer column (got ${JSON.stringify(word.np?.event?.severity)})`);
  // A three-digit value under a severity key is a status code or an id.
  const big = read('2026-07-02T14:23:11Z gw-01 vendorapp: user=jdoe severity=404 action=blocked');
  ok(big.np?.event?.severity === undefined, `7: 404 is not a severity (got ${JSON.stringify(big.np?.event?.severity)})`);
  // Over the corpus: populated, and every value is one its record states.
  const got = records.filter((r) => typeof r.np?.event?.severity === "number");
  ok(got.length >= 40, `7: event.severity on ${got.length} records (floor 40, was 0)`);
  // `sev` is included because that is LEEF's own attribute name:
  // `cat=Malware\tsev=8\tdevTime=…` on the Cortex XDR records.
  const wrong = got.filter((r) => !new RegExp(`(?:[Ss]ever[a-z_]*|\\bsev)"?\\s*[=:]\\s*"?${r.np.event.severity}(?:\\.0)?(?![0-9.])`).test(r.line));
  ok(wrong.length === 0,
    `7: every stored severity is the number its record states (${wrong.length}: ${wrong.slice(0, 3).map((r) => `${r.p.parserUsed}=${r.np.event.severity}`).join(", ")})`);
}

// ── 8. A Windows service name is not a cloud service ──────────────────────
{
  const win = '{"EventTime":"2026-08-09 14:22:31","Hostname":"FIN-DC-01","Channel":"System","EventID":7045,'
    + '"ServiceName":"PSEXESVC","ImagePath":"C:\\\\Windows\\\\PSEXESVC.exe","ServiceType":"user mode service",'
    + '"StartType":"demand start","AccountName":"LocalSystem"}';
  const r = read(win);
  ok(r.np?.cloud?.service?.name === undefined,
    `8: a Windows service is not a cloud service (got ${JSON.stringify(r.np?.cloud?.service?.name)})`);
  // …and the record keeps everything that makes it the PsExec signal.
  // Lower-case because DNS is case-insensitive and the ECS column is
  // canonical; the parser's own flat `hostname` still carries what the vendor
  // wrote. See tests/one-entity-one-spelling-where-the-spec-says-so.test.ts.
  ok(r.np?.host?.hostname === "fin-dc-01", `8: the domain controller is still the host (${JSON.stringify(r.np?.host?.hostname)})`);
  ok(Number(r.np?.winlog?.event_id) === 7045, `8: …and it is still event 7045 (${JSON.stringify(r.np?.winlog?.event_id)})`);
  // Over the corpus: every cloud service name is a dotted API identifier.
  const svcs = records
    .map((x) => x.np?.cloud?.service?.name)
    .filter((v): v is string => typeof v === "string" && v !== "");
  const bare = svcs.filter((v) => !v.includes("."));
  ok(bare.length === 0, `8: no cloud service name is a bare word (${bare.join(", ")})`);
  // ONE SPELLING. The GCP audit parser wrote `fields.cloudService`, which is in
  // this field's ALIASES — resolved on the query side, not by the ingest pick —
  // so seven records' service reached `labels.cloudService` and never the
  // column. Once the backfill started writing `cloud_service`, one concept had
  // two `fields.*` spellings, which parser-universe's invariant 3el forbids.
  const gcpAudit = read('{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"compute.googleapis.com","methodName":"v1.compute.instances.delete","resourceName":"projects/acme-prod/zones/us-central1-a/instances/bastion","authenticationInfo":{"principalEmail":"ops@acme.example"},"authorizationInfo":[{"granted":true}]},"resource":{"labels":{"project_id":"acme-prod"}},"logName":"projects/acme-prod/logs/cloudaudit.googleapis.com%2Factivity","timestamp":"2026-08-24T09:25:00Z"}');
  ok(gcpAudit.np?.cloud?.service?.name === "compute.googleapis.com",
    `8: the GCP audit service reaches the column (got ${JSON.stringify(gcpAudit.np?.cloud?.service?.name)})`);
  ok(gcpAudit.np?.labels?.cloudService === undefined,
    `8: …and not a dead label spelling (got ${JSON.stringify(gcpAudit.np?.labels?.cloudService)})`);
  const stale = records.filter((r) => r.np?.labels?.cloudService !== undefined);
  ok(stale.length === 0, `8: no record still writes the alias spelling (${stale.length})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a cloud record names its tenant");
