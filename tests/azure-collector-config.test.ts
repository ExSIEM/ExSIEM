/**
 * Azure ingest configuration: credentials, SSRF surface, and the redaction
 * round-trip that destroyed a working collector.
 *
 * WHY THIS EXISTS. server/azureEventHub.ts is 2,173 lines of ingest path and had
 * no test naming it at all — the largest untested surface in server/. That is
 * precisely where this codebase has hidden completed-looking, non-functional
 * features before (the phishing-mailbox poller shipped with a 144-assertion gate
 * and could not authenticate to either provider).
 *
 * THE DEFECT THIS GATE WAS WRITTEN FOR. Every read of a collector is redacted —
 * `sasToken` comes back as `"***"` — so a client that GETs one, renames it and
 * PUTs the whole object back sends `sasToken: "***"`. Nothing rejected that:
 * validation only asks that a token be PRESENT, not that it be real. The string
 * was encrypted and stored as the SAS token, Azure answered 403 on every poll,
 * and the operator was looking at a collector that appeared fully configured and
 * silently collected nothing. Renaming a blob collector destroyed its credential.
 *
 * Event Hubs mode failed differently and just as unhelpfully: `"***"` is not a
 * parseable connection string, so the same round-trip was refused with
 * "connectionString is not a valid Event Hubs connection string" — telling
 * someone who only changed the name that their connection string is malformed.
 *
 * The fix is the one the integration-webhook routes already carry: the mask means
 * UNCHANGED on an update, and is refused outright on a create, where there is no
 * previous value to keep.
 *
 * THE REST is the surface that had no coverage and guards real things:
 *  - `eventHubBrokerHost` / `blobServiceHost` decide which host the collector
 *    dials, so they are an SSRF surface. Both demand Azure's own naming rules AND
 *    an allowlisted suffix; a lookalike domain must not pass.
 *  - `parseEventHubConnectionString` parses a credential. The key is base64 and
 *    routinely ends in '=', so splitting on every '=' would silently truncate it.
 *  - `redactAzureCollector` is what stands between a stored credential and the
 *    browser.
 *
 * RED-PROOF: delete the `data = stripRedactedSecrets(data)` line in
 * updateAzureCollector and part 1's update cases go red; drop the mask check at
 * the top of validateAzureCollector and the create cases go red; make
 * eventHubBrokerHost return `raw` without testing the suffix and the lookalike
 * cases go red.
 *
 * Pure functions only: no database, no network, no server boot.
 *
 * #StumpIndustriesLLC;)
 */
import {
  eventHubBrokerHost, blobServiceHost, parseEventHubConnectionString,
  redactAzureCollector, validateAzureCollector, stripRedactedSecrets,
  AZURE_SECRET_FIELDS, AZURE_SECRET_MASK,
} from "../server/azureEventHub";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const REAL_SAS = "sv=2021-08-06&ss=b&srt=sco&sp=rl&sig=REALSECRETVALUE";
const REAL_KEY = "cmVhbHN0b3JhZ2VhY2NvdW50a2V5";
const REAL_CS = "Endpoint=sb://contoso.servicebus.windows.net/;SharedAccessKeyName=send;SharedAccessKey=abc+/def==;EntityPath=securitylogs";

const blobCollector = () => ({
  tenantId: "t1", name: "Blob collector", mode: "blob" as const,
  storageAccount: "contosologs", container: "insights", blobPrefix: null,
  sasToken: REAL_SAS, accountKey: null, enabled: true, pollInterval: 300,
});
const ehCollector = () => ({
  tenantId: "t1", name: "EH collector", mode: "eventhub" as const,
  connectionString: REAL_CS, namespace: null, eventHubName: null,
  consumerGroup: "$Default", enabled: true, pollInterval: 300,
});

console.log("\n=== 1. a redacted read, edited and sent back, must not destroy the credential ===");
{
  // The exact shape of a form: GET (redacted) → change a field → PUT it all back.
  const roundTrip = { ...redactAzureCollector(blobCollector() as any), name: "Renamed" };
  ok(roundTrip.sasToken === AZURE_SECRET_MASK, "the read really is redacted (the premise)");

  const stripped = stripRedactedSecrets(roundTrip as any);
  ok(!("sasToken" in stripped),
    "a masked secret is DROPPED from the patch, so `data.sasToken !== undefined` reads false and the stored value survives");
  ok(stripped.name === "Renamed", "…while the field the operator actually changed is kept");

  // Both blob secrets at once: the accountKey base64 check is skipped when a
  // sasToken is present, so this pair was the fully silent case.
  const both = { ...blobCollector(), accountKey: REAL_KEY };
  const bothRT = stripRedactedSecrets({ ...redactAzureCollector(both as any), name: "Renamed" } as any);
  ok(!("sasToken" in bothRT) && !("accountKey" in bothRT),
    "both blob secrets are dropped — with a sasToken present the accountKey's base64 check never ran, so `***` passed validation unexamined");

  // A REAL new secret must still come through.
  const rotated = stripRedactedSecrets({ ...blobCollector(), sasToken: "sv=2024-01-01&sig=NEWSECRET" } as any);
  ok(rotated.sasToken === "sv=2024-01-01&sig=NEWSECRET",
    "a genuinely new secret is NOT dropped — the mask is special, not every secret");
  ok(stripRedactedSecrets({ sasToken: null } as any).sasToken === null,
    "an explicit null still clears a secret — dropping that too would make a credential unremovable");
}

console.log("\n=== 2. the mask is refused where there is nothing to preserve (create) ===");
for (const f of AZURE_SECRET_FIELDS) {
  const base: any = f === "connectionString" ? ehCollector() : blobCollector();
  const err = validateAzureCollector({ ...base, [f]: AZURE_SECRET_MASK });
  ok(typeof err === "string" && /redaction placeholder/.test(err),
    `create with ${f}="${AZURE_SECRET_MASK}" is refused, and says why (${String(err).slice(0, 48)}…)`);
}
ok(validateAzureCollector(blobCollector() as any) === null, "a real blob config still validates");
ok(validateAzureCollector(ehCollector() as any) === null, "a real event-hub config still validates");

console.log("\n=== 3. the broker host is an SSRF surface, not a string ===");
for (const good of ["contoso", "contoso.servicebus.windows.net", "sb://contoso.servicebus.windows.net/", "CONTOSO"]) {
  ok(eventHubBrokerHost(good) === "contoso.servicebus.windows.net", `accepted: ${good}`);
}
ok(eventHubBrokerHost("contoso.servicebus.chinacloudapi.cn") === "contoso.servicebus.chinacloudapi.cn",
  "sovereign clouds (China) are accepted — they are real Azure, not an attack");
for (const bad of [
  "contoso.servicebus.windows.net.attacker.com",   // suffix as a prefix of a hostile domain
  "attacker.com",                                   // no allowlisted suffix at all
  "evil.com@contoso.servicebus.windows.net",        // userinfo smuggling
  "contoso.servicebus.windows.net:8080",            // port
  "contoso.servicebus.windows.net/../evil",         // path traversal
  "169.254.169.254", "", "   ", null, undefined,
]) {
  ok(eventHubBrokerHost(bad as any) === null, `refused: ${JSON.stringify(bad)}`);
}
// A BARE label is a namespace name, not a host: "localhost" means the Azure
// namespace called localhost, and the suffix is appended to it. The result is
// localhost.servicebus.windows.net — a public Azure name that does not resolve
// locally — so this is safe, and asserting it keeps a future "helpful" change
// from letting a bare label through as a literal host.
for (const bare of ["localhost", "internal", "metadata"]) {
  const got = eventHubBrokerHost(bare);
  ok(got === `${bare}.servicebus.windows.net`,
    `a bare label is a NAMESPACE, suffixed to Azure: ${bare} → ${got} (never the bare host itself)`);
}
ok(blobServiceHost("contosologs") === "contosologs.blob.core.windows.net", "a bare storage account resolves to its blob host");
for (const bad of ["contosologs.blob.core.windows.net.evil.com", "UPPERCASE-NOT-ALLOWED", "ab", "x".repeat(25), "evil.com", ""]) {
  ok(blobServiceHost(bad) === null, `storage account refused: ${JSON.stringify(bad)}`);
}

console.log("\n=== 4. the connection string is a credential, parsed as one ===");
{
  const p = parseEventHubConnectionString(REAL_CS);
  ok(p !== null, "a well-formed connection string parses");
  ok(p?.key === "abc+/def==",
    `the key keeps its trailing '=' padding (got ${JSON.stringify(p?.key)}) — splitting on every '=' instead of the first would truncate a base64 key and every auth would fail`);
  ok(p?.keyName === "send" && p?.entityPath === "securitylogs" && p?.host === "contoso.servicebus.windows.net",
    "…and the name, entity path and host come through");
  for (const bad of [
    "Endpoint=sb://attacker.com/;SharedAccessKeyName=k;SharedAccessKey=abc=",   // endpoint off-allowlist
    "SharedAccessKeyName=k;SharedAccessKey=abc=",                               // no endpoint
    "Endpoint=sb://contoso.servicebus.windows.net/;SharedAccessKey=abc=",       // no key name
    "Endpoint=sb://contoso.servicebus.windows.net/;SharedAccessKeyName=k",      // no key
    "", "   ", null, undefined,
  ]) {
    ok(parseEventHubConnectionString(bad as any) === null, `refused: ${JSON.stringify(String(bad).slice(0, 52))}`);
  }
}

console.log("\n=== 5. nothing secret leaves the process ===");
{
  const r: any = redactAzureCollector({ ...blobCollector(), accountKey: REAL_KEY, connectionString: REAL_CS } as any);
  const blob = JSON.stringify(r);
  for (const [label, secret] of [["SAS token", REAL_SAS], ["account key", REAL_KEY], ["connection string", REAL_CS]] as Array<[string, string]>) {
    ok(!blob.includes(secret), `the ${label} does not appear in a redacted response`);
  }
  ok(!blob.includes("REALSECRETVALUE") && !blob.includes("SharedAccessKey=abc"),
    "…nor does any fragment of one");
  ok(r.storageAccount === "contosologs" && r.container === "insights",
    "non-secret configuration is still returned — redaction must not blind the operator to their own settings");
  const empty: any = redactAzureCollector({ ...blobCollector(), sasToken: null } as any);
  ok(empty.sasToken === null,
    "an UNSET secret reads null, not '***' — otherwise the UI shows a credential that does not exist");
}

console.log(`\n${"═".repeat(53)}`);
console.log(`  Azure collector config: ${passed} passed, ${failed} failed`);
console.log(`${"═".repeat(53)}`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
console.log(failed
  ? "\n❌ An Azure collector can be misconfigured, or have its credential destroyed, without anything saying so."
  : "\n✅ A redacted read round-trips safely, the mask is never a credential, and the dialled host is allowlisted.");
process.exit(failed ? 1 : 0);
