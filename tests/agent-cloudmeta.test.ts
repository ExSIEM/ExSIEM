/**
 * Agent cloud-metadata / IMDS enrichment tests
 *
 * Exercises agent/exsiem-cloudmeta.js — the injectable, zero-dep IMDS collector
 * that runs at agent startup — against FIXTURE IMDS responses via an injected
 * httpGet (no real socket, no real cloud, no timers touched):
 *   - AWS IMDSv2 token flow + metadata parse (instance-id/type/region/az/ip/
 *     ami/account-from-identity-document/IAM role NAME)
 *   - AWS IMDSv1 fallback (token PUT refused) + the IMDSv1-ENABLED misconfig
 *     finding (tokenless GET succeeds → SSRF-to-credential risk)
 *   - AWS secure (IMDSv2-only) → NO misconfig finding
 *   - GCP parse (Metadata-Flavor: Google header REQUIRED; zone/region/project/
 *     service-account/ip)
 *   - Azure parse (Metadata: true header + api-version REQUIRED; vmId/location/
 *     resourceGroup/subscription/vmSize/private IP)
 *   - detection precedence: AWS → GCP → Azure, first responder wins; shared
 *     169.254.169.254 host disambiguated (AWS silent → Azure wins)
 *   - non-cloud host: every IMDS call fails fast → cloud=null, no enrichment,
 *     no findings, nothing thrown
 *   - enrich() adds metadata.cloud; no-op when no context; doesn't clobber
 *   - CREDENTIAL SAFETY: the temporary AWS credential child path is NEVER
 *     requested, and no credential-shaped value ever appears in the output
 *   - timeouts / errors on individual keys don't throw (partial context)
 *   - collect-once caching (getContext is pure; concurrent collect de-dupes)
 *
 * Same standalone style as tests/agent-logpipe.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const { createCloudMeta, scrubSecrets } = requireCjs("../agent/exsiem-cloudmeta.js");

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// A fixture httpGet that records every request it saw (host/path/method/headers)
// so tests can assert BOTH the parsed result AND the exact IMDS calls made
// (e.g. that the credential child path was never touched, that GCP got the
// Metadata-Flavor header).
function recorder(responder: (o: any) => { status: number; body: string } | null) {
  const calls: any[] = [];
  const httpGet = async (o: any) => {
    calls.push({ method: o.method, host: o.host, path: o.path, headers: o.headers || {} });
    const r = responder(o);
    if (r === null) throw new Error("unreachable"); // simulate a connect failure / timeout
    return r;
  };
  return { httpGet, calls };
}

const CRED_SECRET = "S3CRET-ACCESS-KEY-LEAKED";
const CRED_ACCESS = "AKIA-LEAKED-KEY-ID";

// AWS responder factory. mode: "v2secure" | "v2insecure" | "v1only".
function awsResponder(mode: string) {
  return (o: any) => {
    if (o.host !== "169.254.169.254") return null; // GCP host etc unreachable here
    const tok = o.headers["X-aws-ec2-metadata-token"];
    if (o.method === "PUT" && o.path === "/latest/api/token") {
      if (mode === "v1only") return { status: 403, body: "" }; // v2 refused → fall back
      if (o.headers["X-aws-ec2-metadata-token-ttl-seconds"]) return { status: 200, body: "TOKEN-XYZ" };
      return { status: 400, body: "" };
    }
    // A tokenless GET models IMDSv1 reachability.
    if (!tok) {
      if (o.path === "/latest/meta-data/instance-id") {
        // secure = IMDSv1 disabled (v2 token required) → 401; otherwise reachable.
        return mode === "v2secure" ? { status: 401, body: "" } : { status: 200, body: "i-0abc123def" };
      }
      return { status: 401, body: "" };
    }
    // Authenticated (IMDSv2) reads.
    const map: Record<string, string> = {
      "/latest/meta-data/instance-id": "i-0abc123def",
      "/latest/meta-data/instance-type": "t3.micro",
      "/latest/meta-data/placement/region": "us-east-1",
      "/latest/meta-data/placement/availability-zone": "us-east-1a",
      "/latest/meta-data/local-ipv4": "10.0.1.5",
      "/latest/meta-data/ami-id": "ami-0fedcba",
      "/latest/meta-data/iam/security-credentials/": "exsiem-ec2-role",
      "/latest/dynamic/instance-identity/document": JSON.stringify({
        accountId: "123456789012", region: "us-east-1", instanceId: "i-0abc123def",
        imageId: "ami-0fedcba", version: "2017-09-30",
      }),
    };
    if (o.path in map) return { status: 200, body: map[o.path] };
    // TRAP: the credential child path must NEVER be requested. If the collector
    // ever descends into it, hand back real-looking creds so the leak test fails.
    if (o.path.startsWith("/latest/meta-data/iam/security-credentials/") &&
        o.path !== "/latest/meta-data/iam/security-credentials/") {
      return { status: 200, body: JSON.stringify({ Code: "Success", AccessKeyId: CRED_ACCESS, SecretAccessKey: CRED_SECRET, Token: "SESSION-TOKEN-LEAKED" }) };
    }
    return { status: 404, body: "" };
  };
}

// IMDSv1-only fallback: the token PUT is refused, but tokenless GETs serve the
// data (and mark IMDSv1 enabled).
function awsV1FallbackResponder() {
  return (o: any) => {
    if (o.host !== "169.254.169.254") return null;
    if (o.method === "PUT" && o.path === "/latest/api/token") return { status: 403, body: "" };
    const map: Record<string, string> = {
      "/latest/meta-data/instance-id": "i-legacyv1",
      "/latest/meta-data/instance-type": "m5.large",
      "/latest/meta-data/placement/region": "eu-west-1",
      "/latest/meta-data/placement/availability-zone": "eu-west-1b",
      "/latest/meta-data/local-ipv4": "172.31.0.9",
      "/latest/meta-data/ami-id": "ami-legacy",
      "/latest/meta-data/iam/security-credentials/": "legacy-role",
      "/latest/dynamic/instance-identity/document": JSON.stringify({ accountId: "999888777666", region: "eu-west-1" }),
    };
    if (o.path in map) return { status: 200, body: map[o.path] };
    if (o.path.startsWith("/latest/meta-data/iam/security-credentials/") &&
        o.path !== "/latest/meta-data/iam/security-credentials/") {
      return { status: 200, body: JSON.stringify({ SecretAccessKey: CRED_SECRET }) };
    }
    return { status: 404, body: "" };
  };
}

function gcpResponder() {
  return (o: any) => {
    if (o.host !== "metadata.google.internal") return null; // AWS/Azure host unreachable
    // GCP REQUIRES the Metadata-Flavor: Google header — refuse without it.
    if (o.headers["Metadata-Flavor"] !== "Google") return { status: 403, body: "" };
    const map: Record<string, string> = {
      "/computeMetadata/v1/instance/id": "8071916990476516281",
      "/computeMetadata/v1/instance/zone": "projects/123456789/zones/us-central1-a",
      "/computeMetadata/v1/instance/machine-type": "projects/123456789/machineTypes/e2-medium",
      "/computeMetadata/v1/project/project-id": "exsiem-prod",
      "/computeMetadata/v1/instance/service-accounts/default/email": "sa-agent@exsiem-prod.iam.gserviceaccount.com",
      "/computeMetadata/v1/instance/network-interfaces/0/ip": "10.128.0.7",
    };
    if (o.path in map) return { status: 200, body: map[o.path] };
    return { status: 404, body: "" };
  };
}

function azureResponder() {
  return (o: any) => {
    if (o.host !== "169.254.169.254") return null;
    // Azure IMDS ignores AWS's token PUT / v1 paths (404) and requires the
    // Metadata: true header + an api-version.
    if (o.path.startsWith("/metadata/instance")) {
      if (o.headers["Metadata"] !== "true") return { status: 400, body: "" };
      if (!/api-version=/.test(o.path)) return { status: 400, body: "" };
      return {
        status: 200,
        body: JSON.stringify({
          compute: {
            vmId: "d94f2b1a-11aa-22bb-33cc-445566778899",
            location: "eastus2",
            resourceGroupName: "rg-exsiem",
            subscriptionId: "aaaa1111-bbbb-2222-cccc-333344445555",
            vmSize: "Standard_D2s_v3",
            osType: "Linux",
          },
          network: { interface: [{ ipv4: { ipAddress: [{ privateIpAddress: "10.1.0.4", publicIpAddress: "" }] } }] },
        }),
      };
    }
    return { status: 404, body: "" }; // AWS token PUT / v1 GETs → not found on Azure
  };
}

async function main() {
  // ── AWS IMDSv2 (secure) ─────────────────────────────────────────────────────
  section("AWS IMDSv2 token flow + parse (secure, IMDSv1 disabled)");
  {
    const { httpGet, calls } = recorder(awsResponder("v2secure"));
    const cm = createCloudMeta({ httpGet });
    const { context, findings } = await cm.collect();
    assert(!!context && context.cloud === "aws", "detected aws");
    assert(context.instanceId === "i-0abc123def", "parsed instance-id");
    assert(context.instanceType === "t3.micro", "parsed instance-type");
    assert(context.region === "us-east-1", "parsed region");
    assert(context.zone === "us-east-1a", "parsed availability-zone");
    assert(context.privateIp === "10.0.1.5", "parsed local-ipv4");
    assert(context.imageId === "ami-0fedcba", "parsed ami-id");
    assert(context.accountId === "123456789012", "parsed accountId from identity document");
    assert(context.iamRole === "exsiem-ec2-role", "parsed IAM role NAME");
    assert(context.imdsVersion === "v2", "recorded imdsVersion v2");
    // the token PUT carried the TTL header
    assert(calls.some((c) => c.method === "PUT" && c.path === "/latest/api/token" && c.headers["X-aws-ec2-metadata-token-ttl-seconds"] === "21600"), "PUT token with TTL header");
    // authenticated GETs carried the token header
    assert(calls.some((c) => c.path === "/latest/meta-data/instance-type" && c.headers["X-aws-ec2-metadata-token"] === "TOKEN-XYZ"), "GET metadata with token header");
    // secure box → NO imdsv1 finding
    assert(findings.length === 0, "secure IMDSv2-only host emits no misconfig finding");
    // CREDENTIAL SAFETY: never requested the role child path
    assert(!calls.some((c) => /iam\/security-credentials\/.+/.test(c.path)), "credential child path NEVER requested");
    // and no secret leaked into the output
    const dump = JSON.stringify(context);
    assert(!dump.includes(CRED_SECRET) && !dump.includes(CRED_ACCESS) && !/SecretAccessKey/i.test(dump), "no credential value in context");
  }

  // ── AWS IMDSv2 (insecure — IMDSv1 still enabled) ────────────────────────────
  section("AWS IMDSv1-enabled misconfig finding");
  {
    const { httpGet } = recorder(awsResponder("v2insecure"));
    const cm = createCloudMeta({ httpGet });
    const { context, findings } = await cm.collect();
    assert(!!context && context.cloud === "aws", "detected aws (insecure)");
    assert(findings.length === 1, "one posture finding emitted");
    const f = findings[0];
    assert(f.source === "cloud-posture" && f.category === "cloud", "finding source/category");
    assert(f.level === "error", "IMDSv1-enabled with role attached → error severity");
    assert(/IMDSv1/i.test(f.message) && /without a session token/i.test(f.message), "finding message describes IMDSv1 SSRF risk");
    assert(f.metadata && f.metadata.check === "imdsv1-enabled" && f.metadata.iamRoleAttached === true, "finding metadata");
  }

  // ── AWS IMDSv1 fallback (v2 refused) ────────────────────────────────────────
  section("AWS IMDSv1 fallback (token PUT refused)");
  {
    const { httpGet, calls } = recorder(awsV1FallbackResponder());
    const cm = createCloudMeta({ httpGet });
    const { context, findings } = await cm.collect();
    assert(!!context && context.cloud === "aws", "detected aws via v1 fallback");
    assert(context.instanceId === "i-legacyv1", "parsed instance-id over v1");
    assert(context.accountId === "999888777666", "parsed accountId over v1");
    assert(context.imdsVersion === "v1", "recorded imdsVersion v1");
    assert(findings.length === 1 && findings[0].metadata.check === "imdsv1-enabled", "v1 host flags IMDSv1-enabled");
    assert(!calls.some((c) => /iam\/security-credentials\/.+/.test(c.path)), "v1 path also never fetches credential child");
    assert(!JSON.stringify(context).includes(CRED_SECRET), "no credential leaked over v1");
  }

  // ── GCP ─────────────────────────────────────────────────────────────────────
  section("GCP parse (Metadata-Flavor header required)");
  {
    const { httpGet, calls } = recorder(gcpResponder());
    const cm = createCloudMeta({ httpGet });
    const { context, findings } = await cm.collect();
    assert(!!context && context.cloud === "gcp", "detected gcp");
    assert(context.instanceId === "8071916990476516281", "parsed instance id");
    assert(context.zone === "us-central1-a", "parsed zone tail");
    assert(context.region === "us-central1", "derived region from zone");
    assert(context.instanceType === "e2-medium", "parsed machine-type tail");
    assert(context.projectId === "exsiem-prod", "parsed project-id");
    assert(context.serviceAccount === "sa-agent@exsiem-prod.iam.gserviceaccount.com", "parsed service account");
    assert(context.privateIp === "10.128.0.7", "parsed network ip");
    assert(findings.length === 0, "gcp emits no findings");
    assert(calls.every((c) => c.host !== "metadata.google.internal" || c.headers["Metadata-Flavor"] === "Google"), "every GCP call sent Metadata-Flavor: Google");
  }

  // ── Azure ─────────────────────────────────────────────────────────────────────
  section("Azure parse (Metadata: true + api-version required)");
  {
    const { httpGet, calls } = recorder(azureResponder());
    const cm = createCloudMeta({ httpGet });
    const { context } = await cm.collect();
    assert(!!context && context.cloud === "azure", "detected azure");
    assert(context.instanceId === "d94f2b1a-11aa-22bb-33cc-445566778899", "parsed vmId");
    assert(context.region === "eastus2", "parsed location");
    assert(context.resourceGroup === "rg-exsiem", "parsed resourceGroupName");
    assert(context.subscriptionId === "aaaa1111-bbbb-2222-cccc-333344445555", "parsed subscriptionId");
    assert(context.instanceType === "Standard_D2s_v3", "parsed vmSize");
    assert(context.osType === "Linux", "parsed osType");
    assert(context.privateIp === "10.1.0.4", "parsed private IP");
    const azureCall = calls.find((c) => c.path.startsWith("/metadata/instance"));
    assert(!!azureCall && azureCall.headers["Metadata"] === "true", "Azure call sent Metadata: true");
    assert(!!azureCall && /api-version=2021-02-01/.test(azureCall.path), "Azure call sent api-version");
  }

  // ── Detection precedence ────────────────────────────────────────────────────
  section("Detection precedence: AWS wins over GCP");
  {
    // Both AWS and GCP would answer; AWS is probed first and must win.
    const aws = awsResponder("v2secure");
    const gcp = gcpResponder();
    const both = (o: any) => {
      const a = aws(o);
      if (a !== null) return a;
      return gcp(o);
    };
    const { httpGet } = recorder(both);
    const cm = createCloudMeta({ httpGet });
    const { context } = await cm.collect();
    assert(!!context && context.cloud === "aws", "AWS wins when both AWS and GCP respond");
  }

  section("Detection precedence: shared 169.254 host, AWS silent → Azure wins");
  {
    // Azure box: AWS token PUT + v1 GETs 404 on the shared address, GCP host
    // unreachable, Azure IMDS answers → must resolve to azure.
    const az = azureResponder();
    const { httpGet } = recorder((o) => az(o));
    const cm = createCloudMeta({ httpGet });
    const { context } = await cm.collect();
    assert(!!context && context.cloud === "azure", "falls through AWS → Azure on shared host");
  }

  // ── Non-cloud host ──────────────────────────────────────────────────────────
  section("Non-cloud host: everything fails fast → cloud=null");
  {
    const { httpGet, calls } = recorder(() => null); // every call "unreachable"
    const cm = createCloudMeta({ httpGet });
    let threw = false;
    let result: any;
    try { result = await cm.collect(); } catch { threw = true; }
    assert(!threw, "collect() never throws on a non-cloud host");
    assert(result.context === null, "cloud=null");
    assert(result.findings.length === 0, "no findings");
    assert(cm.getContext() === null && !cm.isActive(), "getContext null, isActive false");
    assert(cm.describe() === "none (not a cloud instance)", "describe() reports none");
    assert(calls.length > 0, "did attempt IMDS probes (then gave up)");
    // enrich is a no-op with no context
    const ev: any = { message: "x", metadata: {} };
    assert(cm.enrich(ev) === ev && ev.metadata.cloud === undefined, "enrich no-op without context");
  }

  // ── enrich() ────────────────────────────────────────────────────────────────
  section("enrich() stamps metadata.cloud");
  {
    const { httpGet } = recorder(awsResponder("v2secure"));
    const cm = createCloudMeta({ httpGet });
    await cm.collect();
    const ev: any = { message: "login", metadata: { user: "root" } };
    cm.enrich(ev);
    assert(ev.metadata.cloud && ev.metadata.cloud.cloud === "aws" && ev.metadata.cloud.instanceId === "i-0abc123def", "metadata.cloud added");
    assert(ev.metadata.user === "root", "existing metadata preserved");
    // does not clobber an existing intentional cloud tag
    const ev2: any = { message: "x", metadata: { cloud: "keepme" } };
    cm.enrich(ev2);
    assert(ev2.metadata.cloud === "keepme", "existing metadata.cloud not clobbered");
    // creates metadata if absent, never throws on odd events
    const ev3: any = { message: "x" };
    cm.enrich(ev3);
    assert(ev3.metadata && ev3.metadata.cloud.cloud === "aws", "creates metadata object when absent");
    assert(cm.enrich(null) === null, "enrich(null) tolerated");
  }

  // ── Credential safety (scrubSecrets unit) ───────────────────────────────────
  section("Credential safety: scrubSecrets drops secret-shaped keys");
  {
    const scrubbed = scrubSecrets({
      cloud: "aws", instanceId: "i-1", iamRole: "role-ok",
      SecretAccessKey: CRED_SECRET, AccessKeyId: CRED_ACCESS, Token: "t", sessionToken: "s",
      nested: { password: "p", region: "us-east-1" },
    });
    assert(scrubbed.iamRole === "role-ok" && scrubbed.instanceId === "i-1", "keeps safe fields");
    assert(!("SecretAccessKey" in scrubbed) && !("AccessKeyId" in scrubbed) && !("Token" in scrubbed) && !("sessionToken" in scrubbed), "drops top-level secret keys");
    assert(scrubbed.nested && !("password" in scrubbed.nested) && scrubbed.nested.region === "us-east-1", "drops nested secret keys");
    assert(!JSON.stringify(scrubbed).includes(CRED_SECRET), "no secret value survives scrub");
  }

  // ── Partial / error tolerance ───────────────────────────────────────────────
  section("Per-key errors don't throw (partial context)");
  {
    // token + instance-id OK, but instance-type + region throw → still a context.
    const base = awsResponder("v2secure");
    const flaky = (o: any) => {
      if (o.path === "/latest/meta-data/instance-type" || o.path === "/latest/meta-data/placement/region") return null; // reject
      return base(o);
    };
    const { httpGet } = recorder(flaky);
    const cm = createCloudMeta({ httpGet });
    let threw = false;
    let context: any;
    try { ({ context } = await cm.collect()); } catch { threw = true; }
    assert(!threw, "collect tolerates per-key rejections");
    assert(!!context && context.cloud === "aws" && context.instanceId === "i-0abc123def", "still built a context");
    assert(context.instanceType === undefined && context.region === "us-east-1", "missing type dropped; region derived from AZ fallback");
  }

  // ── Caching ─────────────────────────────────────────────────────────────────
  section("Collect-once caching + concurrent de-dupe");
  {
    let putCount = 0;
    const base = awsResponder("v2secure");
    const counting = (o: any) => { if (o.method === "PUT") putCount++; return base(o); };
    const { httpGet } = recorder(counting);
    const cm = createCloudMeta({ httpGet });
    // concurrent collects share one in-flight run
    const [a, b] = await Promise.all([cm.collect(), cm.collect()]);
    assert(a.context.instanceId === b.context.instanceId, "concurrent collects resolve to same context");
    assert(putCount === 1, "concurrent collect de-duped to a single IMDS run");
    // getContext is pure — no new I/O
    const before = putCount;
    const ctx = cm.getContext();
    assert(ctx && ctx.cloud === "aws" && putCount === before, "getContext() returns cache with no I/O");
    assert(cm.getLastCollectAt() > 0, "records last collect time");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Agent cloud-metadata tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════\n");
  if (failed > 0) {
    console.log("Failures:\n" + failures.map((f) => `  - ${f}`).join("\n"));
    process.exit(1);
  }
  console.log("✅ All agent cloud-metadata tests passed!");
}

main().catch((e) => { console.error(e); process.exit(1); });
