/**
 * ExSIEM cloud metadata / IMDS enrichment.
 *
 * A cloud VM carries a lot of identity/context the SIEM would otherwise never
 * know: which cloud it runs in, the instance id, the region/zone, the owning
 * account/project/subscription, the machine type, its private IP, the attached
 * IAM role / service account, and the base image. All of it is served locally
 * over the Instance Metadata Service (IMDS) — a link-local HTTP endpoint the
 * VM can query with NO credentials. This module detects the cloud ONCE at
 * startup, collects that context, and hands it to the agent so every reported
 * event + the inventory + register/heartbeat can be stamped with it.
 *
 * Zero dependencies (Node core only) so it ships next to exsiem-agent.js with
 * nothing to install. The collector is fully injectable through
 * createCloudMeta({ httpGet, log, now }) — exactly like exsiem-logpipe.js /
 * exsiem-threatscan.js — so the AWS/GCP/Azure parse paths, the IMDSv1-misconfig
 * check, enrichment, and the credential-safety guarantee are unit-testable
 * against FIXTURE IMDS responses without a real cloud or a real socket.
 *
 * ── Design guarantees ─────────────────────────────────────────────────────────
 *   - NEVER BLOCKS. Every IMDS call has a short (~1s) timeout. A non-cloud host
 *     (bare metal / on-prem / laptop) fails FAST — the link-local address is
 *     unreachable or refuses — and collect() resolves with cloud=null. The
 *     agent is never delayed and never hangs waiting on 169.254.169.254.
 *   - NEVER THROWS. Every path is wrapped; any error/timeout/parse failure is
 *     swallowed and treated as "this cloud didn't respond". collect() always
 *     resolves.
 *   - COLLECT ONCE, REFRESH SLOWLY. Instance identity (id/region/account) never
 *     changes for the life of a VM; IAM role / tags can rotate. So the context
 *     is cached and only refreshed on a long interval (default hourly).
 *   - CREDENTIAL-SAFE. For AWS we read ONLY the IAM role NAME from
 *     /latest/meta-data/iam/security-credentials/ — we NEVER fetch the child
 *     path that returns the temporary AccessKeyId/SecretAccessKey/Token. As a
 *     belt-and-suspenders, the normalized output is scrubbed of any field whose
 *     name looks like a secret, so a credential can never leak into an event,
 *     the inventory, or the agent row on the server.
 *
 * ── What is collected per cloud ───────────────────────────────────────────────
 *   AWS   (IMDSv2 token-first, IMDSv1 fallback):
 *     PUT  /latest/api/token                      (X-aws-ec2-metadata-token-ttl-seconds: 21600)
 *     GET  /latest/meta-data/instance-id                     [+ X-aws-ec2-metadata-token]
 *     GET  /latest/meta-data/instance-type
 *     GET  /latest/meta-data/placement/region
 *     GET  /latest/meta-data/placement/availability-zone
 *     GET  /latest/meta-data/local-ipv4
 *     GET  /latest/meta-data/ami-id
 *     GET  /latest/meta-data/iam/security-credentials/   (role NAME only)
 *     GET  /latest/dynamic/instance-identity/document    (accountId, region, …)
 *   GCP   (header Metadata-Flavor: Google required):
 *     GET  http://metadata.google.internal/computeMetadata/v1/instance/id
 *          .../instance/zone .../instance/machine-type
 *          .../project/project-id
 *          .../instance/service-accounts/default/email
 *          .../instance/network-interfaces/0/ip
 *   Azure (header Metadata: true, api-version required):
 *     GET  http://169.254.169.254/metadata/instance?api-version=2021-02-01
 *          → compute.vmId/location/resourceGroupName/subscriptionId/vmSize/osType
 *          → network private IP
 *
 * ── Detection precedence ──────────────────────────────────────────────────────
 *   AWS → GCP → Azure. First that RESPONDS wins (AWS and Azure share the
 *   169.254.169.254 address, so AWS is probed with its token PUT / v1 marker
 *   first; a non-AWS box fails that fast and falls through). None respond →
 *   cloud=null (no enrichment, no findings).
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const AWS_HOST = "169.254.169.254";
const GCP_HOST = "metadata.google.internal";
const AZURE_HOST = "169.254.169.254";
const DEFAULT_TIMEOUT_MS = 1000;
const AWS_TOKEN_TTL = "21600";
const AZURE_API_VERSION = "2021-02-01";

// Any normalized field whose (case-insensitive) name matches this is dropped
// from the output as defense-in-depth so a temporary AWS credential can never
// escape even if a future collector path is wired wrong.
const SECRETISH_KEY = /secret|accesskey|access_key|sessiontoken|session_token|credential|privatekey|private_key|password|passwd|\btoken\b/i;

function scrubSecrets(obj) {
  if (!obj || typeof obj !== "object") return obj;
  const out = {};
  for (const k of Object.keys(obj)) {
    if (SECRETISH_KEY.test(k)) continue; // never surface a secret-looking field
    const v = obj[k];
    if (v === undefined || v === null || v === "") continue;
    out[k] = typeof v === "object" ? scrubSecrets(v) : v;
  }
  return out;
}

// Real IMDS fetch (Node http). Link-local plaintext HTTP by design; a short
// timeout guarantees a non-cloud host fails fast. Resolves { status, body } for
// any HTTP response; rejects on connect error / timeout so the caller treats it
// as "no cloud here". Never used in tests (httpGet is injected).
function defaultHttpGet(opts) {
  const http = require("http");
  const { method = "GET", host, path: reqPath, headers = {}, timeoutMs = DEFAULT_TIMEOUT_MS } = opts;
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (fn, arg) => { if (!settled) { settled = true; fn(arg); } };
    let req;
    try {
      req = http.request({ host, port: 80, path: reqPath, method, headers, timeout: timeoutMs }, (res) => {
        let body = "";
        res.setEncoding("utf8");
        // Bound the body so a hostile/odd endpoint can't stream forever.
        res.on("data", (c) => { if (body.length < 65536) body += c; });
        res.on("end", () => done(resolve, { status: res.statusCode || 0, body }));
      });
    } catch (e) { return done(reject, e); }
    req.on("timeout", () => { try { req.destroy(); } catch {} done(reject, new Error("imds timeout")); });
    req.on("error", (e) => done(reject, e));
    // Hard ceiling in case neither 'timeout' nor 'error' fires promptly.
    const guard = setTimeout(() => { try { req.destroy(); } catch {} done(reject, new Error("imds guard timeout")); }, timeoutMs + 250);
    if (guard.unref) guard.unref();
    req.end();
  });
}

/**
 * createCloudMeta(deps) — deps: { httpGet?, log?, now?, timeoutMs? }.
 *   httpGet(opts) -> Promise<{status, body}>   (default: real link-local http)
 *   log(msg)      (default noop; the agent passes a console.warn)
 *   now()  -> ms  (default Date.now)
 *   timeoutMs     (per-request IMDS timeout, default 1000)
 */
function createCloudMeta(deps = {}) {
  const httpGet = typeof deps.httpGet === "function" ? deps.httpGet : defaultHttpGet;
  const log = typeof deps.log === "function" ? deps.log : () => {};
  const now = typeof deps.now === "function" ? deps.now : () => Date.now();
  const timeoutMs = deps.timeoutMs || DEFAULT_TIMEOUT_MS;

  let context = null;        // normalized cloud object or null (non-cloud)
  let findings = [];         // posture finding events, emitted once per detection
  let lastCollectAt = 0;
  let collecting = null;     // in-flight promise (de-dupe concurrent collects)

  // One IMDS GET/PUT. Returns the trimmed 2xx body, or null on any non-2xx /
  // error / timeout — a missing metadata key must never fail the whole collect.
  async function get(host, reqPath, headers, method) {
    try {
      const res = await httpGet({ method: method || "GET", host, path: reqPath, headers: headers || {}, timeoutMs });
      if (res && typeof res.status === "number" && res.status >= 200 && res.status < 300) {
        return typeof res.body === "string" ? res.body.trim() : "";
      }
      return null;
    } catch {
      return null;
    }
  }

  // ── AWS ─────────────────────────────────────────────────────────────────────
  async function collectAws() {
    // IMDSv2: obtain a session token first.
    const token = await get(AWS_HOST, "/latest/api/token", { "X-aws-ec2-metadata-token-ttl-seconds": AWS_TOKEN_TTL }, "PUT");
    const authHdr = token ? { "X-aws-ec2-metadata-token": token } : {};

    // A tokenless probe of a stable key both (a) provides the IMDSv1 fallback
    // when v2 is refused and (b) tells us whether IMDSv1 is STILL enabled (a
    // misconfig — SSRF-to-credential risk) when v2 also works.
    const v1InstanceId = await get(AWS_HOST, "/latest/meta-data/instance-id", {});
    const imdsv1Enabled = v1InstanceId !== null;

    // If neither v2 nor v1 gave us an instance-id, this isn't AWS (or IMDS is
    // fully disabled) — don't claim it.
    const instanceId = (token ? await get(AWS_HOST, "/latest/meta-data/instance-id", authHdr) : null) || v1InstanceId;
    if (!instanceId) return null;

    const [instanceType, region, zone, localIp, amiId, roleName, docRaw] = await Promise.all([
      get(AWS_HOST, "/latest/meta-data/instance-type", authHdr),
      get(AWS_HOST, "/latest/meta-data/placement/region", authHdr),
      get(AWS_HOST, "/latest/meta-data/placement/availability-zone", authHdr),
      get(AWS_HOST, "/latest/meta-data/local-ipv4", authHdr),
      get(AWS_HOST, "/latest/meta-data/ami-id", authHdr),
      // ROLE NAME ONLY. The listing endpoint returns the role name(s); we never
      // descend into /<roleName> which would return the TEMPORARY CREDENTIALS.
      get(AWS_HOST, "/latest/meta-data/iam/security-credentials/", authHdr),
      get(AWS_HOST, "/latest/dynamic/instance-identity/document", authHdr),
    ]);

    let accountId = null, docRegion = null;
    if (docRaw) {
      try {
        const doc = JSON.parse(docRaw);
        if (doc && typeof doc === "object") {
          accountId = typeof doc.accountId === "string" ? doc.accountId : null;
          docRegion = typeof doc.region === "string" ? doc.region : null;
        }
      } catch {}
    }

    // The listing can carry multiple role names (newline-separated); take the
    // first. NEVER anything credential-shaped.
    const iamRole = roleName ? String(roleName).split(/\r?\n/)[0].trim() || null : null;

    const ctx = scrubSecrets({
      cloud: "aws",
      instanceId,
      instanceType: instanceType || null,
      region: region || docRegion || (zone ? zone.replace(/[a-z]$/, "") : null),
      zone: zone || null,
      accountId,
      privateIp: localIp || null,
      iamRole,
      imageId: amiId || null,
      imdsVersion: token ? "v2" : "v1",
      collectedAt: new Date(now()).toISOString(),
    });

    const localFindings = [];
    if (imdsv1Enabled) {
      // IMDSv1 reachable without a token = the classic SSRF-to-credential-theft
      // exposure. Warn (error when a role is actually attached, since that is
      // what an SSRF would exfiltrate).
      localFindings.push({
        key: "aws-imdsv1-enabled",
        message: `Cloud posture: EC2 instance ${instanceId} has IMDSv1 ENABLED (metadata reachable without a session token)` +
          (iamRole ? ` — an SSRF could steal the '${iamRole}' role credentials. Set HttpTokens=required (IMDSv2-only).`
                   : ` — an SSRF could reach instance metadata. Set HttpTokens=required (IMDSv2-only).`),
        source: "cloud-posture",
        level: iamRole ? "error" : "warn",
        category: "cloud",
        metadata: { cloud: "aws", check: "imdsv1-enabled", instanceId, region: ctx.region, iamRoleAttached: !!iamRole },
      });
    }

    return { context: ctx, findings: localFindings };
  }

  // ── GCP ─────────────────────────────────────────────────────────────────────
  async function collectGcp() {
    const H = { "Metadata-Flavor": "Google" };
    const base = "/computeMetadata/v1";
    const id = await get(GCP_HOST, `${base}/instance/id`, H);
    if (!id) return null; // not GCP (or the required header path didn't answer)

    const [zoneRaw, machineRaw, projectId, saEmail, ip] = await Promise.all([
      get(GCP_HOST, `${base}/instance/zone`, H),
      get(GCP_HOST, `${base}/instance/machine-type`, H),
      get(GCP_HOST, `${base}/project/project-id`, H),
      get(GCP_HOST, `${base}/instance/service-accounts/default/email`, H),
      get(GCP_HOST, `${base}/instance/network-interfaces/0/ip`, H),
    ]);

    // zone comes back as "projects/123456789/zones/us-central1-a"; region is the
    // zone minus its trailing "-<letter>".
    const zone = zoneRaw ? zoneRaw.split("/").pop() : null;
    const region = zone ? zone.replace(/-[a-z]$/, "") : null;
    const machineType = machineRaw ? machineRaw.split("/").pop() : null;

    const ctx = scrubSecrets({
      cloud: "gcp",
      instanceId: id,
      instanceType: machineType || null,
      region,
      zone: zone || null,
      projectId: projectId || null,
      privateIp: ip || null,
      serviceAccount: saEmail || null,
      collectedAt: new Date(now()).toISOString(),
    });
    return { context: ctx, findings: [] };
  }

  // ── Azure ─────────────────────────────────────────────────────────────────────
  async function collectAzure() {
    const raw = await get(AZURE_HOST, `/metadata/instance?api-version=${AZURE_API_VERSION}`, { "Metadata": "true" });
    if (!raw) return null; // not Azure (Metadata:true header not honored / no IMDS)
    let doc;
    try { doc = JSON.parse(raw); } catch { return null; }
    const compute = (doc && doc.compute) || {};
    const network = (doc && doc.network) || {};
    if (!compute.vmId) return null;

    // Dig out the first private IP from the interface list, defensively.
    let privateIp = null;
    try {
      const ifaces = Array.isArray(network.interface) ? network.interface : [];
      for (const nic of ifaces) {
        const addrs = nic && nic.ipv4 && Array.isArray(nic.ipv4.ipAddress) ? nic.ipv4.ipAddress : [];
        for (const a of addrs) {
          if (a && a.privateIpAddress) { privateIp = a.privateIpAddress; break; }
        }
        if (privateIp) break;
      }
    } catch {}

    const ctx = scrubSecrets({
      cloud: "azure",
      instanceId: compute.vmId,
      instanceType: compute.vmSize || null,
      region: compute.location || null,
      zone: compute.zone || null,
      subscriptionId: compute.subscriptionId || null,
      resourceGroup: compute.resourceGroupName || null,
      privateIp,
      osType: compute.osType || null,
      collectedAt: new Date(now()).toISOString(),
    });
    return { context: ctx, findings: [] };
  }

  /**
   * Detect + collect the cloud context ONCE. Tries AWS → GCP → Azure; first
   * responder wins. Caches the result. Never throws. Returns
   * { context, findings } where context is null on a non-cloud host.
   */
  async function collect() {
    if (collecting) return collecting;
    collecting = (async () => {
      let result = null;
      for (const probe of [collectAws, collectGcp, collectAzure]) {
        try {
          const r = await probe();
          if (r && r.context) { result = r; break; }
        } catch (e) {
          // A probe throwing is just "this cloud isn't here" — keep going.
          log(`cloud probe error (ignored): ${e && e.message ? e.message : String(e)}`);
        }
      }
      if (result) {
        context = result.context;
        findings = Array.isArray(result.findings) ? result.findings : [];
      } else {
        context = null;
        findings = [];
      }
      lastCollectAt = now();
      collecting = null;
      return { context, findings };
    })();
    return collecting;
  }

  // Cached normalized context (or null on a non-cloud host). Cheap — no I/O.
  function getContext() {
    return context;
  }

  // Posture findings from the last collect (emitted once by the agent).
  function getFindings() {
    return findings.slice();
  }

  /**
   * enrich(event) — stamp the cached cloud context onto event.metadata.cloud.
   * Cheap shallow set; no-op when there is no cloud context (non-cloud host).
   * Applies to ALL events (agent-own included) — it's context tagging, not
   * filtering. Never throws; returns the (same, mutated) event.
   */
  function enrich(event) {
    try {
      if (!context || !event) return event;
      if (!event.metadata || typeof event.metadata !== "object") event.metadata = {};
      // Don't clobber a cloud tag a rule/collector already set intentionally.
      if (event.metadata.cloud === undefined) event.metadata.cloud = context;
    } catch {}
    return event;
  }

  // One-line banner/status summary of the detected cloud.
  function describe() {
    if (!context) return "none (not a cloud instance)";
    const parts = [context.cloud, context.instanceId, context.region].filter(Boolean);
    return parts.join(" ");
  }

  function isActive() { return context !== null; }
  function getLastCollectAt() { return lastCollectAt; }

  return {
    collect,
    getContext,
    getFindings,
    enrich,
    describe,
    isActive,
    getLastCollectAt,
  };
}

module.exports = {
  createCloudMeta,
  // Exported for unit tests / server-side reuse.
  scrubSecrets,
  SECRETISH_KEY,
  AWS_HOST,
  GCP_HOST,
  AZURE_HOST,
  AZURE_API_VERSION,
};
