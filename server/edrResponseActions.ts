import { isIP } from "net";
/**
 * EDR & Identity Response Actions — containment WRITE-BACK.
 *
 * The pollers in edrCollectors.ts are read-only: they pull detections IN. This
 * module is the missing write path — it calls the vendor's response API to
 * actually CONTAIN a host or DISABLE a user, reusing the exact same
 * `edr_collectors` credentials (AES-256-GCM at rest) the pollers use.
 *
 * Design rules (learned from the SOAR audit that found block_ip/isolate_host
 * recording "success" while doing nothing):
 *   1. Every effector returns a concrete {effected, method, detail}. `effected`
 *      is true ONLY when the vendor API acknowledged the state change.
 *   2. No silent success. If no configured connector can effect the action, the
 *      dispatcher returns effected:false and the caller decides (SOAR throws by
 *      default so onFailure fires — a containment no-op must never look done).
 *   3. Same SSRF posture as the pollers: safeFetchJson pins the validated IP to
 *      the socket (DNS-rebind-safe) and never follows redirects.
 *   4. Host targets are resolved to the vendor's device ID by querying the
 *      vendor first (by hostname, then by IP) — the SIEM stores hostnames/IPs,
 *      the vendor APIs key on their own opaque device IDs.
 *
 * #StumpIndustriesLLC;)
 */

import { safeFetchJson, type SafeFetchResult } from "./lib/ssrfGuard";
import { loadAllCollectors, type EdrCollector, type EdrPlatform } from "./edrCollectors";
import { createChildLogger } from "./logger";

const log = createChildLogger("edr-response");

/** Result of a single effector attempt. */
export interface EdrResponseResult {
  /** True ONLY when the vendor API acknowledged the state change. */
  effected: boolean;
  /** Which connector/method effected it (e.g. "crowdstrike:network-contain"). */
  method: string;
  /** Vendor-facing detail: resolved device id, response id, or the failure cause. */
  detail: string;
  /** The collector that handled it, for audit. */
  connectorId?: string;
  connectorName?: string;
}

/** Logical containment verbs the dispatcher understands. */
export type ContainmentAction = "isolate_host" | "unisolate_host" | "disable_user" | "unblock_user";

// Platforms that can isolate/contain a HOST.
const HOST_EFFECTORS: EdrPlatform[] = ["crowdstrike", "sentinelone", "ms_defender"];
// Platforms that can disable a USER identity.
const USER_EFFECTORS: EdrPlatform[] = ["azure_entra", "okta"];

function j(res: SafeFetchResult): any {
  try { return res.json(); } catch { return {}; }
}

// ── OAuth2 / token helpers (mirror the poller auth flows) ─────────────────────

async function crowdstrikeToken(c: EdrCollector): Promise<string> {
  const baseUrl = c.baseUrl ?? "https://api.crowdstrike.com";
  const res = await safeFetchJson(`${baseUrl}/oauth2/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: c.clientId ?? "", client_secret: c.clientSecret ?? "" }).toString(),
    timeoutMs: 10_000,
  });
  if (!res.ok) throw new Error(`CrowdStrike auth failed: ${res.status}`);
  const t = j(res)?.access_token;
  if (!t) throw new Error("CrowdStrike auth returned no token");
  return t;
}

async function azureToken(c: EdrCollector, scope: string): Promise<string> {
  const tenantId = c.extraConfig?.azureTenantId ?? c.extraConfig?.azure_tenant_id ?? "";
  const res = await safeFetchJson(`https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      client_id: c.clientId ?? "",
      client_secret: c.clientSecret ?? "",
      scope,
    }).toString(),
    timeoutMs: 10_000,
  });
  if (!res.ok) throw new Error(`Azure auth failed: ${res.status}`);
  const t = j(res)?.access_token;
  if (!t) throw new Error("Azure auth returned no token");
  return t;
}

// ── Host containment effectors ────────────────────────────────────────────────

/** CrowdStrike Falcon — resolve host to device id, then network-contain (or lift). */
async function crowdstrikeContainHost(c: EdrCollector, host: string, lift: boolean): Promise<EdrResponseResult> {
  const baseUrl = c.baseUrl ?? "https://api.crowdstrike.com";
  const token = await crowdstrikeToken(c);
  const auth = { Authorization: `Bearer ${token}` };

  // Resolve device id: try hostname first, then external/local IP.
  const byHost = await safeFetchJson(
    `${baseUrl}/devices/queries/devices/v1?limit=1&filter=${encodeURIComponent(`hostname:'${host}'`)}`,
    { headers: auth, timeoutMs: 10_000 },
  );
  let ids: string[] = byHost.ok ? (j(byHost)?.resources ?? []) : [];
  if (ids.length === 0) {
    const byIp = await safeFetchJson(
      `${baseUrl}/devices/queries/devices/v1?limit=1&filter=${encodeURIComponent(`local_ip:'${host}',external_ip:'${host}'`)}`,
      { headers: auth, timeoutMs: 10_000 },
    );
    ids = byIp.ok ? (j(byIp)?.resources ?? []) : [];
  }
  if (ids.length === 0) {
    return { effected: false, method: "crowdstrike:network-contain", detail: `no CrowdStrike device matched '${host}'`, connectorId: c.id, connectorName: c.name };
  }
  const deviceId = ids[0];
  const action = lift ? "lift_containment" : "contain";
  const res = await safeFetchJson(
    `${baseUrl}/devices/entities/devices-actions/v2?action_name=${action}`,
    { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: JSON.stringify({ ids: [deviceId] }), timeoutMs: 15_000 },
  );
  if (!res.ok) {
    return { effected: false, method: "crowdstrike:network-contain", detail: `contain API returned ${res.status} for device ${deviceId}`, connectorId: c.id, connectorName: c.name };
  }
  return { effected: true, method: "crowdstrike:network-contain", detail: `device ${deviceId} ${lift ? "released" : "network-contained"}`, connectorId: c.id, connectorName: c.name };
}

/** SentinelOne — resolve agent uuid, then disconnect/reconnect from network. */
async function sentineloneDisconnectHost(c: EdrCollector, host: string, lift: boolean): Promise<EdrResponseResult> {
  const baseUrl = c.baseUrl ?? "https://usea1.sentinelone.net";
  const auth = { Authorization: `ApiToken ${c.apiToken ?? ""}` };
  // Resolve agent by computerName then by IP.
  let agents = await safeFetchJson(`${baseUrl}/web/api/v2.1/agents?computerName=${encodeURIComponent(host)}&limit=1`, { headers: auth, timeoutMs: 10_000 });
  let list: any[] = agents.ok ? (j(agents)?.data ?? []) : [];
  if (list.length === 0) {
    agents = await safeFetchJson(`${baseUrl}/web/api/v2.1/agents?networkInterfaceInet__contains=${encodeURIComponent(host)}&limit=1`, { headers: auth, timeoutMs: 10_000 });
    list = agents.ok ? (j(agents)?.data ?? []) : [];
  }
  if (list.length === 0) {
    return { effected: false, method: "sentinelone:disconnect", detail: `no SentinelOne agent matched '${host}'`, connectorId: c.id, connectorName: c.name };
  }
  const agentId = list[0].id;
  const verb = lift ? "connect" : "disconnect";
  const res = await safeFetchJson(
    `${baseUrl}/web/api/v2.1/agents/actions/${verb}`,
    { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: JSON.stringify({ filter: { ids: [agentId] } }), timeoutMs: 15_000 },
  );
  const affected = res.ok ? (j(res)?.data?.affected ?? 0) : 0;
  if (!res.ok || affected < 1) {
    return { effected: false, method: "sentinelone:disconnect", detail: `disconnect API ${res.status}, affected=${affected} for agent ${agentId}`, connectorId: c.id, connectorName: c.name };
  }
  return { effected: true, method: "sentinelone:disconnect", detail: `agent ${agentId} ${lift ? "reconnected" : "network-disconnected"}`, connectorId: c.id, connectorName: c.name };
}

/** Microsoft Defender for Endpoint — resolve machine id, then isolate/unisolate. */
async function defenderIsolateMachine(c: EdrCollector, host: string, lift: boolean): Promise<EdrResponseResult> {
  const token = await azureToken(c, "https://api.securitycenter.microsoft.com/.default");
  const auth = { Authorization: `Bearer ${token}` };
  // Resolve machine by computerDnsName then by lastIpAddress.
  const q = encodeURIComponent(`computerDnsName eq '${host}' or lastIpAddress eq '${host}'`);
  const machines = await safeFetchJson(`https://api.securitycenter.microsoft.com/api/machines?$filter=${q}&$top=1`, { headers: auth, timeoutMs: 10_000 });
  const list: any[] = machines.ok ? (j(machines)?.value ?? []) : [];
  if (list.length === 0) {
    return { effected: false, method: "ms_defender:isolate", detail: `no Defender machine matched '${host}'`, connectorId: c.id, connectorName: c.name };
  }
  const machineId = list[0].id;
  const path = lift ? "unisolate" : "isolate";
  const body = lift ? { Comment: "ExSIEM SOAR unisolate" } : { Comment: "ExSIEM SOAR isolate", IsolationType: "Full" };
  const res = await safeFetchJson(
    `https://api.securitycenter.microsoft.com/api/machines/${machineId}/${path}`,
    { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: JSON.stringify(body), timeoutMs: 15_000 },
  );
  if (!res.ok) {
    return { effected: false, method: "ms_defender:isolate", detail: `${path} API returned ${res.status} for machine ${machineId}`, connectorId: c.id, connectorName: c.name };
  }
  return { effected: true, method: "ms_defender:isolate", detail: `machine ${machineId} ${lift ? "released" : "isolated"}`, connectorId: c.id, connectorName: c.name };
}

// ── User disable effectors ────────────────────────────────────────────────────

/** Entra ID (Azure AD) — set accountEnabled=false (or true) via Graph. */
async function entraDisableUser(c: EdrCollector, upn: string, enable: boolean): Promise<EdrResponseResult> {
  const token = await azureToken(c, "https://graph.microsoft.com/.default");
  const auth = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
  const res = await safeFetchJson(
    `https://graph.microsoft.com/v1.0/users/${encodeURIComponent(upn)}`,
    { method: "PATCH", headers: auth, body: JSON.stringify({ accountEnabled: enable }), timeoutMs: 15_000 },
  );
  // Graph PATCH returns 204 No Content on success.
  if (!res.ok) {
    return { effected: false, method: "azure_entra:disable-user", detail: `Graph PATCH returned ${res.status} for ${upn}`, connectorId: c.id, connectorName: c.name };
  }
  return { effected: true, method: "azure_entra:disable-user", detail: `${upn} accountEnabled=${enable}`, connectorId: c.id, connectorName: c.name };
}

/** Okta — resolve login to user id, then suspend/unsuspend the lifecycle. */
async function oktaSuspendUser(c: EdrCollector, login: string, unsuspend: boolean): Promise<EdrResponseResult> {
  const baseUrl = c.baseUrl ?? "";
  if (!baseUrl) return { effected: false, method: "okta:suspend", detail: "Okta connector has no base_url", connectorId: c.id, connectorName: c.name };
  const auth = { Authorization: `SSWS ${c.apiToken ?? ""}`, Accept: "application/json" };
  // The login may already be the user id or a username/email — Okta's GET /users/{idOrLogin} accepts both.
  const lookup = await safeFetchJson(`${baseUrl}/api/v1/users/${encodeURIComponent(login)}`, { headers: auth, timeoutMs: 10_000 });
  if (!lookup.ok) {
    return { effected: false, method: "okta:suspend", detail: `no Okta user matched '${login}' (${lookup.status})`, connectorId: c.id, connectorName: c.name };
  }
  const userId = j(lookup)?.id;
  if (!userId) return { effected: false, method: "okta:suspend", detail: `Okta lookup for '${login}' returned no id`, connectorId: c.id, connectorName: c.name };
  const verb = unsuspend ? "unsuspend" : "suspend";
  const res = await safeFetchJson(
    `${baseUrl}/api/v1/users/${userId}/lifecycle/${verb}`,
    { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, timeoutMs: 15_000 },
  );
  if (!res.ok) {
    return { effected: false, method: "okta:suspend", detail: `${verb} API returned ${res.status} for ${userId}`, connectorId: c.id, connectorName: c.name };
  }
  return { effected: true, method: "okta:suspend", detail: `user ${userId} ${verb}ed`, connectorId: c.id, connectorName: c.name };
}

// ── Dispatcher ────────────────────────────────────────────────────────────────

/**
 * Attempt a containment action across every configured connector for the tenant
 * that can effect it. Returns the FIRST connector that actually effected the
 * change, or — if none did — a summary of what was tried (effected:false) so the
 * caller can fail loudly instead of reporting a phantom containment.
 *
 * `target` is a hostname or IP for host actions, a UPN/login for user actions.
 */
/**
 * A host target reaches vendor query languages by string splice (Defender
 * OData `computerDnsName eq '<host>'`, CrowdStrike FQL `hostname:'<host>'`)
 * and comes from the trigger log's `source` field on the auto path. Anything
 * that is not an IP address or an RFC-1123 hostname is refused BEFORE a filter
 * is built: `x' or id ne '` matched every machine and `*` every device, and
 * the first result got contained.
 */
const RFC1123_HOST = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
export function isValidHostTarget(host: string): boolean {
  if (typeof host !== "string" || host.length === 0 || host.length > 253) return false;
  if (isIP(host)) return true;
  return RFC1123_HOST.test(host);
}
const USER_TARGET = /^[A-Za-z0-9._@+\-\\]{1,256}$/;
export function isValidUserTarget(user: string): boolean {
  return typeof user === "string" && USER_TARGET.test(user);
}

export async function dispatchEdrResponse(
  tenantId: string,
  action: ContainmentAction,
  target: string,
): Promise<EdrResponseResult> {
  const isUser = action === "disable_user" || action === "unblock_user";
  if (isUser ? !isValidUserTarget(target) : !isValidHostTarget(target)) {
    return { effected: false, method: "edr", detail: `refused: '${String(target).slice(0, 80)}' is not a valid ${isUser ? "user principal" : "hostname or IP address"}` };
  }
  const wanted = isUser ? USER_EFFECTORS : HOST_EFFECTORS;
  let collectors: EdrCollector[];
  try {
    collectors = (await loadAllCollectors(tenantId)).filter(c => c.enabled && wanted.includes(c.platform));
  } catch (e: any) {
    return { effected: false, method: "edr", detail: `could not load connectors: ${e?.message ?? e}` };
  }
  if (collectors.length === 0) {
    return { effected: false, method: "edr", detail: `no ${isUser ? "identity" : "EDR"} connector configured for this tenant` };
  }

  const tried: string[] = [];
  for (const c of collectors) {
    try {
      let r: EdrResponseResult;
      const lift = action === "unisolate_host" || action === "unblock_user";
      switch (c.platform) {
        case "crowdstrike": r = await crowdstrikeContainHost(c, target, lift); break;
        case "sentinelone": r = await sentineloneDisconnectHost(c, target, lift); break;
        case "ms_defender": r = await defenderIsolateMachine(c, target, lift); break;
        case "azure_entra": r = await entraDisableUser(c, target, lift); break;
        case "okta": r = await oktaSuspendUser(c, target, lift); break;
        default: continue;
      }
      if (r.effected) {
        log.info(`containment effected via ${r.method}: ${r.detail}`, { tenantId, action, target });
        return r;
      }
      tried.push(`${c.platform}(${c.name}): ${r.detail}`);
    } catch (e: any) {
      tried.push(`${c.platform}(${c.name}): ${e?.message ?? e}`);
    }
  }
  return { effected: false, method: "edr", detail: `no connector effected it — ${tried.join("; ")}` };
}
