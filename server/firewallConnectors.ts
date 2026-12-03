/**
 * Perimeter Firewall Connectors — the network-side effector that completes
 * `block_ip`.
 *
 * ── Why this module exists ────────────────────────────────────────────────────
 * containmentDispatch.ts resolves block_ip against the endpoint agent's HOST
 * firewall (iptables/netsh). That is a real effect, but it only covers hosts
 * that run our agent. When a scanning/C2 address needs to be stopped at the
 * EDGE — the single most common SOAR action in any SOC — the dispatcher had
 * nothing to call and returned, honestly, "no network-firewall connector
 * configured". This module is that connector layer.
 *
 * ── Contract (identical to edrResponseActions.dispatchEdrResponse) ────────────
 * Every effector returns {effected, method, detail, connectorId?, connectorName?}
 * and `effected` is true ONLY when the DEVICE acknowledged the state change —
 * not when we merely sent a request. Where the vendor offers a cheap read-back
 * (PAN-OS `show object registered-ip`, FortiOS addrgrp GET, OPNsense
 * alias_util/list, pfSense alias GET, ASA object-group GET) we perform it and
 * base `effected` on what the device says its state IS, not on what our write
 * returned. A containment no-op must never look successful — that dishonesty is
 * the exact failure this codebase's SOAR audit was built to prevent.
 *
 * ── Mechanism per vendor (chosen to be commit-free / policy-safe) ─────────────
 *  - PAN-OS      : Dynamic Address Group registration via the User-ID XML API.
 *                  Registered IP + tag; NO candidate-config change, so NO commit
 *                  is required and no operator's pending config is ever pushed.
 *                  Editing security rules via the config API would do both.
 *  - FortiGate   : address object + membership in an address GROUP that an
 *                  EXISTING deny policy already references. We never create or
 *                  reorder policies — rule ordering is the operator's business.
 *  - OPNsense    : firewall alias (table) member add/delete + reconfigure.
 *  - pfSense     : the third-party REST API package's alias endpoints (pfSense
 *                  CE ships NO API — see the pfSense section for the honest
 *                  degradation path when the package is absent).
 *  - Cisco ASA   : network object-group member add/remove via the ASA REST API.
 *  - Cisco FMC   : network-group literal add/remove; FTD does not enforce until
 *                  a DEPLOYMENT runs, which this module refuses to paper over
 *                  (see fmcBlock — it reports effected:false unless the deploy
 *                  actually happened).
 *  - webhook     : operator-supplied URL + body template for home-grown
 *                  blocklists, RTBH triggers, cloud WAF/NACL automations.
 *
 * ── SSRF posture (read this before touching the transport) ────────────────────
 * Firewall MANAGEMENT interfaces almost always live on RFC1918 addresses, which
 * lib/ssrfGuard blocks by default and rightly so. This is the one legitimate
 * case for an exception, so it is implemented as an EXPLICIT, PER-CONNECTOR,
 * ADMIN-SET opt-in (`allow_private_ip`, DEFAULT FALSE) — never by flipping the
 * global EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS switch, which would silently
 * re-open every other integration (MISP, SOAR webhooks, cloud pollers, EDR) to
 * the internal network at once. See fwGuardedRequest / addressVerdict for the
 * exact rules and the residual-risk note.
 *
 * #StumpIndustriesLLC;)
 */

import os from "os";
import { readFileSync } from "fs";
import { isIP } from "net";
import type { LookupFunction } from "net";
import { lookup as dnsLookup } from "dns";
import { randomBytes, createHash } from "crypto";
import { request as httpsRequest } from "https";
import { request as httpRequest } from "http";
import { sql } from "drizzle-orm";
import { db, pool } from "./db";
import { createChildLogger } from "./logger";
import { encryptField, decryptField, isEncrypted } from "./security";
import { safeFetchJson, isPrivateHost, isMetadataHost, clusterCidrAllows } from "./lib/ssrfGuard";
import { maskedFieldError, maskedConfigKey } from "./lib/secretMask";
import { credentialMustBeReentered, movedDestination, bagCredentials } from "./lib/credentialDestination";
import { ValidationError } from "./lib/validationError";
import { encryptExtraConfig, decryptExtraConfig, EXTRA_CONFIG_SECRET_KEY_RE } from "./edrCollectors";

const log = createChildLogger("firewall-connectors");

// ── Types ─────────────────────────────────────────────────────────────────────

export type FirewallVendor =
  | "panos"       // Palo Alto Networks PAN-OS / Panorama
  | "fortigate"   // Fortinet FortiOS REST API v2
  | "opnsense"    // OPNsense firewall alias API
  | "pfsense"     // pfSense + REST API package
  | "cisco_asa"   // Cisco ASA REST API
  | "cisco_fmc"   // Cisco Secure Firewall Management Center (FTD)
  | "webhook";    // generic operator-supplied endpoint

export const FIREWALL_VENDORS: FirewallVendor[] = [
  "panos", "fortigate", "opnsense", "pfsense", "cisco_asa", "cisco_fmc", "webhook",
];

export interface FirewallConnector {
  id: string;
  tenantId: string;
  name: string;
  vendor: FirewallVendor;
  /** Scheme + host(+port) of the management interface, e.g. https://10.0.0.1:4443 */
  baseUrl: string | null;
  /** PAN-OS API key / FortiOS access token / OPNsense key / pfSense key / webhook bearer. Encrypted at rest. */
  apiKey: string | null;
  /** OPNsense API secret (the `secret` half of key:secret). Encrypted at rest. */
  apiSecret: string | null;
  /** ASA / FMC / pfSense-local / PAN-OS keygen username. Not a secret; stored plaintext (mirrors edr_collectors.client_id). */
  username: string | null;
  /** Password for the above. Encrypted at rest. */
  password: string | null;
  /**
   * The single operator-provisioned object this connector writes into:
   * PAN-OS registered-IP TAG, FortiGate address GROUP, OPNsense/pfSense ALIAS,
   * ASA/FMC network object-GROUP. It must already be referenced by a deny rule
   * — we add members, we never author policy.
   */
  objectName: string | null;
  extraConfig: Record<string, string>;
  enabled: boolean;
  /** Verify the management interface's TLS certificate. Default TRUE. */
  verifyTls: boolean;
  /** Explicit admin opt-in to reach an RFC1918/ULA management address. Default FALSE. */
  allowPrivateIp: boolean;
  /** Dispatch order; lower runs first. */
  priority: number;
  lastUsedAt: Date | null;
  lastError: string | null;
  blocksEffected: number;
  createdAt: Date;
}

/**
 * Result of one effector attempt. Structurally IDENTICAL to
 * edrResponseActions.EdrResponseResult so containmentDispatch can consume both
 * through the same branch.
 */
export interface FirewallActionResult {
  /** True ONLY when the device acknowledged (ideally: read back) the change. */
  effected: boolean;
  /** e.g. "panos:dag-register", "fortigate:addrgrp", "firewall" for the summary. */
  method: string;
  detail: string;
  connectorId?: string;
  connectorName?: string;
}

export interface FirewallDispatchOptions {
  reason?: string;
  /** true = remove the block (unregister/remove member) instead of adding it. */
  unblock?: boolean;
  requestedBy?: string | null;
}

export interface FirewallTestResult {
  success: boolean;
  vendor: FirewallVendor;
  message: string;
  latencyMs: number;
}

// ── Schema (runtime-ensured; shared/schema.ts is not ours to edit) ────────────

const CREATE_TABLE_SQL = `
  CREATE TABLE IF NOT EXISTS firewall_connectors (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        TEXT NOT NULL,
    name             TEXT NOT NULL,
    vendor           TEXT NOT NULL,
    base_url         TEXT,
    api_key          TEXT,
    api_secret       TEXT,
    username         TEXT,
    password         TEXT,
    object_name      TEXT,
    extra_config     JSONB DEFAULT '{}',
    enabled          BOOLEAN DEFAULT true,
    verify_tls       BOOLEAN DEFAULT true,
    allow_private_ip BOOLEAN DEFAULT false,
    priority         INT DEFAULT 100,
    last_used_at     TIMESTAMPTZ,
    last_error       TEXT,
    blocks_effected  BIGINT DEFAULT 0,
    created_at       TIMESTAMPTZ DEFAULT now()
  );
`;

// Additive ALTERs so an older table (created before a column existed) is brought
// forward rather than silently missing a security-relevant column — a connector
// row without allow_private_ip must READ as false, not as NULL/undefined.
const ALTER_SQL = [
  `ALTER TABLE firewall_connectors ADD COLUMN IF NOT EXISTS allow_private_ip BOOLEAN DEFAULT false`,
  `ALTER TABLE firewall_connectors ADD COLUMN IF NOT EXISTS verify_tls BOOLEAN DEFAULT true`,
  `ALTER TABLE firewall_connectors ADD COLUMN IF NOT EXISTS priority INT DEFAULT 100`,
  `ALTER TABLE firewall_connectors ADD COLUMN IF NOT EXISTS blocks_effected BIGINT DEFAULT 0`,
  `ALTER TABLE firewall_connectors ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ`,
  `CREATE INDEX IF NOT EXISTS idx_firewall_connectors_tenant ON firewall_connectors(tenant_id)`,
];

// Lazily ensured ONCE per process. This module has no startup hook (there is
// nothing to schedule — it is called on demand by SOAR), so every public entry
// point awaits this instead. The promise is cached so N concurrent block_ip
// dispatches do not each issue DDL.
let _schemaReady: Promise<void> | null = null;
function ensureSchema(): Promise<void> {
  if (!_schemaReady) {
    _schemaReady = (async () => {
      await db.execute(sql.raw(CREATE_TABLE_SQL));
      for (const stmt of ALTER_SQL) {
        try { await db.execute(sql.raw(stmt)); } catch (e: any) {
          log.warn(`firewall_connectors migration step failed: ${e?.message ?? e}`);
        }
      }
    })().catch((err: any) => {
      // Do NOT cache a rejected promise: a transient DB outage at first use must
      // not permanently disable the perimeter effector for the process lifetime.
      _schemaReady = null;
      throw err;
    });
  }
  return _schemaReady;
}

// ── Row mapping / credential handling ────────────────────────────────────────

function safeDecrypt(value: string | null | undefined): string | null {
  if (!value) return null;
  try {
    return isEncrypted(value) ? decryptField(value) : value;
  } catch {
    // Key rotation: return as-is rather than throwing, mirroring edrCollectors.
    // The vendor call will then fail with an auth error the operator can see,
    // which is far better than a 500 that hides the whole connector list.
    return value;
  }
}

function rowToConnector(row: Record<string, unknown>): FirewallConnector {
  const vendor = String(row.vendor ?? "") as FirewallVendor;
  return {
    id: row.id as string,
    tenantId: row.tenant_id as string,
    name: (row.name as string) ?? "",
    vendor,
    baseUrl: (row.base_url as string | null) ?? null,
    apiKey: safeDecrypt(row.api_key as string | null),
    apiSecret: safeDecrypt(row.api_secret as string | null),
    username: (row.username as string | null) ?? null,
    password: safeDecrypt(row.password as string | null),
    objectName: (row.object_name as string | null) ?? null,
    extraConfig: decryptExtraConfig(row.extra_config as Record<string, string> | null),
    enabled: Boolean(row.enabled),
    // Both of these must FAIL SAFE on a NULL column: TLS verification stays ON
    // and the private-address exception stays OFF unless the row says otherwise.
    verifyTls: row.verify_tls === null || row.verify_tls === undefined ? true : Boolean(row.verify_tls),
    allowPrivateIp: Boolean(row.allow_private_ip),
    priority: Number(row.priority ?? 100),
    lastUsedAt: row.last_used_at ? new Date(row.last_used_at as string) : null,
    lastError: (row.last_error as string | null) ?? null,
    blocksEffected: Number(row.blocks_effected ?? 0),
    createdAt: row.created_at ? new Date(row.created_at as string) : new Date(),
  };
}

function rowsOf(result: unknown): Record<string, unknown>[] {
  const r = result as any;
  return Array.isArray(r) ? r : (r?.rows ?? []);
}

/** Mask used in API responses. Exported so routes.ts cannot drift from it. */
export const FIREWALL_MASK = "***";

/**
 * Strip every credential from a connector before it leaves the server.
 * The GET routes are not admin-gated in this codebase's convention, so a
 * connector row echoed verbatim would hand any tenant user the firewall's API
 * key — i.e. full control of the perimeter. Mask the dedicated secret columns
 * AND the secret-ish keys inside extraConfig (same key set as the at-rest
 * encryption, imported rather than re-declared so the two cannot drift; a key
 * masked in responses but stored in cleartext is the worst of both worlds).
 */
export function maskFirewallConnector(c: FirewallConnector): Record<string, unknown> {
  const extra = c.extraConfig && typeof c.extraConfig === "object"
    ? Object.fromEntries(Object.entries(c.extraConfig).map(([k, v]) =>
        [k, EXTRA_CONFIG_SECRET_KEY_RE.test(k) && v != null && v !== "" ? FIREWALL_MASK : v]))
    : {};
  return {
    ...c,
    apiKey: c.apiKey ? FIREWALL_MASK : null,
    apiSecret: c.apiSecret ? FIREWALL_MASK : null,
    password: c.password ? FIREWALL_MASK : null,
    extraConfig: extra,
  };
}

/**
 * PUT round-trip helper: the UI receives "***" for every stored secret, so a
 * naive save would write the literal "***" back and destroy the credential
 * (this exact bug is why routes.ts has unmaskExtraConfigInto for EDR). Replace
 * any incoming mask with the stored value before persisting.
 */
export function unmaskFirewallSecrets(
  incoming: Record<string, any>,
  stored: FirewallConnector,
): void {
  if (!incoming || typeof incoming !== "object") return;
  if (incoming.apiKey === FIREWALL_MASK) incoming.apiKey = stored.apiKey;
  if (incoming.apiSecret === FIREWALL_MASK) incoming.apiSecret = stored.apiSecret;
  if (incoming.password === FIREWALL_MASK) incoming.password = stored.password;
  const e = incoming.extraConfig;
  if (e && typeof e === "object" && !Array.isArray(e)) {
    for (const k of Object.keys(e)) {
      if (e[k] === FIREWALL_MASK) e[k] = stored.extraConfig?.[k];
    }
  }
}

/**
 * Scrub anything credential-shaped out of a string before it is persisted to
 * last_error or logged. Vendor errors love to echo the request (PAN-OS puts the
 * whole query string in its <msg>), and last_error is readable by any tenant
 * user through the connector list.
 */
function redactSecrets(msg: string): string {
  return String(msg)
    .replace(/([?&](?:key|access_token|api_key|apikey|password)=)[^&\s"'<>]+/gi, "$1[REDACTED]")
    .replace(/\b(Bearer|ApiToken|SSWS|Basic)\s+[A-Za-z0-9._\-+/=]+/g, "$1 [REDACTED]")
    .replace(/\b(api[_-]?key|secret|password|token)\b\s*[:=]\s*\S+/gi, "$1=[REDACTED]")
    .slice(0, 2000);
}

// ── IP canonicalization + block-target guardrails ────────────────────────────
//
// Mirrors the spirit of agent/exsiem-actions.js checkGuardrails(): the agent
// refuses to block loopback, the SIEM server IP, the default gateway, or one of
// its own addresses, because each of those turns a containment action into a
// self-inflicted outage. The perimeter version of that mistake is worse: it
// takes out the whole site, not one endpoint, and the operator's remote access
// to the firewall may be the very thing they just blocked.

/** Fully expand an IPv6 literal to 8 zero-padded groups so string compares are sound. */
function expandIpv6(ip: string): string | null {
  let s = ip.toLowerCase().replace(/^\[|\]$/g, "");
  const pct = s.indexOf("%");
  if (pct >= 0) s = s.slice(0, pct); // strip zone id (fe80::1%eth0)
  if (isIP(s) !== 6) return null;
  // Embedded IPv4 tail (::ffff:1.2.3.4, 64:ff9b::1.2.3.4) → two hex groups.
  const v4m = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(s);
  if (v4m) {
    const o = v4m[1].split(".").map(Number);
    const hi = (((o[0] << 8) | o[1]) >>> 0).toString(16);
    const lo = (((o[2] << 8) | o[3]) >>> 0).toString(16);
    s = s.slice(0, v4m.index) + hi + ":" + lo;
  }
  const dbl = s.indexOf("::");
  let groups: string[];
  if (dbl < 0) {
    groups = s.split(":");
  } else {
    const head = s.slice(0, dbl).split(":").filter((x) => x !== "");
    const tail = s.slice(dbl + 2).split(":").filter((x) => x !== "");
    const fill = 8 - head.length - tail.length;
    if (fill < 0) return null;
    groups = [...head, ...new Array(fill).fill("0"), ...tail];
  }
  if (groups.length !== 8) return null;
  return groups.map((g) => g.padStart(4, "0")).join(":");
}

/**
 * Canonical comparable form: dotted-quad for IPv4 (including IPv4-mapped IPv6,
 * which is unwrapped so `::ffff:127.0.0.1` cannot slip past a `127.` check),
 * fully-expanded lowercase for IPv6. Returns null for anything that is not an IP.
 */
export function canonicalIp(raw: string): string | null {
  const s = String(raw ?? "").trim().replace(/^\[|\]$/g, "");
  const kind = isIP(s.split("%")[0]);
  // Strip the zone id here too: returning "1.2.3.4%eth0" verbatim would hand a
  // non-address string to every equality check downstream (siemOwnAddresses,
  // addressVerdict), so a scoped literal could dodge a guard by never matching.
  if (kind === 4) return s.split("%")[0];
  if (kind !== 6) return null;
  const exp = expandIpv6(s);
  if (!exp) return null;
  // ::ffff:a.b.c.d → the IPv4 it really is.
  if (exp.startsWith("0000:0000:0000:0000:0000:ffff:")) {
    const [hi, lo] = exp.split(":").slice(6);
    const h = parseInt(hi, 16), l = parseInt(lo, 16);
    return `${(h >> 8) & 0xff}.${h & 0xff}.${(l >> 8) & 0xff}.${l & 0xff}`;
  }
  return exp;
}

/**
 * The form we put ON THE WIRE and show to humans: RFC 5952 compressed for IPv6
 * ("2001:db8::1"), unchanged for IPv4.
 *
 * canonicalIp deliberately EXPANDS IPv6 so string equality is sound internally,
 * but that expanded form must not be what we send to a device. Every appliance
 * here normalizes an address on ingest and hands back its own compressed form,
 * so sending the 39-character expanded literal made two things go wrong:
 * OPNsense's alias_util list is filtered server-side by `searchPhrase`, and the
 * expanded string matches no row the device will ever return (a successful add
 * then read back as "not present" → a truthful block reported as a failure);
 * and FortiGate object names embedded the expanded form, so an unblock issued
 * after any change in representation would look for a name that is not there.
 */
export function compactIp(raw: string): string {
  const c = canonicalIp(raw);
  if (!c) return String(raw ?? "").trim();
  if (isIP(c) === 4) return c;
  const groups = c.split(":").map((g) => g.replace(/^0+(?=[0-9a-f])/, ""));
  // Longest run of all-zero groups (>= 2) collapses to "::" — first run wins on
  // a tie, which is what RFC 5952 requires.
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < groups.length; i++) {
    if (groups[i] === "0") {
      if (curStart < 0) { curStart = i; curLen = 1; } else { curLen++; }
      if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
    } else {
      curStart = -1; curLen = 0;
    }
  }
  if (bestLen < 2) return groups.join(":");
  return `${groups.slice(0, bestStart).join(":")}::${groups.slice(bestStart + bestLen).join(":")}`;
}

/**
 * Address equality as the DEVICE means it, not as JavaScript means it.
 *
 * Every vendor read-back compares what we asked for against what the appliance
 * says it stored, and appliances re-render addresses: "2001:0db8:...:0001" comes
 * back as "2001:db8::1", and pf tables render a host entry as "203.0.113.5/32".
 * A raw === compare therefore produced two distinct wrong answers, and the
 * unblock one is a FALSE SUCCESS rather than a false failure: `has` computed
 * false for an IPv6 address that IS in the group, so the connector returned
 * effected:true with "was not a member — already unblocked" while the address
 * stayed blocked on the perimeter. That is precisely the lie this module exists
 * to prevent, so all membership tests go through here.
 */
function sameIp(a: unknown, b: unknown): boolean {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const strip = (s: string) => s.trim().replace(/^\[|\]$/g, "").replace(/\/(?:32|128)$/, "");
  const x = strip(a), y = strip(b);
  if (!x || !y) return false;
  if (x === y) return true;
  const cx = canonicalIp(x), cy = canonicalIp(y);
  return cx !== null && cy !== null && cx === cy;
}

function isPrivateTarget(ip: string): boolean {
  // Reuse the guard's own definition so "private" means one thing in this
  // process. isPrivateHost also covers CGNAT, ULA and link-local.
  //
  // Both spellings are tested because lib/ssrfGuard matches on the COMPRESSED
  // textual form while canonicalIp expands IPv6: "::" canonicalizes to
  // "0000:…:0000", which isPrivateHost does not recognise, so an expanded-only
  // test would classify it as a public routable target.
  return isPrivateHost(ip) || isPrivateHost(compactIp(ip));
}

/** This host's own addresses + the SIEM manager address, canonicalized. */
function siemOwnAddresses(): Set<string> {
  const out = new Set<string>();
  try {
    for (const list of Object.values(os.networkInterfaces())) {
      for (const a of list ?? []) {
        const c = a?.address ? canonicalIp(a.address) : null;
        if (c) out.add(c);
      }
    }
  } catch { /* container without netlink access — fall through to the other sources */ }
  const mgr = (process.env.MANAGER_IP ?? "").trim();
  const mgrC = mgr ? canonicalIp(mgr) : null;
  if (mgrC) out.add(mgrC);
  const mgrUrl = (process.env.EXSIEM_MANAGER_URL ?? "").trim();
  if (mgrUrl) {
    try {
      const h = new URL(mgrUrl).hostname.replace(/^\[|\]$/g, "");
      const c = canonicalIp(h);
      if (c) out.add(c);
    } catch { /* not a URL — ignore */ }
  }
  return out;
}

/**
 * Default gateway of the SIEM host, read from /proc/net/route (Linux). Blocking
 * it at the perimeter is the classic "the SOC blocked its own transit" outage.
 * Cached — the routing table does not change often, and a miss here only costs
 * us one guardrail, never a false refusal.
 */
let _gatewayCache: { at: number; ips: string[] } | null = null;
function defaultGateways(): string[] {
  const now = Date.now();
  if (_gatewayCache && now - _gatewayCache.at < 300_000) return _gatewayCache.ips;
  const ips: string[] = [];
  try {
    const txt = readFileSync("/proc/net/route", "utf8");
    for (const line of txt.split("\n").slice(1)) {
      const f = line.trim().split(/\s+/);
      if (f.length < 3) continue;
      if (f[1] !== "00000000") continue; // not the default route
      const hex = f[2];
      if (!/^[0-9A-Fa-f]{8}$/.test(hex) || hex === "00000000") continue;
      // /proc/net/route stores the address little-endian.
      const b = [hex.slice(6, 8), hex.slice(4, 6), hex.slice(2, 4), hex.slice(0, 2)].map((h) => parseInt(h, 16));
      ips.push(b.join("."));
    }
  } catch { /* non-Linux or no procfs — the other guardrails still apply */ }
  // NOTE: the IPv6 default gateway (/proc/net/ipv6_route) is deliberately not
  // parsed: its format is fragile across kernels and a wrong parse would produce
  // a bogus REFUSAL (blocking a legitimate target). The IPv4 case is what
  // matters for the accident this guard prevents.
  _gatewayCache = { at: now, ips };
  return ips;
}

export interface BlockTargetVerdict {
  ok: boolean;
  /** Canonical form of the address, present when ok. */
  ip?: string;
  /** Whether the (valid) target is in a private/CGNAT/ULA range. */
  isPrivate?: boolean;
  reason?: string;
}

/**
 * Validate an IP the SOAR engine wants blocked, and REFUSE the catastrophic
 * ones. `unblock` relaxes the safety refusals (removing a block can never take
 * a network down; if a bad address somehow got installed, we must be able to
 * take it back out) but never the syntactic ones.
 */
export function checkBlockTarget(raw: unknown, opts: { unblock?: boolean } = {}): BlockTargetVerdict {
  if (typeof raw !== "string" || raw.trim() === "") {
    return { ok: false, reason: "target is empty or not a string" };
  }
  const s = raw.trim();
  if (s.length > 45) return { ok: false, reason: "target is too long to be an IP address" };
  // A CIDR is refused OUTRIGHT rather than "helpfully" interpreted. Every one of
  // these APIs would happily install a /0 or /8, and an alert field carrying
  // "0.0.0.0/0" (or a mis-parsed log line) would then black-hole the internet at
  // the perimeter. If an operator genuinely wants a range blocked they do it in
  // the firewall, deliberately, with change control.
  if (s.includes("/")) {
    return { ok: false, reason: `refusing a CIDR/range target '${s}' — only a single host address may be auto-blocked (0.0.0.0/0 would black-hole all traffic)` };
  }
  if (/[%\s,;]/.test(s)) {
    return { ok: false, reason: `target '${s}' contains a zone id, whitespace or separator — pass exactly one bare IP` };
  }
  const ip = canonicalIp(s);
  if (!ip) return { ok: false, reason: `'${s}' is not a valid IPv4/IPv6 address` };

  const v4 = isIP(ip) === 4;
  const isPrivate = isPrivateTarget(ip);
  if (opts.unblock) return { ok: true, ip, isPrivate };

  // ── Catastrophic targets: always refused ──────────────────────────────────
  if (ip === "0.0.0.0" || ip === "0000:0000:0000:0000:0000:0000:0000:0000") {
    return { ok: false, reason: "refusing to block the unspecified address (0.0.0.0 / :: means 'any address')" };
  }
  if (v4 ? /^127\./.test(ip) : ip === "0000:0000:0000:0000:0000:0000:0000:0001") {
    return { ok: false, reason: "refusing to block loopback" };
  }
  if (v4 && ip === "255.255.255.255") {
    return { ok: false, reason: "refusing to block the broadcast address" };
  }
  if (v4 ? Number(ip.split(".")[0]) >= 224 : ip.startsWith("ff")) {
    // 224.0.0.0/4 + ff00::/8 — multicast/reserved. Blocking these breaks
    // routing protocols, mDNS/SSDP and IPv6 neighbor discovery.
    return { ok: false, reason: "refusing to block a multicast/reserved address" };
  }
  if (v4 ? /^169\.254\./.test(ip) : /^fe[89ab]/.test(ip)) {
    // Includes 169.254.169.254 — blocking cloud instance metadata bricks the
    // instance's own credential/identity plumbing.
    return { ok: false, reason: "refusing to block a link-local address (169.254.0.0/16 / fe80::/10, incl. cloud metadata)" };
  }
  if (siemOwnAddresses().has(ip)) {
    return { ok: false, reason: `refusing to block ${ip} — it is one of the SIEM's own addresses (would sever agents, ingest and the console)` };
  }
  if (v4 && defaultGateways().includes(ip)) {
    return { ok: false, reason: `refusing to block ${ip} — it is this host's default gateway` };
  }
  return { ok: true, ip, isPrivate };
}

// ── Object-name validation ───────────────────────────────────────────────────
//
// objectName is operator-supplied and lands in an XML attribute (PAN-OS), a URL
// path segment (OPNsense/FortiGate/ASA) and a JSON body. It is escaped/encoded
// at each of those, but a name is a name: constrain the charset up front so a
// pasted value carrying quotes, angle brackets or a path traversal can never
// reach a device in the first place.
const OBJECT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._\- ]{0,62}$/;
function requireObjectName(cfg: FirewallConnector, what: string): string {
  const n = (cfg.objectName ?? "").trim();
  if (!n) throw new Error(`connector '${cfg.name}' has no ${what} configured`);
  if (!OBJECT_NAME_RE.test(n)) {
    throw new Error(`${what} '${n}' is not a valid object name (letters, digits, . _ - space; max 63 chars)`);
  }
  return n;
}

function requireBaseUrl(cfg: FirewallConnector): string {
  const b = (cfg.baseUrl ?? "").trim().replace(/\/+$/, "");
  if (!b) throw new Error(`connector '${cfg.name}' has no base URL`);
  return b;
}

// ── Transport ────────────────────────────────────────────────────────────────

interface FwHttpOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxBytes?: number;
}

interface FwHttpResponse {
  ok: boolean;
  status: number;
  statusText: string;
  text: string;
  headers: Record<string, string>;
  json<T = any>(): T | null;
}

function makeResponse(status: number, statusText: string, text: string, headers: Record<string, string>): FwHttpResponse {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText,
    text,
    headers,
    json<T = any>(): T | null {
      try { return JSON.parse(text) as T; } catch { return null; }
    },
  };
}

/**
 * Does this connector need the LOCAL transport (below) rather than the shared,
 * audited safeFetchJson?
 *
 * Only three things can require it, and all three are explicit admin choices:
 * reaching a private management address, turning off certificate verification,
 * or pinning a private CA. Every other connector — the secure default — goes
 * through lib/ssrfGuard.safeFetchJson exactly like the EDR effectors do, so the
 * common path stays on the shared implementation.
 */
function needsLocalTransport(cfg: FirewallConnector): boolean {
  return cfg.allowPrivateIp || cfg.verifyTls === false || !!cfg.extraConfig?.caCertPem;
}

/**
 * Per-address SSRF verdict for THIS connector.
 *
 * Why an exception exists at all: a firewall management interface is, by
 * near-universal design, on an RFC1918 address. The global guard blocks that,
 * and it must keep blocking it for every integration whose URL can be influenced
 * by ingested content. What makes this case different is provenance: the address
 * comes from a connector row that only an ADMIN can write, it is a device the
 * operator physically owns, and nothing in an alert/log can steer it — the IP we
 * *block* is attacker-influenced, the IP we *connect to* never is.
 *
 * Residual risk, stated plainly: an admin who enables allow_private_ip on a
 * connector (most sharply, a `webhook` connector, whose URL is free-form) turns
 * that one connector into a request-forger against their own internal network.
 * The mitigations that remain in force regardless:
 *   - cloud metadata / link-local is ALWAYS refused (isMetadataHost);
 *   - loopback and the unspecified address are ALWAYS refused, so the SIEM's own
 *     admin surfaces (its API on 127.0.0.1, ClickHouse, an unauthenticated
 *     sidecar) stay unreachable even with the opt-in on;
 *   - if EXSIEM_CLUSTER_PRIVATE_CIDRS is set, the private address must ALSO fall
 *     inside those operator-declared ranges — a second, org-wide narrowing;
 *   - redirects are never followed (a 3xx to 169.254.169.254 is the classic
 *     bypass), and the response body is never echoed back to the API caller —
 *     only a status/summary line;
 *   - the check runs at CONNECT time on the address the socket actually uses,
 *     so DNS rebinding cannot swing a validated name to a new address.
 * The global guard itself is never weakened: this decision is scoped to one
 * request on one connector.
 */
const V6_UNSPECIFIED = "0000:0000:0000:0000:0000:0000:0000:0000";
const V6_LOOPBACK = "0000:0000:0000:0000:0000:0000:0000:0001";

function addressVerdict(cfg: FirewallConnector, addr: string): { allowed: boolean; reason?: string } {
  // BOTH forms are tested against the shared guard, and that is load-bearing, not
  // belt-and-braces. lib/ssrfGuard's predicates are written against the COMPRESSED
  // textual forms ("::", "::1", "::ffff:…"), while canonicalIp deliberately EXPANDS
  // IPv6 — so feeding it only the canonical form silently disarmed those checks.
  // `http://[::]/` was the live bypass: isPrivateHost("0000:…:0000") is false, the
  // explicit loopback line below only listed ::1, and "::" is an IP literal so the
  // connect-time lookup never fires to catch it — an allow_private_ip connector
  // could therefore reach the SIEM's own loopback services, exactly what the
  // comment above promises is impossible. Test raw AND canonical, and name the
  // unspecified address explicitly in both spellings.
  const raw = String(addr ?? "").trim().replace(/^\[|\]$/g, "").split("%")[0];
  const ip = canonicalIp(raw) ?? raw;
  if (isMetadataHost(raw) || isMetadataHost(ip)) {
    return { allowed: false, reason: `${addr} is a cloud metadata / link-local address` };
  }
  const loopbackOrAny =
    ip === "0.0.0.0" || raw === "0.0.0.0" ||
    /^127\./.test(ip) || /^127\./.test(raw) ||
    ip === V6_LOOPBACK || ip === V6_UNSPECIFIED ||
    raw === "::1" || raw === "::";
  if (loopbackOrAny) {
    return { allowed: false, reason: `${addr} is loopback/unspecified — a firewall management interface is never on the SIEM's own loopback; if you are tunnelling to the device, bind the tunnel to a LAN address` };
  }
  if (!isPrivateHost(ip) && !isPrivateHost(raw)) return { allowed: true };
  if (!cfg.allowPrivateIp) {
    return { allowed: false, reason: `${addr} is a private address and this connector does not have the explicit 'allow private management IP' opt-in enabled` };
  }
  const declared = (process.env.EXSIEM_CLUSTER_PRIVATE_CIDRS ?? "").trim();
  if (declared && !clusterCidrAllows(ip)) {
    return { allowed: false, reason: `${addr} is outside the operator-declared private ranges (EXSIEM_CLUSTER_PRIVATE_CIDRS=${declared})` };
  }
  return { allowed: true };
}

const _tlsWarned = new Set<string>();

/**
 * Local guarded request, used ONLY by connectors that took one of the explicit
 * exceptions above. Same contract as safeFetchJson: the guard IS the socket's
 * resolver (so the connected IP is the checked IP), redirects are never
 * followed, the body is capped, and a literal-IP host is checked directly
 * because `lookup` never fires for one.
 */
function fwGuardedRequest(cfg: FirewallConnector, rawUrl: string, opts: FwHttpOptions = {}): Promise<FwHttpResponse> {
  return new Promise<FwHttpResponse>((resolve, reject) => {
    let url: URL;
    try { url = new URL(rawUrl); } catch { return reject(new Error(`invalid URL '${rawUrl}'`)); }
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      return reject(new Error("only http(s) URLs are allowed"));
    }
    const literal = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    const literalIsIp = isIP(literal.split("%")[0]) !== 0;

    // Plain HTTP puts the firewall's API key — i.e. control of the perimeter —
    // on the wire in cleartext. It is a defensible choice on an out-of-band
    // management segment (plenty of appliances ship only a self-signed cert and
    // operators turn TLS off entirely), and an indefensible one across the
    // internet. So: cleartext is permitted ONLY toward an address the guard
    // classifies as private, on a connector whose admin explicitly declared it
    // reaches a private management address — and never silently.
    const cleartext = url.protocol === "http:";
    if (cleartext && !cfg.allowPrivateIp && !(literalIsIp && isPrivateHost(literal))) {
      return reject(new Error("refusing plain HTTP: the firewall API credential would cross the network in cleartext. Use https, or enable the private-management-IP opt-in if this is an out-of-band management segment"));
    }
    /**
     * One verdict function for both the literal-host check and the connect-time
     * resolution. `cleartext` additionally forbids a PUBLIC destination, so an
     * http:// URL on a private-opt-in connector cannot be pointed (or rebound)
     * at an internet host and leak the credential.
     */
    const checkAddress = (addr: string): string | null => {
      const v = addressVerdict(cfg, addr);
      if (!v.allowed) return v.reason ?? `${addr} is not an allowed destination`;
      if (cleartext && !isPrivateTarget(canonicalIp(addr) ?? addr)) {
        return `${addr} is a public address and this connector uses plain HTTP — refusing to send the credential in cleartext over the internet`;
      }
      return null;
    };

    if (literalIsIp) {
      const why = checkAddress(literal);
      if (why) return reject(new Error(`SSRF blocked: ${why}`));
    }
    // Warned only AFTER the destination survives the address check, so a request
    // we are about to refuse anyway does not also emit a scary credential-leak
    // warning about a connection that never happens.
    if (cleartext && !_tlsWarned.has(`http:${cfg.id}`)) {
      _tlsWarned.add(`http:${cfg.id}`);
      log.warn(`firewall connector '${cfg.name}' uses plain HTTP to ${literal} — the API credential is sent in cleartext on that segment`);
    }

    const guardedLookup: LookupFunction = (hostname, options, callback) => {
      (dnsLookup as any)(hostname, options, (err: any, address: any, family: any) => {
        if (err) return (callback as any)(err, address, family);
        if (Array.isArray(address)) {
          for (const a of address) {
            const why = checkAddress(a.address);
            if (why) return (callback as any)(new Error(`SSRF blocked: ${hostname} resolved to ${why}`));
          }
          return (callback as any)(null, address as any);
        }
        const why = checkAddress(address);
        if (why) return (callback as any)(new Error(`SSRF blocked: ${hostname} resolved to ${why}`));
        return (callback as any)(null, address, family);
      });
    };

    const { method = "GET", headers = {}, body, timeoutMs = 20_000, maxBytes = 4 * 1024 * 1024 } = opts;
    const isHttps = url.protocol === "https:";
    const doRequest = isHttps ? httpsRequest : httpRequest;

    // A private CA (extraConfig.caCertPem) is STRICTLY BETTER than verify_tls
    // false: the appliance's self-signed cert is trusted, everything else is
    // still rejected, and an on-path attacker between the SIEM and the firewall
    // cannot impersonate it. When it is present we keep verification ON even if
    // the operator also (redundantly) unticked verify_tls.
    const caPem = cfg.extraConfig?.caCertPem;
    const rejectUnauthorized = caPem ? true : cfg.verifyTls !== false;
    if (!rejectUnauthorized && !_tlsWarned.has(cfg.id)) {
      _tlsWarned.add(cfg.id);
      log.warn(`firewall connector '${cfg.name}' (${cfg.vendor}) has TLS verification DISABLED — the management session can be intercepted. Supply extraConfig.caCertPem with the appliance certificate instead.`);
    }

    const req = doRequest(
      url,
      {
        method,
        headers,
        // agent:false gives this request its own one-off connection with these
        // exact TLS options. Sharing the global agent could hand a pooled socket
        // negotiated for a verify_tls=false connector to a strict one on the
        // same host:port — the `lookup` function is not part of the agent's
        // socket-pool key, so pooling is the one place this guard could leak.
        agent: false,
        ...(isHttps ? { rejectUnauthorized, ...(caPem ? { ca: caPem } : {}) } : {}),
        lookup: guardedLookup,
      } as any,
      (res) => {
        const status = res.statusCode ?? 0;
        const resHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          resHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
        }
        if (status >= 300 && status < 400) {
          // Never follow: a redirect to an internal/metadata address is the
          // classic way around a connect-time host guard.
          res.resume();
          return resolve(makeResponse(status, res.statusMessage ?? "Redirect", "", resHeaders));
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (c: Buffer) => {
          total += c.length;
          if (total > maxBytes) { req.destroy(new Error("response body exceeds cap")); return; }
          chunks.push(c);
        });
        res.on("end", () => resolve(makeResponse(status, res.statusMessage ?? "", Buffer.concat(chunks).toString("utf8"), resHeaders)));
        res.on("error", reject);
      },
    );
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`request timed out (${timeoutMs}ms)`)));
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

/**
 * Single request entry point for every effector below.
 *
 * Content-Length is set here for every request that carries a body, and that is
 * NOT cosmetic: Node's http client falls back to `Transfer-Encoding: chunked`
 * when the length is unknown, and a large share of appliance management stacks
 * reject a chunked request body outright — pfSense's API runs on lighttpd+PHP,
 * which answers 400 Bad Request; PAN-OS's multipart upload and several FortiOS
 * builds are similarly unhappy. Found end-to-end against a mock device (the
 * pfSense DELETE returned 400 with chunked and 200 with a length header), never
 * by reading the code. A caller-supplied Content-Length/Transfer-Encoding wins.
 */
async function fwRequest(cfg: FirewallConnector, rawUrl: string, opts: FwHttpOptions = {}): Promise<FwHttpResponse> {
  if (opts.body != null && opts.body !== "") {
    const hdrs = opts.headers ?? {};
    const hasLen = Object.keys(hdrs).some((k) => /^(content-length|transfer-encoding)$/i.test(k));
    if (!hasLen) opts = { ...opts, headers: { ...hdrs, "Content-Length": String(Buffer.byteLength(opts.body, "utf8")) } };
  }
  if (needsLocalTransport(cfg)) return fwGuardedRequest(cfg, rawUrl, opts);
  const r = await safeFetchJson(rawUrl, {
    method: opts.method,
    headers: opts.headers,
    body: opts.body,
    timeoutMs: opts.timeoutMs ?? 20_000,
    maxBytes: opts.maxBytes ?? 4 * 1024 * 1024,
  });
  // safeFetchJson's json()/text() throw for a redirect result; normalize to the
  // same shape the local transport returns so callers need no special case.
  let text = "";
  try { text = r.text(); } catch { text = ""; }
  return makeResponse(r.status, r.statusText, text, r.headers);
}

function basicAuth(user: string, pass: string): string {
  return `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;
}

function fail(cfg: FirewallConnector, method: string, detail: string): FirewallActionResult {
  return { effected: false, method, detail, connectorId: cfg.id, connectorName: cfg.name };
}
function done(cfg: FirewallConnector, method: string, detail: string): FirewallActionResult {
  return { effected: true, method, detail, connectorId: cfg.id, connectorName: cfg.name };
}

// ── Palo Alto PAN-OS ─────────────────────────────────────────────────────────
//
// The block mechanism is a Dynamic Address Group (DAG) fed by REGISTERED IP
// TAGS through the User-ID XML API — deliberately NOT a security-rule edit.
// Why it matters: a rule edit goes into the CANDIDATE configuration and does
// nothing until someone commits, and that commit would also push whatever else
// an engineer had staged. Registered-IP tags apply to the RUNNING dataplane
// immediately, need no commit, survive as long as the operator's DAG match
// criteria references the tag, and are removed just as cleanly. The operator
// provisions one DAG (match: the tag) plus one deny rule referencing it; we only
// ever add and remove tag members.

function xmlEscape(s: string): string {
  return String(s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&apos;");
}

function stripTags(s: string): string {
  return s.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
}

interface PanosReply { status: string; messages: string[]; raw: string }

function parsePanosReply(xml: string): PanosReply {
  const m = /<response[^>]*\sstatus\s*=\s*"([^"]*)"/i.exec(xml);
  const messages: string[] = [];
  const lineRe = /<line>([\s\S]*?)<\/line>/gi;
  let x: RegExpExecArray | null;
  while ((x = lineRe.exec(xml)) !== null) {
    const t = stripTags(x[1]);
    if (t) messages.push(t);
  }
  // uid-message failures also come back as message="..." attributes on the entry.
  const attrRe = /\bmessage\s*=\s*"([^"]+)"/gi;
  while ((x = attrRe.exec(xml)) !== null) messages.push(x[1]);
  if (messages.length === 0) {
    const msg = /<msg[^>]*>([\s\S]*?)<\/msg>/i.exec(xml);
    if (msg) { const t = stripTags(msg[1]); if (t) messages.push(t); }
  }
  return { status: (m?.[1] ?? "").toLowerCase(), messages, raw: xml };
}

// PAN-OS API keys do not expire by default, but re-deriving one per action would
// hammer the management plane, so a key obtained via keygen is cached in memory
// (never persisted — the operator configured a username/password, not a key).
const _panKeyCache = new Map<string, { key: string; at: number }>();
const PAN_KEY_TTL_MS = 60 * 60 * 1000;
// Bounded because the cache key includes a hash of the CREDENTIAL (see below):
// the pre-save "test connection" route shares one synthetic connector id, so an
// admin iterating on a password mints a fresh entry per attempt and nothing ever
// evicted them. Small, but it is an unbounded map holding live API keys, and
// keeping firewall credentials in memory forever is not a leak we want.
const PAN_KEY_CACHE_MAX = 64;

function panKeyCacheSet(cacheKey: string, key: string): void {
  if (_panKeyCache.size >= PAN_KEY_CACHE_MAX) {
    const now = Date.now();
    for (const [k, v] of _panKeyCache) if (now - v.at >= PAN_KEY_TTL_MS) _panKeyCache.delete(k);
    // Still full → evict in insertion order (Map preserves it), oldest first.
    while (_panKeyCache.size >= PAN_KEY_CACHE_MAX) {
      const oldest = _panKeyCache.keys().next();
      if (oldest.done) break;
      _panKeyCache.delete(oldest.value);
    }
  }
  _panKeyCache.set(cacheKey, { key, at: Date.now() });
}

async function panosApiKey(cfg: FirewallConnector): Promise<string> {
  if (cfg.apiKey) return cfg.apiKey;
  const user = cfg.username, pass = cfg.password;
  if (!user || !pass) {
    throw new Error("PAN-OS connector needs either an API key or a username+password to run keygen");
  }
  // The cache key binds the DEVICE and the exact CREDENTIAL, not just the row id.
  // Caching on the row id alone was demonstrably wrong: every pre-save "test
  // connection" shares the synthetic id "transient-test", so testing device B
  // with a WRONG password happily reused the key minted while testing device A
  // and reported success (caught by the end-to-end harness). Hashing the
  // password also means a rotated credential misses the cache instead of masking
  // the rotation for up to an hour.
  const credHash = createHash("sha256").update(`${cfg.baseUrl ?? ""}\n${user}\n${pass}`).digest("hex").slice(0, 32);
  const cacheKey = `${cfg.id}:${credHash}`;
  const hit = _panKeyCache.get(cacheKey);
  if (hit && Date.now() - hit.at < PAN_KEY_TTL_MS) return hit.key;

  const base = requireBaseUrl(cfg);
  // Credentials go in the BODY, never the query string: PAN-OS logs the request
  // URI to its own system log, so `?password=` would write the admin password
  // into the firewall's log and into any proxy access log on the way.
  const res = await fwRequest(cfg, `${base}/api/`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ type: "keygen", user, password: pass }).toString(),
    timeoutMs: 15_000,
  });
  if (!res.ok) throw new Error(`PAN-OS keygen returned HTTP ${res.status}`);
  const reply = parsePanosReply(res.text);
  const key = /<key>([\s\S]*?)<\/key>/i.exec(res.text)?.[1]?.trim();
  if (reply.status !== "success" || !key) {
    throw new Error(`PAN-OS keygen failed: ${reply.messages.join("; ") || "no key in response"}`);
  }
  panKeyCacheSet(cacheKey, key);
  return key;
}

function multipartBody(boundary: string, fields: Array<{ name: string; value: string; filename?: string; contentType?: string }>): string {
  let out = "";
  for (const f of fields) {
    out += `--${boundary}\r\nContent-Disposition: form-data; name="${f.name}"`;
    if (f.filename) out += `; filename="${f.filename}"`;
    out += "\r\n";
    if (f.contentType) out += `Content-Type: ${f.contentType}\r\n`;
    out += `\r\n${f.value}\r\n`;
  }
  return out + `--${boundary}--\r\n`;
}

/** Ask the device what it actually believes: is `ip` registered with `tag`? */
async function panosIsRegistered(cfg: FirewallConnector, key: string, ip: string, tag: string, vsys: string): Promise<boolean | null> {
  const base = requireBaseUrl(cfg);
  const cmd = `<show><object><registered-ip><ip>${xmlEscape(ip)}</ip></registered-ip></object></show>`;
  try {
    const res = await fwRequest(cfg, `${base}/api/`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ type: "op", cmd, key, vsys }).toString(),
      timeoutMs: 15_000,
    });
    if (!res.ok) return null;
    const reply = parsePanosReply(res.text);
    if (reply.status !== "success") return null;
    // <result><entry ip="..."><tag><member>TAG</member></tag></entry><count>1</count></result>
    const members = [...res.text.matchAll(/<member[^>]*>([\s\S]*?)<\/member>/gi)].map((m) => stripTags(m[1]));
    return members.includes(tag);
  } catch {
    return null; // verification is best-effort; the caller says "unverified"
  }
}

async function panosBlock(cfg: FirewallConnector, ip: string, unblock: boolean, reason: string): Promise<FirewallActionResult> {
  const method = `panos:dag-${unblock ? "unregister" : "register"}`;
  const base = requireBaseUrl(cfg);
  const tag = requireObjectName(cfg, "registered-IP tag");
  const vsys = (cfg.extraConfig?.vsys ?? "vsys1").trim() || "vsys1";
  const key = await panosApiKey(cfg);

  // PAN-OS 9.0+ supports a per-member timeout so a registration self-expires
  // even if the SIEM never gets to unblock it. Operators who want a permanent
  // block simply leave it unset.
  const timeoutSecs = Number(cfg.extraConfig?.registrationTimeoutSeconds ?? 0);
  const memberAttr = !unblock && Number.isFinite(timeoutSecs) && timeoutSecs > 0
    ? ` timeout="${Math.min(Math.floor(timeoutSecs), 2_592_000)}"` : "";
  const verb = unblock ? "unregister" : "register";
  const uid =
    `<uid-message><version>2.0</version><type>update</type><payload>` +
    `<${verb}><entry ip="${xmlEscape(ip)}"${unblock ? "" : ' persistent="1"'}>` +
    `<tag><member${memberAttr}>${xmlEscape(tag)}</member></tag>` +
    `</entry></${verb}></payload></uid-message>`;

  // Documented path first: multipart upload of the uid-message as `file`.
  const boundary = `----ExSIEM${randomBytes(12).toString("hex")}`;
  let res = await fwRequest(cfg, `${base}/api/?type=user-id&vsys=${encodeURIComponent(vsys)}`, {
    method: "POST",
    headers: { "Content-Type": `multipart/form-data; boundary=${boundary}` },
    body: multipartBody(boundary, [
      { name: "key", value: key },
      { name: "file", value: uid, filename: "uid.xml", contentType: "application/xml" },
    ]),
    timeoutMs: 20_000,
  });
  let reply = parsePanosReply(res.text);
  if (!res.ok || reply.status !== "success") {
    // Fallback for images/proxies that reject multipart on /api/: the same
    // payload as a urlencoded `cmd` parameter. Some PAN-OS builds accept only
    // one of the two, so trying both is the difference between "works" and
    // "mysteriously does nothing" on a given customer's box.
    res = await fwRequest(cfg, `${base}/api/`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ type: "user-id", action: "set", vsys, key, cmd: uid }).toString(),
      timeoutMs: 20_000,
    });
    reply = parsePanosReply(res.text);
  }
  if (!res.ok) {
    return fail(cfg, method, `PAN-OS User-ID API returned HTTP ${res.status}${reply.messages.length ? ` — ${reply.messages.join("; ")}` : ""}`);
  }
  if (reply.status !== "success") {
    return fail(cfg, method, `PAN-OS rejected the ${verb}: ${reply.messages.join("; ") || `status='${reply.status || "unknown"}'`}`);
  }

  // The device said success — now ask it what its state IS. This catches the
  // most common silent misconfiguration: registering into a vsys whose DAG does
  // not reference the tag, which returns success and blocks nothing.
  const registered = await panosIsRegistered(cfg, key, ip, tag, vsys);
  if (registered === null) {
    return done(cfg, method, `${verb}ed ${ip} with tag '${tag}' on vsys ${vsys} (device acknowledged; read-back unavailable)${reason ? ` — ${reason}` : ""}`);
  }
  if (!unblock && !registered) {
    return fail(cfg, method, `PAN-OS acknowledged the register but ${ip} is NOT listed with tag '${tag}' on vsys ${vsys} — check that the Dynamic Address Group in that vsys matches this tag`);
  }
  if (unblock && registered) {
    return fail(cfg, method, `PAN-OS acknowledged the unregister but ${ip} is STILL tagged '${tag}' on vsys ${vsys}`);
  }
  return done(cfg, method,
    unblock
      ? `${ip} unregistered from tag '${tag}' (vsys ${vsys}); read-back confirms the tag is gone`
      : `${ip} registered with tag '${tag}' (vsys ${vsys}); read-back confirms the tag is present${reason ? ` — ${reason}` : ""}`);
}

// ── Fortinet FortiGate ───────────────────────────────────────────────────────
//
// Address object + membership of an address GROUP that an existing deny policy
// references. We never create, edit or reorder policies: policy order is the
// single most consequential thing in a FortiGate config and an automated tool
// inserting rules into it is how a SOAR product earns a permanent ban from a
// change-control board.

function fortiObjectName(ip: string): string {
  // FortiOS names allow a generous charset but not ':' — encode IPv6.
  return `ExSIEM-blk-${ip.replace(/:/g, "_")}`.slice(0, 79);
}

function fortiUrl(base: string, path: string, vdom: string | undefined): string {
  const q = vdom ? `?vdom=${encodeURIComponent(vdom)}` : "";
  return `${base}${path}${q}`;
}

interface FortiReply { status?: string; http_status?: number; error?: number; results?: any }

async function fortigateBlock(cfg: FirewallConnector, ip: string, unblock: boolean, reason: string): Promise<FirewallActionResult> {
  const method = `fortigate:addrgrp-${unblock ? "remove" : "add"}`;
  const base = requireBaseUrl(cfg);
  const group = requireObjectName(cfg, "address group");
  const token = cfg.apiKey;
  if (!token) return fail(cfg, method, "FortiGate connector has no API token (REST API access_token)");
  const vdom = (cfg.extraConfig?.vdom ?? "").trim() || undefined;
  const v6 = isIP(ip) === 6;
  // FortiOS keeps IPv4 and IPv6 address objects/groups in separate CMDB tables.
  const addrPath = v6 ? "/api/v2/cmdb/firewall/address6" : "/api/v2/cmdb/firewall/address";
  const grpPath = v6 ? "/api/v2/cmdb/firewall/addrgrp6" : "/api/v2/cmdb/firewall/addrgrp";
  // The token goes in the Authorization header, never `?access_token=` — the
  // query-string form lands in FortiGate's own event log and in every proxy
  // access log between here and the device.
  const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
  const objName = fortiObjectName(ip);

  if (!unblock) {
    // 1. Create the address object. A duplicate is success for our purposes:
    //    FortiOS answers 500 with error -5 ("duplicate entry") and we must not
    //    treat an already-blocked IP as a failure (block_ip is idempotent —
    //    SOAR playbooks re-fire on repeat detections).
    const body = v6
      ? { name: objName, type: "ipprefix", ip6: `${ip}/128`, comment: `ExSIEM: ${reason}`.slice(0, 255) }
      : { name: objName, type: "ipmask", subnet: `${ip} 255.255.255.255`, comment: `ExSIEM: ${reason}`.slice(0, 255) };
    const create = await fwRequest(cfg, fortiUrl(base, addrPath, vdom), {
      method: "POST", headers, body: JSON.stringify(body), timeoutMs: 20_000,
    });
    const cj = create.json<FortiReply>();
    const duplicate = cj?.error === -5 || /duplicate/i.test(create.text);
    if (!create.ok && !duplicate) {
      return fail(cfg, method, `FortiGate address create failed: HTTP ${create.status}${cj?.error != null ? ` (error ${cj.error})` : ""}`);
    }
  }

  // 2. Read the group, compute the new member list, write it back. FortiOS has
  //    no atomic "append member", so this is a read-modify-write; a concurrent
  //    edit by an administrator between the GET and the PUT would be lost. The
  //    verification GET in step 3 is what turns that race into an honest
  //    "not effected" rather than a phantom success.
  const grpUrl = fortiUrl(base, `${grpPath}/${encodeURIComponent(group)}`, vdom);
  const get = await fwRequest(cfg, grpUrl, { headers, timeoutMs: 20_000 });
  if (!get.ok) {
    return fail(cfg, method, `FortiGate address group '${group}' not readable: HTTP ${get.status}${get.status === 404 ? " (group does not exist — create it and reference it from a deny policy)" : ""}`);
  }
  const grp = get.json<FortiReply>()?.results?.[0];
  if (!grp) return fail(cfg, method, `FortiGate returned no results for address group '${group}'`);
  const members: Array<{ name: string }> = Array.isArray(grp.member) ? grp.member : [];
  const has = members.some((m) => m?.name === objName);

  if (!unblock && has) {
    return done(cfg, method, `${ip} was already a member of address group '${group}' (idempotent no-op)`);
  }
  let next = unblock ? members.filter((m) => m?.name !== objName) : [...members, { name: objName }];
  if (unblock && !has) {
    return done(cfg, method, `${ip} was not a member of address group '${group}' — already unblocked`);
  }
  // FortiOS refuses to store an address group with ZERO members: removing the
  // last blocked IP fails the PUT and leaves the group unchanged — i.e. the IP
  // stays blocked while we would otherwise have reported it unblocked. The
  // built-in IPv4 object "none" (0.0.0.0/32, matches nothing) is the standard
  // placeholder for exactly this. There is no equivalent built-in for address6
  // groups, so for IPv6 the operator names their own placeholder object; if they
  // have not, we still attempt the empty PUT and report the real reason it fails
  // rather than inventing an object on their firewall.
  let placeholderNote = "";
  if (next.length === 0) {
    const ph = (cfg.extraConfig?.emptyGroupPlaceholder ?? (v6 ? "" : "none")).trim();
    if (ph) {
      next = [{ name: ph }];
      placeholderNote = ` (group would be empty, which FortiOS rejects — left with placeholder member '${ph}')`;
    }
  }

  const put = await fwRequest(cfg, grpUrl, {
    method: "PUT", headers, body: JSON.stringify({ member: next }), timeoutMs: 20_000,
  });
  if (!put.ok) {
    const pj = put.json<FortiReply>();
    const emptyHint = next.length === 0
      ? ` — the group would have no members and FortiOS requires at least one; set extraConfig.emptyGroupPlaceholder to an existing address object`
      : "";
    return fail(cfg, method, `FortiGate group update failed: HTTP ${put.status}${pj?.error != null ? ` (error ${pj.error})` : ""}${emptyHint}`);
  }

  // 3. Read back — the device's own view of the group is the only acceptable
  //    evidence that the block exists. When the read-back itself does not answer
  //    we must SAY so: the success detail used to claim "read-back confirms"
  //    unconditionally, so a PUT that returned 200 while the verifying GET
  //    failed (auth expiry mid-sequence, a vdom the token cannot read, an HA
  //    failover between the two calls) produced an audit line asserting evidence
  //    nobody ever collected. Unverified is not the same as verified.
  let verified = false;
  const verify = await fwRequest(cfg, grpUrl, { headers, timeoutMs: 20_000 });
  if (verify.ok) {
    const vm: Array<{ name: string }> = verify.json<FortiReply>()?.results?.[0]?.member ?? [];
    const present = vm.some((m) => m?.name === objName);
    if (!unblock && !present) return fail(cfg, method, `FortiGate accepted the update but '${objName}' is not in group '${group}' on read-back`);
    if (unblock && present) return fail(cfg, method, `FortiGate accepted the update but '${objName}' is still in group '${group}' on read-back`);
    verified = true;
  }
  const evidence = verified ? "read-back confirms" : `read-back unavailable (verifying GET returned HTTP ${verify.status})`;

  if (unblock) {
    // Best-effort cleanup of the object we created. It may still be referenced
    // elsewhere (an operator may have used it in their own rule), in which case
    // FortiOS refuses the delete — that is fine and is NOT a failure of the
    // unblock, which already succeeded above.
    try {
      await fwRequest(cfg, fortiUrl(base, `${addrPath}/${encodeURIComponent(objName)}`, vdom), { method: "DELETE", headers, timeoutMs: 15_000 });
    } catch { /* non-fatal */ }
  }
  return done(cfg, method,
    unblock
      ? `${objName} removed from address group '${group}'${vdom ? ` (vdom ${vdom})` : ""}; ${evidence}${placeholderNote}`
      : `${ip} added to address group '${group}'${vdom ? ` (vdom ${vdom})` : ""} as '${objName}'; ${evidence}`);
}

// ── OPNsense ─────────────────────────────────────────────────────────────────
//
// alias_util writes straight into the running pf table, so the block takes
// effect immediately; the alias/reconfigure call persists it across a filter
// reload. Both are needed: skip the reconfigure and the block silently
// disappears on the next config change.

async function opnsenseBlock(cfg: FirewallConnector, ip: string, unblock: boolean, reason: string): Promise<FirewallActionResult> {
  const method = `opnsense:alias-${unblock ? "delete" : "add"}`;
  const base = requireBaseUrl(cfg);
  const alias = requireObjectName(cfg, "firewall alias");
  const key = cfg.apiKey, secret = cfg.apiSecret;
  if (!key || !secret) return fail(cfg, method, "OPNsense connector needs both an API key and an API secret");
  const headers = { Authorization: basicAuth(key, secret), "Content-Type": "application/json" };

  const op = unblock ? "delete" : "add";
  const res = await fwRequest(cfg, `${base}/api/firewall/alias_util/${op}/${encodeURIComponent(alias)}`, {
    method: "POST", headers, body: JSON.stringify({ address: ip }), timeoutMs: 20_000,
  });
  if (!res.ok) {
    return fail(cfg, method, `OPNsense alias_util/${op} returned HTTP ${res.status}${res.status === 401 ? " (check the API key/secret pair)" : ""}`);
  }
  const j = res.json<any>();
  const status = String(j?.status ?? "").trim().toLowerCase();
  if (status && !["ok", "done", "saved"].includes(status)) {
    const err = j?.status_msg ?? j?.errorMessage ?? JSON.stringify(j?.validations ?? j ?? {}).slice(0, 300);
    return fail(cfg, method, `OPNsense refused the alias ${op}: ${err}`);
  }

  // Persist the running-table change into the configuration.
  const recon = await fwRequest(cfg, `${base}/api/firewall/alias/reconfigure`, {
    method: "POST", headers, body: "{}", timeoutMs: 30_000,
  });
  const reconOk = recon.ok && ["ok", "done", "saved"].includes(String(recon.json<any>()?.status ?? "ok").toLowerCase());

  // Read back the alias table — this is the device's own answer.
  let present: boolean | null = null;
  try {
    const list = await fwRequest(cfg, `${base}/api/firewall/alias_util/list/${encodeURIComponent(alias)}?current=1&rowCount=200&searchPhrase=${encodeURIComponent(ip)}`, {
      headers, timeoutMs: 20_000,
    });
    if (list.ok) {
      const rows: any[] = list.json<any>()?.rows ?? [];
      // pf renders a host table entry as "203.0.113.5/32" and IPv6 in its own
      // compressed form, so this compare has to be address-aware — a literal
      // === turned a successful add into a reported failure.
      present = rows.some((r) => sameIp(r?.ip ?? r?.address, ip));
    }
  } catch { /* verification best-effort */ }

  if (present === true && unblock) return fail(cfg, method, `OPNsense accepted the delete but ${ip} is still in alias '${alias}' on read-back`);
  if (present === false && !unblock) return fail(cfg, method, `OPNsense accepted the add but ${ip} is not in alias '${alias}' on read-back — confirm '${alias}' is a host/network alias type`);
  const verified = present === null ? " (read-back unavailable)" : " (read-back confirms)";
  const persisted = reconOk ? "" : " — WARNING: alias/reconfigure did not confirm, the change may not survive a filter reload";
  return done(cfg, method,
    `${ip} ${unblock ? "removed from" : "added to"} OPNsense alias '${alias}'${verified}${persisted}${!unblock && reason ? ` — ${reason}` : ""}`);
}

// ── pfSense ──────────────────────────────────────────────────────────────────
//
// HONEST PREAMBLE: pfSense CE ships NO REST API. This connector targets the
// community package (jaredhendrickson13/pfsense-api), which exposes either the
// v1 endpoints (/api/v1/firewall/alias*) or the v2 ones (/api/v2/firewall/*)
// depending on the installed major version. We probe for whichever is present
// and, if NEITHER answers, we return a failure that says exactly that instead
// of pretending — a connector that silently no-ops is worse than no connector,
// because the operator believes an IP is blocked when it is not.

type PfMode = "v1" | "v2";

function pfHeaders(cfg: FirewallConnector, mode: PfMode): Record<string, string> {
  const h: Record<string, string> = { "Content-Type": "application/json" };
  if (cfg.username && cfg.password) {
    // Package auth mode "local": HTTP basic with a pfSense user.
    h.Authorization = basicAuth(cfg.username, cfg.password);
  } else if (cfg.apiKey) {
    if (mode === "v2") h["X-API-Key"] = cfg.apiKey;
    // v1 "token"/"key" mode passes the credential verbatim in Authorization.
    else h.Authorization = cfg.apiKey;
  }
  return h;
}

/** Locate the alias and the API flavour, or explain why neither was found. */
async function pfProbe(cfg: FirewallConnector, base: string, alias: string): Promise<
  | { mode: PfMode; alias: any; addresses: string[]; id?: number }
  | { error: string }
> {
  // What each probe ACTUALLY answered, so the failure below can name the real
  // cause. The original version discarded this and always blamed a missing
  // package, which is the one diagnosis an operator cannot act on when the
  // package is installed and simply rejected the credential: a 401 from a
  // mistyped API key and a 404 from an absent package produced identical advice
  // ("install pfSense-pkg-API"), sending them to reinstall a working package
  // while the block kept silently failing.
  const observed: string[] = [];
  const note = (label: string, what: string) => observed.push(`${label}: ${what}`);
  const authHint = (status: number) =>
    status === 401 || status === 403
      ? " — the API answered but REJECTED the credential (check the key/secret, the client's privileges, and that the package's auth mode matches what is configured here)"
      : "";

  // v1 first: it is the most widely deployed and its response shape is stable.
  try {
    const r = await fwRequest(cfg, `${base}/api/v1/firewall/alias`, { headers: pfHeaders(cfg, "v1"), timeoutMs: 20_000 });
    if (r.ok) {
      const j = r.json<any>();
      const list: any[] = Array.isArray(j?.data) ? j.data : [];
      if (j && typeof j === "object" && Array.isArray(j.data)) {
        const found = list.find((a) => a?.name === alias);
        if (!found) return { error: `pfSense API v1 reachable but alias '${alias}' does not exist — create it and reference it from a block rule` };
        const addresses = typeof found.address === "string" ? found.address.split(/\s+/).filter(Boolean) : (Array.isArray(found.address) ? found.address : []);
        return { mode: "v1", alias: found, addresses };
      }
      note("v1", `HTTP ${r.status} but the body was not the expected {data:[…]} shape`);
    } else {
      // 401/403 is decisive: something IS serving the API. Do not keep probing
      // and then blame a missing package for what is a credential problem.
      if (r.status === 401 || r.status === 403) {
        return { error: `pfSense API v1 returned HTTP ${r.status}${authHint(r.status)}` };
      }
      note("v1", `HTTP ${r.status}`);
    }
  } catch (e: any) {
    note("v1", redactSecrets(e?.message ?? String(e)));
  }
  try {
    const r = await fwRequest(cfg, `${base}/api/v2/firewall/aliases?limit=0`, { headers: pfHeaders(cfg, "v2"), timeoutMs: 20_000 });
    if (r.ok) {
      const j = r.json<any>();
      const list: any[] = Array.isArray(j?.data) ? j.data : [];
      if (Array.isArray(j?.data)) {
        const found = list.find((a) => a?.name === alias);
        if (!found) return { error: `pfSense API v2 reachable but alias '${alias}' does not exist — create it and reference it from a block rule` };
        const addresses: string[] = Array.isArray(found.address) ? found.address.map(String)
          : typeof found.address === "string" ? found.address.split(/\s+/).filter(Boolean) : [];
        return { mode: "v2", alias: found, addresses, id: Number(found.id) };
      }
      note("v2", `HTTP ${r.status} but the body was not the expected {data:[…]} shape`);
    } else {
      if (r.status === 401 || r.status === 403) {
        return { error: `pfSense API v2 returned HTTP ${r.status}${authHint(r.status)}` };
      }
      note("v2", `HTTP ${r.status}`);
    }
  } catch (e: any) {
    note("v2", redactSecrets(e?.message ?? String(e)));
  }
  return {
    error: `no pfSense REST API answered usably at this base URL (${observed.join("; ") || "no response"}). ` +
      "pfSense CE has no built-in API — install the pfSense-pkg-API package, or use the OPNsense connector if you are on OPNsense",
  };
}

async function pfsenseBlock(cfg: FirewallConnector, ip: string, unblock: boolean, reason: string): Promise<FirewallActionResult> {
  const method = `pfsense:alias-${unblock ? "delete" : "add"}`;
  const base = requireBaseUrl(cfg);
  const alias = requireObjectName(cfg, "firewall alias");
  if (!cfg.apiKey && !(cfg.username && cfg.password)) {
    return fail(cfg, method, "pfSense connector needs an API key or a username+password");
  }

  const probe = await pfProbe(cfg, base, alias);
  if ("error" in probe) return fail(cfg, method, probe.error);

  // sameIp rather than Array.includes: pf renders a host entry as "203.0.113.5/32"
  // and an IPv6 address in its own compressed form, so an exact-string membership
  // test reported "not in the alias" for an address that is — returning
  // effected:true for an unblock that removed nothing.
  const has = probe.addresses.some((a) => sameIp(a, ip));
  if (!unblock && has) return done(cfg, method, `${ip} is already in pfSense alias '${alias}' (idempotent no-op)`);
  if (unblock && !has) return done(cfg, method, `${ip} was not in pfSense alias '${alias}' — already unblocked`);

  if (probe.mode === "v1") {
    const headers = pfHeaders(cfg, "v1");
    const body = JSON.stringify({ name: alias, address: [ip], apply: true });
    const r = await fwRequest(cfg, `${base}/api/v1/firewall/alias/entry`, {
      method: unblock ? "DELETE" : "POST", headers, body, timeoutMs: 25_000,
    });
    if (!r.ok) {
      const j = r.json<any>();
      return fail(cfg, method, `pfSense v1 alias entry ${unblock ? "delete" : "add"} failed: HTTP ${r.status}${j?.message ? ` — ${String(j.message).slice(0, 200)}` : ""}`);
    }
  } else {
    const headers = pfHeaders(cfg, "v2");
    const next = unblock ? probe.addresses.filter((a) => !sameIp(a, ip)) : [...probe.addresses, ip];
    const r = await fwRequest(cfg, `${base}/api/v2/firewall/alias`, {
      method: "PATCH", headers,
      body: JSON.stringify({ id: probe.id, name: alias, address: next }),
      timeoutMs: 25_000,
    });
    if (!r.ok) {
      const j = r.json<any>();
      return fail(cfg, method, `pfSense v2 alias PATCH failed: HTTP ${r.status}${j?.message ? ` — ${String(j.message).slice(0, 200)}` : ""}`);
    }
    // v2 does not auto-apply; the filter must be reloaded for the table to change.
    const applied = await fwRequest(cfg, `${base}/api/v2/firewall/apply`, { method: "POST", headers, body: "{}", timeoutMs: 30_000 });
    if (!applied.ok) {
      return fail(cfg, method, `pfSense v2 accepted the alias change but /firewall/apply returned HTTP ${applied.status} — the running filter has NOT been reloaded, so ${ip} is not yet ${unblock ? "unblocked" : "blocked"}`);
    }
  }

  // Read back through the same probe path.
  const after = await pfProbe(cfg, base, alias);
  if ("error" in after) {
    return done(cfg, method, `${ip} ${unblock ? "removed from" : "added to"} pfSense alias '${alias}' (device accepted; read-back unavailable: ${after.error})`);
  }
  const now = after.addresses.some((a) => sameIp(a, ip));
  if (!unblock && !now) return fail(cfg, method, `pfSense accepted the add but ${ip} is not in alias '${alias}' on read-back`);
  if (unblock && now) return fail(cfg, method, `pfSense accepted the delete but ${ip} is still in alias '${alias}' on read-back`);
  return done(cfg, method, `${ip} ${unblock ? "removed from" : "added to"} pfSense alias '${alias}' via API ${probe.mode}; read-back confirms${!unblock && reason ? ` — ${reason}` : ""}`);
}

// ── Cisco ASA ────────────────────────────────────────────────────────────────
//
// Network object-group membership via the ASA REST API. HONEST SCOPE NOTE:
// Cisco deprecated the ASA REST API agent (removed from 9.17+ images) — on
// those boxes every call here 404s and we say so rather than shipping a stub
// that looks like it worked. There is deliberately NO SSH/CLI fallback: driving
// an enable-mode CLI over an expect-style session from a SIEM is a foot-gun
// (config mode, no transactionality, prompts that differ per image) and doing it
// badly is worse than not doing it.

interface AsaMember { kind: string; value: string }

function asaHeaders(cfg: FirewallConnector): Record<string, string> {
  const h: Record<string, string> = {
    "Content-Type": "application/json",
    // The ASA REST agent rejects requests from clients it does not recognise;
    // Cisco's own examples set this exact User-Agent.
    "User-Agent": "REST API Agent",
  };
  if (cfg.username && cfg.password) h.Authorization = basicAuth(cfg.username, cfg.password);
  else if (cfg.apiKey) h["X-Auth-Token"] = cfg.apiKey;
  return h;
}

async function asaBlock(cfg: FirewallConnector, ip: string, unblock: boolean, reason: string): Promise<FirewallActionResult> {
  const method = `cisco_asa:object-group-${unblock ? "remove" : "add"}`;
  const base = requireBaseUrl(cfg);
  const group = requireObjectName(cfg, "network object-group");
  if (!cfg.username && !cfg.apiKey) return fail(cfg, method, "ASA connector needs a username+password (or a pre-issued auth token)");
  const headers = asaHeaders(cfg);
  const url = `${base}/api/objects/networkobjectgroups/${encodeURIComponent(group)}`;
  const kind = isIP(ip) === 6 ? "IPv6Address" : "IPv4Address";

  const get = await fwRequest(cfg, url, { headers, timeoutMs: 20_000 });
  if (!get.ok) {
    if (get.status === 404) {
      return fail(cfg, method, `ASA object-group '${group}' not found (HTTP 404). If the group DOES exist, this ASA image may have the REST API agent removed (9.17+) — the connector cannot work on those`);
    }
    return fail(cfg, method, `ASA object-group read failed: HTTP ${get.status}${get.status === 401 ? " (check credentials / 'aaa authentication http console')" : ""}`);
  }
  const obj = get.json<any>();
  const members: AsaMember[] = Array.isArray(obj?.members) ? obj.members : [];
  // sameIp, not ===: the ASA re-renders an address it stored, so a raw compare
  // said "not a member" for an IPv6 address that IS one — and on the unblock
  // path that answer is returned as effected:true ("already unblocked") while
  // the address stays blocked.
  const has = members.some((m) => sameIp(m?.value, ip));
  if (!unblock && has) return done(cfg, method, `${ip} is already a member of ASA object-group '${group}' (idempotent no-op)`);
  if (unblock && !has) return done(cfg, method, `${ip} was not a member of ASA object-group '${group}' — already unblocked`);

  // Read-modify-write (PATCH with the full member list). The `.add`/`.remove`
  // shorthand exists on some images but not all; sending the whole list works
  // everywhere at the cost of clobbering a concurrent admin edit — which the
  // read-back below turns into an honest failure rather than a silent one.
  const next = unblock ? members.filter((m) => !sameIp(m?.value, ip)) : [...members, { kind, value: ip }];
  const patch = await fwRequest(cfg, url, {
    method: "PATCH", headers, body: JSON.stringify({ members: next }), timeoutMs: 25_000,
  });
  if (!patch.ok) {
    return fail(cfg, method, `ASA object-group update failed: HTTP ${patch.status} ${stripTags(patch.text).slice(0, 200)}`);
  }

  // As on FortiGate: a failed verifying GET means UNVERIFIED, and the detail has
  // to say that rather than assert "read-back confirms" over evidence we never
  // obtained.
  let verified = false;
  const verify = await fwRequest(cfg, url, { headers, timeoutMs: 20_000 });
  if (verify.ok) {
    const vm: AsaMember[] = verify.json<any>()?.members ?? [];
    const present = vm.some((m) => sameIp(m?.value, ip));
    if (!unblock && !present) return fail(cfg, method, `ASA accepted the PATCH but ${ip} is not in object-group '${group}' on read-back`);
    if (unblock && present) return fail(cfg, method, `ASA accepted the PATCH but ${ip} is still in object-group '${group}' on read-back`);
    verified = true;
  }
  const evidence = verified ? "read-back confirms" : `read-back unavailable (verifying GET returned HTTP ${verify.status})`;

  // The change is live in the running-config immediately; persisting it is a
  // separate step. If write mem fails the block IS in effect, so this is a
  // warning appended to a success — not a failure.
  let saveNote = "";
  try {
    const wr = await fwRequest(cfg, `${base}/api/commands/writemem`, { method: "POST", headers, body: "{}", timeoutMs: 30_000 });
    if (!wr.ok) saveNote = ` — WARNING: 'write mem' returned HTTP ${wr.status}, the change is in running-config only and will not survive a reload`;
  } catch (e: any) {
    saveNote = ` — WARNING: 'write mem' failed (${redactSecrets(e?.message ?? String(e))}), the change is in running-config only`;
  }
  return done(cfg, method,
    `${ip} ${unblock ? "removed from" : "added to"} ASA object-group '${group}'; ${evidence}${saveNote}${!unblock && reason ? ` — ${reason}` : ""}`);
}

// ── Cisco Secure Firewall Management Center (FTD) ────────────────────────────
//
// FMC is a MANAGEMENT plane: editing a network group changes the pending
// configuration, and the FTD sensor keeps forwarding the attacker's traffic
// until a DEPLOYMENT pushes it. Reporting effected:true on the group edit would
// be exactly the lie this codebase exists to avoid, so:
//   - with extraConfig.fmcAutoDeploy = "true" we request the deployment and
//     report success only if FMC accepted it;
//   - otherwise we return effected:FALSE with a detail that says the object was
//     updated and a deploy is required. Operators who deploy on their own
//     schedule and accept the delay can set fmcAcceptPendingDeploy = "true",
//     which is a DELIBERATE downgrade of what "effected" means and is spelled
//     out in the detail string every single time.

interface FmcSession { token: string; domain: string }

async function fmcLogin(cfg: FirewallConnector): Promise<FmcSession> {
  const base = requireBaseUrl(cfg);
  if (!cfg.username || !cfg.password) throw new Error("FMC connector needs a username and password");
  const res = await fwRequest(cfg, `${base}/api/fmc_platform/v1/auth/generatetoken`, {
    method: "POST",
    headers: { Authorization: basicAuth(cfg.username, cfg.password), "Content-Type": "application/json" },
    body: "",
    timeoutMs: 25_000,
  });
  if (!res.ok) throw new Error(`FMC token request returned HTTP ${res.status}`);
  const token = res.headers["x-auth-access-token"];
  if (!token) throw new Error("FMC did not return an X-auth-access-token header");
  // DOMAIN_UUID is returned as a header; a multi-domain FMC also lists DOMAINS.
  const domain = cfg.extraConfig?.fmcDomainUuid?.trim() || res.headers["domain_uuid"] || res.headers["domain-uuid"] || "";
  if (!domain) throw new Error("FMC did not return a DOMAIN_UUID (set extraConfig.fmcDomainUuid for a multi-domain deployment)");
  return { token, domain };
}

async function fmcBlock(cfg: FirewallConnector, ip: string, unblock: boolean, reason: string): Promise<FirewallActionResult> {
  const method = `cisco_fmc:networkgroup-${unblock ? "remove" : "add"}`;
  const base = requireBaseUrl(cfg);
  const group = requireObjectName(cfg, "network group");
  const ses = await fmcLogin(cfg);
  const headers = { "X-auth-access-token": ses.token, "Content-Type": "application/json" };
  const cfgRoot = `${base}/api/fmc_config/v1/domain/${encodeURIComponent(ses.domain)}`;

  const find = await fwRequest(cfg, `${cfgRoot}/object/networkgroups?expanded=true&limit=1000`, { headers, timeoutMs: 25_000 });
  if (!find.ok) return fail(cfg, method, `FMC network-group list failed: HTTP ${find.status}`);
  const items: any[] = find.json<any>()?.items ?? [];
  const target = items.find((g) => g?.name === group);
  if (!target?.id) return fail(cfg, method, `FMC network group '${group}' not found — create it and reference it from an access-control block rule`);

  const one = await fwRequest(cfg, `${cfgRoot}/object/networkgroups/${encodeURIComponent(target.id)}`, { headers, timeoutMs: 25_000 });
  if (!one.ok) return fail(cfg, method, `FMC network-group read failed: HTTP ${one.status}`);
  const obj = one.json<any>();
  const literals: Array<{ type: string; value: string }> = Array.isArray(obj?.literals) ? obj.literals : [];
  const has = literals.some((l) => sameIp(l?.value, ip));
  if (!unblock && has) return done(cfg, method, `${ip} is already a literal of FMC group '${group}' (idempotent no-op; note FMC still needs a deploy for any PRIOR pending change)`);
  if (unblock && !has) return done(cfg, method, `${ip} was not a literal of FMC group '${group}' — already unblocked`);

  // Literals avoid creating (and later garbage-collecting) a Host object per IP.
  const nextLiterals = unblock
    ? literals.filter((l) => !sameIp(l?.value, ip))
    : [...literals, { type: isIP(ip) === 6 ? "Network" : "Host", value: ip }];
  const put = await fwRequest(cfg, `${cfgRoot}/object/networkgroups/${encodeURIComponent(target.id)}`, {
    method: "PUT", headers,
    body: JSON.stringify({ ...obj, id: target.id, name: group, type: "NetworkGroup", literals: nextLiterals }),
    timeoutMs: 30_000,
  });
  if (!put.ok) return fail(cfg, method, `FMC network-group update failed: HTTP ${put.status} ${stripTags(put.text).slice(0, 200)}`);

  // FMC echoes the STORED object back on a successful PUT, and that echo is the
  // only read-back available here without another round trip — so use it. Every
  // other vendor in this module bases `effected` on the device's own view of its
  // state; FMC was basing it on "the PUT returned 2xx", which would hide a 200
  // whose saved literals do not contain our address (a stale `id` carried over
  // from the paginated list, a concurrent edit of the same group). Getting that
  // wrong here is worse than elsewhere: the deployment below would then push a
  // configuration that does not contain the block, and we would report the push
  // as containment.
  const putBody = put.json<any>();
  let evidence = "read-back unavailable (FMC did not echo the stored literals)";
  if (putBody && Array.isArray(putBody.literals)) {
    const present = putBody.literals.some((l: any) => sameIp(l?.value, ip));
    if (!unblock && !present) {
      return fail(cfg, method, `FMC accepted the update (HTTP ${put.status}) but the stored group '${group}' does not contain ${ip} — the object was NOT changed, so nothing would be deployed`);
    }
    if (unblock && present) {
      return fail(cfg, method, `FMC accepted the update (HTTP ${put.status}) but ${ip} is still a literal of group '${group}'`);
    }
    evidence = "read-back confirms the stored object";
  }

  const autoDeploy = String(cfg.extraConfig?.fmcAutoDeploy ?? "").toLowerCase() === "true";
  if (!autoDeploy) {
    const accept = String(cfg.extraConfig?.fmcAcceptPendingDeploy ?? "").toLowerCase() === "true";
    const msg = `FMC group '${group}' updated (${ip} ${unblock ? "removed" : "added"}; ${evidence}), but FTD does NOT enforce it until a deployment runs`;
    return accept
      ? done(cfg, method, `${msg}. Reported as effected because this connector sets fmcAcceptPendingDeploy=true — traffic is NOT blocked until your next deploy`)
      : fail(cfg, method, `${msg}. Set extraConfig.fmcAutoDeploy=true to have ExSIEM deploy, or deploy from FMC`);
  }

  const dep = await fwRequest(cfg, `${cfgRoot}/deployment/deployabledevices?expanded=true&limit=100`, { headers, timeoutMs: 30_000 });
  if (!dep.ok) return fail(cfg, method, `FMC group updated but deployable-device lookup failed (HTTP ${dep.status}) — ${ip} is NOT yet blocked on the sensor`);
  const devices: string[] = (dep.json<any>()?.items ?? []).map((d: any) => d?.device?.id ?? d?.id).filter(Boolean);
  if (devices.length === 0) {
    return fail(cfg, method, `FMC group updated but FMC reports no deployable devices — ${ip} is NOT yet blocked on the sensor (another deploy may be in progress)`);
  }
  const start = await fwRequest(cfg, `${cfgRoot}/deployment/deploymentrequests`, {
    method: "POST", headers,
    body: JSON.stringify({ type: "DeploymentRequest", forceDeploy: false, ignoreWarning: true, version: String(Date.now()), deviceList: devices }),
    timeoutMs: 60_000,
  });
  if (!start.ok) {
    return fail(cfg, method, `FMC group updated but the deployment request failed (HTTP ${start.status}) — ${ip} is NOT yet blocked on the sensor`);
  }
  // FMC returns 202 with a task id; the push itself takes minutes. We report the
  // ACCEPTED deployment, and say so precisely — this is the one vendor here
  // where "effected" means "the change is committed and deploying", not
  // "the packet is already dropped".
  const taskId = start.json<any>()?.metadata?.task?.id ?? start.json<any>()?.id ?? "unknown";
  return done(cfg, method,
    `${ip} ${unblock ? "removed from" : "added to"} FMC group '${group}' (${evidence}) and deployment ${taskId} accepted for ${devices.length} device(s) — enforcement follows once the deploy completes${!unblock && reason ? ` — ${reason}` : ""}`);
}

// ── Generic webhook ──────────────────────────────────────────────────────────
//
// For the shop with a home-grown blocklist, an RTBH trigger, a cloud NACL
// lambda, or a firewall we do not speak natively. The operator supplies the URL
// and the body template; we supply the SSRF guard, the IP validation and the
// refusal to call a 2xx "blocked" when they told us to look for something in
// the response.

function renderTemplate(tpl: string, vars: Record<string, string>, mode: "json" | "raw" | "url"): string {
  return tpl.replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (_m, k: string) => {
    const v = vars[k] ?? "";
    // Escaping is per-context, not global: a `reason` carrying a quote must not
    // be able to break out of the JSON string (producing an unparseable body the
    // endpoint rejects) or out of a URL query parameter.
    if (mode === "json") return JSON.stringify(v).slice(1, -1);
    if (mode === "url") return encodeURIComponent(v);
    return v;
  });
}

async function webhookBlock(cfg: FirewallConnector, ip: string, unblock: boolean, reason: string): Promise<FirewallActionResult> {
  const method = `webhook:${unblock ? "unblock" : "block"}`;
  const e = cfg.extraConfig ?? {};
  const rawUrl = (unblock ? (e.unblockUrl || e.blockUrl || cfg.baseUrl) : (e.blockUrl || cfg.baseUrl)) ?? "";
  if (!rawUrl) return fail(cfg, method, "webhook connector has no URL (set base_url, or extraConfig.blockUrl/unblockUrl)");

  const vars: Record<string, string> = {
    ip,
    action: unblock ? "unblock" : "block",
    reason: reason || "ExSIEM SOAR containment",
    tag: cfg.objectName ?? "",
    connector: cfg.name,
    timestamp: new Date().toISOString(),
  };
  const url = renderTemplate(rawUrl, vars, "url");
  const httpMethod = (e.method ?? (unblock ? "DELETE" : "POST")).toUpperCase();
  if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(httpMethod)) {
    return fail(cfg, method, `webhook method '${httpMethod}' is not allowed`);
  }
  const contentType = e.contentType ?? "application/json";
  const isJson = /json/i.test(contentType);
  const defaultTpl = '{"action":"{{action}}","ip":"{{ip}}","reason":"{{reason}}","source":"ExSIEM","timestamp":"{{timestamp}}"}';
  const tpl = (unblock ? (e.unblockBodyTemplate || e.bodyTemplate) : e.bodyTemplate) || defaultTpl;
  const body = httpMethod === "GET" ? undefined : renderTemplate(tpl, vars, isJson ? "json" : "raw");

  const headers: Record<string, string> = { "Content-Type": contentType };
  if (e.authHeaderName && cfg.apiKey) headers[e.authHeaderName] = renderTemplate(e.authHeaderValueTemplate ?? "{{key}}", { key: cfg.apiKey }, "raw");
  else if (cfg.apiKey) headers.Authorization = `Bearer ${cfg.apiKey}`;
  else if (cfg.username && cfg.password) headers.Authorization = basicAuth(cfg.username, cfg.password);

  const res = await fwRequest(cfg, url, { method: httpMethod, headers, body, timeoutMs: 25_000 });
  if (!res.ok) {
    return fail(cfg, method, `webhook returned HTTP ${res.status}${res.status >= 300 && res.status < 400 ? " (redirect — not followed, by design)" : ""}`);
  }
  // A 2xx from an unknown endpoint proves it accepted the request, not that it
  // installed a block. When the operator can name a token that appears only on
  // real success, require it — that turns a hopeful 200 into evidence.
  const expect = e.expectResponseContains;
  if (expect && !res.text.includes(expect)) {
    return fail(cfg, method, `webhook returned HTTP ${res.status} but the response did not contain the configured success marker '${expect}'`);
  }
  return done(cfg, method,
    `${ip} ${unblock ? "unblock" : "block"} accepted by webhook (HTTP ${res.status})${expect ? ` with success marker '${expect}'` : " — no success marker configured, so this is the endpoint's acknowledgement only"}`);
}

// ── Per-connector entry point ────────────────────────────────────────────────

/**
 * Run the block/unblock against ONE connector. Exported so an operator can drive
 * a single device deliberately (the dispatcher below is first-wins across all of
 * them) and so the effector logic is testable against a mock device without a
 * database.
 *
 * This used to warn that `ip` MUST already have passed checkBlockTarget and that
 * "callers that skip that get no guardrails". That was wrong in the direction
 * that invites a real mistake: the very next line calls checkBlockTarget itself,
 * so this entry point is guarded. A reader trusting the old wording could
 * reasonably have concluded a separate pre-validated fast path was needed —
 * which is how an unguarded door actually gets built.
 *
 * The guarantee, verified: applyToConnector is private with exactly two callers,
 * this one and the dispatcher, and BOTH resolve the target through
 * checkBlockTarget first. No path reaches a device with an unchecked IP.
 */
export async function applyFirewallAction(
  cfg: FirewallConnector,
  ip: string,
  unblock: boolean,
  reason: string,
): Promise<FirewallActionResult> {
  const verdict = checkBlockTarget(ip, { unblock });
  if (!verdict.ok || !verdict.ip) return fail(cfg, "firewall", verdict.reason ?? "invalid target");
  return applyToConnector(cfg, verdict.ip, unblock, reason);
}

async function applyToConnector(cfg: FirewallConnector, canonical: string, unblock: boolean, reason: string): Promise<FirewallActionResult> {
  // Guardrails run on the EXPANDED canonical form (string equality has to be
  // sound there); devices get the compressed one they will echo back. See
  // compactIp for the read-back failures the expanded form caused.
  const ip = compactIp(canonical);
  switch (cfg.vendor) {
    case "panos": return panosBlock(cfg, ip, unblock, reason);
    case "fortigate": return fortigateBlock(cfg, ip, unblock, reason);
    case "opnsense": return opnsenseBlock(cfg, ip, unblock, reason);
    case "pfsense": return pfsenseBlock(cfg, ip, unblock, reason);
    case "cisco_asa": return asaBlock(cfg, ip, unblock, reason);
    case "cisco_fmc": return fmcBlock(cfg, ip, unblock, reason);
    case "webhook": return webhookBlock(cfg, ip, unblock, reason);
    default:
      return fail(cfg, "firewall", `unknown firewall vendor '${String(cfg.vendor)}'`);
  }
}

// ── Dispatcher ───────────────────────────────────────────────────────────────

async function recordOutcome(id: string, tenantId: string, effected: boolean, error: string | null): Promise<void> {
  try {
    await db.execute(sql`
      UPDATE firewall_connectors SET
        last_used_at    = now(),
        last_error      = ${error ? redactSecrets(error) : null},
        blocks_effected = blocks_effected + ${effected ? 1 : 0}
      WHERE id = ${id} AND tenant_id = ${tenantId}
    `);
  } catch (e: any) {
    log.warn(`failed to persist firewall connector outcome for ${id}: ${e?.message ?? e}`);
  }
}

/**
 * Block (or unblock) `ip` at the perimeter, trying every enabled connector for
 * the tenant in priority order and returning the FIRST that actually effected
 * the change. When none does, the result is effected:false with a summary of
 * exactly what was tried and why each one failed — the caller (SOAR) must be
 * able to fail loudly rather than log a containment that never happened.
 *
 * Deliberately first-wins rather than fan-out: a shop with two perimeter
 * devices usually has one that owns egress for a given segment, and blocking on
 * both would leave the second half-applied when an unblock later succeeds on
 * only one. Operators who genuinely want every device updated can call this per
 * connector via the CRUD API. All the vendor paths are idempotent, so a repeat
 * dispatch for an already-blocked IP is safe.
 */
export async function dispatchFirewallBlock(
  tenantId: string,
  ip: string,
  opts: FirewallDispatchOptions = {},
): Promise<FirewallActionResult> {
  const unblock = opts.unblock === true;
  const reason = opts.reason ?? "ExSIEM SOAR containment";

  const verdict = checkBlockTarget(ip, { unblock });
  if (!verdict.ok || !verdict.ip) {
    return { effected: false, method: "firewall", detail: verdict.reason ?? "invalid target" };
  }
  const target = verdict.ip;

  let connectors: FirewallConnector[];
  try {
    await ensureSchema();
    connectors = await listFirewallConnectors(tenantId);
  } catch (e: any) {
    return { effected: false, method: "firewall", detail: `could not load firewall connectors: ${redactSecrets(e?.message ?? String(e))}` };
  }
  const enabled = connectors.filter((c) => c.enabled);
  if (enabled.length === 0) {
    return { effected: false, method: "firewall", detail: "no network-firewall connector configured for this tenant" };
  }

  const tried: string[] = [];
  for (const c of enabled) {
    // Blocking an RFC1918/CGNAT address at the PERIMETER is a no-op at best
    // (the traffic never traverses the edge) and an outage at worst (an internal
    // DC/DNS/gateway address in an alert field). Refuse unless this connector's
    // operator explicitly said their device does internal segmentation too.
    if (verdict.isPrivate && !unblock && String(c.extraConfig?.allowPrivateTargets ?? "").toLowerCase() !== "true") {
      tried.push(`${c.vendor}(${c.name}): refused — ${compactIp(target)} is an internal/RFC1918 address; set extraConfig.allowPrivateTargets=true on this connector if it also enforces internal segments`);
      continue;
    }
    try {
      const raw = await applyToConnector(c, target, unblock, reason);
      // Redact on the way OUT, not just into last_error. A vendor failure string
      // is quoted verbatim in several of the effectors above (PAN-OS puts the
      // whole request — query string included — in its <msg>), and this detail
      // travels further than the DB column does: into the SOAR case timeline, the
      // API response of the manual block route, and the process log. Scrubbing it
      // in one place and not the other is how a firewall API key ends up in an
      // incident export.
      const r: FirewallActionResult = { ...raw, detail: redactSecrets(raw.detail) };
      await recordOutcome(c.id, tenantId, r.effected, r.effected ? null : r.detail);
      if (r.effected) {
        log.info(`firewall ${unblock ? "unblock" : "block"} effected via ${r.method}: ${r.detail}`, { tenantId, ip: target });
        return r;
      }
      tried.push(`${c.vendor}(${c.name}): ${r.detail}`);
    } catch (e: any) {
      const msg = redactSecrets(e?.message ?? String(e));
      await recordOutcome(c.id, tenantId, false, msg);
      tried.push(`${c.vendor}(${c.name}): ${msg}`);
    }
  }
  // Capped: seven connectors each contributing a vendor error can produce a
  // detail string long enough to be truncated (or rejected) by whatever stores
  // it downstream, and a truncated summary loses the LAST connector's reason —
  // usually the one the operator most needs. Cap here, deliberately, and say
  // that we did.
  const summary = tried.join("; ");
  const capped = summary.length > 1800 ? `${summary.slice(0, 1800)}… (${tried.length} connectors tried; summary truncated)` : summary;
  return {
    effected: false,
    method: "firewall",
    detail: `no firewall connector effected the ${unblock ? "unblock" : "block"} of ${compactIp(target)} — ${capped}`,
  };
}

// ── Connectivity test ────────────────────────────────────────────────────────

/**
 * Read-only reachability + credential + object-existence check. Where possible
 * it verifies the CONFIGURED OBJECT exists, because "credentials are valid" is
 * not the failure operators actually hit — "the alias/tag/group name is a typo,
 * so every block silently lands nowhere" is.
 */
export async function testFirewallConnector(cfg: FirewallConnector): Promise<FirewallTestResult> {
  const t0 = Date.now();
  const ok = (message: string): FirewallTestResult => ({ success: true, vendor: cfg.vendor, message, latencyMs: Date.now() - t0 });
  const no = (message: string): FirewallTestResult => ({ success: false, vendor: cfg.vendor, message, latencyMs: Date.now() - t0 });
  try {
    switch (cfg.vendor) {
      case "panos": {
        const base = requireBaseUrl(cfg);
        const tag = requireObjectName(cfg, "registered-IP tag");
        const key = await panosApiKey(cfg); // also exercises keygen when configured that way
        const vsys = (cfg.extraConfig?.vsys ?? "vsys1").trim() || "vsys1";
        const res = await fwRequest(cfg, `${base}/api/`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ type: "op", cmd: "<show><system><info></info></system></show>", key }).toString(),
          timeoutMs: 20_000,
        });
        if (!res.ok) return no(`HTTP ${res.status} from the PAN-OS API`);
        const reply = parsePanosReply(res.text);
        if (reply.status !== "success") return no(`PAN-OS returned status='${reply.status}': ${reply.messages.join("; ")}`);
        const model = /<model>([^<]+)<\/model>/i.exec(res.text)?.[1] ?? "PAN-OS";
        const ver = /<sw-version>([^<]+)<\/sw-version>/i.exec(res.text)?.[1] ?? "?";
        // Deliberately NOT asserted here: whether a Dynamic Address Group in
        // this vsys actually matches the tag. The DAG match criteria are not
        // exposed by an op command we can rely on across PAN-OS versions, and a
        // fabricated "verified" would be worse than an honest instruction.
        return ok(`Connected to ${model} (PAN-OS ${ver}); will register tag '${tag}' on ${vsys}. Confirm a Dynamic Address Group in ${vsys} matches that tag and a deny rule uses it — this test cannot verify that for you.`);
      }
      case "fortigate": {
        const base = requireBaseUrl(cfg);
        const group = requireObjectName(cfg, "address group");
        if (!cfg.apiKey) return no("no API token configured");
        const vdom = (cfg.extraConfig?.vdom ?? "").trim() || undefined;
        const res = await fwRequest(cfg, fortiUrl(base, `/api/v2/cmdb/firewall/addrgrp/${encodeURIComponent(group)}`, vdom), {
          headers: { Authorization: `Bearer ${cfg.apiKey}` }, timeoutMs: 20_000,
        });
        if (res.status === 401 || res.status === 403) return no("FortiGate rejected the API token (check the token's trusted-host and profile)");
        if (res.status === 404) return no(`address group '${group}' does not exist${vdom ? ` in vdom ${vdom}` : ""}`);
        if (!res.ok) return no(`HTTP ${res.status} from the FortiGate REST API`);
        const members: any[] = res.json<FortiReply>()?.results?.[0]?.member ?? [];
        return ok(`Address group '${group}' found with ${members.length} member(s). Confirm a deny policy references it.`);
      }
      case "opnsense": {
        const base = requireBaseUrl(cfg);
        const alias = requireObjectName(cfg, "firewall alias");
        if (!cfg.apiKey || !cfg.apiSecret) return no("OPNsense needs both an API key and secret");
        const res = await fwRequest(cfg, `${base}/api/firewall/alias_util/list/${encodeURIComponent(alias)}?current=1&rowCount=1`, {
          headers: { Authorization: basicAuth(cfg.apiKey, cfg.apiSecret) }, timeoutMs: 20_000,
        });
        if (res.status === 401) return no("OPNsense rejected the key/secret pair");
        if (!res.ok) return no(`HTTP ${res.status} from the OPNsense API`);
        const j = res.json<any>();
        if (!j || (j.rows === undefined && j.total === undefined)) return no(`alias '${alias}' did not return a table listing — confirm the alias exists and is a host/network type`);
        return ok(`Alias '${alias}' reachable (${j.total ?? 0} entr${(j.total ?? 0) === 1 ? "y" : "ies"}). Confirm a block rule references it.`);
      }
      case "pfsense": {
        const base = requireBaseUrl(cfg);
        const alias = requireObjectName(cfg, "firewall alias");
        const probe = await pfProbe(cfg, base, alias);
        if ("error" in probe) return no(probe.error);
        return ok(`pfSense REST API ${probe.mode} reachable; alias '${alias}' has ${probe.addresses.length} entr${probe.addresses.length === 1 ? "y" : "ies"}. Confirm a block rule references it.`);
      }
      case "cisco_asa": {
        const base = requireBaseUrl(cfg);
        const group = requireObjectName(cfg, "network object-group");
        const res = await fwRequest(cfg, `${base}/api/objects/networkobjectgroups/${encodeURIComponent(group)}`, {
          headers: asaHeaders(cfg), timeoutMs: 20_000,
        });
        if (res.status === 401) return no("ASA rejected the credentials");
        if (res.status === 404) return no(`object-group '${group}' not found, or this image has no REST API agent (removed in ASA 9.17+)`);
        if (!res.ok) return no(`HTTP ${res.status} from the ASA REST API`);
        const members: any[] = res.json<any>()?.members ?? [];
        return ok(`Object-group '${group}' found with ${members.length} member(s). Confirm an ACL denies traffic to/from it.`);
      }
      case "cisco_fmc": {
        const group = requireObjectName(cfg, "network group");
        const ses = await fmcLogin(cfg);
        const base = requireBaseUrl(cfg);
        const res = await fwRequest(cfg, `${base}/api/fmc_config/v1/domain/${encodeURIComponent(ses.domain)}/object/networkgroups?expanded=true&limit=1000`, {
          headers: { "X-auth-access-token": ses.token }, timeoutMs: 25_000,
        });
        if (!res.ok) return no(`HTTP ${res.status} listing FMC network groups`);
        const found = (res.json<any>()?.items ?? []).find((g: any) => g?.name === group);
        if (!found) return no(`network group '${group}' not found in domain ${ses.domain}`);
        const auto = String(cfg.extraConfig?.fmcAutoDeploy ?? "").toLowerCase() === "true";
        return ok(`Authenticated to FMC (domain ${ses.domain}); group '${group}' found. Auto-deploy is ${auto ? "ON" : "OFF — blocks will NOT take effect until you deploy"}.`);
      }
      case "webhook": {
        // A blocklist webhook cannot be exercised without a side effect, so we
        // do NOT send the block payload. We validate the URL against the SSRF
        // policy for THIS connector and probe reachability with a HEAD — and we
        // say plainly what that does and does not prove.
        const e = cfg.extraConfig ?? {};
        const raw = (e.blockUrl || cfg.baseUrl) ?? "";
        if (!raw) return no("no webhook URL configured");
        const probeUrl = renderTemplate(raw, { ip: "192.0.2.1", action: "test", reason: "connectivity test", tag: cfg.objectName ?? "", connector: cfg.name, timestamp: new Date().toISOString() }, "url");
        const res = await fwRequest(cfg, probeUrl, { method: "HEAD", timeoutMs: 15_000 });
        // The status has to be judged, not just printed. Reporting success:true
        // for a 404 or a 502 put a green tick next to a URL that cannot possibly
        // accept a block — the operator's one chance to catch a typo'd path or a
        // dead endpoint BEFORE an incident, spent telling them everything is
        // fine. 405/501 are genuinely fine: plenty of blocklist endpoints accept
        // POST and refuse HEAD, and that answer still proves something is
        // listening. 401/403 likewise prove reachability, but the credential is
        // wrong for a real call, so they are surfaced as a failure.
        const s = res.status;
        if (s === 405 || s === 501) {
          return ok(`Endpoint reachable — it refused HEAD (HTTP ${s}), which is normal for a POST-only blocklist endpoint. This proves the URL resolves and passes the SSRF policy; it does NOT prove the block payload is accepted — set extraConfig.expectResponseContains so real blocks are verified.`);
        }
        if (s === 401 || s === 403) {
          return no(`Endpoint reachable but it rejected the credential (HTTP ${s}) — a real block would be refused the same way. Check the API key and extraConfig.authHeaderName/authHeaderValueTemplate.`);
        }
        if (s >= 400 || s === 0) {
          return no(`Endpoint returned HTTP ${s} to a HEAD on ${new URL(probeUrl).pathname} — the URL resolves but nothing usable is serving that path, so a block would not be accepted. (If this endpoint genuinely only answers POST, it should return 405, not ${s}.)`);
        }
        return ok(`Endpoint reachable (HEAD → HTTP ${s}). This proves the URL resolves and passes the SSRF policy; it does NOT prove the block payload is accepted — set extraConfig.expectResponseContains so real blocks are verified.`);
      }
      default:
        return no(`unknown vendor '${String(cfg.vendor)}'`);
    }
  } catch (err: any) {
    return no(redactSecrets(err?.message ?? String(err)));
  }
}

// ── CRUD ─────────────────────────────────────────────────────────────────────

export async function listFirewallConnectors(tenantId: string): Promise<FirewallConnector[]> {
  await ensureSchema();
  const rows = await db.execute(sql`
    SELECT * FROM firewall_connectors
    WHERE tenant_id = ${tenantId}
    ORDER BY priority ASC, created_at ASC
  `);
  return rowsOf(rows).map(rowToConnector);
}

/** Tenant-scoped by construction: an id alone is never enough to read a row. */
export async function getFirewallConnector(id: string, tenantId: string): Promise<FirewallConnector | null> {
  await ensureSchema();
  const rows = await db.execute(sql`
    SELECT * FROM firewall_connectors WHERE id = ${id} AND tenant_id = ${tenantId}
  `);
  const list = rowsOf(rows);
  return list.length ? rowToConnector(list[0]) : null;
}

export interface FirewallConnectorInput {
  tenantId: string;
  name: string;
  vendor: FirewallVendor;
  baseUrl?: string | null;
  apiKey?: string | null;
  apiSecret?: string | null;
  username?: string | null;
  password?: string | null;
  objectName?: string | null;
  extraConfig?: Record<string, string> | null;
  enabled?: boolean;
  verifyTls?: boolean;
  allowPrivateIp?: boolean;
  priority?: number;
}

function validateInput(data: Partial<FirewallConnectorInput>): void {
  if (data.vendor !== undefined && !FIREWALL_VENDORS.includes(data.vendor)) {
    throw new Error(`unknown firewall vendor '${String(data.vendor)}' (expected one of: ${FIREWALL_VENDORS.join(", ")})`);
  }
  // An unnamed connector is unusable in every place a connector is reported: the
  // dispatcher's "tried" summary, last_error, the audit line. Reject it here so
  // the API answers with the reason instead of a NOT NULL violation from the
  // driver, which reads as an internal error rather than a bad request.
  if (data.name !== undefined && String(data.name).trim() === "") {
    throw new Error("connector name is required");
  }
  if (data.priority !== undefined && !Number.isFinite(Number(data.priority))) {
    throw new Error("priority must be a number");
  }
  if (data.objectName != null && data.objectName !== "" && !OBJECT_NAME_RE.test(data.objectName)) {
    throw new Error("object name must be letters/digits/._- and spaces, max 63 characters");
  }
  if (data.baseUrl != null && data.baseUrl !== "") {
    let u: URL;
    try { u = new URL(data.baseUrl); } catch { throw new Error("base URL is not a valid URL"); }
    if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error("base URL must be http(s)");
    // The SSRF decision itself is made per REQUEST at connect time (see
    // addressVerdict) — this is only an early, friendly rejection of the config
    // that could never work, so the operator finds out at save time and not
    // during an incident.
    const host = u.hostname.replace(/^\[|\]$/g, "");
    if (isMetadataHost(host)) throw new Error("base URL points at a cloud metadata/link-local address");
    if (isIP(host) !== 0 && isPrivateHost(host) && data.allowPrivateIp !== true) {
      throw new Error("base URL is a private address — tick 'allow private management IP' on this connector to permit it (it is off by default for SSRF safety)");
    }
  }
}

/** Credential fields a firewall-connector response masks. */
const FIREWALL_SECRET_FIELDS = ["apiKey", "apiSecret", "password"] as const;

export async function createFirewallConnector(data: FirewallConnectorInput): Promise<FirewallConnector> {
  await ensureSchema();
  // unmaskFirewallSecrets covers the PUT round-trip by restoring the STORED
  // value. A create has no stored value, so the same placeholder would be
  // encrypted and saved as the credential — a connector that looks configured
  // and fails every vendor call. Refuse it here, where the operator can act.
  const maskedField = maskedFieldError(data as any, FIREWALL_SECRET_FIELDS);
  if (maskedField) throw new ValidationError(maskedField);
  const maskedCfg = maskedConfigKey(data.extraConfig as any, () => true);
  if (maskedCfg) {
    throw new ValidationError(`extraConfig.${maskedCfg} is the redaction placeholder shown in API responses, not a credential — supply the real value`);
  }
  // On CREATE these are mandatory, not merely "valid if present" — an INSERT
  // with a missing vendor otherwise reached the database and came back as a
  // NOT NULL constraint error, which the route surfaces as an opaque failure
  // instead of "vendor is required".
  // Everything in this block is the operator's input being judged, so mark it as
  // such once rather than hoping each message happens to contain a word the
  // route's status-code regex looks for.
  try {
    if (!data.name || String(data.name).trim() === "") throw new Error("connector name is required");
    if (!data.vendor) throw new Error(`vendor is required (one of: ${FIREWALL_VENDORS.join(", ")})`);
    validateInput(data);
  } catch (e: any) {
    throw new ValidationError(e?.message ?? String(e));
  }
  const rows = await db.execute(sql`
    INSERT INTO firewall_connectors
      (tenant_id, name, vendor, base_url, api_key, api_secret, username, password,
       object_name, extra_config, enabled, verify_tls, allow_private_ip, priority)
    VALUES
      (${data.tenantId}, ${data.name}, ${data.vendor}, ${data.baseUrl ?? null},
       ${data.apiKey ? encryptField(data.apiKey) : null},
       ${data.apiSecret ? encryptField(data.apiSecret) : null},
       ${data.username ?? null},
       ${data.password ? encryptField(data.password) : null},
       ${data.objectName ?? null},
       ${JSON.stringify(encryptExtraConfig(data.extraConfig ?? {}))}::jsonb,
       ${data.enabled !== false}, ${data.verifyTls !== false}, ${data.allowPrivateIp === true},
       ${Number.isFinite(Number(data.priority)) ? Number(data.priority) : 100})
    RETURNING *
  `);
  const created = rowToConnector(rowsOf(rows)[0]);
  log.info(`firewall connector created: ${created.vendor}/${created.name}`, { tenantId: created.tenantId, allowPrivateIp: created.allowPrivateIp, verifyTls: created.verifyTls });
  return created;
}

export async function updateFirewallConnector(
  id: string,
  data: Partial<FirewallConnectorInput>,
  tenantId: string,
): Promise<FirewallConnector | null> {
  await ensureSchema();
  const existing = await getFirewallConnector(id, tenantId);
  if (!existing) return null;
  // Validate the MERGED row, not the patch: a PATCH that only changes base_url
  // must be judged against the allow-private flag the row already carries, or a
  // connector whose admin enabled the opt-in months ago could never have its
  // address edited again ("private address — tick the opt-in" while it is
  // already ticked).
  validateInput({
    ...data,
    vendor: data.vendor ?? existing.vendor,
    allowPrivateIp: data.allowPrivateIp ?? existing.allowPrivateIp,
  });
  // A new baseUrl/vendor with a masked or omitted secret would send the stored
  // key/password to the new device (server/lib/credentialDestination.ts).
  const moved = credentialMustBeReentered(
    movedDestination([["baseUrl", data.baseUrl, existing.baseUrl], ["vendor", data.vendor, existing.vendor]]),
    [...FIREWALL_SECRET_FIELDS.map((f) => ({ field: f, stored: (existing as any)[f], incoming: (data as any)[f] })),
      ...bagCredentials("extraConfig", existing.extraConfig, data.extraConfig, (k) => EXTRA_CONFIG_SECRET_KEY_RE.test(k))]);
  if (moved) throw new ValidationError(moved);
  // The PATCH answer masks every secret as "***"; one sent back means "unchanged"
  // (it used to be encrypted and stored as the credential).
  data = { ...data };
  unmaskFirewallSecrets(data as Record<string, any>, existing);
  const sets: string[] = [];
  const vals: unknown[] = [];
  const set = (col: string, v: unknown) => { sets.push(`${col} = $${vals.push(v)}`); };

  if (data.name !== undefined) set("name", data.name);
  if (data.vendor !== undefined) set("vendor", data.vendor);
  if (data.baseUrl !== undefined) set("base_url", data.baseUrl);
  if (data.apiKey !== undefined) set("api_key", data.apiKey ? encryptField(data.apiKey) : null);
  if (data.apiSecret !== undefined) set("api_secret", data.apiSecret ? encryptField(data.apiSecret) : null);
  if (data.username !== undefined) set("username", data.username);
  if (data.password !== undefined) set("password", data.password ? encryptField(data.password) : null);
  if (data.objectName !== undefined) set("object_name", data.objectName);
  if (data.extraConfig !== undefined) {
    sets.push(`extra_config = $${vals.push(JSON.stringify(encryptExtraConfig(data.extraConfig ?? {})))}::jsonb`);
  }
  if (data.enabled !== undefined) set("enabled", data.enabled);
  if (data.verifyTls !== undefined) set("verify_tls", data.verifyTls);
  if (data.allowPrivateIp !== undefined) set("allow_private_ip", data.allowPrivateIp);
  if (data.priority !== undefined) set("priority", Number(data.priority)); // finiteness enforced by validateInput above
  if (sets.length === 0) return getFirewallConnector(id, tenantId);

  const idIdx = vals.push(id);
  const tenantIdx = vals.push(tenantId);
  const result = await pool.query(
    `UPDATE firewall_connectors SET ${sets.join(", ")} WHERE id = $${idIdx} AND tenant_id = $${tenantIdx} RETURNING *`,
    vals,
  );
  const list: Record<string, unknown>[] = result.rows ?? [];
  if (list.length === 0) return null;
  // A credential change invalidates any PAN-OS key derived from the old one —
  // without this, rotating the admin password would keep using the cached key
  // for up to an hour and mask the fact that the new credential is wrong.
  for (const k of Array.from(_panKeyCache.keys())) if (k.startsWith(`${id}:`)) _panKeyCache.delete(k);
  _tlsWarned.delete(id);
  _tlsWarned.delete(`http:${id}`);
  return rowToConnector(list[0]);
}

export async function deleteFirewallConnector(id: string, tenantId: string): Promise<boolean> {
  await ensureSchema();
  const rows = await db.execute(sql`
    DELETE FROM firewall_connectors WHERE id = ${id} AND tenant_id = ${tenantId} RETURNING id
  `);
  for (const k of Array.from(_panKeyCache.keys())) if (k.startsWith(`${id}:`)) _panKeyCache.delete(k);
  return rowsOf(rows).length > 0;
}

/**
 * Build a transient (never-persisted) connector from an in-progress form so the
 * UI can validate credentials BEFORE committing a row — mirrors
 * POST /api/edr-collectors/test.
 */
export function transientFirewallConnector(tenantId: string, body: Record<string, any>): FirewallConnector {
  return {
    id: "transient-test",
    tenantId,
    name: String(body.name ?? "test"),
    vendor: body.vendor as FirewallVendor,
    baseUrl: (body.baseUrl as string | null) ?? null,
    apiKey: (body.apiKey as string | null) ?? null,
    apiSecret: (body.apiSecret as string | null) ?? null,
    username: (body.username as string | null) ?? null,
    password: (body.password as string | null) ?? null,
    objectName: (body.objectName as string | null) ?? null,
    extraConfig: (body.extraConfig as Record<string, string>) ?? {},
    enabled: true,
    verifyTls: body.verifyTls !== false,
    allowPrivateIp: body.allowPrivateIp === true,
    priority: Number(body.priority ?? 100),
    lastUsedAt: null,
    lastError: null,
    blocksEffected: 0,
    createdAt: new Date(),
  };
}
