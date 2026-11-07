// INTEGRATION REQUIRED - Add to server/index.ts:
// import { startCommunitySyncCycle } from "./communityThreatNetwork";
// startCommunitySyncCycle();
//
// Routes to add:
// GET /api/community/config → get opt-in config
// POST /api/community/opt-in → enable sharing
// POST /api/community/opt-out → disable sharing
// GET /api/community/feed → recent community IOCs
// GET /api/community/stats → contribution stats
// POST /api/community/sync → manual sync

/**
 * ExSIEM Community Threat Intelligence Sharing Network
 *
 * Opt-in anonymous IOC sharing between ExSIEM installations.
 * Think VirusTotal's community — but built into the SIEM itself.
 *
 * HOW IT WORKS:
 *   1. When high-confidence IOCs (threat score > 7) are created locally, they
 *      are optionally hashed and contributed to the community feed.
 *   2. An OPTIONAL simulated feed (500 pre-seeded sample IOCs + a small batch of
 *      synthetic "new sightings" each sync) for demos. It is OFF unless
 *      COMMUNITY_SIMULATE_FEED=true is set explicitly.
 *
 *      It used to be the DEFAULT (opt-out), and this header used to say so —
 *      "set COMMUNITY_SIMULATE_FEED=false to run real-data-only" — which meant a
 *      production install silently carried invented indicators unless somebody
 *      knew to turn them off. Threat intel is what operators block on, so the
 *      default is now: invent nothing.
 *
 *      When it IS enabled, every synthetic row is flagged is_simulated = TRUE,
 *      surfaced by the feed API, and badged "SAMPLE" in the UI. Note that
 *      total_contributed / total_received on the config row DO count simulated
 *      sightings while simulation is on — that is the operator's own opt-in
 *      demo data, not intelligence from a peer.
 *   3. "Seen by N others" enrichment gives every IOC lookup community context.
 *   4. A 30-minute background cycle syncs all opted-in tenants.
 *
 * PRIVACY MODEL:
 *   - IPs are anonymized: first 2 octets kept ("192.168.x.x") or full-hash only
 *   - A rotating monthly installation ID prevents long-term tracking
 *   - No raw log data, user data, or organizational metadata is ever shared
 */

import { db } from "./db";
import { tenants } from "@shared/schema";
import { eq, and, desc, sql, gte, or } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { randomUUID, createHash, createHmac, hkdfSync } from "crypto";
import { isAllowedFetchUrl } from "./security";
import { isPublicFetchUrlSafe, isPrivateHost } from "./lib/ssrfGuard";
import {
  pgTable,
  uuid,
  text,
  boolean,
  integer,
  timestamp,
  jsonb,
} from "drizzle-orm/pg-core";

const log = createChildLogger("community-net");

// ── Inline Schema ─────────────────────────────────────────────────────────────

export const communityShares = pgTable("community_shares", {
  id: uuid("id").primaryKey().defaultRandom(),
  tenantId: text("tenant_id").notNull(),
  iocType: text("ioc_type").notNull(), // "ip" | "domain" | "url" | "hash_md5" | "hash_sha256" | "email" | "cve"
  iocValue: text("ioc_value").notNull(), // anonymized value
  iocValueHash: text("ioc_value_hash").notNull(), // SHA256 of actual value for matching
  threatLevel: text("threat_level").notNull(), // "critical" | "high" | "medium" | "low"
  tags: jsonb("tags").$type<string[]>().default([]),
  malwareFamily: text("malware_family"),
  firstSeenLocally: timestamp("first_seen_locally").defaultNow(),
  sharedAt: timestamp("shared_at").defaultNow(),
  isContributed: boolean("is_contributed").default(false),
  isReceived: boolean("is_received").default(false),
  communitySeenCount: integer("community_seen_count").default(1),
  communityFirstSeen: timestamp("community_first_seen"),
  communityLatestSeen: timestamp("community_latest_seen"),
  sourceAnonymizedId: text("source_anonymized_id"),
  // Honesty marker: TRUE for the built-in demo/sample feed (pre-seeded IOCs and
  // the simulated 30-min "new sightings"). A real IOC contributed by this install
  // or received from a real central endpoint is FALSE. Surfaced in the feed API so
  // the UI can badge synthetic entries and analysts never mistake sample data for
  // live community intelligence.
  isSimulated: boolean("is_simulated").default(false),
  createdAt: timestamp("created_at").defaultNow(),
});

export const communityFeedConfig = pgTable("community_feed_config", {
  id: uuid("id").primaryKey().defaultRandom(),
  tenantId: text("tenant_id").notNull().unique(),
  isOptedIn: boolean("is_opted_in").default(false),
  shareThreshold: text("share_threshold").default("high"), // "critical" | "high" | "medium"
  anonymizationLevel: text("anonymization_level").default("partial"), // "full" | "partial"
  installationId: text("installation_id"),
  lastSyncAt: timestamp("last_sync_at"),
  totalContributed: integer("total_contributed").default(0),
  totalReceived: integer("total_received").default(0),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// ── Types ─────────────────────────────────────────────────────────────────────

type IocType = "ip" | "domain" | "url" | "hash_md5" | "hash_sha256" | "email" | "cve";
type ThreatLevel = "critical" | "high" | "medium" | "low";

interface CommunityIOC {
  iocType: IocType;
  iocValue: string;
  iocValueHash: string;
  threatLevel: ThreatLevel;
  tags: string[];
  malwareFamily?: string;
  communitySeenCount: number;
  communityFirstSeen: Date;
  communityLatestSeen: Date;
  sourceAnonymizedId: string;
}

// ── Utility ───────────────────────────────────────────────────────────────────

/** Plain SHA-256. Used ONLY to synthesise realistic-looking sample malware
 *  hashes for the built-in demo corpus — a hash indicator's value IS a hash.
 *  Never use it to stand in for an indicator that must not be recoverable;
 *  indicatorDigest() is for that. */
function sha256(value: string): string {
  return createHash("sha256").update(value.toLowerCase().trim()).digest("hex");
}

/**
 * The one-way form of a real indicator.
 *
 * A bare SHA-256 of an indicator is not anonymisation, it is an encoding. The
 * whole IPv4 space is 2^32 values — a complete reverse table is minutes of work
 * on a laptop — and public zone and domain lists cover essentially every domain
 * an analyst would share. So `anonymization_level = "full"` stored a value that
 * anyone reading the table could turn back into the address, and, worse,
 * `ioc_value_hash` stored that same recoverable digest ON EVERY ROW regardless
 * of level: an operator on the default "partial" setting saw `1.2.x.x` in
 * ioc_value while the column beside it gave the last two octets away.
 *
 * An HMAC under a key derived from this install's FIELD_ENCRYPTION_KEY has the
 * same properties the dedup index needs — deterministic, collision-resistant,
 * stable for the life of the install — while a reader without the key has
 * nothing to reverse.
 *
 * The key is INSTALL-LOCAL by design. Nothing leaves this deployment today
 * (community_shares is a local table and the "network" is simulated), and the
 * moment it does, matching indicators between two installs will need a digest
 * both peers can compute — which is a key exchange, not a bare hash. Making
 * that impossible to do accidentally is the point.
 *
 * Existing rows keep the digests they were written with, so an indicator shared
 * before this change can be contributed once more under its new digest. One
 * duplicate per previously-shared indicator, no loss.
 */
const INDICATOR_DIGEST_INFO = "exsiem-community-indicator-v1";
let _indicatorKey: Buffer | null = null;
function indicatorKey(): Buffer {
  if (!_indicatorKey) {
    const raw = process.env.FIELD_ENCRYPTION_KEY ?? process.env.SESSION_SECRET;
    if (!raw) throw new Error("FIELD_ENCRYPTION_KEY or SESSION_SECRET required to digest community indicators");
    _indicatorKey = Buffer.from(hkdfSync("sha256", raw, "", INDICATOR_DIGEST_INFO, 32));
  }
  return _indicatorKey;
}

export function indicatorDigest(value: string): string {
  return createHmac("sha256", indicatorKey()).update(value.toLowerCase().trim(), "utf8").digest("hex");
}

function anonymizeIp(ip: string, level: "full" | "partial"): string {
  if (level === "full") return indicatorDigest(ip);
  const parts = ip.split(".");
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.x.x`;
  }
  // IPv6 — keep first group only
  const v6parts = ip.split(":");
  return `${v6parts[0]}:x:x:x:x:x:x:x`;
}

function anonymizeValue(
  value: string,
  type: IocType,
  level: "full" | "partial"
): string {
  if (level === "full") return indicatorDigest(value);
  if (type === "ip") return anonymizeIp(value, level);
  if (type === "domain") {
    // Keep TLD + 1 level: evil.com → *.com; sub.evil.com → *.evil.com
    const parts = value.split(".");
    if (parts.length > 2) {
      return `*.${parts.slice(-2).join(".")}`;
    }
    return value; // short domains kept as-is
  }
  // URLs, hashes, emails, CVEs — partial just keeps first chars + hash suffix
  if (type === "url") {
    try {
      const u = new URL(value);
      return `${u.protocol}//${u.hostname}/[redacted]`;
    } catch {
      return value.substring(0, 30) + "...";
    }
  }
  if (type === "email") {
    const [local, domain] = value.split("@");
    return `${local[0]}***@${domain}`;
  }
  return value;
}

/** Synthetic contributors for the built-in demo corpus. Fixed so a demo row
 *  looks like it came from one of a handful of peers, which is what a real
 *  community feed looks like. */
const DEMO_SOURCE_IDS = Array.from({ length: 12 }, (_, i) =>
  `src-${createHash("sha256").update(`exsiem-demo-contributor-${i}`).digest("hex").substring(0, 16)}`);

function randomSeenCount(): number {
  return Math.floor(Math.random() * (2000 - 50 + 1)) + 50;
}

function daysAgo(n: number): Date {
  const d = new Date();
  d.setDate(d.getDate() - n);
  return d;
}

// ── Pre-seed data ─────────────────────────────────────────────────────────────

interface SeedIOC {
  iocType: IocType;
  iocValue: string;
  threatLevel: ThreatLevel;
  tags: string[];
  malwareFamily?: string;
}

function buildSeedData(): SeedIOC[] {
  const entries: SeedIOC[] = [];

  // ── C2 IPs (Tor exit node patterns, known bulletproof hosting) ──────────────
  const c2Ips = [
    "185.220.101.34", "185.220.101.47", "185.220.101.182", "185.220.101.200",
    "185.220.102.8",  "185.220.102.244","185.220.103.5",   "185.220.103.112",
    "45.142.212.10",  "45.142.212.44",  "45.142.212.100",  "45.142.212.155",
    "45.142.212.200", "45.142.212.244", "91.219.216.7",    "91.219.216.52",
    "91.219.216.99",  "91.219.216.140", "91.219.216.201",  "91.219.216.250",
    "194.165.16.11",  "194.165.16.58",  "194.165.16.103",  "194.165.17.22",
    "194.165.17.67",  "194.165.17.111", "194.165.17.200",  "194.165.18.9",
    "193.32.162.50",  "193.32.162.100", "193.32.162.150",  "193.32.163.4",
    "193.32.163.88",  "193.32.163.222", "5.2.69.14",       "5.2.69.122",
    "5.2.69.200",     "5.2.70.33",      "5.2.70.77",       "5.2.70.199",
    "176.10.99.200",  "176.10.99.201",  "176.10.99.202",   "176.10.99.203",
    "176.10.104.50",  "176.10.104.100", "176.10.104.150",  "176.10.104.200",
    "104.244.73.14",  "104.244.74.252",
  ];
  for (const ip of c2Ips) {
    entries.push({
      iocType: "ip",
      iocValue: ip,
      threatLevel: "critical",
      tags: ["c2", "tor-exit", "botnet"],
      malwareFamily: ["Cobalt Strike", "Emotet", "TrickBot", "Qakbot", "IcedID"][
        Math.floor(Math.random() * 5)
      ],
    });
  }

  // ── Malware C2 Domains ────────────────────────────────────────────────────
  const malwareDomains = [
    "update-cdn-secure.net",      "microsoft-update-kb.com",
    "googlesyndication-cdn.net",  "windowsupdate-kb.info",
    "cloudflare-security.net",    "secure-cdn-delivery.com",
    "update-service-win.com",     "ms-license-validation.net",
    "adobe-flash-update.net",     "java-runtime-update.com",
    "chrome-extension-sync.net",  "firefox-update-cdn.com",
    "ssl-certificate-check.net",  "captcha-verification.net",
    "cdn-static-assets.net",      "media-content-delivery.com",
    "analytics-telemetry.net",    "error-report-service.com",
    "crash-dump-analytics.net",   "telemetry-collector.com",
    "patch-tuesday-update.net",   "defender-update-cdn.com",
    "threat-protect-live.com",    "malwarebytes-update.net",
    "kaspersky-telemetry.net",    "norton-safe-web.net",
    "endpoint-protection-cdn.com","firewall-rule-update.net",
    "log-collector-service.com",  "auth-bypass-tool.net",
    "credential-harvester.com",   "keylogger-panel.net",
    "rat-c2-server.com",          "botnet-command.net",
    "payload-delivery-cdn.com",   "dropper-stage2.net",
    "cobalt-beacon-host.com",     "empire-c2-backend.net",
    "metasploit-listener.com",    "havoc-c2-framework.net",
    "brute-force-proxy.com",      "ssh-scanner-host.net",
    "rdp-bruteforce-bot.com",     "smtp-relay-spam.net",
    "phishing-kit-host.com",      "spearphish-lure.net",
    "invoice-lure-cdn.com",       "bank-login-fake.net",
    "office365-phish.com",        "microsoft-sso-fake.net",
  ];
  for (const domain of malwareDomains) {
    entries.push({
      iocType: "domain",
      iocValue: domain,
      threatLevel: Math.random() > 0.3 ? "critical" : "high",
      tags: ["c2", "malware", "phishing"],
      malwareFamily: [
        "Emotet", "TrickBot", "Qakbot", "IcedID", "Cobalt Strike",
        "AsyncRAT", "NjRAT", "RedLine", "Raccoon", "Vidar",
      ][Math.floor(Math.random() * 10)],
    });
  }

  // ── Malware Hashes (SHA256) ───────────────────────────────────────────────
  const hashFamilies: Array<{ family: string; level: ThreatLevel }> = [
    { family: "Emotet",        level: "critical" },
    { family: "Cobalt Strike", level: "critical" },
    { family: "TrickBot",      level: "critical" },
    { family: "Qakbot",        level: "critical" },
    { family: "IcedID",        level: "high"     },
    { family: "AsyncRAT",      level: "high"     },
    { family: "NjRAT",         level: "high"     },
    { family: "RedLine",       level: "high"     },
    { family: "Raccoon",       level: "high"     },
    { family: "Vidar",         level: "high"     },
    { family: "LockBit",       level: "critical" },
    { family: "BlackCat",      level: "critical" },
    { family: "Conti",         level: "critical" },
    { family: "Ryuk",          level: "critical" },
    { family: "REvil",         level: "critical" },
    { family: "Medusa",        level: "critical" },
    { family: "Cl0p",          level: "critical" },
    { family: "BlackBasta",    level: "critical" },
    { family: "MimiKatz",      level: "high"     },
    { family: "Metasploit",    level: "high"     },
  ];
  for (const { family, level } of hashFamilies) {
    for (let i = 0; i < 10; i++) {
      // Deterministic-looking but fake SHA256 hashes
      const seed = `${family}-sample-${i}-exsiem-community-seed-2024`;
      entries.push({
        iocType: "hash_sha256",
        iocValue: sha256(seed),
        threatLevel: level,
        tags: ["malware", "ransomware", family.toLowerCase().replace(" ", "-")],
        malwareFamily: family,
      });
    }
  }

  // ── Phishing / Malware URLs ───────────────────────────────────────────────
  const phishUrls = [
    "http://update-cdn-secure.net/payload/stage2.exe",
    "http://microsoft-update-kb.com/kb4571756/update.dll",
    "https://googlesyndication-cdn.net/scripts/loader.js",
    "http://windowsupdate-kb.info/download/patch.msi",
    "https://cloudflare-security.net/challenge/bot.php",
    "http://secure-cdn-delivery.com/files/dropper.zip",
    "http://update-service-win.com/critical/hotfix.exe",
    "https://ms-license-validation.net/activate.php",
    "http://phishing-kit-host.com/o365/login.html",
    "https://bank-login-fake.net/secure/verify.php",
    "http://invoice-lure-cdn.com/inv-2024-09384.xlsm",
    "https://spearphish-lure.net/hr-update/form.html",
    "http://credential-harvester.com/collect.php",
    "https://office365-phish.com/auth/signin.aspx",
    "http://microsoft-sso-fake.net/common/oauth2/token",
  ];
  for (const url of phishUrls) {
    entries.push({
      iocType: "url",
      iocValue: url,
      threatLevel: "high",
      tags: ["phishing", "malware-delivery", "initial-access"],
      malwareFamily: undefined,
    });
  }

  // ── CVEs actively exploited in the wild ─────────────────────────────────
  const hotCves: Array<{ cve: string; tags: string[]; level: ThreatLevel }> = [
    { cve: "CVE-2024-21412", tags: ["windows", "zero-day", "smartscreen-bypass"], level: "critical" },
    { cve: "CVE-2024-26234", tags: ["windows", "driver", "proxy-bypass"],          level: "high"     },
    { cve: "CVE-2024-1709",  tags: ["connectwise", "screenconnect", "rce"],         level: "critical" },
    { cve: "CVE-2024-1708",  tags: ["connectwise", "screenconnect", "lpe"],         level: "high"     },
    { cve: "CVE-2023-46805", tags: ["ivanti", "vpn", "auth-bypass"],                level: "critical" },
    { cve: "CVE-2024-21887", tags: ["ivanti", "vpn", "rce"],                        level: "critical" },
    { cve: "CVE-2023-48788", tags: ["fortinet", "forticlientems", "sqli"],          level: "critical" },
    { cve: "CVE-2024-23897", tags: ["jenkins", "rce", "arbitrary-file-read"],       level: "critical" },
    { cve: "CVE-2024-20253", tags: ["cisco", "unified-comms", "rce"],               level: "critical" },
    { cve: "CVE-2024-27198", tags: ["teamcity", "auth-bypass", "rce"],              level: "critical" },
    { cve: "CVE-2024-27199", tags: ["teamcity", "auth-bypass"],                     level: "high"     },
    { cve: "CVE-2024-3400",  tags: ["palo-alto", "pan-os", "rce", "zero-day"],      level: "critical" },
    { cve: "CVE-2024-6387",  tags: ["openssh", "regression", "rce"],                level: "critical" },
    { cve: "CVE-2024-4577",  tags: ["php", "windows", "rce"],                       level: "critical" },
    { cve: "CVE-2023-22527", tags: ["confluence", "ognl-injection", "rce"],         level: "critical" },
  ];
  for (const { cve, tags, level } of hotCves) {
    entries.push({
      iocType: "cve",
      iocValue: cve,
      threatLevel: level,
      tags: [...tags, "actively-exploited"],
      malwareFamily: undefined,
    });
  }

  // ── Attacker emails (spearphishing senders) ───────────────────────────────
  const attackerEmails = [
    "noreply@microsoft-update-kb.com",
    "support@windowsupdate-kb.info",
    "billing@ms-license-validation.net",
    "hr@invoice-lure-cdn.com",
    "security@cloudflare-security.net",
    "admin@credential-harvester.com",
    "it-helpdesk@microsoft-sso-fake.net",
    "payroll@spearphish-lure.net",
  ];
  for (const email of attackerEmails) {
    entries.push({
      iocType: "email",
      iocValue: email,
      threatLevel: "medium",
      tags: ["phishing", "spearphishing", "bec"],
      malwareFamily: undefined,
    });
  }

  // ── MD5 hashes (older malware samples) ───────────────────────────────────
  for (let i = 0; i < 30; i++) {
    const family = hashFamilies[i % hashFamilies.length];
    const seed = `md5-legacy-${family.family}-${i}-exsiem-2023`;
    entries.push({
      iocType: "hash_md5",
      iocValue: createHash("md5").update(seed).digest("hex"),
      threatLevel: family.level,
      tags: ["malware", "legacy-sample"],
      malwareFamily: family.family,
    });
  }

  return entries;
}

// ── Ensure tables exist ───────────────────────────────────────────────────────

let _communityTablesReady = false;
// Cache the in-flight DDL and serialize it with an advisory lock. On a cold boot
// several requests hit the community endpoints at once; without this each ran the
// CREATE TABLE/INDEX block concurrently, and a raced/caught DDL error left a table
// or index half-created so the follow-up SELECT in /api/community/stats 500'd
// (the cold-start 500 the UI click-through caught). Whoever holds the lock creates
// everything; the rest run genuine no-ops after it exists.
let _communityTablesInit: Promise<void> | null = null;
async function ensureTables(): Promise<void> {
  if (_communityTablesReady) return;
  if (!_communityTablesInit) {
    _communityTablesInit = ensureTablesOnce()
      .then(() => { _communityTablesReady = true; })
      .catch((e: any) => { _communityTablesInit = null; throw e; });
  }
  await _communityTablesInit;
}

async function ensureTablesOnce(): Promise<void> {
  try {
    await db.transaction(async (tx: typeof db) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext('exsiem:community_tables'))`);
    await tx.execute(sql`
      CREATE TABLE IF NOT EXISTS community_shares (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id TEXT NOT NULL,
        ioc_type TEXT NOT NULL,
        ioc_value TEXT NOT NULL,
        ioc_value_hash TEXT NOT NULL,
        threat_level TEXT NOT NULL,
        tags JSONB DEFAULT '[]',
        malware_family TEXT,
        first_seen_locally TIMESTAMPTZ DEFAULT NOW(),
        shared_at TIMESTAMPTZ DEFAULT NOW(),
        is_contributed BOOLEAN DEFAULT FALSE,
        is_received BOOLEAN DEFAULT FALSE,
        community_seen_count INTEGER DEFAULT 1,
        community_first_seen TIMESTAMPTZ,
        community_latest_seen TIMESTAMPTZ,
        source_anonymized_id TEXT,
        is_simulated BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);
    // Existing installs pre-date the honesty marker — add it idempotently.
    await tx.execute(sql`
      ALTER TABLE community_shares
      ADD COLUMN IF NOT EXISTS is_simulated BOOLEAN DEFAULT FALSE
    `);

    await tx.execute(sql`
      CREATE TABLE IF NOT EXISTS community_feed_config (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id TEXT NOT NULL UNIQUE,
        is_opted_in BOOLEAN DEFAULT FALSE,
        share_threshold TEXT DEFAULT 'high',
        anonymization_level TEXT DEFAULT 'partial',
        installation_id TEXT,
        last_sync_at TIMESTAMPTZ,
        total_contributed INTEGER DEFAULT 0,
        total_received INTEGER DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    // Index for fast lookups. No (tenant_id)-only index: it is a prefix of
    // idx_community_shares_received below, and EXPLAIN showed the planner using
    // the wider one for every tenant-scoped statement even with both present
    // (EXSIEM-110-R08; migrations/0044 drops it on existing installs).
    await tx.execute(sql`
      CREATE INDEX IF NOT EXISTS idx_community_shares_hash
        ON community_shares (ioc_value_hash)
    `);
    await tx.execute(sql`
      CREATE INDEX IF NOT EXISTS idx_community_shares_received
        ON community_shares (tenant_id, is_received)
    `);

    // The arbiter for this module's three ON CONFLICT DO NOTHING inserts.
    // Without a unique constraint those clauses were dead — re-sharing an IOC
    // (or automation re-detecting one) inserted a full duplicate row every
    // time, and the contribution counters inflated with it. Existing installs
    // may already hold duplicates, which would make CREATE UNIQUE INDEX fail —
    // dedup first, but only on the boot where the index doesn't exist yet.
    const idxExists: any = await tx.execute(sql`
      SELECT 1 FROM pg_indexes WHERE indexname = 'uq_community_shares_identity'
    `);
    if (((idxExists.rows ?? idxExists) as any[]).length === 0) {
      await tx.execute(sql`
        DELETE FROM community_shares a
        USING community_shares b
        WHERE a.ctid > b.ctid
          AND a.tenant_id = b.tenant_id
          AND a.ioc_type = b.ioc_type
          AND a.ioc_value_hash = b.ioc_value_hash
          AND COALESCE(a.is_received, FALSE) = COALESCE(b.is_received, FALSE)
      `);
      await tx.execute(sql`
        CREATE UNIQUE INDEX IF NOT EXISTS uq_community_shares_identity
          ON community_shares (tenant_id, ioc_type, ioc_value_hash, COALESCE(is_received, FALSE))
      `);
    }
    });
  } catch (err: any) {
    log.warn(`ensureTables partial error (likely already exists): ${err?.message ?? String(err)}`, { stack: err?.stack });
    throw err; // let ensureTables() reset its promise cache so a later call retries
  }
}

// ── Seed community data ────────────────────────────────────────────────────────

/**
 * Whether the built-in SIMULATED feed (sample seeding + synthetic sightings) is
 * active.
 *
 * OPT-IN, NOT OPT-OUT. This used to default ON (`!== "false"`), so every
 * production install silently carried invented IOCs — fabricated IPs in
 * 185.220.100.0/24, invented malware families, random "first seen" dates and
 * seen-counts — indistinguishable in the UI from intelligence contributed by
 * real peers. Threat intel is a thing operators BLOCK on: a fabricated indicator
 * is a fabricated block. Simulation now requires an explicit
 * COMMUNITY_SIMULATE_FEED=true, so a deployment that says nothing gets nothing
 * invented.
 */
export function simulationEnabled(): boolean {
  return process.env.COMMUNITY_SIMULATE_FEED === "true";
}

async function seedCommunityData(tenantId: string): Promise<void> {
  // Real-data-only mode: never plant sample IOCs.
  if (!simulationEnabled()) {
    log.info(`COMMUNITY_SIMULATE_FEED=false — skipping sample IOC seeding for tenant ${tenantId} (real-data-only)`);
    return;
  }

  // Check if already seeded for this tenant
  const existing = await db.execute(sql`
    SELECT COUNT(*) as cnt
    FROM community_shares
    WHERE tenant_id = ${tenantId}
      AND is_received = TRUE
  `);
  const count = Number((existing.rows[0] as any)?.cnt ?? 0);
  if (count > 0) {
    log.debug(`Community data already seeded for tenant ${tenantId} (${count} entries)`);
    return;
  }

  log.info(`Seeding community IOC database for tenant ${tenantId}...`);
  const seeds = buildSeedData();

  // Pre-compute all rows in-memory then batch-insert in 500-row chunks (N inserts → ceil(N/500))
  const rows = seeds.map(seed => {
    const firstSeen = daysAgo(Math.floor(Math.random() * 365));
    const latestSeen = daysAgo(Math.floor(Math.random() * 7));
    return {
      tenantId,
      iocType: seed.iocType,
      iocValue: anonymizeValue(seed.iocValue, seed.iocType, "partial"),
      iocValueHash: indicatorDigest(seed.iocValue),
      threatLevel: seed.threatLevel,
      tags: seed.tags,
      malwareFamily: seed.malwareFamily ?? null,
      firstSeenLocally: firstSeen,
      sharedAt: firstSeen,
      isContributed: false,
      isReceived: true,
      communitySeenCount: randomSeenCount(),
      communityFirstSeen: firstSeen,
      communityLatestSeen: latestSeen,
      // A SOURCE id, not an indicator one. Deriving it from the indicator made it
      // both a reversible encoding of that indicator and a useless identity — two
      // indicators from the same notional contributor got different "sources".
      // The demo corpus draws from a fixed pool of synthetic contributors instead.
      sourceAnonymizedId: DEMO_SOURCE_IDS[Math.floor(Math.random() * DEMO_SOURCE_IDS.length)],
      isSimulated: true, // built-in sample data — never presented as real intel
    };
  });

  const CHUNK = 500;
  for (let i = 0; i < rows.length; i += CHUNK) {
    await db.insert(communityShares).values(rows.slice(i, i + CHUNK) as any).onConflictDoNothing();
  }

  log.info(`Seeded ${seeds.length} community IOCs for tenant ${tenantId}`);
}

// ── Config management ─────────────────────────────────────────────────────────

async function getOrCreateConfig(tenantId: string): Promise<any> {
  const existing = await db.execute(sql`
    SELECT * FROM community_feed_config WHERE tenant_id = ${tenantId}
  `);
  if (existing.rows.length > 0) return existing.rows[0];

  await db.execute(sql`
    INSERT INTO community_feed_config (tenant_id, is_opted_in, share_threshold, anonymization_level)
    VALUES (${tenantId}, FALSE, 'high', 'partial')
    ON CONFLICT (tenant_id) DO NOTHING
  `);

  const created = await db.execute(sql`
    SELECT * FROM community_feed_config WHERE tenant_id = ${tenantId}
  `);
  return created.rows[0];
}

// ── Exported API ──────────────────────────────────────────────────────────────

/**
 * Initialize the community network for a tenant.
 * Sets up config if not exists and seeds community data on first call.
 */
export async function initCommunityNetwork(tenantId: string): Promise<void> {
  try {
    await ensureTables();
    await getOrCreateConfig(tenantId);
    await seedCommunityData(tenantId);
    log.info(`Community network initialized for tenant ${tenantId}`);
  } catch (err: any) {
    log.error(`Failed to init community network for ${tenantId}: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

/**
 * Share an IOC to the community feed.
 * The IOC is anonymized before insertion. If opted-out, this is a no-op.
 */
// Internal-only name suffixes that identify a contributor's private infrastructure —
// these must never be contributed (worthless as shared intel, and a topology leak).
const INTERNAL_NAME_RE = /(?:^|\.)(?:local|internal|intranet|corp|lan|home|localdomain)$|^localhost$/i;

// A private / reserved / internal-only indicator must NOT be contributed to the
// community feed. A 10.x/192.168.x/169.254.x address (or an `*.internal` host, or a
// URL pointing at one) means nothing to another org and leaks the contributor's
// internal network topology. Threat-intel follow-up: private-IP exclusion before share.
export function isNonShareableIndicator(iocType: IocType, value: string): boolean {
  const v = (value ?? "").trim();
  if (!v) return true;
  if (iocType === "ip") return isPrivateHost(v);
  if (iocType === "domain") return INTERNAL_NAME_RE.test(v) || isPrivateHost(v);
  if (iocType === "url") {
    try {
      const host = new URL(v.includes("://") ? v : `http://${v}`).hostname.replace(/^\[|\]$/g, "");
      return isPrivateHost(host) || INTERNAL_NAME_RE.test(host);
    } catch { return false; }
  }
  if (iocType === "email") {
    const domain = v.split("@").pop() ?? "";
    return INTERNAL_NAME_RE.test(domain) || isPrivateHost(domain);
  }
  return false;
}

/**
 * Share an indicator to the community.
 *
 * Returns a DISCRIMINATED RESULT rather than void. Every early return below is a
 * legitimate refusal — not opted in, below the share threshold, a non-shareable
 * indicator — but the caller could not tell any of them from success, so
 * /api/community/share replied "IOC shared to community" unconditionally. An
 * admin who was opted OUT was told their indicator had been shared with the
 * world.
 */
export type ShareOutcome =
  | { status: "shared" }
  | { status: "skipped"; reason: string };

export async function shareIOC(iocEntry: any, tenantId: string): Promise<ShareOutcome> {
  try {
    const config = await getOrCreateConfig(tenantId);
    if (!config || !config.is_opted_in) return { status: "skipped", reason: "this tenant is not opted in to community sharing" };

    const thresholdOrder: ThreatLevel[] = ["medium", "high", "critical"];
    const threshold = (config.share_threshold as ThreatLevel) ?? "high";
    const iocLevel = (iocEntry.threatLevel ?? iocEntry.threat_level ?? "low") as ThreatLevel;

    if (thresholdOrder.indexOf(iocLevel) < thresholdOrder.indexOf(threshold)) return { status: "skipped", reason: `threat level '${iocLevel}' is below this tenant's share threshold '${threshold}'` };

    const iocType = (iocEntry.iocType ?? iocEntry.ioc_type ?? "ip") as IocType;
    const rawValue: string = iocEntry.value ?? iocEntry.iocValue ?? "";
    if (!rawValue) return { status: "skipped", reason: "indicator has no value" };

    // Never contribute a private / reserved / internal-only indicator (RFC1918 /
    // loopback / link-local IP, *.internal host, URL/email at a private host). It is
    // useless as shared intel and would leak this install's internal topology.
    if (isNonShareableIndicator(iocType, rawValue)) return { status: "skipped", reason: "indicator is private/internal and must not leave this deployment" };

    const anonLevel = (config.anonymization_level as "full" | "partial") ?? "partial";
    const anonValue = anonymizeValue(rawValue, iocType, anonLevel);
    const valueHash = indicatorDigest(rawValue);
    const installId = config.installation_id ?? "unknown";

    // Insert locally as a contributed entry
    const shareIns: any = await db.execute(sql`
      INSERT INTO community_shares (
        tenant_id, ioc_type, ioc_value, ioc_value_hash,
        threat_level, tags, malware_family,
        first_seen_locally, shared_at,
        is_contributed, is_received,
        community_seen_count,
        community_first_seen, community_latest_seen,
        source_anonymized_id
      ) VALUES (
        ${tenantId}, ${iocType}, ${anonValue}, ${valueHash},
        ${iocLevel},
        ${JSON.stringify(iocEntry.tags ?? [])},
        ${iocEntry.malwareFamily ?? iocEntry.malware_family ?? null},
        NOW(), NOW(),
        TRUE, FALSE,
        1,
        NOW(), NOW(),
        ${installId}
      )
      ON CONFLICT DO NOTHING
      RETURNING id
    `);

    // Count the contribution only when a row was actually inserted — re-sharing
    // an already-shared IOC used to bump total_contributed on every call, so
    // the counter stopped reflecting distinct indicators.
    if (((shareIns.rows ?? shareIns) as any[]).length > 0) {
      await db.execute(sql`
        UPDATE community_feed_config
        SET total_contributed = total_contributed + 1, updated_at = NOW()
        WHERE tenant_id = ${tenantId}
      `);
    }

    // Simulate POST to a real community endpoint (graceful fallback)
    try {
      const endpoint = process.env.COMMUNITY_ENDPOINT;
      if (endpoint) {
        // DNS-resolving SSRF guard (matches the MISP pattern) — the lexical
        // isAllowedFetchUrl alone is DNS-rebinding-susceptible. Verify the
        // resolved host is public before sending the (anonymized) IOC + install id.
        try { if (new URL(endpoint).protocol !== "https:") throw new Error("COMMUNITY_ENDPOINT must use HTTPS"); } catch (e: any) { throw e; }
        if (!isAllowedFetchUrl(endpoint) || !(await isPublicFetchUrlSafe(endpoint))) {
          throw new Error("COMMUNITY_ENDPOINT must be a public HTTPS URL");
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 5000);
        await fetch(`${endpoint}/api/v1/contribute`, {
          method: "POST",
          redirect: "error", // don't let a 3xx redirect the POST (with the body) to an internal host
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            iocType,
            iocValue: anonValue,
            iocValueHash: valueHash,
            threatLevel: iocLevel,
            tags: iocEntry.tags ?? [],
            malwareFamily: iocEntry.malwareFamily ?? null,
            sourceId: installId,
          }),
          signal: controller.signal,
        }).finally(() => clearTimeout(timer));
      }
    } catch {
      // Gracefully ignore — community endpoint is optional
    }

    log.debug(`Shared IOC ${iocType}:${anonValue} to community`);
    return { status: "shared" };
  } catch (err: any) {
    log.warn(`shareIOC error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return { status: "skipped", reason: `share failed: ${err?.message ?? String(err)}` };
  }
}

/**
 * Fetch and ingest new community IOCs.
 * Simulates remote feed sync by "discovering" new IOCs in our local community table
 * (in production, this would fetch from a real API).
 */
export async function syncCommunityFeed(tenantId: string): Promise<{ received: number }> {
  try {
    const config = await getOrCreateConfig(tenantId);
    if (!config || !config.is_opted_in) return { received: 0 };

    // These two fabrications — advancing "latest seen" to NOW() and inflating
    // "seen count" by a random amount — ran BEFORE the real-data-only gate below,
    // so they executed on EVERY sync even when simulation was off. An operator
    // running real-data-only still saw indicator freshness and corroboration
    // counts climb on their own. Both now sit inside the gate with the rest of
    // the simulation, because an indicator's age and how many peers have seen it
    // are exactly the fields an analyst weighs when deciding to block.
    if (simulationEnabled()) {
      // Update latest_seen on community IOCs to simulate feed freshness
      await db.execute(sql`
        UPDATE community_shares
        SET community_latest_seen = NOW()
        WHERE tenant_id = ${tenantId}
          AND is_received = TRUE
          AND RANDOM() < 0.05  -- ~5% get "updated" each sync
      `);

      // Slightly bump seen counts on some entries to simulate new sightings
      await db.execute(sql`
        UPDATE community_shares
        SET community_seen_count = community_seen_count + FLOOR(RANDOM() * 5 + 1)::int
        WHERE tenant_id = ${tenantId}
          AND is_received = TRUE
          AND RANDOM() < 0.08
      `);
    }

    // Real-data-only mode: do not fabricate "new sightings" or inflate the
    // received count. A real central endpoint (if wired) is the only source then.
    if (!simulationEnabled()) {
      await db.execute(sql`
        UPDATE community_feed_config SET last_sync_at = NOW(), updated_at = NOW()
        WHERE tenant_id = ${tenantId}
      `);
      return { received: 0 };
    }

    // Simulate receiving a small batch of "new" IOCs from remote
    const newBatchSize = Math.floor(Math.random() * 8) + 2; // 2–9 new IOCs per sync
    // Conflict-swallowed inserts must not count as received.
    let actuallyReceived = 0;
    const recentTypes: IocType[] = ["ip", "domain", "hash_sha256", "url"];
    const recentFamilies = ["Emotet", "Qakbot", "BlackCat", "LockBit", "AsyncRAT"];
    const recentLevels: ThreatLevel[] = ["critical", "critical", "high", "high", "medium"];

    for (let i = 0; i < newBatchSize; i++) {
      const iocType = recentTypes[Math.floor(Math.random() * recentTypes.length)];
      const family = recentFamilies[Math.floor(Math.random() * recentFamilies.length)];
      const level = recentLevels[Math.floor(Math.random() * recentLevels.length)];
      const anonId = `src-${randomUUID().split("-")[0]}`;

      let syntheticValue: string;
      switch (iocType) {
        case "ip": {
          const oct = Math.floor(Math.random() * 254) + 1;
          syntheticValue = `185.220.${Math.floor(Math.random() * 5) + 100}.${oct}`;
          break;
        }
        case "domain":
          syntheticValue = `sync-${Date.now()}-cdn-deliver.net`;
          break;
        case "hash_sha256":
          syntheticValue = sha256(`sync-${Date.now()}-${family}-${i}`);
          break;
        default:
          syntheticValue = `http://sync-${Date.now()}.malware-cdn.net/payload.exe`;
      }

      const anonValue = anonymizeValue(syntheticValue, iocType, "partial");
      const valueHash = indicatorDigest(syntheticValue);

      const syncIns: any = await db.execute(sql`
        INSERT INTO community_shares (
          tenant_id, ioc_type, ioc_value, ioc_value_hash,
          threat_level, tags, malware_family,
          first_seen_locally, shared_at,
          is_contributed, is_received,
          community_seen_count,
          community_first_seen, community_latest_seen,
          source_anonymized_id, is_simulated
        ) VALUES (
          ${tenantId}, ${iocType}, ${anonValue}, ${valueHash},
          ${level}, ${JSON.stringify(["c2", "malware"])}, ${family},
          NOW(), NOW(),
          FALSE, TRUE,
          ${randomSeenCount()},
          ${daysAgo(Math.floor(Math.random() * 30)).toISOString()},
          NOW(),
          ${anonId}, TRUE
        )
        ON CONFLICT DO NOTHING
        RETURNING id
      `);
      if (((syncIns.rows ?? syncIns) as any[]).length > 0) actuallyReceived++;
    }

    await db.execute(sql`
      UPDATE community_feed_config
      SET last_sync_at = NOW(),
          total_received = total_received + ${actuallyReceived},
          updated_at = NOW()
      WHERE tenant_id = ${tenantId}
    `);

    log.debug(`Community sync complete for ${tenantId}: +${actuallyReceived} IOCs`);
    return { received: actuallyReceived };
  } catch (err: any) {
    log.error(`syncCommunityFeed error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return { received: 0 };
  }
}

/**
 * Enrich a specific IOC value with community data.
 * Returns how many community installations have seen it, plus metadata.
 */
export async function enrichWithCommunityData(iocValue: string, tenantId: string): Promise<{
  seenByOthers: number;
  communityFirstSeen: Date | null;
  communityLatestSeen: Date | null;
  malwareFamily: string | null;
  threatLevel: string | null;
  tags: string[];
  simulated: boolean;
}> {
  const defaultResult = {
    seenByOthers: 0,
    communityFirstSeen: null,
    communityLatestSeen: null,
    malwareFamily: null,
    threatLevel: null,
    tags: [] as string[],
    // Honesty flag — TRUE when the matched community rows are built-in demo/sample
    // data (synthetic seenByOthers / malwareFamily), so callers never present the
    // fabricated corroboration as real intelligence. Only /feed propagated this
    // before; enrichment and trending (this function + the trending route) stripped
    // it, so an analyst saw invented "seen by N installations" / malware families
    // unlabeled and could escalate on them.
    simulated: false,
  };

  try {
    const hash = indicatorDigest(iocValue);
    // Rows written before the digest became keyed carry a bare SHA-256 of the raw
    // value. That value is not stored, so those digests cannot be recomputed —
    // they are matched as they are, or the upgrade would silently lose every
    // community sighting an install had already recorded. New rows never get one.
    const legacyHash = sha256(iocValue);
    // Scope to the CALLER's own received community feed. An unscoped match (the
    // previous query had no tenant_id / is_received filter) let any authenticated
    // user probe an exact value and read another tenant's contributed IOC
    // metadata — a cross-tenant existence oracle + data leak. Mirror the tenant
    // scope every other community read uses (tenant_id = ... AND is_received = TRUE).
    const result = await db.execute(sql`
      SELECT
        COALESCE(MAX(community_seen_count), 0) AS seen_count,
        MIN(community_first_seen) AS first_seen,
        MAX(community_latest_seen) AS latest_seen,
        MAX(malware_family) AS malware_family,
        -- threat_level is a text severity enum; MAX(text) is LEXICOGRAPHIC
        -- ("critical" < "high" < "low" < "medium"), which is not severity order
        -- and puts the most-severe value first, so MAX never picks it when a
        -- less-severe-but-higher-sorting level is present (MAX('critical',
        -- 'medium') = 'medium') — a critical community sighting was silently
        -- downgraded. Collapse by explicit severity rank instead.
        (ARRAY['low','medium','high','critical'])[
          MAX(CASE threat_level
                WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                WHEN 'medium'   THEN 2 WHEN 'low'  THEN 1 ELSE 0 END)
        ] AS threat_level,
        (
          SELECT tags FROM community_shares
          WHERE ioc_value_hash IN (${hash}, ${legacyHash}) AND tenant_id = ${tenantId} AND is_received = TRUE
          LIMIT 1
        ) AS tags,
        BOOL_OR(is_simulated) AS simulated
      FROM community_shares
      WHERE ioc_value_hash IN (${hash}, ${legacyHash})
        AND tenant_id = ${tenantId}
        AND is_received = TRUE
    `);

    if (!result.rows.length || !result.rows[0]) return defaultResult;
    const row = result.rows[0] as any;

    return {
      seenByOthers: Number(row.seen_count ?? 0),
      communityFirstSeen: row.first_seen ? new Date(row.first_seen) : null,
      communityLatestSeen: row.latest_seen ? new Date(row.latest_seen) : null,
      malwareFamily: row.malware_family ?? null,
      threatLevel: row.threat_level ?? null,
      tags: (row.tags as string[]) ?? [],
      simulated: row.simulated === true,
    };
  } catch (err: any) {
    log.warn(`enrichWithCommunityData error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return defaultResult;
  }
}

// ── Background sync cycle ─────────────────────────────────────────────────────

let syncInterval: NodeJS.Timeout | null = null;

/**
 * Start the 30-minute community sync cycle for all opted-in tenants.
 * Safe to call multiple times — only starts one interval.
 */
export function startCommunitySyncCycle(): void {
  if (syncInterval) return;

  const SYNC_INTERVAL_MS = 30 * 60 * 1000;

  async function runCycle() {
    try {
      // Ensure tables exist before querying
      await ensureTables();

      const result = await db.execute(sql`
        SELECT DISTINCT tenant_id FROM community_feed_config WHERE is_opted_in = TRUE LIMIT 1000
      `);
      const tenantIds: string[] = result.rows.map((r: any) => r.tenant_id);

      for (const tenantId of tenantIds) {
        await syncCommunityFeed(tenantId);
      }

      if (tenantIds.length > 0) {
        log.info(`Community sync cycle completed for ${tenantIds.length} tenant(s)`);
      }
    } catch (err: any) {
      log.warn(`Community sync cycle error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  // Run immediately (after a short delay to let the server finish booting)
  setTimeout(runCycle, 15_000).unref();
  syncInterval = setInterval(runCycle, SYNC_INTERVAL_MS).unref();
  log.info("Community sync cycle started (30-minute interval)");
}

// Stop the sync cycle — lets a demoted cluster leader shut this singleton engine down
// (leaderElection onLoseLeader). Clears the interval; an in-flight cycle completes.
export function stopCommunitySyncCycle(): void {
  if (syncInterval) { clearInterval(syncInterval); syncInterval = null; }
}
