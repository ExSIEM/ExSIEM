// INTEGRATION REQUIRED - Add to server/index.ts:
// import { startSupplyChainMonitor } from "./supplyChainMonitor";
// import { registerSupplyChainRoutes } from "./supplyChainRoutes";
// (in startServer, after registerCommunityRoutes):
//   startSupplyChainMonitor();
//   registerSupplyChainRoutes(app);

/**
 * ExSIEM Supply Chain Risk Monitor v1.0.0
 *
 * Detects supply chain compromise indicators in ingested log data.
 * Runs a full scan every 15 minutes across security_logs for behavioral
 * patterns that indicate package manager abuse, build tool compromise,
 * CI/CD infiltration, typosquatting, and SolarWinds-style beaconing.
 *
 * Detection categories (MITRE ATT&CK aligned):
 *   T1195 - Supply Chain Compromise
 *   T1072 - Software Deployment Tools
 *   T1553 - Subvert Trust Controls
 *   T1546 - Event Triggered Execution
 */

import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import {
  pgTable, text, varchar, timestamp, jsonb, index,
} from "drizzle-orm/pg-core";
import { sql, eq, and, desc, gte, or, ilike } from "drizzle-orm";
import { randomUUID } from "crypto";
import { db } from "./db";
import { tenants, securityLogs, alerts } from "@shared/schema";
import { createChildLogger } from "./logger";
import { probe, takeCapped } from "./sweepCoverage";

/** Alert INSERTs in flight at once per scan — see the risk fan-out below. */
const ALERT_CREATE_CONCURRENCY = 8;

const log = createChildLogger("supply-chain");

// ── Schema (inline, auto-created) ─────────────────────────────────────────────

export const supplyChainRisks = pgTable("supply_chain_risks", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  riskType: text("risk_type", {
    enum: [
      "malicious_package",
      "compromised_dependency",
      "build_tool_anomaly",
      "ci_cd_compromise",
      "update_mechanism_abuse",
      "typosquat",
      "dependency_confusion",
    ],
  }).notNull(),
  severity: text("severity", {
    enum: ["critical", "high", "medium", "low"],
  }).notNull(),
  title: text("title").notNull(),
  description: text("description").notNull(),
  affectedComponent: text("affected_component").notNull(),
  evidence: jsonb("evidence").notNull().default({}),
  iocMatches: jsonb("ioc_matches").notNull().default([]),
  status: text("status", {
    enum: ["active", "investigating", "resolved", "false_positive"],
  }).notNull().default("active"),
  detectedAt: timestamp("detected_at").defaultNow(),
  resolvedAt: timestamp("resolved_at"),
  alertId: varchar("alert_id"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_supply_chain_risks_tenant").on(table.tenantId),
  index("idx_supply_chain_risks_status").on(table.status),
  index("idx_supply_chain_risks_severity").on(table.severity),
  index("idx_supply_chain_risks_type").on(table.riskType),
]);

export type SupplyChainRisk = typeof supplyChainRisks.$inferSelect;

export const supplyChainAllowlist = pgTable("supply_chain_allowlist", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  hostname: text("hostname").notNull(),
  description: text("description"),
  addedBy: varchar("added_by"),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_supply_chain_allowlist_tenant").on(table.tenantId),
]);

// ── DB Initialization ─────────────────────────────────────────────────────────

export async function ensureTablesExist(): Promise<void> {
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS supply_chain_risks (
        id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id varchar REFERENCES tenants(id) ON DELETE CASCADE,
        risk_type text NOT NULL,
        severity text NOT NULL,
        title text NOT NULL,
        description text NOT NULL,
        affected_component text NOT NULL,
        evidence jsonb NOT NULL DEFAULT '{}',
        ioc_matches jsonb NOT NULL DEFAULT '[]',
        status text NOT NULL DEFAULT 'active',
        detected_at timestamp DEFAULT now(),
        resolved_at timestamp,
        alert_id varchar,
        created_at timestamp DEFAULT now(),
        updated_at timestamp DEFAULT now()
      )
    `);

    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS supply_chain_allowlist (
        id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id varchar REFERENCES tenants(id) ON DELETE CASCADE,
        hostname text NOT NULL,
        description text,
        added_by varchar,
        created_at timestamp DEFAULT now()
      )
    `);

    // Scan metadata table for tracking scan history
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS supply_chain_scans (
        id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id varchar REFERENCES tenants(id) ON DELETE CASCADE,
        scanned_at timestamp DEFAULT now(),
        logs_analyzed integer NOT NULL DEFAULT 0,
        risks_found integer NOT NULL DEFAULT 0,
        scan_duration_ms integer NOT NULL DEFAULT 0
      )
    `);
    // A `pgTable` declared HERE rather than in shared/schema.ts is invisible to
    // `drizzle-kit push`, which only reads shared/schema.ts. Its `index(...)`
    // clauses are therefore decorative: nothing ever applies them, and the
    // declaration reads as a promise the database never made. Measured across
    // server/*.ts, 21 of 50 such indexes did not exist in a live database.
    // Created explicitly here, in the same DDL that creates the table.
    for (const ddl of [
      `CREATE INDEX IF NOT EXISTS idx_supply_chain_risks_tenant ON supply_chain_risks(tenant_id)`,
      `CREATE INDEX IF NOT EXISTS idx_supply_chain_risks_status ON supply_chain_risks(status)`,
      `CREATE INDEX IF NOT EXISTS idx_supply_chain_risks_severity ON supply_chain_risks(severity)`,
      `CREATE INDEX IF NOT EXISTS idx_supply_chain_risks_type ON supply_chain_risks(risk_type)`,
      `CREATE INDEX IF NOT EXISTS idx_supply_chain_scans_tenant ON supply_chain_scans(tenant_id)`,
    ]) {
      await db.execute(sql.raw(ddl)).catch(() => {});
    }
  } catch (err) {
    const _e = err as any;
    log.error(`Failed to ensure supply_chain tables: ${_e?.message ?? String(err)}${_e?.cause?.message ? ` | cause: ${_e.cause.message}` : ''}`, { stack: _e?.stack });
  }
}

// ── Constants ─────────────────────────────────────────────────────────────────

/** Safe package registry hostnames — always allowed */
const SAFE_REGISTRIES = new Set([
  "registry.npmjs.org",
  "pypi.org",
  "rubygems.org",
  "crates.io",
  "nuget.org",
  "pkg.go.dev",
  "maven.org",
  "repo.maven.apache.org",
  "central.maven.org",
  "plugins.gradle.org",
  "jitpack.io",
  "dl.google.com",
  "storage.googleapis.com",
  "github.com",
  "raw.githubusercontent.com",
  "api.github.com",
  "gitlab.com",
  "bitbucket.org",
]);

/** Popular packages — typosquats within edit distance ≤ 2 are flagged */
const POPULAR_PACKAGES = [
  "lodash", "express", "react", "react-dom", "vue", "angular",
  "webpack", "babel", "eslint", "typescript", "axios", "moment",
  "django", "flask", "requests", "numpy", "pandas", "tensorflow",
  "pytorch", "scipy", "sqlalchemy", "fastapi", "pydantic",
  "rails", "sinatra", "bundler", "devise", "nokogiri",
  "tokio", "serde", "actix", "reqwest", "hyper",
  "log4j", "spring", "jackson", "guava", "mockito",
];

/**
 * Known-legitimate package/tool names that sit WITHIN edit-distance ≤2 of a name
 * in POPULAR_PACKAGES and must therefore be exempted from typosquat flagging.
 * Without this, ubiquitous real packages fired HIGH-severity false typosquat
 * risks + alerts on ordinary installs:
 *     vite  → "vue"   (dist 2)     black → "flask" (dist 2)
 *     bazel → "babel" (dist 1)     bun   → "vue"   (dist 2)
 * `bazel` and `vite` are even in this module's own BUILD_TOOLS list of trusted
 * tools, yet `npm install vite` / `cargo install bazel` tripped the detector.
 * The exempt set is matched on the SAME normalized form as the candidate (lower-
 * cased, "-"/"_" stripped), so it can only ever suppress an EXACT legitimate name
 * — a real typosquat has a different spelling and is still flagged. Because that
 * is safe, the set is generous: it folds in the trusted build tools + package
 * managers plus a curated set of very common ecosystem packages that collide with
 * (or sit near) a popular name.
 */
const KNOWN_SAFE_PACKAGES = [
  // Common ecosystem packages/tools that collide with a popular name within dist ≤2
  "vite", "vitest", "black", "bun", "bazel", "esbuild", "rollup", "gulp",
  "grunt", "next", "nuxt", "svelte", "jest", "mocha", "chai", "chalk",
  "dotenv", "cors", "redux", "zod", "prisma", "knex", "fastify", "koa",
  "hono", "nestjs", "deno", "turbo", "nx", "ruff", "mypy", "pytest",
  "poetry", "celery", "redis", "pino", "rimraf",
  // Ubiquitous, legitimately-published packages that sit within edit-distance ≤2
  // of a POPULAR_PACKAGES name and were false-fired as HIGH-severity typosquats on
  // ordinary installs. Each is a real, well-known project (not a plausible attacker
  // squat handle), so exempting the EXACT normalized name is safe — a real squat has
  // a different spelling and is still caught:
  //   preact → react (1)   vuex   → vue   (1)   cypress → express (2)
  //   scrapy → scipy (2)   scapy  → scipy (1)   tonic   → tokio   (2)
  //   surge  → serde (2)   pydash → lodash(2)   mui     → vue     (2)
  "preact", "vuex", "cypress", "scrapy", "scapy", "tonic",
  "surge", "pydash", "mui",
];

/** CI/CD process indicators */
const CICD_PROCESSES = [
  "jenkins", "gitlab-runner", "github-actions", "circleci",
  "teamcity", "bamboo", "drone", "travis", "buildkite",
  "argo", "tekton", "spinnaker",
];

/** Package manager processes */
const PKG_MANAGERS = ["npm", "pip", "pip3", "gem", "cargo", "nuget", "yarn", "pnpm", "poetry", "conda"];
// Precompiled word-boundary regexes — one per manager, built once at module
// load. The prior inline `new RegExp(\`\\b${p}\\b\`, "i")` ran per (log × manager),
// which on a 10k-log baseline window times 10 managers is 100k RegExp
// allocations per detection cycle.
const PKG_MANAGER_REGEXES: Array<{ name: string; re: RegExp }> = PKG_MANAGERS.map(p => ({
  name: p,
  re: new RegExp(`\\b${p}\\b`, "i"),
}));

/** Build tools whose unexpected outbound connections indicate a compromised
 * build step (the `build_tool_anomaly` risk type). Precompiled word-boundary
 * regexes, mirroring PKG_MANAGER_REGEXES, so the detection loop allocates none. */
const BUILD_TOOLS = [
  "webpack", "rollup", "vite", "esbuild", "babel", "gradle", "maven", "mvn",
  "make", "cmake", "bazel", "gulp", "grunt", "tsc", "setuptools", "poetry",
];
const BUILD_TOOL_REGEXES: Array<{ name: string; re: RegExp }> = BUILD_TOOLS.map(t => ({
  name: t,
  re: new RegExp(`\\b${t}\\b`, "i"),
}));

/** Shell indicators that package managers should NOT spawn in production */
const SHELL_INDICATORS = ["/bin/bash", "/bin/sh", "/bin/zsh", "cmd.exe", "powershell.exe", "pwsh.exe"];

/** CDN-like TLDs that SolarWinds-style beaconing uses */
const BEACONING_TLD_PATTERNS = [
  /cdn\d*\./,
  /update\d*\./,
  /sync\d*\./,
  /telemetry\d*\./,
  /metrics\d*\./,
  /stat[s]?\d*\./,
  /analytics\d*\./,
];

/**
 * Registered domains whose every host is the vendor's own service. A Windows
 * fleet asks update.microsoft.com for updates all day; it matched the `update.`
 * pattern, five calls were the bar, and any network with Windows on it raised a
 * critical "[Supply Chain] beaconing" alert within minutes. SolarWinds' C2
 * (avsvmcloud.com) was the attacker's own domain, never the vendor's. Only
 * namespaces a customer cannot host content in are listed: not cloudfront.net,
 * azureedge.net, blob.core.windows.net or the like, where anyone can — and of
 * googleapis.com (storage.googleapis.com holds anyone's bucket) only Chrome's
 * update service.
 */
const VENDOR_SERVICE_DOMAINS = [
  "microsoft.com", "windowsupdate.com", "windows.com", "office.com", "office365.com", "msftncsi.com",
  "apple.com", "google.com", "gstatic.com", "update.googleapis.com", "mozilla.org", "mozilla.net", "adobe.com",
  "ubuntu.com", "canonical.com", "debian.org",
];

/** Whether calls to `hostname` count toward the beaconing detection. */
export function isBeaconCandidateHost(hostname: string, customAllowlist: ReadonlySet<string> = new Set()): boolean {
  const h = hostname.toLowerCase().replace(/\.$/, "");
  if (!BEACONING_TLD_PATTERNS.some((p) => p.test(h))) return false;
  if (SAFE_REGISTRIES.has(h) || customAllowlist.has(h)) return false;
  return !VENDOR_SERVICE_DOMAINS.some((d) => h === d || h.endsWith(`.${d}`));
}

// ── Levenshtein Distance (for typosquat detection) ────────────────────────────

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

// Longest popular package name is well under this; a candidate longer than this
// can't be within edit-distance 2 of any of them, so skip the O(m·n) Levenshtein
// entirely. Critical: the "package name" is captured from unbounded attacker-
// controlled log text (`[\w@/.-]+`), so without this bound a multi-MB token would
// allocate a huge Levenshtein matrix ×N popular packages synchronously on the hot
// scan path — an event-loop-blocking / OOM DoS.
const MAX_PKG_NAME_LEN = 64;

/** Normalized (lower-cased, "-"/"_" stripped) set of names that are never a
 *  typosquat: the popular list itself, the known-safe allowlist, and the module's
 *  trusted build tools + package managers. Built once at load. Defined here (not
 *  beside POPULAR_PACKAGES) so BUILD_TOOLS/PKG_MANAGERS are already initialised. */
const TYPOSQUAT_EXEMPT = new Set<string>(
  [...POPULAR_PACKAGES, ...KNOWN_SAFE_PACKAGES, ...BUILD_TOOLS, ...PKG_MANAGERS]
    .map((p) => p.toLowerCase().replace(/[-_]/g, "")),
);

export function isTyposquat(packageName: string): { isTyposquat: boolean; target?: string; distance?: number } {
  if (packageName.length > MAX_PKG_NAME_LEN) return { isTyposquat: false };
  const clean = packageName.toLowerCase().replace(/[-_]/g, "");
  const cleaned = POPULAR_PACKAGES.map((p) => p.replace(/[-_]/g, ""));
  // Exempt-set check FIRST (superset of the popular list). Two reasons:
  //   1. A legit popular package within edit-distance ≤2 of an EARLIER-listed
  //      popular package was flagged before the loop reached its own exact entry —
  //      e.g. `reqwest` (a real Rust crate) matched `requests` (dist 2, listed
  //      first) and got a false "high" typosquat risk + alert.
  //   2. Ubiquitous real tools/packages that sit within dist ≤2 of a popular name
  //      but aren't themselves "popular"-listed — `vite`→vue, `black`→flask,
  //      `bazel`→babel, `bun`→vue — likewise false-fired on every ordinary install.
  // Matching on the SAME normalized form means only an EXACT legit name is exempt;
  // a real typosquat has a different spelling and is still caught below.
  if (TYPOSQUAT_EXEMPT.has(clean)) return { isTyposquat: false };
  for (let i = 0; i < POPULAR_PACKAGES.length; i++) {
    const dist = levenshtein(clean, cleaned[i]);
    if (dist > 0 && dist <= 2) {
      return { isTyposquat: true, target: POPULAR_PACKAGES[i], distance: dist };
    }
  }
  return { isTyposquat: false };
}

// Prefix of an install command, up to (but not including) the argument list.
const INSTALL_CMD_RE =
  /(?:npm install|pip install|gem install|cargo install|install-package|nuget install)\s+(.+)/i;

/**
 * Extract the package-name candidate from an install-command log line, or null.
 *
 * The prior detector captured the FIRST `[\w@/.-]+` token after "install" and
 * distance-checked it directly. That silently missed a real typosquat in the two
 * most common real-world install shapes:
 *
 *   - leading option flags — `npm install -g <squat>`, `pip install --user <squat>`,
 *     `npm install --save-dev <squat>`, `npm install -D <squat>`. The bare capture
 *     returned the FLAG ("-g", "--save-dev", …), which is never within edit distance
 *     of a popular package, so the squat was never even scored. `-g`/`--save`/`-D`
 *     are on the majority of real npm install lines, so this defeated the detector
 *     on ordinary usage.
 *   - npm version specifier — `npm install <squat>@1.2.3`. The `@version` suffix stays
 *     inside `[\w@/.-]+`, so the candidate became "<squat>@1.2.3", pushing every
 *     popular name out of the ≤2 edit-distance window.
 *
 * Skips leading option flags to reach the first real argument, strips an npm scope
 * (`@scope/`), then cuts at the first version-specifier delimiter (`@`, `==`, `>=`,
 * `~=`, `!=`, `[extra]`). Returns the bare package name so isTyposquat scores the
 * spelling alone — a genuine squat is caught regardless of flags/version.
 */
export function extractInstallCandidate(message: string): string | null {
  const m = message.match(INSTALL_CMD_RE);
  if (!m) return null;
  for (const rawTok of m[1].split(/\s+/)) {
    if (!rawTok) continue;
    if (rawTok.startsWith("-")) continue; // option flag (e.g. -g, --save-dev), not the package
    const noScope = rawTok.replace(/^@[\w-]+\//, "");          // strip npm scope
    const name = noScope.split(/[@=<>~!\[]/, 1)[0];            // drop version specifier / extras
    return name || null;
  }
  return null;
}

// ── Detection Engine ──────────────────────────────────────────────────────────

interface DetectedRisk {
  riskType: SupplyChainRisk["riskType"];
  severity: SupplyChainRisk["severity"];
  title: string;
  description: string;
  affectedComponent: string;
  evidence: Record<string, any>;
  iocMatches: any[];
  logIds: string[];
}

/**
 * Analyze a batch of recent security logs for supply chain indicators.
 */
async function detectRisksInLogs(
  tenantId: string,
  windowMinutes: number,
  customAllowlist: Set<string>
): Promise<{ risks: DetectedRisk[]; logsAnalyzed: number }> {
  const detected: DetectedRisk[] = [];
  const since = new Date(Date.now() - windowMinutes * 60 * 1000);

  // Fetch recent logs — we look at message + source fields
  const recentLogs = await db
    .select({
      id: securityLogs.id,
      message: securityLogs.message,
      source: securityLogs.source,
      sourceIp: securityLogs.sourceIp,
      category: securityLogs.category,
      action: securityLogs.action,
      rawPayload: securityLogs.rawPayload,
      timestamp: securityLogs.timestamp,
    })
    .from(securityLogs)
    .where(
      and(
        eq(securityLogs.tenantId, tenantId),
        gte(securityLogs.timestamp, since)
      )
    )
    .orderBy(desc(securityLogs.timestamp))
    .limit(5000);

  // ── Detection 1: Typosquat package names ────────────────────────────────────
  const typosquatLogs: typeof recentLogs = [];
  for (const logEntry of recentLogs) {
    // Extract the package NAME, skipping leading option flags (-g, --save-dev, …)
    // and stripping any version specifier (pkg@1.2.3). The prior inline capture
    // grabbed the first token after "install" verbatim, so a flagged or versioned
    // install returned the flag / a versioned string and the squat was never scored
    // (extractInstallCandidate documents the two missed real-world shapes).
    const packageName = extractInstallCandidate(logEntry.message);
    if (!packageName) continue;
    const squat = isTyposquat(packageName);
    if (squat.isTyposquat) {
      typosquatLogs.push(logEntry);
      detected.push({
        riskType: "typosquat",
        severity: "high",
        title: `Potential typosquat package: "${packageName}"`,
        description: `Package "${packageName}" is within edit distance ${squat.distance} of popular package "${squat.target}". This is a common supply chain attack vector.`,
        affectedComponent: packageName,
        evidence: {
          logIds: [logEntry.id],
          matchedPackage: packageName,
          targetPackage: squat.target,
          editDistance: squat.distance,
          logSource: logEntry.source,
          timestamp: logEntry.timestamp,
        },
        iocMatches: [{ type: "package_name", value: packageName }],
        logIds: [logEntry.id],
      });
    }
  }

  // ── Detection 2: Package install from non-registry URLs ─────────────────────
  const urlInstallPattern = /(?:npm install|pip install|yarn add|cargo install)\s+.*(?:http[s]?:\/\/)([\w.-]+)/i;
  const nonRegistryInstalls: Array<{ logId: string; url: string; source: string }> = [];

  for (const logEntry of recentLogs) {
    const match = logEntry.message.match(urlInstallPattern);
    if (!match) continue;
    const hostname = match[1].toLowerCase();
    if (!SAFE_REGISTRIES.has(hostname) && !customAllowlist.has(hostname)) {
      nonRegistryInstalls.push({ logId: logEntry.id, url: match[0], source: logEntry.source });
    }
  }

  if (nonRegistryInstalls.length > 0) {
    const first = nonRegistryInstalls[0];
    detected.push({
      riskType: "malicious_package",
      severity: "critical",
      title: `Package installation from non-registry URL`,
      description: `${nonRegistryInstalls.length} log event(s) show package installations from URLs not in the approved registry allowlist. This may indicate a compromised build environment or malicious package injection.`,
      affectedComponent: first.source,
      evidence: {
        logIds: nonRegistryInstalls.map(n => n.logId),
        count: nonRegistryInstalls.length,
        examples: nonRegistryInstalls.slice(0, 5).map(n => n.url),
      },
      iocMatches: nonRegistryInstalls.slice(0, 10).map(n => ({ type: "url", value: n.url })),
      logIds: nonRegistryInstalls.map(n => n.logId),
    });
  }

  // ── Detection 3: CI/CD process making unexpected outbound connections ────────
  const cicdAnomalies: Array<{ logId: string; process: string; destination: string }> = [];

  for (const logEntry of recentLogs) {
    const msg = logEntry.message.toLowerCase();
    const isCicd = CICD_PROCESSES.some(p => msg.includes(p) || logEntry.source.toLowerCase().includes(p));
    if (!isCicd) continue;

    // Look for outbound connection patterns
    const connMatch = logEntry.message.match(/connect(?:ion|ing|ed)?\s+(?:to\s+)?([\w.-]+(?:\.\w+)+)(?::(\d+))?/i)
      || logEntry.message.match(/(?:GET|POST|PUT|HEAD)\s+https?:\/\/([\w.-]+)/i);
    if (!connMatch) continue;

    const destHostname = connMatch[1].toLowerCase();
    if (!SAFE_REGISTRIES.has(destHostname) && !customAllowlist.has(destHostname)) {
      cicdAnomalies.push({
        logId: logEntry.id,
        process: CICD_PROCESSES.find(p => msg.includes(p)) ?? "ci/cd",
        destination: destHostname,
      });
    }
  }

  if (cicdAnomalies.length > 0) {
    // Group by destination
    const byDest = new Map<string, typeof cicdAnomalies>();
    for (const a of cicdAnomalies) {
      const existing = byDest.get(a.destination) ?? [];
      existing.push(a);
      byDest.set(a.destination, existing);
    }

    for (const [dest, events] of byDest.entries()) {
      detected.push({
        riskType: "ci_cd_compromise",
        severity: "high",
        title: `CI/CD process connecting to unexpected host: ${dest}`,
        description: `${events[0].process} made ${events.length} connection(s) to "${dest}" which is not a known package registry or Git host. This pattern matches CI/CD supply chain compromise indicators.`,
        // Include the destination in the identity. The batch + 24h DB dedup keys on
        // (riskType, affectedComponent); keying on the process alone collapsed two
        // distinct malicious destinations from the SAME CI/CD process into one risk —
        // the second C2/exfil host was silently dropped AND suppressed for 24h. The
        // destination makes each host a distinct, alertable risk.
        affectedComponent: `${events[0].process} → ${dest}`,
        evidence: {
          logIds: events.map(e => e.logId),
          destination: dest,
          count: events.length,
          process: events[0].process,
        },
        iocMatches: [{ type: "hostname", value: dest }],
        logIds: events.map(e => e.logId),
      });
    }
  }

  // ── Detection 3b: Build tool making unexpected outbound connections ───────────
  // The `build_tool_anomaly` risk type was declared, UI-wired and demo-seeded but
  // had NO detector — build-step compromise (a webpack/gradle/etc. step beaconing to
  // a non-registry host, as in the tj-actions / event-stream class of attack) was
  // unreachable from real logs. Mirrors Detection 3 but scoped to build tools, and
  // filters through SAFE_REGISTRIES + the tenant allowlist so a legitimate registry
  // fetch during a build (webpack pulling from registry.npmjs.org, gradle from
  // repo.maven.apache.org) does NOT trip.
  const buildToolAnomalies: Array<{ logId: string; tool: string; destination: string }> = [];
  for (const logEntry of recentLogs) {
    const msg = logEntry.message;
    const srcLower = logEntry.source.toLowerCase();
    // Capture the matched tool at detection time (do NOT re-`.find` on msg later —
    // the match may have come from `source`, which would re-find undefined).
    const tool = BUILD_TOOL_REGEXES.find(t => t.re.test(msg) || srcLower.includes(t.name))?.name;
    if (!tool) continue;
    const connMatch = msg.match(/connect(?:ion|ing|ed)?\s+(?:to\s+)?([\w.-]+(?:\.\w+)+)(?::(\d+))?/i)
      || msg.match(/(?:GET|POST|PUT|HEAD)\s+https?:\/\/([\w.-]+)/i);
    if (!connMatch) continue;
    const destHostname = connMatch[1].toLowerCase();
    if (!SAFE_REGISTRIES.has(destHostname) && !customAllowlist.has(destHostname)) {
      buildToolAnomalies.push({ logId: logEntry.id, tool, destination: destHostname });
    }
  }

  if (buildToolAnomalies.length > 0) {
    const byDest = new Map<string, typeof buildToolAnomalies>();
    for (const a of buildToolAnomalies) {
      const existing = byDest.get(a.destination) ?? [];
      existing.push(a);
      byDest.set(a.destination, existing);
    }
    for (const [dest, events] of byDest.entries()) {
      detected.push({
        riskType: "build_tool_anomaly",
        // Repeated connections read as beaconing (higher confidence) than a one-off.
        severity: events.length >= 3 ? "high" : "medium",
        title: `Build tool connecting to unexpected host: ${dest}`,
        description: `${events[0].tool} made ${events.length} connection(s) to "${dest}" during a build, which is not a known package registry or Git host. Unexpected egress from a build step is a supply-chain compromise indicator (poisoned build tool / malicious build script).`,
        // Destination-scoped identity (see ci_cd_compromise above): one build tool
        // hitting multiple unexpected hosts must yield one risk per host, not collapse
        // to the first under the (riskType, affectedComponent) dedup.
        affectedComponent: `${events[0].tool} → ${dest}`,
        evidence: {
          logIds: events.map(e => e.logId),
          destination: dest,
          count: events.length,
          tool: events[0].tool,
        },
        iocMatches: [{ type: "hostname", value: dest }],
        logIds: events.map(e => e.logId),
      });
    }
  }

  // ── Detection 4: Package manager spawning shells ──────────────────────────────
  const shellSpawnLogs: Array<{ logId: string; pkgMgr: string; shell: string }> = [];

  for (const logEntry of recentLogs) {
    const msg = logEntry.message;
    const pkgMgr = PKG_MANAGER_REGEXES.find(p => p.re.test(msg))?.name;
    if (!pkgMgr) continue;
    const shell = SHELL_INDICATORS.find(s => msg.toLowerCase().includes(s.toLowerCase()));
    if (!shell) continue;

    // Heuristic: if it mentions "script" or "lifecycle", might be legitimate npm scripts
    const likelyScript = /postinstall|preinstall|scripts\.|lifecycle/i.test(msg);
    if (!likelyScript) {
      shellSpawnLogs.push({ logId: logEntry.id, pkgMgr, shell });
    }
  }

  if (shellSpawnLogs.length > 0) {
    const first = shellSpawnLogs[0];
    detected.push({
      riskType: "malicious_package",
      severity: "critical",
      title: `Package manager spawning shell outside of lifecycle scripts`,
      description: `${first.pkgMgr} spawned "${first.shell}" in ${shellSpawnLogs.length} log event(s) in a context not associated with package lifecycle scripts. Malicious npm/pip packages commonly use this technique to execute payload code at install time.`,
      affectedComponent: first.pkgMgr,
      evidence: {
        logIds: shellSpawnLogs.map(s => s.logId),
        packageManager: first.pkgMgr,
        shellProcess: first.shell,
        count: shellSpawnLogs.length,
      },
      iocMatches: shellSpawnLogs.slice(0, 5).map(s => ({
        type: "process_spawn",
        value: `${s.pkgMgr} → ${s.shell}`,
      })),
      logIds: shellSpawnLogs.map(s => s.logId),
    });
  }

  // ── Detection 5: Dependency confusion (internal package fetched from public) ──
  const depConfusionLogs: Array<{ logId: string; pkg: string }> = [];

  for (const logEntry of recentLogs) {
    const msg = logEntry.message;
    // Look for patterns like internal package names (common patterns: org-, internal-, private-)
    const internalPkgMatch = msg.match(
      /(?:npm install|pip install|yarn add)\s+(@?(?:internal|private|corp|org|company|myco|acme|local)-[\w-]+)/i
    );
    if (!internalPkgMatch) continue;

    // If fetching from a PUBLIC registry (not a private one) — dependency confusion
    const isPublicFetch = SAFE_REGISTRIES.has("registry.npmjs.org") && msg.toLowerCase().includes("registry.npmjs.org");
    if (isPublicFetch) {
      depConfusionLogs.push({ logId: logEntry.id, pkg: internalPkgMatch[1] });
    }
  }

  if (depConfusionLogs.length > 0) {
    const first = depConfusionLogs[0];
    detected.push({
      riskType: "dependency_confusion",
      severity: "critical",
      title: `Dependency confusion: internal package "${first.pkg}" fetched from public registry`,
      description: `Internal/private package naming convention detected being fetched from public npm registry. This is the exact attack vector used in dependency confusion attacks (Alex Birsan 2021). An attacker may have published a malicious package with the same name to the public registry.`,
      affectedComponent: first.pkg,
      evidence: {
        logIds: depConfusionLogs.map(d => d.logId),
        packages: depConfusionLogs.map(d => d.pkg),
        count: depConfusionLogs.length,
      },
      iocMatches: depConfusionLogs.map(d => ({ type: "package_name", value: d.pkg })),
      logIds: depConfusionLogs.map(d => d.logId),
    });
  }

  // ── Detection 6: Update mechanism abuse ────────────────────────────────────────
  const updateAbusePattern =
    /(?:autoupdate|auto-update|updater|update\.exe|update-agent)\b.*?(?:downloading|fetching|GET|connect)\s+(?:https?:\/\/)?([\w.-]+(?:\.\w+)+)/i;
  const updateAbuseLogs: Array<{ logId: string; hostname: string }> = [];

  for (const logEntry of recentLogs) {
    const match = logEntry.message.match(updateAbusePattern);
    if (!match) continue;
    const hostname = match[1].toLowerCase();
    if (!SAFE_REGISTRIES.has(hostname) && !customAllowlist.has(hostname)) {
      updateAbuseLogs.push({ logId: logEntry.id, hostname });
    }
  }

  if (updateAbuseLogs.length > 0) {
    const first = updateAbuseLogs[0];
    detected.push({
      riskType: "update_mechanism_abuse",
      severity: "high",
      title: `Auto-updater downloading from non-standard host: ${first.hostname}`,
      description: `An auto-update or software update mechanism was observed downloading from "${first.hostname}" which is not in the approved sources allowlist. Attackers abuse legitimate update channels to deliver malicious payloads (T1195.002).`,
      affectedComponent: "auto-updater",
      evidence: {
        logIds: updateAbuseLogs.map(u => u.logId),
        hostnames: [...new Set(updateAbuseLogs.map(u => u.hostname))],
        count: updateAbuseLogs.length,
      },
      iocMatches: updateAbuseLogs.slice(0, 5).map(u => ({ type: "hostname", value: u.hostname })),
      logIds: updateAbuseLogs.map(u => u.logId),
    });
  }

  // ── Detection 7: SolarWinds-style beaconing ────────────────────────────────────
  // Legitimate-looking processes making periodic calls to CDN-like domains
  const beaconCandidates = new Map<string, { count: number; logIds: string[]; process: string }>();
  type BeaconEntry = { count: number; logIds: string[]; process: string };

  for (const logEntry of recentLogs) {
    const msg = logEntry.message;
    const httpMatch = msg.match(/(?:GET|POST|PUT)\s+(?:https?:\/\/)?([\w.-]+(?:\.\w+)+)/i);
    if (!httpMatch) continue;
    const hostname = httpMatch[1].toLowerCase();

    if (!isBeaconCandidateHost(hostname, customAllowlist)) continue;

    const key = hostname;
    const existing: BeaconEntry = beaconCandidates.get(key) ?? { count: 0, logIds: [] as string[], process: logEntry.source };
    existing.count++;
    existing.logIds.push(logEntry.id);
    beaconCandidates.set(key, existing);
  }

  for (const [hostname, data] of beaconCandidates.entries()) {
    // SolarWinds-style: regular beaconing = many calls to same CDN-like host
    if (data.count >= 5) {
      detected.push({
        riskType: "compromised_dependency",
        severity: data.count >= 20 ? "critical" : "high",
        title: `Suspicious beaconing pattern to CDN-like host: ${hostname}`,
        description: `Process "${data.process}" made ${data.count} requests to "${hostname}" which matches SolarWinds-style beaconing patterns (CDN-like hostname, regular interval calls from what appears to be a legitimate process). This is characteristic of compromised software using update channels for C2.`,
        // Destination-scoped identity (see ci_cd_compromise above): one process
        // beaconing to multiple CDN-like hosts must yield one risk per host, not
        // collapse to the first under the (riskType, affectedComponent) dedup.
        affectedComponent: `${data.process} → ${hostname}`,
        evidence: {
          logIds: data.logIds.slice(0, 20),
          hostname,
          callCount: data.count,
          process: data.process,
        },
        iocMatches: [{ type: "c2_hostname", value: hostname }],
        logIds: data.logIds,
      });
    }
  }

  return { risks: detected, logsAnalyzed: recentLogs.length };
}

// ── Deduplication: skip if same risk exists and is still active ──────────────

async function riskAlreadyExists(
  tenantId: string,
  riskType: string,
  affectedComponent: string
): Promise<boolean> {
  const result = await db.execute(sql`
    SELECT id FROM supply_chain_risks
    WHERE tenant_id = ${tenantId}
      AND risk_type = ${riskType}
      AND affected_component = ${affectedComponent}
      AND status IN ('active', 'investigating')
      AND detected_at > NOW() - INTERVAL '24 hours'
    LIMIT 1
  `);
  return (result.rows?.length ?? 0) > 0;
}

// ── Alert Creation ────────────────────────────────────────────────────────────

async function createAlertForRisk(
  tenantId: string,
  risk: DetectedRisk
): Promise<string | null> {
  try {
    const result = await db.execute(sql`
      INSERT INTO alerts (id, tenant_id, title, description, severity, category, status, created_at, updated_at)
      VALUES (
        gen_random_uuid(),
        ${tenantId},
        ${"[Supply Chain] " + risk.title},
        ${risk.description},
        ${risk.severity},
        'other',
        'new',
        NOW(),
        NOW()
      )
      RETURNING id
    `);
    return (result.rows?.[0] as any)?.id ?? null;
  } catch (err) {
    log.warn(`Failed to create alert for supply chain risk: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
    return null;
  }
}

// ── Main Scan Pass ────────────────────────────────────────────────────────────

export async function scanForSupplyChainRisks(tenantId: string): Promise<{
  risksFound: number;
  logsAnalyzed: number;
  durationMs: number;
}> {
  const start = Date.now();

  // Load tenant's custom allowlist
  const allowlistRows = await db.execute(sql`
    SELECT hostname FROM supply_chain_allowlist WHERE tenant_id = ${tenantId} LIMIT 5000
  `);
  const customAllowlist = new Set<string>(
    (allowlistRows.rows ?? []).map((r: any) => r.hostname as string)
  );

  // Detect risks in the last 20 minutes of logs
  const { risks: newRisks, logsAnalyzed } = await detectRisksInLogs(tenantId, 20, customAllowlist);

  // Batch dedup check: one query instead of N (one per risk)
  const existingRows = newRisks.length > 0
    ? await db.execute(sql`
        SELECT risk_type, affected_component FROM supply_chain_risks
        WHERE tenant_id = ${tenantId}
          AND status IN ('active', 'investigating')
          AND detected_at > NOW() - INTERVAL '24 hours'
      `).catch(() => ({ rows: [] as any[] }))
    : { rows: [] as any[] };
  const existingSet = new Set(
    (existingRows.rows as Array<{ risk_type: string; affected_component: string }>)
      .map(r => `${r.risk_type}:${r.affected_component}`)
  );
  // Dedup WITHIN the batch too, not just against the DB. Several detectors emit
  // multiple risks with the same (riskType, affectedComponent) in one scan (one
  // per matching log line for typosquat; per-destination for ci_cd/beaconing keyed
  // on the shared process), and there's no unique constraint — so two identical
  // `typosquat:reqwest` lines inserted two active rows, inflating activeRisks
  // COUNT(*) out of sync with the COUNT(DISTINCT component) tile.
  const seenInBatch = new Set<string>();
  const dedupedRisks = newRisks.filter(r => {
    const key = `${r.riskType}:${r.affectedComponent}`;
    if (existingSet.has(key) || seenInBatch.has(key)) return false;
    seenInBatch.add(key);
    return true;
  });

  let risksFound = 0;

  if (dedupedRisks.length > 0) {
    // Create alerts in bounded batches (one INSERT per risk) then batch-insert
    // supply_chain_risks. An unbounded Promise.all here checked out one pool
    // connection per risk — hundreds at once from a noisy build tenant every
    // 15 minutes, starving foreground queries.
    const alertIds: Array<string | null> = [];
    for (let i = 0; i < dedupedRisks.length; i += ALERT_CREATE_CONCURRENCY) {
      const slice = dedupedRisks.slice(i, i + ALERT_CREATE_CONCURRENCY);
      alertIds.push(...await Promise.all(slice.map(risk => createAlertForRisk(tenantId, risk))));
    }

    try {
      await db.insert(supplyChainRisks).values(
        dedupedRisks.map((risk, i) => ({
          id: randomUUID(),
          tenantId,
          riskType: risk.riskType as any,
          severity: risk.severity as any,
          title: risk.title,
          description: risk.description,
          affectedComponent: risk.affectedComponent,
          evidence: risk.evidence as any,
          iocMatches: risk.iocMatches as any,
          status: "active" as const,
          detectedAt: new Date(),
          alertId: alertIds[i],
        }))
      );
      risksFound = dedupedRisks.length;
      log.info(`Supply chain: batch-inserted ${risksFound} risks`, { tenantId });
    } catch (err: any) {
      log.warn(`Supply chain risk batch insert failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  const durationMs = Date.now() - start;

  // Record scan metadata
  await db.execute(sql`
    INSERT INTO supply_chain_scans (id, tenant_id, scanned_at, logs_analyzed, risks_found, scan_duration_ms)
    VALUES (gen_random_uuid(), ${tenantId}, NOW(), ${logsAnalyzed}, ${risksFound}, ${durationMs})
  `).catch(() => {});

  return { risksFound, logsAnalyzed, durationMs };
}

// ── Public Query API ──────────────────────────────────────────────────────────

export async function getSupplyChainRisks(
  tenantId: string,
  filters?: {
    status?: string;
    severity?: string;
    riskType?: string;
    limit?: number;
  }
): Promise<SupplyChainRisk[]> {
  const conditions: ReturnType<typeof sql>[] = [sql`tenant_id = ${tenantId}`];

  if (filters?.status) conditions.push(sql`status = ${filters.status}`);
  if (filters?.severity) conditions.push(sql`severity = ${filters.severity}`);
  if (filters?.riskType) conditions.push(sql`risk_type = ${filters.riskType}`);

  const limit = filters?.limit ?? 100;

  const result = await db.execute(sql`
    SELECT * FROM supply_chain_risks
    WHERE ${sql.join(conditions, sql` AND `)}
    ORDER BY
      CASE severity
        WHEN 'critical' THEN 1
        WHEN 'high'     THEN 2
        WHEN 'medium'   THEN 3
        WHEN 'low'      THEN 4
      END,
      detected_at DESC
    LIMIT ${limit}
  `);

  // Raw db.execute returns snake_case column names (risk_type, affected_component,
  // detected_at, ioc_matches, …), NOT the Drizzle camelCase the SupplyChainRisk type
  // and the client expect — so the UI's riskType/affectedComponent/detectedAt read
  // undefined and rendered blank Type/Component/Detected columns. Map to camelCase.
  const toCamel = (s: string) => s.replace(/_([a-z])/g, (_m, ch) => ch.toUpperCase());
  return (result.rows ?? []).map((row: any) => {
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(row)) out[toCamel(k)] = v;
    return out;
  }) as unknown as SupplyChainRisk[];
}

// ── Periodic Monitor ──────────────────────────────────────────────────────────

let scanTimer: NodeJS.Timeout | null = null;
let scanRunning = false;
const SCAN_INTERVAL_MS = 15 * 60 * 1000; // 15 minutes

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_supply_chain_scan = cycleWatch("supply-chain-scan", { limitMs: LONG_CYCLE_LIMIT_MS });
export function startSupplyChainMonitor(): void {
  if (scanTimer) return; // double-start guard: a second call would orphan the prior interval
  ensureTablesExist().then(() => {
    async function cycle() {
      // Reentrancy guard: a cycle scans up to 1000 tenants × up to 5000 logs
      // through 7 detectors and can exceed the 15-min interval. There is no unique
      // constraint (dedup is a pre-insert SELECT), so two overlapping runs both
      // insert duplicate risks and fire duplicate alerts. Skip if still running.
      if (_watch_supply_chain_scan.busy(scanRunning)) return;
      scanRunning = true;
      try {
        const allTenants = takeCapped(
          await db.select({ id: tenants.id }).from(tenants).limit(probe(1000)),
          1000, "supply-chain:tenants", "tenant",
        );
        for (const tenant of allTenants) {
          try {
            const result = await scanForSupplyChainRisks(tenant.id);
            if (result.risksFound > 0) {
              log.warn(`Supply chain scan for tenant ${tenant.id}: ${result.risksFound} new risks found (${result.logsAnalyzed} logs analyzed, ${result.durationMs}ms)`);
            }
          } catch (err: any) {
            const _c = err?.cause?.message ?? '';
            log.error(`Supply chain scan failed for tenant ${tenant.id}: ${err?.message ?? String(err)}${_c ? ` | cause: ${_c}` : ''}`, { stack: err?.stack });
          }
        }
      } catch (err: any) {
        log.error(`Supply chain monitor cycle error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      } finally {
        scanRunning = false;
      }
    }

    // First scan after 90 seconds, then every 15 minutes
    setTimeout(cycle, 90_000).unref();
    scanTimer = setInterval(cycle, SCAN_INTERVAL_MS);
    scanTimer.unref();

    log.info("Supply chain monitor started (15-minute scan cycle)");
  }).catch((err: any) => {
    log.error(`Failed to initialize supply chain monitor: ${err?.message ?? String(err)}`, { stack: err?.stack });
  });
}

export function stopSupplyChainMonitor(): void {
  if (scanTimer) { clearInterval(scanTimer); scanTimer = null; }
}
