/**
 * ExSIEM Detection Content: data-source-aware ATT&CK coverage + rule test harness.
 *
 * Two capabilities that turn "1,802 detection rules" from a marketing number into
 * a defensible content program — the axis Elastic's detection-rules repo, Splunk
 * ES Content Update and Sigma actually compete on.
 *
 * ─── A. ATT&CK coverage sliced by DATA SOURCE ────────────────────────────────
 *
 * server/mitreCoverageRoutes.ts already answers "does a rule exist for T1059?".
 * That question is NOT the one a SOC needs answered, and answering only it is how
 * coverage dashboards lie: a rule that hunts `powershell.exe -enc` is worth
 * exactly nothing on a tenant whose only telemetry is firewall syslog. The rule
 * exists, the heatmap cell is green, and the SOC is deaf. Nobody surfaces that.
 *
 * This module adds the missing dimension — the telemetry actually arriving — and
 * splits the green cell in two:
 *
 *   COVERED      an enabled rule exists AND the telemetry it needs is arriving
 *   BLIND        an enabled rule exists and the telemetry it needs is NOT arriving
 *                (the dangerous case the existing heatmap paints green)
 *   GAP          no enabled rule, but the relevant telemetry IS arriving
 *                (actionable today: write the rule, the data is already there)
 *   UNMONITORED  no rule and no relevant telemetry (a scoping decision, not a bug)
 *
 * The headline percentage counts COVERED only. A number that counts BLIND cells is
 * the number that gets a company breached while its dashboard is green.
 *
 * Honesty properties this file is built around:
 *   - BLIND carries a CONFIDENCE. `confirmed` when the rule is pinned to a named
 *     log source that is provably not ingesting (a string comparison — no
 *     inference). `probable` when the verdict rests on classifying a source name
 *     into a telemetry class, which is heuristic. Any source we could not
 *     classify is reported by name in `unclassifiedSources` so the operator can
 *     see exactly how much of the verdict is guesswork.
 *   - Nothing here counts alerts. Alert history means a rule fired in the PAST;
 *     it says nothing about whether the telemetry is still arriving TODAY, and
 *     conflating the two is how a dead log source stays green for a month.
 *   - The distinct-source aggregate never does COUNT(DISTINCT) over security_logs.
 *     See getIngestingTelemetry() for the three-tier strategy.
 *
 * ─── B. Detection rule test harness ──────────────────────────────────────────
 *
 * Evaluates a rule against sample (or auto-synthesized) events without touching
 * production, and reports fire / no-fire plus WHICH condition failed.
 *
 * The single design constraint that makes it worth anything: it does not
 * reimplement matching. It calls server/realtimePipeline.ts's exported
 * `compileRule()` — the same closure factory `refreshCorrelationRules()` uses to
 * build the matcher that runs on the ingest hot path — and evaluates with the
 * same `buildLowerCache()` surface. A harness with its own matcher proves only
 * that the harness works. Per-condition attribution is obtained by compiling each
 * condition through that SAME factory as a one-condition rule (compileRule
 * returns `checks[0]` verbatim for length 1), so a condition verdict here is
 * bit-identical to production's.
 *
 * It also reports two failure modes a "does it fire" test alone never finds:
 *   - INERT RULES. A regex the ReDoS gate rejects compiles to `undefined` in
 *     production, so the rule never fires and nothing tells you. The harness runs
 *     the same gate and reports the rule as inert BEFORE running any test.
 *   - SUPPRESSED FIRES. A rule can match and still create no alert because a
 *     suppression rule eats it. The harness evaluates suppression read-only
 *     (never records a hit) and reports it.
 *
 * Both a positive corpus (must fire) and a negative corpus (must NOT fire) are
 * supported; the negative half — false-positive testing — is the half everyone
 * skips. Auto-synthesis NEVER fabricates a pass: if a synthesized positive event
 * does not actually fire the real matcher, the harness reports a synthesis
 * failure with the reason instead of emitting a green test.
 *
 * Relationship to the neighbours (read before extending):
 *   - purpleTeamEngine.ts injects real logs through the LIVE pipeline and reads
 *     the alerts table. Highest fidelity, but it writes to the tenant's data and
 *     takes seconds per scenario. Use it for scheduled validation.
 *   - detectionValidation.ts schedules purpleTeamEngine and alerts on coverage
 *     REGRESSIONS over time.
 *   - THIS module is the fast, side-effect-free, single-rule inner loop a content
 *     developer runs while writing a rule. It complements those two; it does not
 *     replace either, and it deliberately does not write anything.
 *
 * #StumpIndustriesLLC;)
 */

import { ruleProofOf } from "@shared/ruleProof";
import { Router, type Request, type Response } from "express";
import { z } from "zod";
import { and, eq, sql } from "drizzle-orm";
import { db, readQuery } from "./db";
import { correlationRules, logIngestionSources } from "@shared/schema";
import { inheritedRulesFor } from "./inheritedContent";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { requireAnalyst, requireContentDev } from "./rbac";
import { createChildLogger } from "./logger";
import { CacheService } from "./cacheService";
// The BREADTH of the grid (≈200 techniques × 14 tactics) already exists and is
// exported — reuse it rather than shipping a second, drifting technique list.
import { MITRE_FRAMEWORK } from "./mitreCoverageRoutes";
// The DEPTH — per-technique `dataSources` and severity — already exists too. This
// is the field that makes the whole feature possible: the library records, per
// technique, which telemetry the technique actually manifests in.
import { MITRE_TACTICS, ALL_TECHNIQUES } from "./mitreAttackLibrary";
import { rollUpToGrid } from "./mitreTechniqueIds";
import {
  compileRule,
  buildLowerCache,
  normalizeGroupByField,
  resolveGroupKey,
  withinExecutionBudget,
  REDOS_PROBE_BUDGET_MS,
  type CompiledRule,
} from "./realtimePipeline";
import { isSafeRegexShape } from "./customParserEngine";
import { extractRegexRequiredSets } from "./lib/literalPrefilter";
import { getSuppressionRules, shouldSuppress, buildSuppressionAlert } from "./suppressionEngine";
import type { BatchLogEntry } from "./batchLogWriter";
import { foldLogCategory } from "@shared/logCategory";

const log = createChildLogger("detection-coverage");

// ─────────────────────────────────────────────────────────────────────────────
// PART 0 — Telemetry classification
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Canonical telemetry classes.
 *
 * The first ten are exactly the vocabulary server/mitreAttackLibrary.ts already
 * uses in `MitreTechnique.dataSources` (process, network, auth, file, web, dns,
 * email, windows, firewall, endpoint) folded to a single spelling — that is
 * deliberate, because the library's values are the REQUIREMENT side of the join
 * and inventing a second vocabulary would mean maintaining a translation table
 * that silently rots. The remainder (identity, cloud, database, registry,
 * container, vulnerability, ot) exist because real tenants ship those log
 * families and the library's ten cannot express "we have CloudTrail but no
 * endpoint agent" — the single most common real-world coverage shape.
 */
export type TelemetryClass =
  | "auth" | "identity" | "process" | "endpoint" | "file" | "registry"
  | "network" | "firewall" | "dns" | "web" | "email" | "cloud"
  | "database" | "container" | "vulnerability" | "ot";

export const TELEMETRY_CLASSES: readonly TelemetryClass[] = [
  "auth", "identity", "process", "endpoint", "file", "registry",
  "network", "firewall", "dns", "web", "email", "cloud",
  "database", "container", "vulnerability", "ot",
];

/**
 * Translate the library's `dataSources` vocabulary into canonical classes.
 * "windows" in the library means the Windows event log, which is an endpoint
 * telemetry source, not a class of its own.
 */
const LIBRARY_DATASOURCE_TO_CLASS: Record<string, TelemetryClass> = {
  process: "process", network: "network", auth: "auth", file: "file",
  web: "web", dns: "dns", email: "email", firewall: "firewall",
  endpoint: "endpoint", windows: "endpoint",
};

/**
 * Implication closure: a source that provides class K provides these too.
 *
 * This is the guard against FALSE BLIND verdicts, which are the failure mode that
 * would destroy trust in this report fastest. An EDR agent genuinely does emit
 * process, file and registry telemetry; a Windows Security channel genuinely does
 * carry both authentication and endpoint events. Without the closure, a tenant
 * running CrowdStrike would be told it is blind to every process-execution
 * technique — a loud, wrong alarm that trains operators to ignore the page.
 *
 * The closure only ever ADDS present classes, so it can only turn BLIND into
 * COVERED, never the reverse. That asymmetry is intentional: an over-claimed
 * COVERED is caught by the rule test harness and by purple-team validation, while
 * a false BLIND has no downstream check and just burns the operator's attention.
 */
const CLASS_IMPLIES: Partial<Record<TelemetryClass, TelemetryClass[]>> = {
  endpoint: ["process", "file", "registry"],
  identity: ["auth"],
  firewall: ["network"],
  web: ["network"],
  dns: ["network"],
  container: ["process"],
};

/** Expand a class set through CLASS_IMPLIES (one level; the table is shallow by design). */
export function expandTelemetryClasses(classes: Iterable<TelemetryClass>): Set<TelemetryClass> {
  const out = new Set<TelemetryClass>();
  for (const c of classes) {
    out.add(c);
    for (const implied of CLASS_IMPLIES[c] ?? []) out.add(implied);
  }
  return out;
}

/**
 * Source-name → telemetry-class patterns.
 *
 * `security_logs.source` is free text set by the parser/ingest path, and
 * server/logParsers.ts alone emits several hundred distinct vendor values
 * ("crowdstrike", "palo-alto", "zscaler-zia", "aws-cloudtrail", …). Enumerating
 * them is not maintainable, so this matches on the vendor/product TOKENS that
 * actually appear in those names. Ordering does not matter — every pattern that
 * matches contributes its classes (a source can legitimately be several classes;
 * an NGFW is firewall AND web AND dns).
 *
 * A source matching nothing is NOT silently assumed to be irrelevant: it is
 * reported in `unclassifiedSources` and it downgrades every BLIND verdict in the
 * report from `confirmed` to `probable`, because an unclassified source could be
 * carrying exactly the telemetry we are about to declare missing.
 */
const SOURCE_PATTERNS: Array<{ re: RegExp; classes: TelemetryClass[] }> = [
  // Endpoint / EDR / XDR agents — the richest single telemetry family.
  // `wazuh|ossec` were removed alongside the parsers. This classifier turns a
  // configured SOURCE NAME into the telemetry classes a coverage report then
  // treats as present, so leaving them in would credit a source ExSIEM has no
  // parser for — and is not going to have — with endpoint, process, file AND
  // registry coverage, flipping BLIND techniques to COVERED off a name alone.
  // A source called "wazuh" now falls through to `unclassifiedSources`, which is
  // the conservative outcome the comment above describes: it downgrades BLIND
  // verdicts to `probable` rather than silently claiming the telemetry exists.
  { re: /crowdstrike|falcon|sentinelone|carbon.?black|cybereason|cortex.?xdr|defender.?(atp|for.?endpoint)|intercept.?x|sophos|trend.?micro|elastic.?(agent|endpoint)|osquery|velociraptor|exsiem.?agent|edr|xdr/i,
    classes: ["endpoint", "process", "file", "registry"] },
  { re: /sysmon|windows.?(security|event|eventlog)|winlog|wineventlog|wef|winrm|\bwin(dows)?[-_]/i,
    classes: ["endpoint", "process", "auth", "file", "registry"] },
  // `\bfalco\b`, not bare `falco`: "crowdstrike-falcon" contains the substring
  // "falco", and a bare match classified every CrowdStrike deployment as
  // container telemetry as well. Class inference only ever ADDS present classes,
  // so a spurious class can flip a genuinely BLIND technique to COVERED — the
  // one direction this report must never be wrong in.
  { re: /auditd|osquery|linux.?audit|selinux|apparmor|\bfalco\b/i,
    classes: ["endpoint", "process", "file"] },
  // Authentication / identity providers.
  { re: /okta|duo|auth0|ping.?(id|one|federate)|onelogin|jumpcloud|entra|azure.?ad|aad|active.?directory|\bldap\b|kerberos|freeipa|keycloak|saml|oidc|cyberark|beyondtrust|thycotic|delinea|\bpam\b|privileged.?access/i,
    classes: ["identity", "auth"] },
  { re: /sshd|\bssh\b|sudo|pam_|radius|tacacs|vpn|anyconnect|globalprotect|pulse.?secure|ivanti.?connect|openvpn|wireguard|login|logon|auth/i,
    classes: ["auth"] },
  // Network / IDS / flow.
  { re: /zeek|bro\b|suricata|snort|corelight|stamus|netflow|sflow|ipfix|packetbeat|darktrace|extrahop|vectra|arkime|moloch|nsm|\bids\b|\bips\b/i,
    classes: ["network"] },
  // Firewalls and perimeter.
  { re: /palo.?alto|panos|fortigate|fortinet|checkpoint|check.?point|cisco.?(asa|ftd|firepower)|sonicwall|watchguard|pfsense|opnsense|iptables|nftables|\bufw\b|juniper.?srx|barracuda|meraki|firewall|\bngfw\b/i,
    classes: ["firewall", "network"] },
  // DNS.
  { re: /\bdns\b|bind9?|unbound|dnsmasq|resolver|umbrella|quad9|infoblox|pi.?hole|powerdns/i,
    classes: ["dns"] },
  // Web / proxy / WAF / CDN.
  { re: /nginx|apache|httpd|\biis\b|envoy|traefik|haproxy|caddy|cloudflare|akamai|fastly|cloudfront|squid|zscaler|netskope|bluecoat|forcepoint|\bwaf\b|modsecurity|imperva|f5\b|\bproxy\b|api.?gateway|kong|apigee/i,
    classes: ["web", "network"] },
  // Email security.
  { re: /exchange|office.?365|o365|\bm365\b|gmail|google.?workspace|proofpoint|mimecast|barracuda.?email|ironport|\besa\b|smtp|postfix|sendmail|exim|\bmail\b|phish/i,
    classes: ["email"] },
  // Cloud control planes.
  { re: /cloudtrail|guardduty|securityhub|aws\b|azure|entra.?id.?sign|gcp|google.?cloud|stackdriver|oci\b|cloudwatch|\bs3\b|\biam\b|prisma.?cloud|wiz\b|orca|lacework|cspm|cloud.?security/i,
    classes: ["cloud"] },
  // Containers / orchestration.
  { re: /kube|k8s|openshift|docker|containerd|\beks\b|\baks\b|\bgke\b|aqua|sysdig|twistlock|\bfalco\b/i,
    classes: ["container", "process"] },
  // Databases.
  { re: /postgres|mysql|mariadb|mssql|sql.?server|oracle\b|mongo|redis|elastic(search)?|cassandra|dynamodb|snowflake|db2\b|imperva.?(db|securesphere)|database/i,
    classes: ["database"] },
  // Vulnerability management.
  { re: /nessus|tenable|qualys|rapid7|insightvm|openvas|nexpose|greenbone|\bvuln|trivy|grype|snyk|semgrep|\bsast\b|\bdast\b|scanner/i,
    classes: ["vulnerability"] },
  // OT / ICS / medical / IoT device visibility.
  { re: /dragos|claroty|nozomi|armis|medigate|forescout|\bscada\b|\bics\b|modbus|\bot[-_]|purdue/i,
    classes: ["ot", "network"] },
  // File / storage / DLP.
  { re: /\bdlp\b|trellix|digital.?guardian|netwrix|varonis|\bsmb\b|\bnfs\b|file.?(server|share|integrity)|\bfim\b|tripwire/i,
    classes: ["file"] },
];

/**
 * `security_logs.category` → classes. Categories are set by the parser and are a
 * much cleaner signal than the source name when present — and the hourly rollup
 * carries them for free (it is keyed by (tenant, hour, source, level, category)),
 * so using them costs nothing extra. The vocabulary below is taken from what
 * server/logParsers.ts actually emits, not invented.
 */
const _CATEGORY_TO_CLASSES_RAW: Record<string, TelemetryClass[]> = {
  authentication: ["auth"], auth: ["auth"], account_management: ["identity", "auth"],
  identity: ["identity", "auth"], "privileged-access": ["identity", "auth"], iam: ["identity", "auth"],
  endpoint: ["endpoint", "process", "file"], edr: ["endpoint", "process", "file"],
  process: ["process"], malware: ["endpoint", "process", "file"],
  file: ["file"], storage: ["file"], dlp: ["file"],
  registry: ["registry"],
  network: ["network"], traffic: ["network"], flow: ["network"], ids: ["network"], nids: ["network"],
  firewall: ["firewall", "network"], vpn: ["auth", "network"],
  dns: ["dns"],
  web: ["web", "network"], waf: ["web", "network"], proxy: ["web", "network"],
  "api-gateway": ["web", "network"], application: ["web"], application_security: ["web"],
  email: ["email"], phishing: ["email"],
  cloud: ["cloud"], cloud_security: ["cloud"], "cloud-security": ["cloud"], "ai-platform": ["cloud"],
  database: ["database"],
  container: ["container", "process"], pipeline: ["container"],
  vulnerability: ["vulnerability"], sast: ["vulnerability"], "supply-chain-security": ["vulnerability"],
  "ot-security": ["ot", "network"], mdm: ["endpoint"], "asset-management": ["endpoint"],
  system: ["endpoint"], persistence: ["endpoint", "process"],
};

/**
 * The same map, keyed canonically.
 *
 * Seven keys above are written with hyphens — privileged-access, api-gateway,
 * cloud-security, ai-platform, supply-chain-security, ot-security,
 * asset-management. Every one of them was UNREACHABLE: the parser folds
 * separators to underscores before a row is stored, so the lookup below could
 * never hit a hyphenated key, and telemetry in those categories earned no
 * coverage credit at all. Three of them had an underscore twin elsewhere in the
 * map and so half-worked; four did not and contributed nothing.
 *
 * Folding the keys here rather than rewriting them above is deliberate: it
 * fixes the four silent ones, keeps the vendor spellings readable, and means a
 * key added tomorrow with a hyphen still works.
 */
const CATEGORY_TO_CLASSES: Record<string, TelemetryClass[]> = Object.fromEntries(
  Object.entries(_CATEGORY_TO_CLASSES_RAW).map(([k, v]) => [foldLogCategory(k), v]),
) as Record<string, TelemetryClass[]>;

/**
 * `security_logs.source_agent_type` → classes. A weak signal (it identifies the
 * SHIPPER, not the telemetry) but "syslog" reliably means network gear and
 * "direct_api" reliably means an application/cloud integration, and on a tenant
 * whose sources are all unclassified it is the only signal left.
 */
const AGENT_TYPE_TO_CLASSES: Record<string, TelemetryClass[]> = {
  syslog: ["network"],
  bindplane: ["endpoint"],
  fluentbit: ["endpoint"],
  direct_api: ["cloud"],
};

/** `log_ingestion_sources.source_type` → classes. Configured, not inferred. */
const CONFIGURED_SOURCE_TYPE_TO_CLASSES: Record<string, TelemetryClass[]> = {
  syslog_udp: ["network"], syslog_tcp: ["network"], syslog_tls: ["network"],
  agent: ["endpoint", "process"], cloud_api: ["cloud"], beats: ["endpoint"],
  kafka: [], webhook: [], file_watch: ["file"],
};

/**
 * Classify one telemetry stream. Pure and exported so the mapping can be tested
 * and so a UI can show an operator exactly why a source counted as it did.
 * Returns [] when nothing matched — the caller MUST treat that as "unknown",
 * never as "irrelevant".
 */
export function classifyTelemetry(
  source: string | null | undefined,
  category?: string | null,
  agentType?: string | null,
): TelemetryClass[] {
  const out = new Set<TelemetryClass>();
  const src = String(source ?? "");
  if (src) {
    for (const { re, classes } of SOURCE_PATTERNS) {
      // Fresh test per call: these are non-global regexes, so there is no
      // lastIndex state to leak between calls.
      if (re.test(src)) for (const c of classes) out.add(c);
    }
  }
  const cat = String(category ?? "").toLowerCase().trim();
  if (cat) for (const c of CATEGORY_TO_CLASSES[foldLogCategory(cat)] ?? []) out.add(c);
  const at = String(agentType ?? "").toLowerCase().trim();
  if (at) for (const c of AGENT_TYPE_TO_CLASSES[at] ?? []) out.add(c);
  return Array.from(out);
}

// ─────────────────────────────────────────────────────────────────────────────
// PART 1 — What telemetry is ACTUALLY arriving
// ─────────────────────────────────────────────────────────────────────────────

export interface IngestingSource {
  source: string;
  categories: string[];
  events: number;            // -1 when the count is unknown (skip-scan path)
  lastSeen: string | null;   // ISO-8601, hour granularity on the rollup path
  classes: TelemetryClass[];
  classified: boolean;
}

export interface TelemetryInventory {
  tenantId: string;
  windowDays: number;
  /** How the distinct-source set was obtained — see getIngestingTelemetry(). */
  method: "rollup" | "rollup+skip_scan" | "skip_scan" | "configured_only" | "none";
  sources: IngestingSource[];
  /** Configured (log_ingestion_sources) entries seen recently — authoritative, tiny. */
  configuredSources: Array<{ name: string; sourceType: string; lastEventAt: string | null; classes: TelemetryClass[] }>;
  /** source_agent_type values observed. Sampled — see `agentTypesSampled`. */
  agentTypes: string[];
  agentTypesSampled: boolean;
  /** Classes present after implication closure — the set requirements are tested against. */
  presentClasses: TelemetryClass[];
  /** Sources whose name/category matched nothing. Every one degrades BLIND confidence. */
  unclassifiedSources: string[];
  /** True when at least one source could not be classified. */
  degraded: boolean;
  truncated: boolean;
  /**
   * Verbatim enumeration failures. NON-EMPTY MEANS THIS INVENTORY IS INCOMPLETE,
   * NOT EMPTY. Every query below is individually best-effort (three tiers exist
   * precisely so one failing does not kill the report), but a swallowed failure
   * that leaves `sources: []` is indistinguishable from a genuinely silent tenant
   * — and downstream that difference is the difference between "your CrowdStrike
   * rules provably cannot fire" and "we could not read the table". The array is
   * the record that lets computeDataSourceCoverage refuse to make the first claim.
   */
  errors: string[];
  /**
   * False when the source set may be MISSING entries: a failed query, a scan
   * truncated at MAX_SOURCES, or a rollup that is demonstrably behind the raw
   * table. While this is false, NO blind verdict may be reported as `confirmed`
   * — "source X sent nothing" is only provable from a complete source list.
   */
  reliable: boolean;
  /**
   * True when tier 1's newest rollup bucket lags the tenant's newest security_logs
   * row by more than ROLLUP_LAG_TOLERANCE_MS. See getIngestingTelemetry() — a
   * stopped refresher leaves the rollup non-empty but FROZEN, which would
   * otherwise skip tier 2 and report every source onboarded since the freeze as
   * "not ingesting".
   */
  stale: boolean;
  /** Newest event time observed anywhere in the inventory, ISO-8601. */
  newestSeenAt: string | null;
  computedAt: string;
}

/** Hard caps. A coverage report must never become the expensive query on the box. */
const MAX_SOURCES = 2000;
const AGENT_TYPE_SAMPLE_ROWS = 20_000;
const MAX_RULES_SCANNED = 20_000;

/**
 * How far log_rollup_hourly is allowed to lag the raw table before tier 1 is
 * treated as untrustworthy.
 *
 * server/rollupRefresher.ts re-aggregates the trailing ROLLUP_REAGG_HOURS
 * (default 2 h) every ROLLUP_REFRESH_MS (default 60 s), so on a healthy install
 * the newest bucket is always within the current hour. If the refresher dies or
 * is switched off AFTER rows already exist, tier 1 keeps returning rows — a
 * FROZEN picture of the source inventory — and because `bySource.size > 0` the
 * tier-2 fallback never runs. Every log source onboarded since the freeze is
 * then invisible, and this report would call its detections BLIND. Three hours
 * is one full re-aggregation window plus an hour of slack.
 */
const ROLLUP_LAG_TOLERANCE_MS = 3 * 60 * 60 * 1000;

/**
 * Turn a driver error into something safe to put in an API response.
 *
 * TelemetryInventory.errors is returned to the client (it becomes a caveat, and
 * that visibility is the whole point). drizzle/pg errors carry the FULL failed
 * query text and its bound parameters, so echoing `err.message` would publish the
 * module's SQL and this tenant's identifiers to any analyst-role caller. Callers
 * need to know WHICH read failed — that is the actionable part; the driver detail
 * belongs in the server log, where each site also writes it.
 */
function safeErrorLabel(what: string, err: any): string {
  const first = String(err?.message ?? err ?? "").split("\n")[0].trim();
  // Only the error's own leading clause, never a query dump, and never unbounded.
  const clause = first.split(":")[0].slice(0, 80);
  return clause ? `${what} (${clause}) — see server logs for the full error` : `${what} — see server logs`;
}

/**
 * Distinct log sources ingesting for a tenant over a window.
 *
 * Why this is NOT `SELECT DISTINCT source FROM security_logs`: security_logs is
 * the billion-row table. A naive DISTINCT (or COUNT(DISTINCT)) is a full scan of
 * the tenant's entire retention window and will sit on the pool for minutes on a
 * production install — an operator loading a coverage dashboard must not be able
 * to do that. Three tiers, best first:
 *
 *   1. log_rollup_hourly — maintained by server/rollupRefresher.ts, keyed
 *      (tenant_id, hour_bucket, source, level, category). Reading distinct
 *      sources out of it is a PK-range scan over a few thousand rows and it also
 *      hands us `category` and an event count for free. This is the normal path.
 *
 *   2. Loose index scan ("skip scan") over security_logs via a recursive CTE,
 *      used only when the rollup is empty (refresher disabled with
 *      ROLLUP_REFRESHER=false, or a fresh install whose first refresh has not
 *      landed). It rides idx_security_logs_tenant_source_ts and costs one index
 *      seek PER DISTINCT SOURCE — O(distinct × log n), not O(rows). The pool's
 *      30s statement_timeout (server/db.ts) is the backstop if a tenant somehow
 *      has pathological source cardinality.
 *
 *   3. log_ingestion_sources alone — configured sources with a recent
 *      lastEventAt. Always read (it is a handful of rows) and merged in, because
 *      it is authoritative about CONFIGURED intent even when no events landed.
 *
 * Note on server/hyperloglog.ts + server/distinctRollupRefresher.ts: those
 * maintain HLL sketches of distinct USERS and SOURCE-IPS per rollup cell. They
 * answer "how many distinct?" in constant space — they cannot answer "which
 * ones?", and this report needs the source NAMES to classify them. So the HLL
 * tier is the right tool for cardinality panels and the wrong tool here; tier 1
 * uses the same rollup table's dimension columns instead, which is exact.
 */
export async function getIngestingTelemetry(tenantId: string, windowDays = 7): Promise<TelemetryInventory> {
  const days = Math.max(1, Math.min(Math.floor(windowDays) || 7, 90));
  const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000);

  const bySource = new Map<string, { categories: Set<string>; events: number; lastSeen: number | null }>();
  let method: TelemetryInventory["method"] = "none";
  let truncated = false;
  // Every swallowed query failure lands here. See TelemetryInventory.errors: a
  // caught-and-logged error that leaves the map empty must NOT read downstream as
  // "this tenant ships nothing".
  const errors: string[] = [];
  let tier1Failed = false;
  let tier2Failed = false;
  let stale = false;
  let newestRollupMs: number | null = null;

  // ── Tier 1: hourly rollup ──────────────────────────────────────────────────
  try {
    const res: any = await readQuery((d) => d.execute(sql`
      SELECT source,
             category,
             SUM(count)::bigint    AS events,
             MAX(hour_bucket)      AS last_seen
      FROM log_rollup_hourly
      WHERE tenant_id = ${tenantId} AND hour_bucket >= ${since}
      GROUP BY source, category
      ORDER BY events DESC
      LIMIT ${MAX_SOURCES}
    `));
    const rows = (res?.rows ?? res ?? []) as Array<{ source: string; category: string; events: any; last_seen: any }>;
    for (const r of rows) {
      const key = String(r.source ?? "unknown");
      const cur = bySource.get(key) ?? { categories: new Set<string>(), events: 0, lastSeen: null };
      if (r.category) cur.categories.add(String(r.category));
      cur.events += Number(r.events) || 0;
      const ls = r.last_seen ? new Date(r.last_seen).getTime() : null;
      if (ls && (!cur.lastSeen || ls > cur.lastSeen)) cur.lastSeen = ls;
      if (ls && (newestRollupMs === null || ls > newestRollupMs)) newestRollupMs = ls;
      bySource.set(key, cur);
    }
    if (rows.length >= MAX_SOURCES) truncated = true;
    if (bySource.size > 0) method = "rollup";
  } catch (err: any) {
    // Table absent on a very old install — fall through to the skip scan.
    tier1Failed = true;
    errors.push(safeErrorLabel("the hourly-rollup source read failed", err));
    log.warn(`rollup source read failed, falling back: ${err?.message ?? String(err)}`);
  }

  // ── Is tier 1 actually current? ────────────────────────────────────────────
  // One index-backed single-row probe (idx_security_logs_tenant_timestamp). It is
  // the only way to tell "the rollup says these are all the sources" from "the
  // rollup stopped being maintained and is showing you last Tuesday". Cheap enough
  // to always run, and load-bearing: without it a stopped ROLLUP_REFRESHER turns
  // every newly-onboarded source into a fabricated blind spot, which is precisely
  // the false alarm this module claims not to raise.
  if (bySource.size > 0 && method === "rollup") {
    try {
      const res: any = await readQuery((d) => d.execute(sql`
        SELECT timestamp FROM security_logs
         WHERE tenant_id = ${tenantId} AND timestamp >= ${since}
         ORDER BY timestamp DESC
         LIMIT 1
      `));
      const rows = (res?.rows ?? res ?? []) as Array<{ timestamp: any }>;
      const newestRawMs = rows[0]?.timestamp ? new Date(rows[0].timestamp).getTime() : null;
      if (newestRawMs && (newestRollupMs === null || newestRawMs - newestRollupMs > ROLLUP_LAG_TOLERANCE_MS)) {
        stale = true;
        errors.push(
          `log_rollup_hourly is behind security_logs by ` +
          `${newestRollupMs === null ? "an unknown amount" : `${Math.round((newestRawMs - newestRollupMs) / 3_600_000)}h`}` +
          ` — the rollup refresher looks stopped, so the rollup's source list is frozen`,
        );
      }
    } catch (err: any) {
      // Not knowing whether the rollup is current is itself a reason to distrust it.
      stale = true;
      errors.push(safeErrorLabel("the rollup freshness probe failed", err));
      log.warn(`rollup freshness probe failed: ${err?.message ?? String(err)}`);
    }
  }

  // ── Tier 2: loose index scan over security_logs ────────────────────────────
  // Runs when tier 1 produced nothing AND when tier 1 produced a stale answer —
  // in the stale case it is purely ADDITIVE (only sources the rollup missed are
  // inserted), so it can only remove blind verdicts, never create one.
  if (bySource.size === 0 || stale) {
    try {
      // The canonical PostgreSQL "loose indexscan" idiom: seek the smallest
      // source, then repeatedly seek the smallest source strictly greater than
      // the last. One index seek per DISTINCT value.
      //
      // The `depth` counter is load-bearing, not decoration. A RECURSIVE CTE is
      // always materialized, so an outer LIMIT does NOT stop the recursion — it
      // filters an already-fully-computed result. Without the depth bound, a
      // tenant whose parser mistakenly puts a hostname (or a request id) in
      // `source` would drive one index seek per distinct value, and a coverage
      // dashboard refresh would become a million-seek query holding a pool
      // connection. Bounding inside the CTE is the only placement that works.
      const res: any = await readQuery((d) => d.execute(sql`
        WITH RECURSIVE distinct_src AS (
          SELECT 1 AS depth, (
            SELECT s.source FROM security_logs s
             WHERE s.tenant_id = ${tenantId} AND s.timestamp >= ${since} AND s.source IS NOT NULL
             ORDER BY s.source LIMIT 1
          ) AS source
          UNION ALL
          SELECT d.depth + 1, (
            SELECT s.source FROM security_logs s
             WHERE s.tenant_id = ${tenantId} AND s.timestamp >= ${since}
               AND s.source > d.source
             ORDER BY s.source LIMIT 1
          )
          FROM distinct_src d
          WHERE d.source IS NOT NULL AND d.depth < ${MAX_SOURCES}
        )
        SELECT source FROM distinct_src WHERE source IS NOT NULL
      `));
      const rows = (res?.rows ?? res ?? []) as Array<{ source: string }>;
      for (const r of rows) {
        if (!r?.source) continue;
        const name = String(r.source);
        // Additive only: never overwrite a rollup entry (which carries real
        // categories and a real event count) with the count-less skip-scan entry.
        if (bySource.has(name)) continue;
        // events = -1 is the honest encoding of "this path does not count rows".
        // Reporting 0 would read as "source present but silent", which is a
        // different and materially misleading claim.
        bySource.set(name, { categories: new Set<string>(), events: -1, lastSeen: null });
      }
      if (rows.length >= MAX_SOURCES) truncated = true;
      if (bySource.size > 0) method = method === "rollup" ? "rollup+skip_scan" : "skip_scan";
    } catch (err: any) {
      tier2Failed = true;
      errors.push(safeErrorLabel("the security_logs skip-scan source enumeration failed", err));
      log.warn(`skip-scan source enumeration failed: ${err?.message ?? String(err)}`);
    }
  }

  // ── Tier 3: configured sources (always read; cheap and authoritative) ───────
  const configuredSources: TelemetryInventory["configuredSources"] = [];
  try {
    // Explicit generic: readQuery's T is inferred from the callback, and a drizzle
    // query builder is thenable rather than a real Promise, so TS widens it to
    // `unknown` without the annotation.
    const rows = await readQuery<Array<{ name: string; sourceType: string | null; lastEventAt: Date | null }>>(
      (d) => d.select({
        name: logIngestionSources.name,
        sourceType: logIngestionSources.sourceType,
        lastEventAt: logIngestionSources.lastEventAt,
      }).from(logIngestionSources)
        .where(and(
          eq(logIngestionSources.tenantId, tenantId),
          eq(logIngestionSources.isEnabled, true),
        ))
        .limit(500),
    );
    for (const r of rows) {
      // Only sources that have actually delivered inside the window count as
      // present telemetry. A configured-but-never-connected syslog listener is
      // exactly the "dashboard says green, SOC is deaf" case this file exists to
      // expose — counting it would reintroduce the bug.
      const live = r.lastEventAt ? new Date(r.lastEventAt).getTime() >= since.getTime() : false;
      const classes = Array.from(new Set([
        ...classifyTelemetry(r.name, null, null),
        ...(CONFIGURED_SOURCE_TYPE_TO_CLASSES[String(r.sourceType)] ?? []),
      ]));
      configuredSources.push({
        name: r.name,
        sourceType: String(r.sourceType),
        lastEventAt: r.lastEventAt ? new Date(r.lastEventAt).toISOString() : null,
        classes,
      });
      if (live && !bySource.has(r.name)) {
        bySource.set(r.name, { categories: new Set<string>(), events: -1, lastSeen: new Date(r.lastEventAt!).getTime() });
      }
    }
    if (method === "none" && bySource.size > 0) method = "configured_only";
  } catch (err: any) {
    errors.push(safeErrorLabel("the configured log-source read failed", err));
    log.warn(`configured source read failed: ${err?.message ?? String(err)}`);
  }

  // ── source_agent_type: bounded sample, honestly labelled ───────────────────
  // There is no index on (tenant_id, source_agent_type), so an exact DISTINCT
  // would be a full scan — the very thing this function refuses to do. Instead:
  // read the newest AGENT_TYPE_SAMPLE_ROWS rows via idx_security_logs_tenant_timestamp
  // and distinct them in the DB. That is a bounded index scan, and the result is
  // flagged `agentTypesSampled: true` so no caller can mistake it for a census.
  let agentTypes: string[] = [];
  let agentTypesSampled = false;
  try {
    const res: any = await readQuery((d) => d.execute(sql`
      SELECT DISTINCT source_agent_type FROM (
        SELECT source_agent_type FROM security_logs
         WHERE tenant_id = ${tenantId} AND timestamp >= ${since} AND source_agent_type IS NOT NULL
         ORDER BY timestamp DESC
         LIMIT ${AGENT_TYPE_SAMPLE_ROWS}
      ) s
    `));
    const rows = (res?.rows ?? res ?? []) as Array<{ source_agent_type: string }>;
    agentTypes = rows.map((r) => String(r.source_agent_type)).filter(Boolean);
    agentTypesSampled = true;
  } catch (err: any) {
    // Recorded, not just logged: an empty `agentTypes` with no explanation reads
    // as "this tenant ships no agents", which is a claim we did not establish.
    errors.push(safeErrorLabel("the source_agent_type sample failed", err));
    log.warn(`agent-type sample failed: ${err?.message ?? String(err)}`);
  }

  // ── Classify ───────────────────────────────────────────────────────────────
  const sources: IngestingSource[] = [];
  const rawClasses = new Set<TelemetryClass>();
  const unclassified: string[] = [];
  for (const [name, agg] of bySource) {
    const cats = Array.from(agg.categories);
    const classes = new Set<TelemetryClass>();
    for (const c of classifyTelemetry(name, null, null)) classes.add(c);
    for (const cat of cats) for (const c of classifyTelemetry(null, cat, null)) classes.add(c);
    const classified = classes.size > 0;
    if (!classified) unclassified.push(name);
    for (const c of classes) rawClasses.add(c);
    sources.push({
      source: name,
      categories: cats,
      events: agg.events,
      lastSeen: agg.lastSeen ? new Date(agg.lastSeen).toISOString() : null,
      classes: Array.from(classes),
      classified,
    });
  }
  for (const at of agentTypes) for (const c of classifyTelemetry(null, null, at)) rawClasses.add(c);
  for (const cs of configuredSources) {
    if (cs.lastEventAt && new Date(cs.lastEventAt).getTime() >= since.getTime()) {
      for (const c of cs.classes) rawClasses.add(c);
    }
  }

  sources.sort((a, b) => b.events - a.events || a.source.localeCompare(b.source));

  let newestSeenMs: number | null = null;
  for (const s of sources) {
    const t = s.lastSeen ? new Date(s.lastSeen).getTime() : null;
    if (t && (newestSeenMs === null || t > newestSeenMs)) newestSeenMs = t;
  }

  // `reliable` gates the ONE claim in this module that is stated as proof rather
  // than inference — "this rule is pinned to a source that sent nothing, so it
  // CANNOT fire". That is a statement about a COMPLETE source list. A list that
  // was truncated, or assembled from a query that errored, or read off a frozen
  // rollup, cannot support it. It is deliberately not softened to a warning:
  // downgrading the verdict is the whole point.
  //
  // Note the asymmetry with `degraded` (unclassifiable source NAMES). Both
  // downgrade confidence, but for different reasons: `degraded` means we saw the
  // source and could not name its telemetry; `!reliable` means we may not have
  // seen the source at all.
  const enumerationFailed = bySource.size === 0 && (tier1Failed || tier2Failed);
  const reliable = !enumerationFailed && !truncated && !stale;

  return {
    tenantId,
    windowDays: days,
    method,
    sources,
    configuredSources,
    agentTypes,
    agentTypesSampled,
    presentClasses: Array.from(expandTelemetryClasses(rawClasses)).sort(),
    unclassifiedSources: unclassified.sort(),
    degraded: unclassified.length > 0,
    truncated,
    errors,
    reliable,
    stale,
    newestSeenAt: newestSeenMs ? new Date(newestSeenMs).toISOString() : null,
    computedAt: new Date().toISOString(),
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// PART 2 — The ATT&CK grid and each technique's telemetry requirement
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Collapse a raw technique id to T#### / T####.###.
 * Identical normalization to server/mitreCoverageRoutes.ts computeCoverage() — the
 * two reports MUST bucket a rule's `mitreTechniqueIds` the same way or an operator
 * comparing the classic heatmap against this one sees two different rule counts
 * for the same cell and trusts neither.
 */
export function normalizeTechniqueId(raw: string): string {
  return String(raw ?? "").trim().toUpperCase().replace(/^(T\d{4}(?:\.\d{3})?).*$/, "$1");
}

/** Base technique of a sub-technique ("T1059.001" → "T1059"). */
function baseTechniqueId(id: string): string {
  const dot = id.indexOf(".");
  return dot > 0 ? id.slice(0, dot) : id;
}

export interface GridTechnique {
  id: string;
  name: string;
  tacticIds: string[];
  tacticNames: string[];
  /** Telemetry classes this technique manifests in. Never empty — see buildGrid(). */
  requiredClasses: TelemetryClass[];
  /** Where requiredClasses came from — the operator can audit the claim. */
  requirementBasis: "library_technique" | "library_subtechnique" | "library_base" | "tactic_default";
  /** Library severity when the technique is catalogued there; used to rank blind spots. */
  severity: "critical" | "high" | "medium" | "low" | null;
}

/**
 * Fallback requirement per tactic, DERIVED (not hardcoded) as the union of the
 * `dataSources` of every technique the library catalogues under that tactic. The
 * grid from mitreCoverageRoutes is much broader than the library's technique
 * catalogue, so ~75% of cells have no per-technique requirement; using the
 * tactic's own observed telemetry profile is a far better default than either
 * "requires nothing" (which would make every cell trivially COVERED — the exact
 * dishonesty this module exists to remove) or "requires everything" (which would
 * paint an entire install BLIND).
 */
function buildTacticDefaults(): Map<string, TelemetryClass[]> {
  const out = new Map<string, TelemetryClass[]>();
  for (const tactic of MITRE_TACTICS) {
    const set = new Set<TelemetryClass>();
    for (const tech of tactic.techniques) {
      for (const ds of tech.dataSources ?? []) {
        const cls = LIBRARY_DATASOURCE_TO_CLASS[String(ds).toLowerCase()];
        if (cls) set.add(cls);
      }
    }
    out.set(tactic.id, Array.from(set));
  }
  return out;
}

/** technique id (normalized) → library entry, plus a base-id index for sub-technique rollup. */
function buildLibraryIndex(): { exact: Map<string, TelemetryClass[]>; severity: Map<string, GridTechnique["severity"]>; byBase: Map<string, Set<TelemetryClass>> } {
  const exact = new Map<string, TelemetryClass[]>();
  const severity = new Map<string, GridTechnique["severity"]>();
  const byBase = new Map<string, Set<TelemetryClass>>();
  for (const tech of ALL_TECHNIQUES) {
    const id = normalizeTechniqueId(tech.id);
    const classes: TelemetryClass[] = [];
    for (const ds of tech.dataSources ?? []) {
      const cls = LIBRARY_DATASOURCE_TO_CLASS[String(ds).toLowerCase()];
      if (cls && !classes.includes(cls)) classes.push(cls);
    }
    if (classes.length) exact.set(id, classes);
    severity.set(id, tech.severity ?? null);
    const base = baseTechniqueId(id);
    const bucket = byBase.get(base) ?? new Set<TelemetryClass>();
    for (const c of classes) bucket.add(c);
    byBase.set(base, bucket);
  }
  return { exact, severity, byBase };
}

let _grid: GridTechnique[] | null = null;

/**
 * The tactic × technique grid, built once per process (pure over two static
 * catalogues). Breadth from MITRE_FRAMEWORK, telemetry requirement + severity
 * from mitreAttackLibrary. A technique appearing under several tactics (T1078
 * appears under four) is ONE grid entry carrying all its tactic ids — counting it
 * once is the same de-duplication mitreCoverageRoutes had to add to stop
 * inflating its coverage percentage.
 */
export function buildGrid(): GridTechnique[] {
  if (_grid) return _grid;
  const tacticDefaults = buildTacticDefaults();
  const lib = buildLibraryIndex();
  const byId = new Map<string, GridTechnique>();

  for (const tactic of MITRE_FRAMEWORK) {
    for (const tech of tactic.techniques) {
      const id = normalizeTechniqueId(tech.id);
      let entry = byId.get(id);
      if (!entry) {
        entry = {
          id,
          name: tech.name,
          tacticIds: [],
          tacticNames: [],
          requiredClasses: [],
          requirementBasis: "tactic_default",
          severity: lib.severity.get(id) ?? null,
        };
        byId.set(id, entry);
      }
      if (!entry.tacticIds.includes(tactic.id)) {
        entry.tacticIds.push(tactic.id);
        entry.tacticNames.push(tactic.name);
      }
    }
  }

  for (const entry of byId.values()) {
    const exact = lib.exact.get(entry.id);
    if (exact?.length) {
      entry.requiredClasses = exact.slice();
      entry.requirementBasis = "library_technique";
      continue;
    }
    // A base technique with no library entry of its own inherits the union of its
    // catalogued sub-techniques (T1059 has no library row, T1059.001 does).
    const subs = lib.byBase.get(entry.id);
    if (subs && subs.size) {
      entry.requiredClasses = Array.from(subs);
      entry.requirementBasis = "library_subtechnique";
      continue;
    }
    // A sub-technique with no library entry inherits its base technique's.
    const base = lib.exact.get(baseTechniqueId(entry.id)) ?? Array.from(lib.byBase.get(baseTechniqueId(entry.id)) ?? []);
    if (base.length) {
      entry.requiredClasses = base.slice();
      entry.requirementBasis = "library_base";
      if (entry.severity == null) entry.severity = lib.severity.get(baseTechniqueId(entry.id)) ?? null;
      continue;
    }
    const union = new Set<TelemetryClass>();
    for (const tid of entry.tacticIds) for (const c of tacticDefaults.get(tid) ?? []) union.add(c);
    // Last resort: a tactic the library does not catalogue at all. "endpoint"
    // (which implies process/file/registry) plus "network" is the honest floor —
    // every ATT&CK technique manifests in at least one of host or wire telemetry.
    entry.requiredClasses = union.size ? Array.from(union) : (["endpoint", "network"] as TelemetryClass[]);
    entry.requirementBasis = "tactic_default";
  }

  _grid = Array.from(byId.values());
  return _grid;
}

// ─────────────────────────────────────────────────────────────────────────────
// PART 3 — What telemetry a RULE can actually fire on
// ─────────────────────────────────────────────────────────────────────────────

/** The correlation_rules columns this module reads. Exported so callers/tests can name it. */
export interface RuleRow {
  id: string;
  name: string;
  isEnabled: boolean;
  ruleType: string | null;
  conditions: any;
  ruleLogic: any;
  timeWindowMinutes: number | null;
  outputSeverity: string | null;
  outputCategory: string | null;
  mitreTactics: string[] | null;
  mitreTechniqueIds: string[] | null;
}

export interface RuleTelemetryProfile {
  ruleId: string;
  name: string;
  enabled: boolean;
  techniqueIds: string[];
  tacticIds: string[];
  /**
   * Exact `source` values the rule is pinned to (equals / in). If the rule is
   * pinned and NONE of these sources is ingesting, the rule provably cannot fire
   * — a string comparison, no inference, hence BLIND confidence `confirmed`.
   */
  pinnedSources: string[];
  /** Substring/prefix `source` predicates — matched loosely against live sources. */
  looseSourcePatterns: string[];
  /** Telemetry classes inferred from the rule's own conditions. May be empty. */
  inferredClasses: TelemetryClass[];
  inferenceBasis: "source_predicate" | "category_predicate" | "content_keywords" | "none";
}

/**
 * Keyword → telemetry class, applied to the literal text of a rule's conditions.
 *
 * Necessary because of what the shipped content actually looks like: of the ~1,800
 * seeded rules, 1,846 conditions test `message` and only 33 pin a `source`. So an
 * inference that looks only at a source predicate would classify 98% of the rule
 * library as "requires unknown telemetry" and the whole data-source dimension
 * would collapse to noise. The rule's own detection literals are the best
 * available evidence of what it hunts in: a rule whose regex is
 * `(?i)(ConsoleLogin.*root|userIdentity.*type.*Root)` needs CloudTrail, and says
 * so plainly.
 *
 * These are matched against the concatenated condition VALUES, so they see the
 * regex source text, not user data — there is no untrusted-input risk here, and
 * every pattern is a simple alternation with no nesting (no ReDoS shape).
 */
const CONTENT_KEYWORDS: Array<{ re: RegExp; classes: TelemetryClass[] }> = [
  { re: /\b(4624|4625|4740|4768|4769|4771|4776|logon|login|authentication|kerberos|ntlm|sshd|sudo|password|credential|mfa|brute.?force|spray)\b/i, classes: ["auth"] },
  { re: /\b(okta|duo|azure.?ad|entra|active.?directory|ldap|saml|oidc|idp|iam|role.?assignment|group.?membership)\b/i, classes: ["identity", "auth"] },
  { re: /\b(4688|4689|process|powershell|cmd\.exe|wscript|cscript|rundll32|regsvr32|mshta|wmic|bash|\/bin\/sh|command.?line|parent.?process|sysmon)\b/i, classes: ["process", "endpoint"] },
  { re: /\b(hkey|hklm|hkcu|registry|reg\.exe|reg add)\b/i, classes: ["registry", "endpoint"] },
  { re: /\b(file.?(created|deleted|modified|written)|\.exe\b|\.dll\b|\.ps1\b|shadow.?copy|vssadmin|ransom|encrypt.*extension|\.locky|\.crypt)\b/i, classes: ["file", "endpoint"] },
  { re: /\b(dns|nxdomain|query.?name|dnstunnel|txt.?record|a.?record|resolver)\b/i, classes: ["dns"] },
  { re: /\b(firewall|iptables|ufw|deny|denied|blocked|dropped|dpt=|dport|acl|nat|palo.?alto|fortigate|asa)\b/i, classes: ["firewall", "network"] },
  { re: /\b(http|https|user.?agent|url|uri|referer|status.?code|get \/|post \/|waf|sql.?injection|xss|proxy|connect method|cdn)\b/i, classes: ["web", "network"] },
  { re: /\b(netflow|packet|port.?scan|syn|tcp|udp|icmp|beacon|c2|exfil.*bytes|zeek|suricata|snort|ids|ips)\b/i, classes: ["network"] },
  { re: /\b(smtp|imap|pop3|inbox|mailbox|attachment|phish|spearphish|exchange|office.?365|o365|forwardto|redirectto|new-inboxrule)\b/i, classes: ["email"] },
  { re: /\b(aws|cloudtrail|cloudwatch|guardduty|assumerole|sts:|s3|ec2|lambda|iam|kms|azure|subscriptions\/|gcp|setiampolicy|storage.?account|bucket)\b/i, classes: ["cloud"] },
  { re: /\b(kube|k8s|pod|namespace|container|docker|privileged.?container|hostpath|serviceaccount)\b/i, classes: ["container", "process"] },
  { re: /\b(select .*from|union select|sql|database|mysql|postgres|mssql|oracle|mongodb|table.?drop)\b/i, classes: ["database"] },
  { re: /\b(cve-|cvss|vulnerab|nessus|qualys|nexpose|patch.?missing|exploit.?available)\b/i, classes: ["vulnerability"] },
  { re: /\b(modbus|scada|ics|plc|hmi|purdue|dnp3|s7comm)\b/i, classes: ["ot", "network"] },
];

/** Condition operators whose `value` is a literal we can pin exactly. */
const EXACT_SOURCE_OPS = new Set(["equals", "in"]);
const LOOSE_SOURCE_OPS = new Set(["contains", "starts_with", "ends_with", "contains_any"]);

/**
 * Infer which telemetry a rule can fire on. Pure — exported so a UI can explain
 * the verdict and so the inference can be tested independently of any database.
 */
export function profileRuleTelemetry(rule: RuleRow): RuleTelemetryProfile {
  const conditions: Array<{ field?: string; operator?: string; value?: string }> =
    Array.isArray(rule.conditions) ? rule.conditions : [];

  const pinnedSources: string[] = [];
  const looseSourcePatterns: string[] = [];
  const classes = new Set<TelemetryClass>();
  let basis: RuleTelemetryProfile["inferenceBasis"] = "none";

  // 1. An explicit `source` predicate is the strongest possible signal.
  for (const c of conditions) {
    if ((c.field ?? "") !== "source") continue;
    const op = String(c.operator ?? "");
    const val = String(c.value ?? "");
    if (!val) continue;
    if (EXACT_SOURCE_OPS.has(op)) {
      for (const v of op === "in" ? val.split(",") : [val]) {
        const t = v.trim();
        if (t) pinnedSources.push(t);
      }
    } else if (LOOSE_SOURCE_OPS.has(op)) {
      looseSourcePatterns.push(val);
    }
  }
  for (const s of [...pinnedSources, ...looseSourcePatterns]) {
    for (const c of classifyTelemetry(s, null, null)) classes.add(c);
  }
  if (classes.size) basis = "source_predicate";

  // 2. A `category` predicate, or the rule's declared output category. Both are
  // structured, author-supplied metadata — far stronger evidence than scraping
  // literals out of a regex, so they are consulted before the keyword pass.
  if (!classes.size) {
    for (const c of conditions) {
      if ((c.field ?? "") !== "category") continue;
      for (const v of String(c.value ?? "").split(",")) {
        for (const cls of classifyTelemetry(null, v.trim(), null)) classes.add(cls);
      }
    }
    for (const cls of classifyTelemetry(null, rule.outputCategory, null)) classes.add(cls);
    if (classes.size) basis = "category_predicate";
  }

  // 3. The rule's own detection literals + its declared output category.
  if (!classes.size) {
    const haystack = [
      ...conditions.map((c) => String(c.value ?? "")),
      String(rule.outputCategory ?? ""),
      rule.name,
    ].join(" \n ").slice(0, 8192); // bound the scan; rule text is not user log data but is operator-supplied
    for (const { re, classes: cls } of CONTENT_KEYWORDS) {
      if (re.test(haystack)) for (const c of cls) classes.add(c);
    }
    if (classes.size) basis = "content_keywords";
  }

  return {
    ruleId: rule.id,
    name: rule.name,
    enabled: !!rule.isEnabled,
    techniqueIds: (rule.mitreTechniqueIds ?? []).map(normalizeTechniqueId).filter(Boolean),
    tacticIds: (rule.mitreTactics ?? []).map((t) => String(t).trim().toUpperCase()).filter(Boolean),
    pinnedSources,
    looseSourcePatterns,
    inferredClasses: Array.from(classes),
    inferenceBasis: basis,
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// PART 4 — The coverage report
// ─────────────────────────────────────────────────────────────────────────────

export type CoverageStatus = "COVERED" | "BLIND" | "GAP" | "UNMONITORED";

export interface TechniqueCoverage {
  id: string;
  name: string;
  tacticIds: string[];
  tacticNames: string[];
  status: CoverageStatus;
  hasRule: boolean;
  ruleCount: number;            // enabled rules mapped to this technique
  ruleNames: string[];          // capped for payload size — see RULE_NAME_CAP
  liveRuleCount: number;        // enabled rules whose telemetry IS arriving
  blindRuleCount: number;       // enabled rules whose telemetry is NOT arriving
  /** Of the LIVE rules: shipped rules observed to fire on a real record (or via their producer). */
  provenLiveRuleCount: number;
  /** Of the LIVE rules: shipped rules nothing has ever reached. */
  unexaminedLiveRuleCount: number;
  /** Of the LIVE rules: not in the verification ledger (tenant-authored, or shipped switched off). */
  unlistedLiveRuleCount: number;
  /**
   * What stands behind a COVERED cell. `proven`: at least one live rule has been
   * seen to fire. `unlisted`: none proven, but a tenant rule the ledger cannot
   * speak for is live. `unexamined`: every live rule is a shipped rule nothing
   * has ever reached — the cell is green on a rule nobody has watched work.
   * `n/a` for cells that are not COVERED.
   */
  proof: "proven" | "unlisted" | "unexamined" | "n/a";
  disabledRuleCount: number;    // content exists but is switched off
  requiredDataSources: TelemetryClass[];
  dataSourcesPresent: TelemetryClass[];   // required ∩ present
  missingDataSources: TelemetryClass[];   // required \ present
  requirementBasis: GridTechnique["requirementBasis"];
  severity: GridTechnique["severity"];
  /** Only meaningful for BLIND. `confirmed` = provable; `probable` = classification-based. */
  confidence: "confirmed" | "probable" | "n/a";
  reason: string;
}

export interface TacticRollup {
  id: string;
  name: string;
  total: number;
  covered: number;
  blind: number;
  gap: number;
  unmonitored: number;
  coveragePercent: number;   // COVERED only
  blindPercent: number;
}

export interface DataSourceCoverageReport {
  tenantId: string;
  windowDays: number;
  telemetry: TelemetryInventory;
  techniques: TechniqueCoverage[];
  tactics: TacticRollup[];
  summary: {
    totalTechniques: number;
    covered: number;
    blind: number;
    gap: number;
    unmonitored: number;
    /** The only percentage that means anything: COVERED / total. */
    realCoveragePercent: number;
    /** What a data-source-blind report (rule exists = green) would have claimed. */
    naiveCoveragePercent: number;
    /** naive − real. The size of the lie the classic heatmap tells this tenant. */
    overstatementPoints: number;
    /** COVERED cells with at least one live rule observed to fire. */
    coveredProven: number;
    /** COVERED cells whose live rules are all shipped rules nothing has ever reached. */
    coveredUnexamined: number;
    /** COVERED cells resting only on rules outside the ledger. */
    coveredUnlisted: number;
    /** coveredProven / total — coverage by rules that have been seen to work. */
    provenCoveragePercent: number;
    enabledRules: number;
    disabledRules: number;
    rulesWithoutTechniqueMapping: number;
    /** Ids on rules that no grid cell can place, not even through a parent technique (bounded). */
    unknownTechniqueIds: string[];
    blindConfirmed: number;
    blindProbable: number;
  };
  caveats: string[];
  computedAt: string;
}

const RULE_NAME_CAP = 10;

/**
 * Does a live source satisfy this rule's `source` predicate?
 *   true  — yes, the rule's source is ingesting
 *   false — the rule names sources and NONE of them is ingesting (provably blind)
 *   null  — the rule does not constrain `source` at all
 *
 * `starts_with` / `ends_with` / `contains` predicates are all tested as
 * case-insensitive SUBSTRING matches, which is deliberately LOOSER than the
 * operator's real semantics. Being loose here can only produce a `true` (rule is
 * live) where the strict test would say false — i.e. it can only suppress a BLIND
 * verdict, never manufacture one. Given that a false BLIND is an unfalsifiable
 * alarm and a missed BLIND is caught by the class-based check immediately below,
 * that is the correct direction to be wrong in.
 */
function pinSatisfied(profile: RuleTelemetryProfile, liveSources: string[]): boolean | null {
  if (!profile.pinnedSources.length && !profile.looseSourcePatterns.length) return null; // not pinned
  const lower = liveSources.map((s) => s.toLowerCase());
  for (const p of profile.pinnedSources) {
    if (lower.includes(p.toLowerCase())) return true;
  }
  for (const p of profile.looseSourcePatterns) {
    const needle = p.toLowerCase();
    if (lower.some((s) => s.includes(needle))) return true;
  }
  return false;
}

/**
 * Compute data-source-aware ATT&CK coverage for a tenant.
 *
 * Deliberately does NOT read the alerts table. mitreCoverageRoutes counts alerts
 * in the last 30 days as evidence of coverage; that is evidence a rule fired at
 * some point in the past and is silent on whether the telemetry still arrives.
 * A source that died two weeks ago leaves 30 days of alerts behind it and would
 * keep its cells green here — reintroducing exactly the blindness this report
 * exists to expose.
 */
export async function computeDataSourceCoverage(
  tenantId: string,
  opts: { windowDays?: number } = {},
): Promise<DataSourceCoverageReport> {
  const windowDays = Math.max(1, Math.min(Math.floor(opts.windowDays ?? 7) || 7, 90));
  const telemetry = await getIngestingTelemetry(tenantId, windowDays);

  // Refuse to publish a report built on nothing.
  //
  // getIngestingTelemetry is best-effort by construction (three tiers exist so
  // one failing does not kill the report), but when every tier ERRORED the
  // resulting empty inventory is indistinguishable from a genuinely silent
  // tenant — and the report that follows would say "0% real coverage, 272
  // techniques UNMONITORED, your source-pinned rules CANNOT fire". That is a
  // fabricated finding built out of a database outage, and it is exactly the
  // failure mode this module was written to eliminate in someone else's report.
  // Fail loudly instead; the caller turns this into a 503.
  if (telemetry.errors.length > 0 && telemetry.method === "none") {
    log.error(
      `coverage refused for tenant ${tenantId}: telemetry inventory unreadable — ${telemetry.errors.join("; ")}`,
    );
    throw Object.assign(
      new Error(
        `Telemetry inventory could not be read for this tenant, so no coverage verdict can be given: ${telemetry.errors.join("; ")}`,
      ),
      { code: "TELEMETRY_UNAVAILABLE", telemetryErrors: telemetry.errors },
    );
  }

  const present = new Set(telemetry.presentClasses);
  const liveSourceNames = telemetry.sources.map((s) => s.source);

  // Tenant-scoped rule load. Both enabled AND disabled: "a rule exists but is
  // switched off" is a distinct, actionable finding from "no rule was ever
  // written", and collapsing the two hides shelved content.
  let ruleRows: RuleRow[] = [];
  try {
    ruleRows = await readQuery((d) => d.select({
      id: correlationRules.id,
      name: correlationRules.name,
      isEnabled: correlationRules.isEnabled,
      ruleType: correlationRules.ruleType,
      conditions: correlationRules.conditions,
      ruleLogic: correlationRules.ruleLogic,
      timeWindowMinutes: correlationRules.timeWindowMinutes,
      outputSeverity: correlationRules.outputSeverity,
      outputCategory: correlationRules.outputCategory,
      mitreTactics: correlationRules.mitreTactics,
      mitreTechniqueIds: correlationRules.mitreTechniqueIds,
    }).from(correlationRules)
      .where(eq(correlationRules.tenantId, tenantId))
      .limit(MAX_RULES_SCANNED)) as unknown as RuleRow[];
    // Policy propagation (phase 2): the enabled rules inherited from above
    // that the engine evaluates for this tenant are coverage it HAS, so they
    // count here — by the same columns, from the parent's own rows.
    for (const r of await inheritedRulesFor(tenantId, { subjectTo: true })) {
      if (ruleRows.length >= MAX_RULES_SCANNED) break;
      const x = r.row;
      ruleRows.push({
        id: x.id, name: x.name, isEnabled: x.isEnabled, ruleType: x.ruleType, conditions: x.conditions, ruleLogic: x.ruleLogic,
        timeWindowMinutes: x.timeWindowMinutes, outputSeverity: x.outputSeverity, outputCategory: x.outputCategory,
        mitreTactics: x.mitreTactics, mitreTechniqueIds: x.mitreTechniqueIds,
      } as RuleRow);
    }
  } catch (err: any) {
    log.error(`rule load failed for tenant ${tenantId}: ${err?.message ?? String(err)}`);
    throw err;
  }

  const grid = buildGrid();
  const gridIds = new Set(grid.map((g) => g.id));

  interface Bucket { enabled: RuleTelemetryProfile[]; disabled: number }
  const byTechnique = new Map<string, Bucket>();
  for (const g of grid) byTechnique.set(g.id, { enabled: [], disabled: 0 });

  let enabledRules = 0, disabledRules = 0, unmapped = 0;
  // Ids no grid cell can place, not even through a parent technique: reported,
  // where they used to be skipped and counted as neither covered nor unmapped.
  const unknownTechniqueIds = new Set<string>();
  for (const row of ruleRows) {
    const profile = profileRuleTelemetry(row);
    if (profile.enabled) enabledRules++; else disabledRules++;
    if (!profile.techniqueIds.length) { unmapped++; continue; }
    // A rule may map to several techniques; count it under each cell it claims,
    // exactly as mitreCoverageRoutes does. A sub-technique the grid does not
    // list counts under its parent (T1027.002 → T1027), as it does there.
    const seen = new Set<string>();
    for (const raw of profile.techniqueIds) {
      const tid = rollUpToGrid(raw, (c) => gridIds.has(c));
      if (!tid) { unknownTechniqueIds.add(normalizeTechniqueId(raw)); continue; }
      if (seen.has(tid)) continue;
      seen.add(tid);
      const bucket = byTechnique.get(tid)!;
      if (profile.enabled) bucket.enabled.push(profile);
      else bucket.disabled++;
    }
  }

  const techniques: TechniqueCoverage[] = [];
  for (const g of grid) {
    const bucket = byTechnique.get(g.id)!;
    const required = g.requiredClasses;
    const satisfiedByTelemetry = required.filter((c) => present.has(c));
    const missing = required.filter((c) => !present.has(c));

    let live = 0, blind = 0, confirmedBlind = 0;
    let provenLive = 0, unexaminedLive = 0, unlistedLive = 0;
    const tallyProof = (name: string) => {
      const proof = ruleProofOf(name);
      if (proof === "proven" || proof === "producer_gated") provenLive++;
      else if (proof === "unexamined") unexaminedLive++;
      else unlistedLive++;
    };
    for (const p of bucket.enabled) {
      const pin = pinSatisfied(p, liveSourceNames);
      if (pin === false) {
        // Pinned to a named source that is provably not ingesting. No inference.
        blind++; confirmedBlind++;
        continue;
      }
      // A rule's own inferred classes are more specific than the technique's, so
      // prefer them; fall back to the technique requirement when the rule's
      // content yielded nothing (inferenceBasis === "none").
      const ruleReq = p.inferredClasses.length ? p.inferredClasses : required;
      if (pin === true || ruleReq.some((c) => present.has(c))) { live++; tallyProof(p.name); }
      else blind++;
    }

    let status: CoverageStatus;
    let reason: string;
    let confidence: TechniqueCoverage["confidence"] = "n/a";

    if (bucket.enabled.length === 0) {
      if (satisfiedByTelemetry.length > 0) {
        status = "GAP";
        reason = bucket.disabled > 0
          ? `${bucket.disabled} rule(s) exist for this technique but are DISABLED, while the telemetry they need (${satisfiedByTelemetry.join(", ")}) is arriving — enabling them is a one-click coverage win.`
          : `Telemetry for this technique is arriving (${satisfiedByTelemetry.join(", ")}) but no enabled rule looks for it. Writing a rule here needs no new data onboarding.`;
      } else {
        status = "UNMONITORED";
        reason = `No enabled rule and none of the telemetry this technique manifests in (${required.join(", ")}) is arriving. Closing this needs data onboarding first, then content.`;
      }
    } else if (live > 0) {
      status = "COVERED";
      reason = `${live} enabled rule(s) can fire on telemetry that is currently arriving (${satisfiedByTelemetry.length ? satisfiedByTelemetry.join(", ") : "source-pinned"}).`
        + (blind > 0 ? ` ${blind} further rule(s) for this technique are blind.` : "");
      if (provenLive === 0 && unlistedLive === 0) {
        reason += ` None of them has been observed to fire: ${unexaminedLive === 1 ? "it is a shipped rule" : "they are shipped rules"} no real record has reached, so this cell is covered on paper only.`;
      }
    } else {
      status = "BLIND";
      // `confirmed` ONLY when every blind rule is blind for a provable reason —
      // it names a log source and that exact source sent nothing. Everything else
      // rests on classifying source names into telemetry classes, which is a
      // heuristic, so it is `probable` even when every source classified cleanly.
      // Overstating this to `confirmed` would make the report exactly as
      // untrustworthy as the green-cell heatmap it replaces, in the other direction.
      //
      // AND `confirmed` additionally requires telemetry.reliable. "Source X sent
      // nothing" is a claim about a COMPLETE source list; a list that was
      // truncated at MAX_SOURCES, assembled after a failed query, or read off a
      // frozen rollup does not contain the evidence for it. Without this guard a
      // database hiccup or a stopped rollup refresher printed "These rules CANNOT
      // fire" — an unfalsifiable-sounding statement manufactured out of a missing
      // row. Downgrading to `probable` keeps the finding visible without
      // over-claiming it.
      const provable = confirmedBlind === bucket.enabled.length && telemetry.reliable;
      confidence = provable ? "confirmed" : "probable";
      reason = provable
        ? `${bucket.enabled.length} enabled rule(s) are pinned to log source(s) that have sent nothing in ${windowDays}d (${bucket.enabled.flatMap((p) => p.pinnedSources).slice(0, 5).join(", ")}). These rules CANNOT fire. The classic heatmap shows this technique as covered.`
        : confirmedBlind === bucket.enabled.length
          ? `${bucket.enabled.length} enabled rule(s) are pinned to log source(s) not seen in ${windowDays}d (${bucket.enabled.flatMap((p) => p.pinnedSources).slice(0, 5).join(", ")}), but the source inventory itself is incomplete (${telemetry.truncated ? "truncated" : telemetry.stale ? "stale rollup" : "enumeration error"}), so this is NOT proof the rules are dead — see caveats.`
          : `${bucket.enabled.length} enabled rule(s) exist but the telemetry they need (${missing.join(", ")}) is not arriving. The classic heatmap shows this technique as covered; it is not.`
            + (telemetry.degraded ? ` Confidence is reduced: ${telemetry.unclassifiedSources.length} ingesting source(s) could not be classified and may be carrying this telemetry.` : "");
    }

    techniques.push({
      id: g.id,
      name: g.name,
      tacticIds: g.tacticIds,
      tacticNames: g.tacticNames,
      status,
      hasRule: bucket.enabled.length > 0,
      ruleCount: bucket.enabled.length,
      ruleNames: bucket.enabled.slice(0, RULE_NAME_CAP).map((p) => p.name),
      liveRuleCount: live,
      blindRuleCount: blind,
      provenLiveRuleCount: provenLive,
      unexaminedLiveRuleCount: unexaminedLive,
      unlistedLiveRuleCount: unlistedLive,
      proof: status !== "COVERED" ? "n/a" : provenLive > 0 ? "proven" : unlistedLive > 0 ? "unlisted" : "unexamined",
      disabledRuleCount: bucket.disabled,
      requiredDataSources: required,
      dataSourcesPresent: satisfiedByTelemetry,
      missingDataSources: missing,
      requirementBasis: g.requirementBasis,
      severity: g.severity,
      confidence,
      reason,
    });
  }

  // ── Tactic rollups ─────────────────────────────────────────────────────────
  const tacticMeta = new Map<string, string>();
  for (const t of MITRE_FRAMEWORK) tacticMeta.set(t.id, t.name);
  const tactics: TacticRollup[] = [];
  for (const [tid, tname] of tacticMeta) {
    const cells = techniques.filter((t) => t.tacticIds.includes(tid));
    const covered = cells.filter((c) => c.status === "COVERED").length;
    const blind = cells.filter((c) => c.status === "BLIND").length;
    const gap = cells.filter((c) => c.status === "GAP").length;
    const unmon = cells.filter((c) => c.status === "UNMONITORED").length;
    tactics.push({
      id: tid, name: tname, total: cells.length,
      covered, blind, gap, unmonitored: unmon,
      coveragePercent: cells.length ? Math.round((covered / cells.length) * 100) : 0,
      blindPercent: cells.length ? Math.round((blind / cells.length) * 100) : 0,
    });
  }

  const total = techniques.length;
  const covered = techniques.filter((t) => t.status === "COVERED").length;
  const blind = techniques.filter((t) => t.status === "BLIND").length;
  const gap = techniques.filter((t) => t.status === "GAP").length;
  const unmon = techniques.filter((t) => t.status === "UNMONITORED").length;
  const realPct = total ? Math.round((covered / total) * 100) : 0;
  // The naive number is (has any enabled rule) / total — i.e. what a report that
  // ignores telemetry reports. Publishing both, and their difference, is the
  // whole point: it makes the overstatement a number an executive can see.
  const naivePct = total ? Math.round(((covered + blind) / total) * 100) : 0;

  const coveredProven = techniques.filter((t) => t.proof === "proven").length;
  const coveredUnexamined = techniques.filter((t) => t.proof === "unexamined").length;
  const coveredUnlisted = techniques.filter((t) => t.proof === "unlisted").length;

  const caveats: string[] = [];
  if (coveredUnexamined > 0) {
    caveats.push(
      `${coveredUnexamined} of the ${covered} COVERED technique(s) rest only on shipped rules that no real record has ever reached (the verification ledger lists them UNTESTED). ` +
      `Their telemetry is arriving and the rules are enabled, but nobody has watched them fire; coverage by rules that have been seen to work is ${total ? Math.round((coveredProven / total) * 100) : 0}%, not ${realPct}%.`,
    );
  }
  if (covered > 0) {
    caveats.push("Rule proof is of each rule AS SHIPPED, looked up by name. A built-in rule whose conditions this tenant has edited keeps its name and its proof status, though the edited conditions were never measured.");
  }
  // Enumeration problems go FIRST and are quoted verbatim. A caveat that asserts a
  // reason ("no rollup rows, no recent security_logs") when the truth is "the
  // query threw" is itself a false statement, so the two cases are kept apart.
  if (telemetry.errors.length > 0) {
    caveats.push(
      `THE TELEMETRY INVENTORY IS INCOMPLETE OR UNVERIFIED, so this report is built on a partial picture of what is arriving: ${telemetry.errors.join("; ")}. ` +
      `No BLIND verdict below is reported as 'confirmed' while this is true, and a technique may be shown BLIND purely because its telemetry was not visible to these queries.`,
    );
  }
  if (telemetry.method === "none") {
    caveats.push("No ingesting telemetry was found for this tenant (the rollup, security_logs and the configured-source table were all read successfully and all came back empty for this window). Every technique is reported UNMONITORED; that is a statement about the telemetry inventory, not about your rules.");
  }
  if (telemetry.method === "skip_scan") {
    caveats.push("Source inventory came from a direct scan of security_logs because the hourly rollup is empty (ROLLUP_REFRESHER disabled, or a fresh install). Per-source event counts are unavailable on this path and are reported as -1.");
  }
  if (telemetry.stale) {
    caveats.push(`log_rollup_hourly is behind security_logs, which means the rollup refresher (server/rollupRefresher.ts) is not running. The source list was topped up by a direct scan of security_logs so newly-onboarded sources are still counted, but per-source event counts from the rollup are stale. Restart the refresher (ROLLUP_REFRESHER must not be "false") before trusting the volume numbers.`);
  }
  if (telemetry.method === "configured_only") {
    caveats.push("Source inventory came only from configured log sources with a recent lastEventAt — no event rows or rollup cells were found. Treat class coverage as approximate.");
  }
  if (telemetry.degraded) {
    caveats.push(`${telemetry.unclassifiedSources.length} ingesting source(s) could not be mapped to a telemetry class (${telemetry.unclassifiedSources.slice(0, 8).join(", ")}${telemetry.unclassifiedSources.length > 8 ? ", …" : ""}). Every BLIND verdict below is therefore 'probable' rather than 'confirmed' unless it rests on a source pin — an unclassified source may well be carrying the telemetry reported as missing.`);
  }
  if (telemetry.truncated) {
    caveats.push(`Source inventory was truncated at the ${MAX_SOURCES}-row scan cap, so sources beyond it are missing from this report. A rule pinned to one of those sources will be shown BLIND even though its telemetry may be arriving — that is why no BLIND verdict is 'confirmed' on a truncated inventory.`);
  }
  if (telemetry.agentTypesSampled) {
    caveats.push(`source_agent_type values were derived from the newest ${AGENT_TYPE_SAMPLE_ROWS} events in the window (there is no index on that column, so an exact DISTINCT would be a full table scan). Rare agent types may be absent from the list.`);
  }
  if (unmapped > 0) {
    caveats.push(`${unmapped} rule(s) carry no MITRE technique mapping and are invisible to this report — they may be providing real coverage that is not counted here. Mapping them is the cheapest way to improve the accuracy of this number.`);
  }
  if (unknownTechniqueIds.size > 0) {
    const ids = [...unknownTechniqueIds].sort();
    caveats.push(`${ids.length} technique id(s) on rules could not be placed on the grid, not even through a parent technique: ${ids.slice(0, 8).join(", ")}${ids.length > 8 ? ", …" : ""}. A typo or an id outside the shipped library — those rules are counted as mapped but cover no cell here.`);
  }
  if (ruleRows.length >= MAX_RULES_SCANNED) {
    caveats.push(`Rule scan was capped at ${MAX_RULES_SCANNED} rules.`);
  }

  return {
    tenantId,
    windowDays,
    telemetry,
    techniques,
    tactics,
    summary: {
      totalTechniques: total,
      covered, blind, gap, unmonitored: unmon,
      realCoveragePercent: realPct,
      naiveCoveragePercent: naivePct,
      overstatementPoints: naivePct - realPct,
      coveredProven, coveredUnexamined, coveredUnlisted,
      provenCoveragePercent: total ? Math.round((coveredProven / total) * 100) : 0,
      enabledRules, disabledRules,
      rulesWithoutTechniqueMapping: unmapped,
      unknownTechniqueIds: [...unknownTechniqueIds].sort().slice(0, 50),
      blindConfirmed: techniques.filter((t) => t.status === "BLIND" && t.confidence === "confirmed").length,
      blindProbable: techniques.filter((t) => t.status === "BLIND" && t.confidence === "probable").length,
    },
    caveats,
    computedAt: new Date().toISOString(),
  };
}

/** Severity ordering used to rank blind spots — library severity, not a second KEV table. */
const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

/**
 * BLIND cells ranked worst-first. This is the list a SOC manager should read on a
 * Monday: every entry is a detection the platform is currently reporting as
 * present that cannot possibly fire.
 */
export function rankBlindSpots(report: DataSourceCoverageReport): TechniqueCoverage[] {
  return report.techniques
    .filter((t) => t.status === "BLIND")
    .sort((a, b) => {
      // Confirmed before probable — a provable blind spot outranks an inferred one.
      const conf = (a.confidence === "confirmed" ? 1 : 0) - (b.confidence === "confirmed" ? 1 : 0);
      if (conf !== 0) return -conf;
      const sev = (SEVERITY_RANK[a.severity ?? ""] ?? 0) - (SEVERITY_RANK[b.severity ?? ""] ?? 0);
      if (sev !== 0) return -sev;
      return b.ruleCount - a.ruleCount;
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// PART 5 — Detection rule test harness
// ─────────────────────────────────────────────────────────────────────────────

/** A test event. Field names are the flat BatchLogEntry names rules already use. */
export interface RuleTestEvent {
  timestamp?: string | number | Date;
  source?: string;
  level?: string;
  category?: string;
  message?: string;
  user?: string;
  sourceIp?: string;
  destinationIp?: string;
  action?: string;
  protocol?: string;
  port?: number;
  threatScore?: number;
  rawPayload?: any;
  normalizedPayload?: any;
  [k: string]: any;
}

export interface RuleTestCase {
  id?: string;
  name?: string;
  /** "fire" = the corpus MUST produce a detection; "no_fire" = it must NOT. */
  expected: "fire" | "no_fire";
  events: RuleTestEvent[];
}

export interface ConditionOutcome {
  index: number;
  field: string;
  operator: string;
  value: string;
  passed: boolean;
  /** True when this condition can NEVER pass in production (see compileRuleForTest). */
  inert: boolean;
  inertReason?: string;
}

export interface RuleTestResult {
  ruleId: string;
  caseId: string;
  caseName: string;
  expected: "fire" | "no_fire";
  actual: "fire" | "no_fire";
  passed: boolean;
  reason: string;
  eventCount: number;
  matchedEventCount: number;
  /** Per-condition outcome for up to the first few events — the "why" of a miss. */
  conditionOutcomes: Array<{ eventIndex: number; conditions: ConditionOutcome[] }>;
  threshold: {
    required: number;
    timeWindowMinutes: number;
    groupByField: string | null;
    uniqueField: string | null;
    bestGroup: string | null;
    bestCount: number;
    met: boolean;
  };
  /** Present only when the rule fired AND a suppression rule would have eaten it. */
  suppressedBy?: { id: string; name: string };
}

export interface RuleCompilationReport {
  ruleId: string;
  ruleName: string;
  enabled: boolean;
  conditionCount: number;
  /** True when at least one condition can never match → the rule cannot fire at all. */
  inert: boolean;
  inertReasons: string[];
  conditions: Array<{ index: number; field: string; operator: string; inert: boolean; inertReason?: string }>;
}

export interface RuleTestSuiteResult {
  ruleId: string;
  ruleName: string;
  tenantId: string;
  compilation: RuleCompilationReport;
  results: RuleTestResult[];
  summary: { total: number; passed: number; failed: number; skipped: number; positive: number; negative: number };
  /** Non-fatal problems with the run itself (e.g. a corpus we could not synthesize). */
  warnings: string[];
  /** Exactly where this harness differs from the production pipeline. Read it. */
  fidelity: string[];
  durationMs: number;
  ranAt: string;
}

/** The suppression-rule shape getSuppressionRules returns; aliased so the runner stays DB-free. */
type SuppressionRuleList = Awaited<ReturnType<typeof getSuppressionRules>>;

const MAX_TEST_CASES = 100;
const MAX_TEST_EVENTS = 2000;
const MAX_TEST_MESSAGE_LEN = 64 * 1024; // same order as the ingest path's own cap
const CONDITION_DETAIL_EVENTS = 5;      // cap per-condition detail so payloads stay bounded

/**
 * Mirror of realtimePipeline.safeRegex(), which is module-private.
 *
 * It must stay bit-identical, because its ONLY job here is to answer "would
 * production have compiled this pattern?". Production rejects a pattern in three
 * ways — bad shape (isSafeRegexShape), a syntax error, or blowing the measured
 * CPU budget (withinExecutionBudget) — and in every case the compiled condition
 * becomes `regex: undefined`, whose check is `!rx?.test() ?? false` → the rule
 * silently never fires. A harness that just did `new RegExp(pattern)` would
 * report such a rule as WORKING, which is worse than having no harness: it would
 * certify a detection that is dead in production.
 *
 * Both gates are called through their exported implementations, so the shape gate
 * and the budget probe (including its cache) are literally the production ones.
 * Only the ~15 lines of glue are duplicated; if realtimePipeline ever exports
 * safeRegex, delete this and call it.
 */
function compileConditionRegex(pattern: string): { regex?: RegExp; inertReason?: string } {
  if (!pattern) return { inertReason: "empty regex pattern" };
  const cleaned = pattern.replace(/^\(\?[imsx]+\)/i, "");
  if (!isSafeRegexShape(cleaned)) {
    return { inertReason: "regex rejected by the ReDoS shape gate — production compiles this condition to `undefined`, so the rule never fires" };
  }
  let re: RegExp;
  try { re = new RegExp(cleaned, "i"); } catch (e: any) {
    return { inertReason: `invalid regex syntax: ${e?.message ?? String(e)}` };
  }
  if (!withinExecutionBudget(re, cleaned)) {
    return { inertReason: `regex exceeded the ${REDOS_PROBE_BUDGET_MS}ms execution budget on an adversarial input — production rejects it and the rule never fires` };
  }
  return { regex: re };
}

export interface PreparedRule {
  compiled: CompiledRule;
  /** One matcher per condition, produced by the SAME compileRule factory. */
  perCondition: Array<(log: BatchLogEntry, lc: Record<string, string>) => boolean>;
  report: RuleCompilationReport;
}

/**
 * A rule as the builder UI holds it before it is saved. Everything the matcher
 * needs and nothing it doesn't — so a content developer can test a DRAFT, which
 * is the moment testing is actually worth something. Saving a rule to find out
 * whether it works means the broken version was live, however briefly.
 */
export interface RuleDefinition {
  id?: string;
  name?: string;
  isEnabled?: boolean;
  conditions: Array<{ field?: string; operator?: string; value?: string }>;
  ruleLogic?: { threshold?: number; groupBy?: string; uniqueField?: string } | null;
  timeWindowMinutes?: number | null;
  outputSeverity?: string | null;
  outputCategory?: string | null;
}

function definitionToRow(def: RuleDefinition): RuleRow {
  return {
    id: def.id ?? "draft",
    name: def.name ?? "(unsaved draft)",
    isEnabled: def.isEnabled ?? true,
    ruleType: null,
    conditions: def.conditions ?? [],
    ruleLogic: def.ruleLogic ?? {},
    timeWindowMinutes: def.timeWindowMinutes ?? null,
    outputSeverity: def.outputSeverity ?? null,
    outputCategory: def.outputCategory ?? null,
    mitreTactics: null,
    mitreTechniqueIds: null,
  };
}

/**
 * Compile a rule DEFINITION through the production matcher factory.
 * Exported (and DB-free) so the whole harness can be exercised from tests and so
 * an unsaved draft can be tested. `tenantId` matters: it is baked into
 * `in_referenceset` membership lookups and into the tenant equality the pipeline
 * enforces, so a draft must be compiled for the tenant that will run it.
 */
export function prepareRuleDefinition(def: RuleDefinition, tenantId: string): PreparedRule {
  return prepareRule(definitionToRow(def), tenantId);
}

/**
 * Build the production matcher for a rule row.
 *
 * This mirrors refreshCorrelationRules()'s row → CompiledRule mapping field for
 * field (severity default, timeWindowMinutes default of 5, ruleLogic.threshold
 * default of 1, normalizeGroupByField on groupBy AND uniqueField) and then hands
 * the result to the exported compileRule(). Any drift between this mapping and
 * the pipeline's makes every test result a lie about a slightly different rule,
 * which is why each defaulted field is spelled out rather than inherited.
 */
function prepareRule(row: RuleRow, tenantId: string): PreparedRule {
  const rawConditions: Array<{ field?: string; operator?: string; value?: string }> =
    Array.isArray(row.conditions) ? row.conditions : [];
  const ruleLogic = (row.ruleLogic ?? {}) as any;

  const inertReasons: string[] = [];
  const conditionMeta: RuleCompilationReport["conditions"] = [];

  const conditions: CompiledRule["conditions"] = rawConditions.map((c, i) => {
    const field = c.field || "message";
    const operator = c.operator || "contains";
    const value = c.value || "";
    let regex: RegExp | undefined;
    let inert = false;
    let inertReason: string | undefined;
    if (operator === "regex" || operator === "not_regex") {
      const r = compileConditionRegex(value);
      regex = r.regex;
      if (!r.regex) {
        // Either operator being refused makes the rule inert. The engine fails
        // CLOSED on a refused not_regex (realtimePipeline compileRule: the check
        // is `() => false`, V89-003), so the rule never fires; this report used
        // to say it "still fires — it just stops excluding", which described the
        // permissive behaviour that V89-003 removed (2026-10-12).
        inert = true; inertReason = r.inertReason;
        inertReasons.push(operator === "regex"
          ? `condition ${i} (${field} regex): ${r.inertReason}`
          : `condition ${i} (${field} not_regex): ${r.inertReason} — the engine refuses the pattern, the condition never matches, and this rule never fires until it is fixed`);
      }
    }
    conditionMeta.push({ index: i, field, operator, inert, inertReason });
    return { field, operator, value, regex };
  });

  const compiled: CompiledRule = {
    id: row.id,
    name: row.name,
    tenantId,
    severity: row.outputSeverity || "medium",
    conditions,
    timeWindowMs: (row.timeWindowMinutes || 5) * 60 * 1000,
    threshold: ruleLogic.threshold || 1,
    groupByField: normalizeGroupByField(ruleLogic.groupBy),
    uniqueField: normalizeGroupByField(ruleLogic.uniqueField),
    enabled: !!row.isEnabled,
  };
  compiled.match = compileRule(compiled);

  // Per-condition matchers via the SAME factory. compileRule returns checks[0]
  // verbatim when there is exactly one condition, so each of these IS the closure
  // production runs for that condition — not a reimplementation of it.
  //
  // The one exception is an unrecognised operator: compileRule's default branch
  // emits `() => false` AND a plog.warn, so routing it back through the factory
  // would duplicate that warn line for every condition on every test run (a draft
  // with 64 bogus operators writes 128 warnings into the pipeline log per
  // request). `() => false` is the identical closure, so this is a fidelity no-op.
  const perCondition = conditions.map((c) =>
    KNOWN_OPERATORS.has(c.operator)
      ? compileRule({ ...compiled, conditions: [c], match: undefined })
      : () => false,
  );

  // Zero conditions is its own inert case: compileRule returns () => false so the
  // rule can never fire, which is the guard against an empty-conditions rule
  // firing on EVERY log. Surface it — a rule saved with no conditions looks fine
  // in the UI and is completely dead.
  if (conditions.length === 0) {
    inertReasons.push("rule has zero conditions — production compiles it to a never-match closure, so it can never fire");
  }
  for (const c of conditions) {
    // An unknown operator is compiled to () => false by production (fail closed).
    if (!KNOWN_OPERATORS.has(c.operator)) {
      const idx = conditions.indexOf(c);
      inertReasons.push(`condition ${idx} uses unknown operator "${c.operator}" — production fails it closed, so the rule can never fire`);
      const meta = conditionMeta[idx];
      if (meta) { meta.inert = true; meta.inertReason = `unknown operator "${c.operator}"`; }
    }
  }

  const report: RuleCompilationReport = {
    ruleId: row.id,
    ruleName: row.name,
    enabled: !!row.isEnabled,
    conditionCount: conditions.length,
    inert: conditionMeta.some((c) => c.inert) || conditions.length === 0,
    inertReasons,
    conditions: conditionMeta,
  };

  return { compiled, perCondition, report };
}

/** The operator set compileRule implements. Anything else is failed closed there. */
const KNOWN_OPERATORS = new Set([
  "contains", "not_contains", "equals", "not_equals", "starts_with", "ends_with",
  "regex", "not_regex", "gt", "lt", "gte", "lte", "in", "not_in",
  "contains_any", "not_contains_any", "in_referenceset", "not_in_referenceset",
  "exists", "not_exists",
]);

/**
 * Coerce a test event into the flat shape the production matcher reads.
 *
 * `notes` collects every coercion the harness had to perform on the caller's
 * input. They are reported back in the case result rather than applied silently:
 * substituting now() for an unparseable timestamp changes which events fall
 * inside the threshold WINDOW, so a test can flip from no_fire to fire because of
 * a typo'd date and the operator would never know the harness rewrote the input.
 */
function toTestEntry(ev: RuleTestEvent, tenantId: string, index: number, notes?: string[]): BatchLogEntry {
  const ts = ev.timestamp != null ? new Date(ev.timestamp as any) : new Date();
  if (ev.timestamp != null && isNaN(ts.getTime())) {
    notes?.push(`event ${index} has an unparseable timestamp (${JSON.stringify(String(ev.timestamp)).slice(0, 60)}); it was evaluated at the current time, which changes the threshold window`);
  }
  const msg = typeof ev.message === "string" ? ev.message : "";
  if (typeof ev.message === "string" && msg.length > MAX_TEST_MESSAGE_LEN) {
    notes?.push(`event ${index}'s message was truncated to ${MAX_TEST_MESSAGE_LEN} bytes`);
  }
  const entry: any = {
    ...ev,
    id: `test-${index}`,
    // tenantId is not optional: production's batch loop skips any rule whose
    // tenant differs from the log's, and `in_referenceset` resolves membership
    // per tenant. A test event without it would evaluate against an empty
    // reference-set cache and quietly diverge from production.
    tenantId,
    timestamp: isNaN(ts.getTime()) ? new Date() : ts,
    source: typeof ev.source === "string" ? ev.source : "detection-test",
    level: typeof ev.level === "string" ? ev.level : "info",
    category: typeof ev.category === "string" ? ev.category : "test",
    message: msg.length > MAX_TEST_MESSAGE_LEN ? msg.slice(0, MAX_TEST_MESSAGE_LEN) : msg,
  };
  return entry as BatchLogEntry;
}

/**
 * Evaluate one case. Mirrors production's two-stage decision:
 *   1. per-event condition match — the exact compiled closure
 *   2. the threshold gate — fireIfThresholdMet's semantics, in memory
 *
 * Stage 2 is modelled, not called, because the real one counts rows in
 * security_logs. Every modelled detail is taken from fireIfThresholdMet:
 *   - threshold ≤ 1 skips the count gate entirely (a single match fires)
 *   - the window is anchored to the LATEST matching event's own event time and
 *     runs backwards timeWindowMs (event-time anchoring, not wall clock)
 *   - a grouped rule fails CLOSED when the group key does not resolve
 *   - uniqueField counts DISTINCT values instead of events
 */
function evaluateCase(
  prepared: PreparedRule,
  testCase: RuleTestCase,
  tenantId: string,
  caseIndex: number,
): Omit<RuleTestResult, "suppressedBy"> & { triggerEntry?: BatchLogEntry } {
  const rule = prepared.compiled;
  const entryNotes: string[] = [];
  const entries = testCase.events.map((ev, i) => toTestEntry(ev, tenantId, i, entryNotes));

  const matched: BatchLogEntry[] = [];
  const conditionOutcomes: RuleTestResult["conditionOutcomes"] = [];

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const lc = buildLowerCache(entry);
    const isMatch = rule.match!(entry, lc);
    if (isMatch) matched.push(entry);
    // Attribute per condition for the first few events — enough for a developer
    // to see WHICH predicate rejected the sample without shipping N×M booleans.
    if (conditionOutcomes.length < CONDITION_DETAIL_EVENTS) {
      conditionOutcomes.push({
        eventIndex: i,
        conditions: rule.conditions.map((c, ci) => ({
          index: ci,
          field: c.field,
          operator: c.operator,
          value: c.value.length > 200 ? `${c.value.slice(0, 200)}…` : c.value,
          passed: prepared.perCondition[ci](entry, lc),
          inert: prepared.report.conditions[ci]?.inert ?? false,
          inertReason: prepared.report.conditions[ci]?.inertReason,
        })),
      });
    }
  }

  const threshold = rule.threshold ?? 1;
  const gb = rule.groupByField;
  const uf = rule.uniqueField ?? null;
  const tsOf = (e: BatchLogEntry) => new Date((e as any).timestamp ?? 0).getTime() || 0;
  /** Latest-timestamp entry — production's batch dedup keeps the NEWEST match as the trigger. */
  const latest = (arr: BatchLogEntry[]): BatchLogEntry | undefined =>
    arr.length ? arr.reduce((a, b) => (tsOf(b) >= tsOf(a) ? b : a)) : undefined;

  // GROUP RESOLUTION IS NOT PART OF THE COUNT GATE. fireIfThresholdMet resolves
  // the trigger's group key and `return`s on an empty one (the F-002 fail-closed
  // fix) BEFORE `skipCountGate` is consulted — so a grouped rule whose events
  // carry no resolvable group value never fires in production at ANY threshold,
  // including 1. Matched-but-ungroupable events are therefore dropped here for
  // every threshold, not just for threshold > 1.
  //
  // Getting this wrong is not a rounding error: the previous code reported such a
  // rule as FIRING, i.e. the harness certified a detection that is silently dead
  // in production. That is precisely the class of lie this whole module exists to
  // expose, committed by the module itself.
  const ungroupable = gb ? matched.filter((e) => !resolveGroupKey(e, gb)).length : 0;
  const groupable = gb ? matched.filter((e) => resolveGroupKey(e, gb)) : matched;

  let bestGroup: string | null = null;
  let bestCount = 0;
  let met = false;
  let triggerEntry: BatchLogEntry | undefined = latest(groupable) ?? latest(matched);

  if (groupable.length === 0) {
    met = false;
  } else if (threshold <= 1) {
    // Production skips the COUNT gate for threshold ≤ 1 (skipCountGate) — the
    // in-memory match plus a resolvable group key is the detection.
    met = true;
    bestCount = groupable.length;
    triggerEntry = latest(groupable);
    bestGroup = gb && triggerEntry ? resolveGroupKey(triggerEntry, gb) || null : null;
  } else {
    const groups = new Map<string, BatchLogEntry[]>();
    for (const e of groupable) {
      const key = gb ? resolveGroupKey(e, gb) : "";
      const arr = groups.get(key) ?? [];
      arr.push(e);
      groups.set(key, arr);
    }
    let firing: { key: string; count: number; trigger?: BatchLogEntry } | null = null;
    for (const [key, arr] of groups) {
      // Fold, never `Math.max(...arr)`: `arr` is caller-sized (up to MAX_TEST_EVENTS,
      // and historically up to the rule's raw threshold), and spreading a large array
      // into a call blows the argument stack with a RangeError instead of returning
      // an answer.
      let anchor = -Infinity;
      for (const e of arr) { const t = tsOf(e); if (t > anchor) anchor = t; }
      const start = anchor - rule.timeWindowMs;
      const inWindow = arr.filter((e) => { const t = tsOf(e); return t >= start && t <= anchor; });
      const count = uf
        // resolveEntryField is module-private in realtimePipeline; resolveGroupKey
        // is the exported wrapper around it and additionally case-folds. Folding
        // can only MERGE two values into one, so this count is ≤ production's —
        // the harness can under-report a fire, never invent one.
        ? new Set(inWindow.map((e) => resolveGroupKey(e, uf)).filter(Boolean)).size
        : inWindow.length;
      const trigger = latest(inWindow);
      if (count >= threshold && (!firing || count > firing.count)) firing = { key, count, trigger };
      if (count > bestCount) { bestCount = count; bestGroup = gb ? key : null; triggerEntry = trigger; }
    }
    // A FIRING group always wins the reported best/trigger, even if some other
    // group happens to have a larger raw count: the trigger entry is what the
    // suppression check below runs against, and suppression must be evaluated
    // for the event that would actually have raised the alert.
    if (firing) {
      met = true;
      bestCount = firing.count;
      bestGroup = gb ? firing.key : null;
      triggerEntry = firing.trigger;
    }
  }

  const actual: "fire" | "no_fire" = met ? "fire" : "no_fire";
  const passed = actual === testCase.expected;

  // The single most confusing no-fire in practice: every condition matched, but
  // the rule groups by a field the sample events do not carry, so production's
  // fail-closed group resolution drops them. Say it explicitly — "threshold not
  // reached" would send the author looking in entirely the wrong place.
  const groupNote = ungroupable > 0
    ? ` ${ungroupable} of the ${matched.length} matching event(s) carry NO resolvable '${gb}' value; production resolves the group key before it fires and returns when it is empty, so those events can never trigger this rule (fail-closed, F-002). Add a '${gb}' value to the sample events or drop groupBy from the rule.`
    : "";

  let reason: string;
  if (passed && actual === "fire") {
    reason = `Rule fired: ${matched.length}/${entries.length} event(s) matched all conditions` +
      (threshold > 1 ? `; best group '${bestGroup ?? "-"}' reached ${bestCount}/${threshold} within ${rule.timeWindowMs / 60000}min.` : ".") + groupNote;
  } else if (passed) {
    reason = (matched.length === 0
      ? "Rule did not fire: no event matched all conditions, as expected."
      : groupable.length === 0
        ? `Rule did not fire: ${matched.length} event(s) matched conditions but none carries a resolvable '${gb}' group value, as expected.`
        : `Rule did not fire: ${matched.length} event(s) matched conditions but the threshold of ${threshold} was not reached (best group '${bestGroup ?? "-"}' had ${bestCount}), as expected.`) + groupNote;
  } else if (testCase.expected === "fire") {
    if (matched.length === 0) {
      const firstMiss = conditionOutcomes[0]?.conditions.filter((c) => !c.passed) ?? [];
      const inertNote = prepared.report.inert ? " NOTE: this rule is INERT — see the compilation report; it cannot fire in production regardless of input." : "";
      reason = `Expected a detection but no event matched. Failing condition(s) on event 0: ` +
        (firstMiss.length
          ? firstMiss.map((c) => `[${c.index}] ${c.field} ${c.operator} "${c.value}"${c.inert ? ` (INERT: ${c.inertReason})` : ""}`).join("; ")
          : "none — the event matched every condition individually but not the compiled rule, which indicates a harness/pipeline drift and should be reported") +
        inertNote;
    } else if (groupable.length === 0) {
      reason = `Expected a detection. All ${matched.length} matching event(s) were dropped before the threshold gate because none resolves a '${gb}' group value.` + groupNote;
    } else {
      reason = `Expected a detection. ${matched.length} event(s) matched all conditions but the threshold of ${threshold} over ${rule.timeWindowMs / 60000}min was not met` +
        (gb ? ` for any single '${gb}' group (best: '${bestGroup ?? "-"}' with ${bestCount})` : ` (best count ${bestCount})`) +
        (uf ? `, counting DISTINCT ${uf}` : "") + "." + groupNote;
    }
  } else {
    reason = `FALSE POSITIVE: expected no detection but the rule fired on ${matched.length}/${entries.length} event(s)` +
      (threshold > 1 ? ` (group '${bestGroup ?? "-"}' reached ${bestCount}/${threshold})` : "") +
      ". This corpus is benign; the rule is too broad." + groupNote;
  }

  // Timestamp coercions are surfaced, not swallowed: substituting now() for an
  // unparseable timestamp silently rewrites the threshold WINDOW, which is the
  // one input a threshold test is actually measuring.
  if (entryNotes.length) reason += ` INPUT NOTE: ${entryNotes.slice(0, 3).join("; ")}${entryNotes.length > 3 ? ` (+${entryNotes.length - 3} more)` : ""}.`;

  return {
    ruleId: rule.id,
    caseId: testCase.id ?? `case-${caseIndex}`,
    caseName: testCase.name ?? `${testCase.expected === "fire" ? "positive" : "negative"} case ${caseIndex}`,
    expected: testCase.expected,
    actual,
    passed,
    reason,
    eventCount: entries.length,
    matchedEventCount: matched.length,
    conditionOutcomes,
    threshold: {
      required: threshold,
      timeWindowMinutes: rule.timeWindowMs / 60000,
      groupByField: gb,
      uniqueField: uf,
      bestGroup,
      bestCount,
      met,
    },
    triggerEntry,
  };
}

/** Load one rule, tenant-scoped. Returns null when it does not exist FOR THIS TENANT. */
async function loadRule(tenantId: string, ruleId: string): Promise<RuleRow | null> {
  const rows = await db.select({
    id: correlationRules.id,
    name: correlationRules.name,
    isEnabled: correlationRules.isEnabled,
    ruleType: correlationRules.ruleType,
    conditions: correlationRules.conditions,
    ruleLogic: correlationRules.ruleLogic,
    timeWindowMinutes: correlationRules.timeWindowMinutes,
    outputSeverity: correlationRules.outputSeverity,
    outputCategory: correlationRules.outputCategory,
    mitreTactics: correlationRules.mitreTactics,
    mitreTechniqueIds: correlationRules.mitreTechniqueIds,
  }).from(correlationRules)
    .where(and(eq(correlationRules.id, ruleId), eq(correlationRules.tenantId, tenantId)))
    .limit(1);
  return (rows[0] as unknown as RuleRow) ?? null;
}

const FIDELITY_NOTES: string[] = [
  "Condition matching uses the production compiled closure (realtimePipeline.compileRule) and the production lowercase/raw search surface (buildLowerCache) — it is the same code the ingest path runs.",
  "The threshold gate is MODELLED in memory over the supplied corpus only. Production counts matching rows in security_logs across the whole window, so a rule that needs N events can fire in production from events this corpus does not contain (and vice versa: this harness never sees your stored data).",
  "uniqueField distinct-counting uses the exported resolveGroupKey, which case-folds; production's internal resolver does not. Folding can only merge values, so the harness may under-count and report no_fire where production would fire — never the reverse.",
  "Group-key resolution is modelled as production does it: a matching event with no resolvable groupBy value is dropped BEFORE the threshold gate at every threshold, including 1 (fireIfThresholdMet resolves the key and returns on an empty one before skipCountGate). A grouped rule tested with events that lack the group field will correctly report no_fire.",
  "Per-group re-fire cooldowns, the rule's global last_triggered gate, alert deduplication/fingerprinting, offense creation, IOC enrichment and AI analysis are NOT modelled. A passing test means 'the rule matches and clears its threshold', not 'an alert row will definitely appear'.",
  "Suppression rules ARE evaluated (read-only, no hit counters incremented) and reported per case, because a rule that always fires into a suppression rule is silent in practice.",
  "Nothing in this harness writes to the database or injects events into the pipeline. For end-to-end validation through the live pipeline use the purple-team engine instead.",
];

/**
 * The suite runner proper: prepared rule + cases + (already-loaded) suppression
 * rules → results. Pure apart from the clock, so both the DB-backed entry point
 * and the draft/test entry point run IDENTICAL logic.
 */
export function runPreparedSuite(
  prepared: PreparedRule,
  tenantId: string,
  cases: RuleTestCase[],
  suppressionRules: SuppressionRuleList = [],
  seedWarnings: string[] = [],
): RuleTestSuiteResult {
  const started = Date.now();
  const warnings = [...seedWarnings];
  if (!prepared.report.enabled) {
    warnings.push("This rule is DISABLED. The harness still evaluates it (that is the point of testing before enabling), but it is currently contributing zero detection coverage in production.");
  }
  for (const r of prepared.report.inertReasons) warnings.push(r);

  const capped = cases.slice(0, MAX_TEST_CASES);
  if (cases.length > capped.length) warnings.push(`Only the first ${MAX_TEST_CASES} cases were run.`);

  const results: RuleTestResult[] = [];
  let usedEvents = 0;
  let skipped = 0;
  for (let i = 0; i < capped.length; i++) {
    const tc = capped[i];
    // SKIP the over-budget case, do not BREAK the suite.
    //
    // The old code broke out of the loop on the first case that crossed the
    // budget, which meant one oversized case (e.g. an auto-synthesized corpus for
    // a high-threshold rule) silently cancelled every case AFTER it — including
    // the whole benign/false-positive half of the auto suite. The run then
    // returned {total: 0, passed: 0, failed: 0}: zero failures, which reads as a
    // pass in any UI, for a rule that was never evaluated at all.
    if (usedEvents + tc.events.length > MAX_TEST_EVENTS) {
      skipped++;
      warnings.push(
        `Case '${tc.id ?? `case-${i}`}' (${tc.events.length} events) was NOT RUN: only ${MAX_TEST_EVENTS - usedEvents} of the ${MAX_TEST_EVENTS}-event budget remained. Its absence from the results is not a pass.`,
      );
      continue;
    }
    usedEvents += tc.events.length;
    const { triggerEntry, ...res } = evaluateCase(prepared, tc, tenantId, i);
    const out: RuleTestResult = res;
    if (res.actual === "fire" && triggerEntry && suppressionRules.length > 0) {
      // The SAME projection createAlertFromRule uses — a different shape would test
      // a different question. This was two hand-duplicated eleven-key literals kept
      // in step by a comment, and the harness had already drifted once (`port` and
      // `protocol` were missing, so it reported a fire that production silenced).
      const alertData = buildSuppressionAlert(triggerEntry as any);
      // Read-only on purpose: recordSuppressionHit() is NOT called. A test run
      // must never move a production counter an operator uses to tune suppression.
      const { suppressed, rule: sr } = shouldSuppress(alertData, suppressionRules);
      if (suppressed && sr) {
        out.suppressedBy = { id: sr.id, name: sr.name };
        out.reason += ` NOTE: this detection would be SUPPRESSED in production by suppression rule "${sr.name}" — no alert would be created.`;
      }
    }
    results.push(out);
  }

  const passed = results.filter((r) => r.passed).length;
  // "Zero failures" out of zero executed cases is not a pass, and a caller that
  // renders `failed === 0` as green would be told a rule is healthy on the
  // strength of nothing having been run. Say so in the loudest channel available.
  if (results.length === 0) {
    warnings.push(
      "NO TEST CASE WAS EVALUATED. This suite establishes nothing about this rule — a summary of 0 failed here is the absence of evidence, not evidence of correctness.",
    );
  }
  return {
    ruleId: prepared.report.ruleId,
    ruleName: prepared.report.ruleName,
    tenantId,
    compilation: prepared.report,
    results,
    summary: {
      total: results.length,
      passed,
      failed: results.length - passed,
      /** Cases supplied but never evaluated (event budget). Never counted as passes. */
      skipped,
      positive: results.filter((r) => r.expected === "fire").length,
      negative: results.filter((r) => r.expected === "no_fire").length,
    },
    warnings,
    fidelity: FIDELITY_NOTES,
    durationMs: Date.now() - started,
    ranAt: new Date().toISOString(),
  };
}

/**
 * Run a suite against one SAVED rule.
 * Read-only: loads the rule (tenant-scoped) and the tenant's suppression rules.
 */
export async function runRuleTests(
  tenantId: string,
  ruleId: string,
  cases: RuleTestCase[],
  opts: { checkSuppression?: boolean } = {},
): Promise<RuleTestSuiteResult> {
  const row = await loadRule(tenantId, ruleId);
  if (!row) {
    throw Object.assign(new Error("Rule not found for this tenant"), { code: "RULE_NOT_FOUND" });
  }
  const prepared = prepareRule(row, tenantId);
  const warnings: string[] = [];

  let suppressionRules: SuppressionRuleList = [];
  if (opts.checkSuppression !== false) {
    try {
      suppressionRules = await getSuppressionRules(tenantId);
    } catch (err: any) {
      warnings.push(`Suppression rules could not be loaded (${err?.message ?? String(err)}); suppression was NOT checked for this run.`);
    }
  }
  return runPreparedSuite(prepared, tenantId, cases, suppressionRules, warnings);
}

/**
 * Run a suite against an UNSAVED rule definition. No database access at all —
 * this is the "Test" button in the rule builder, and the entry point tests drive.
 * Suppression is not evaluated here (it needs the tenant's suppression rules);
 * that is stated in the returned warnings rather than silently omitted.
 */
export function runRuleDefinitionTests(
  tenantId: string,
  definition: RuleDefinition,
  cases: RuleTestCase[],
): RuleTestSuiteResult {
  const prepared = prepareRuleDefinition(definition, tenantId);
  return runPreparedSuite(prepared, tenantId, cases, [], [
    "Draft mode: suppression rules were NOT evaluated. A rule that matches here can still be silenced in production by a suppression rule — re-run against the saved rule to check.",
  ]);
}

// ── Auto-synthesis ───────────────────────────────────────────────────────────

/** Per-field construction constraints gathered from a rule's conditions. */
interface FieldPlan {
  equals?: string;
  prefix?: string;
  suffix?: string;
  fragments: string[];
  numeric?: number;
  mustExist?: boolean;
  mustNotExist?: boolean;
}

/** First alternative of a comma list, used for `in` / `contains_any`. */
function firstListMember(value: string): string {
  const parts = value.split(",").map((v) => v.trim()).filter(Boolean);
  return parts[0] ?? value.trim();
}

/**
 * Pull a concrete literal out of a regex.
 *
 * Reuses lib/literalPrefilter.extractRegexRequiredSets — the same extractor the
 * ingest prefilter uses to decide which rules a log could possibly match. Its
 * output is a set of literals of which at least one MUST be present for the regex
 * to match, so taking one member gives a substring the pattern genuinely requires.
 * That is a heuristic for CONSTRUCTION (a required substring is necessary, not
 * sufficient), which is exactly why the synthesized event is then verified against
 * the real matcher and discarded if it does not fire.
 */
function literalsFromRegex(pattern: string): string[] {
  const out: string[] = [];
  try {
    for (const set of extractRegexRequiredSets(pattern.replace(/^\(\?[imsx]+\)/i, ""))) {
      if (set.length) out.push(set[0]);
    }
  } catch { /* extractor is best-effort; verification below is the real gate */ }
  return out;
}

export interface SynthesisOutcome {
  ok: boolean;
  events: RuleTestEvent[];
  reason: string;
}

/**
 * Build a corpus that SHOULD fire the rule, derived from the rule's own
 * conditions, and verify it against the real matcher before returning it.
 *
 * The verification step is the whole reason this is trustworthy. Synthesis from
 * conditions is inherently partial — a regex cannot be inverted in general, an
 * `in_referenceset` needs live set membership, a negation may contradict a
 * positive — so any synthesizer will sometimes produce an event that does not
 * actually match. Returning it anyway would produce a test that FAILS and looks
 * like a broken rule, or (worse, with inverted expectations) a test that passes
 * for the wrong reason. Instead: verify, and on failure return ok:false with the
 * reason so the caller reports "could not synthesize" rather than a fake verdict.
 */
export function synthesizePositiveEvents(prepared: PreparedRule): SynthesisOutcome {
  const rule = prepared.compiled;
  if (!rule.conditions.length) {
    return { ok: false, events: [], reason: "rule has no conditions — nothing to synthesize from (and the rule can never fire)" };
  }
  // The corpus size is the rule's THRESHOLD, and threshold is an operator-supplied
  // number in ruleLogic with no upper bound on a saved rule (the draft schema
  // allows 100000). Building it unchecked allocated one event object per required
  // event — measured at 65 MB and ~200 ms of synchronous work for threshold
  // 100000, on a request path, for a corpus that runPreparedSuite then refuses to
  // run because it blows MAX_TEST_EVENTS. Refuse up front and say why: a corpus
  // that cannot be run is not a test, and pretending otherwise is the failure this
  // synthesizer is explicitly built to avoid.
  const wanted = Math.max(1, rule.threshold ?? 1);
  if (wanted > MAX_TEST_EVENTS) {
    return {
      ok: false,
      events: [],
      reason: `rule requires ${wanted} events to reach its threshold, above the ${MAX_TEST_EVENTS}-event harness budget — a synthesized corpus that large could not be evaluated, so none was built. Test this rule against real sample events, or lower the threshold while iterating`,
    };
  }

  const plans = new Map<string, FieldPlan>();
  const plan = (f: string): FieldPlan => {
    const p = plans.get(f) ?? { fragments: [] };
    plans.set(f, p);
    return p;
  };
  const unsupported: string[] = [];

  for (const c of rule.conditions) {
    const f = c.field || "message";
    const p = plan(f);
    switch (c.operator) {
      case "contains": p.fragments.push(c.value); break;
      case "contains_any": p.fragments.push(firstListMember(c.value)); break;
      case "equals": p.equals = c.value; break;
      case "in": p.equals = firstListMember(c.value); break;
      case "starts_with": p.prefix = c.value; break;
      case "ends_with": p.suffix = c.value; break;
      case "regex": {
        const lits = literalsFromRegex(c.value);
        if (lits.length) p.fragments.push(...lits);
        else unsupported.push(`condition on ${f}: regex "${String(c.value).slice(0, 60)}" yields no extractable literal`);
        break;
      }
      case "gt": p.numeric = Number(c.value) + 1; break;
      case "gte": p.numeric = Number(c.value); break;
      case "lt": p.numeric = Number(c.value) - 1; break;
      case "lte": p.numeric = Number(c.value); break;
      case "exists": p.mustExist = true; break;
      case "not_exists": p.mustNotExist = true; break;
      case "in_referenceset":
        unsupported.push(`condition on ${f}: in_referenceset "${c.value}" depends on live reference-set membership, which cannot be synthesized`);
        break;
      // Negations constrain what must be ABSENT; the assembled value is verified
      // against the real matcher below, which enforces them for us.
      default: break;
    }
  }

  const base: RuleTestEvent = {
    timestamp: new Date(),
    source: "detection-test",
    level: "info",
    category: "test",
    message: "",
  };
  for (const [field, p] of plans) {
    if (p.mustNotExist) { delete (base as any)[field]; continue; }
    if (p.numeric !== undefined && !isNaN(p.numeric)) { (base as any)[field] = p.numeric; continue; }
    if (p.equals !== undefined) { (base as any)[field] = p.equals; continue; }
    const middle = p.fragments.filter(Boolean).join(" ");
    const assembled = [p.prefix ?? "", middle, p.suffix ?? ""].filter(Boolean).join(" ");
    if (assembled) { (base as any)[field] = assembled; continue; }
    if (p.mustExist) { (base as any)[field] = "synthesized-value"; continue; }
  }
  if (!("message" in base) || base.message === "") {
    // Rules very often test `message`; give the synthetic event a plausible body
    // so an unconstrained-message rule is not evaluated against "".
    base.message = "synthetic detection-test event";
  }

  // A grouped/threshold rule needs `threshold` events sharing the group value —
  // and DISTINCT uniqueField values when uniqueField is set (that is what the
  // distinct count counts). `wanted` was bounded against MAX_TEST_EVENTS at the
  // top of this function, so this loop cannot be driven to an unbounded size.
  const need = wanted;
  const events: RuleTestEvent[] = [];
  const spacingMs = Math.max(1000, Math.floor(rule.timeWindowMs / Math.max(2, need)));
  const t0 = Date.now() - spacingMs * need;
  for (let i = 0; i < need; i++) {
    const e: RuleTestEvent = { ...base, timestamp: new Date(t0 + i * spacingMs) };
    if (rule.groupByField && (e as any)[rule.groupByField] === undefined) {
      (e as any)[rule.groupByField] = "synthetic-group";
    }
    if (rule.uniqueField) {
      (e as any)[rule.uniqueField] = `synthetic-unique-${i}`;
    }
    events.push(e);
  }

  // ── Verify against the REAL matcher ────────────────────────────────────────
  const verify = evaluateCase(prepared, { expected: "fire", events, name: "synthesis-verification" }, rule.tenantId, -1);
  if (verify.actual !== "fire") {
    return {
      ok: false,
      events,
      reason: `synthesized corpus does not fire the real matcher, so it was NOT emitted as a test` +
        (unsupported.length ? ` (${unsupported.join("; ")})` : "") +
        `. ${verify.reason} Supply a real sample event for this rule instead.`,
    };
  }
  return {
    ok: true,
    events,
    reason: unsupported.length
      ? `synthesized and verified against the real matcher, despite: ${unsupported.join("; ")}`
      : "synthesized from the rule's own conditions and verified against the real matcher",
  };
}

/**
 * A small benign corpus every rule should ignore.
 *
 * These are not adversarial — they are the mundane traffic every environment
 * produces constantly. A detection rule that fires on any of them will bury its
 * SOC, and that is a genuine test failure, not a synthesis artifact: unlike the
 * positive corpus these need no verification step, because a fire IS the finding.
 */
export function benignBaselineEvents(): RuleTestEvent[] {
  const now = Date.now();
  return [
    { timestamp: new Date(now - 4000), source: "linux-syslog", level: "info", category: "authentication",
      message: "Accepted publickey for jdoe from 10.20.30.40 port 51234 ssh2", user: "jdoe", sourceIp: "10.20.30.40", action: "allow" },
    { timestamp: new Date(now - 3000), source: "nginx", level: "info", category: "web",
      message: '10.20.30.41 - - "GET /healthz HTTP/1.1" 200 12 "-" "kube-probe/1.28"', sourceIp: "10.20.30.41", action: "allow", protocol: "tcp" },
    { timestamp: new Date(now - 2000), source: "backup-agent", level: "info", category: "system",
      message: "Nightly backup completed successfully: 412 files, 2.1 GB, 00:04:11 elapsed" },
    { timestamp: new Date(now - 1000), source: "windows-security", level: "info", category: "authentication",
      message: "An account was successfully logged on. Account Name: SVC_MONITOR Logon Type: 5", user: "SVC_MONITOR" },
  ];
}

/**
 * Build and run an auto-generated suite for a rule: one synthesized positive case
 * (omitted, with a warning, if it cannot be honestly synthesized) plus a benign
 * negative case. Intended as the zero-effort smoke test a content developer runs
 * before enabling a rule — not a replacement for real sample events.
 */
export async function autoTestRule(tenantId: string, ruleId: string): Promise<RuleTestSuiteResult> {
  const row = await loadRule(tenantId, ruleId);
  if (!row) throw Object.assign(new Error("Rule not found for this tenant"), { code: "RULE_NOT_FOUND" });
  const prepared = prepareRule(row, tenantId);

  const { cases, warnings } = buildAutoCases(prepared);
  let suppressionRules: SuppressionRuleList = [];
  try {
    suppressionRules = await getSuppressionRules(tenantId);
  } catch (err: any) {
    warnings.push(`Suppression rules could not be loaded (${err?.message ?? String(err)}); suppression was NOT checked for this run.`);
  }
  return runPreparedSuite(prepared, tenantId, cases, suppressionRules, warnings);
}

/** Same auto-suite against an unsaved draft. No DB access. */
export function autoTestRuleDefinition(tenantId: string, definition: RuleDefinition): RuleTestSuiteResult {
  const prepared = prepareRuleDefinition(definition, tenantId);
  const { cases, warnings } = buildAutoCases(prepared);
  warnings.push("Draft mode: suppression rules were NOT evaluated.");
  return runPreparedSuite(prepared, tenantId, cases, [], warnings);
}

/** The auto-suite shape shared by the saved-rule and draft entry points. */
function buildAutoCases(prepared: PreparedRule): { cases: RuleTestCase[]; warnings: string[] } {
  const cases: RuleTestCase[] = [];
  const warnings: string[] = [];

  const pos = synthesizePositiveEvents(prepared);
  if (pos.ok) {
    cases.push({ id: "auto-positive", name: `auto positive (${pos.reason})`, expected: "fire", events: pos.events });
  } else {
    warnings.push(`No positive case was generated: ${pos.reason}`);
    warnings.push("Because no positive case ran, a green summary here proves only that the rule is not obviously over-broad — it does NOT prove the rule can detect anything.");
  }

  const baseline = benignBaselineEvents();
  cases.push({ id: "auto-negative-baseline", name: "auto negative — benign baseline traffic", expected: "no_fire", events: baseline });
  // Each benign event also gets its own single-event case, so a rule that fires on
  // exactly one of them is attributed precisely instead of being reported as
  // "fired somewhere in the corpus".
  for (let i = 0; i < baseline.length; i++) {
    cases.push({ id: `auto-negative-${i}`, name: `auto negative — ${String(baseline[i].source)}`, expected: "no_fire", events: [baseline[i]] });
  }
  return { cases, warnings };
}

// ─────────────────────────────────────────────────────────────────────────────
// PART 6 — HTTP surface
// ─────────────────────────────────────────────────────────────────────────────

const testEventSchema = z.object({
  timestamp: z.union([z.string(), z.number()]).optional(),
  source: z.string().max(512).optional(),
  level: z.string().max(32).optional(),
  category: z.string().max(128).optional(),
  message: z.string().max(MAX_TEST_MESSAGE_LEN).optional(),
  user: z.string().max(512).optional(),
  sourceIp: z.string().max(128).optional(),
  destinationIp: z.string().max(128).optional(),
  action: z.string().max(128).optional(),
  protocol: z.string().max(64).optional(),
  port: z.number().optional(),
  threatScore: z.number().optional(),
  rawPayload: z.any().optional(),
  normalizedPayload: z.any().optional(),
}).passthrough();

const testCaseSchema = z.object({
  id: z.string().max(128).optional(),
  name: z.string().max(256).optional(),
  expected: z.enum(["fire", "no_fire"]),
  events: z.array(testEventSchema).min(1).max(MAX_TEST_EVENTS),
});

const testRequestSchema = z.object({
  cases: z.array(testCaseSchema).min(1).max(MAX_TEST_CASES),
  checkSuppression: z.boolean().optional(),
});

const ruleDefinitionSchema = z.object({
  id: z.string().max(128).optional(),
  name: z.string().max(512).optional(),
  isEnabled: z.boolean().optional(),
  conditions: z.array(z.object({
    field: z.string().max(128).optional(),
    operator: z.string().max(64).optional(),
    // Bounded to match the correlation engine's own 500-char regex ceiling with
    // headroom for long `contains_any` lists; an unbounded value here would be a
    // free CPU sink through the ReDoS probe.
    value: z.string().max(4096).optional(),
  })).max(64),
  ruleLogic: z.object({
    threshold: z.number().int().min(1).max(100000).optional(),
    groupBy: z.string().max(128).optional(),
    uniqueField: z.string().max(128).optional(),
  }).nullish(),
  timeWindowMinutes: z.number().int().min(1).max(10080).nullish(),
  outputSeverity: z.string().max(32).nullish(),
  outputCategory: z.string().max(128).nullish(),
});

const draftTestRequestSchema = z.object({
  rule: ruleDefinitionSchema,
  /** Omit to run the auto-generated suite (synthesized positive + benign negatives). */
  cases: z.array(testCaseSchema).min(1).max(MAX_TEST_CASES).optional(),
});

function getTenantId(req: Request): string | null {
  return (req as any).tenantId || (req as any).user?.tenantId || null;
}

function parseWindowDays(req: Request): number {
  const raw = parseInt(String(req.query.windowDays ?? ""), 10);
  return Number.isFinite(raw) ? raw : 7;
}

/**
 * Cap on regex/not_regex conditions accepted from an UNSAVED draft.
 *
 * Compiling one goes through realtimePipeline.withinExecutionBudget, which runs
 * an adversarial 48-input battery up to REDOS_PROBE_PASSES times, synchronously,
 * on the event loop. That is the correct gate — but it is designed to run once
 * per pattern at rule-refresh time, and its result cache is a shared, process-wide
 * 20k-entry map that is cleared WHOLESALE when full. A draft-test request carrying
 * dozens of never-seen patterns therefore (a) blocks the loop for as long as the
 * probes take and (b) can be repeated to flush the cache, forcing every real rule's
 * pattern to be re-probed at the next refresh. Saved rules cost nothing here
 * because their patterns are already cached from the pipeline's own compile, so
 * the bound applies only to the draft path. Real rules use one or two regexes.
 */
const MAX_DRAFT_REGEX_CONDITIONS = 8;

/**
 * The coverage report behind the 2-minute query cache.
 *
 * All three read endpoints go through this. Previously only /data-source was
 * cached while /blind-spots and /export recomputed from scratch — each one a full
 * tenant rule scan (conditions jsonb included, ~2 MB for the shipped library) plus
 * the telemetry queries. A dashboard polling the blind-spot panel would have run
 * that scan on every poll while the panel next to it served from cache.
 */
async function getCachedCoverage(tenantId: string, windowDays: number): Promise<DataSourceCoverageReport> {
  const cache = CacheService.getInstance();
  const key = `ds-coverage:${tenantId}:${windowDays}`;
  const cached = cache.get<DataSourceCoverageReport>("query", key);
  if (cached) return cached;
  const report = await computeDataSourceCoverage(tenantId, { windowDays });
  cache.set("query", key, report);
  return report;
}

/**
 * computeDataSourceCoverage throws TELEMETRY_UNAVAILABLE when it could not read
 * the telemetry inventory at all. That is a 503, not a 500 and emphatically not a
 * 200 with an all-UNMONITORED report: the caller must be able to tell "we could
 * not measure" from "you have no coverage".
 */
function sendCoverageError(res: Response, err: any, what: string): Response {
  if (err?.code === "TELEMETRY_UNAVAILABLE") {
    return res.status(503).json({
      error: "Telemetry inventory unavailable — no coverage verdict can be given for this tenant right now",
      details: Array.isArray(err.telemetryErrors) ? err.telemetryErrors.slice(0, 5) : undefined,
    });
  }
  log.error(`${what} failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  return res.status(500).json({ error: `Failed to ${what}` });
}

const router: Router = Router();
router.use(isAuthenticated);
router.use(enforceTenantIsolation);

/**
 * GET /api/detection-coverage/telemetry
 * The telemetry inventory on its own — what is actually arriving, how we know,
 * and what we could not classify. Useful as the "why is this cell blind?" drill-in.
 */
router.get("/detection-coverage/telemetry", requireAnalyst, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const inventory = await getIngestingTelemetry(tenantId, parseWindowDays(req));
    res.set("Cache-Control", "private, max-age=60");
    return res.json(inventory);
  } catch (err: any) {
    log.error(`telemetry inventory failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return res.status(500).json({ error: "Failed to compute telemetry inventory" });
  }
});

/**
 * GET /api/detection-coverage/data-source
 * The full heatmap-ready matrix. Cached briefly — it scans the tenant's whole
 * rule set, so a dashboard polling it must not turn into a rule-table scan loop.
 */
router.get("/detection-coverage/data-source", requireAnalyst, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const report = await getCachedCoverage(tenantId, parseWindowDays(req));
    res.set("Cache-Control", "private, max-age=120");
    return res.json(report);
  } catch (err: any) {
    return sendCoverageError(res, err, "compute data-source coverage");
  }
});

/**
 * GET /api/detection-coverage/data-source/blind-spots
 * Just the BLIND cells, worst first — the actionable subset.
 */
router.get("/detection-coverage/data-source/blind-spots", requireAnalyst, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const windowDays = parseWindowDays(req);
    const report = await getCachedCoverage(tenantId, windowDays);
    const blindSpots = rankBlindSpots(report);
    return res.json({
      tenantId,
      windowDays,
      blindSpots,
      summary: {
        total: blindSpots.length,
        confirmed: report.summary.blindConfirmed,
        probable: report.summary.blindProbable,
        overstatementPoints: report.summary.overstatementPoints,
      },
      missingTelemetrySummary: summarizeMissingTelemetry(blindSpots),
      caveats: report.caveats,
      computedAt: report.computedAt,
    });
  } catch (err: any) {
    return sendCoverageError(res, err, "compute blind spots");
  }
});

/**
 * Which single telemetry class would unlock the most blind techniques? This is
 * the onboarding roadmap: "ship us process telemetry and 41 blind detections
 * start working" is a far more useful sentence than a list of 41 technique ids.
 */
function summarizeMissingTelemetry(blindSpots: TechniqueCoverage[]): Array<{ dataSource: TelemetryClass; blindTechniques: number; blindRules: number }> {
  const counts = new Map<TelemetryClass, { t: number; r: number }>();
  for (const b of blindSpots) {
    for (const m of b.missingDataSources) {
      const c = counts.get(m) ?? { t: 0, r: 0 };
      c.t += 1;
      c.r += b.ruleCount;
      counts.set(m, c);
    }
  }
  return Array.from(counts.entries())
    .map(([dataSource, c]) => ({ dataSource, blindTechniques: c.t, blindRules: c.r }))
    .sort((a, b) => b.blindTechniques - a.blindTechniques);
}

/**
 * RFC-4180 quoting PLUS spreadsheet-formula neutralization.
 *
 * This export is explicitly "for the audit binder", which means it is opened in
 * Excel/Sheets, and several cells carry operator-supplied text: `reason` embeds a
 * rule's `source` pins verbatim. A cell whose first character is =, +, -, @ or a
 * leading tab/CR is interpreted as a FORMULA by both products even inside quotes,
 * so a rule pinned to a source named `=cmd|'/c calc'!A1` becomes code execution in
 * the reviewer's spreadsheet. Prefixing an apostrophe forces the cell to text and
 * is stripped by the consumer on display; it is the standard mitigation and costs
 * nothing on the (overwhelming) majority of cells that never trip it.
 */
function csvCell(v: unknown): string {
  const s = v == null ? "" : String(v);
  const neutralized = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

/** GET /api/detection-coverage/data-source/export — CSV for the audit binder. */
/**
 * Build the ATT&CK-coverage CSV, preamble included.
 *
 * Pure and exported so the emitted BYTES are unit-testable — the same reason
 * `logExportResponse.ts` was extracted. A truncation/caveat signal that is only
 * reachable through an authenticated HTTP round-trip is a signal nobody writes a
 * test for, and this one exists precisely because it was silently absent.
 *
 * The report carries ten possible caveats and a telemetry-posture object
 * (`reliable`, `degraded`, `truncated`, `stale`). The JSON endpoints return
 * them; this CSV used to drop every one, emitting only the per-technique rows.
 *
 * That is the worst surface to drop them on. Several caveats qualify THIS
 * TABLE'S OWN COLUMNS — "every BLIND verdict is 'probable' rather than
 * 'confirmed'" is about the Confidence column, "a rule pinned to one of those
 * sources will be shown BLIND even though its telemetry may be arriving" is
 * about the Status column, and "N rule(s) carry no MITRE technique mapping and
 * are invisible to this report" means rows are simply MISSING. Stripped of them,
 * a coverage matrix the report itself calls unreliable reads as a finding of
 * fact.
 *
 * And a CSV is the artifact that LEAVES the system: into an audit binder, a
 * compliance packet, a board deck. Nobody re-reads the JSON to check whether the
 * number they pasted was qualified.
 *
 * The caveats ride IN the file as `#`-prefixed lines above the header row, not
 * only in headers: `pandas` (`comment="#"`), `csvkit` and R's `read.csv` all
 * skip them, Excel shows them as text above the table, and a human opening the
 * attachment cannot miss them. A response header does not survive the file being
 * saved and emailed, which is this artifact's entire failure mode. The route
 * sets `X-Coverage-*` as well, matching the `X-Export-*` convention the log and
 * backup exports use, for machine consumers that never touch the body.
 */
export function buildCoverageCsv(report: DataSourceCoverageReport): string {
  const posture: any = (report as any).telemetry;
  const rows: string[] = [];
  rows.push(`# ExSIEM ATT&CK coverage by data source \u2014 tenant ${csvCell(report.tenantId)}, ${report.windowDays}-day window, computed ${report.computedAt}`);
  rows.push(`# Telemetry posture: reliable=${posture?.reliable} degraded=${posture?.degraded} truncated=${posture?.truncated} stale=${posture?.stale}`);
  if (posture && posture.reliable === false) {
    // `reliable` gates the module's one proof-grade claim ("this rule is pinned
    // to a source that sent nothing, so it CANNOT fire"). When it is false the
    // Status column is inference, not proof — say that in words rather than
    // leaving the reader to infer it from a boolean two lines up.
    rows.push("# WARNING: this report is NOT reliable \u2014 the source inventory was incomplete, stale, or assembled from a failed query. Treat every BLIND verdict below as unproven.");
  }
  const caveats = (report as any).caveats as string[] | undefined;
  if (caveats?.length) {
    rows.push(`# ${caveats.length} caveat(s) apply to the rows below:`);
    // EVERY caveat, not a sample. Each one names a different way the table can
    // be wrong, so truncating the list re-creates the defect on whichever
    // caveats fell off the end.
    for (const c of caveats) rows.push(`# - ${String(c).replace(/[\r\n]+/g, " ")}`);
  } else {
    rows.push("# No caveats: the source inventory was complete and current for this window.");
  }
  rows.push("#");
  rows.push(
    "Technique ID,Technique Name,Tactics,Status,Confidence,Enabled Rules,Live Rules,Blind Rules,Disabled Rules,Required Data Sources,Present,Missing,Requirement Basis,Severity,Reason",
  );
  for (const t of report.techniques) {
    rows.push([
      csvCell(t.id), csvCell(t.name), csvCell(t.tacticNames.join(" | ")),
      csvCell(t.status), csvCell(t.confidence),
      csvCell(t.ruleCount), csvCell(t.liveRuleCount), csvCell(t.blindRuleCount), csvCell(t.disabledRuleCount),
      csvCell(t.requiredDataSources.join(" ")), csvCell(t.dataSourcesPresent.join(" ")), csvCell(t.missingDataSources.join(" ")),
      csvCell(t.requirementBasis), csvCell(t.severity ?? ""), csvCell(t.reason),
    ].join(","));
  }
  return rows.join("\n");
}

router.get("/detection-coverage/data-source/export", requireAnalyst, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const report = await getCachedCoverage(tenantId, parseWindowDays(req));
    const posture: any = (report as any).telemetry;
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="attack-coverage-by-data-source-${new Date().toISOString().slice(0, 10)}.csv"`);
    // Machine-readable twin of the in-file preamble, matching the X-Export-*
    // convention the log and backup exports already use.
    res.setHeader("X-Coverage-Reliable", String(posture?.reliable ?? "unknown"));
    res.setHeader("X-Coverage-Degraded", String(posture?.degraded ?? "unknown"));
    res.setHeader("X-Coverage-Truncated", String(posture?.truncated ?? "unknown"));
    res.setHeader("X-Coverage-Stale", String(posture?.stale ?? "unknown"));
    res.setHeader("X-Coverage-Caveat-Count", String((report as any).caveats?.length ?? 0));
    return res.send(buildCoverageCsv(report));
  } catch (err: any) {
    return sendCoverageError(res, err, "export coverage");
  }
});

/**
 * POST /api/detection-coverage/rules/:ruleId/test
 * Body: { cases: [{ expected: "fire"|"no_fire", events: [...] }], checkSuppression?: boolean }
 *
 * requireContentDev, not requireAnalyst: running a suite compiles operator-supplied
 * regex through the ReDoS budget probe and evaluates up to MAX_TEST_EVENTS events,
 * which is CPU an analyst-level read endpoint should not be able to spend.
 */
router.post("/detection-coverage/rules/:ruleId/test", requireContentDev, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const parsed = testRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid test request", details: parsed.error.issues.slice(0, 10) });
    }
    const totalEvents = parsed.data.cases.reduce((n, c) => n + c.events.length, 0);
    if (totalEvents > MAX_TEST_EVENTS) {
      return res.status(413).json({ error: `Too many events (${totalEvents}); cap is ${MAX_TEST_EVENTS}` });
    }
    const suite = await runRuleTests(tenantId, String(req.params.ruleId), parsed.data.cases as RuleTestCase[], {
      checkSuppression: parsed.data.checkSuppression,
    });
    return res.json(suite);
  } catch (err: any) {
    if (err?.code === "RULE_NOT_FOUND") return res.status(404).json({ error: "Rule not found for this tenant" });
    log.error(`rule test failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return res.status(500).json({ error: "Rule test run failed" });
  }
});

/**
 * POST /api/detection-coverage/rules/:ruleId/autotest
 * Zero-input smoke test: a synthesized positive (when it can be honestly built)
 * plus a benign negative corpus.
 */
router.post("/detection-coverage/rules/:ruleId/autotest", requireContentDev, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const suite = await autoTestRule(tenantId, String(req.params.ruleId));
    return res.json(suite);
  } catch (err: any) {
    if (err?.code === "RULE_NOT_FOUND") return res.status(404).json({ error: "Rule not found for this tenant" });
    log.error(`rule autotest failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return res.status(500).json({ error: "Rule autotest failed" });
  }
});

/**
 * POST /api/detection-coverage/rules/test-draft
 * Body: { rule: {conditions, ruleLogic, …}, cases?: [...] }
 *
 * Test a rule BEFORE saving it. No database write, no rule row, no window in
 * which a half-finished detection is live. Omitting `cases` runs the auto suite.
 */
router.post("/detection-coverage/rules/test-draft", requireContentDev, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const parsed = draftTestRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Invalid draft test request", details: parsed.error.issues.slice(0, 10) });
    }
    const definition = parsed.data.rule as RuleDefinition;
    // See MAX_DRAFT_REGEX_CONDITIONS: each of these pays the synchronous ReDoS
    // budget probe and writes into a process-wide cache the real rules share.
    const regexConditions = (definition.conditions ?? []).filter(
      (c) => c?.operator === "regex" || c?.operator === "not_regex",
    ).length;
    if (regexConditions > MAX_DRAFT_REGEX_CONDITIONS) {
      return res.status(400).json({
        error: `A draft may carry at most ${MAX_DRAFT_REGEX_CONDITIONS} regex conditions (this one has ${regexConditions}). Each unseen pattern is measured against an adversarial ReDoS battery synchronously before it can be tested; save the rule and test it by id if it genuinely needs more.`,
      });
    }
    if (parsed.data.cases) {
      const totalEvents = parsed.data.cases.reduce((n, c) => n + c.events.length, 0);
      if (totalEvents > MAX_TEST_EVENTS) {
        return res.status(413).json({ error: `Too many events (${totalEvents}); cap is ${MAX_TEST_EVENTS}` });
      }
      return res.json(runRuleDefinitionTests(tenantId, definition, parsed.data.cases as RuleTestCase[]));
    }
    return res.json(autoTestRuleDefinition(tenantId, definition));
  } catch (err: any) {
    log.error(`draft rule test failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return res.status(500).json({ error: "Draft rule test failed" });
  }
});

/**
 * GET /api/detection-coverage/rules/:ruleId/compilation
 * Compile-only: is this rule INERT? Cheap enough for an analyst, and the single
 * most valuable answer in the module — an inert rule looks perfectly healthy in
 * the rule list and detects nothing.
 */
router.get("/detection-coverage/rules/:ruleId/compilation", requireAnalyst, async (req: Request, res: Response) => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(400).json({ error: "Tenant context required" });
    const row = await loadRule(tenantId, String(req.params.ruleId));
    if (!row) return res.status(404).json({ error: "Rule not found for this tenant" });
    return res.json(prepareRule(row, tenantId).report);
  } catch (err: any) {
    log.error(`rule compilation check failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    return res.status(500).json({ error: "Rule compilation check failed" });
  }
});

export const detectionCoverageRouter = router;
export default router;
