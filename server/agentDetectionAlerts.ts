/**
 * ExSIEM — Agent Detection → Alert → SOAR bridge (Wave 12)
 *
 * ExSIEM agents emit high-fidelity detection events (persistence, identity,
 * credential-theft, container, network, process, malware) that already carry a
 * MITRE technique + a severity. Historically these only became alerts if a
 * brittle free-text correlation rule happened to match, so they could not
 * reliably auto-trigger SOAR response playbooks.
 *
 * This module closes that loop: it promotes qualifying agent detection events
 * directly to first-class `alerts` rows that flow into the EXISTING SOAR
 * auto-trigger path (checkPlaybookTriggers).
 *
 * SAFETY: promoting to an alert is benign — it is a record + a broadcast. The
 * dangerous part (a response playbook that blocks IPs / kills processes /
 * isolates hosts) remains admin-gated and opt-in: it fires ONLY if an admin has
 * created an ENABLED `alert_based` playbook whose trigger conditions match, and
 * checkPlaybookTriggers already skips manual-approval playbooks in auto paths.
 * We add NO new auto-execution outside checkPlaybookTriggers.
 *
 * #StumpIndustriesLLC;)
 */

import { createHash } from "crypto";
import { db } from "./db";
import { alerts } from "@shared/schema";
import { eq, sql } from "drizzle-orm";
import { wsManager } from "./websocket";
import { checkPlaybookTriggers } from "./soarEngine";
import { createChildLogger } from "./logger";
import { dispatchAlertNotifications, createOffenseFromAlert } from "./realtimePipeline";
import { foldLogCategory } from "@shared/logCategory";

const dlog = createChildLogger("agent-detection-alerts");

/**
 * Agent detection categories eligible for promotion to alerts. These are the
 * high-fidelity detection outputs (as opposed to telemetry categories which are
 * compliance/operational evidence).
 */
export const AGENT_DETECTION_CATEGORIES = new Set([
  "persistence",
  "device",
  "identity",
  "credential-access",
  "container",
  "network",
  "process",
  "malware",
  "firewall",
  "kernel",
  "dns",
  "cryptominer",
  // "rootcheck" is emitted by the agent's rootkit/anomaly scanner (exsiem-rootcheck):
  // hidden processes (PID visible in /proc but not to ps), hidden listening ports,
  // new SUID binaries, world-writable/unowned system files. These are high-fidelity
  // host-integrity findings — an error/warn finding is a textbook rootkit/backdoor
  // indicator that must reach the alert + SOAR path, not just the log store.
  "rootcheck",
  // "detection" is emitted by the agent's pre-detection engine (exsiem-predetect)
  // when a server-pushed / built-in content-pack rule matches a process,
  // connection, log, or container — a high-fidelity, MITRE-tagged rule hit. Its
  // metadata.mitre is a bare technique-id STRING (not the {techniqueId} object
  // the module detectors use); readMitreTechnique() below normalizes both.
  "detection",
].map(foldLogCategory));

// Dedup window for the ON CONFLICT fingerprint. The fingerprint folds in an
// event-time bucket of this width so an ONGOING attack re-alerts once per
// window (mirrors alertFingerprint in realtimePipeline.ts, which buckets by the
// rule window). Without a bucket the fingerprint is stable for all time and a
// recurrence — attacker re-runs the same credential-access/persistence/rootcheck
// action days later — collides with the original, is deduped (duplicate_count>1),
// and fires no alert/SOAR/offense/notification ever again. 30 min matches the
// desired endpoint re-fire cadence; override with AGENT_DETECTION_DEDUP_WINDOW_MS.
const AGENT_DETECTION_DEDUP_WINDOW_MS = Math.max(
  60_000,
  parseInt(process.env.AGENT_DETECTION_DEDUP_WINDOW_MS ?? "1800000", 10) || 1_800_000,
);

// ── Alert enum types (mirror shared/schema.ts alerts table) ──────────────────
type AlertSeverity = "critical" | "high" | "medium" | "low" | "informational";
type AlertCategory =
  | "malware"
  | "intrusion"
  | "phishing"
  | "dos"
  | "data_exfil"
  | "policy_violation"
  | "reconnaissance"
  | "other";

/** A normalized agent log entry as seen at ingestion time. */
export interface NormalizedAgentEntry {
  category: string;
  level: string;
  source?: string;
  message: string;
  timestamp?: Date | string;
  metadata?: any;
  // UUID of the persisted security_logs row this detection was extracted from,
  // pre-minted at the ingestion boundary (F-002). Populated into the promoted
  // alert's source_log_ids + the offense's log_offense_mapping so an analyst can
  // pivot from the high-severity offense back to the triggering event.
  logId?: string;
}

export interface DetectionClassification {
  severity: AlertSeverity;
  category: AlertCategory;
  threatScore: number;
  techniqueId?: string;
  techniqueName?: string;
  title: string;
  fingerprintKey: string;
}

/**
 * MITRE technique-id prefixes that ESCALATE a detection straight to "critical",
 * regardless of the level-derived base severity. Kept intentionally small and
 * clearly commented — these are the "your box is already owned" techniques.
 */
const CRITICAL_TECHNIQUE_PREFIXES: { prefix: string; why: string }[] = [
  { prefix: "T1003", why: "OS Credential Dumping (LSASS/SAM//etc/shadow)" },
  { prefix: "T1078.003", why: "Valid Accounts: Local/root backdoor account" },
  { prefix: "T1611", why: "Escape to Host (container breakout)" },
  { prefix: "T1610", why: "Deploy Container (malicious container deploy)" },
  { prefix: "T1014", why: "Rootkit" },
];

/** Map an agent detection category → the alerts.category enum value. */
function mapAgentCategoryToAlertCategory(agentCategory: string): AlertCategory {
  switch (foldLogCategory(agentCategory)) {
    case "malware":
    // A cryptominer is malicious software running on the host.
    case "cryptominer":
      return "malware";
    case "credential_access":
    case "network":
    case "container":
    case "persistence":
    case "identity":
    case "process":
    case "detection":
    case "firewall":
    case "kernel":
    // DNS C2 / tunneling / exfil is an active intrusion channel. (data_exfil
    // exists, but intrusion is consistent with the other host detectors here.)
    case "dns":
    // A rootcheck hit (hidden process/port, new SUID) is a host-compromise signal.
    case "rootcheck":
      return "intrusion";
    case "device":
      return "policy_violation";
    default:
      return "other";
  }
}

/**
 * Normalize an agent event's MITRE technique into { techniqueId, techniqueName }.
 * The module detectors (persistence/identity/…) carry an OBJECT
 * `metadata.mitre = { techniqueId, techniqueName }`; the pre-detection engine
 * carries a bare STRING `metadata.mitre = "T1566.001"`. Accept both, plus a
 * top-level `metadata.techniqueId` fallback. Returns empty fields if absent.
 */
function readMitreTechnique(
  metadata: any,
): { techniqueId?: string; techniqueName?: string } {
  const m = metadata?.mitre;
  if (typeof m === "string" && m.length > 0) {
    return { techniqueId: m, techniqueName: metadata?.ruleName || metadata?.mitreName };
  }
  if (m && typeof m === "object") {
    return { techniqueId: m.techniqueId, techniqueName: m.techniqueName };
  }
  if (typeof metadata?.techniqueId === "string") {
    return { techniqueId: metadata.techniqueId, techniqueName: metadata?.techniqueName };
  }
  return {};
}

/** Human-readable label for a bare agent category (used when no technique name). */
function humanizeCategory(agentCategory: string): string {
  switch (foldLogCategory(agentCategory)) {
    case "credential_access":
      return "Credential access activity";
    case "persistence":
      return "Persistence mechanism";
    case "identity":
      return "Identity / account anomaly";
    case "device":
      return "Removable media / USB device";
    case "firewall":
      return "Host firewall change";
    case "kernel":
      return "Kernel module / driver load";
    case "dns":
      return "Suspicious DNS activity";
    case "cryptominer":
      return "Cryptomining / resource hijacking";
    case "rootcheck":
      return "Rootkit / host-integrity anomaly";
    case "container":
      return "Container runtime anomaly";
    case "network":
      return "Suspicious network activity";
    case "process":
      return "Suspicious process activity";
    case "malware":
      return "Malware detection";
    case "detection":
      return "Endpoint rule match";
    default:
      return "Endpoint anomaly";
  }
}

function threatScoreFor(severity: AlertSeverity): number {
  switch (severity) {
    case "critical":
      return 9.0;
    case "high":
      return 7.0;
    case "medium":
      return 5.0;
    case "low":
      return 3.0;
    default:
      return 3.0;
  }
}

/**
 * PURE classifier — no DB, fully unit-testable. Decides whether a normalized
 * agent log entry should be promoted to an alert, and with what fields.
 * Returns null if the entry is not promotable.
 *
 * @param entry   normalized agent log entry
 * @param ctx     tenant + agent identity used only to build a stable
 *                fingerprintKey (kept out of the promotion decision itself)
 */
export function classifyAgentDetection(
  entry: NormalizedAgentEntry,
  ctx?: { tenantId?: string; agentId?: string },
): DetectionClassification | null {
  if (!entry || typeof entry !== "object") return null;
  const category = String(entry.category ?? "");

  // Gate 1: category must be a detection category.
  if (!AGENT_DETECTION_CATEGORIES.has(foldLogCategory(category))) return null;

  const level = String(entry.level ?? "").toLowerCase();
  const { techniqueId, techniqueName } = readMitreTechnique(entry.metadata);

  const isErr = level === "error";
  const isWarn = level === "warn" || level === "warning";
  const hasMitre = typeof techniqueId === "string" && techniqueId.length > 0;

  // Gate 2: promote only on an actionable signal — an error/warn level OR a
  // present MITRE technique id. Info/debug with no technique → not promotable.
  if (!isErr && !isWarn && !hasMitre) return null;
  // The firewall monitor's info events are a firewall switched back on or one
  // allow rule removed: the firewall got stronger. Agents before this release
  // tagged them with T1562.004 too, which promoted them to an "Impair
  // Defenses" alert; what weakens a firewall is reported at warn or error.
  if (foldLogCategory(category) === foldLogCategory("firewall") && !isErr && !isWarn) return null;

  // Base severity from level. If neither error nor warn (but a technique is
  // present), start at "medium" as a sane floor before escalation.
  let severity: AlertSeverity = isErr ? "high" : "medium";

  // ESCALATE to critical for "already-owned" techniques.
  if (hasMitre) {
    for (const { prefix } of CRITICAL_TECHNIQUE_PREFIXES) {
      if (techniqueId!.startsWith(prefix)) {
        severity = "critical";
        break;
      }
    }
  }

  const alertCategory = mapAgentCategoryToAlertCategory(category);
  const threatScore = threatScoreFor(severity);

  // Title: "Endpoint detection: <techniqueName|humanized category> [ (Txxxx) ] on <host>"
  const hostLabel = entry.source || "endpoint";
  const subject = techniqueName || humanizeCategory(category);
  const techSuffix = hasMitre ? ` (${techniqueId})` : "";
  let title = `Endpoint detection: ${subject}${techSuffix} on ${hostLabel}`;
  if (title.length > 160) title = title.slice(0, 157) + "...";

  // Stable fingerprintKey for ON CONFLICT dedup. Combine tenant + agent +
  // category + technique + a per-event discriminator (metadata.id when present,
  // else changeType + first 120 chars of the message).
  const md = entry.metadata || {};
  // metadata.id is a stable per-RESOURCE id (FIM/persistence/identity detectors
  // emit added/changed/removed lifecycle events for the same id), so the id
  // alone is not per-event unique — it must carry changeType too, like the
  // no-id fallback below. Without it, a "changed" (attacker modifies a live
  // persistence mechanism) or "removed" event collides with the original
  // "added" fingerprint and is deduped away (duplicate_count>1 → no alert/SOAR/
  // offense). Prefixing changeType keeps identical re-reports deduping while
  // letting distinct lifecycle events through.
  const discriminator =
    md.id != null
      ? `${md.changeType ?? ""}:${String(md.id)}`
      : `${md.changeType ?? ""}:${String(entry.message ?? "").slice(0, 120)}`;
  // Event-time bucket so a recurring detection re-alerts once per window instead
  // of being deduped forever. Use the EVENT timestamp (stable across cluster
  // workers) with a safe fallback to now when it's missing/unparseable.
  const rawMs =
    entry.timestamp instanceof Date
      ? entry.timestamp.getTime()
      : entry.timestamp != null
      ? new Date(entry.timestamp).getTime()
      : NaN;
  const eventMs = Number.isFinite(rawMs) ? rawMs : Date.now();
  const bucket = Math.floor(eventMs / AGENT_DETECTION_DEDUP_WINDOW_MS);
  const fingerprintKey = [
    ctx?.tenantId ?? "",
    ctx?.agentId ?? "",
    category,
    techniqueId ?? "",
    discriminator,
    bucket,
  ].join("|");

  return {
    severity,
    category: alertCategory,
    threatScore,
    techniqueId: hasMitre ? techniqueId : undefined,
    techniqueName: techniqueName || undefined,
    title,
    fingerprintKey,
  };
}

/**
 * Hash a fingerprintKey to the DB fingerprint format. Mirrors alertFingerprint
 * in realtimePipeline.ts: sha256 hex, truncated to 32 chars.
 */
function fingerprintHash(fingerprintKey: string): string {
  return createHash("sha256").update(fingerprintKey).digest("hex").slice(0, 32);
}

/**
 * DB-facing promoter. For each promotable entry, insert an alert with the same
 * INSERT … ON CONFLICT (fingerprint) dedup pattern as createAlertFromRule, then
 * — only for genuinely-new alerts — broadcast, fire SOAR playbook triggers,
 * dispatch notifications, and (high/critical) create an offense.
 *
 * Returns the count of newly-created alerts.
 */
export async function promoteAgentDetectionsToAlerts(
  entries: NormalizedAgentEntry[],
  agent: any,
  tenantId: string,
): Promise<number> {
  if (!tenantId || !Array.isArray(entries) || entries.length === 0) return 0;

  let created = 0;
  const hostLabel = agent?.hostname || agent?.name || "endpoint";

  for (const entry of entries) {
    try {
      const cls = classifyAgentDetection(entry, { tenantId, agentId: agent?.id });
      if (!cls) continue;

      const fingerprint = fingerprintHash(cls.fingerprintKey);
      const description =
        `Endpoint agent detection promoted to alert. ` +
        `Category "${entry.category}"` +
        (cls.techniqueId ? `, MITRE ${cls.techniqueId}${cls.techniqueName ? ` (${cls.techniqueName})` : ""}` : "") +
        `, host ${hostLabel}: ` +
        String(entry.message ?? "").substring(0, 500);

      // INSERT … ON CONFLICT: dedup across workers/paths in the same window.
      // correlation_rule_id is NULL (these alerts are not rule-derived).
      const result = await db.execute(sql`
        INSERT INTO alerts (
          tenant_id, title, description,
          severity, category, status,
          correlation_rule_id, source_log_ids, threat_score,
          mitre_technique_ids,
          fingerprint, duplicate_count
        ) VALUES (
          ${tenantId},
          ${cls.title},
          ${description},
          ${cls.severity},
          ${cls.category},
          ${"new"},
          ${null},
          ${entry.logId ? sql`ARRAY[${entry.logId}]::text[]` : sql`ARRAY[]::text[]`},
          ${cls.threatScore},
          ${cls.techniqueId ? sql`ARRAY[${cls.techniqueId}]::text[]` : sql`NULL`},
          ${fingerprint},
          1
        )
        ON CONFLICT (fingerprint) WHERE fingerprint IS NOT NULL
        DO UPDATE SET
          duplicate_count = alerts.duplicate_count + 1,
          updated_at = NOW()
        RETURNING id, duplicate_count
      `);

      const rows = (result as any).rows ?? (result as any) ?? [];
      // dedup hit → don't fire offense/SOAR/notifications again
      if (!rows[0] || rows[0].duplicate_count > 1) continue;

      const [alert] = await db.select().from(alerts).where(eq(alerts.id, rows[0].id)).limit(1);
      if (!alert) continue;

      created++;

      // Broadcast to WebSocket
      try {
        wsManager.broadcastToTenant(tenantId, "alert_created", alert);
      } catch (err: any) {
        dlog.warn(`WebSocket alert broadcast failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      }

      // SOAR playbook triggers — enrich with agent/host fields so trigger
      // conditions + variable interpolation resolve. Fire-and-forget.
      const soarContext = {
        ...alert,
        sourceIp: hostLabel,
        hostname: hostLabel,
        host: agent?.hostname,
        agentId: agent?.id,
        user: entry.metadata?.user,
        techniqueId: cls.techniqueId,
        source_ip: hostLabel,
      };
      checkPlaybookTriggers("alert", soarContext, tenantId).catch((err: any) =>
        dlog.warn(`SOAR trigger failed: ${err?.message ?? String(err)}`, { stack: err?.stack }),
      );

      // Dispatch notifications (fire-and-forget).
      dispatchAlertNotifications(alert, tenantId).catch((err: any) =>
        dlog.warn(`Notification dispatch failed: ${err?.message ?? String(err)}`, { stack: err?.stack }),
      );

      // Auto-create an offense for high/critical.
      if (cls.severity === "critical" || cls.severity === "high") {
        // createOffenseFromAlert expects a BatchLogEntry-ish `log`. Pass the
        // persisted-row id (F-002) so the offense gets a log_offense_mapping row
        // and a non-zero log_count — otherwise the analyst can't pivot from the
        // offense to the triggering event. createOffenseFromAlert prefers the
        // alert's source_log_ids (set above) and falls back to log.id; supply
        // both so the mapping resolves even if the array is empty.
        const minimalLog: any = {
          id: entry.logId,
          tenantId,
          source: hostLabel,
          message: entry.message,
          sourceIp: agent?.hostname,
        };
        await createOffenseFromAlert(alert, tenantId, minimalLog);
      }
    } catch (err: any) {
      // One bad entry must never reject the batch.
      dlog.error(`promoteAgentDetectionsToAlerts entry failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  return created;
}
