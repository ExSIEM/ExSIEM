/**
 * A tenant's configuration as files — the part of the Git configuration backup
 * that decides WHAT is written and what never is.
 *
 * Pure: rows in, a path → text map out. No database, no git, no clock. The
 * clock matters: a snapshot of unchanged configuration must be byte-identical
 * to the last one, or every scheduled run would push a commit that says
 * nothing changed. So no timestamp is generated here, and the columns a running
 * system rewrites on its own (hit counters, "last triggered", health) are left
 * out — what is committed is what an administrator decided, not what the
 * engine counted.
 *
 * Three rules, each with a gate in tests/config-git-backup-snapshot.test.ts:
 *
 *   1. SECRETS ARE NOT WRITTEN. A Git remote is a third party that keeps
 *      history forever; a credential pushed once cannot be taken back. Any
 *      value under a secret-named key, any stored ciphertext, any URL that
 *      carries its own credential, and any private key block is replaced by
 *      REDACTED. The match is by name and by shape — a secret an operator
 *      typed into a free-text description is not recognisable, and the
 *      documentation says so.
 *   2. ONE OBJECT, ONE FILE, STABLE BYTES. Keys sorted, two-space JSON, a file
 *      name made from the object's name and id, so `git diff` shows the one
 *      rule that changed.
 *   3. EVERY TENANT TABLE IS CLASSIFIED. A table is either in CONFIG_SETS or
 *      in NOT_CONFIGURATION with the reason. A table added later is in
 *      neither, and the gate fails until someone decides.
 */

import { createHash } from "node:crypto";

export const SNAPSHOT_FORMAT = 1;

/** What replaces a secret. Never a real value, so it is safe to recognise on a later restore. */
export const REDACTED = "<redacted: secrets are not written to Git>";

export interface ConfigChild {
  /** Child table, read through its parent so it needs no tenant column of its own. */
  table: string;
  /** Column on the child that holds the parent's id. */
  fk: string;
  /** Key the children are written under in the parent's file. */
  as: string;
  /** Columns that order the children, in order. */
  orderBy: string[];
  /** Columns left out (the foreign key always is). */
  omit?: string[];
  /** Write only this column's value per child, not the whole row. */
  only?: string;
}

export interface ConfigSet {
  /** Tenant-scoped table (`tenant_id` column). */
  table: string;
  /** Directory inside the backup, forward slashes. */
  dir: string;
  /** Shown to the administrator. */
  label: string;
  /** Columns that identify a row, when it is not `id`. */
  key?: string[];
  /** Columns tried in order for the readable part of the file name. */
  nameFrom?: string[];
  /** Columns left out, beyond the ones every table drops. */
  omit?: string[];
  /** Constant SQL predicate over alias `t`. Never built from input. */
  where?: string;
  children?: ConfigChild[];
}

const NAMES = ["name", "title", "display_name"];

/**
 * What a tenant's configuration is. Order is the order sets are listed to the
 * administrator; it has no effect on the files.
 */
export const CONFIG_SETS: readonly ConfigSet[] = [
  // ── Detection ──
  { table: "correlation_rules", dir: "detection/correlation-rules", label: "Correlation rules" },
  { table: "suppression_rules", dir: "detection/suppression-rules", label: "Suppression rules" },
  { table: "alert_rules", dir: "detection/alert-rules", label: "Alert rules" },
  { table: "threat_rules", dir: "detection/threat-rules", label: "Threat rules" },
  { table: "detection_rules", dir: "detection/detection-rules", label: "Detection rules" },
  { table: "agent_detection_rules", dir: "detection/endpoint-agent-rules", label: "Endpoint agent rules" },
  { table: "ueba_risk_rules", dir: "detection/behavior-risk-rules", label: "Behavior risk rules" },
  { table: "detection_content_sources", dir: "detection/content-sources", label: "Detection content sources", omit: ["rules_imported"] },
  { table: "tenant_content_opt_outs", dir: "detection/inherited-content-opt-outs", label: "Opt-outs from inherited content", key: ["content_type", "content_id"], nameFrom: ["content_type"] },
  // ── Ingest ──
  { table: "custom_parsers", dir: "ingest/custom-parsers", label: "Custom parsers" },
  { table: "gate_rules", dir: "ingest/gate-rules", label: "Log gate rules" },
  { table: "log_pipeline_rules", dir: "ingest/pipeline-rules", label: "Log pipeline rules" },
  { table: "log_ingestion_sources", dir: "ingest/log-sources", label: "Log sources",
    omit: ["status", "error_message", "events_received", "events_dropped", "events_last_hour", "hourly_window_start", "poll_cursor"] },
  { table: "cloudtrail_collectors", dir: "ingest/cloudtrail-collectors", label: "AWS CloudTrail collectors", omit: ["events_collected"] },
  { table: "azure_collectors", dir: "ingest/azure-collectors", label: "Azure collectors", omit: ["events_collected"] },
  { table: "file_watch_sources", dir: "ingest/file-watch-sources", label: "File watch sources", omit: ["events_read", "events_dropped", "files_tracked"] },
  { table: "data_fields", dir: "ingest/custom-data-fields", label: "Custom data fields", nameFrom: ["field_name"],
    where: "t.is_built_in IS NOT TRUE", omit: ["sample_values", "detected_by", "detected_from_source"] },
  // ── Lists ──
  { table: "referencesets", dir: "reference-sets", label: "Reference sets",
    children: [{ table: "reference_set_entries", fk: "reference_set_id", as: "entries", orderBy: ["value"], only: "value" }] },
  // ── Response ──
  { table: "soar_playbooks", dir: "response/soar-playbooks", label: "SOAR playbooks",
    children: [{ table: "soar_playbook_steps", fk: "playbook_id", as: "steps", orderBy: ["step_order", "id"] }] },
  { table: "soar_protected_assets", dir: "response/protected-assets", label: "Protected assets", key: ["kind", "value"], nameFrom: ["value"] },
  { table: "automation_playbooks", dir: "response/automation-playbooks", label: "Automation playbooks", omit: ["last_executed"] },
  { table: "notification_channels", dir: "notifications/channels", label: "Notification channels" },
  // ── Integrations ──
  { table: "integration_webhooks", dir: "integrations/webhooks", label: "Outbound webhooks" },
  { table: "integration_connectors", dir: "integrations/connectors", label: "Integration connectors", omit: ["status"] },
  { table: "edr_collectors", dir: "integrations/edr-collectors", label: "EDR collectors", omit: ["events_collected"] },
  { table: "firewall_connectors", dir: "integrations/firewall-connectors", label: "Firewall connectors", omit: ["blocks_effected"] },
  { table: "threat_intel_feeds", dir: "integrations/threat-intel-feeds", label: "Threat intelligence feeds", omit: ["status", "ioc_count"] },
  { table: "misp_configurations", dir: "integrations/misp", label: "MISP connections" },
  { table: "data_export_hec", dir: "integrations/data-export-hec", label: "Data export (HEC)", nameFrom: ["index_name"] },
  { table: "data_export_otlp", dir: "integrations/data-export-otlp", label: "Data export (OTLP)" },
  { table: "data_export_webhooks", dir: "integrations/data-export-webhooks", label: "Data export (webhooks)" },
  { table: "federated_instances", dir: "integrations/federated-instances", label: "Federated search instances", omit: ["version"] },
  // ── Search and reporting ──
  { table: "saved_searches", dir: "search/saved-searches", label: "Saved searches", omit: ["run_count"] },
  { table: "saved_hunts", dir: "search/saved-hunts", label: "Saved hunts" },
  { table: "custom_dashboards", dir: "reporting/dashboards", label: "Custom dashboards" },
  { table: "report_templates", dir: "reporting/report-templates", label: "Report templates" },
  { table: "scheduled_reports", dir: "reporting/scheduled-reports", label: "Scheduled reports", omit: ["next_run_at"] },
  { table: "compliance_frameworks", dir: "reporting/compliance-frameworks", label: "Compliance frameworks" },
  // ── Settings ──
  { table: "retention_policies", dir: "settings/retention-policies", label: "Retention policies" },
  { table: "sla_configurations", dir: "settings/sla", label: "SLA configurations" },
  { table: "branding_configurations", dir: "settings/branding", label: "Branding", nameFrom: ["platform_name"] },
  { table: "custom_themes", dir: "settings/themes", label: "Themes" },
  { table: "tenant_session_policy", dir: "settings/session-policy", label: "Session policy", key: ["tenant_id"], omit: ["updated_by"] },
  { table: "roles", dir: "settings/roles", label: "Roles" },
  { table: "ip_access_rules", dir: "settings/ip-access-rules", label: "IP access rules", nameFrom: ["rule_type"] },
  { table: "log_storage_configs", dir: "settings/log-storage", label: "Log storage", nameFrom: ["storage_backend"],
    omit: ["connection_status", "connection_error_message", "estimated_storage_cost"] },
  { table: "entity_profiling_configs", dir: "settings/entity-profiling", label: "Entity profiling", nameFrom: ["entity_type"] },
  { table: "network_segments", dir: "settings/network-segments", label: "Network segments" },
  { table: "supply_chain_allowlist", dir: "settings/supply-chain-allowlist", label: "Supply chain allowlist", nameFrom: ["hostname"] },
  { table: "credential_monitoring_domains", dir: "settings/credential-monitoring-domains", label: "Credential monitoring domains", nameFrom: ["domain"],
    omit: ["is_verified", "verified_at", "next_check_at", "total_breaches_found", "total_credentials_exposed"] },
  { table: "honeypots", dir: "settings/honeypots", label: "Honeypots" },
  { table: "community_feed_config", dir: "settings/community-sharing", label: "Community sharing", omit: ["total_contributed", "total_received"] },
  // ── AI ──
  { table: "ai_models", dir: "ai/models", label: "AI models", omit: ["ori_instance_id", "ori_instance_status", "ori_estimated_cost"] },
  { table: "model_configurations", dir: "ai/model-configurations", label: "AI model configurations", nameFrom: ["model_id"] },
  { table: "ai_task_assignments", dir: "ai/task-assignments", label: "AI task assignments", nameFrom: ["task_type"] },
  { table: "ai_log_triage_configs", dir: "ai/log-triage", label: "AI log triage", nameFrom: ["triage_model_id"] },
  // ── Endpoint agents ──
  { table: "agent_groups", dir: "agents/groups", label: "Agent groups", omit: ["config_updated_at"] },
  { table: "agent_health_policies", dir: "agents/health-policies", label: "Agent health policies" },
  { table: "agent_query_packs", dir: "agents/query-packs", label: "Agent query packs" },
];

/**
 * Tenant-scoped tables that are deliberately NOT configuration, each with the
 * reason. The gate reads the live schema: a table in neither list fails it.
 */
export const NOT_CONFIGURATION: Readonly<Record<string, string>> = {
  // Identity and credentials — a Git remote must never hold these.
  users: "identity", api_keys: "credentials", scim_tokens: "credentials", webauthn_credentials: "credentials",
  sso_identity_links: "identity", user_tenant_grants: "identity", account_lockouts: "identity state", session_audit: "audit",
  agent_enrollment_tokens: "credentials", cluster_enrollment_tokens: "credentials", log_encryption_keys: "key material",
  agent_identities: "credentials", agent_principal_revocations: "identity state", agent_type_revocations: "identity state",
  push_subscriptions: "per-device credentials", log_agent_configs: "holds token hashes and per-agent runtime state",
  ori_configurations: "cloud provider credential and spend state", system_security: "lockdown state and an emergency unlock code",
  // Events, cases and everything the engines produce.
  security_logs: "event data", alerts: "event data", offenses: "case data", offense_notes: "case data", offense_artifacts: "case data",
  // Created only when INGEST_QUEUE_MODE=pg is on, so a database without them
  // never showed they were unclassified.
  ingest_queue: "event data in transit (INGEST_QUEUE_MODE=pg)", ingest_queue_dead: "event data that could not be stored, held for replay",
  offense_deletions: "audit", cases: "case data", case_activities: "case data", case_attachments: "case data", case_deletions: "audit",
  case_evidence: "case data", case_info_requests: "case data", case_processing_metrics: "metrics", case_ticket_links: "case data",
  note_attachments: "case data", ioc_entries: "threat data", ueba_anomalies: "engine output", ueba_user_profiles: "engine output",
  attack_chains: "engine output", attack_paths: "engine output", asset_risk_scores: "engine output", entity_profiles: "engine output",
  entity_sightings: "engine output", observed_values: "engine output", network_flows: "event data", network_assets: "discovered inventory",
  vulnerability_findings: "scan output", dark_web_mentions: "monitoring output", credential_breaches: "monitoring output",
  deception_events: "event data", login_events: "audit", security_audit_events: "audit", webhook_logs: "delivery log",
  user_notifications: "per-user inbox", uploaded_files: "file data", agent_artifacts: "collected evidence",
  hunt_results: "hunt output", threat_hunts: "investigation records, not settings", investigation_notebooks: "investigation records, not settings", purple_team_runs: "run records",
  supply_chain_risks: "scan output", supply_chain_scans: "scan output", zero_trust_assessments: "assessment output",
  detection_coverage_snapshots: "computed", federated_search_results: "query results", exql_learned_queries: "learned from use",
  reports: "generated documents", compliance_reports: "generated documents", compliance_report_runs: "run records",
  // Runtime and bookkeeping.
  agents: "enrolled endpoints, not settings", agent_actions: "action queue", agent_queries: "query runs", agent_query_batches: "query runs",
  agent_upgrade_rollouts: "rollout state", agent_upgrade_rollout_members: "rollout state", cluster_nodes: "cluster state",
  containment_leases: "active containment state", soar_held_actions: "decision records", playbook_executions: "run records", soar_playbook_executions: "run records",
  soar_actions: "action log", inference_jobs: "queue", ai_inference_events: "telemetry", ai_insights: "engine output",
  ai_dashboard_requests: "telemetry", ai_feedback_events: "feedback log", ai_improvement_recommendations: "engine output",
  ai_query_cache: "cache", ai_token_usage: "metering", ai_token_budget: "metering state", ai_model_user_access: "per-user grants",
  ai_task_user_access: "per-user grants", blade_anomaly_feedback: "feedback log", cost_metrics: "metrics", system_metrics: "metrics",
  soc_achievements: "metrics", soc_analyst_metrics: "metrics", soc_scored_actions: "metrics", threshold_buckets: "engine state",
  threshold_fired: "engine state", threshold_members: "engine state", log_rollup_hourly: "rollup", log_rollup_distinct_hourly: "rollup",
  log_object_references: "storage index", log_storage_buckets: "storage state", model_artifacts: "binary artifacts",
  ori_instances: "cloud instance state", onboarding_progress: "wizard state", demo_seed_ledger: "demo bookkeeping",
  tenant_content_seed: "seed bookkeeping", tenant_parent_links: "platform-level tenant hierarchy, set by the provider",
  correlation_rule_versions: "history; Git is the history here", data_sources: "topology view with live status",
  data_source_connections: "topology view with live status", reference_set_entries: "written inside its reference set",
  // Created at runtime by the module that owns them (not in shared/schema.ts).
  correlation_rules_changes: "engine bookkeeping: one row per statement that changed a rule",
  capacity_history: "engine output: each node's hourly capacity figures, for the growth trend",
  content_pack_trusted_signers: "public keys an admin chose to trust for content packs; kept beside the tenant, not in the snapshot",
  ingest_ledger: "ingest accounting", ingest_refusals: "ingest accounting", source_clock: "engine output", rule_retro: "engine output",
  alert_creation: "tamper-evidence records", alert_seals: "tamper-evidence records",
  source_clock_correction: "a correction to one device's measured clock error; it is re-applied from the card, not restored",
  community_shares: "shared threat data", breach_likelihood_scores: "engine output", backup_records: "run records",
  breach_assessments: "assessment output", investigation_reports: "generated reports", correlation_outbox: "queue", correlation_outbox_dead: "queue",
  eps_counters: "metrics", source_hourly: "rollup", threat_hourly: "rollup",
  sso_configs: "identity provider settings and credentials — not exported until each column has been reviewed",
  ai_agent_decisions: "agent run log", ai_agent_tokens: "credentials", ai_agent_instances: "runtime state", ai_agent_revocations: "identity state",
  config_git_backups: "this feature's own settings, which hold its credential", config_git_backup_runs: "this feature's run log",
};

// Columns every table drops: rewritten by the running system, not by a person.
const VOLATILE = /^(updated_at|last_[a-z0-9_]+|[a-z0-9_]*_count|cached_[a-z0-9_]+|[a-z0-9_]+_total)$/;

// A key that names a secret, compared with separators removed and lower-cased
// so api_key, apiKey, API-Key and X-Api-Key are one spelling.
const SECRET_KEY = /(password|passwd|secret|token|apikey|credential|privatekey|authorization|authentication|unlockcode|cookie|bearer|signingkey|accesskey|accountkey|sharedkey|connectionstring|verificationcode|passphrase|sessionid)/;
// …and the keys that contain one of those words without holding a secret.
const NOT_SECRET_KEY = /(tokens(per|$)|^costpertoken$|^maxtokens|^mintokens|tokenbudget|tokenlimit|tokenprefix$|token(issued|expires|lastused|revoked)at$|(credential|secret|token)(s)?id$|^authenticationtype$|^authmethod$|^requires?(password|token|mfa)|^allowbackupcodes$|passwordpolicy|passwordminlength)/;

const CIPHERTEXT = /^[0-9a-f]{32}:[0-9a-f]{24}:[0-9a-f]{32}:[0-9a-f]+(?::a1)?$/; // server/security.ts encryptField (bound or not)
const PRIVATE_KEY = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;
// Hosts whose URL is itself the credential: whoever holds it can post.
const BEARER_URL_HOST = /(^|\.)(hooks\.slack\.com|discord(app)?\.com|webhook\.office\.com|outlook\.office\.com|outlook\.office365\.com|api\.telegram\.org|chat\.googleapis\.com|events\.pagerduty\.com|hooks\.zapier\.com|maker\.ifttt\.com|logic\.azure\.com)$/i;

/**
 * Columns of configuration tables whose NAME looks like a secret and which were
 * read and found not to be one (a limit, an id that points at a credential
 * stored elsewhere, a masked display value). Both gates check every real column
 * against the rule and this list, so a new secret-looking column that the rule
 * misses fails until someone reads it.
 */
export const REVIEWED_NOT_SECRET_COLUMNS: ReadonlySet<string> = new Set([
  "max_tokens", "max_tokens_per_log", "max_context_tokens", "cost_per_token", "credential_id", "credential_secret_id",
  "auth_method", "auth_credential_id", "token_prefix", "key_rotation_days", "gcp_service_account_hash",
  "aws_access_key_id_masked", "azure_client_id_masked", "api_key_lookup",
]);

const normKey = (k: string) => k.toLowerCase().replace(/[^a-z0-9]/g, "");

/** True when a key names a secret. Exported for the gate that runs it over every real column. */
export function isSecretKey(key: string): boolean {
  const k = normKey(key);
  return SECRET_KEY.test(k) && !NOT_SECRET_KEY.test(k);
}

function redactString(s: string, count: () => void): string {
  if (CIPHERTEXT.test(s) || PRIVATE_KEY.test(s)) { count(); return REDACTED; }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s) && s.length <= 4096 && !/\s/.test(s)) {
    let u: URL;
    try { u = new URL(s); } catch { return s; }
    if (BEARER_URL_HOST.test(u.hostname)) { count(); return REDACTED; }
    let changed = false;
    if (u.username || u.password) { u.username = ""; u.password = ""; changed = true; }
    for (const name of [...u.searchParams.keys()]) {
      if (isSecretKey(name) || /^(key|sig|signature|code)$/i.test(name)) { u.searchParams.set(name, "REDACTED"); changed = true; }
    }
    if (changed) { count(); return u.toString(); }
  }
  return s;
}

/**
 * A value with every secret replaced. `count` is called once per replacement,
 * so a run can report how many it made.
 */
export function redactSecrets(value: unknown, key: string | null, count: () => void): unknown {
  if (value === null || value === undefined) return value ?? null;
  if (key !== null && isSecretKey(key)) {
    // An empty or absent secret is not a secret, and a flag is not one either.
    if (value === "" || typeof value === "boolean") return value;
    if (Array.isArray(value) && value.length === 0) return value;
    if (typeof value === "object" && !Array.isArray(value) && Object.keys(value as object).length === 0) return value;
    count();
    return REDACTED;
  }
  if (typeof value === "string") return redactString(value, count);
  if (Array.isArray(value)) return value.map((v) => redactSecrets(v, null, count));
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = redactSecrets(v, k, count);
    return out;
  }
  return value;
}

/** Stable JSON: keys sorted at every depth, two-space indent, one trailing newline. */
export function canonicalJson(value: unknown): string {
  const sort = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(sort);
    if (v && typeof v === "object") {
      const o: Record<string, unknown> = {};
      for (const k of Object.keys(v as object).sort()) o[k] = sort((v as Record<string, unknown>)[k]);
      return o;
    }
    return v;
  };
  return JSON.stringify(sort(value), null, 2) + "\n";
}

/** A lower-case, hyphenated name safe as one path segment. */
export function slug(s: unknown, max = 60): string {
  const out = String(s ?? "").normalize("NFKD").replace(/[̀-ͯ]/g, "").toLowerCase()
    .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, max).replace(/-+$/g, "");
  return out || "unnamed";
}

// An id as one path segment. Ids are UUIDs or short strings; anything else is
// made safe rather than trusted — this becomes a file name on someone's disk.
function rawId(parts: unknown[]): string {
  return parts.map((p) => String(p ?? "")).join("_");
}
function idSegment(parts: unknown[]): string {
  const safe = rawId(parts).replace(/[^A-Za-z0-9_-]/g, "-").replace(/^-+/, "").slice(0, 80);
  return safe || "row";
}
// Making an id safe is lossy: `CORP\jdoe` and `CORP/jdoe`, or `john.doe` and
// `john-doe`, become the same segment, and the second object's file used to
// overwrite the first while the manifest still counted both — a backup that
// silently held one of them. Where two objects of a set would get the same
// file, each one whose id was CHANGED by sanitising gets a short hash of its
// raw id appended. An id that was already safe never changes name, so an
// existing backup's files stay where they are and its next diff stays quiet.
function idHash(parts: unknown[]): string {
  return createHash("sha256").update(rawId(parts)).digest("hex").slice(0, 10);
}

function cleanRow(row: Record<string, unknown>, omit: ReadonlySet<string>, count: () => void): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(row)) {
    if (k === "tenant_id" || VOLATILE.test(k) || omit.has(k)) continue;
    out[k] = redactSecrets(v, k, count);
  }
  return out;
}

export interface SnapshotSetInput {
  set: ConfigSet;
  rows: Record<string, unknown>[];
  /** Child rows by child table name. */
  children?: Record<string, Record<string, unknown>[]>;
  /** True when the reader stopped at its row cap. */
  truncated?: boolean;
}

export interface SnapshotInput {
  tenant: { id: string; name: string | null; settings?: Record<string, unknown> | null };
  exsiemVersion: string;
  sets: SnapshotSetInput[];
}

export interface Snapshot {
  /** Path (forward slashes, relative to the backup root) → file text. */
  files: Map<string, string>;
  /** Objects written, by set directory. */
  counts: Record<string, number>;
  redactions: number;
  /** Set directories whose reader hit its cap — the backup is incomplete there, and says so. */
  truncated: string[];
}

const cmp = (a: unknown, b: unknown) => {
  const [x, y] = [a ?? "", b ?? ""];
  if (typeof x === "number" && typeof y === "number") return x - y;
  return String(x) < String(y) ? -1 : String(x) > String(y) ? 1 : 0;
};

export function buildSnapshot(input: SnapshotInput): Snapshot {
  const files = new Map<string, string>();
  const counts: Record<string, number> = {};
  const truncated: string[] = [];
  let redactions = 0;
  const count = () => { redactions++; };

  for (const { set, rows, children, truncated: cut } of input.sets) {
    if (cut) truncated.push(set.dir);
    const omit = new Set(set.omit ?? []);
    const keyCols = set.key ?? ["id"];
    const sorted = [...rows].sort((a, b) =>
      cmp(idSegment(keyCols.map((c) => a[c])), idSegment(keyCols.map((c) => b[c])))
      || cmp(rawId(keyCols.map((c) => a[c])), rawId(keyCols.map((c) => b[c]))));
    counts[set.dir] = sorted.length;
    const fileOf = (row: Record<string, unknown>, hashed: boolean): string => {
      const nameCol = (set.nameFrom ?? NAMES).find((c) => typeof row[c] === "string" && row[c] !== "");
      const key = keyCols.map((c) => row[c]);
      const idPart = idSegment(key) + (hashed ? `-${idHash(key)}` : "");
      // A session policy has one row per tenant and its key IS the tenant: one fixed name.
      return keyCols.length === 1 && keyCols[0] === "tenant_id"
        ? "settings.json"
        : `${nameCol ? slug(row[nameCol]) + "--" : ""}${idPart}.json`;
    };
    const plainUses = new Map<string, number>();
    for (const row of sorted) { const f = fileOf(row, false); plainUses.set(f, (plainUses.get(f) ?? 0) + 1); }
    const written = new Set<string>();
    for (const row of sorted) {
      const body = cleanRow(row, omit, count);
      for (const child of set.children ?? []) {
        const mine = (children?.[child.table] ?? []).filter((c) => String(c[child.fk]) === String(row.id));
        mine.sort((a, b) => { for (const col of child.orderBy) { const d = cmp(a[col], b[col]); if (d) return d; } return 0; });
        const childOmit = new Set([child.fk, ...(child.omit ?? [])]);
        body[child.as] = child.only
          ? mine.map((c) => redactSecrets(c[child.only!], child.only!, count))
          : mine.map((c) => cleanRow(c, childOmit, count));
      }
      const key = keyCols.map((c) => row[c]);
      let file = fileOf(row, false);
      const changed = idSegment(key) !== rawId(key);
      if ((plainUses.get(file) ?? 0) > 1 && changed) file = fileOf(row, true);
      // Last resort (two already-safe ids cannot collide, but a name can make
      // them): never let a later object overwrite an earlier one.
      if (written.has(file)) file = fileOf(row, true);
      written.add(file);
      files.set(`${set.dir}/${file}`, canonicalJson(body));
    }
  }

  if (input.tenant.settings) {
    files.set("tenant.json", canonicalJson(cleanRow(input.tenant.settings, new Set(TENANT_OMIT), count)));
  }
  files.set("manifest.json", canonicalJson({
    format: SNAPSHOT_FORMAT,
    product: "ExSIEM",
    exsiemVersion: input.exsiemVersion,
    tenant: { id: input.tenant.id, name: input.tenant.name },
    objects: counts,
    incomplete: truncated,
  }));
  files.set("README.md", SNAPSHOT_README);
  return { files, counts, redactions, truncated };
}

/** Columns of the tenant's own row that are identifiers of other systems or credential material. */
export const TENANT_OMIT = ["id", "bindplane_agent_id", "fluentbit_agent_id", "forwarder_secret_hash", "forwarder_secret_set_at", "forwarder_legacy_until"];

export const SNAPSHOT_README = `# ExSIEM configuration backup

Written by ExSIEM. Each commit is the configuration of one tenant at the time of
the commit; \`git log -p\` on a file is the history of that one object.

- One JSON file per object, keys sorted, under a directory per kind
  (\`detection/correlation-rules\`, \`response/soar-playbooks\`, \`settings/…\`).
- \`manifest.json\` names the tenant, the ExSIEM version and how many objects of
  each kind were written. A kind listed under \`incomplete\` hit the reader's
  row cap and is not all here.
- **Secrets are not in this repository.** Passwords, API keys, tokens, webhook
  URLs that act as credentials and private keys are replaced by
  \`${REDACTED}\`. After restoring an object that needs one, enter the secret
  again in ExSIEM.
- Counters and "last run" fields are left out, so a commit means somebody
  changed something.

Files in this directory are rewritten on every backup. Edits made here are
overwritten by the next one.
`;
