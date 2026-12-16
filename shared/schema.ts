import { sql } from "drizzle-orm";
import { pgTable, text, varchar, timestamp, jsonb, integer, bigint, bigserial, serial, decimal, boolean, real, index, uniqueIndex, customType, primaryKey, foreignKey } from "drizzle-orm/pg-core";

// Postgres BYTEA column mapped to Node Buffer — used by the HLL distinct
// rollup table. Lives at module top so the schema export below can reference
// it the same way Drizzle's built-in column factories are used.
const bytea = customType<{ data: Buffer; driverData: Buffer }>({
  dataType() { return "bytea"; },
});
import { createInsertSchema } from "drizzle-zod";
import { z } from "zod";
import { partialForPatch } from "./zodPatch";
import { AI_TASK_TYPES, type AiTaskType, NETWORK_ASSET_TYPES, NETWORK_ASSET_CRITICALITIES, NETWORK_ASSET_STATUSES } from "./vocabularies";
export { partialForPatch };
import { isIpOrCidr, isCidr, blankToUndefined, IP_OR_CIDR_MESSAGE, CIDR_MESSAGE } from "./netAddress";
import { DEFAULT_HOT_RETENTION_HOURS, DEFAULT_WARM_RETENTION_DAYS } from "./tierDefaults";

// Canonical "default" tenant. ExSIEM works as a single organization out of the
// box: until real tenants are created, all data that arrives without an
// explicit tenant (the demo seeder, ungated ingestion, a superadmin/unassigned
// user's writes) lands here, and superadmins / users without an assigned tenant
// view this tenant — so everything is visible everywhere without any tenant
// setup. Multi-tenant isolation becomes meaningful only once you create tenants.
export const DEFAULT_TENANT_ID = "default";

export const tenants = pgTable("tenants", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(),
  // Legacy forwarder IDENTIFIERS. Not secrets — see forwarderSecretHash.
  //
  // These used to be the entire credential for POST /api/bindplane/logs/:agentId
  // and /api/fluentbit/logs/:agentId: the handlers validated the UUID's shape and
  // looked up the tenant that owned it, so anyone who could read a tenant row
  // could forge events into that tenant's evidence store. A path-borne bearer
  // credential also leaks through reverse-proxy access logs, browser history,
  // screenshots, support bundles and pasted configuration — disclosure, not
  // guessing, was always the threat.
  bindplaneAgentId: text("bindplane_agent_id").unique(),
  fluentbitAgentId: text("fluentbit_agent_id").unique(),
  // SHA-256 of the tenant's forwarder secret, presented by the collector as
  // X-API-Key or `Authorization: Bearer`. Only the hash is stored; the raw value
  // is shown once at generation and never again.
  //
  // NULL means no secret has been set yet. That used to be an open-ended
  // deprecation window — identifier-only ingest, indefinitely, with a warning —
  // and the 2.1313.0 audit rated it a release blocker (H-02): a leaked path
  // identifier was enough to inject events into a tenant. A tenant with no
  // secret is now REFUSED unless it holds a dated legacy window (below).
  // Setting a secret makes it required for that tenant from the next request;
  // EXSIEM_REQUIRE_FORWARDER_SECRET=true refuses every unconfigured tenant at
  // once, windows included.
  forwarderSecretHash: text("forwarder_secret_hash"),
  forwarderSecretSetAt: timestamp("forwarder_secret_set_at"),
  // The one sanctioned exception, and it expires: until this instant a tenant
  // with no secret still ingests on the identifier alone (warned hourly, listed
  // in the superadmin inventory). Granted for at most 90 days by
  // POST /api/tenants/:id/forwarder-legacy-window, never extended silently.
  // migrations/0034 grants 30 days to tenants that already exist at upgrade
  // time, so the upgrade itself does not stop a deployed collector; a tenant
  // created afterwards gets none.
  forwarderLegacyUntil: timestamp("forwarder_legacy_until"),
  contactEmail: text("contact_email").notNull(),
  alertThreshold: text("alert_threshold").notNull().default("high"), // critical, high, medium, low
  emailEnabled: boolean("email_enabled").default(true),
  autoOffenseThreshold: real("auto_offense_threshold").notNull().default(8.0), // 1-10 scale for automatic offense creation
  mfaRequired: boolean("mfa_required").default(false),
  // Org policy: whether users may generate one-time MFA backup/recovery codes.
  // Default true (backup codes allowed). When false, enrollment issues none and the
  // regenerate endpoint is refused (FEAT-005).
  allowBackupCodes: boolean("allow_backup_codes").default(true),
  // Per-tenant API quota in requests/minute. NULL → use TENANT_DEFAULT_QUOTA
  // env (default 1000/min). 0 → unlimited (trusted internal). Enforced by
  // tenantQuotaMiddleware on every /api request after tenant resolution.
  apiQuotaPerMinute: integer("api_quota_per_minute"),
  createdAt: timestamp("created_at").defaultNow(),
});

// Session storage table for authentication
export const sessions = pgTable(
  "sessions",
  {
    sid: varchar("sid").primaryKey(),
    sess: jsonb("sess").notNull(),
    expire: timestamp("expire").notNull(),
  },
  (table) => [index("IDX_session_expire").on(table.expire)],
);

// Custom roles for fine-grained access control
export const roles = pgTable("roles", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  // Role NAME is unique PER TENANT, not globally. A global unique on `name` made
  // seedDefaultRoles' onConflictDoNothing seed the built-in admin/analyst/viewer
  // roles for the FIRST tenant only — every later tenant's inserts collided on the
  // global constraint and were dropped, leaving their roles table empty (so
  // /api/roles returned []). seedDefaultRoles runs a runtime migration to swap the
  // legacy roles_name_unique for this composite.
  name: text("name").notNull(),
  displayName: text("display_name").notNull(),
  description: text("description"),
  permissions: jsonb("permissions").notNull(), // Array of permission strings
  isSystemRole: boolean("is_system_role").default(false), // Built-in roles vs custom
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  uniqueIndex("roles_name_tenant_uniq").on(table.name, table.tenantId),
]);

// System security configuration and lockdown control
export const systemSecurity = pgTable("system_security", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  isLocked: boolean("is_locked").default(false).notNull(),
  lockdownEnabledAt: timestamp("lockdown_enabled_at"),
  lockdownEnabledBy: varchar("lockdown_enabled_by").references(() => users.id),
  allowSelfDeletion: boolean("allow_self_deletion").default(false).notNull(),
  maintenanceMode: boolean("maintenance_mode").default(false).notNull(),
  maintenanceMessage: text("maintenance_message"),
  allowedOperations: jsonb("allowed_operations").default('["health_check", "login"]'), // Operations allowed during lockdown
  emergencyUnlockCode: text("emergency_unlock_code"), // Encrypted emergency code
  maxFailedUnlockAttempts: integer("max_failed_unlock_attempts").default(5),
  failedUnlockAttempts: integer("failed_unlock_attempts").default(0),
  lockdownUntil: timestamp("lockdown_until"), // Auto-unlock time
  securityAuditRequired: boolean("security_audit_required").default(false),
  lastSecurityAudit: timestamp("last_security_audit"),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// Global retention policies for artifacts, offenses, and logs
export const retentionPolicies = pgTable("retention_policies", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(),
  description: text("description"),
  isDefault: boolean("is_default").default(false),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  iocRetentionDays: integer("ioc_retention_days").default(90),
  offenseRetentionDays: integer("offense_retention_days").default(365),
  logRetentionDays: integer("log_retention_days").default(90),
  // Storage tiering durations (Splunk-like hot/warm/cold/frozen)
  hotRetentionHours: integer("hot_retention_hours").default(DEFAULT_HOT_RETENTION_HOURS),   // Hot: the first 7 days (shared/tierDefaults.ts)
  warmRetentionDays: integer("warm_retention_days").default(DEFAULT_WARM_RETENTION_DAYS),   // An AGE: cold once older than 37 days — 7 hot + 30 warm
  coldRetentionDays: integer("cold_retention_days").default(180),      // Cold: 6 months (object storage, compressed)
  frozenRetentionDays: integer("frozen_retention_days").default(0),    // Frozen: 0=unlimited (object storage, max compression)
  alertRetentionDays: integer("alert_retention_days").default(180),
  reportRetentionDays: integer("report_retention_days").default(730),
  aiInsightRetentionDays: integer("ai_insight_retention_days").default(365),
  autoDeleteEnabled: boolean("auto_delete_enabled").default(false),
  complianceMode: text("compliance_mode"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
  createdBy: varchar("created_by"),
}, (table) => [
  index("idx_retention_policies_tenant").on(table.tenantId),
  index("idx_retention_policies_default").on(table.isDefault),
]);

export const insertRetentionPolicySchema = createInsertSchema(retentionPolicies).omit({ id: true, createdAt: true, updatedAt: true });
export type InsertRetentionPolicy = z.infer<typeof insertRetentionPolicySchema>;
export type RetentionPolicy = typeof retentionPolicies.$inferSelect;

// Custom log parser definitions (user-created regex-based parsers, like QRadar DSM Editor)
export const customParsers = pgTable("custom_parsers", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  name: text("name").notNull(),                   // "Cisco Firepower Custom" or "My App Logs"
  description: text("description"),
  isEnabled: boolean("is_enabled").default(true),
  priority: integer("priority").default(100),      // Lower = tried first. Built-in = 1000.

  // Detection: how to know if a log line belongs to this parser
  detectRegex: text("detect_regex").notNull(),     // Regex that must match for this parser to be used
  detectContains: text("detect_contains"),         // Simple string-contains check (faster than regex, optional)

  // Field extraction rules: array of { field, regex, group?, default? }
  fieldRules: jsonb("field_rules").notNull(),      // Array of FieldExtractionRule[]

  // Default values for fields not extracted
  defaultSource: text("default_source"),           // e.g., "my-firewall"
  defaultCategory: text("default_category"),       // e.g., "firewall"
  defaultLevel: text("default_level", { enum: ["error", "warn", "info", "debug"] }).default("info"),

  // Timestamp parsing
  timestampField: text("timestamp_field"),         // Which extracted field contains the timestamp
  timestampFormat: text("timestamp_format"),       // Optional: strftime-style format hint

  // Override: if set, replaces a built-in parser instead of adding a new one
  overridesBuiltIn: text("overrides_built_in"),    // e.g., "fortigate" to replace the built-in Fortinet parser

  // Policy propagation (tenant hierarchy, phase 2b). A tenant-owned parser with
  // appliesToChildren is compiled ONCE and placed in the bucket of every tenant
  // below its owner whose link path has policy propagation on at every link —
  // the same compiled object, never a copy. A NULL-tenant parser is already
  // global to every tenant; the flags mean nothing on it. childMayDisable lets
  // a child opt out (tenant_content_opt_outs, content_type "custom_parser").
  appliesToChildren: boolean("applies_to_children").notNull().default(false),
  childMayDisable: boolean("child_may_disable").notNull().default(false),

  // Stats
  matchCount: integer("match_count").default(0),
  lastMatchAt: timestamp("last_match_at"),
  errorCount: integer("error_count").default(0),
  lastError: text("last_error"),

  // Metadata
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  // idx_custom_parsers_tenant removed: strict prefix of idx_custom_parsers_tenant_enabled. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_custom_parsers_enabled").on(table.isEnabled),
  index("idx_custom_parsers_priority").on(table.priority),
]);

export const insertCustomParserSchema = createInsertSchema(customParsers).omit({ id: true, createdAt: true, updatedAt: true, matchCount: true, lastMatchAt: true, errorCount: true, lastError: true });
export type InsertCustomParser = z.infer<typeof insertCustomParserSchema>;
export type CustomParser = typeof customParsers.$inferSelect;

// ── Log Gate Rules — tenant-configurable keep/drop patterns ──────────────────
// Analysts can add their own noise-suppression or force-keep rules that
// run in the gate before any log reaches the database.
export const gateRules = pgTable("gate_rules", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  description: text("description"),
  type: text("type", { enum: ["drop", "keep"] }).notNull(), // "drop" = suppress noise, "keep" = always store
  pattern: text("pattern").notNull(),     // Regex pattern applied to the raw log line
  source: text("source"),                 // Optional: restrict to logs from this source
  category: text("category"),             // Optional: restrict to this category
  isEnabled: boolean("is_enabled").default(true),
  priority: integer("priority").default(100), // Lower = evaluated first
  matchCount: integer("match_count").default(0),
  lastMatchAt: timestamp("last_match_at"),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_gate_rules_tenant").on(table.tenantId),
  index("idx_gate_rules_enabled").on(table.isEnabled),
  index("idx_gate_rules_type").on(table.type),
  index("idx_gate_rules_priority").on(table.priority),
]);

export const insertGateRuleSchema = createInsertSchema(gateRules).omit({ id: true, createdAt: true, updatedAt: true, matchCount: true, lastMatchAt: true });
export type InsertGateRule = z.infer<typeof insertGateRuleSchema>;
export type GateRule = typeof gateRules.$inferSelect;

// User storage table for analyst authentication
export const users = pgTable("users", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  email: varchar("email").unique(),
  firstName: varchar("first_name"),
  lastName: varchar("last_name"),
  companyName: varchar("company_name"),
  profileImageUrl: varchar("profile_image_url"),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  roleId: varchar("role_id").references(() => roles.id),
  passwordHash: text("password_hash"),
  role: text("role").default("analyst"),
  // Account enablement. An admin "deactivating" a user (isActive=false) must
  // actually block login — every auth entrypoint fails closed on `=== false`.
  isActive: boolean("is_active").notNull().default(true),
  mfaEnabled: boolean("mfa_enabled").default(false),
  mfaSecret: text("mfa_secret"),
  backupCodes: text("backup_codes").array(),
  lastLoginAt: timestamp("last_login_at"),
  loginAttempts: integer("login_attempts").default(0),
  lockedUntil: timestamp("locked_until"),
  eulaAcceptedAt: timestamp("eula_accepted_at"),
  eulaVersion: varchar("eula_version", { length: 20 }),
  // SCIM 2.0 provisioning (server/scimRoutes.ts). `scimManaged` marks a row an
  // IdP created, or took over, through /scim/v2 — the account's lifecycle is
  // then the IdP's, and it was created with NO password (SSO or a reset only).
  // `scimExternalId` is the IdP's own identifier for the user; Okta and Entra
  // send it as `externalId` and later look the user up by it. Both columns are
  // also added at boot by ensureScimSchema() so an upgraded install has them.
  scimManaged: boolean("scim_managed").notNull().default(false),
  scimExternalId: text("scim_external_id"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_users_tenant").on(table.tenantId),
  // No email index: users.email carries the users_email_unique constraint,
  // whose own btree serves every email lookup. A plain idx_users_email
  // duplicated it column for column (dropped by migrations/0035).
]);

// SSO identity links — the durable binding between an IdP identity and an
// ExSIEM account. (config_id, subject) is the IdP-side identity: config_id is
// the sso_configs row (or "env:saml" / "env:oidc" for the process-wide env
// configuration) and subject is the SAML NameID / OIDC `sub`. Once a link
// exists, a login through that config binds to the linked user BY SUBJECT and
// never by email again — an email edited at the IdP can no longer be pointed at
// a different account (review D-06). Created by the login path; also created at
// boot in server/index.ts for installs that predate it.
export const ssoIdentityLinks = pgTable("sso_identity_links", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  configId: text("config_id").notNull(),
  tenantId: varchar("tenant_id").notNull(),
  protocol: text("protocol").notNull(),
  subject: text("subject").notNull(),
  userId: varchar("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  createdAt: timestamp("created_at").defaultNow(),
  lastLoginAt: timestamp("last_login_at"),
}, (table) => [
  uniqueIndex("sso_identity_links_config_subject_uniq").on(table.configId, table.subject),
  index("sso_identity_links_user_idx").on(table.userId),
]);

// WebAuthn / passkey credentials (server/passkeys.ts).
//
// One row per authenticator a user has registered. A passkey is a key pair the
// authenticator holds; ExSIEM stores only the PUBLIC half, so this table is not
// a credential store in the sense a password hash table is — nothing here can be
// replayed, and a full dump of it authenticates nobody.
//
// `credentialId` is the authenticator's own handle, unique across the whole
// install: a discoverable ("resident") credential is presented WITHOUT a
// username, so the credential id is what resolves the account, and two users
// could not be allowed to claim the same one.
//
// `counter` is the authenticator's signature counter. An authenticator that
// implements it increments on every assertion; a counter that goes BACKWARDS
// means two things are signing with the same key, i.e. the credential has been
// cloned. Stored so that can be detected (server/passkeys.ts refuses it). Many
// platform authenticators — Touch ID, Windows Hello, iCloud Keychain — always
// send 0, which is not a regression and is not treated as one.
//
// `backedUp` records whether the credential is synced to the vendor's cloud
// (an iCloud/Google-synced passkey), because an administrator deciding whether a
// passkey may stand alone as a factor needs to know that it exists on more than
// the one device that registered it.
export const webauthnCredentials = pgTable("webauthn_credentials", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  tenantId: varchar("tenant_id"),
  credentialId: text("credential_id").notNull(),
  publicKey: text("public_key").notNull(),          // base64url COSE key
  counter: integer("counter").notNull().default(0),
  transports: jsonb("transports").$type<string[]>().default(sql`'[]'::jsonb`),
  deviceType: text("device_type"),                   // 'singleDevice' | 'multiDevice'
  backedUp: boolean("backed_up").notNull().default(false),
  name: text("name"),                                // operator-supplied label
  createdAt: timestamp("created_at").defaultNow(),
  lastUsedAt: timestamp("last_used_at"),
}, (table) => [
  uniqueIndex("webauthn_credentials_credential_id_uniq").on(table.credentialId),
  index("webauthn_credentials_user_idx").on(table.userId),
]);
export type WebauthnCredential = typeof webauthnCredentials.$inferSelect;

// Personal inbox — one row per thing that happened TO a user: a case or an
// offense assigned to them, an answer to an information request they raised,
// a case of theirs about to breach (or breaching) its SLA. Written by
// server/userNotifications.ts from the real write paths and read by the
// top-bar bell (GET /api/me/notifications). Rows are scoped by user_id: a
// notification follows the person, not the tenant view they happen to be
// looking at; tenant_id records which tenant's record it is about and lets a
// tenant delete take its rows with it.
//
// dedupe_key is what stops one event notifying twice. The producer names the
// event (`case-assigned:<caseId>` for the assignee) and the unique index
// refuses a second row for it; a producer that re-raises resurfaces the
// existing row as unread instead of inserting another. Also created at boot by
// ensureUserNotificationsSchema() and by migrations/0037 on a managed upgrade,
// with the same column and index names so db:push has nothing to add or drop.
export const userNotifications = pgTable("user_notifications", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  userId: varchar("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  // case_assigned | offense_assigned | info_request_answered | case_sla_warning | case_sla_breached
  kind: text("kind").notNull(),
  title: text("title").notNull(),
  body: text("body"),
  href: text("href"),
  dedupeKey: text("dedupe_key").notNull(),
  readAt: timestamp("read_at"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
}, (table) => [
  uniqueIndex("user_notifications_user_dedupe_uniq").on(table.userId, table.dedupeKey),
  index("idx_user_notifications_user_created").on(table.userId, table.createdAt),
]);
export type UserNotification = typeof userNotifications.$inferSelect;

// NVD product cache — the persistent copy of the CVE data the installed-software
// matcher reads (server/nvdFeed.ts), one row per product in its curated CPE map
// and nothing else, so the rest of NVD is never mirrored. Written by
// server/nvdStore.ts: after a read from NVD, by the background refresher, and by
// importNvdProductDocs for an air-gapped manager. Read before the network, and
// served (labelled stale) when NVD cannot be reached or EXSIEM_OFFLINE=true.
//
// GLOBAL on purpose: NVD is public data and every tenant matches against the
// same documents, so there is no tenant_id and no foreign key to tenants.
// product_key is `vendor:product` (the matcher's own cache key); source is
// 'network' | 'import'; fetched_at is when the DATA was read from NVD, which an
// import preserves from its source machine. Also created at boot by
// ensureNvdProductCacheSchema() and by migrations/0039 on a managed upgrade, with
// the same column and constraint names so db:push has nothing to add or drop.
export const nvdProductCache = pgTable("nvd_product_cache", {
  productKey: text("product_key").primaryKey(),
  doc: jsonb("doc").notNull(),
  fetchedAt: timestamp("fetched_at").notNull(),
  cveCount: integer("cve_count").notNull(),
  pages: integer("pages").notNull(),
  source: text("source").notNull(),
});
export type NvdProductCacheRow = typeof nvdProductCache.$inferSelect;

// Local OSV mirror (server/osvMirrorStore.ts, osvMirrorSync.ts, osvMirrorLookup.ts).
// The distribution advisories OSV publishes, kept on the manager so a Linux
// host's scan is answered from this database instead of one api.osv.dev call
// per package. GLOBAL tables, not tenant data: an advisory is public and the
// same for every tenant, exactly like the parser and rule catalogues.
//
//   osv_mirror_advisories  one row per advisory that has at least one entry for a
//                          mirrored ecosystem (CVE ids, severity, a short excerpt)
//   osv_mirror_affected    one row per (advisory, ecosystem, package): the
//                          ECOSYSTEM version ranges, or the explicit version list
//                          when the record carries no range
//   osv_mirror_state       one row per downloaded archive: when it was last
//                          synced, the newest advisory seen (the delta watermark),
//                          and the last failure
//
// Also created at boot by ensureOsvMirrorSchema() and by migrations/0038 on a
// managed upgrade, with the same column, index and constraint names so db:push
// has nothing to add or drop.
export const osvMirrorAdvisories = pgTable("osv_mirror_advisories", {
  id: text("id").notNull(),
  archive: text("archive").notNull(),
  modified: timestamp("modified").notNull(),
  summary: text("summary"),
  details: text("details"),
  cveIds: text("cve_ids").array().notNull().default(sql`'{}'::text[]`),
  severity: jsonb("severity"),
  dbSeverity: text("db_severity"),
}, (table) => [
  // (archive, id), not id: OSV's SUSE and openSUSE buckets publish the same records.
  //
  // Declared the way the database has it: (archive, id), the order the SQL
  // creators (migrations/0038 and ensureOsvMirrorSchema) give the key. drizzle-kit
  // push reads a composite key's columns back with a query that has no ORDER BY,
  // so the order is whatever the plan gives — table order on PostgreSQL 16, the
  // reverse on 18 with the full schema — and whichever order was written here
  // read as a changed key on one of them: DROP CONSTRAINT (refused —
  // osv_mirror_affected_advisory_fk depends on the index), error printed, the
  // rest of the push skipped. drizzle.config.ts now orders that read-back by key
  // position (tools/lib/drizzle-kit-readback.cjs), so the truth is what matches.
  // Held by tests/composite-keys-survive-a-repeat-push.test.ts.
  primaryKey({ name: "osv_mirror_advisories_archive_id_pk", columns: [table.archive, table.id] }),
  index("osv_mirror_advisories_archive_modified_idx").on(table.archive, table.modified),
  index("osv_mirror_advisories_id_idx").on(table.id),
]);

export const osvMirrorAffected = pgTable("osv_mirror_affected", {
  id: bigserial("id", { mode: "number" }).primaryKey(),
  archive: text("archive").notNull(),
  advisoryId: text("advisory_id").notNull(),
  ecosystem: text("ecosystem").notNull(),
  packageName: text("package_name").notNull(),
  ranges: jsonb("ranges").notNull(),
  versions: jsonb("versions"),
}, (table) => [
  foreignKey({ name: "osv_mirror_affected_advisory_fk", columns: [table.archive, table.advisoryId], foreignColumns: [osvMirrorAdvisories.archive, osvMirrorAdvisories.id] }).onDelete("cascade"),
  index("osv_mirror_affected_pkg_idx").on(table.packageName, table.ecosystem),
  index("osv_mirror_affected_advisory_idx").on(table.archive, table.advisoryId),
]);

export const osvMirrorState = pgTable("osv_mirror_state", {
  archive: text("archive").primaryKey(),
  syncedAt: timestamp("synced_at"),
  attemptedAt: timestamp("attempted_at"),
  watermark: timestamp("watermark"),
  mode: text("mode"),
  prefixes: text("prefixes").array().notNull().default(sql`'{}'::text[]`),
  advisoryCount: integer("advisory_count").notNull().default(0),
  affectedCount: integer("affected_count").notNull().default(0),
  lastError: text("last_error"),
  upstreamModified: text("upstream_modified"),
  // server/osvMirrorStore.ts TRIM_REVISION the stored rows were trimmed under.
  trimRevision: integer("trim_revision").notNull().default(0),
});

// Installation registration — tracks phone-home attempts for support/lead capture
export const installationRegistrations = pgTable("installation_registrations", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()::text`),
  installId: varchar("install_id").notNull(),
  status: varchar("status").default("pending"),  // pending | sent | failed
  email: varchar("email").notNull(),
  firstName: varchar("first_name"),
  lastName: varchar("last_name"),
  companyName: varchar("company_name"),
  version: varchar("version"),
  mode: varchar("mode"),                           // standalone | manager | ingest
  sentAt: timestamp("sent_at"),
  error: text("error"),
  createdAt: timestamp("created_at").defaultNow(),
});

export const uploadedFiles = pgTable("uploaded_files", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  filename: text("filename").notNull(),
  fileType: text("file_type").notNull(),
  fileSize: integer("file_size").notNull(),
  uploadedAt: timestamp("uploaded_at").defaultNow(),
  status: text("status").notNull().default("pending"),
  userId: varchar("user_id").references(() => users.id),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  bindplaneAgentId: text("bindplane_agent_id"),
  fluentbitAgentId: text("fluentbit_agent_id"),
}, (table) => [
  index("idx_uploaded_files_tenant").on(table.tenantId),
  index("idx_uploaded_files_status").on(table.status),
  index("idx_uploaded_files_uploaded_at").on(table.uploadedAt),
]);

export const aiInsights = pgTable("ai_insights", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  title: text("title").notNull(),
  description: text("description").notNull(),
  category: text("category").notNull(),
  severity: text("severity").notNull(),
  confidence: decimal("confidence", { precision: 5, scale: 2 }).notNull(),
  aiModel: text("ai_model").notNull(),
  threatScore: decimal("threat_score", { precision: 5, scale: 2 }),
  iocCount: integer("ioc_count").default(0),
  mispTags: text("misp_tags").array(),
  createdAt: timestamp("created_at").defaultNow(),
  fileId: varchar("file_id").references(() => uploadedFiles.id),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  emailSent: boolean("email_sent").default(false),
}, (table) => [
  index("idx_ai_insights_tenant").on(table.tenantId),
  index("idx_ai_insights_severity").on(table.severity),
  index("idx_ai_insights_created_at").on(table.createdAt),
  index("idx_ai_insights_file").on(table.fileId),
]);

export const reports = pgTable("reports", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  title: text("title").notNull(),
  type: text("type").notNull(),
  dateRange: text("date_range").notNull(),
  format: text("format").notNull(),
  generatedAt: timestamp("generated_at").defaultNow(),
  downloadUrl: text("download_url"),
  userId: varchar("user_id").references(() => users.id),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
}, (table) => [
  index("idx_reports_tenant").on(table.tenantId),
  index("idx_reports_generated_at").on(table.generatedAt),
]);

export const systemMetrics = pgTable("system_metrics", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  threatsDetected: integer("threats_detected").notNull(),
  logsProcessed: integer("logs_processed").notNull(),
  securityInsights: integer("security_insights").notNull(),
  criticalAlerts: integer("critical_alerts").notNull(),
  averageThreatScore: decimal("average_threat_score", { precision: 5, scale: 2 }).notNull(),
  recordedAt: timestamp("recorded_at").defaultNow(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
}, (table) => [
  // getLatestSystemMetrics does `WHERE tenant_id = ? ORDER BY recorded_at DESC
  // LIMIT 1` and a matching `WHERE tenant_id IS NULL` fallback. The table had
  // ONLY its primary key on id, so both were sequential scans, and the
  // tenant_id FK being unindexed also meant deleting a tenant scanned the whole
  // child table to check it.
  index("idx_system_metrics_tenant_recorded").on(table.tenantId, table.recordedAt),
]);

export const aiModels = pgTable("ai_models", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  // The provider-side model id ("llama3:8b", "gpt-4o"). NOT unique on its own:
  // two tenants, or one tenant's two servers, can each offer the same model.
  // What is unique is (tenant, name, endpoint) — see the index below.
  name: text("name").notNull(),
  displayName: text("display_name").notNull(),
  modelType: text("model_type", { 
    enum: ["custom_api", "openai", "anthropic", "google", "local", "ollama", "huggingface", "vllm", "llamafile", "gguf", "transformers", "onnx", "tensorrt"] 
  }).notNull(),
  endpoint: text("endpoint"), // API endpoint for custom models
  apiKey: text("api_key"), // API key for commercial models (encrypted)
  headers: jsonb("headers"), // Additional headers for API requests
  maxTokens: integer("max_tokens").default(4096),
  temperature: real("temperature").default(0.7),
  isEnabled: boolean("is_enabled").default(true).notNull(),
  priority: integer("priority").default(1).notNull(), // Processing priority (1 = highest)
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  capabilities: jsonb("capabilities"), // e.g., ["threat_detection", "log_analysis", "ioc_extraction"]
  costPerToken: real("cost_per_token").default(0), // Cost estimation
  description: text("description"),
  modelPath: text("model_path"), // Local file path or object storage path for model files
  modelSize: text("model_size"), // Model size (e.g., "7B", "13B", "70B")
  quantization: text("quantization"), // Quantization type (e.g., "4-bit", "8-bit", "fp16")
  gpuLayers: integer("gpu_layers"), // Number of layers to run on GPU (0 = CPU only)
  gpuAccelerated: boolean("gpu_accelerated").default(false), // Explicitly mark as GPU model for tier routing
  contextLength: integer("context_length").default(4096), // Maximum context window
  batchSize: integer("batch_size").default(1), // Batch processing size
  
  // AI Harness: hardware-tier routing fields
  tier: varchar("tier", { length: 30 }).default("remote_managed"),
  // cpu_small | gpu_small | gpu_medium | gpu_large | enterprise_large | remote_managed
  minVramGb: real("min_vram_gb").default(0),
  maxContextTokens: integer("max_context_tokens").default(4096),
  supportedTasks: text("supported_tasks").array().default([]),
  // ["log_parse","severity_score","mitre_map","attack_chain_reasoning","executive_summary", ...]

  // Enhanced deployment configuration including Ori.co GPU hosting
  deploymentType: text("deployment_type", {
    enum: ["cloud_api", "local_server", "docker", "native", "serverless", "ori_gpu"]
  }).default("cloud_api"),
  
  // Ori.co GPU deployment configuration
  oriInstanceType: text("ori_instance_type"), // h100, a100, l4, etc.
  oriGpuCount: integer("ori_gpu_count").default(1),
  oriRegion: text("ori_region"), // us-east-1, us-west-2, etc.
  oriProjectId: text("ori_project_id"),
  oriInstanceId: text("ori_instance_id"), // Current running instance
  oriInstanceStatus: text("ori_instance_status"), // running, paused, stopped
  oriEstimatedCost: text("ori_estimated_cost"), // Hourly cost estimate
  healthCheckUrl: text("health_check_url"), // Endpoint for health checks
  artifactStoragePath: text("artifact_storage_path"), // Object storage path for model artifacts
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
}, () => [
  // coalesce(), not NULLS NOT DISTINCT: PostgreSQL 14 (Ubuntu 22.04) has no such
  // clause, and a platform-wide row (tenant NULL) or a model with no endpoint
  // must still collide with its own duplicate.
  uniqueIndex("ai_models_tenant_name_endpoint_uniq").on(sql`coalesce(tenant_id, '')`, sql`name`, sql`coalesce(endpoint, '')`),
]);

export const modelConfigurations = pgTable("model_configurations", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  modelId: varchar("model_id").references(() => aiModels.id, { onDelete: "cascade" }).notNull(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  systemPrompt: text("system_prompt"),
  maxRetries: integer("max_retries").default(3),
  timeoutMs: integer("timeout_ms").default(30000),
  customParameters: jsonb("custom_parameters"),
  isActive: boolean("is_active").default(true).notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
}, (table) => [
  index("idx_model_configurations_model").on(table.modelId),
]);

// ── The ONE AI task registry (V70-AI-002, V71-AI-001) ─────────────────────────
// Schema enum, provider routing, the task-test route, and the UI all derive
// from THIS list. It has drifted twice, in both directions: the provider kept
// a hand-copied narrower list that rejected persistable report_generation /
// triage assignments as "Unknown task type" (V70), and after that was unified
// the table's own enum below still carried entity_profiling that this list
// lacked — persistable again, unroutable again (V71). Defined ABOVE the table
// so the table's enum can reference it directly; nothing may list task types
// by hand anywhere else.
// The list itself lives in shared/vocabularies.ts — a module with no database
// code in it — so a screen can show the task names without downloading every
// table definition. It is imported at the top of this file, which keeps it
// "defined above the table" exactly as before.
export { AI_TASK_TYPES, type AiTaskType };

// AI Task Assignments - Maps models to specific platform tasks with custom prompts
export const aiTaskAssignments = pgTable("ai_task_assignments", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  modelId: varchar("model_id").references(() => aiModels.id, { onDelete: "cascade" }).notNull(),
  // Derived from the canonical registry above — a task type cannot be
  // persistable here without being routable everywhere else.
  taskType: text("task_type", { enum: AI_TASK_TYPES }).notNull(),
  systemPrompt: text("system_prompt").notNull(), // Task-specific instructions embedded in every request
  priority: integer("priority").default(1).notNull(), // If multiple models assigned to same task
  isEnabled: boolean("is_enabled").default(true).notNull(),
  maxTokens: integer("max_tokens").default(2000),
  temperature: real("temperature").default(0.1),
  minThreatScore: real("min_threat_score"), // For threat analysis tasks - minimum score to handle
  maxThreatScore: real("max_threat_score"), // For threat analysis tasks - maximum score to handle
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

// Per-user AI model allowlist (granular access control). A user with one or more
// rows here may use ONLY the listed models; a user with no rows inherits their
// tenant's full model set (default-allow, backward compatible). Enforced at the
// model-selection chokepoint (aiModelProvider).
export const aiModelUserAccess = pgTable("ai_model_user_access", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  userId: varchar("user_id").references(() => users.id, { onDelete: "cascade" }).notNull(),
  modelId: varchar("model_id").references(() => aiModels.id, { onDelete: "cascade" }).notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  // idx_ai_model_user_access_user removed: strict prefix of idx_ai_model_user_access_uniq. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  uniqueIndex("idx_ai_model_user_access_uniq").on(table.userId, table.modelId),
]);
export const insertAiModelUserAccessSchema = createInsertSchema(aiModelUserAccess).omit({ id: true, createdAt: true });
export type AiModelUserAccess = typeof aiModelUserAccess.$inferSelect;

// Per-user AI task allowlist (granular access control). A user with one or more
// rows may invoke AI ONLY for the listed task types (e.g. log_search but not
// anomaly_detection); a user with no rows may use all tasks (default-allow).
// Enforced in aiModelProvider.chat().
export const aiTaskUserAccess = pgTable("ai_task_user_access", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  userId: varchar("user_id").references(() => users.id, { onDelete: "cascade" }).notNull(),
  taskType: text("task_type").notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  // idx_ai_task_user_access_user removed: strict prefix of idx_ai_task_user_access_uniq. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  uniqueIndex("idx_ai_task_user_access_uniq").on(table.userId, table.taskType),
]);
export const insertAiTaskUserAccessSchema = createInsertSchema(aiTaskUserAccess).omit({ id: true, createdAt: true });
export type AiTaskUserAccess = typeof aiTaskUserAccess.$inferSelect;

// Ori.co GPU hosting configurations per tenant
export const oriConfigurations = pgTable("ori_configurations", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  apiToken: text("api_token").notNull(), // Encrypted Ori.co API token
  defaultProjectId: text("default_project_id"),
  defaultRegion: text("default_region").default("us-east-1"),
  monthlyCostLimit: real("monthly_cost_limit").default(100), // Cost limit in USD
  currentMonthlySpend: real("current_monthly_spend").default(0),
  autoShutdownEnabled: boolean("auto_shutdown_enabled").default(true),
  maxIdleMinutes: integer("max_idle_minutes").default(30),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

// Track active Ori.co GPU instances
export const oriInstances = pgTable("ori_instances", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  modelId: varchar("model_id").references(() => aiModels.id, { onDelete: "cascade" }),
  oriInstanceId: text("ori_instance_id").notNull(), // Ori.co instance ID
  instanceType: text("instance_type").notNull(), // h100, a100, l4, etc.
  gpuCount: integer("gpu_count").default(1),
  region: text("region").notNull(),
  status: text("status", { enum: ["pending", "running", "paused", "stopped", "error"] }).notNull(),
  endpoint: text("endpoint"), // API endpoint when running
  hourlyRate: real("hourly_rate").notNull(), // Cost per hour in USD
  totalCost: real("total_cost").default(0), // Total accumulated cost
  startedAt: timestamp("started_at").defaultNow(),
  lastActiveAt: timestamp("last_active_at").defaultNow(),
  errorMessage: text("error_message"),
  deploymentLogs: jsonb("deployment_logs"), // Deployment and management logs
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

export const aiModelStatus = pgTable("ai_model_status", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  modelId: varchar("model_id").references(() => aiModels.id, { onDelete: "cascade" }).notNull(),
  status: text("status", { enum: ["active", "inactive", "error", "testing"] }).notNull().default("inactive"),
  lastHealthCheck: timestamp("last_health_check").defaultNow(),
  responseTime: integer("response_time"), // in milliseconds
  errorCount: integer("error_count").default(0),
  successCount: integer("success_count").default(0),
  lastError: text("last_error"),
  uptime: real("uptime").default(0), // percentage
  processingRate: decimal("processing_rate", { precision: 5, scale: 2 }).default('0'), // requests per minute
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
}, (table) => [
  // The ON CONFLICT (model_id) target of every health upsert. It existed only
  // as a leader-gated boot statement in dbOptimize, so a fresh db:push install
  // failed every model-health persist (one warning per 5 min) until that ran.
  uniqueIndex("idx_ai_model_status_model_id").on(table.modelId),
]);

// Model artifacts and storage
export const modelArtifacts = pgTable("model_artifacts", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  modelId: varchar("model_id").references(() => aiModels.id, { onDelete: "cascade" }).notNull(),
  artifactType: text("artifact_type", {
    enum: ["model_weights", "config_file", "tokenizer", "inference_log", "batch_result", "fine_tuning_data"]
  }).notNull(),
  storagePath: text("storage_path").notNull(),
  fileName: text("file_name").notNull(),
  fileSize: integer("file_size"),
  fileHash: text("file_hash"),
  contentType: text("content_type"),
  isPublic: boolean("is_public").default(false),
  version: text("version"),
  metadata: jsonb("metadata"),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  uploadedBy: varchar("uploaded_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
}, (table) => [
  index("idx_model_artifacts_model").on(table.modelId),
]);

// Inference job queue for batch processing
export const inferenceJobs = pgTable("inference_jobs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  modelId: varchar("model_id").references(() => aiModels.id, { onDelete: "cascade" }).notNull(),
  jobType: text("job_type", { 
    enum: ["single_inference", "batch_processing", "log_analysis", "threat_detection"] 
  }).notNull(),
  inputData: jsonb("input_data").notNull(), // Input parameters and data
  outputData: jsonb("output_data"), // Results from inference
  status: text("status", { 
    enum: ["pending", "processing", "completed", "failed", "cancelled"] 
  }).default("pending"),
  priority: integer("priority").default(5), // 1-10 priority scale
  estimatedTokens: integer("estimated_tokens"),
  actualTokens: integer("actual_tokens"),
  processingTimeMs: integer("processing_time_ms"),
  errorMessage: text("error_message"),
  resultStoragePath: text("result_storage_path"), // Object storage path for results
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdBy: varchar("created_by").references(() => users.id),
  startedAt: timestamp("started_at"),
  completedAt: timestamp("completed_at"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

// Insert schemas
export const insertUploadedFileSchema = createInsertSchema(uploadedFiles).omit({
  id: true,
  uploadedAt: true,
});

export const insertAiInsightSchema = createInsertSchema(aiInsights).omit({
  id: true,
  createdAt: true,
});

export const insertReportSchema = createInsertSchema(reports).omit({
  id: true,
  generatedAt: true,
});

export const insertSystemMetricsSchema = createInsertSchema(systemMetrics).omit({
  id: true,
  recordedAt: true,
});

/**
 * B55-CONFIG-005: a model saved with a BLANK identifier, reported as success.
 *
 * `ai_models.name` is the identifier sent to the provider in the inference
 * request body — `{"model": name, ...}` — and the column is only
 * `text().notNull().unique()`. NOT NULL does not mean non-empty: the empty
 * string satisfies it, satisfies UNIQUE (once), and satisfies the insert schema
 * derived straight from the table. So a create whose name arrived as "" was
 * persisted, answered 201, and produced the toast "AI model added
 * successfully" — for a record no inference can ever use, because there is no
 * model to ask for.
 *
 * The invariant belongs here rather than in one route: every path that inserts
 * or updates a model (the UI, the API, an importer, a seeder) goes through this
 * schema. `.trim()` runs before `.min(1)`, so "   " is rejected too — a name of
 * spaces would be accepted by a bare `.min(1)` and is just as unusable.
 */
export const insertAiModelSchema = createInsertSchema(aiModels).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
}).extend({
  name: z.string().trim().min(1, "Model identifier is required — this is the model name sent to the provider"),
  displayName: z.string().trim().min(1, "Display name is required"),
});

export const insertModelConfigurationSchema = createInsertSchema(modelConfigurations).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertAiModelStatusSchema = createInsertSchema(aiModelStatus).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertAiTaskAssignmentSchema = createInsertSchema(aiTaskAssignments).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
}).extend({
  // The DB notNull blocks a null systemPrompt, but "" / whitespace would persist
  // and then be silently dropped at runtime (the falsy guard in aiModelProvider
  // omits an empty system prompt). Require real content so the UI's blank-prompt
  // path and a raw API client both get a clear 400 instead of an inert assignment.
  systemPrompt: z.string().trim().min(1, "systemPrompt must not be empty"),
});

export const insertTenantSchema = createInsertSchema(tenants).omit({
  id: true,
  createdAt: true,
});

export const insertUserSchema = createInsertSchema(users).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

// Upsert schema for authentication
export const upsertUserSchema = createInsertSchema(users).pick({
  id: true,
  email: true,
  firstName: true,
  lastName: true,
  profileImageUrl: true,
});

// System security lockdown schema
export const insertSystemSecuritySchema = createInsertSchema(systemSecurity).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

// Types
export type InsertTenant = z.infer<typeof insertTenantSchema>;
export type Tenant = typeof tenants.$inferSelect;
export type InsertUser = z.infer<typeof insertUserSchema>;
export type UpsertUser = z.infer<typeof upsertUserSchema>;
export type User = typeof users.$inferSelect;
export type InsertSystemSecurity = z.infer<typeof insertSystemSecuritySchema>;
export type SystemSecurity = typeof systemSecurity.$inferSelect;

// Enhanced user type with role information for authentication
export type UserWithRole = User & {
  role?: string | null;
  roleDisplayName?: string | null;
  rolePermissions?: string[] | null;
};
export type InsertUploadedFile = z.infer<typeof insertUploadedFileSchema>;
export type UploadedFile = typeof uploadedFiles.$inferSelect;
export type InsertAiInsight = z.infer<typeof insertAiInsightSchema>;
export type AiInsight = typeof aiInsights.$inferSelect;
export type InsertReport = z.infer<typeof insertReportSchema>;
export type Report = typeof reports.$inferSelect;
export type InsertSystemMetrics = z.infer<typeof insertSystemMetricsSchema>;
export type SystemMetrics = typeof systemMetrics.$inferSelect;
export type InsertAiModel = z.infer<typeof insertAiModelSchema>;
export type AiModel = typeof aiModels.$inferSelect;
export type InsertModelConfiguration = z.infer<typeof insertModelConfigurationSchema>;
export type ModelConfiguration = typeof modelConfigurations.$inferSelect;
export type InsertAiModelStatus = z.infer<typeof insertAiModelStatusSchema>;
export type AiModelStatus = typeof aiModelStatus.$inferSelect;

export type InsertAiTaskAssignment = z.infer<typeof insertAiTaskAssignmentSchema>;
export type AiTaskAssignment = typeof aiTaskAssignments.$inferSelect;

// AI_TASK_TYPES and AiTaskType are defined ABOVE the aiTaskAssignments table
// (the one canonical registry the table's enum derives from — V71-AI-001).

// New AI model artifact and job types
export const insertModelArtifactSchema = createInsertSchema(modelArtifacts).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});
export type InsertModelArtifact = z.infer<typeof insertModelArtifactSchema>;
export type ModelArtifact = typeof modelArtifacts.$inferSelect;

export const insertInferenceJobSchema = createInsertSchema(inferenceJobs).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});
export type InsertInferenceJob = z.infer<typeof insertInferenceJobSchema>;
export type InferenceJob = typeof inferenceJobs.$inferSelect;

// Security Logs schema for log search functionality with encrypted storage
export const securityLogs = pgTable("security_logs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  timestamp: timestamp("timestamp").defaultNow().notNull(),
  source: text("source").notNull(),
  level: text("level", { enum: ["error", "warn", "info", "debug"] }).notNull(),
  message: text("message").notNull(),
  sourceIp: text("source_ip"),
  destinationIp: text("destination_ip"),
  port: integer("port"),
  protocol: text("protocol"),
  action: text("action"),
  user: text("user"),
  category: text("category").notNull(),
  threatScore: integer("threat_score"),
  iocs: text("iocs").array(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  
  // Encrypted storage tier fields
  storageTier: text("storage_tier", { enum: ["hot", "warm", "cold", "frozen"] }).default("hot"),
  objectKey: text("object_key"), // Reference to cloud/local object storage (Parquet file)
  encryptionKeyId: text("encryption_key_id"), // Reference to encryption key used
  compressionFormat: text("compression_format", { enum: ["zstd", "gzip", "lz4", "brotli", "snappy", "none"] }).default("zstd"),
  
  // AI prioritization fields
  aiPriorityScore: real("ai_priority_score"), // 0-1 score from AI triage
  isSecurityRelevant: boolean("is_security_relevant").default(true),
  aiTriageModel: text("ai_triage_model"), // Which model classified this log
  aiTriagedAt: timestamp("ai_triaged_at"),
  
  // Agent ingestion tracking
  sourceAgentType: text("source_agent_type", { enum: ["bindplane", "fluentbit", "syslog", "direct_api", "custom"] }),
  sourceAgentId: text("source_agent_id"),
  ingestBatchId: text("ingest_batch_id"), // Group logs from same ingestion batch
  
  // Raw and normalized payloads
  rawPayload: jsonb("raw_payload"), // Original log data (hot tier only)
  normalizedPayload: jsonb("normalized_payload"), // Standardized format
  
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  // (tenant_id, timestamp) is NOT declared here: dbOptimize creates
  // idx_security_logs_tenant_ts as (tenant_id, timestamp DESC), and a btree is
  // scanned backwards at no cost — so with tenant_id pinned by equality the two
  // are interchangeable and declaring both cost a second index update on every
  // insert into the 500k-EPS ingest table. The DESC one wins (SIEM reads are
  // newest-first); DROP_HEAVY_INDEXES removes the ASC twin from existing installs.
  index("idx_security_logs_storage_tier").on(table.storageTier),
  index("idx_security_logs_priority").on(table.aiPriorityScore),
  // (level), (source), (category), (protocol) and ("user") alone are NOT declared.
  // Every read of this table names its tenant, and each of those columns already
  // leads an index right behind tenant_id — (tenant_id, level, timestamp),
  // (tenant_id, source, timestamp), (tenant_id, category, timestamp DESC),
  // (tenant_id, protocol, action, timestamp DESC), (tenant_id, "user", timestamp) —
  // so the bare one was never the planner's choice for a tenant's query and cost
  // an index update on every insert: 5–15% of insert time across four paired
  // runs on a 400k–1M row copy (2026-11-15). DROP_HEAVY_INDEXES retires them on
  // existing installs. (action), (storage_tier) and (ai_priority_score) stay:
  // nothing leads with them behind tenant_id and tenant-scoped counts use them.
  // (source_ip) alone is NOT declared: it is a strict PREFIX of
  // idx_security_logs_source_ip_category_ts below, which the planner uses for a
  // bare `source_ip = ?` lookup just as well. Same write-amplification argument.
  // Composite for the IOC enrichment "recent scan activity" heuristic which
  // filters by source_ip + category IN (scan-like) + timestamp range. Without
  // this the planner falls back to scanning either the source_ip btree or the
  // category btree and then filters, which gets slow at >10M security_logs.
  index("idx_security_logs_source_ip_category_ts").on(table.sourceIp, table.category, table.timestamp),
  index("idx_security_logs_tenant_level_ts").on(table.tenantId, table.level, table.timestamp),
  // idx_security_logs_tenant_category_ts removed: strict prefix of idx_security_logs_tenant_cat_ts (tenant_id, category, timestamp DESC). Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_security_logs_tenant_source_ts").on(table.tenantId, table.source, table.timestamp),
  // Additional indexes for common ExQL filter fields
  // idx_security_logs_destination_ip removed: strict prefix of idx_security_logs_dest_ip (partial, destination_ip IS NOT NULL). Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_security_logs_action").on(table.action),
  index("idx_security_logs_tenant_src_ip_ts").on(table.tenantId, table.sourceIp, table.timestamp),
  // Expression index for the realtime threshold-candidate fetch, which narrows by
  // `lower(source_ip) = groupVal` (fireIfThresholdMet). A btree on raw source_ip
  // can't serve `lower(source_ip)`, so without this the grouped count heap-filters
  // the whole tenant/time window and saturates the pool under sustained ingest.
  index("idx_security_logs_tenant_lower_src_ip_ts").on(table.tenantId, sql`lower(source_ip)`, table.timestamp),
  index("idx_security_logs_tenant_dst_ip_ts").on(table.tenantId, table.destinationIp, table.timestamp),
  // Partial on purpose, and the predicate MUST match dbOptimize's declaration of
  // the same name. Most log lines carry no user, and no query here ever asks for
  // `user IS NULL` — every predicate is `=` or ILIKE, neither of which can match
  // a NULL — so indexing the NULL rows is pure write amplification on the hottest
  // table in the product. When the two sites disagree, whichever runs first wins
  // and CREATE INDEX IF NOT EXISTS silently keeps it: the name already exists, so
  // the divergent definition is skipped without an error.
  index("idx_security_logs_tenant_user_ts")
    .on(table.tenantId, table.user, table.timestamp)
    .where(sql`${table.user} IS NOT NULL`),
  // idx_security_logs_ingest_batch removed: strict prefix of idx_security_logs_batch_id (partial, ingest_batch_id IS NOT NULL). Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
]);

export const insertSecurityLogSchema = createInsertSchema(securityLogs).omit({
  id: true,
  createdAt: true,
});

export type InsertSecurityLog = z.infer<typeof insertSecurityLogSchema>;
export type SecurityLog = typeof securityLogs.$inferSelect;

// Log storage configurations per tenant
export const logStorageConfigs = pgTable("log_storage_configs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  
  // Storage backend configuration
  storageBackend: text("storage_backend", { enum: ["local", "gcs", "s3", "azure_blob", "minio"] }).default("local"),
  bucketName: text("bucket_name"),
  bucketRegion: text("bucket_region"),
  basePath: text("base_path").default("/logs"), // Base path within bucket
  
  // Provider-specific endpoint (for MinIO/custom S3-compatible)
  customEndpoint: text("custom_endpoint"),
  
  // Encrypted credential references (never store plaintext)
  credentialId: text("credential_id"), // Reference to encrypted secret vault
  gcpServiceAccountHash: text("gcp_service_account_hash"), // SHA-256 hash of service account JSON (for verification)
  awsAccessKeyIdMasked: text("aws_access_key_id_masked"), // Last 4 chars only for UI display
  azureTenantId: text("azure_tenant_id"),
  azureClientIdMasked: text("azure_client_id_masked"), // Last 4 chars only
  
  // Connection status
  connectionStatus: text("connection_status", { enum: ["untested", "connected", "failed", "expired"] }).default("untested"),
  lastConnectionTest: timestamp("last_connection_test"),
  connectionErrorMessage: text("connection_error_message"),
  
  // Encryption configuration
  encryptionEnabled: boolean("encryption_enabled").default(true),
  encryptionAlgorithm: text("encryption_algorithm", { enum: ["aes-256-gcm", "aes-256-cbc", "chacha20-poly1305"] }).default("aes-256-gcm"),
  keyRotationDays: integer("key_rotation_days").default(90),
  clientSideEncryption: boolean("client_side_encryption").default(true), // Encrypt before upload
  
  // Compression settings
  compressionEnabled: boolean("compression_enabled").default(true),
  compressionLevel: integer("compression_level").default(3), // 1-9 for zstd
  
  // Tiering policies
  hotRetentionDays: integer("hot_retention_days").default(7), // Keep in hot tier
  coldRetentionDays: integer("cold_retention_days").default(90), // Keep in cold tier before archive
  archiveRetentionDays: integer("archive_retention_days").default(365), // Total retention
  autoTierEnabled: boolean("auto_tier_enabled").default(true),
  
  // Storage format
  storageFormat: text("storage_format", { enum: ["parquet", "ndjson", "orc", "avro"] }).default("parquet"),
  partitionBy: text("partition_by").array().default(sql`ARRAY['date', 'severity']`),
  maxFileSize: integer("max_file_size").default(134217728), // 128MB default
  
  // Cost tracking
  estimatedStorageCost: real("estimated_storage_cost").default(0),
  lastCostCalculatedAt: timestamp("last_cost_calculated_at"),
  
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

export const insertLogStorageConfigSchema = createInsertSchema(logStorageConfigs).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export type InsertLogStorageConfig = z.infer<typeof insertLogStorageConfigSchema>;
export type LogStorageConfig = typeof logStorageConfigs.$inferSelect;

// Log storage buckets - supports multiple buckets per tenant
export const logStorageBuckets = pgTable("log_storage_buckets", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  
  // Bucket identification
  name: text("name").notNull(), // Human-readable name
  description: text("description"),
  
  // Storage provider configuration
  storageBackend: text("storage_backend", { enum: ["local", "gcs", "s3", "azure_blob", "minio"] }).notNull(),
  bucketName: text("bucket_name").notNull(), // Actual bucket/container name
  bucketRegion: text("bucket_region"),
  basePath: text("base_path").default("/logs"), // Base path within bucket
  
  // Provider-specific endpoint (for MinIO/custom S3-compatible)
  customEndpoint: text("custom_endpoint"),
  
  // Role/purpose tags for bucket selection
  role: text("role", { enum: ["hot", "warm", "cold", "frozen", "ingest", "export", "general"] }).notNull().default("general"),
  isPrimary: boolean("is_primary").default(false), // Primary bucket for this role
  
  // Encrypted credentials (stored securely, never echoed back)
  gcpServiceAccountKey: text("gcp_service_account_key"), // Encrypted JSON
  gcpServiceAccountHash: text("gcp_service_account_hash"), // SHA-256 hash for verification
  awsAccessKeyId: text("aws_access_key_id"), // Encrypted
  awsSecretAccessKey: text("aws_secret_access_key"), // Encrypted
  awsAccessKeyIdMasked: text("aws_access_key_id_masked"), // Last 4 chars for UI
  azureAccountName: text("azure_account_name"),
  azureAccountKey: text("azure_account_key"), // Encrypted
  azureTenantId: text("azure_tenant_id"),
  azureClientId: text("azure_client_id"),
  azureClientSecret: text("azure_client_secret"), // Encrypted
  azureClientIdMasked: text("azure_client_id_masked"), // Last 4 chars for UI
  minioAccessKey: text("minio_access_key"), // Encrypted
  minioSecretKey: text("minio_secret_key"), // Encrypted
  minioAccessKeyMasked: text("minio_access_key_masked"), // Last 4 chars for UI
  
  // Connection status
  connectionStatus: text("connection_status", { enum: ["untested", "connected", "failed", "expired"] }).default("untested"),
  lastConnectionTest: timestamp("last_connection_test"),
  connectionErrorMessage: text("connection_error_message"),
  
  // Bucket-level settings (can override tenant-level policies)
  encryptionEnabled: boolean("encryption_enabled").default(true),
  compressionEnabled: boolean("compression_enabled").default(true),
  retentionDays: integer("retention_days"), // Override tenant retention for this bucket
  // Storage format used by the cold-tier writer for this bucket. Defaults
  // to ndjson for backwards compatibility — operators flip to "parquet"
  // to opt the bucket into LogsDB-style columnar storage (~4-5x smaller
  // files on representative SIEM data, see server/parquetColdWriter.ts).
  storageFormat: text("storage_format", { enum: ["ndjson", "parquet"] }).default("ndjson"),
  
  // Cost tracking
  estimatedStorageCost: real("estimated_storage_cost").default(0),
  storageUsedBytes: integer("storage_used_bytes").default(0),
  lastSyncAt: timestamp("last_sync_at"),
  
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
}, (table) => [
  // idx_storage_buckets_tenant removed: strict prefix of idx_storage_buckets_role. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_storage_buckets_role").on(table.tenantId, table.role),
]);

export const insertLogStorageBucketSchema = createInsertSchema(logStorageBuckets).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export type InsertLogStorageBucket = z.infer<typeof insertLogStorageBucketSchema>;
export type LogStorageBucket = typeof logStorageBuckets.$inferSelect;

// Encryption keys for log data at rest
export const logEncryptionKeys = pgTable("log_encryption_keys", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  keyId: text("key_id").notNull().unique(), // External key identifier
  encryptedKey: text("encrypted_key").notNull(), // AES-256-GCM encrypted DEK
  keyAlgorithm: text("key_algorithm").default("aes-256-gcm"),
  status: text("status", { enum: ["active", "rotating", "retired", "revoked"] }).default("active"),
  version: integer("version").default(1),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  expiresAt: timestamp("expires_at"),
  rotatedAt: timestamp("rotated_at"),
  rotatedFromKeyId: text("rotated_from_key_id"), // Previous key if rotated
});

export const insertLogEncryptionKeySchema = createInsertSchema(logEncryptionKeys).omit({
  id: true,
  createdAt: true,
});

export type InsertLogEncryptionKey = z.infer<typeof insertLogEncryptionKeySchema>;
export type LogEncryptionKey = typeof logEncryptionKeys.$inferSelect;

// Log agent configurations for Bindplane/Fluent Bit
export const logAgentConfigs = pgTable("log_agent_configs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  agentType: text("agent_type", { enum: ["bindplane", "fluentbit", "opentelemetry", "syslog", "custom"] }).notNull(),
  
  // Connection settings
  ingestEndpoint: text("ingest_endpoint"), // TLS endpoint for log ingestion
  authMethod: text("auth_method", { enum: ["api_key", "mtls", "bearer_token", "basic"] }).default("api_key"),
  authCredentialId: text("auth_credential_id"), // Reference to encrypted credential
  authTokenHash: text("auth_token_hash"), // SHA-256 hash of bearer token for secure storage
  tokenPrefix: text("token_prefix"), // First 8 chars of token for debugging/identification
  tlsEnabled: boolean("tls_enabled").default(true),
  tlsCertificateId: text("tls_certificate_id"), // Reference to TLS certificate
  
  // Token lifecycle
  tokenIssuedAt: timestamp("token_issued_at"),
  tokenExpiresAt: timestamp("token_expires_at"),
  tokenLastUsedAt: timestamp("token_last_used_at"),
  tokenRevokedAt: timestamp("token_revoked_at"),
  tokenRotatedFromId: text("token_rotated_from_id"), // Previous agent config ID if rotated
  
  // Agent-specific configuration
  config: jsonb("config").notNull(), // Agent-specific configuration (parsers, filters, etc.)
  parserConfigs: jsonb("parser_configs"), // Log parsing rules
  filterRules: jsonb("filter_rules"), // Pre-ingestion filtering
  
  // Health and status
  isEnabled: boolean("is_enabled").default(true),
  isActive: boolean("is_active").default(true),
  lastHeartbeatAt: timestamp("last_heartbeat_at"),
  lastErrorMessage: text("last_error_message"),
  status: text("status", { enum: ["connected", "disconnected", "error", "pending"] }).default("pending"),
  
  // Metrics
  logsReceivedTotal: integer("logs_received_total").default(0),
  logsDroppedTotal: integer("logs_dropped_total").default(0),
  bytesReceivedTotal: integer("bytes_received_total").default(0),
  
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

export const insertLogAgentConfigSchema = createInsertSchema(logAgentConfigs).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export type InsertLogAgentConfig = z.infer<typeof insertLogAgentConfigSchema>;
export type LogAgentConfig = typeof logAgentConfigs.$inferSelect;

// Log object storage references (Parquet files in cloud/local)
export const logObjectReferences = pgTable("log_object_references", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  
  // Object location
  objectKey: text("object_key").notNull(), // Full path in storage
  storageBackend: text("storage_backend", { enum: ["local", "gcs", "s3", "azure_blob", "minio"] }).notNull(),
  bucketName: text("bucket_name"),
  bucketId: varchar("bucket_id").references(() => logStorageBuckets.id, { onDelete: "set null" }), // Reference to specific bucket config
  
  // File metadata
  fileFormat: text("file_format", { enum: ["parquet", "ndjson", "orc", "avro"] }).notNull(),
  fileSizeBytes: integer("file_size_bytes").notNull(),
  compressionFormat: text("compression_format", { enum: ["zstd", "gzip", "lz4", "brotli", "snappy", "none"] }).default("zstd"),
  rowCount: integer("row_count").notNull(),
  
  // Encryption info
  isEncrypted: boolean("is_encrypted").default(true),
  encryptionKeyId: text("encryption_key_id"),
  
  // Partition info
  partitionDate: timestamp("partition_date").notNull(),
  partitionSeverity: text("partition_severity"),
  
  // Time range covered
  minTimestamp: timestamp("min_timestamp").notNull(),
  maxTimestamp: timestamp("max_timestamp").notNull(),
  
  // Storage tier
  storageTier: text("storage_tier", { enum: ["hot", "warm", "cold", "frozen"] }).default("warm"),

  // Indexing info for search
  indexedAt: timestamp("indexed_at"),
  searchIndexPath: text("search_index_path"), // Path to search index if separate

  // Compression telemetry — bytes of the source NDJSON-equivalent. Populated
  // for parquet writes; used to render the per-bucket compression ratio.
  // bigint, matching the `ADD COLUMN IF NOT EXISTS uncompressed_bytes BIGINT`
  // in storageTieringEngine.ensureLogObjectReferencesUncompressedColumn: that
  // ALTER is a no-op once drizzle has already created the column, so declaring
  // integer here is what the DB actually got, and the widening the code asks
  // for never happened. Modeled as a JS number (mode:"number") because every
  // reader treats it as one; a cold object is bounded by BATCH_SIZE=5000 rows,
  // far below Number.MAX_SAFE_INTEGER.
  uncompressedBytes: bigint("uncompressed_bytes", { mode: "number" }),

  // Column stats sidecar for SQL file pruning + bloom-filter substring
  // probe. Shape: { source: [...], level: [...], ..., _msg_bloom: "<b64>" }.
  // See server/parquetColdWriter.ts and server/messageBloom.ts.
  columnStats: jsonb("column_stats"),

  // Cold-tier encryption-at-rest metadata. NULL means the file was
  // written before encryption was enabled or to a bucket with encryption
  // off. When set: algorithm names the cipher (e.g. "aes-256-gcm"), iv
  // and auth_tag are hex-encoded. See server/coldTierEncryption.ts.
  encryptionAlgorithm: text("encryption_algorithm"),
  encryptionIv: text("encryption_iv"),
  encryptionAuthTag: text("encryption_auth_tag"),

  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  index("idx_log_objects_tenant_date").on(table.tenantId, table.partitionDate),
  index("idx_log_objects_tier").on(table.storageTier),
]);

export const insertLogObjectReferenceSchema = createInsertSchema(logObjectReferences).omit({
  id: true,
  createdAt: true,
});

export type InsertLogObjectReference = z.infer<typeof insertLogObjectReferenceSchema>;
export type LogObjectReference = typeof logObjectReferences.$inferSelect;

// AI log triage configurations
export const aiLogTriageConfigs = pgTable("ai_log_triage_configs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  
  // Model to use for triage
  triageModelId: varchar("triage_model_id").references(() => aiModels.id),
  
  // Triage thresholds
  securityRelevanceThreshold: real("security_relevance_threshold").default(0.5), // 0-1
  hotTierThreshold: real("hot_tier_threshold").default(0.7), // Score above this goes to hot
  priorityBoostCategories: text("priority_boost_categories").array(), // Categories to prioritize
  
  // Processing settings
  batchSize: integer("batch_size").default(100),
  processingIntervalSeconds: integer("processing_interval_seconds").default(30),
  maxLatencyMs: integer("max_latency_ms").default(5000),
  
  // Model settings for triage
  systemPrompt: text("system_prompt"),
  maxTokensPerLog: integer("max_tokens_per_log").default(500),
  
  isEnabled: boolean("is_enabled").default(true),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

export const insertAiLogTriageConfigSchema = createInsertSchema(aiLogTriageConfigs).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export type InsertAiLogTriageConfig = z.infer<typeof insertAiLogTriageConfigSchema>;
export type AiLogTriageConfig = typeof aiLogTriageConfigs.$inferSelect;

// Notification channels for alerts and notifications
export const notificationChannels = pgTable("notification_channels", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(),
  type: text("type", { enum: ["email", "slack", "teams", "webhook", "sms", "push"] }).notNull(),
  config: jsonb("config").notNull(), // Channel-specific configuration
  isEnabled: boolean("is_enabled").default(true),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
  // Outcome of the last "send a test" from the channel's page or the setup
  // wizard. The readiness model reads these: a channel that has never passed a
  // send test is not verified alert delivery, however it is configured.
  lastTestAt: timestamp("last_test_at"),
  lastTestOk: boolean("last_test_ok"),
  lastTestError: text("last_test_error"),
  // Outcome of the last REAL alert delivery through this channel, written by
  // the dispatch path (server/notificationDeliveryOutcome.ts). A test can pass
  // on Monday and the webhook be revoked on Tuesday; this is what says so.
  lastDeliveryAt: timestamp("last_delivery_at"),
  lastDeliveryOk: boolean("last_delivery_ok"),
  lastDeliveryError: text("last_delivery_error"),
});

// Alert rules and escalation policies
export const alertRules = pgTable("alert_rules", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(),
  description: text("description"),
  conditions: jsonb("conditions").notNull(), // Rule conditions (severity, category, etc.)
  isEnabled: boolean("is_enabled").default(true),
  cooldownMinutes: integer("cooldown_minutes").default(5),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// Alert rule to notification channel mapping
export const alertRuleChannels = pgTable("alert_rule_channels", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  ruleId: varchar("rule_id").references(() => alertRules.id, { onDelete: "cascade" }),
  channelId: varchar("channel_id").references(() => notificationChannels.id, { onDelete: "cascade" }),
  priority: integer("priority").default(0), // 0 = immediate, higher = escalation levels
  delayMinutes: integer("delay_minutes").default(0),
});

// Network assets and inventory
export const networkAssets = pgTable("network_assets", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(),
  assetType: text("asset_type").notNull(),
  ipAddress: text("ip_address"),
  macAddress: text("mac_address"),
  hostname: text("hostname"),
  operatingSystem: text("operating_system"),
  version: text("version"),
  location: text("location"),
  department: text("department"),
  owner: text("owner"),
  criticality: text("criticality").default("medium"),
  status: text("status").default("active"),
  lastSeen: timestamp("last_seen").defaultNow(),
  discoveredAt: timestamp("discovered_at").defaultNow(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  segmentId: varchar("segment_id"),
  parentAssetId: varchar("parent_asset_id"), // For hierarchical relationships (self-ref handled via relations)
  metadata: jsonb("metadata"), // Additional asset-specific data
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_network_assets_tenant").on(table.tenantId),
  index("idx_network_assets_ip").on(table.ipAddress),
  // Predicate must match dbOptimize's declaration of the same name — see the note
  // on idx_security_logs_tenant_user_ts for why a mismatch is silently kept.
  uniqueIndex("idx_network_assets_tenant_ip")
    .on(table.tenantId, table.ipAddress)
    .where(sql`${table.tenantId} IS NOT NULL AND ${table.ipAddress} IS NOT NULL`),
]);

// Network hierarchy and topology
export const networkSegments = pgTable("network_segments", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(),
  description: text("description"),
  networkRange: text("network_range").notNull(), // CIDR notation
  vlanId: integer("vlan_id"),
  segmentType: text("segment_type", { 
    enum: ["dmz", "internal", "guest", "management", "production", "development", "iot"] 
  }).notNull(),
  securityZone: text("security_zone", { enum: ["trusted", "untrusted", "restricted", "public", "guest"] }).default("trusted"),
  parentSegmentId: varchar("parent_segment_id"), // Self-reference to parent segment (handled via relations)
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// MSSP Onboarding Progress Tracking
export const onboardingProgress = pgTable("onboarding_progress", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").references(() => users.id, { onDelete: "cascade" }).notNull(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  currentStep: integer("current_step").notNull().default(1),
  totalSteps: integer("total_steps").notNull().default(8),
  completedSteps: jsonb("completed_steps").notNull().default(sql`'[]'::jsonb`), // Array of completed step numbers
  stepData: jsonb("step_data").notNull().default(sql`'{}'::jsonb`), // Data collected during onboarding
  isCompleted: boolean("is_completed").default(false),
  startedAt: timestamp("started_at").defaultNow(),
  completedAt: timestamp("completed_at"),
  lastActivityAt: timestamp("last_activity_at").defaultNow(),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// CVE / OSV vulnerability findings correlated from agent inventory snapshots.
// One row per (vuln, package) per host. Findings flip to "resolved" when a
// later inventory scan of the same host no longer matches them (package
// upgraded/removed).
export const vulnerabilityFindings = pgTable("vulnerability_findings", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  assetId: varchar("asset_id").references(() => networkAssets.id, { onDelete: "set null" }),
  hostname: text("hostname").notNull(),
  agentId: varchar("agent_id"),
  source: text("source").notNull().default("osv"), // vulnerability data provider: osv (OS pkg), osv-dep (app dependency), windows-update (missing KB)
  vulnId: text("vuln_id").notNull(), // OSV/CVE identifier (e.g. CVE-2024-1234, USN-6432-1)
  cveIds: jsonb("cve_ids").notNull().default(sql`'[]'::jsonb`), // string[] of CVE aliases
  packageName: text("package_name").notNull(),
  // OSV ecosystem this finding came from (e.g. "Ubuntu:22.04", "npm", "PyPI",
  // "windows-update"). Nullable for legacy rows. Reconcile is namespaced by
  // `source` so an OS-package scan never resolves an app-dependency finding.
  packageEcosystem: text("package_ecosystem"),
  packageVersion: text("package_version"),
  severity: text("severity", { enum: ["critical", "high", "medium", "low", "unknown"] }).notNull().default("unknown"),
  cvssScore: real("cvss_score"),
  summary: text("summary"),
  fixedIn: text("fixed_in"), // first fixed version, when the advisory publishes one
  status: text("status", { enum: ["active", "resolved"] }).notNull().default("active"),
  firstSeen: timestamp("first_seen").defaultNow(),
  lastSeen: timestamp("last_seen").defaultNow(),
}, (table) => [
  index("idx_vuln_findings_tenant_hostname").on(table.tenantId, table.hostname),
  index("idx_vuln_findings_tenant_status").on(table.tenantId, table.status),
]);

// Asset to network segment mapping
export const assetSegmentMapping = pgTable("asset_segment_mapping", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  assetId: varchar("asset_id").references(() => networkAssets.id, { onDelete: "cascade" }),
  segmentId: varchar("segment_id").references(() => networkSegments.id, { onDelete: "cascade" }),
  assignedAt: timestamp("assigned_at").defaultNow(),
});

// Mobile device registrations for push notifications
export const mobileDevices = pgTable("mobile_devices", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").references(() => users.id, { onDelete: "cascade" }),
  deviceToken: text("device_token").notNull(), // FCM/APNS token
  platform: text("platform", { enum: ["ios", "android"] }).notNull(),
  deviceInfo: jsonb("device_info"), // Device model, OS version, etc.
  isActive: boolean("is_active").default(true),
  lastUsed: timestamp("last_used").defaultNow(),
  createdAt: timestamp("created_at").defaultNow(),
});

// Insert schemas for new tables
export const insertRoleSchema = createInsertSchema(roles).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertNotificationChannelSchema = createInsertSchema(notificationChannels).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertAlertRuleSchema = createInsertSchema(alertRules).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

// ── Network inventory input contracts (v78 EXPANDED-V78-002 / -003) ─────────
//
// `networkAssets.name`, `.assetType`, `.criticality`, `.status` and
// `networkSegments.name`, `.networkRange` are plain `text` columns, so a bare
// `createInsertSchema()` validated exactly what the column promises: any string.
// `POST /api/network-assets {"name":"","ipAddress":"not-an-ip","criticality":"x"}`
// therefore returned 200 and persisted the row, and the PATCH path could corrupt a
// previously valid asset the same way. The UI's select boxes were the only thing
// enforcing the vocabulary, which protects nobody calling the API, the CSV
// importers, or an automation.
//
// The refinements live on the INSERT schemas rather than in a route-local schema
// on purpose: every ingress path already funnels through these two objects
// (`POST`/`PATCH /api/network-assets`, `POST`/`PATCH /api/network-segments`, both
// dedicated CSV importers, and the generic `/api/import` at routes.ts), so
// tightening here closes all of them at once and leaves no secondary route to
// bypass. Each refinement is applied per FIELD via `.extend()`, never as an
// object-level `.superRefine()`, because the latter yields a ZodEffects and the
// PATCH routes need `.partial()`, which only a ZodObject has.

/**
 * The supported asset vocabulary. This is deliberately the UNION of what the
 * assets UI offers and what ExSIEM's own writers produce — narrowing it to the
 * ten select options would have rejected the product's own rows: asset discovery
 * writes `unknown` (assetDiscovery.ts), the demo and integration seeders write
 * `domain_controller`, and agent registration writes `endpoint` (routes.ts).
 * A closed enum that rejects the platform's own values is not validation, it is
 * an outage.
 */
// The three lists live in shared/vocabularies.ts (no database code), for the
// same reason as AI_TASK_TYPES above.
export { NETWORK_ASSET_TYPES, NETWORK_ASSET_CRITICALITIES, NETWORK_ASSET_STATUSES };

/**
 * Fold the spellings a CSV cell or a hand-written API call realistically uses onto
 * the canonical token: `"Domain Controller"`, `"domain-controller"` and
 * `"DOMAIN_CONTROLLER"` all mean `domain_controller`. Without this, closing the
 * enum would have turned working imports into row errors over letter case alone.
 * Anything that is not a string is passed through untouched so zod reports the
 * type error rather than this helper masking it.
 */
function canonicalToken(value: unknown): unknown {
  if (typeof value !== "string") return value;
  const t = value.trim().toLowerCase().replace(/[\s-]+/g, "_");
  return t === "" ? undefined : t;
}

const assetNameField = z.string().trim().min(1, "name is required").max(255);
const optionalIpOrCidrField = z.preprocess(
  blankToUndefined,
  z.string().max(255).refine(isIpOrCidr, { message: `ipAddress ${IP_OR_CIDR_MESSAGE}` }).nullable().optional(),
);

export const insertNetworkAssetSchema = createInsertSchema(networkAssets).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
}).extend({
  name: assetNameField,
  assetType: z.preprocess(canonicalToken, z.enum(NETWORK_ASSET_TYPES)),
  ipAddress: optionalIpOrCidrField,
  criticality: z.preprocess(canonicalToken, z.enum(NETWORK_ASSET_CRITICALITIES).nullable().optional()),
  status: z.preprocess(canonicalToken, z.enum(NETWORK_ASSET_STATUSES).nullable().optional()),
});

/**
 * PATCH form. `.strict()` (rather than the old bare `.partial()`) so an unknown key
 * — a typo'd field, or an attempt to smuggle a server-managed one — is a 400
 * instead of being silently dropped, and `tenantId` is omitted so ownership stays
 * server-assigned. Validation is total: zod parses every supplied field before the
 * route touches storage, so a rejected PATCH never half-writes a valid asset.
 */
export const patchNetworkAssetSchema = partialForPatch(insertNetworkAssetSchema)
  .omit({ tenantId: true })
  .strict();

export const insertNetworkSegmentSchema = createInsertSchema(networkSegments).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
}).extend({
  name: z.string().trim().min(1, "name is required").max(255),
  // `network_range` is documented as CIDR notation in the column, the segment form
  // and the CSV template, so an explicit prefix length is REQUIRED here: a bare
  // `10.0.0.0` in a range field is ambiguous, and picking a prefix on the author's
  // behalf makes a segment silently cover more or less than it says.
  networkRange: z.string().trim().max(64).refine(isCidr, { message: `networkRange ${CIDR_MESSAGE}` }),
});

export const patchNetworkSegmentSchema = partialForPatch(insertNetworkSegmentSchema)
  .omit({ tenantId: true })
  .strict();

export const insertMobileDeviceSchema = createInsertSchema(mobileDevices).omit({
  id: true,
  createdAt: true,
});

export const insertVulnerabilityFindingSchema = createInsertSchema(vulnerabilityFindings).omit({
  id: true,
  firstSeen: true,
  lastSeen: true,
});

// MISP configuration and integration
export const mispConfigurations = pgTable("misp_configurations", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(), // Friendly name for this MISP instance
  description: text("description"), // Optional free-text note shown in the config UI
  url: text("url").notNull(), // MISP API URL (e.g., https://misp.example.com)
  apiKey: text("api_key").notNull(), // MISP API key for authentication
  isEnabled: boolean("is_enabled").default(true),
  syncDirection: text("sync_direction", { 
    enum: ["pull", "push", "bidirectional"] 
  }).default("pull"), // How to sync with MISP
  lastSync: timestamp("last_sync"),
  syncInterval: integer("sync_interval").default(3600), // Sync interval in seconds
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// Threat intelligence feeds: persistent, per-tenant. Replaces the previous
// in-memory feedRegistry in server/threatIntelHub.ts.
export const threatIntelFeeds = pgTable("threat_intel_feeds", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  type: text("type", { enum: ["taxii", "misp", "csv", "json", "abusech", "otx"] }).notNull(),
  url: text("url").notNull(),
  apiKey: text("api_key"),
  isEnabled: boolean("is_enabled").default(true).notNull(),
  pollIntervalMinutes: integer("poll_interval_minutes").default(60).notNull(),
  lastPollAt: timestamp("last_poll_at"),
  iocCount: integer("ioc_count").default(0).notNull(),
  status: text("status", { enum: ["active", "error", "disabled"] }).default("active").notNull(),
  lastError: text("last_error"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

// IOC management system
export const iocEntries = pgTable("ioc_entries", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  type: text("type", { 
    enum: ["IP", "Domain", "URL", "Hash", "Email", "Registry", "File"] 
  }).notNull(),
  value: text("value").notNull(),
  confidence: integer("confidence").default(50), // 0-100 confidence score
  source: text("source").notNull(), // Source of the IOC (MISP, VirusTotal, etc.)
  tags: text("tags").array().default([]),
  description: text("description"),
  firstSeen: timestamp("first_seen").defaultNow(),
  lastSeen: timestamp("last_seen").defaultNow(),
  threatLevel: text("threat_level", { 
    enum: ["low", "medium", "high", "critical"] 
  }).default("medium"),
  isActive: boolean("is_active").default(true),
  mispEventId: varchar("misp_event_id"), // Reference to MISP event
  mispUuid: varchar("misp_uuid"), // MISP UUID for this attribute
  tlp: text("tlp", { enum: ["white", "green", "amber", "red"] }).default("white"),
  detectionCount: integer("detection_count").default(0),
  falsePositiveCount: integer("false_positive_count").default(0),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  // idx_ioc_entries_tenant removed: strict prefix of ioc_entries_tenant_type_value_unique. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_ioc_entries_type").on(table.type),
  index("idx_ioc_entries_value").on(table.value),
  index("idx_ioc_entries_last_seen").on(table.lastSeen),
  // idx_ioc_entries_tenant_type removed: strict prefix of ioc_entries_tenant_type_value_unique. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  // Prevent duplicate IOC entries for the same (tenant, type, value). Without
  // this, concurrent POST /api/iocs requests for the same indicator race
  // and create N rows; threat-intel polling re-runs would also duplicate.
  // The POST handler catches 23505 and returns the existing row.
  uniqueIndex("ioc_entries_tenant_type_value_unique").on(table.tenantId, table.type, table.value),
]);

// Reference sets for organizing IOCs
export const referencesets = pgTable("referencesets", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(),
  description: text("description"),
  category: text("category").notNull(),
  isPublic: boolean("is_public").default(false),
  owner: text("owner").notNull(),
  tags: text("tags").array().default([]),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// Link IOCs to reference sets
export const iocReferenceSetMapping = pgTable("ioc_referenceset_mapping", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  iocId: varchar("ioc_id").references(() => iocEntries.id, { onDelete: "cascade" }),
  referenceSetId: varchar("reference_set_id").references(() => referencesets.id, { onDelete: "cascade" }),
  createdAt: timestamp("created_at").defaultNow(),
});

// The actual VALUES in a reference set — the piece that made the feature inert
// when absent (a reference set had metadata but held no members, and nothing
// could test membership). Detection rules test membership via the
// `in_referenceset` / `not_in_referenceset` operators against a set's name.
export const referenceSetEntries = pgTable("reference_set_entries", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  referenceSetId: varchar("reference_set_id").notNull().references(() => referencesets.id, { onDelete: "cascade" }),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  value: text("value").notNull(),
  addedBy: varchar("added_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  // One row per (set, value); a re-add is idempotent (ON CONFLICT DO NOTHING).
  uniqueIndex("reference_set_entries_set_value_uidx").on(table.referenceSetId, table.value),
  // reference_set_entries_set_idx removed: strict prefix of reference_set_entries_set_value_uidx. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("reference_set_entries_tenant_idx").on(table.tenantId),
]);

// Records exactly which rows the demo seeder created, so "Purge demo data" can
// delete precisely those and nothing else (never a real row). Keyed by table +
// row id; a purge deletes by these ids then clears the ledger.
export const demoSeedLedger = pgTable("demo_seed_ledger", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").notNull(),
  tableName: text("table_name").notNull(),
  rowId: varchar("row_id").notNull(),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("demo_seed_ledger_tenant_idx").on(table.tenantId),
]);

// Additional types
export type Role = typeof roles.$inferSelect;
export type InsertRole = z.infer<typeof insertRoleSchema>;
export type NotificationChannel = typeof notificationChannels.$inferSelect;
export type InsertNotificationChannel = z.infer<typeof insertNotificationChannelSchema>;
export type AlertRule = typeof alertRules.$inferSelect;
export type InsertAlertRule = z.infer<typeof insertAlertRuleSchema>;
export type NetworkAsset = typeof networkAssets.$inferSelect;
export type InsertNetworkAsset = z.infer<typeof insertNetworkAssetSchema>;
export type NetworkSegment = typeof networkSegments.$inferSelect;
export type InsertNetworkSegment = z.infer<typeof insertNetworkSegmentSchema>;
export type MobileDevice = typeof mobileDevices.$inferSelect;
export type InsertMobileDevice = z.infer<typeof insertMobileDeviceSchema>;
export type VulnerabilityFinding = typeof vulnerabilityFindings.$inferSelect;
export type InsertVulnerabilityFinding = z.infer<typeof insertVulnerabilityFindingSchema>;

// Offenses and incident tracking
export const offenses = pgTable("offenses", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  title: text("title").notNull(),
  description: text("description").notNull(),
  severity: text("severity", { enum: ["critical", "high", "medium", "low"] }).notNull(),
  status: text("status", { enum: ["open", "investigating", "resolved", "closed", "false_positive"] }).default("open"),
  category: text("category").notNull(), // e.g., "malware", "data_breach", "unauthorized_access"
  source: text("source").notNull(), // Source that detected the offense
  assignedTo: varchar("assigned_to").references(() => users.id),
  riskScore: integer("risk_score").default(0), // 0-100 risk assessment
  impactAssessment: text("impact_assessment"),
  responseActions: jsonb("response_actions"), // Array of actions taken
  iocCount: integer("ioc_count").default(0),
  logCount: integer("log_count").default(0), // Number of associated logs
  artifactCount: integer("artifact_count").default(0), // Number of digital artifacts
  relatedOffenses: text("related_offenses").array(), // IDs of related offenses
  mispTags: text("misp_tags").array(), // MISP threat intelligence tags
  // Generic categorization tags applied by the SOAR `tag_entity` action (jsonb
  // array). A boot ADD COLUMN IF NOT EXISTS in server/index.ts backfills existing
  // DBs — without the column the SOAR action's UPDATE threw on every run.
  tags: jsonb("tags").default([]),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdBy: varchar("created_by").references(() => users.id),
  firstSeen: timestamp("first_seen").defaultNow(),
  lastUpdated: timestamp("last_updated").defaultNow(),
  resolvedAt: timestamp("resolved_at"),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  // Trailing created_at is load-bearing and must match dbOptimize's declaration
  // of this name: the dashboard queries are `WHERE tenant_id=? AND status=? ORDER
  // BY created_at DESC LIMIT n`. Without it the planner cannot walk the index in
  // order and falls back to scan-then-sort. Declaring a shorter key list here does
  // not merely lose the tail — it makes the longer declaration unbuildable, since
  // CREATE INDEX IF NOT EXISTS matches on the name alone.
  index("idx_offenses_tenant_status").on(table.tenantId, table.status, table.createdAt),
  index("idx_offenses_severity").on(table.severity),
  index("idx_offenses_created_at").on(table.createdAt),
  index("idx_offenses_assigned_to").on(table.assignedTo),
]);

// F-014: immutable deletion archive (recycle bin). Deleting an offense is a hard
// DELETE (it must leave all 51 offense read paths — dashboards, ExQL, engines —
// clean, which a soft-delete flag can't guarantee without auditing every one).
// To preserve chain-of-custody, deleteOffense snapshots the full offense plus its
// alert/anomaly/case links and log→offense evidence mappings into this table
// BEFORE the delete, so no security evidence is ever permanently destroyed and an
// admin can restore it. Append-only; rows are removed only on a successful restore.
export const offenseDeletions = pgTable("offense_deletions", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  offenseId: varchar("offense_id").notNull(),
  tenantId: varchar("tenant_id"),
  snapshot: jsonb("snapshot").notNull(), // { offense, alertIds, anomalyIds, caseIds, logMappings }
  deletedBy: varchar("deleted_by"),
  deletedAt: timestamp("deleted_at").defaultNow(),
}, (table) => [
  index("idx_offense_deletions_tenant").on(table.tenantId, table.deletedAt),
  index("idx_offense_deletions_offense").on(table.offenseId),
]);
export type OffenseDeletion = typeof offenseDeletions.$inferSelect;

export const offenseArtifacts = pgTable("offense_artifacts", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  offenseId: varchar("offense_id").references(() => offenses.id, { onDelete: "cascade" }),
  artifactType: text("artifact_type", { 
    enum: ["ip_address", "domain", "url", "file_hash", "email", "user_account", "process", "registry_key", "certificate", "malware_sample"] 
  }).notNull(),
  value: text("value").notNull(),
  description: text("description"),
  source: text("source").notNull(),
  confidence: integer("confidence").default(50),
  isMalicious: boolean("is_malicious").default(false),
  threatIntelMatch: boolean("threat_intel_match").default(false),
  metadata: jsonb("metadata"),
  retentionDays: integer("retention_days").default(365),  // Max 1 year
  expiresAt: timestamp("expires_at"),
  relevanceScore: real("relevance_score").default(100),   // 0-100, decays over time
  lastRelevanceUpdate: timestamp("last_relevance_update").defaultNow(),
  linkedOffenseCount: integer("linked_offense_count").default(1), // How many cases reference this artifact value
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  firstSeen: timestamp("first_seen").defaultNow(),
  lastSeen: timestamp("last_seen").defaultNow(),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_offense_artifacts_offense").on(table.offenseId),
  // idx_offense_artifacts_tenant removed: strict prefix of idx_offense_artifacts_tenant_value. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_offense_artifacts_type").on(table.artifactType),
  index("idx_offense_artifacts_value").on(table.value),
  index("idx_offense_artifacts_tenant_value").on(table.tenantId, table.value),
  index("idx_offense_artifacts_expires").on(table.expiresAt).where(sql`${table.expiresAt} IS NOT NULL`),
  index("idx_offense_artifacts_relevance").on(table.relevanceScore),
]);

// Log to offense associations
export const logOffenseMapping = pgTable("log_offense_mapping", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  logId: varchar("log_id").references(() => securityLogs.id, { onDelete: "cascade" }),
  offenseId: varchar("offense_id").references(() => offenses.id, { onDelete: "cascade" }),
  relevance: text("relevance", { enum: ["primary", "supporting", "related", "context"] }).default("related"),
  confidence: integer("confidence").default(50),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_log_offense_mapping_log").on(table.logId),
  index("idx_log_offense_mapping_offense").on(table.offenseId),
  // One mapping per (log, offense). Makes ON CONFLICT DO NOTHING an actual dedup so
  // offense.log_count can be incremented only by newly-inserted unique rows (FIND-02):
  // a single source log producing several stitched alerts must count once, not once
  // per alert. Enforced at runtime via dbOptimize's CREATE UNIQUE INDEX (with dedup).
  uniqueIndex("uq_log_offense_mapping_log_offense")
    .on(table.logId, table.offenseId)
    .where(sql`${table.logId} IS NOT NULL AND ${table.offenseId} IS NOT NULL`),
]);

// Offense timeline and activity tracking
export const offenseActivities = pgTable("offense_activities", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  offenseId: varchar("offense_id").references(() => offenses.id, { onDelete: "cascade" }),
  activityType: text("activity_type", {
    enum: ["created", "updated", "assigned", "status_changed", "comment_added", "artifact_added", "log_linked", "resolved", "note_added"]
  }).notNull(),
  description: text("description").notNull(),
  userId: varchar("user_id").references(() => users.id),
  metadata: jsonb("metadata"),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_offense_activities_offense").on(table.offenseId),
]);

// Case management notes for offenses
export const offenseNotes = pgTable("offense_notes", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  offenseId: varchar("offense_id").references(() => offenses.id, { onDelete: "cascade" }).notNull(),
  title: text("title").notNull(),
  content: text("content").notNull(),
  noteType: text("note_type", {
    enum: ["investigation", "analysis", "evidence", "action_taken", "decision", "communication", "technical", "general"]
  }).default("general"),
  priority: text("priority", { enum: ["critical", "high", "medium", "low"] }).default("medium"),
  tags: text("tags").array(),
  isPrivate: boolean("is_private").default(false),
  authorId: varchar("author_id").references(() => users.id).notNull(),
  editedBy: varchar("edited_by").references(() => users.id),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  aiAccessible: boolean("ai_accessible").default(true),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_offense_notes_offense").on(table.offenseId),
]);

// File attachments for case management notes
export const noteAttachments = pgTable("note_attachments", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  noteId: varchar("note_id").references(() => offenseNotes.id, { onDelete: "cascade" }).notNull(),
  offenseId: varchar("offense_id").references(() => offenses.id, { onDelete: "cascade" }).notNull(),
  filename: text("filename").notNull(),
  originalName: text("original_name").notNull(),
  mimeType: text("mime_type").notNull(),
  fileSize: integer("file_size").notNull(),
  storagePath: text("storage_path").notNull(),
  description: text("description"),
  fileType: text("file_type", {
    enum: ["screenshot", "document", "image", "log", "pcap", "evidence", "report", "other"]
  }).default("other"),
  uploadedBy: varchar("uploaded_by").references(() => users.id).notNull(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_note_attachments_note").on(table.noteId),
  index("idx_note_attachments_offense").on(table.offenseId),
]);

// Insert schemas for offense tables
export const insertOffenseSchema = createInsertSchema(offenses).omit({
  id: true,
  createdAt: true,
  lastUpdated: true,
});

export const insertOffenseArtifactSchema = createInsertSchema(offenseArtifacts).omit({
  id: true,
  createdAt: true,
});

export const insertLogOffenseMappingSchema = createInsertSchema(logOffenseMapping).omit({
  id: true,
  createdAt: true,
});

export const insertOffenseActivitySchema = createInsertSchema(offenseActivities).omit({
  id: true,
  createdAt: true,
});

export const insertOffenseNoteSchema = createInsertSchema(offenseNotes).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertNoteAttachmentSchema = createInsertSchema(noteAttachments).omit({
  id: true,
  createdAt: true,
});

// MISP and IOC insert schemas
export const insertMispConfigurationSchema = createInsertSchema(mispConfigurations).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertIocEntrySchema = createInsertSchema(iocEntries).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertReferenceSetSchema = createInsertSchema(referencesets).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertIocReferenceSetMappingSchema = createInsertSchema(iocReferenceSetMapping).omit({
  id: true,
  createdAt: true,
});

// AI Query Cache for cost optimization
export const aiQueryCache = pgTable("ai_query_cache", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  queryHash: text("query_hash").notNull().unique(), // SHA256 hash of query + context
  originalQuery: text("original_query").notNull(),
  contextType: text("context_type", { enum: ["offense", "log_search", "general", "threat_analysis"] }).notNull(),
  contextId: text("context_id"), // Offense ID, log file ID, etc.
  aiModel: text("ai_model").notNull(),
  response: jsonb("response").notNull(), // The cached AI response
  responseTime: integer("response_time"), // Response time in milliseconds
  tokenCount: integer("token_count"), // Approximate tokens used
  estimatedCost: decimal("estimated_cost", { precision: 10, scale: 6 }), // Cost in USD
  hitCount: integer("hit_count").default(1), // How many times this cache was used
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  userId: varchar("user_id").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  lastAccessedAt: timestamp("last_accessed_at").defaultNow(),
  expiresAt: timestamp("expires_at"), // Cache expiration time
});

// Additional types for offenses
export type Offense = typeof offenses.$inferSelect;
export type InsertOffense = z.infer<typeof insertOffenseSchema>;
export type OffenseArtifact = typeof offenseArtifacts.$inferSelect;
export type InsertOffenseArtifact = z.infer<typeof insertOffenseArtifactSchema>;
export type LogOffenseMapping = typeof logOffenseMapping.$inferSelect;
export type InsertLogOffenseMapping = z.infer<typeof insertLogOffenseMappingSchema>;
export type OffenseActivity = typeof offenseActivities.$inferSelect;
export type InsertOffenseActivity = z.infer<typeof insertOffenseActivitySchema>;
export type OffenseNote = typeof offenseNotes.$inferSelect;
export type InsertOffenseNote = z.infer<typeof insertOffenseNoteSchema>;
export type NoteAttachment = typeof noteAttachments.$inferSelect;
export type InsertNoteAttachment = z.infer<typeof insertNoteAttachmentSchema>;

// AI Query Cache types
export type AiQueryCache = typeof aiQueryCache.$inferSelect;
export const insertAiQueryCacheSchema = createInsertSchema(aiQueryCache).omit({
  id: true,
  hitCount: true,
  createdAt: true,
  lastAccessedAt: true,
});
export type InsertAiQueryCache = z.infer<typeof insertAiQueryCacheSchema>;

// MISP and IOC types
export type MispConfiguration = typeof mispConfigurations.$inferSelect;
export type InsertMispConfiguration = z.infer<typeof insertMispConfigurationSchema>;
export type IocEntry = typeof iocEntries.$inferSelect;
export type InsertIocEntry = z.infer<typeof insertIocEntrySchema>;
export type ReferenceSet = typeof referencesets.$inferSelect;
export type InsertReferenceSet = z.infer<typeof insertReferenceSetSchema>;
export type ReferenceSetEntry = typeof referenceSetEntries.$inferSelect;
export const insertReferenceSetEntrySchema = createInsertSchema(referenceSetEntries).omit({ id: true, createdAt: true });
export type InsertReferenceSetEntry = z.infer<typeof insertReferenceSetEntrySchema>;
export type IocReferenceSetMapping = typeof iocReferenceSetMapping.$inferSelect;
export type InsertIocReferenceSetMapping = z.infer<typeof insertIocReferenceSetMappingSchema>;

// Onboarding schemas
export const insertOnboardingProgressSchema = createInsertSchema(onboardingProgress).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export type OnboardingProgress = typeof onboardingProgress.$inferSelect;
export type InsertOnboardingProgress = z.infer<typeof insertOnboardingProgressSchema>;

// Modern Agent Management System
export const agents = pgTable("agents", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(), // Human-readable name
  type: text("type").notNull(), // 'fluentbit', 'bindplane', 'opentelemetry', 'syslog', 'custom'
  apiKey: text("api_key").unique(), // Deprecated: never persisted anymore. Kept nullable for legacy rows; auth uses apiKeyHash only.
  apiKeyHash: text("api_key_hash").notNull(), // SHA-256 of the key — the ONLY secret stored at rest
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  
  // Agent metadata
  description: text("description"),
  hostname: text("hostname"),
  ipAddress: text("ip_address"),
  operatingSystem: text("operating_system"),
  agentVersion: text("agent_version"),
  
  // Configuration
  logSources: jsonb("log_sources").default([]), // Array of log source paths/configs
  tags: jsonb("tags").default([]), // Array of tags for categorization

  // Remote management — centrally-set config the agent pulls and applies
  // (fimPaths, intervals, SCA/inventory toggles, etc.), plus what the agent
  // last self-reported at register time (capabilities, nodeVersion).
  config: jsonb("config").default({}),
  configUpdatedAt: timestamp("config_updated_at").defaultNow(),

  // Cloud identity / IMDS context self-reported by the agent (exsiem-cloudmeta.js):
  // { cloud, instanceId, instanceType, region, zone, accountId/projectId/
  //   subscriptionId, privateIp, iamRole/serviceAccount, imageId, resourceGroup? }.
  // NEVER contains credentials — only the IAM ROLE NAME (the agent reads the role
  // name from IMDS, never the temporary keys). Nullable — null on a non-cloud
  // host or when the agent's cloud-metadata module is off. Requires `npm run
  // db:push` to add the column.
  cloudMetadata: jsonb("cloud_metadata"),

  // Optional membership in an agent group. The group carries a shared config
  // TEMPLATE; the agent's effective config is the group template deep-merged
  // with this row's own `config` overrides (agent-specific wins). Nullable —
  // an agent with no group just uses its own config. ON DELETE SET NULL: a
  // deleted group unassigns its members, it never deletes agents.
  groupId: varchar("group_id").references((): any => agentGroups.id, { onDelete: "set null" }),

  // Security & Status
  // active, inactive, revoked, suspended, decommissioning, uninstalled.
  //
  // "decommissioning" exists because REVOKING LOCKS AN AGENT OUT OF THE VERY
  // CHANNEL THAT WOULD REMOVE IT: authenticateAgent refuses anything that is not
  // active, so a revoked agent 401s on /api/agents/actions/pending and can never
  // be told to uninstall. It would sit installed and running on the endpoint
  // forever, retrying against a server that rejects it. A decommissioning agent
  // is allowed through on the action queue ONLY — not ingest, not config — for
  // exactly as long as it takes to receive its own removal.
  status: text("status").notNull().default("active"),
  lastSeen: timestamp("last_seen"),
  lastIpAddress: text("last_ip_address"),

  // ── Fleet health SLA (Wave 8b) ──────────────────────────────────────────────
  // Server-side heartbeat SLA + health monitoring. The agent already heartbeats;
  // the SERVER watches for an agent that goes silent (crashed/killed/network-cut/
  // attacker-disabled) or reports degraded resource health. All nullable/additive
  // — requires `npm run db:push` (or the equivalent ALTER) to add these columns.
  //
  // lastHeartbeatAt: set to now() on every POST /api/agents/heartbeat. Distinct
  //   from lastSeen (which any authenticated agent call bumps); this is the
  //   dedicated heartbeat clock the staleness sweep compares against.
  lastHeartbeatAt: timestamp("last_heartbeat_at"),
  // healthStatus: derived, never client-set directly.
  //   'healthy'  — heartbeating within SLA, resource metrics under thresholds.
  //   'degraded' — heartbeating, but a reported metric (cpu/ram/disk) is over the
  //                tenant policy threshold, or the agent flagged itself unhealthy.
  //   'stale'    — missed its heartbeat window (now - lastHeartbeatAt >
  //                staleAfterSecs). The agent is silent: crashed, killed, network
  //                partition, or deliberately disabled.
  //   'unknown'  — never heartbeated since this column was added / just registered.
  healthStatus: text("health_status").default("unknown"),
  // lastHealth: last reported metrics + derived flags, e.g.
  //   { cpuPercent, ramPercent, diskPercent, queueDepth, version, reportedAt,
  //     healthy: boolean, degradedReasons: string[] }.
  lastHealth: jsonb("last_health"),
  certificateFingerprint: text("certificate_fingerprint"), // For mTLS
  // Auth mode for this agent. 'api_key' (default) = Bearer only. 'mtls' = a
  // client cert is pinned (certificateFingerprint) and enforced in addition to
  // the Bearer key. Enforcement itself keys off certificateFingerprint presence
  // (the reliable persisted signal); this column is the human-readable mode.
  authMethod: text("auth_method").notNull().default("api_key"),
  
  // Audit fields
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
  revokedAt: timestamp("revoked_at"),
  revokedBy: varchar("revoked_by").references(() => users.id),
}, (table) => [
  // idx_agents_tenant removed: strict prefix of agents_tenant_name_unique. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_agents_group").on(table.groupId),
  // authenticateAgent looks up WHERE api_key_hash = $1 on EVERY agent poll
  // (config, pending actions/queries, heartbeats, log batches). Without this
  // index each poll sequential-scanned the agents table — continuous scans
  // that grow linearly with fleet size, on the same table the fleet UI reads.
  index("idx_agents_api_key_hash").on(table.apiKeyHash),
  // Prevent duplicate agent names within a tenant. Without this, concurrent
  // POST /api/agents with the same name produced N rows (a misconfigured
  // installer script re-running, an admin double-clicking the form, an
  // API caller retrying on timeout). Names need to be unique per tenant
  // so operators can refer to agents by name in routing rules.
  uniqueIndex("agents_tenant_name_unique").on(table.tenantId, table.name),
]);

// ── Agent groups (fleet ergonomics) ───────────────────────────────────────────
// A named group carries a PARTIAL agent-config TEMPLATE. Every member agent's
// effective config = this template deep-merged with the agent's own `config`
// overrides (agent-specific wins; see server/agentConfig.ts resolveAgentConfig).
// `configUpdatedAt` bumps whenever the template changes so every member re-pulls
// on its next heartbeat (the agent re-pulls when EITHER its own or its group's
// configUpdatedAt is newer than what it last saw). Tenant-scoped.
export const agentGroups = pgTable("agent_groups", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  // Partial agent-config template — same whitelisted shape as
  // updateAgentConfigSchema, applied under (i.e. overridden by) each member's
  // own config. Lets an admin flip a setting (e.g. enableAutoUpgrade) across a
  // whole fleet at once.
  config: jsonb("config").default({}).notNull(),
  configUpdatedAt: timestamp("config_updated_at").defaultNow(),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  // idx_agent_groups_tenant removed: strict prefix of agent_groups_tenant_name_unique. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  uniqueIndex("agent_groups_tenant_name_unique").on(table.tenantId, table.name),
]);

export const insertAgentGroupSchema = createInsertSchema(agentGroups).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  configUpdatedAt: true,
});

export type AgentGroup = typeof agentGroups.$inferSelect;
export type InsertAgentGroup = z.infer<typeof insertAgentGroupSchema>;

// ── Agent enrollment tokens (fleet deployment) ────────────────────────────────
// A SHARED, tenant-scoped credential that lets an endpoint self-enroll and be
// issued its OWN unique agent API key on first boot.
//
// Why this exists: the per-agent installer bakes a unique key into the download
// and rotates it on every re-download ("latest installer wins"). That is correct
// for a handful of endpoints and unusable past that — a thousand machines meant a
// thousand UI visits, a thousand downloads and a thousand distinct artifacts, so
// there was nothing a GPO/Intune/SCCM package could ship. One token + one MSI is
// what makes a fleet rollout a single artifact.
//
// This is deliberately MULTI-USE, which is the opposite of
// cluster_enrollment_tokens (single-use, see server/nodeRegistry.ts). The
// difference is not an oversight. A cluster node is a rare, high-privilege,
// operator-driven event where single-use is affordable; an endpoint rollout is a
// bulk, unattended event where single-use cannot work at all. The bounds that
// replace single-use are: an expiry (always set), an optional max-use count, and
// revocation — plus the token buying only what enrollment buys, namely one
// freshly-minted per-agent key.
//
// SECURITY PROPERTIES, stated because a shared credential deserves them stated:
//  - Stored as SHA-256 ONLY (tokenHash), exactly like agents.apiKeyHash. The
//    plaintext exists in the operator's clipboard and the deployment package,
//    never at rest here. tokenPrefix is the first 8 plaintext chars, kept so the
//    UI can identify a token in a list without holding the secret.
//  - tenantId comes from the TOKEN ROW, never from the enrolling machine's
//    request body. This is the same rule cluster enrollment learned the hard way
//    (EX-002): a caller-supplied tenantId let any key holder bind itself to an
//    arbitrary victim tenant.
//  - Enrolling NEVER adopts an existing agent row. A token holder cannot claim
//    to be "dc01" and take over that host's identity, config or telemetry
//    stream; each enrollment creates a new row with a collision-safe name. The
//    cost is that a re-imaged host appears as a new agent and the stale row must
//    be pruned, which is visible and reversible. Identity hijack would be
//    neither.
//  - defaultGroupId is what makes a fleet rollout useful rather than merely
//    possible. Every agent capability ships OFF by default, so a thousand
//    self-enrolled agents would otherwise sit silent until someone configured
//    each one. Enrolled agents join this group and inherit its config template
//    immediately.
export const agentEnrollmentTokens = pgTable("agent_enrollment_tokens", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  // Operator-facing label, e.g. "Corp laptops — GPO rollout Q3".
  name: text("name").notNull(),
  description: text("description"),
  // SHA-256 of the plaintext token — the ONLY secret stored at rest.
  tokenHash: text("token_hash").notNull(),
  // First 8 chars of the plaintext, for identification in the UI. Not a secret:
  // 8 chars of a 64-char hex token leaves 224 bits unguessed.
  tokenPrefix: text("token_prefix").notNull(),
  // Enrolled agents join this group and inherit its config template, so a fleet
  // rollout arrives with capabilities already on. Nullable — no group means the
  // agents enroll with everything off, which is valid but rarely what you want.
  // ON DELETE SET NULL matches agents.groupId: deleting a group never breaks a
  // token, it just stops assigning membership.
  defaultGroupId: varchar("default_group_id").references((): any => agentGroups.id, { onDelete: "set null" }),
  // NULL = unlimited within the expiry window. A number caps total enrollments,
  // so a token scoped to a known rollout size cannot be replayed indefinitely if
  // it leaks out of the deployment package.
  maxUses: integer("max_uses"),
  useCount: integer("use_count").notNull().default(0),
  // NOT NULL on purpose — a shared credential with no expiry is a permanent one.
  //
  // withTimezone is REQUIRED here and is a deliberate deviation from the plain
  // `timestamp()` most of this schema uses. This column is compared against
  // NOW() inside consumeAgentEnrollmentToken's WHERE clause, and `timestamp
  // without time zone` makes PostgreSQL cast NOW() to the SESSION's local time
  // before comparing. Measured on a live PostgreSQL 16 with a value one hour in
  // the future:
  //
  //   SET TimeZone='UTC'              → still_valid = t   (correct)
  //   SET TimeZone='America/New_York' → still_valid = t   (but stays valid ~5h too long)
  //   SET TimeZone='Asia/Tokyo'       → still_valid = f   (expired 8h EARLY)
  //
  // So a database east of UTC kills tokens before their stated expiry — a short
  // rollout token could be dead on arrival — and one west of UTC keeps them
  // alive past it, which is the security-relevant direction for a credential
  // whose expiry is one of only three things bounding it. timestamptz stores an
  // unambiguous instant, so `expires_at > NOW()` is correct under every session
  // timezone, and node-postgres hands JS a correct Date instead of one
  // reinterpreted in the app server's local zone.
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  lastUsedAt: timestamp("last_used_at"),
  revokedAt: timestamp("revoked_at"),
  revokedBy: varchar("revoked_by").references(() => users.id),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  // Enrollment looks up WHERE token_hash = $1 on every enrolling machine. A
  // GPO rollout is a thundering herd by construction (a whole OU boots at once),
  // so this lookup must never sequential-scan.
  uniqueIndex("agent_enrollment_tokens_hash_unique").on(table.tokenHash),
  index("idx_agent_enrollment_tokens_tenant").on(table.tenantId),
]);

export const insertAgentEnrollmentTokenSchema = createInsertSchema(agentEnrollmentTokens).omit({
  id: true,
  tokenHash: true,
  tokenPrefix: true,
  useCount: true,
  lastUsedAt: true,
  revokedAt: true,
  revokedBy: true,
  createdAt: true,
  updatedAt: true,
});

/** Admin-facing create payload. The token itself is server-minted, never supplied. */
export const createAgentEnrollmentTokenSchema = z.object({
  name: z.string().min(1).max(200),
  description: z.string().max(1000).optional(),
  defaultGroupId: z.string().uuid().nullable().optional(),
  // Bounded rather than open: a token that outlives the rollout it was made for
  // is the failure mode this whole table is trying to avoid. One year is the
  // ceiling, 30 days the default.
  expiresInDays: z.number().int().min(1).max(365).default(30),
  maxUses: z.number().int().min(1).max(100000).nullable().optional(),
}).strict();

/** Machine-facing enrollment payload. No tenantId — it comes from the token row. */
export const agentEnrollRequestSchema = z.object({
  hostname: z.string().min(1).max(253),
  platform: z.string().max(100).optional(),
  version: z.string().max(50).optional(),
  nodeVersion: z.string().max(50).optional(),
}).strict();

export type AgentEnrollmentToken = typeof agentEnrollmentTokens.$inferSelect;
export type InsertAgentEnrollmentToken = z.infer<typeof insertAgentEnrollmentTokenSchema>;

// ── Agent health policy (fleet health SLA, Wave 8b) ────────────────────────────
// One row per tenant (upserted). Defines the heartbeat SLA + resource-health
// thresholds the server-side health sweep (server/agentHealth.ts) uses to flag
// agents stale/degraded and raise alerts through the normal alert pipeline.
//
// autoQuarantineOnTamper (DEFAULT OFF, heavily caveated): when enabled, an agent
// that is STILL REACHABLE (heartbeating within SLA) AND has a recent tamper event
// gets an isolate_host active-response action auto-enqueued. This CANNOT quarantine
// a SILENT agent — a dead/killed agent can't receive or execute the command, so
// silent-agent handling is strictly detect + alert + status-change. Auto-quarantine
// only makes sense for a reporting-but-flagged agent (tamper detected / health
// degraded), never for one that has already gone dark. Requires `npm run db:push`.
export const agentHealthPolicies = pgTable("agent_health_policies", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  // Missed-heartbeat window before an agent is marked 'stale' (default 5 min).
  staleAfterSecs: integer("stale_after_secs").notNull().default(300),
  // Resource thresholds — a reported metric at/over its threshold marks the agent
  // 'degraded'. 0-100 percentages.
  degradedCpuPct: integer("degraded_cpu_pct").notNull().default(90),
  degradedRamPct: integer("degraded_ram_pct").notNull().default(90),
  degradedDiskPct: integer("degraded_disk_pct").notNull().default(90),
  // DEFAULT OFF — see table comment. Auto-isolate a REACHABLE, tamper-flagged agent.
  autoQuarantineOnTamper: boolean("auto_quarantine_on_tamper").notNull().default(false),
  // Master switch for the whole SLA on this tenant.
  enabled: boolean("enabled").notNull().default(true),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  uniqueIndex("agent_health_policies_tenant_unique").on(table.tenantId),
]);

export const insertAgentHealthPolicySchema = createInsertSchema(agentHealthPolicies).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

// Editable subset — what PUT /api/fleet/health-policy accepts (tenantId comes
// from the request scope, never the body).
export const updateAgentHealthPolicySchema = z.object({
  staleAfterSecs: z.number().int().min(30).max(86400).optional(),
  degradedCpuPct: z.number().int().min(1).max(100).optional(),
  degradedRamPct: z.number().int().min(1).max(100).optional(),
  degradedDiskPct: z.number().int().min(1).max(100).optional(),
  autoQuarantineOnTamper: z.boolean().optional(),
  enabled: z.boolean().optional(),
}).strict();

export type AgentHealthPolicy = typeof agentHealthPolicies.$inferSelect;
export type InsertAgentHealthPolicy = z.infer<typeof insertAgentHealthPolicySchema>;

// Agent activity and health monitoring
export const agentActivity = pgTable("agent_activity", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  agentId: varchar("agent_id").references(() => agents.id).notNull(),
  activityType: text("activity_type").notNull(),
  timestamp: timestamp("timestamp").defaultNow(),
  ipAddress: text("ip_address"),
  userAgent: text("user_agent"),
  logsProcessed: integer("logs_processed").default(0),
  bytesTransferred: integer("bytes_transferred").default(0),
  processingTimeMs: integer("processing_time_ms").default(0),
  status: text("status").notNull().default("success"),
  errorMessage: text("error_message"),
  metadata: jsonb("metadata").default({}),
}, (table) => [
  // idx_agent_activity_agent removed: strict prefix of idx_agent_activity_agent_ts. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_agent_activity_agent_ts").on(table.agentId, table.timestamp),
]);

// ── Active Response (server-commanded agent actions) ──────────────────────────
// An analyst or SOAR playbook enqueues a privileged action here; the endpoint
// agent polls, verifies, executes with strict guardrails, and reports back.
// SAFETY-CRITICAL: every row is a privileged command aimed at an endpoint.
export const AGENT_ACTION_TYPES = [
  "block_ip", "unblock_ip", "kill_process", "disable_user",
  "isolate_host", "unisolate_host",
  // Not a containment action. It rides this channel because the channel already
  // has what a remote upgrade needs and nothing else in the product does: an
  // HMAC over the command, a TTL, a mandatory reason, who asked, and a result
  // the agent reports back. Its own capability gate is enableRemoteUpgrade, NOT
  // enableActiveResponse — see agent/exsiem-agent.js actionsTick().
  "upgrade_agent",
  // Remove the agent FROM THE ENDPOINT: unregister its service/task, delete its
  // install directory, stop. Destructive and irreversible from the console, so
  // it is rate-capped with the containment actions below and needs the same
  // recorded reason. The agent reports the outcome BEFORE it removes itself —
  // an agent that vanished first would leave the console unable to tell
  // "uninstalled cleanly" from "went offline".
  "uninstall_agent",
  // Forensics and containment for a FILE, which the channel could not touch at
  // all: an analyst could kill the process and never get the binary that started
  // it, and could not take it out of harm's way from the console.
  //
  // collect_file   copy it to the server for analysis. Reads, changes nothing.
  // quarantine_file  move it somewhere it cannot execute, keeping its hash and
  //                  its original path so the move is REVERSIBLE.
  // restore_file   put a quarantined file back. Recovery must always exist:
  //                every quarantine engine eventually quarantines something it
  //                should not have. The console names the quarantine record
  //                (or sha256 + original path); the server resolves that into
  //                the signed {sha256, path, quarantinePath?} the agent acts
  //                on — canonicalRestoreParams in server/activeResponse.ts.
  "collect_file", "quarantine_file", "restore_file",
  // Run the diagnostics the agent already knows how to assemble and send it
  // back, so a support conversation does not start with "please email me the
  // logs" to someone who cannot reach the machine either.
  "collect_diagnostics",
  // Bounce the agent's own service/task. The smallest possible response to "it
  // is wedged", and the one thing an operator previously had to open a remote
  // session to do. The agent reports BEFORE it goes, like uninstall_agent.
  "restart_agent",
  // Reboot the machine. Availability-destructive, so it is rate-capped with the
  // containment actions and takes only a bounded delay — never a command, never
  // a "shutdown" that would leave the host off with nobody there to press the
  // power button.
  "restart_host",
  // Remove an autorun an attacker planted. Takes the EXACT {surface, id} the
  // agent itself reported through the persistence monitor and nothing else: a
  // console that could name a free path here could delete /etc/crontab, or
  // Winlogon\Userinit, on every host it manages. The agent re-enumerates and
  // acts only on an entry it can still see with that exact identifier. See
  // agent/exsiem-persist-remove.js for which surfaces it will and will not act
  // on, and why.
  "remove_persistence",
] as const;
export type AgentActionType = (typeof AGENT_ACTION_TYPES)[number];

export const AGENT_ACTION_STATUSES = [
  "pending", "sent", "acknowledged", "completed", "failed", "expired",
] as const;
export type AgentActionStatus = (typeof AGENT_ACTION_STATUSES)[number];

export const agentActions = pgTable("agent_actions", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  agentId: varchar("agent_id").references(() => agents.id, { onDelete: "cascade" }).notNull(),
  actionType: text("action_type").notNull(), // one of AGENT_ACTION_TYPES
  params: jsonb("params").default({}).notNull(), // {ip} | {pid}|{processName} | {username}
  status: text("status").notNull().default("pending"), // one of AGENT_ACTION_STATUSES
  reason: text("reason").notNull(), // why — required for audit
  requestedBy: varchar("requested_by").references(() => users.id),
  result: jsonb("result"), // agent outcome: {stdout, stderr, exitCode, message}
  ttlSecs: integer("ttl_secs").notNull().default(900),
  // HMAC-SHA256 over the canonical action payload so the agent can verify
  // (and the server can re-verify on the result callback) that the command
  // was not tampered with in flight. See computeActionSignature in routes.ts.
  signature: text("signature"),
  createdAt: timestamp("created_at").defaultNow(),
  sentAt: timestamp("sent_at"),
  completedAt: timestamp("completed_at"),
}, (table) => [
  index("idx_agent_actions_agent_status").on(table.agentId, table.status),
  index("idx_agent_actions_tenant_created").on(table.tenantId, table.createdAt),
]);

export const insertAgentActionSchema = createInsertSchema(agentActions).omit({
  id: true,
  createdAt: true,
  sentAt: true,
  completedAt: true,
});

export type AgentAction = typeof agentActions.$inferSelect;
export type InsertAgentAction = z.infer<typeof insertAgentActionSchema>;

// ── Live Query (osquery-style on-demand fleet interrogation) ──────────────────
// An analyst asks a live endpoint a one-shot READ-ONLY question and gets rows
// back within one poll interval — no waiting for the next scheduled scan. The
// server enqueues a signed, TTL-bounded query; the agent polls a Bearer machine
// endpoint, executes a FIXED allowlisted collector (never arbitrary shell), and
// POSTs the result rows. The allowlist below IS the safety boundary: no query
// type can run a command, write a file, or read outside its bounded collector.
export const AGENT_QUERY_TYPES = [
  "processes",         // running processes
  "connections",       // established/listening network connections (via netmon)
  "listening_ports",   // bound listening ports
  "users",             // local user accounts
  "installed_package", // params {name} -> present? + version
  "file",              // params {path} -> exists, size, sha256, mtime, mode
  "find_file",         // params {dir, namePattern} -> matching paths (bounded)
  "service_status",    // params {name} -> running?
  "kernel_modules",    // loaded kernel modules (Linux)
] as const;
export type AgentQueryType = (typeof AGENT_QUERY_TYPES)[number];

export const AGENT_QUERY_STATUSES = [
  "pending", "sent", "completed", "failed", "expired",
] as const;
export type AgentQueryStatus = (typeof AGENT_QUERY_STATUSES)[number];

// ── Fleet-wide live query broadcast ───────────────────────────────────────────
// An analyst asks the SAME read-only question of MANY agents at once. A single
// broadcast fans out into N per-agent agentQueries (each individually signed,
// TTL-bounded, and delivered through the SAME machine pull/result path — agents
// need ZERO changes). This batch row correlates the fan-out so the UI can show
// one aggregated fleet answer ("which of my 500 hosts has this file?"). The
// batch's rollup status is DERIVED from its child queries (see storage helper).
export const AGENT_QUERY_BATCH_STATUSES = [
  "pending", "in_progress", "completed", "partial", "expired",
] as const;
export type AgentQueryBatchStatus = (typeof AGENT_QUERY_BATCH_STATUSES)[number];

export const agentQueryBatches = pgTable("agent_query_batches", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  queryType: text("query_type").notNull(), // one of AGENT_QUERY_TYPES
  params: jsonb("params").default({}).notNull(), // {} | {name} | {path} | {dir,namePattern}
  // How the target set was chosen — {mode:'all'|'group'|'agents', groupId?, agentIds?}.
  // Persisted for audit; the actual per-agent fan-out lives in agent_queries.
  targetSpec: jsonb("target_spec").default({}).notNull(),
  requestedBy: varchar("requested_by").references(() => users.id),
  totalTargets: integer("total_targets").notNull().default(0),
  // Stored seed status; the authoritative rollup is computed from children on
  // read. Kept so a batch with zero targets still has a sensible resting state.
  status: text("status").notNull().default("pending"), // one of AGENT_QUERY_BATCH_STATUSES
  createdAt: timestamp("created_at").defaultNow(),
  completedAt: timestamp("completed_at"),
}, (table) => [
  index("idx_agent_query_batches_tenant_created").on(table.tenantId, table.createdAt),
]);

export const insertAgentQueryBatchSchema = createInsertSchema(agentQueryBatches).omit({
  id: true,
  createdAt: true,
  completedAt: true,
});

export type AgentQueryBatch = typeof agentQueryBatches.$inferSelect;
export type InsertAgentQueryBatch = z.infer<typeof insertAgentQueryBatchSchema>;

/**
 * Something an endpoint sent BACK: a collected file, a diagnostics bundle, or the
 * record of a quarantine.
 *
 * The bytes live on disk (EXSIEM_ARTIFACT_DIR), not in this row — a collected
 * binary or a diagnostics tarball is the wrong shape for a column, and a
 * database that fills up because someone collected a 200 MB core dump takes the
 * SIEM down with it. The row is the index: who, what, from where, and the sha256
 * to prove the bytes on disk are the bytes the endpoint sent.
 */
export const agentArtifacts = pgTable("agent_artifacts", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  agentId: varchar("agent_id").references(() => agents.id, { onDelete: "cascade" }).notNull(),
  // The action that asked for it. Nullable so a row survives action cleanup.
  actionId: varchar("action_id"),
  kind: text("kind").notNull(),            // file | diagnostics | quarantine
  sourcePath: text("source_path"),          // where it came from on the endpoint
  // Where a quarantined file now sits ON THE ENDPOINT, as the agent reported it
  // in its quarantine_file result (the result route writes this row). A
  // restore_file that names this row is resolved from these columns into the
  // signed {sha256, path, quarantinePath} the agent acts on, so the console
  // never has to remember the locator.
  quarantinePath: text("quarantine_path"),
  filename: text("filename").notNull(),
  sizeBytes: integer("size_bytes").notNull().default(0),
  sha256: text("sha256"),
  // Path on the SERVER. Null for a quarantine record: nothing was uploaded, the
  // file stayed on the endpoint where it can still be restored.
  storagePath: text("storage_path"),
  status: text("status").notNull().default("stored"), // stored | quarantined | restored | failed
  reason: text("reason"),
  requestedBy: varchar("requested_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_agent_artifacts_agent_created").on(table.agentId, table.createdAt),
  index("idx_agent_artifacts_tenant_created").on(table.tenantId, table.createdAt),
]);

export const insertAgentArtifactSchema = createInsertSchema(agentArtifacts).omit({ id: true, createdAt: true });
export type AgentArtifact = typeof agentArtifacts.$inferSelect;
export type InsertAgentArtifact = z.infer<typeof insertAgentArtifactSchema>;

// ── Staged rollout for fleet updates ─────────────────────────────────────────
/**
 * "Update the whole fleet" is one click, and a bad agent build reaches every
 * endpoint you have before anyone reads the first result. There is no undo: the
 * channel that would push a fix is the agent that just stopped working.
 *
 * A rollout puts a gate between waves. Wave 0 is the canary — a handful of
 * hosts. The rest is dispatched only once every canary member has upgraded AND
 * CHECKED BACK IN at the new version. "The agent reported success" is not the
 * signal; an agent can report success and then fail to start, and that is
 * precisely the failure mode worth catching, because it is the one that takes
 * the endpoint's monitoring with it.
 *
 * Failures are counted, not tolerated silently: `failureThreshold` failures in
 * a wave halt the rollout and every undispatched member is marked `skipped`.
 *
 * The distinction that makes this usable in a real fleet: an agent that took the
 * update and broke is a FAILURE and counts toward the threshold; an agent that
 * never collected the action (laptop shut, on holiday) is UNREACHABLE — the
 * build is not implicated, so it settles the wave without halting anything.
 * Without that split, the first person on leave stops your rollout.
 */
export const AGENT_ROLLOUT_STATUSES = [
  "in_progress", // at least one wave dispatched, more to come
  "completed",   // every wave dispatched and settled
  "halted",      // a wave failed its threshold, or an operator stopped it
] as const;
export type AgentRolloutStatus = (typeof AGENT_ROLLOUT_STATUSES)[number];

export const AGENT_ROLLOUT_MEMBER_STATUSES = [
  "pending",     // in a wave that has not been dispatched yet
  "dispatched",  // upgrade_agent enqueued, waiting on the agent
  "upgraded",    // the agent reported the upgrade done — NOT yet proof it works
  "healthy",     // checked back in at the target version after upgrading
  "failed",      // the upgrade failed, or it "succeeded" and never came back
  "unreachable", // never collected the action before its TTL — build not implicated
  "skipped",     // the rollout halted before this member's wave went out
] as const;
export type AgentRolloutMemberStatus = (typeof AGENT_ROLLOUT_MEMBER_STATUSES)[number];

/** Member states that will never change again without operator action. */
export const AGENT_ROLLOUT_TERMINAL_MEMBER_STATUSES = [
  "healthy", "failed", "unreachable", "skipped",
] as const;

export const agentUpgradeRollouts = pgTable("agent_upgrade_rollouts", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  // The version this rollout is driving the fleet to. A member is healthy only
  // when the agent reports THIS version back, so a rollout cannot be satisfied
  // by an agent that stayed where it was.
  targetVersion: text("target_version").notNull(),
  reason: text("reason").notNull(),
  requestedBy: varchar("requested_by").references(() => users.id),
  // Wave 0's size. Deliberately separate from waveSize: a canary is a few hosts
  // you can afford to lose, the waves after it are a quarter of the fleet.
  canarySize: integer("canary_size").notNull().default(3),
  waveSize: integer("wave_size").notNull().default(25),
  // How many failures in ONE wave halt the whole rollout.
  failureThreshold: integer("failure_threshold").notNull().default(1),
  // How long an agent has, after reporting the upgrade done, to check back in at
  // targetVersion before it is counted a failure. This is the window in which a
  // build that installs and then will not start gets caught.
  healthGraceSecs: integer("health_grace_secs").notNull().default(900),
  // TTL on each dispatched upgrade_agent action. Shorter than the 24h a manual
  // fleet update uses on purpose: a wave that waits a day for one offline laptop
  // is not a rollout. Stragglers settle as `unreachable` and can be updated
  // afterwards by the ordinary fleet update.
  actionTtlSecs: integer("action_ttl_secs").notNull().default(3600),
  // Highest wave index dispatched so far; -1 before the canary goes out.
  currentWave: integer("current_wave").notNull().default(-1),
  totalWaves: integer("total_waves").notNull().default(0),
  status: text("status").notNull().default("in_progress"),
  haltReason: text("halt_reason"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
  completedAt: timestamp("completed_at"),
}, (table) => [
  index("idx_agent_rollouts_tenant_created").on(table.tenantId, table.createdAt),
  index("idx_agent_rollouts_status").on(table.status),
]);

export const agentUpgradeRolloutMembers = pgTable("agent_upgrade_rollout_members", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  rolloutId: varchar("rollout_id").references(() => agentUpgradeRollouts.id, { onDelete: "cascade" }).notNull(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  agentId: varchar("agent_id").references(() => agents.id, { onDelete: "cascade" }).notNull(),
  // 0 is the canary. Assigned once, when the rollout is created, so the order
  // the fleet was updated in is a fact on the record and not re-derived later.
  wave: integer("wave").notNull(),
  status: text("status").notNull().default("pending"),
  // The upgrade_agent row this member is waiting on. Nullable: null until the
  // wave is dispatched, and it stays a plain varchar rather than a foreign key
  // so action cleanup never deletes the rollout's history of what it did.
  actionId: varchar("action_id"),
  // What the agent was on when its wave went out — the only place the rollout
  // can honestly answer "what did we upgrade from" after the fact.
  fromVersion: text("from_version"),
  detail: text("detail"),
  dispatchedAt: timestamp("dispatched_at"),
  upgradedAt: timestamp("upgraded_at"),
  settledAt: timestamp("settled_at"),
}, (table) => [
  index("idx_agent_rollout_members_rollout_wave").on(table.rolloutId, table.wave),
  index("idx_agent_rollout_members_agent").on(table.agentId),
]);

export const insertAgentUpgradeRolloutSchema = createInsertSchema(agentUpgradeRollouts).omit({
  id: true, createdAt: true, updatedAt: true, completedAt: true,
});
export const insertAgentUpgradeRolloutMemberSchema = createInsertSchema(agentUpgradeRolloutMembers).omit({
  id: true,
});
export type AgentUpgradeRollout = typeof agentUpgradeRollouts.$inferSelect;
export type InsertAgentUpgradeRollout = z.infer<typeof insertAgentUpgradeRolloutSchema>;
export type AgentUpgradeRolloutMember = typeof agentUpgradeRolloutMembers.$inferSelect;
export type InsertAgentUpgradeRolloutMember = z.infer<typeof insertAgentUpgradeRolloutMemberSchema>;

/**
 * Which wave each agent lands in. Pure, so the wave plan can be tested without a
 * database and so the server and the UI can never disagree about what a rollout
 * is about to do.
 */
export function planRolloutWaves(
  agentIds: string[],
  opts: { canarySize?: number; waveSize?: number } = {},
): { agentId: string; wave: number }[] {
  const canary = Math.max(1, Math.floor(opts.canarySize ?? 3));
  const size = Math.max(1, Math.floor(opts.waveSize ?? 25));
  return agentIds.map((agentId, i) => ({
    agentId,
    wave: i < canary ? 0 : 1 + Math.floor((i - canary) / size),
  }));
}

export const agentQueries = pgTable("agent_queries", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  agentId: varchar("agent_id").references(() => agents.id, { onDelete: "cascade" }).notNull(),
  // When set, this per-agent query is one fan-out of a fleet broadcast; it points
  // back at the agentQueryBatches row so results aggregate. NULL for single-agent
  // (Wave 5a) queries. Nullable + indexed so batch children are cheap to gather.
  queryBatchId: varchar("query_batch_id"),
  queryType: text("query_type").notNull(), // one of AGENT_QUERY_TYPES
  params: jsonb("params").default({}).notNull(), // {} | {name} | {path} | {dir,namePattern}
  status: text("status").notNull().default("pending"), // one of AGENT_QUERY_STATUSES
  // HMAC-SHA256 over the canonical query payload so the server can re-verify
  // (on the result callback) that the query was not tampered with in flight.
  // Same trust anchor as active-response signatures. See server/liveQuery.ts.
  signature: text("signature"),
  requestedBy: varchar("requested_by").references(() => users.id),
  result: jsonb("result"), // the answer: array of flat row objects
  rowCount: integer("row_count"),
  ttlSecs: integer("ttl_secs").notNull().default(300),
  createdAt: timestamp("created_at").defaultNow(),
  sentAt: timestamp("sent_at"),
  completedAt: timestamp("completed_at"),
}, (table) => [
  index("idx_agent_queries_agent_status").on(table.agentId, table.status),
  index("idx_agent_queries_tenant_created").on(table.tenantId, table.createdAt),
  index("idx_agent_queries_batch").on(table.queryBatchId),
]);

// ── Agent query packs ───────────────────────────────────────────────────────
// A recurring live query (osquery-style "pack"): the server fans the query out
// to the pack's targets on an interval through the same signed per-agent
// agent_queries rows a manual broadcast creates, keeps one snapshot of each
// agent's last answer (row identity keys), and turns the DIFFERENCE between
// runs — a new listening port, a new local user, a package that appeared, a
// service that stopped — into security events the correlation rules can match.
// Nothing changes on the agent: it polls, answers, and never knows a pack from
// an analyst's query. See server/agentQueryPacks.ts.
export const agentQueryPacks = pgTable("agent_query_packs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  enabled: boolean("enabled").notNull().default(true),
  queryType: text("query_type").notNull(), // one of AGENT_QUERY_TYPES
  params: jsonb("params").default({}).notNull(),
  targetSpec: jsonb("target_spec").default({}).notNull(), // { mode: "all" | "group" | "agents", groupId?, agentIds? }
  intervalSecs: integer("interval_secs").notNull().default(900),
  emitEvents: boolean("emit_events").notNull().default(true), // rows that appear or disappear become security events
  emitRemoved: boolean("emit_removed").notNull().default(true),
  severity: text("severity").notNull().default("info"), // level of the emitted events: info | medium | high | critical
  lastRunAt: timestamp("last_run_at"),
  lastBatchId: varchar("last_batch_id"),
  lastError: text("last_error"),
  createdBy: varchar("created_by").references(() => users.id, { onDelete: "set null" }),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_agent_query_packs_tenant").on(table.tenantId),
]);

export const agentQueryPackSnapshots = pgTable("agent_query_pack_snapshots", {
  packId: varchar("pack_id").references(() => agentQueryPacks.id, { onDelete: "cascade" }).notNull(),
  agentId: varchar("agent_id").references(() => agents.id, { onDelete: "cascade" }).notNull(),
  rowKeys: jsonb("row_keys").default([]).notNull(), // identity keys of the last answer's rows
  rowCount: integer("row_count").notNull().default(0),
  batchId: varchar("batch_id"),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  primaryKey({ columns: [table.packId, table.agentId] }),
]);

export const insertAgentQueryPackSchema = createInsertSchema(agentQueryPacks).omit({
  id: true, createdAt: true, updatedAt: true, lastRunAt: true, lastBatchId: true, lastError: true,
});
export type AgentQueryPack = typeof agentQueryPacks.$inferSelect;
export type InsertAgentQueryPack = z.infer<typeof insertAgentQueryPackSchema>;
export type AgentQueryPackSnapshot = typeof agentQueryPackSnapshots.$inferSelect;

export const insertAgentQuerySchema = createInsertSchema(agentQueries).omit({
  id: true,
  createdAt: true,
  sentAt: true,
  completedAt: true,
});

export type AgentQuery = typeof agentQueries.$inferSelect;
export type InsertAgentQuery = z.infer<typeof insertAgentQuerySchema>;

// Agent schema for validation
export const insertAgentSchema = createInsertSchema(agents).omit({
  id: true,
  apiKeyHash: true, // This will be generated from apiKey
  createdAt: true,
  updatedAt: true,
});

export const insertAgentActivitySchema = createInsertSchema(agentActivity).omit({
  id: true,
  timestamp: true,
});

// Whitelisted, partial — only the fields the agent actually understands can
// be pushed centrally. Keeps an admin (or a compromised session) from writing
// arbitrary jsonb into the agents.config column.
export const updateAgentConfigSchema = z.object({
  fimPaths: z.array(z.string()).max(200).optional(),
  fimIntervalSecs: z.number().int().min(30).max(86400).optional(),
  enableFim: z.boolean().optional(),
  // Realtime file integrity (agent/exsiem-fimwatch.js), in REMOTE_CONFIG_KEYS.
  enableFimRealtime: z.boolean().optional(),
  fimDebounceMs: z.number().int().min(50).max(60000).optional(),
  fimMaxWatchedDirs: z.number().int().min(1).max(100000).optional(),
  intervalSecs: z.number().int().min(5).max(3600).optional(),
  logSources: z.array(z.string()).max(100).optional(),
  enableSyslog: z.boolean().optional(),
  syslogPort: z.number().int().min(1).max(65535).optional(),
  // Windows Event Log channel collection (agent/exsiem-winlog.js). These are in
  // the agent's REMOTE_CONFIG_KEYS, so this .strict() schema has to accept them
  // or the console cannot change the channel list it advertises. The channel
  // STRINGS are whitelisted again inside the agent before they reach a command
  // line — the length caps here bound the payload, not the syntax.
  enableWinEventLog: z.boolean().optional(),
  winlogChannels: z.array(z.string().max(320)).max(24).optional(),
  winlogPollSecs: z.number().int().min(15).max(86400).optional(),
  winlogMaxEventsPerPoll: z.number().int().min(1).max(5000).optional(),
  winlogMaxEventsPerSec: z.number().int().min(1).max(10000).optional(),
  // Linux journald / macOS unified-log collection (agent/exsiem-oslog.js), in
  // REMOTE_CONFIG_KEYS, so this .strict() schema has to accept them.
  enableOsLog: z.boolean().optional(),
  osLogPriority: z.number().int().min(0).max(7).optional(),
  osLogUnits: z.array(z.string().max(160)).max(40).optional(),
  osLogPollSecs: z.number().int().min(15).max(86400).optional(),
  osLogMaxEventsPerPoll: z.number().int().min(1).max(5000).optional(),
  osLogMaxEventsPerSec: z.number().int().min(1).max(10000).optional(),
  // Resource budget (agent/exsiem-budget.js). agentNiceness is deliberately NOT
  // here: scheduling priority stays a local decision, because a server that
  // could deprioritise the agent could also delay its own alerts.
  agentCpuPercent: z.number().int().min(1).max(100).optional(),
  agentMaxMemoryMb: z.number().int().min(0).max(65536).optional(),
  enableProcessMonitor: z.boolean().optional(),
  // OTLP/HTTP receiver on the agent (an `otlphttp` exporter target for local
  // apps/collectors). OFF BY DEFAULT — opt-in per agent. Binds loopback by default
  // (otlpBind); a non-loopback bind exposes the port off-host. otlpPort defaults to
  // 4318 (the OTLP/HTTP standard); otlpMaxBodyMb caps a single request body (default
  // 16 MB). These are in the agent's REMOTE_CONFIG_KEYS, so the .strict() schema must
  // accept them or an operator can't remotely enable/configure the receiver.
  enableOtlp: z.boolean().optional(),
  otlpPort: z.number().int().min(1).max(65535).optional(),
  otlpBind: z.string().max(64).optional(),
  otlpMaxBodyMb: z.number().int().min(1).max(1024).optional(),
  // Process-execution telemetry + process-tree lineage (auditd / /proc poll /
  // Windows 4688+Sysmon / macOS ps). OFF BY DEFAULT — opt-in per agent.
  // procExecPollSecs drives the /proc + ps fallbacks and floors at 2s.
  enableProcessExec: z.boolean().optional(),
  procExecPollSecs: z.number().int().min(2).max(3600).optional(),
  // Persistence / autoruns change monitoring (crontabs/systemd/Run-keys/
  // scheduled-tasks/LaunchAgents/…). OFF BY DEFAULT — opt-in per agent.
  // persistPollSecs drives the enumeration+diff poll and floors at 30s.
  enablePersistence: z.boolean().optional(),
  persistPollSecs: z.number().int().min(30).max(604800).optional(),
  // Identity / local-account & logon-activity monitoring (users, privileged
  // groups, sudoers, SSH keys; Windows account/Security-log; macOS dscl). OFF BY
  // DEFAULT — opt-in per agent. identityPollSecs drives the diff poll, floors 30s.
  enableIdentity: z.boolean().optional(),
  identityPollSecs: z.number().int().min(30).max(604800).optional(),
  // Removable-media / USB storage monitoring (Linux /sys/block + /proc/mounts;
  // Windows removable logical disks via Get-CimInstance; macOS /Volumes). OFF BY
  // DEFAULT — opt-in per agent. usbMonPollSecs drives the diff poll, floors 15s.
  enableUsbMonitor: z.boolean().optional(),
  usbMonPollSecs: z.number().int().min(15).max(604800).optional(),
  // AI desktop/CLI client activity (tool calls, MCP stdio logs, trust-list
  // changes; never prompt or response text). Metadata only unless
  // aiClientCaptureToolInput is set; that flag is read at collector
  // construction, so a change needs an agent restart.
  enableAiClientMonitor: z.boolean().optional(),
  aiClientPollSecs: z.number().int().min(30).max(86400).optional(),
  aiClientCaptureToolInput: z.boolean().optional(),
  // Host-firewall change monitoring (Linux ufw/iptables/firewalld; Windows netsh
  // advfirewall; macOS socketfilterfw/pfctl). MITRE T1562.004. OFF BY DEFAULT —
  // opt-in per agent. fwMonPollSecs drives the diff poll, floors 30s.
  enableFirewallMonitor: z.boolean().optional(),
  fwMonPollSecs: z.number().int().min(30).max(604800).optional(),
  // Loaded kernel-module / driver monitoring (Linux /proc/modules + taint; Windows
  // driverquery kernel drivers; macOS kextstat). MITRE T1547.006 / T1014 / T1068.
  // OFF BY DEFAULT — opt-in per agent. kernelMonPollSecs drives the diff poll,
  // floors 30s.
  enableKernelMonitor: z.boolean().optional(),
  kernelMonPollSecs: z.number().int().min(30).max(604800).optional(),
  // DNS-activity monitoring (Windows ipconfig /displaydns; Linux a configurable
  // dnsmasq-style query log at dnsQueryLogPath; macOS dscacheutil). Flags DGA /
  // DNS-tunneling / DNS-exfil / DNS-C2. MITRE T1568.002 / T1048.003 / T1071.004.
  // OFF BY DEFAULT — opt-in per agent. dnsMonPollSecs floors 15s. dnsBlocklist is
  // a merged list of known-bad domains (exact/suffix match, highest signal).
  enableDnsMonitor: z.boolean().optional(),
  dnsMonPollSecs: z.number().int().min(15).max(604800).optional(),
  // Endpoint deception: decoy listeners + canary files. OFF BY DEFAULT — opt-in
  // per agent. These are in the agent's REMOTE_CONFIG_KEYS, and this schema is
  // .strict(): a key missing here is REJECTED, so an operator could not remotely
  // arm or tune the decoys at all — the feature shipped unreachable through the
  // config API. Same failure the OTLP keys above carry a note about.
  //
  // The two specs stay free-form bounded strings because the AGENT is the
  // authority on their content: exsiem-decoy.js parses "port=persona" and
  // comma-separated paths defensively, skips anything invalid, refuses to squat
  // 22/3389/5514, and caps at 16 listeners and 32 canaries. Re-encoding those
  // rules here would be a second parser to keep in sync, and the stricter of two
  // parsers silently wins.
  enableDecoy: z.boolean().optional(),
  decoyPorts: z.string().max(512).optional(),
  decoyFiles: z.string().max(4096).optional(),
  decoyMaxEventsPerMin: z.number().int().min(1).max(10000).optional(),
  dnsQueryLogPath: z.string().max(512).optional().nullable(),
  dnsBlocklist: z.array(z.string().max(253)).max(10000).optional(),
  // Cryptominer / resource-hijacking monitoring (MITRE T1496). OFF BY DEFAULT —
  // opt-in per agent. cryptoMonPollSecs floors 30s. minerSignatures merges an
  // admin/server-pushed list of extra name/cmdline substrings with the built-ins.
  enableCryptominerMonitor: z.boolean().optional(),
  cryptoMonPollSecs: z.number().int().min(30).max(604800).optional(),
  cryptoCpuThreshold: z.number().int().min(1).max(100).optional(),
  minerSignatures: z.array(z.string().max(200)).max(1000).optional(),
  // Credential-theft / memory-access guard (MITRE T1003 — LSASS access, /proc
  // credential reads, cmdline dumpers). OFF BY DEFAULT — opt-in per agent.
  // credGuardPollSecs drives the Linux/macOS cmdline poll and floors at 10s.
  // credSignatures ADD to the built-in cmdline signatures; credLsassWhitelist
  // ADDS benign LSASS accessors that should not alert.
  enableCredentialGuard: z.boolean().optional(),
  credGuardPollSecs: z.number().int().min(10).max(604800).optional(),
  credSignatures: z.array(z.string().max(200)).max(1000).optional(),
  credLsassWhitelist: z.array(z.string().max(256)).max(1000).optional(),
  // Network-connection monitoring + C2 detection (new/anomalous outbound
  // connections; beaconing). OFF BY DEFAULT — opt-in per agent.
  // netMonitorIntervalSecs floors at 15s. netMonitorIncludeInternal also reports
  // new connections to RFC1918 / internal ranges (noisier; off by default).
  enableNetworkMonitor: z.boolean().optional(),
  netMonitorIntervalSecs: z.number().int().min(15).max(604800).optional(),
  netMonitorIncludeInternal: z.boolean().optional(),
  // Container / Docker runtime monitoring (new/anomalous containers, risky
  // mounts/caps). OFF BY DEFAULT — opt-in per agent. containerMonitorIntervalSecs
  // floors at 30s.
  enableContainerMonitor: z.boolean().optional(),
  containerMonitorIntervalSecs: z.number().int().min(30).max(604800).optional(),
  // Kernel-level telemetry (Wave K-0 — GATED, OFF BY DEFAULT). Consumes an OPTIONAL
  // native kernel-telemetry sidecar (eBPF/ETW) that streams NDJSON kernel events
  // into the agent; no-op without a sidecar. kernelTelemetrySidecarPath points at
  // the verified sidecar binary; kernelTelemetryEvents optionally restricts which
  // event types are consumed. See docs/KERNEL_TELEMETRY_SCOPING.md.
  enableKernelTelemetry: z.boolean().optional(),
  kernelTelemetrySidecarPath: z.string().max(512).optional().nullable(),
  kernelTelemetryEvents: z.array(z.string().max(40)).max(64).optional(),
  // Verify-before-spawn pin (hex sha256 from the signed add-ons manifest) and
  // zero-touch auto-provisioning of the matching os/arch sidecar (Wave K-4/K-5).
  kernelTelemetrySidecarSha256: z.string().max(128).optional().nullable(),
  kernelTelemetryAutoProvision: z.boolean().optional(),
  enableSca: z.boolean().optional(),
  scaIntervalSecs: z.number().int().min(300).max(604800).optional(),
  scaPolicies: z.array(z.string()).max(50).optional(),
  enableInventory: z.boolean().optional(),
  inventoryIntervalSecs: z.number().int().min(300).max(604800).optional(),
  enableDepScan: z.boolean().optional(),
  depScanPaths: z.array(z.string().max(512)).max(64).optional(),
  queueMaxDiskMb: z.number().int().min(0).max(10240).optional(),
  enableRootcheck: z.boolean().optional(),
  rootcheckIntervalSecs: z.number().int().min(300).max(604800).optional(),
  rootcheckPaths: z.array(z.string()).max(64).optional(),
  enableWhodata: z.boolean().optional(),
  registryPaths: z.array(z.string().max(512)).max(64).optional(),
  // Active Response — server-commanded privileged actions. Off by default;
  // must be explicitly enabled per agent. actionPollSecs floors at 10s.
  enableActiveResponse: z.boolean().optional(),
  actionPollSecs: z.number().int().min(10).max(3600).optional(),
  // Live Query — osquery-style on-demand READ-ONLY interrogation. Off by
  // default; must be explicitly enabled per agent. queryPollSecs floors at 10s.
  enableLiveQuery: z.boolean().optional(),
  queryPollSecs: z.number().int().min(10).max(3600).optional(),
  // On-endpoint threat scanning of FIM-flagged files (hash + YARA-subset).
  // Rules are primarily managed centrally in the threat_rules table and pulled
  // via GET /api/agents/threat-rules; these optional inline lists let a config
  // push carry a small extra hash/rule set the agent merges with the pull.
  enableThreatScan: z.boolean().optional(),
  threatScanMaxBytes: z.number().int().min(4096).max(104857600).optional(),
  threatHashes: z.array(z.object({
    hash: z.string().min(6).max(128),
    algo: z.string().max(10).optional(),
    name: z.string().max(200).optional(),
    severity: z.string().max(20).optional(),
  }).passthrough()).max(100000).optional(),
  threatYaraRules: z.array(z.any()).max(2000).optional(),
  // Agent-side pre-detection (local offline detection engine). On by default —
  // it replaces the always-on hardcoded process patterns. Rules are managed
  // centrally in agent_detection_rules and pulled via
  // GET /api/agents/detection-rules; this optional inline list lets a config
  // push carry a small extra rule set the agent merges with the pull + defaults.
  enableLocalDetection: z.boolean().optional(),
  localDetectionRules: z.array(z.any()).max(2000).optional(),
  // Pre-detection enforcement mode: "detect" (record + alert only) or "enforce"
  // (also act on a matched rule's opt-in response). Mirrors the agent's
  // VALID_PREVENTION_MODES; centrally pushable so an operator can flip a fleet
  // from detect to enforce.
  preventionMode: z.enum(["detect", "enforce"]).optional(),
  // Edge log pipeline (drop/sample/redact/enrich BEFORE ship). OFF BY DEFAULT —
  // disabled is pure passthrough. Rules are primarily managed centrally in the
  // log_pipeline_rules table and pulled via GET /api/agents/log-pipeline; this
  // optional inline list lets a config push carry a small extra rule set the
  // agent merges with the pull. The agent's OWN operational events always bypass.
  enableLogPipeline: z.boolean().optional(),
  logPipelineRules: z.array(z.any()).max(2000).optional(),
  // Signed agent self-upgrade. OFF BY DEFAULT — this is powerful (it replaces
  // the running agent binaries), so it must be explicitly opted in, per-agent
  // or fleet-wide via a group template. upgradeCheckSecs floors at 300s.
  // updateVerifyToken is an OPTIONAL pre-shared secret that, when set to the
  // SAME value as the server's HMAC signing key, lets the agent verify the
  // manifest signature end to end (default path is sha256-per-file + TLS).
  enableAutoUpgrade: z.boolean().optional(),
  // Whether an admin can press "Update agent" in the console. Pushable so a
  // group template can set it fleet-wide, like enableAutoUpgrade beside it.
  enableRemoteUpgrade: z.boolean().optional(),
  // Tamper resistance: restore the service if it is removed. Pushable so a group
  // template can set it fleet-wide. The uninstall TOKEN is not pushable — a
  // server able to set it could set it to a value of its choosing.
  enableWatchdog: z.boolean().optional(),
  watchdogIntervalSecs: z.number().int().min(60).max(86400).optional(),
  upgradeCheckSecs: z.number().int().min(300).max(604800).optional(),
  updateVerifyToken: z.string().min(8).max(256).optional(),
  // Agent self-protection / anti-tamper. OFF BY DEFAULT — opt-in (recommended
  // ON in a hardened deployment). Detects + reports tampering with the agent's
  // own runtime files or config and records deliberate/unclean stops. The check
  // interval floors at 30s so a compromised config can't hot-spin the re-hashing.
  enableSelfProtection: z.boolean().optional(),
  selfProtectionIntervalSecs: z.number().int().min(30).max(86400).optional(),
  // Certificate-pinned agent auth (mTLS-style defense-in-depth). OFF BY DEFAULT
  // — opt-in per agent (or fleet-wide via a group template). When on, the agent
  // presents a client cert and self-enrolls its fingerprint; the server then
  // pins it (agents.authMethod='mtls') and rejects a Bearer key not accompanied
  // by the matching client cert. The pin itself lives on the agent row
  // (certificateFingerprint), set via the enroll routes — not through this
  // config push, which only toggles the agent-side behavior.
  enableMtls: z.boolean().optional(),
  // Cloud metadata / IMDS enrichment. OFF BY DEFAULT — opt-in (recommended ON in
  // any cloud deployment; it's pure context + fast, and a non-cloud host fails
  // fast to a no-op). When on, the agent detects the cloud (AWS→GCP→Azure),
  // collects instance identity ONCE, stamps it onto every event + the inventory
  // + register/heartbeat, and flags the AWS IMDSv1-enabled misconfig. It reads
  // only the IAM ROLE NAME, never the temporary credentials. cloudMetadataRefreshSecs
  // floors at 300s (identity is stable; the role/tags can rotate).
  enableCloudMetadata: z.boolean().optional(),
  cloudMetadataRefreshSecs: z.number().int().min(300).max(604800).optional(),
}).strict();

export type Agent = typeof agents.$inferSelect;
export type InsertAgent = z.infer<typeof insertAgentSchema>;
export type AgentActivity = typeof agentActivity.$inferSelect;
export type InsertAgentActivity = z.infer<typeof insertAgentActivitySchema>;

// ── Endpoint threat-scan rules (server-managed, agent-distributed) ────────────
// Central store of the known-bad hashes and YARA-subset rules that endpoint
// agents pull (GET /api/agents/threat-rules) and match against FIM-flagged
// files. `kind` selects the shape of `definition`:
//   - 'hash': { hash, algo? }        (algo inferred from length when omitted)
//   - 'yara': the full YARA-subset JSON rule (see agent/exsiem-threatscan.js /
//              server/threatScan.ts validateYaraRule for the schema)
export const THREAT_RULE_KINDS = ["hash", "yara"] as const;
export type ThreatRuleKind = (typeof THREAT_RULE_KINDS)[number];

export const threatRules = pgTable("threat_rules", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  kind: text("kind").notNull(), // one of THREAT_RULE_KINDS
  name: text("name").notNull(),
  severity: text("severity").notNull().default("high"), // critical|high|medium|low
  enabled: boolean("enabled").notNull().default(true),
  definition: jsonb("definition").notNull(), // hash: {hash, algo}; yara: rule JSON
  source: text("source"), // provenance note (feed name, analyst, etc.)
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  // idx_threat_rules_tenant removed: strict prefix of idx_threat_rules_tenant_kind. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_threat_rules_tenant_kind").on(table.tenantId, table.kind),
]);

export const insertThreatRuleSchema = createInsertSchema(threatRules).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export type ThreatRule = typeof threatRules.$inferSelect;
export type InsertThreatRule = z.infer<typeof insertThreatRuleSchema>;

// ── Edge log-pipeline rules (server-managed, agent-distributed) ───────────────
// Central store of the ordered drop/sample/redact/enrich rules endpoint agents
// pull (GET /api/agents/log-pipeline) and apply AT THE EDGE inside enqueue()
// BEFORE shipping collected/tailed events — so a noisy host stops flooding the
// SIEM. `definition` is the pipeline rule JSON:
//   { id, enabled?, match?:{source?,category?,level?,messageRegex?,field?}, action }
//   action ∈ drop | sample{rate} | redact{patterns,replacement?} | enrich{tags,fields}
// (see agent/exsiem-logpipe.js / server/logPipeline.ts validatePipelineRule).
// Rules apply in ascending `priority`. The agent's OWN operational/health events
// always bypass the pipeline.
export const logPipelineRules = pgTable("log_pipeline_rules", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  enabled: boolean("enabled").notNull().default(true),
  priority: integer("priority").notNull().default(100), // ascending apply order
  definition: jsonb("definition").notNull(), // the pipeline rule JSON (match + action)
  source: text("source"), // provenance note (feed name, analyst, etc.)
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  // idx_log_pipeline_rules_tenant removed: strict prefix of idx_log_pipeline_rules_tenant_priority. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_log_pipeline_rules_tenant_priority").on(table.tenantId, table.priority),
]);

export const insertLogPipelineRuleSchema = createInsertSchema(logPipelineRules).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export type LogPipelineRule = typeof logPipelineRules.$inferSelect;
export type InsertLogPipelineRule = z.infer<typeof insertLogPipelineRuleSchema>;

// ── Agent-side pre-detection rules (server-managed, agent-distributed) ─────────
// Central store of the local detection rules endpoint agents pull
// (GET /api/agents/detection-rules) and evaluate ON THE ENDPOINT against new
// processes and tailed log lines — so a high-confidence threat is flagged
// locally even when the manager is offline, and the verdict syncs on reconnect.
//
// DISTINCT from the server-side correlation `detection_rules` table (that engine
// runs on the manager over ingested events); this table drives the agent's
// pre-detection engine (source 'pre-detection'). `definition` holds the full
// JSON rule (see agent/exsiem-predetect.js / server/predetect.ts for the schema).
export const AGENT_DETECTION_TARGETS = ["process", "log", "connection", "container"] as const;
export type AgentDetectionTarget = (typeof AGENT_DETECTION_TARGETS)[number];

export const agentDetectionRules = pgTable("agent_detection_rules", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  severity: text("severity").notNull().default("high"), // critical|high|medium|low
  target: text("target").notNull(), // one of AGENT_DETECTION_TARGETS
  definition: jsonb("definition").notNull(), // full detection rule JSON
  mitre: text("mitre"), // optional MITRE ATT&CK technique id (Txxxx[.yyy])
  enabled: boolean("enabled").notNull().default(true),
  source: text("source"), // provenance note (analyst, feed, etc.)
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  // idx_agent_detection_rules_tenant removed: strict prefix of idx_agent_detection_rules_tenant_target. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_agent_detection_rules_tenant_target").on(table.tenantId, table.target),
]);

export const insertAgentDetectionRuleSchema = createInsertSchema(agentDetectionRules).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export type AgentDetectionRule = typeof agentDetectionRules.$inferSelect;
export type InsertAgentDetectionRule = z.infer<typeof insertAgentDetectionRuleSchema>;

// SOC Dashboard - Data Sources table
export const dataSources = pgTable("data_sources", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(),
  type: text("type").notNull(), // windows, linux, firewall, endpoint, cloud, etc.
  status: text("status").notNull().default("active"), // active, inactive, error
  connectionStatus: text("connection_status").notNull().default("connected"), // connected, disconnected, error
  vendor: text("vendor"), // Microsoft, Fortinet, CrowdStrike, etc.
  version: text("version"),
  lastSeen: timestamp("last_seen").defaultNow(),
  eventsPerDay: integer("events_per_day").default(0),
  position: jsonb("position"), // {x: number, y: number} for visualization
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// SOC Dashboard - Data Source Connections table
export const dataSourceConnections = pgTable("data_source_connections", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  sourceId: varchar("source_id").references(() => dataSources.id),
  targetId: varchar("target_id").references(() => dataSources.id),
  connectionType: text("connection_type").notNull(), // direct, api, agent, syslog
  dataFlow: integer("data_flow").default(0), // events per hour
  latency: integer("latency"), // milliseconds
  isActive: boolean("is_active").default(true),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdAt: timestamp("created_at").defaultNow(),
});

// SOC Dashboard - Case Processing Metrics table
export const caseProcessingMetrics = pgTable("case_processing_metrics", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  date: timestamp("date").notNull().defaultNow(),
  totalCases: integer("total_cases").default(0),
  automatedCases: integer("automated_cases").default(0),
  manualCases: integer("manual_cases").default(0),
  resolvedCases: integer("resolved_cases").default(0),
  openCases: integer("open_cases").default(0),
  escalatedCases: integer("escalated_cases").default(0),
  averageResolutionTime: integer("average_resolution_time"), // minutes
  falsePositiveRate: real("false_positive_rate"), // percentage
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdAt: timestamp("created_at").defaultNow(),
});

// Zod schemas for SOC Dashboard
export const insertDataSourceSchema = createInsertSchema(dataSources).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertDataSourceConnectionSchema = createInsertSchema(dataSourceConnections).omit({
  id: true,
  createdAt: true,
});

export const insertCaseProcessingMetricsSchema = createInsertSchema(caseProcessingMetrics).omit({
  id: true,
  createdAt: true,
});

// Zod type inference for SOC Dashboard
export type DataSource = typeof dataSources.$inferSelect;
export type DataSourceInsert = z.infer<typeof insertDataSourceSchema>;
export type DataSourceConnection = typeof dataSourceConnections.$inferSelect;
export type DataSourceConnectionInsert = z.infer<typeof insertDataSourceConnectionSchema>;
export type CaseProcessingMetrics = typeof caseProcessingMetrics.$inferSelect;
export type CaseProcessingMetricsInsert = z.infer<typeof insertCaseProcessingMetricsSchema>;

// Custom Dashboards table for user-created dashboard layouts
export const customDashboards = pgTable("custom_dashboards", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(),
  description: text("description"),
  isShared: boolean("is_shared").default(false),
  createdBy: varchar("created_by").references(() => users.id).notNull(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  tags: text("tags").array(), // For categorization
  layoutConfig: jsonb("layout_config").notNull(), // Grid layout configuration
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// Dashboard Widgets table for individual widget configurations
export const dashboardWidgets = pgTable("dashboard_widgets", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  dashboardId: varchar("dashboard_id").references(() => customDashboards.id, { onDelete: "cascade" }).notNull(),
  widgetType: text("widget_type").notNull(), // metric_card, line_chart, bar_chart, log_table, threat_map, kpi_metric
  title: text("title").notNull(),
  dataSource: text("data_source").notNull(), // ai_insights, security_logs, system_metrics, offenses
  position: jsonb("position").notNull(), // {x: number, y: number, width: number, height: number}
  configuration: jsonb("configuration").notNull(), // Widget-specific settings
  filters: jsonb("filters"), // Data filtering options
  refreshInterval: integer("refresh_interval").default(300), // seconds
  isVisible: boolean("is_visible").default(true),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// Dashboard Shared Access table for sharing dashboards between users
export const dashboardSharedAccess = pgTable("dashboard_shared_access", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  dashboardId: varchar("dashboard_id").references(() => customDashboards.id, { onDelete: "cascade" }).notNull(),
  userId: varchar("user_id").references(() => users.id, { onDelete: "cascade" }).notNull(),
  accessLevel: text("access_level").notNull().default("view"), // view, edit, admin
  grantedBy: varchar("granted_by").references(() => users.id).notNull(),
  grantedAt: timestamp("granted_at").defaultNow(),
});

// AI Dashboard Requests table for tracking dashboard generation requests
export const aiDashboardRequests = pgTable("ai_dashboard_requests", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  userId: varchar("user_id").references(() => users.id, { onDelete: "cascade" }).notNull(),
  prompt: text("prompt").notNull(), // Original natural language request
  intent: jsonb("intent"), // Structured AI parsing results
  draft: jsonb("draft"), // Generated dashboard configuration
  status: text("status", { 
    enum: ["generating", "preview", "saved", "failed"] 
  }).notNull().default("generating"),
  modelUsed: text("model_used"), // AI model that processed the request
  tokens: integer("tokens"), // Token usage for cost tracking
  errorMessage: text("error_message"), // Error details if status is failed
  dashboardId: varchar("dashboard_id").references(() => customDashboards.id, { onDelete: "set null" }), // Link to created dashboard if saved
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

// Zod schemas for Custom Dashboards
export const insertCustomDashboardSchema = createInsertSchema(customDashboards).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertDashboardWidgetSchema = createInsertSchema(dashboardWidgets).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertDashboardSharedAccessSchema = createInsertSchema(dashboardSharedAccess).omit({
  id: true,
  grantedAt: true,
});

export const insertAiDashboardRequestSchema = createInsertSchema(aiDashboardRequests).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

// Zod type inference for Custom Dashboards
export type CustomDashboard = typeof customDashboards.$inferSelect;
export type InsertCustomDashboard = z.infer<typeof insertCustomDashboardSchema>;
export type DashboardWidget = typeof dashboardWidgets.$inferSelect;
export type InsertDashboardWidget = z.infer<typeof insertDashboardWidgetSchema>;
export type DashboardSharedAccess = typeof dashboardSharedAccess.$inferSelect;
export type InsertDashboardSharedAccess = z.infer<typeof insertDashboardSharedAccessSchema>;
export type AiDashboardRequest = typeof aiDashboardRequests.$inferSelect;
export type InsertAiDashboardRequest = z.infer<typeof insertAiDashboardRequestSchema>;

// Platform Branding Configuration for white-labeling
export const brandingConfigurations = pgTable("branding_configurations", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull().unique(),
  platformName: text("platform_name").notNull().default("ExSIEM"),
  logoUrl: text("logo_url"), // Primary logo
  logoLightUrl: text("logo_light_url"), // Logo for light theme
  logoDarkUrl: text("logo_dark_url"), // Logo for dark theme
  faviconUrl: text("favicon_url"),
  primaryColor: text("primary_color").default("#3b82f6"), // Hex color
  secondaryColor: text("secondary_color").default("#8b5cf6"),
  accentColor: text("accent_color").default("#10b981"),
  customCss: text("custom_css"), // Custom CSS overrides
  emailFromName: text("email_from_name"),
  emailFromAddress: text("email_from_address"),
  supportEmail: text("support_email"),
  supportUrl: text("support_url"),
  documentationUrl: text("documentation_url"),
  customDomain: text("custom_domain"),
  footerText: text("footer_text"),
  loginPageMessage: text("login_page_message"),
  isActive: boolean("is_active").default(true),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// Custom Themes for advanced UI customization
export const customThemes = pgTable("custom_themes", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  themeMode: text("theme_mode", { enum: ["light", "dark", "auto"] }).default("auto"),
  colorScheme: jsonb("color_scheme").notNull(), // Complete color palette
  typography: jsonb("typography"), // Font settings
  spacing: jsonb("spacing"), // Layout spacing
  borderRadius: jsonb("border_radius"), // Border radius values
  shadows: jsonb("shadows"), // Shadow values
  isDefault: boolean("is_default").default(false),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// Custom Detection Rules for threat detection
export const detectionRules = pgTable("detection_rules", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  category: text("category", { 
    enum: ["malware", "intrusion", "data_exfiltration", "policy_violation", "anomaly", "custom"] 
  }).notNull(),
  severity: text("severity", { enum: ["critical", "high", "medium", "low"] }).notNull(),
  ruleLogic: jsonb("rule_logic").notNull(), // Detection logic (conditions, patterns, ML model)
  ruleType: text("rule_type", { 
    enum: ["signature", "behavioral", "statistical", "ml", "correlation", "regex"] 
  }).notNull(),
  dataSource: text("data_source").array(), // Which data sources to apply to
  matchPattern: text("match_pattern"), // Regex or pattern matching
  threshold: jsonb("threshold"), // Threshold configuration
  timeWindow: integer("time_window"), // Time window in seconds
  mitreAttackIds: text("mitre_attack_ids").array(), // MITRE ATT&CK mappings
  isEnabled: boolean("is_enabled").default(true),
  falsePositiveRate: decimal("false_positive_rate", { precision: 5, scale: 2 }),
  confidence: decimal("confidence", { precision: 5, scale: 2 }),
  autoCreateOffense: boolean("auto_create_offense").default(false),
  createdBy: varchar("created_by").references(() => users.id),
  lastTriggered: timestamp("last_triggered"),
  triggerCount: integer("trigger_count").default(0),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// Report Templates for customized reporting
export const reportTemplates = pgTable("report_templates", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  templateType: text("template_type", { 
    enum: ["executive", "technical", "compliance", "incident", "threat_intelligence", "custom"] 
  }).notNull(),
  sections: jsonb("sections").notNull(), // Report sections configuration
  brandingConfig: jsonb("branding_config"), // Template-specific branding
  coverPage: jsonb("cover_page"), // Cover page configuration
  headerFooter: jsonb("header_footer"), // Header/footer configuration
  dataQueries: jsonb("data_queries").notNull(), // Data to include
  chartConfigurations: jsonb("chart_configurations"), // Charts to include
  schedule: jsonb("schedule"), // Auto-generation schedule
  recipients: text("recipients").array(), // Email recipients
  format: text("format", { enum: ["pdf", "excel", "html", "docx"] }).default("pdf"),
  isShared: boolean("is_shared").default(false),
  createdBy: varchar("created_by").references(() => users.id),
  lastGenerated: timestamp("last_generated"),
  generationCount: integer("generation_count").default(0),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// DEPRECATED: Use soarPlaybooks instead - kept for database compatibility
// Automation Playbooks for workflow automation (LEGACY - DO NOT USE)
export const automationPlaybooks = pgTable("automation_playbooks", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  trigger: jsonb("trigger").notNull(), // Trigger configuration (event, schedule, webhook)
  triggerType: text("trigger_type", { 
    enum: ["event", "schedule", "webhook", "manual", "api"] 
  }).notNull(),
  actions: jsonb("actions").notNull(), // Array of actions to execute
  conditions: jsonb("conditions"), // Additional conditions to check
  variables: jsonb("variables"), // Playbook variables
  errorHandling: jsonb("error_handling"), // Error handling configuration
  isEnabled: boolean("is_enabled").default(true),
  runMode: text("run_mode", { enum: ["sequential", "parallel"] }).default("sequential"),
  timeout: integer("timeout").default(300), // Timeout in seconds
  retryConfig: jsonb("retry_config"), // Retry configuration
  createdBy: varchar("created_by").references(() => users.id),
  lastExecuted: timestamp("last_executed"),
  executionCount: integer("execution_count").default(0),
  successCount: integer("success_count").default(0),
  failureCount: integer("failure_count").default(0),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// DEPRECATED: Use soarPlaybookExecutions instead - kept for database compatibility
// Playbook Execution History (LEGACY - DO NOT USE)
export const playbookExecutions = pgTable("playbook_executions", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  playbookId: varchar("playbook_id").references(() => automationPlaybooks.id, { onDelete: "cascade" }).notNull(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  triggeredBy: varchar("triggered_by").references(() => users.id),
  triggerEvent: jsonb("trigger_event"), // Event that triggered execution
  status: text("status", { 
    enum: ["running", "completed", "failed", "cancelled", "timeout"] 
  }).notNull(),
  startTime: timestamp("start_time").defaultNow(),
  endTime: timestamp("end_time"),
  duration: integer("duration"), // Duration in seconds
  executionLog: jsonb("execution_log"), // Detailed execution log
  actionsCompleted: integer("actions_completed").default(0),
  actionsFailed: integer("actions_failed").default(0),
  errorMessage: text("error_message"),
  result: jsonb("result"), // Execution result
  createdAt: timestamp("created_at").defaultNow(),
});

// Integration Webhooks for external integrations
export const integrationWebhooks = pgTable("integration_webhooks", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  url: text("url").notNull(),
  method: text("method", { enum: ["GET", "POST", "PUT", "PATCH", "DELETE"] }).default("POST"),
  headers: jsonb("headers"), // Custom headers
  authentication: jsonb("authentication"), // Auth configuration
  events: text("events").array(), // Events to trigger on
  payloadTemplate: jsonb("payload_template"), // Payload template
  retryPolicy: jsonb("retry_policy"),
  isEnabled: boolean("is_enabled").default(true),
  secret: text("secret"), // Webhook secret for verification
  createdBy: varchar("created_by").references(() => users.id),
  lastTriggered: timestamp("last_triggered"),
  triggerCount: integer("trigger_count").default(0),
  successCount: integer("success_count").default(0),
  failureCount: integer("failure_count").default(0),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// Webhook Execution Logs
export const webhookLogs = pgTable("webhook_logs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  webhookId: varchar("webhook_id").references(() => integrationWebhooks.id, { onDelete: "cascade" }).notNull(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  event: text("event").notNull(),
  payload: jsonb("payload"),
  request: jsonb("request"), // Request details
  response: jsonb("response"), // Response details
  statusCode: integer("status_code"),
  success: boolean("success").notNull(),
  errorMessage: text("error_message"),
  duration: integer("duration"), // Duration in milliseconds
  retryCount: integer("retry_count").default(0),
  createdAt: timestamp("created_at").defaultNow(),
});

// Zod schemas for Platform Customization
export const insertBrandingConfigurationSchema = createInsertSchema(brandingConfigurations).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertCustomThemeSchema = createInsertSchema(customThemes).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

/**
 * Every condition operator the detection engine actually implements.
 *
 * This is the exact set handled by evaluateCondition() in server/realtimePipeline.ts,
 * whose `default:` case returns false — deliberately, so an operator the engine does
 * not know can never match. That is the right runtime behaviour and the wrong API
 * behaviour: a rule carrying a typo'd operator was accepted with `201 Created` and
 * listed as enabled, while being structurally incapable of ever matching. The
 * analyst gets a rule they believe is protecting them and no signal that it is inert.
 *
 * Kept in sync with the engine by security-regression invariant 779, which
 * re-derives the operator set from the switch itself and compares BOTH directions —
 * so wiring a new operator into the engine without exposing it here (or listing one
 * here the engine cannot evaluate) fails the build by name.
 */
export const RULE_CONDITION_OPERATORS = [
  "contains", "not_contains",
  "equals", "not_equals",
  "starts_with", "ends_with",
  "regex", "not_regex",
  "gt", "lt", "gte", "lte",
  "in", "not_in",
  "contains_any", "not_contains_any",
  "in_referenceset", "not_in_referenceset",
  "exists", "not_exists",
] as const;

export type RuleConditionOperator = (typeof RULE_CONDITION_OPERATORS)[number];

/**
 * Returns the operators present in `conditions` that the engine cannot evaluate.
 * Tolerant of shape: a condition with no operator is left to the engine's own
 * `contains` default, matching compileRule (`c.operator || "contains"`).
 */
export function unknownRuleOperators(conditions: unknown): string[] {
  if (!Array.isArray(conditions)) return [];
  const valid = new Set<string>(RULE_CONDITION_OPERATORS as readonly string[]);
  const bad = new Set<string>();
  for (const c of conditions) {
    const op = (c as any)?.operator;
    if (op == null || op === "") continue; // engine defaults to "contains"
    if (typeof op !== "string" || !valid.has(op)) bad.add(String(op));
  }
  return [...bad];
}

export const insertDetectionRuleSchema = createInsertSchema(detectionRules).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  lastTriggered: true,
  triggerCount: true,
});

export const insertReportTemplateSchema = createInsertSchema(reportTemplates).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  lastGenerated: true,
  generationCount: true,
});

export const insertAutomationPlaybookSchema = createInsertSchema(automationPlaybooks).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  lastExecuted: true,
  executionCount: true,
  successCount: true,
  failureCount: true,
});

export const insertPlaybookExecutionSchema = createInsertSchema(playbookExecutions).omit({
  id: true,
  createdAt: true,
});

export const insertIntegrationWebhookSchema = createInsertSchema(integrationWebhooks).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  lastTriggered: true,
  triggerCount: true,
  successCount: true,
  failureCount: true,
});

export const insertWebhookLogSchema = createInsertSchema(webhookLogs).omit({
  id: true,
  createdAt: true,
});

// Zod type inference for Platform Customization
export type BrandingConfiguration = typeof brandingConfigurations.$inferSelect;
export type InsertBrandingConfiguration = z.infer<typeof insertBrandingConfigurationSchema>;
export type CustomTheme = typeof customThemes.$inferSelect;
export type InsertCustomTheme = z.infer<typeof insertCustomThemeSchema>;
export type DetectionRule = typeof detectionRules.$inferSelect;
export type InsertDetectionRule = z.infer<typeof insertDetectionRuleSchema>;
export type ReportTemplate = typeof reportTemplates.$inferSelect;
export type InsertReportTemplate = z.infer<typeof insertReportTemplateSchema>;
export type AutomationPlaybook = typeof automationPlaybooks.$inferSelect;
export type InsertAutomationPlaybook = z.infer<typeof insertAutomationPlaybookSchema>;
export type PlaybookExecution = typeof playbookExecutions.$inferSelect;
export type InsertPlaybookExecution = z.infer<typeof insertPlaybookExecutionSchema>;
export type IntegrationWebhook = typeof integrationWebhooks.$inferSelect;
export type InsertIntegrationWebhook = z.infer<typeof insertIntegrationWebhookSchema>;
export type WebhookLog = typeof webhookLogs.$inferSelect;
export type InsertWebhookLog = z.infer<typeof insertWebhookLogSchema>;

// ===== PRODUCTION SIEM ENHANCEMENTS =====

// Log Ingestion Sources - Configure real-time log collection endpoints
export const logIngestionSources = pgTable("log_ingestion_sources", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  sourceType: text("source_type", { 
    enum: ["syslog_udp", "syslog_tcp", "syslog_tls", "webhook", "agent", "cloud_api", "file_watch", "kafka", "beats"] 
  }).notNull(),
  isEnabled: boolean("is_enabled").default(true).notNull(),
  
  // Connection settings
  listenPort: integer("listen_port"), // Informational: shared syslog listener port (SYSLOG_PORT env)
  sourceIp: text("source_ip"),        // Optional: device IP/CIDR for display and future routing
  webhookToken: text("webhook_token"), // Secret token for webhook authentication
  apiEndpoint: text("api_endpoint"), // For cloud API sources
  
  // Parser configuration
  parserType: text("parser_type", { 
    enum: ["auto", "syslog_rfc3164", "syslog_rfc5424", "json", "cef", "leef", "csv", "regex", "grok"] 
  }).default("auto"),
  parserConfig: jsonb("parser_config"), // Custom parser settings
  
  // Enrichment
  enrichGeoip: boolean("enrich_geoip").default(true),
  enrichAssetTags: boolean("enrich_asset_tags").default(true),
  enrichThreatIntel: boolean("enrich_threat_intel").default(true),
  
  // Rate limiting
  maxEventsPerSecond: integer("max_events_per_second").default(1000),
  burstLimit: integer("burst_limit").default(5000),
  
  // Status tracking
  status: text("status", { enum: ["active", "paused", "error", "configuring"] }).default("configuring"),
  lastEventAt: timestamp("last_event_at"),
  eventsReceived: integer("events_received").default(0),
  eventsDropped: integer("events_dropped").default(0),
  errorMessage: text("error_message"),
  // Rolling EPS window: reset every hour to enable accurate rate calculation
  eventsLastHour: integer("events_last_hour").default(0),
  hourlyWindowStart: timestamp("hourly_window_start"),

  // Cloud API polling (pull-based ingestion)
  pollIntervalMinutes: integer("poll_interval_minutes").default(5),
  lastPolledAt: timestamp("last_polled_at"),
  pollCursor: text("poll_cursor"), // last event ID or ISO timestamp for pagination
  pollCredentials: jsonb("poll_credentials"), // { authType, token, headers, etc. } — never exposed to client

  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

// Enhanced Alerts with Lifecycle Management
export const alerts = pgTable("alerts", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  
  // Alert identification — auto-incremented, never required on insert
  alertNumber: serial("alert_number").notNull(),
  title: text("title").notNull(),
  description: text("description"),
  
  // Classification
  severity: text("severity", { enum: ["critical", "high", "medium", "low", "informational"] }).notNull(),
  category: text("category", { enum: ["malware", "intrusion", "phishing", "dos", "data_exfil", "policy_violation", "reconnaissance", "other"] }).notNull(),
  
  // Lifecycle status
  status: text("status", { 
    enum: ["new", "acknowledged", "investigating", "escalated", "resolved", "closed", "false_positive"] 
  }).default("new").notNull(),
  
  // Assignment and ownership
  assignedTo: varchar("assigned_to").references(() => users.id),
  escalatedTo: varchar("escalated_to").references(() => users.id),
  escalationLevel: integer("escalation_level").default(0),
  
  // SLA tracking
  slaResponseDue: timestamp("sla_response_due"),
  slaResolutionDue: timestamp("sla_resolution_due"),
  slaResponseMet: boolean("sla_response_met"),
  slaResolutionMet: boolean("sla_resolution_met"),
  acknowledgedAt: timestamp("acknowledged_at"),
  resolvedAt: timestamp("resolved_at"),
  
  // Source information
  sourceLogIds: text("source_log_ids").array(), // Related security log IDs
  // ON DELETE SET NULL: deleting a detection rule must not be blocked by (or
  // cascade-delete) the alerts it fired.
  sourceRuleId: varchar("source_rule_id").references(() => detectionRules.id, { onDelete: "set null" }),
  // NO foreign key, on purpose. A correlation rule's alerts are evidence of what
  // it did and must still name it after it is deleted: the delete routes keep
  // the id, the efficacy join and the alerts list LEFT-join and report the rule
  // as deleted, and a restore from the rule's version history (same id)
  // reattaches them. The constraint that used to SET NULL here is dropped on
  // existing installs by migrations/0036_alerts_keep_rule_link.sql.
  correlationRuleId: varchar("correlation_rule_id"),
  
  // MITRE ATT&CK mapping
  mitreTechniqueIds: text("mitre_technique_ids").array(), // e.g., ["T1566.001", "T1204"]
  
  // Threat intelligence
  threatScore: real("threat_score"), // 0-10 scale
  confidenceScore: real("confidence_score"), // 0-100%
  iocs: jsonb("iocs"), // Extracted indicators of compromise
  
  // Deduplication
  fingerprint: text("fingerprint"), // Hash for deduplication
  duplicateCount: integer("duplicate_count").default(1),
  firstSeenAt: timestamp("first_seen_at").defaultNow(),
  lastSeenAt: timestamp("last_seen_at").defaultNow(),
  
  // Automation
  autoRemediationAttempted: boolean("auto_remediation_attempted").default(false),
  playbookExecutionId: varchar("playbook_execution_id"),
  
  // Case linkage
  offenseId: varchar("offense_id").references(() => offenses.id),

  // Free-form annotation (analyst feedback, FP labels, custom enrichment).
  // Runtime ensure-column guard in routes.ts adds this for installs that
  // upgraded before the column was declared.
  metadata: jsonb("metadata"),
  // Generic categorization tags applied by the SOAR `tag_entity` action (jsonb
  // array). A boot ADD COLUMN IF NOT EXISTS in server/index.ts backfills existing
  // DBs — without the column the SOAR action's UPDATE threw on every run.
  tags: jsonb("tags").default([]),

  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
}, (table) => [
  // idx_alerts_tenant_status removed: strict prefix of idx_alerts_tenant_status_sev. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_alerts_severity").on(table.severity),
  // Partial UNIQUE index on the dedup fingerprint. The realtime pipeline dedups
  // alerts with `INSERT … ON CONFLICT (fingerprint) WHERE fingerprint IS NOT NULL`
  // (server/realtimePipeline.ts), which requires a matching partial unique index
  // as the conflict arbiter. Declaring it here means `drizzle-kit push` creates it
  // on a fresh DB — without it the very first grouped/threshold alert insert throws
  // "there is no unique or exclusion constraint matching the ON CONFLICT
  // specification" and detection alerts never land. Name matches the runtime
  // CREATE in server/dbOptimize.ts so that guard becomes a no-op (no redundant index).
  uniqueIndex("idx_alerts_fingerprint_uniq")
    .on(table.fingerprint)
    .where(sql`${table.fingerprint} IS NOT NULL`),
  index("idx_alerts_tenant_created").on(table.tenantId, table.createdAt),
  index("idx_alerts_tenant_severity_created").on(table.tenantId, table.severity, table.createdAt),
  // Trigram GIN index for the related-alerts ILIKE lookup in alertEnrichmentPipeline.
  // Tracked in the schema so 'drizzle-kit push --force' doesn't drop it on
  // every redeploy. The CREATE EXTENSION runs in migrations/0010_*.sql.
  index("idx_alerts_description_trgm").using("gin", sql`description gin_trgm_ops`),
  // alerts.offense_id is a FOREIGN KEY, and Postgres does NOT auto-index FK columns.
  // Every other offense_id FK in this schema is indexed; alerts — by far the
  // highest-churn of them — was the lone exception, and the two migrations that
  // defined it (0001_performance.sql, 0004_alert_stitching_indexes.sql) are inert:
  // db:push and db:migrate both run `drizzle-kit push`, a diff against THIS file,
  // and _journal.json registers only 0000. Without it the 60-second stitching
  // cycle's `offenses o JOIN alerts a ON a.offense_id = o.id` had to scan alerts —
  // untenanted, since only the offenses side is tenant-filtered — up to 400 times a
  // minute, inside the advisory lock that serialises stitching against
  // realtimePipeline.createOffenseFromAlert. Also serves the per-request
  // `tenant_id = ? AND offense_id = ?` lookups in socOperations,
  // incidentNarrativeEngine and forensicExporter. Name matches the runtime CREATE
  // in server/dbOptimize.ts so that guard is a no-op.
  index("idx_alerts_offense_tenant")
    .on(table.offenseId, table.tenantId)
    .where(sql`${table.offenseId} IS NOT NULL`),
]);

// Alert notes and activity log
export const alertNotes = pgTable("alert_notes", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  alertId: varchar("alert_id").references(() => alerts.id, { onDelete: "cascade" }).notNull(),
  userId: varchar("user_id").references(() => users.id),
  noteType: text("note_type", { enum: ["comment", "status_change", "assignment", "escalation", "action", "system"] }).notNull(),
  content: text("content").notNull(),
  previousValue: text("previous_value"), // For tracking changes
  newValue: text("new_value"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

// Correlation Rules for multi-event detection
export const correlationRules = pgTable("correlation_rules", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  isEnabled: boolean("is_enabled").default(true).notNull(),
  
  // Rule logic
  ruleType: text("rule_type", { 
    enum: ["sequence", "threshold", "aggregation", "baseline_deviation", "pattern_match"] 
  }).notNull(),
  conditions: jsonb("conditions").notNull(), // Rule conditions in structured format
  ruleLogic: jsonb("rule_logic"), // Complete rule logic including custom expressions
  timeWindowMinutes: integer("time_window_minutes").default(5),
  
  // Output configuration
  outputSeverity: text("output_severity", { enum: ["critical", "high", "medium", "low"] }).default("high"),
  outputCategory: text("output_category"),
  alertTitle: text("alert_title"), // Template for generated alert title
  
  // MITRE ATT&CK mapping
  mitreTactics: text("mitre_tactics").array(),
  mitreTechniqueIds: text("mitre_technique_ids").array(),
  
  // Statistics
  triggerCount: integer("trigger_count").default(0),
  lastTriggered: timestamp("last_triggered"),
  falsePositiveCount: integer("false_positive_count").default(0),

  // Policy propagation (tenant hierarchy, phase 2 — migrations/0042). A rule
  // with appliesToChildren is evaluated, from this ONE row, for every event of
  // every tenant below its owner whose link path has policy propagation on at
  // every link; the alert lands in the child. childMayDisable lets a child opt
  // out of it (tenant_content_opt_outs). Both default off: nothing changes for
  // a rule, or an install, that never sets them.
  appliesToChildren: boolean("applies_to_children").notNull().default(false),
  childMayDisable: boolean("child_may_disable").notNull().default(false),

  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
}, (table) => [
  index("idx_correlation_rules_tenant_enabled")
    .on(table.tenantId, table.isEnabled)
    .where(sql`${table.isEnabled} = true`),
  index("idx_correlation_rules_type").on(table.ruleType),
]);

// Correlation-rule version history: one immutable row per change to a rule's
// detection shape, with a full snapshot and a field diff. No FK to
// correlation_rules on purpose — a deleted rule's history is what restores it.
// Written by server/ruleVersioning.ts; also created at boot for upgraded installs
// and by migrations/0025_correlation_rule_versions.sql.
export const correlationRuleVersions = pgTable("correlation_rule_versions", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  ruleId: varchar("rule_id").notNull(),
  version: integer("version").notNull(),
  action: text("action").notNull(), // created | updated | enabled | disabled | deleted | restored | imported | auto_disabled
  snapshot: jsonb("snapshot").notNull(),
  diff: jsonb("diff"),
  actorType: text("actor_type").default("system").notNull(), // user | api_key | system | engine
  actorId: varchar("actor_id"),
  actorLabel: text("actor_label"),
  note: text("note"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  uniqueIndex("uq_correlation_rule_versions_rule_version").on(table.ruleId, table.version),
  index("idx_correlation_rule_versions_tenant_rule").on(table.tenantId, table.ruleId, sql`${table.version} DESC`),
]);

// MITRE ATT&CK Framework Reference
export const mitreAttackTechniques = pgTable("mitre_attack_techniques", {
  id: varchar("id").primaryKey(), // e.g., "T1566.001"
  name: text("name").notNull(), // e.g., "Spearphishing Attachment"
  description: text("description"),
  tacticIds: text("tactic_ids").array(), // e.g., ["TA0001"]
  tacticNames: text("tactic_names").array(), // e.g., ["Initial Access"]
  platforms: text("platforms").array(), // e.g., ["Windows", "Linux", "macOS"]
  dataSources: text("data_sources").array(),
  detectionMethods: text("detection_methods"),
  mitigations: text("mitigations").array(),
  externalReferences: jsonb("external_references"),
  isSubtechnique: boolean("is_subtechnique").default(false),
  parentTechniqueId: text("parent_technique_id"),
  version: text("version"),
  lastUpdated: timestamp("last_updated").defaultNow(),
});

// Compliance Report Templates
export const complianceReports = pgTable("compliance_reports", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  
  // Compliance framework
  framework: text("framework", { 
    enum: ["pci_dss", "hipaa", "soc2", "iso27001", "nist_csf", "gdpr", "cis_controls", "custom"] 
  }).notNull(),
  frameworkVersion: text("framework_version"),
  
  // Report configuration
  sections: jsonb("sections").notNull(), // Report sections and content
  includeExecutiveSummary: boolean("include_executive_summary").default(true),
  includeDetailedFindings: boolean("include_detailed_findings").default(true),
  includeRemediation: boolean("include_remediation").default(true),
  includeEvidence: boolean("include_evidence").default(true),
  
  // Schedule
  isScheduled: boolean("is_scheduled").default(false),
  scheduleFrequency: text("schedule_frequency", { enum: ["daily", "weekly", "monthly", "quarterly", "annually"] }),
  scheduleDayOfWeek: integer("schedule_day_of_week"), // 0-6
  scheduleDayOfMonth: integer("schedule_day_of_month"), // 1-31
  scheduleTime: text("schedule_time"), // HH:MM format
  nextScheduledRun: timestamp("next_scheduled_run"),
  
  // Distribution
  emailRecipients: text("email_recipients").array(),
  exportFormat: text("export_format", { enum: ["pdf", "html", "csv", "json"] }).default("pdf"),
  
  // History
  lastGeneratedAt: timestamp("last_generated_at"),
  generationCount: integer("generation_count").default(0),
  
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

// Generated Report Instances
export const complianceReportRuns = pgTable("compliance_report_runs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  reportId: varchar("report_id").references(() => complianceReports.id, { onDelete: "cascade" }).notNull(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  
  // Report period
  periodStart: timestamp("period_start").notNull(),
  periodEnd: timestamp("period_end").notNull(),
  
  // Status
  status: text("status", { enum: ["generating", "completed", "failed"] }).default("generating"),
  errorMessage: text("error_message"),
  
  // Results
  overallScore: real("overall_score"), // 0-100%
  passedControls: integer("passed_controls"),
  failedControls: integer("failed_controls"),
  partialControls: integer("partial_controls"),
  notApplicableControls: integer("not_applicable_controls"),
  
  // Storage
  storageUrl: text("storage_url"), // Object storage path
  fileSizeBytes: integer("file_size_bytes"),
  
  // Metadata
  generatedBy: varchar("generated_by").references(() => users.id),
  startedAt: timestamp("started_at").defaultNow(),
  completedAt: timestamp("completed_at"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

// Integration Connectors for external systems
export const integrationConnectors = pgTable("integration_connectors", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  
  // Connector type
  connectorType: text("connector_type", { 
    enum: ["ticketing", "notification", "threat_intel", "siem_export", "soar", "email", "sms", "chat"] 
  }).notNull(),
  provider: text("provider", { 
    enum: ["slack", "discord", "teams", "telegram", "mattermost", "email_smtp", "custom_webhook", "jira", "servicenow", "pagerduty", "opsgenie", "ntfy", "twilio", "stix_taxii"] 
  }).notNull(),
  
  isEnabled: boolean("is_enabled").default(true).notNull(),
  
  // Configuration (encrypted sensitive fields stored in secrets)
  config: jsonb("config").notNull(), // Non-sensitive configuration
  credentialSecretId: text("credential_secret_id"), // Reference to encrypted credentials
  
  // API settings
  apiEndpoint: text("api_endpoint"),
  apiVersion: text("api_version"),
  rateLimit: integer("rate_limit"), // Requests per minute
  
  // Status
  status: text("status", { enum: ["active", "error", "disabled", "configuring"] }).default("configuring"),
  lastSyncAt: timestamp("last_sync_at"),
  lastError: text("last_error"),
  successCount: integer("success_count").default(0),
  errorCount: integer("error_count").default(0),
  
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

// System Health Metrics for monitoring
export const systemHealthMetrics = pgTable("system_health_metrics", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  
  // Component identification
  component: text("component", { 
    enum: ["api_server", "log_ingestion", "correlation_engine", "ai_pipeline", "database", "storage", "queue"] 
  }).notNull(),
  
  // Metrics
  cpuPercent: real("cpu_percent"),
  memoryPercent: real("memory_percent"),
  diskPercent: real("disk_percent"),
  requestsPerSecond: real("requests_per_second"),
  averageLatencyMs: real("average_latency_ms"),
  errorRate: real("error_rate"),
  queueDepth: integer("queue_depth"),
  activeConnections: integer("active_connections"),
  
  // Status
  status: text("status", { enum: ["healthy", "degraded", "unhealthy", "unknown"] }).default("unknown"),
  statusMessage: text("status_message"),
  
  recordedAt: timestamp("recorded_at").defaultNow().notNull(),
}, (table) => [
  index("idx_health_metrics_component_time").on(table.component, table.recordedAt),
]);

// Continuous detection-validation coverage snapshots (Round 297).
// One row per validation cycle per tenant — a durable time series of which
// ATT&CK scenarios the LIVE detection pipeline still catches, so coverage
// history and the silent-break diff survive a restart (previously in-memory).
export const detectionCoverageSnapshots = pgTable("detection_coverage_snapshots", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  runId: varchar("run_id").notNull(),
  overallCoverage: integer("overall_coverage").notNull(), // 0-100
  detectedCount: integer("detected_count").notNull(),
  partialCount: integer("partial_count").notNull(),
  missedCount: integer("missed_count").notNull(),
  // ScenarioCoverage[] — { scenarioId, name, mitreId, detected, partial, coverageScore }
  perScenario: jsonb("per_scenario").notNull(),
  // scenarioIds that regressed (detected → missed) vs the prior snapshot.
  regressions: text("regressions").array().notNull().default(sql`ARRAY[]::text[]`),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  index("idx_detection_coverage_tenant_time").on(table.tenantId, table.createdAt),
]);

// Purple-team simulation runs (B48-UI-P1-04).
// Production runs multiple Node workers behind one port; a run accepted by
// worker A must be pollable from worker B, so the run row — not a per-process
// Map — is the authoritative record. The id is allocated by the route before
// the 202 is sent and inserted as `running` before injection begins.
export const purpleTeamRuns = pgTable("purple_team_runs", {
  id: varchar("id").primaryKey(), // route-allocated UUID, carried in the 202 body
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  status: text("status", { enum: ["running", "complete", "failed"] }).notNull().default("running"),
  scenarioIds: jsonb("scenario_ids").notNull().default([]),
  // ScenarioResult[] — { scenarioId, scenarioName, mitreId, detected, partial,
  //   alertsFired, logsInjected, matchedRuleIds, missedPatterns, coverageScore, recommendation }
  results: jsonb("results").notNull().default([]),
  overallCoverageScore: integer("overall_coverage_score").notNull().default(0),
  totalScenariosRun: integer("total_scenarios_run").notNull().default(0),
  logsInjected: integer("logs_injected").notNull().default(0),
  detectedCount: integer("detected_count").notNull().default(0),
  missedCount: integer("missed_count").notNull().default(0),
  partialCount: integer("partial_count").notNull().default(0),
  error: text("error"),
  startedAt: timestamp("started_at").defaultNow().notNull(),
  completedAt: timestamp("completed_at"),
}, (table) => [
  index("idx_purple_team_runs_tenant_started").on(table.tenantId, table.startedAt),
]);

// SLA Configurations
// MSSP analyst tenant grants — which OTHER tenants a non-superadmin account may
// switch its view to. The isolation middleware honors a tenant-view selection
// for a non-superadmin ONLY when a row here grants it (fail-closed: no row, no
// lookup, or a lookup error all mean "not granted" → 403). Grants are managed
// exclusively by superadmins and every change is durably audited. A user's own
// home tenant needs no row. Superadmins need no rows (full switcher already).
export const userTenantGrants = pgTable("user_tenant_grants", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").references(() => users.id, { onDelete: "cascade" }).notNull(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  grantedBy: varchar("granted_by"),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  uniqueIndex("uq_user_tenant_grant").on(table.userId, table.tenantId),
  // No separate (user_id) index: the unique key above leads on it, so a lookup
  // by user walks that key. The 2.1313.0 audit found the old one prefix-
  // redundant (L-03); migrations/0033 drops it on existing installs.
]);

// The tenant hierarchy: an MSSP parent tenant over its child tenants, at any
// depth (grandparent → parents → tenants). ONE ROW PER CHILD, keyed by the
// child, describing the child's link to its parent; a tenant with no row is
// top-level, which is every tenant that existed before this table did.
//
// A table of its own rather than columns on `tenants`, deliberately: every
// tenant row the API already returns (GET /api/tenants, /current, /:id, the
// PATCH response, the secure-backup export) would otherwise carry the parent's
// id to the child's own administrators. "A child sees nothing of its parent"
// holds here by construction instead of by stripping at each of those sites.
//
// What the switches mean, and which phase reads them:
//   parent_access              who the PARENT's users are inside this child —
//                              'manage' (their own role) or 'triage' (at most
//                              analyst). Enforced now (server/tenantHierarchy.ts,
//                              enforceTenantIsolation, effectiveRoleFor). The
//                              most restrictive link on the path down wins.
//   policy_propagation_enabled content the parent marks inherited applies here
//                              (phase 2). Stored now; nothing reads it yet.
//   detection_aggregation_enabled  this child's detections roll up into the
//                              parent's queue/dashboards/search (phase 3).
//                              Stored now; nothing reads it yet.
//   parent_visible_to_child    the child may SEE inherited content read-only
//                              (phase 2). It never grants access to the
//                              parent's data, now or later.
//
// Integrity lives in the database as well as the API (migrations/0041):
// a trigger refuses a cycle (a tenant becoming its own ancestor) under an
// advisory lock, refuses a parent_access outside manage|triage, and a delete
// of a tenant that still has children is refused with a message naming them —
// parent_tenant_id is ON DELETE RESTRICT, never CASCADE. Deleting a CHILD drops
// its link (tenant_id cascades). No cap on depth or fan-out: the cycle check is
// the safety, not a limit.
export const TENANT_PARENT_ACCESS = ["manage", "triage"] as const;
export type TenantParentAccess = (typeof TENANT_PARENT_ACCESS)[number];

export const tenantParentLinks = pgTable("tenant_parent_links", {
  tenantId: varchar("tenant_id").primaryKey().references(() => tenants.id, { onDelete: "cascade" }),
  parentTenantId: varchar("parent_tenant_id").notNull().references(() => tenants.id, { onDelete: "restrict" }),
  policyPropagationEnabled: boolean("policy_propagation_enabled").notNull().default(true),
  detectionAggregationEnabled: boolean("detection_aggregation_enabled").notNull().default(true),
  parentAccess: text("parent_access").notNull().default("manage"),
  parentVisibleToChild: boolean("parent_visible_to_child").notNull().default(false),
  createdAt: timestamp("created_at").defaultNow(),
  createdBy: varchar("created_by"),
  updatedAt: timestamp("updated_at").defaultNow(),
  updatedBy: varchar("updated_by"),
}, (table) => [
  // "Who are this tenant's children" is the read every descendant walk, the
  // delete guard and phases 2/3 make; the primary key answers the other way.
  index("idx_tenant_parent_links_parent").on(table.parentTenantId),
]);
export type TenantParentLink = typeof tenantParentLinks.$inferSelect;

// A child tenant's opt-out of ONE piece of inherited content (tenant
// hierarchy, phase 2 — migrations/0042). One table for every content type
// that propagates: contentType names the kind ("correlation_rule" today),
// contentId the row. Written only when the owner allows it for that content
// (the row's child_may_disable) and honoured only while it does; no foreign
// key to the content row because the id column is shared across types —
// "correlation_rule", "suppression_rule", "saved_search", "soar_playbook" and
// "custom_parser" (server/inheritedContent.ts CONTENT_TYPES) — the content's
// delete route removes its opt-outs, and each engine ignores one whose
// content is gone.
export const tenantContentOptOuts = pgTable("tenant_content_opt_outs", {
  tenantId: varchar("tenant_id").notNull().references(() => tenants.id, { onDelete: "cascade" }),
  contentType: text("content_type").notNull(),
  contentId: varchar("content_id").notNull(),
  optedOutBy: varchar("opted_out_by"),
  optedOutAt: timestamp("opted_out_at").defaultNow().notNull(),
  reason: text("reason"),
}, (table) => [
  primaryKey({ columns: [table.tenantId, table.contentType, table.contentId], name: "tenant_content_opt_outs_pkey" }),
  // The owner's question: which tenants opted out of this content?
  index("idx_tenant_content_opt_outs_content").on(table.contentType, table.contentId),
]);
export type TenantContentOptOut = typeof tenantContentOptOuts.$inferSelect;

export const slaConfigurations = pgTable("sla_configurations", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  isDefault: boolean("is_default").default(false),
  
  // Response time targets (in minutes)
  criticalResponseMinutes: integer("critical_response_minutes").default(15),
  highResponseMinutes: integer("high_response_minutes").default(60),
  mediumResponseMinutes: integer("medium_response_minutes").default(240),
  lowResponseMinutes: integer("low_response_minutes").default(480),
  
  // Resolution time targets (in minutes)
  criticalResolutionMinutes: integer("critical_resolution_minutes").default(240),
  highResolutionMinutes: integer("high_resolution_minutes").default(480),
  mediumResolutionMinutes: integer("medium_resolution_minutes").default(1440),
  lowResolutionMinutes: integer("low_resolution_minutes").default(2880),
  
  // Business hours (for SLA calculation)
  businessHoursOnly: boolean("business_hours_only").default(true),
  businessHoursStart: text("business_hours_start").default("09:00"),
  businessHoursEnd: text("business_hours_end").default("17:00"),
  businessDays: integer("business_days").array().default(sql`ARRAY[1,2,3,4,5]`), // Monday=1, Friday=5
  timezone: text("timezone").default("UTC"),
  
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

// Data Fields - Detected and configured log fields for correlation rules
// The one list every surface derives its category set from: the drizzle enum
// below, the zod validator in server/routes/productionSiem.ts, the built-in
// catalog in server/dataFieldCatalog.ts, and the client page's category
// filter/icons all have to agree — tests/data-fields-catalog.test.ts checks
// that they do. Postgres stores category as plain text (drizzle text enums are
// TypeScript-only), so extending this list needs no migration.
export const DATA_FIELD_CATEGORIES = [
  "timestamp", "network", "authentication", "host", "user", "process", "file",
  "http", "dns", "email", "threat", "system",
  "cloud", "container", "orchestrator", "registry", "tls", "geo", "device",
  "vulnerability", "database", "observer", "ai",
  "custom",
] as const;
export type DataFieldCategory = (typeof DATA_FIELD_CATEGORIES)[number];

export const DATA_FIELD_DATA_TYPES = [
  "string", "integer", "float", "boolean", "array", "object", "ip", "datetime", "duration",
] as const;
export type DataFieldDataType = (typeof DATA_FIELD_DATA_TYPES)[number];

export const dataFields = pgTable("data_fields", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),

  // Field identification
  fieldName: text("field_name").notNull(), // e.g., "source.ip", "user.name"
  displayName: text("display_name").notNull(), // e.g., "Source IP Address"
  description: text("description"),

  // Field categorization
  category: text("category", { enum: DATA_FIELD_CATEGORIES }).notNull(),

  // Field type and format
  dataType: text("data_type", { enum: DATA_FIELD_DATA_TYPES }).notNull(),
  format: text("format"), // e.g., "ipv4", "ipv6", "email", "url", "timestamp_iso8601"
  
  // Schema standard alignment
  schemaStandard: text("schema_standard", { 
    enum: ["ecs", "cim", "cef", "leef", "custom"] 
  }).default("custom"),
  ecsFieldPath: text("ecs_field_path"), // ECS equivalent field path
  cimFieldName: text("cim_field_name"), // Splunk CIM equivalent
  
  // Usage metadata
  isBuiltIn: boolean("is_built_in").default(false), // System-provided vs user-created
  isEnabled: boolean("is_enabled").default(true),
  usageCount: integer("usage_count").default(0), // How often used in rules
  lastSeenAt: timestamp("last_seen_at"), // Last time detected in logs
  
  // Source tracking (for AI- and discovery-detected fields).
  // "discovered" = registered by server/fieldDiscovery.ts from sampled
  // normalized payloads (text enum — TypeScript-only, no migration).
  detectedBy: text("detected_by", {
    enum: ["manual", "ai", "import", "system", "discovered"]
  }).default("manual"),
  detectedFromSource: text("detected_from_source"), // Log source that first detected this field
  
  // Sample values (for validation and testing)
  sampleValues: jsonb("sample_values"), // Array of example values
  validationPattern: text("validation_pattern"), // Regex pattern for validation
  
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
}, (table) => [
  index("idx_data_fields_tenant").on(table.tenantId),
  index("idx_data_fields_category").on(table.category),
  index("idx_data_fields_name").on(table.fieldName),
]);

// Insert schemas for new tables
export const insertLogIngestionSourceSchema = createInsertSchema(logIngestionSources).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  eventsReceived: true,
  eventsDropped: true,
});

export const insertAlertSchema = createInsertSchema(alerts).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  duplicateCount: true,
  firstSeenAt: true,
  lastSeenAt: true,
});

export const insertAlertNoteSchema = createInsertSchema(alertNotes).omit({
  id: true,
  createdAt: true,
});

export const insertCorrelationRuleSchema = createInsertSchema(correlationRules).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  triggerCount: true,
  lastTriggered: true,
  falsePositiveCount: true,
});

export const insertComplianceReportSchema = createInsertSchema(complianceReports).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  lastGeneratedAt: true,
  generationCount: true,
});

export const insertComplianceReportRunSchema = createInsertSchema(complianceReportRuns).omit({
  id: true,
  createdAt: true,
  startedAt: true,
  completedAt: true,
});

export const insertIntegrationConnectorSchema = createInsertSchema(integrationConnectors).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  successCount: true,
  errorCount: true,
});

export const insertSystemHealthMetricSchema = createInsertSchema(systemHealthMetrics).omit({
  id: true,
  recordedAt: true,
});

export const insertSlaConfigurationSchema = createInsertSchema(slaConfigurations).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
});

export const insertDataFieldSchema = createInsertSchema(dataFields).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  usageCount: true,
  lastSeenAt: true,
});

// Types for new tables
export type LogIngestionSource = typeof logIngestionSources.$inferSelect;
export type InsertLogIngestionSource = z.infer<typeof insertLogIngestionSourceSchema>;
export type Alert = typeof alerts.$inferSelect;
export type InsertAlert = z.infer<typeof insertAlertSchema>;
export type AlertNote = typeof alertNotes.$inferSelect;
export type InsertAlertNote = z.infer<typeof insertAlertNoteSchema>;
export type CorrelationRule = typeof correlationRules.$inferSelect;
export type InsertCorrelationRule = z.infer<typeof insertCorrelationRuleSchema>;
export type MitreAttackTechnique = typeof mitreAttackTechniques.$inferSelect;
export type ComplianceReport = typeof complianceReports.$inferSelect;
export type InsertComplianceReport = z.infer<typeof insertComplianceReportSchema>;
export type ComplianceReportRun = typeof complianceReportRuns.$inferSelect;
export type InsertComplianceReportRun = z.infer<typeof insertComplianceReportRunSchema>;
export type IntegrationConnector = typeof integrationConnectors.$inferSelect;
export type InsertIntegrationConnector = z.infer<typeof insertIntegrationConnectorSchema>;
export type SystemHealthMetric = typeof systemHealthMetrics.$inferSelect;
export type InsertSystemHealthMetric = z.infer<typeof insertSystemHealthMetricSchema>;
export type SlaConfiguration = typeof slaConfigurations.$inferSelect;
export type InsertSlaConfiguration = z.infer<typeof insertSlaConfigurationSchema>;
export type DataField = typeof dataFields.$inferSelect;
export type InsertDataField = z.infer<typeof insertDataFieldSchema>;

// ==========================================
// SOAR PLAYBOOKS - Automated Response
// ==========================================

export const soarPlaybooks = pgTable("soar_playbooks", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  name: text("name").notNull(),
  description: text("description"),
  category: text("category").notNull(), // incident_response, threat_containment, investigation, remediation, notification
  triggerType: text("trigger_type").notNull(), // manual, alert_based, offense_based, scheduled, threshold
  triggerConditions: jsonb("trigger_conditions"), // Conditions that trigger the playbook
  isEnabled: boolean("is_enabled").default(true).notNull(),
  isTemplate: boolean("is_template").default(false), // Template playbooks for reuse
  priority: integer("priority").default(5), // 1-10 priority for execution order
  estimatedDuration: integer("estimated_duration"), // Estimated run time in seconds
  requiresApproval: boolean("requires_approval").default(false), // Require human approval before execution
  approvalTimeoutMinutes: integer("approval_timeout_minutes").default(60),
  maxConcurrentExecutions: integer("max_concurrent_executions").default(1),
  cooldownMinutes: integer("cooldown_minutes").default(5), // Minimum time between executions
  // V74-AI-002: the execution boundary the AUTHOR asked for, persisted with the
  // playbook. Null means unrestricted. Re-read by the engine before every step,
  // so approval (which governs WHEN a playbook runs) can never be mistaken for a
  // control over WHAT it may reach, and a later edit or a direct API call cannot
  // turn a restricted draft into an external delivery path.
  executionPolicy: jsonb("execution_policy"),
  tags: text("tags").array(),
  // Custom icon as a data: URL (image/png|jpeg|gif|webp|svg+xml, ≤150KB —
  // validated at the routes). Nullable → UI falls back to the default glyph.
  // A boot ADD COLUMN IF NOT EXISTS in server/index.ts backfills existing DBs.
  icon: text("icon"),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  // Policy propagation (tenant hierarchy, phase 2b). A tenant-owned playbook
  // with appliesToChildren is matched by the trigger sweep of every tenant
  // below its owner whose link path has policy propagation on at every link,
  // and RUNS THERE: the execution is recorded against the child, and every
  // step resolves its connectors (firewall, EDR, ticketing, notifications)
  // from the child's own integrations — never the owner's. The row stays ONE
  // row owned by the parent; its counters add up the runs across the estate.
  // A NULL tenantId still means a platform playbook, which is a different
  // thing. childMayDisable lets a child opt out ("soar_playbook").
  appliesToChildren: boolean("applies_to_children").notNull().default(false),
  childMayDisable: boolean("child_may_disable").notNull().default(false),
  createdBy: varchar("created_by").references(() => users.id),
  lastModifiedBy: varchar("last_modified_by").references(() => users.id),
  executionCount: integer("execution_count").default(0),
  successCount: integer("success_count").default(0),
  failureCount: integer("failure_count").default(0),
  lastExecutedAt: timestamp("last_executed_at"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_soar_playbooks_tenant").on(table.tenantId, table.isEnabled),
  index("idx_soar_playbooks_trigger").on(table.triggerType).where(sql`${table.isEnabled} = true`),
]);

export const soarPlaybookSteps = pgTable("soar_playbook_steps", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  playbookId: varchar("playbook_id").references(() => soarPlaybooks.id, { onDelete: "cascade" }).notNull(),
  stepOrder: integer("step_order").notNull(),
  name: text("name").notNull(),
  description: text("description"),
  actionType: text("action_type").notNull(), // block_ip, isolate_host, kill_process, agent_query, send_notification, create_ticket, run_script, api_call, query_logs, enrichment, wait, condition, ai_triage, ai_investigate, ai_agent
  actionConfig: jsonb("action_config").notNull(), // Action-specific configuration
  onSuccess: text("on_success").default("continue"), // continue, skip_next, goto_step, end
  onFailure: text("on_failure").default("stop"), // stop, continue, retry, goto_step
  retryCount: integer("retry_count").default(0),
  retryDelaySeconds: integer("retry_delay_seconds").default(30),
  timeoutSeconds: integer("timeout_seconds").default(300),
  // Stored/accepted but NOT YET honored by the execution engine, which runs steps
  // strictly sequentially (cooperative cancel, goto_step jumps, retry and shared
  // context all assume ordering). The step routes surface this as a `warnings`
  // entry so authors aren't misled into designing for concurrency that never runs.
  isParallel: boolean("is_parallel").default(false),
  conditionLogic: jsonb("condition_logic"), // Conditional execution logic
  // Visual-builder canvas coordinates. The editor let users drag step nodes but
  // never persisted the layout, so a custom arrangement snapped back to the default
  // vertical column on every reload. Nullable → falls back to the computed layout.
  // A boot ADD COLUMN IF NOT EXISTS in server/index.ts backfills existing DBs.
  positionX: integer("position_x"),
  positionY: integer("position_y"),
  createdAt: timestamp("created_at").defaultNow(),
});

// Version history for playbooks: a full snapshot (playbook fields + steps,
// step actionConfigs stored AS PERSISTED, i.e. secrets stay encrypted) taken
// after every meaningful mutation, so manual edits and AI refinements are
// diffable and revertible. Capped per playbook at write time (last 50).
export const soarPlaybookVersions = pgTable("soar_playbook_versions", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  playbookId: varchar("playbook_id").references(() => soarPlaybooks.id, { onDelete: "cascade" }).notNull(),
  version: integer("version").notNull(), // monotonic per playbook, 1-based
  changeSource: text("change_source").notNull(), // create, edit, steps_edit, ai_generate, ai_refine, revert
  snapshot: jsonb("snapshot").notNull(), // { playbook: {...}, steps: [...] }
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_soar_pb_versions").on(table.playbookId, table.version),
]);

export const soarPlaybookExecutions = pgTable("soar_playbook_executions", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  playbookId: varchar("playbook_id").references(() => soarPlaybooks.id).notNull(),
  triggeredBy: varchar("triggered_by").references(() => users.id),
  triggerSource: text("trigger_source").notNull(), // manual, alert, offense, schedule, api
  triggerEntityId: varchar("trigger_entity_id"), // ID of alert/offense that triggered
  triggerEntityType: text("trigger_entity_type"), // alert, offense, log
  // The investigation case this run acted on, resolved at insert time from the
  // trigger entity (case → itself; offense → cases.offense_id; alert →
  // alerts.offense_id → cases.offense_id). Existence-only reference — the case
  // tables are boot-created in server/caseRoutes.ts, outside drizzle's FK graph
  // — and nullable: runs on entities with no case simply carry NULL.
  caseId: varchar("case_id"),
  status: text("status").notNull().default("pending"), // pending, waiting_approval, running, completed, completed_with_errors, failed, cancelled
  startedAt: timestamp("started_at"),
  completedAt: timestamp("completed_at"),
  duration: integer("duration"), // Duration in milliseconds
  currentStep: integer("current_step").default(0),
  totalSteps: integer("total_steps").default(0),
  stepsCompleted: integer("steps_completed").default(0),
  stepsFailed: integer("steps_failed").default(0),
  executionLog: jsonb("execution_log"), // Detailed execution log
  inputData: jsonb("input_data"), // Input parameters for this execution
  outputData: jsonb("output_data"), // Results/outputs from the execution
  errorMessage: text("error_message"),
  approvedBy: varchar("approved_by").references(() => users.id),
  approvedAt: timestamp("approved_at"),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  // No bare (playbook_id) / (tenant_id) index here: migrations/0001_performance.sql
  // and dbOptimize both build (key, created_at DESC) composites, which serve these
  // lookups strictly better. Declaring the short form claimed the name and left the
  // composite to be built under a longer one — two indexes where one was wanted.
  // dbOptimize drops the leftovers (idx_soar_exec_{tenant,playbook}).
  index("idx_soar_exec_status").on(table.status),
]);

// ==========================================
// ATTACK PATH VISUALIZATION
// ==========================================

export const attackPaths = pgTable("attack_paths", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  offenseId: varchar("offense_id").references(() => offenses.id, { onDelete: "set null" }),
  name: text("name").notNull(),
  description: text("description"),
  attackType: text("attack_type"), // lateral_movement, privilege_escalation, data_exfiltration, ransomware, apt
  severity: text("severity").notNull().default("medium"), // critical, high, medium, low
  confidence: real("confidence").default(0.5), // 0-1 confidence score
  startTime: timestamp("start_time"),
  endTime: timestamp("end_time"),
  isActive: boolean("is_active").default(true),
  totalNodes: integer("total_nodes").default(0),
  totalEdges: integer("total_edges").default(0),
  affectedAssets: text("affected_assets").array(),
  threatActorProfile: jsonb("threat_actor_profile"), // Suspected threat actor info
  killChainPhases: text("kill_chain_phases").array(), // MITRE ATT&CK kill chain phases covered
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  generatedBy: text("generated_by").default("manual"), // manual, ai, correlation
  lastAnalyzedAt: timestamp("last_analyzed_at"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

export const attackPathNodes = pgTable("attack_path_nodes", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  attackPathId: varchar("attack_path_id").references(() => attackPaths.id, { onDelete: "cascade" }).notNull(),
  nodeType: text("node_type").notNull(), // host, user, process, file, network, service, credential
  nodeLabel: text("node_label").notNull(),
  nodeData: jsonb("node_data"), // Additional node metadata
  ipAddress: text("ip_address"),
  hostname: text("hostname"),
  username: text("username"),
  processName: text("process_name"),
  serviceName: text("service_name"),
  assetId: varchar("asset_id"), // Reference to network asset
  isCompromised: boolean("is_compromised").default(false),
  compromisedAt: timestamp("compromised_at"),
  riskScore: real("risk_score").default(0), // 0-100 risk score
  mitreTechniques: text("mitre_techniques").array(), // Associated MITRE ATT&CK techniques
  positionX: real("position_x").default(0), // For visualization layout
  positionY: real("position_y").default(0),
  createdAt: timestamp("created_at").defaultNow(),
});

export const attackPathEdges = pgTable("attack_path_edges", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  attackPathId: varchar("attack_path_id").references(() => attackPaths.id, { onDelete: "cascade" }).notNull(),
  sourceNodeId: varchar("source_node_id").references(() => attackPathNodes.id, { onDelete: "cascade" }).notNull(),
  targetNodeId: varchar("target_node_id").references(() => attackPathNodes.id, { onDelete: "cascade" }).notNull(),
  edgeType: text("edge_type").notNull(), // lateral_movement, privilege_escalation, data_access, network_connection, credential_theft
  edgeLabel: text("edge_label"),
  timestamp: timestamp("timestamp"),
  technique: text("technique"), // MITRE ATT&CK technique ID
  tactic: text("tactic"), // MITRE ATT&CK tactic
  confidence: real("confidence").default(0.5),
  evidenceLogIds: text("evidence_log_ids").array(), // Log IDs that support this edge
  edgeData: jsonb("edge_data"), // Additional edge metadata
  createdAt: timestamp("created_at").defaultNow(),
});

// ==========================================
// COST & ROI TRACKING
// ==========================================

export const costMetrics = pgTable("cost_metrics", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  periodStart: timestamp("period_start").notNull(),
  periodEnd: timestamp("period_end").notNull(),
  periodType: text("period_type").notNull(), // daily, weekly, monthly, quarterly, yearly
  
  // Threat prevention value
  threatsBlocked: integer("threats_blocked").default(0),
  estimatedDamagePreventedUsd: real("estimated_damage_prevented_usd").default(0),
  malwareIncidentsBlocked: integer("malware_incidents_blocked").default(0),
  phishingAttacksBlocked: integer("phishing_attacks_blocked").default(0),
  dataBreachesPreventedEstimate: integer("data_breaches_prevented_estimate").default(0),
  
  // Time savings
  automatedResponsesCount: integer("automated_responses_count").default(0),
  manualHoursSaved: real("manual_hours_saved").default(0),
  meanTimeToDetectMinutes: real("mean_time_to_detect_minutes"),
  meanTimeToRespondMinutes: real("mean_time_to_respond_minutes"),
  falsePositivesReduced: integer("false_positives_reduced").default(0),
  
  // Compliance value
  complianceAuditsSupported: integer("compliance_audits_supported").default(0),
  complianceViolationsPrevented: integer("compliance_violations_prevented").default(0),
  estimatedFinesPrevented: real("estimated_fines_prevented").default(0),
  
  // Operational metrics
  logsProcessed: integer("logs_processed").default(0),
  alertsGenerated: integer("alerts_generated").default(0),
  offensesInvestigated: integer("offenses_investigated").default(0),
  incidentsResolved: integer("incidents_resolved").default(0),
  
  // Cost calculation
  platformCostUsd: real("platform_cost_usd").default(0),
  staffTimeSavedUsd: real("staff_time_saved_usd").default(0),
  totalRoiUsd: real("total_roi_usd").default(0),
  roiPercentage: real("roi_percentage").default(0),
  
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

export const threatValueEstimates = pgTable("threat_value_estimates", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  threatCategory: text("threat_category").notNull().unique(), // ransomware, data_breach, phishing, malware, ddos, insider_threat
  displayName: text("display_name").notNull(),
  description: text("description"),
  averageCostUsd: real("average_cost_usd").notNull(), // Average cost per incident
  minimumCostUsd: real("minimum_cost_usd"),
  maximumCostUsd: real("maximum_cost_usd"),
  recoveryTimeHours: real("recovery_time_hours"),
  dataSource: text("data_source"), // Source of cost estimate (e.g., IBM Cost of Data Breach Report)
  lastUpdated: timestamp("last_updated").defaultNow(),
  createdAt: timestamp("created_at").defaultNow(),
});

// ==========================================
// DARK WEB & CREDENTIAL MONITORING
// ==========================================

export const credentialMonitoringDomains = pgTable("credential_monitoring_domains", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  domain: text("domain").notNull(), // e.g., company.com
  isVerified: boolean("is_verified").default(false),
  verificationCode: text("verification_code"),
  verifiedAt: timestamp("verified_at"),
  isActive: boolean("is_active").default(true),
  lastCheckAt: timestamp("last_check_at"),
  nextCheckAt: timestamp("next_check_at"),
  checkFrequencyHours: integer("check_frequency_hours").default(24),
  totalBreachesFound: integer("total_breaches_found").default(0),
  totalCredentialsExposed: integer("total_credentials_exposed").default(0),
  alertOnNewBreach: boolean("alert_on_new_breach").default(true),
  // Per-domain manual-scan cooldown. Declared HERE, not only in the runtime
  // `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` at server/darkWebMonitor.ts:62.
  //
  // A column that exists in the live database but not in this file is, to
  // `drizzle-kit push`, a column that has been REMOVED — so every update on
  // every install that had ever run the dark-web monitor stopped on:
  //
  //   You're about to delete last_manual_scan_at column in
  //   credential_monitoring_domains table with 8 items
  //   THIS ACTION WILL CAUSE DATA LOSS AND CANNOT BE REVERTED
  //
  // which needs a TTY to answer, so unattended upgrades applied NOTHING and the
  // service restarted new code on the old schema. Answering "yes" would have
  // destroyed the cooldown state instead. Neither is an outcome an update should
  // be able to reach.
  //
  // timestamptz to match the runtime DDL exactly: a plain `timestamp` here would
  // leave push proposing a type change on every run, trading one permanent diff
  // for another.
  lastManualScanAt: timestamp("last_manual_scan_at", { withTimezone: true }),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

export const credentialBreaches = pgTable("credential_breaches", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  domainId: varchar("domain_id").references(() => credentialMonitoringDomains.id, { onDelete: "cascade" }),
  emailHash: text("email_hash"), // SHA-256 of email — plaintext email is never stored
  breachSource: text("breach_source").notNull(), // Name of the breach/data dump
  breachDate: timestamp("breach_date"),
  discoveredAt: timestamp("discovered_at").defaultNow(),
  dataTypesExposed: text("data_types_exposed").array(), // password, hash, phone, address, ssn, credit_card
  passwordIncluded: boolean("password_included").default(false),
  passwordStrength: text("password_strength"), // weak, medium, strong (if password was in breach)
  severity: text("severity").notNull().default("medium"), // critical, high, medium, low
  status: text("status").notNull().default("new"), // new, notified, investigating, resolved, ignored
  notifiedAt: timestamp("notified_at"),
  notifiedTo: varchar("notified_to").references(() => users.id),
  resolvedAt: timestamp("resolved_at"),
  resolvedBy: varchar("resolved_by").references(() => users.id),
  resolutionNotes: text("resolution_notes"),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  // See idx_offenses_tenant_status — the trailing column must match dbOptimize.
  index("idx_cred_breaches_domain").on(table.domainId, table.discoveredAt),
  index("idx_cred_breaches_tenant").on(table.tenantId, table.status),
  uniqueIndex("idx_cred_breaches_dedup")
    .on(table.domainId, table.breachSource, table.emailHash)
    .where(sql`${table.emailHash} IS NOT NULL`),
]);

export const darkWebMentions = pgTable("dark_web_mentions", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  mentionType: text("mention_type").notNull(), // brand, domain, credential, executive, data_sale
  sourceType: text("source_type").notNull(), // paste_site, forum, marketplace, chat
  sourceName: text("source_name"), // Name of the source (if available)
  sourceUrl: text("source_url"), // Onion URL or reference
  content: text("content"), // Snippet of the mention
  matchedKeywords: text("matched_keywords").array(),
  threatLevel: text("threat_level").notNull().default("medium"), // critical, high, medium, low, informational
  discoveredAt: timestamp("discovered_at").defaultNow(),
  status: text("status").notNull().default("new"), // new, reviewing, confirmed, false_positive, resolved
  assignedTo: varchar("assigned_to").references(() => users.id),
  resolvedAt: timestamp("resolved_at"),
  resolutionNotes: text("resolution_notes"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// ==========================================
// UEBA - User & Entity Behavior Analytics
// ==========================================

export const uebaUserProfiles = pgTable("ueba_user_profiles", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  userId: varchar("user_id"), // Internal user ID or external identity
  username: text("username").notNull(),
  email: text("email"),
  department: text("department"),
  role: text("role"),
  riskScore: real("risk_score").default(0), // 0-100 current risk score
  riskLevel: text("risk_level").default("low"), // critical, high, medium, low
  riskFactors: jsonb("risk_factors"), // Detailed risk breakdown
  behaviorBaselineComplete: boolean("behavior_baseline_complete").default(false),
  baselineStartDate: timestamp("baseline_start_date"),
  baselineEndDate: timestamp("baseline_end_date"),
  normalLoginHours: jsonb("normal_login_hours"), // Typical login time windows
  normalLocations: text("normal_locations").array(), // Expected geographic locations
  normalDevices: text("normal_devices").array(), // Known devices
  normalApplications: text("normal_applications").array(), // Frequently used apps
  normalDataAccessPatterns: jsonb("normal_data_access_patterns"),
  averageSessionDuration: real("average_session_duration"), // In minutes
  averageActionsPerSession: real("average_actions_per_session"),
  lastActivityAt: timestamp("last_activity_at"),
  lastLoginAt: timestamp("last_login_at"),
  lastAnomalyAt: timestamp("last_anomaly_at"),
  anomalyCount30Days: integer("anomaly_count_30_days").default(0),
  isWatched: boolean("is_watched").default(false), // Under enhanced monitoring
  watchReason: text("watch_reason"),
  watchedBy: varchar("watched_by").references(() => users.id),
  watchedAt: timestamp("watched_at"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  // idx_ueba_profiles_tenant removed: strict prefix of idx_ueba_profiles_tenant_risk. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_ueba_profiles_risk").on(table.riskScore),
  index("idx_ueba_profiles_user").on(table.userId),
  // idx_ueba_profiles_risk_level removed: strict prefix of idx_ueba_profiles_tenant_level_risk. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
]);

export const uebaAnomalies = pgTable("ueba_anomalies", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  userProfileId: varchar("user_profile_id").references(() => uebaUserProfiles.id, { onDelete: "cascade" }),
  anomalyType: text("anomaly_type").notNull(), // impossible_travel, unusual_hours, excessive_access, privilege_escalation, data_hoarding, new_device, failed_auth_spike
  anomalyCategory: text("anomaly_category").notNull(), // access, authentication, data, privilege, location, timing
  severity: text("severity").notNull().default("medium"), // critical, high, medium, low
  riskContribution: real("risk_contribution").default(0), // How much this adds to user's risk score
  description: text("description").notNull(),
  detectedAt: timestamp("detected_at").defaultNow(),
  eventTimestamp: timestamp("event_timestamp"),
  baselineDeviation: real("baseline_deviation"), // How far from normal (standard deviations)
  evidenceData: jsonb("evidence_data"), // Detailed evidence
  sourceIp: text("source_ip"),
  sourceLocation: text("source_location"),
  deviceInfo: text("device_info"),
  applicationAccessed: text("application_accessed"),
  resourceAccessed: text("resource_accessed"),
  actionType: text("action_type"), // login, file_access, download, upload, delete, share
  status: text("status").notNull().default("new"), // new, investigating, confirmed, false_positive, resolved
  assignedTo: varchar("assigned_to").references(() => users.id),
  resolvedAt: timestamp("resolved_at"),
  resolvedBy: varchar("resolved_by").references(() => users.id),
  resolutionNotes: text("resolution_notes"),
  linkedOffenseId: varchar("linked_offense_id").references(() => offenses.id),
  relatedLogIds: text("related_log_ids").array(),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  // See idx_offenses_tenant_status — the trailing column must match dbOptimize.
  // storage.getUebaAnomalies is `WHERE tenant_id=? ORDER BY detected_at DESC LIMIT n`.
  index("idx_ueba_anomalies_tenant").on(table.tenantId, table.detectedAt),
  // See idx_offenses_tenant_status — the trailing column must match the other
  // declaration sites, or the composite they ask for can never be built.
  index("idx_ueba_anomalies_profile").on(table.userProfileId, table.detectedAt),
  index("idx_ueba_anomalies_type").on(table.anomalyType),
  index("idx_ueba_anomalies_detected").on(table.detectedAt),
]);

export const uebaRiskRules = pgTable("ueba_risk_rules", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  description: text("description"),
  ruleCategory: text("rule_category").notNull(), // authentication, data_access, privilege, behavior, location
  isEnabled: boolean("is_enabled").default(true),
  isSystemRule: boolean("is_system_rule").default(false), // Built-in vs custom
  conditions: jsonb("conditions").notNull(), // Rule conditions
  riskScoreImpact: real("risk_score_impact").notNull(), // Points to add to risk score when triggered
  anomalyType: text("anomaly_type").notNull(), // Type of anomaly to create
  anomalySeverity: text("anomaly_severity").default("medium"),
  cooldownMinutes: integer("cooldown_minutes").default(60), // Don't re-trigger within this period
  triggerCount: integer("trigger_count").default(0),
  lastTriggeredAt: timestamp("last_triggered_at"),
  createdBy: varchar("created_by").references(() => users.id),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// ==========================================
// Security Hardening Tables
// ==========================================

export const loginEvents = pgTable("login_events", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id"),
  tenantId: varchar("tenant_id"),
  email: text("email"),
  ipAddress: text("ip_address"),
  userAgent: text("user_agent"),
  success: boolean("success").notNull(),
  failureReason: text("failure_reason"),
  authMethod: text("auth_method").default("oidc"),
  geoLocation: text("geo_location"),
  suspicious: boolean("suspicious").default(false),
  suspiciousReasons: jsonb("suspicious_reasons"),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  // No bare (user_id) index — idx_login_events_user_created (user_id, created_at
  // DESC) covers it and is what both other declaration sites ask for. See the note
  // on soar_playbook_executions. dbOptimize drops the leftover idx_login_events_user.
  // idx_login_events_tenant removed: strict prefix of idx_login_events_tenant_created. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_login_events_created").on(table.createdAt),
  index("idx_login_events_ip").on(table.ipAddress),
]);

export const accountLockouts = pgTable("account_lockouts", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  userId: varchar("user_id").notNull(),
  tenantId: varchar("tenant_id"),
  failedAttempts: integer("failed_attempts").default(0),
  lastFailedAt: timestamp("last_failed_at"),
  lockedUntil: timestamp("locked_until"),
  lockReason: text("lock_reason"),
  unlockedBy: varchar("unlocked_by"),
  unlockedAt: timestamp("unlocked_at"),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_account_lockouts_user").on(table.userId),
]);

export const securityAuditEvents = pgTable("security_audit_events", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  eventType: text("event_type").notNull(),
  severity: text("severity").notNull().default("low"),
  source: text("source").default("system"),
  description: text("description"),
  details: jsonb("details"),
  userId: varchar("user_id"),
  tenantId: varchar("tenant_id"),
  ipAddress: text("ip_address"),
  userAgent: text("user_agent"),
  resourceType: text("resource_type"),
  resourceId: text("resource_id"),
  outcome: text("outcome").default("success"),
  createdAt: timestamp("created_at").defaultNow(),
  // Which checkpoint sealed this row, or NULL when it is not yet sealed.
  //
  // A checkpoint commits to the SET of rows it sealed, not to the (created_at,
  // id) interval those rows happen to span. `created_at` defaults to NOW(),
  // which in PostgreSQL is TRANSACTION-START time: a transaction opening at t0
  // and committing at t2 writes a row stamped t0 that only becomes visible at
  // t2, so a seal running in between lands its upper bound past t0 and the row
  // appears inside an already-sealed interval. Verified by interval, that read
  // as "events were deleted or inserted" on a completely honest trail. Verified
  // by set, it is simply an unsealed row, and the next checkpoint seals it.
  // See auditSeal.ts.
  sealedSeq: bigint("sealed_seq", { mode: "number" }),
}, (table) => [
  index("idx_security_events_type").on(table.eventType),
  index("idx_security_events_severity").on(table.severity),
  // No bare (tenant_id) or (created_at) index: each was a strict prefix of a
  // composite below — (tenant_id, created_at, id) and (created_at, id) — so
  // the planner walked the composite for those lookups anyway while every
  // audit write maintained the prefix too. Found by the 2.1313.0 audit (L-03);
  // migrations/0033 drops both on existing installs.
  index("idx_security_events_user").on(table.userId),
  // (created_at, id) — the exact order auditSeal.ts seals and verifies in.
  // Measured on 350k rows: with sparse timestamps the planner ignores this and
  // the plain (created_at) index plus an incremental sort is just as fast. But
  // audit rows BURST — a mass user deletion, a scripted admin action, eight
  // workers writing at once — and a burst ties timestamps. On 50k rows across 50
  // distinct timestamps, verification went 78ms with an external merge sort
  // spilling 2,840kB to DISK, down to 28ms on an index-only scan. Bursts are
  // precisely when an auditor is most likely to be reading, so this belongs in
  // the schema and not only in the SQL migration.
  index("idx_security_events_created_id").on(table.createdAt, table.id),
  // (sealed_seq, created_at, id) serves BOTH halves of tamper-evidence with one
  // index. The sealer scans `sealed_seq IS NULL ORDER BY created_at, id` — in a
  // btree the NULLs are one contiguous group already in that order, so this is
  // an index-only scan over just the unsealed tail rather than a walk of the
  // whole table. The verifier reads `sealed_seq = N ORDER BY created_at, id`,
  // which is the same shape one group along.
  index("idx_security_events_seal").on(table.sealedSeq, table.createdAt, table.id),
  // (tenant_id, created_at, id) — the paginated audit list and its per-page
  // count(*). Without a tenant-leading composite, an MSSP database either walks
  // (created_at, id) backwards filtering other tenants out or bitmap-scans
  // (tenant_id) and sorts the tenant's whole audit history on every page.
  index("idx_security_events_tenant_created").on(table.tenantId, table.createdAt, table.id),
]);

// Tamper-evidence anchor for security_audit_events. Periodically sealed ranges
// carrying an HMAC over the chain root, keyed by material that lives in the
// application environment and NOT here — so database write access alone is not
// enough to rewrite the record of what an administrator did. See auditSeal.ts.
export const auditCheckpoints = pgTable("audit_checkpoints", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  seq: bigint("seq", { mode: "number" }).notNull(),
  // Range bounds are COMPOSITE (timestamp, id) — matching the (created_at, id)
  // ordering. A bare timestamp bound let a row sharing the boundary microsecond
  // fall inside the verified range while never being sealed: a false tamper
  // alarm on a clean trail, and a permanently unprotected row.
  fromCreatedAt: timestamp("from_created_at").notNull(),
  fromId: varchar("from_id").notNull(),
  toCreatedAt: timestamp("to_created_at").notNull(),
  toId: varchar("to_id").notNull(),
  rowCount: integer("row_count").notNull(),
  // Which signature/verification format this checkpoint was written under.
  // 2 = interval commitment (pre-upgrade, verified by re-reading the range);
  // 3 = row-set commitment (verified by reading the rows marked sealed_seq =
  // seq). The version is part of the SIGNED payload, so this column is a hint
  // for the sealer, never something verification trusts.
  formatVersion: integer("format_version").notNull().default(2),
  // The transaction-id horizon at seal time: the first xid PostgreSQL had not
  // yet assigned when this checkpoint was cut. It is what separates a slow
  // transaction from a forgery — a row whose inserting transaction started
  // BEFORE this horizon was already in flight and merely committed late; one
  // that started after it was written into an already-sealed window. Signed, so
  // it cannot be moved. NULL on pre-upgrade (v2) checkpoints.
  sealXid: text("seal_xid"),
  // How many of the rows this checkpoint sealed had been written into a window
  // an EARLIER checkpoint had already closed. Judged at seal time, while the
  // row's xmin still records the transaction that inserted it, and SIGNED — the
  // seal's own UPDATE rewrites xmin, so the evidence has to be captured before
  // it is destroyed and anchored where database write access cannot reach it.
  // Non-zero is a tamper finding, not a statistic.
  backdatedCount: integer("backdated_count").notNull().default(0),
  // The oldest transaction that was still OPEN when this checkpoint was cut.
  //
  // This is the bound that separates an honest slow writer from a forgery, and
  // it replaces an earlier attempt that used xmin for the same job. xmin does
  // not answer the question: PostgreSQL assigns a transaction its xid when it
  // first WRITES, not when it begins, so an ordinary request that opens a
  // transaction, reads, and writes its audit event last is stamped with a
  // created_at from before the seal and an xmin from after it — indistinguishable
  // from a back-dated insert, and reported as one. No transaction older than
  // this bound was in flight, so a row stamped before it cannot be an honest
  // late commit.
  //
  // NULL means "not bounded, do not judge": the sealer could not observe other
  // backends (no pg_read_all_stats and not superuser — measured: every other
  // backend's xact_start reads NULL, which would make this bound far too new
  // and turn every honest late arrival into an alarm), or the checkpoint hit
  // MAX_ROWS_PER_CHECKPOINT and honest unsealed rows may remain inside its
  // range. Signed, like every other field verification relies on.
  oldestOpenXact: timestamp("oldest_open_xact"),
  chainRoot: text("chain_root").notNull(),
  prevHash: text("prev_hash").notNull(),
  signature: text("signature").notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  uniqueIndex("idx_audit_checkpoints_seq").on(table.seq),
  index("idx_audit_checkpoints_range").on(table.toCreatedAt),
]);

export const sessionAudit = pgTable("session_audit", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  sessionId: text("session_id").notNull(),
  userId: varchar("user_id").notNull(),
  tenantId: varchar("tenant_id"),
  ipAddress: text("ip_address"),
  userAgent: text("user_agent"),
  deviceInfo: text("device_info"),
  lastSeenAt: timestamp("last_seen_at").defaultNow(),
  revokedAt: timestamp("revoked_at"),
  revokedBy: varchar("revoked_by"),
  revokeReason: text("revoke_reason"),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_session_audit_user").on(table.userId),
  index("idx_session_audit_session").on(table.sessionId),
  index("idx_session_audit_tenant").on(table.tenantId),
]);

export const insertLoginEventSchema = createInsertSchema(loginEvents).omit({ id: true, createdAt: true });
export const insertAccountLockoutSchema = createInsertSchema(accountLockouts).omit({ id: true, createdAt: true });
export const insertSecurityAuditEventSchema = createInsertSchema(securityAuditEvents).omit({ id: true, createdAt: true });
export const insertSessionAuditSchema = createInsertSchema(sessionAudit).omit({ id: true, createdAt: true });

export type LoginEvent = typeof loginEvents.$inferSelect;
export type InsertLoginEvent = z.infer<typeof insertLoginEventSchema>;
export type AccountLockout = typeof accountLockouts.$inferSelect;
export type InsertAccountLockout = z.infer<typeof insertAccountLockoutSchema>;
export type SecurityAuditEvent = typeof securityAuditEvents.$inferSelect;
export type InsertSecurityAuditEvent = z.infer<typeof insertSecurityAuditEventSchema>;
export type SessionAuditRecord = typeof sessionAudit.$inferSelect;
export type InsertSessionAudit = z.infer<typeof insertSessionAuditSchema>;

// Insert schemas for new tables
export const insertSoarPlaybookSchema = createInsertSchema(soarPlaybooks).omit({
  id: true, createdAt: true, updatedAt: true, executionCount: true, successCount: true, failureCount: true, lastExecutedAt: true
});
export const insertSoarPlaybookStepSchema = createInsertSchema(soarPlaybookSteps).omit({ id: true, createdAt: true });
export const insertSoarPlaybookExecutionSchema = createInsertSchema(soarPlaybookExecutions).omit({ id: true, createdAt: true });
export const insertAttackPathSchema = createInsertSchema(attackPaths).omit({ id: true, createdAt: true, updatedAt: true });
export const insertAttackPathNodeSchema = createInsertSchema(attackPathNodes).omit({ id: true, createdAt: true });
export const insertAttackPathEdgeSchema = createInsertSchema(attackPathEdges).omit({ id: true, createdAt: true });
export const insertCostMetricSchema = createInsertSchema(costMetrics).omit({ id: true, createdAt: true, updatedAt: true });
export const insertThreatValueEstimateSchema = createInsertSchema(threatValueEstimates).omit({ id: true, createdAt: true });
export const insertCredentialMonitoringDomainSchema = createInsertSchema(credentialMonitoringDomains).omit({ id: true, createdAt: true, updatedAt: true });
export const insertCredentialBreachSchema = createInsertSchema(credentialBreaches).omit({ id: true, createdAt: true });
export const insertDarkWebMentionSchema = createInsertSchema(darkWebMentions).omit({ id: true, createdAt: true, updatedAt: true });
export const insertUebaUserProfileSchema = createInsertSchema(uebaUserProfiles).omit({ id: true, createdAt: true, updatedAt: true });
export const insertUebaAnomalySchema = createInsertSchema(uebaAnomalies).omit({ id: true, createdAt: true });
export const insertUebaRiskRuleSchema = createInsertSchema(uebaRiskRules).omit({ id: true, createdAt: true, updatedAt: true });

// Types for new tables
export type SoarPlaybook = typeof soarPlaybooks.$inferSelect;
export type InsertSoarPlaybook = z.infer<typeof insertSoarPlaybookSchema>;
export type SoarPlaybookStep = typeof soarPlaybookSteps.$inferSelect;
export type InsertSoarPlaybookStep = z.infer<typeof insertSoarPlaybookStepSchema>;
export type SoarPlaybookExecution = typeof soarPlaybookExecutions.$inferSelect;
export type InsertSoarPlaybookExecution = z.infer<typeof insertSoarPlaybookExecutionSchema>;
export type AttackPath = typeof attackPaths.$inferSelect;
export type InsertAttackPath = z.infer<typeof insertAttackPathSchema>;
export type AttackPathNode = typeof attackPathNodes.$inferSelect;
export type InsertAttackPathNode = z.infer<typeof insertAttackPathNodeSchema>;
export type AttackPathEdge = typeof attackPathEdges.$inferSelect;
export type InsertAttackPathEdge = z.infer<typeof insertAttackPathEdgeSchema>;
export type CostMetric = typeof costMetrics.$inferSelect;
export type InsertCostMetric = z.infer<typeof insertCostMetricSchema>;
export type ThreatValueEstimate = typeof threatValueEstimates.$inferSelect;
export type InsertThreatValueEstimate = z.infer<typeof insertThreatValueEstimateSchema>;
export type CredentialMonitoringDomain = typeof credentialMonitoringDomains.$inferSelect;
export type InsertCredentialMonitoringDomain = z.infer<typeof insertCredentialMonitoringDomainSchema>;
export type CredentialBreach = typeof credentialBreaches.$inferSelect;
export type InsertCredentialBreach = z.infer<typeof insertCredentialBreachSchema>;
export type DarkWebMention = typeof darkWebMentions.$inferSelect;
export type InsertDarkWebMention = z.infer<typeof insertDarkWebMentionSchema>;
export type UebaUserProfile = typeof uebaUserProfiles.$inferSelect;
export type InsertUebaUserProfile = z.infer<typeof insertUebaUserProfileSchema>;
export type UebaAnomaly = typeof uebaAnomalies.$inferSelect;
export type InsertUebaAnomaly = z.infer<typeof insertUebaAnomalySchema>;
export type UebaRiskRule = typeof uebaRiskRules.$inferSelect;
export type InsertUebaRiskRule = z.infer<typeof insertUebaRiskRuleSchema>;

export const apiKeys = pgTable("api_keys", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id"),
  userId: varchar("user_id").notNull(),
  name: text("name").notNull(),
  description: text("description"),
  keyHash: text("key_hash").notNull(),
  keyPrefix: text("key_prefix").notNull(),
  scopes: text("scopes").array().default([]),
  // The role ceiling this key was ISSUED under — never re-derived at use.
  //
  // A key authenticates as its owner, and the module's ownership model assumed
  // that meant "never more than the owner's role". That holds only while the
  // key's tenant IS the owner's tenant. An MSSP grant breaks it: inside a
  // switched customer view the caller's effective role is clamped to analyst,
  // but the key was stored with the CUSTOMER's tenant and the OWNER's id, and
  // authentication then rebuilt the role from the owner's home record — an
  // administrator in a tenant the grant only ever allowed them to read
  // (V89-002). The clamp was per-request; the credential outlived it.
  //
  // Recorded at issuance from the request's effective role and treated as an
  // upper bound at authentication: the request gets min(owner's current role,
  // this). NULL on keys minted before this column existed — see auth.ts, which
  // infers the ceiling for those from whether the key's tenant is the owner's.
  issuedRole: varchar("issued_role"),
  // Per-key source-IP allowlist (CIDR or plain IP). Empty/null = any source.
  allowedIps: text("allowed_ips").array().default([]),
  // Optional per-key request budget (requests/minute). null = tenant default.
  rateLimitPerMin: integer("rate_limit_per_min"),
  expiresAt: timestamp("expires_at"),
  lastUsedAt: timestamp("last_used_at"),
  lastUsedIp: text("last_used_ip"),
  lastUsedUserAgent: text("last_used_user_agent"),
  usageCount: integer("usage_count").default(0).notNull(),
  isActive: boolean("is_active").default(true).notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  // Rotation lineage: when a key is rotated the new row records the id it
  // replaced, so the audit trail and UI can show the chain.
  rotatedAt: timestamp("rotated_at"),
  rotatedFromId: varchar("rotated_from_id"),
  revokedAt: timestamp("revoked_at"),
  revokedBy: varchar("revoked_by"),
}, (table) => [
  index("idx_api_keys_tenant").on(table.tenantId),
  index("idx_api_keys_user").on(table.userId),
  index("idx_api_keys_hash").on(table.keyHash),
  index("idx_api_keys_active").on(table.isActive),
]);

export const insertApiKeySchema = createInsertSchema(apiKeys).omit({ id: true, createdAt: true });
export type InsertApiKey = z.infer<typeof insertApiKeySchema>;
export type ApiKey = typeof apiKeys.$inferSelect;

// SCIM 2.0 provisioning bearer tokens (server/scimRoutes.ts).
//
// One row per credential an identity provider (Okta, Entra ID) presents to
// /scim/v2. Deliberately NOT an api_keys row: an API key authenticates AS its
// owner, inherits that person's role and can reach the whole /api surface,
// whereas a SCIM token authenticates as nobody — it is bound to one tenant,
// reaches only the SCIM user endpoints, and carries a PROVISIONABLE CEILING
// (`maxRole`) above which it can neither create nor promote a user. The
// ceiling is never above `admin`; `superadmin` is cross-tenant and can never
// be provisioned through an IdP. Only the SHA-256 of the token is stored (a
// 256-bit random secret, so a fast hash is the right one); the raw value is
// shown once at creation and never again. Revocation is a timestamp so the
// audit trail keeps the row.
export const scimTokens = pgTable("scim_tokens", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").notNull().references(() => tenants.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  tokenHash: text("token_hash").notNull(),
  tokenPrefix: text("token_prefix").notNull(),
  maxRole: text("max_role").notNull().default("analyst"),
  createdBy: varchar("created_by"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  lastUsedAt: timestamp("last_used_at"),
  revokedAt: timestamp("revoked_at"),
}, (table) => [
  index("idx_scim_tokens_tenant").on(table.tenantId),
  uniqueIndex("scim_tokens_hash_uniq").on(table.tokenHash),
]);
export type ScimToken = typeof scimTokens.$inferSelect;

export const ipAccessRules = pgTable("ip_access_rules", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id"),
  ruleType: text("rule_type", { enum: ["allow", "block"] }).notNull(),
  ipAddress: text("ip_address").notNull(),
  cidrRange: text("cidr_range"),
  description: text("description"),
  isActive: boolean("is_active").default(true).notNull(),
  createdBy: varchar("created_by"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  expiresAt: timestamp("expires_at"),
}, (table) => [
  index("idx_ip_access_rules_tenant").on(table.tenantId),
  index("idx_ip_access_rules_type_active").on(table.ruleType, table.isActive),
  index("idx_ip_access_rules_ip").on(table.ipAddress),
]);

export const insertIpAccessRuleSchema = createInsertSchema(ipAccessRules).omit({ id: true, createdAt: true });
export type InsertIpAccessRule = z.infer<typeof insertIpAccessRuleSchema>;
export type IpAccessRule = typeof ipAccessRules.$inferSelect;

export const complianceFrameworks = pgTable("compliance_frameworks", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id"),
  name: text("name").notNull(),
  version: text("version"),
  description: text("description"),
  controlCount: integer("control_count").default(0),
  controls: jsonb("controls").default([]),
  isActive: boolean("is_active").default(true).notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  index("idx_compliance_frameworks_tenant").on(table.tenantId),
]);

export const insertComplianceFrameworkSchema = createInsertSchema(complianceFrameworks).omit({ id: true, createdAt: true });
export type InsertComplianceFramework = z.infer<typeof insertComplianceFrameworkSchema>;
export type ComplianceFramework = typeof complianceFrameworks.$inferSelect;

// ==========================================
// ML Entity Profiling & Artifact Stitching
// ==========================================

export const entityProfiles = pgTable("entity_profiles", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  entityType: text("entity_type", {
    enum: ["ip_address", "domain", "url", "file_hash", "email", "user_account", "hostname", "process"]
  }).notNull(),
  normalizedValue: text("normalized_value").notNull(),
  displayName: text("display_name"),
  riskScore: real("risk_score").default(0),
  riskLevel: text("risk_level", { enum: ["critical", "high", "medium", "low", "info"] }).default("info"),
  confidence: integer("confidence").default(0),
  totalSightings: integer("total_sightings").default(0),
  sourceSummary: jsonb("source_summary"),
  tags: text("tags").array().default([]),
  firstSeen: timestamp("first_seen").defaultNow(),
  lastSeen: timestamp("last_seen").defaultNow(),
  mlSummary: text("ml_summary"),
  mlTags: text("ml_tags").array().default([]),
  mlRiskFactors: jsonb("ml_risk_factors"),
  mlRecommendedActions: text("ml_recommended_actions").array().default([]),
  mlLastAnalyzedAt: timestamp("ml_last_analyzed_at"),
  mlModelUsed: varchar("ml_model_used"),
  relatedEntityIds: text("related_entity_ids").array().default([]),
  status: text("status", { enum: ["active", "resolved", "watchlisted", "whitelisted"] }).default("active"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  // idx_entity_profiles_tenant removed: strict prefix of idx_entity_profiles_tenant_type_value. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_entity_profiles_type").on(table.entityType),
  index("idx_entity_profiles_value").on(table.normalizedValue),
  index("idx_entity_profiles_risk").on(table.tenantId, table.riskLevel),
  uniqueIndex("idx_entity_profiles_tenant_type_value").on(table.tenantId, table.entityType, table.normalizedValue),
]);

export const entitySightings = pgTable("entity_sightings", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  entityProfileId: varchar("entity_profile_id").references(() => entityProfiles.id, { onDelete: "cascade" }).notNull(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  sourceType: text("source_type", {
    enum: ["offense_artifact", "ioc_entry", "security_log", "ai_insight", "ueba_anomaly", "ueba_profile", "manual"]
  }).notNull(),
  sourceId: varchar("source_id"),
  sourceField: text("source_field"),
  context: text("context"),
  confidence: integer("confidence").default(50),
  severity: text("severity", { enum: ["critical", "high", "medium", "low", "info"] }).default("info"),
  metadata: jsonb("metadata"),
  seenAt: timestamp("seen_at").defaultNow(),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  index("idx_entity_sightings_profile").on(table.entityProfileId),
  index("idx_entity_sightings_tenant").on(table.tenantId),
  index("idx_entity_sightings_source").on(table.sourceType),
]);

/**
 * The host and user names a tenant's logs have carried — what Log Search
 * suggests as you type `host:`, `user:` or a bare word, and what the Host and
 * User quick filters offer. Recorded as logs are stored (server/observedValues.ts,
 * batched and throttled per name, never on the ingest's critical path), seeded
 * from the tenant's most recent logs on first use. Derived data: it can be
 * dropped and it refills. A host is any of the event's source, host.name or
 * host.hostname — the three places `host:` looks.
 */
export const observedValues = pgTable("observed_values", {
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  kind: text("kind", { enum: ["host", "user"] }).notNull(),
  value: text("value").notNull(),
  firstSeen: timestamp("first_seen").defaultNow().notNull(),
  lastSeen: timestamp("last_seen").defaultNow().notNull(),
  seenCount: bigint("seen_count", { mode: "number" }).default(0).notNull(),
}, (table) => [
  primaryKey({ name: "observed_values_pk", columns: [table.tenantId, table.kind, table.value] }),
]);

export const entityProfilingConfigs = pgTable("entity_profiling_configs", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  entityType: text("entity_type", {
    enum: ["ip_address", "domain", "url", "file_hash", "email", "user_account", "hostname", "process"]
  }).notNull(),
  isEnabled: boolean("is_enabled").default(true),
  enabledSources: jsonb("enabled_sources").default(sql`'{"offense_artifacts": true, "ioc_entries": true, "security_logs": true, "ai_insights": true, "ueba_anomalies": true, "ueba_profiles": true}'::jsonb`),
  fieldMappings: jsonb("field_mappings"),
  weights: jsonb("weights").default(sql`'{"offense_artifacts": 1.0, "ioc_entries": 1.5, "security_logs": 0.5, "ai_insights": 1.2, "ueba_anomalies": 1.8, "ueba_profiles": 1.0}'::jsonb`),
  riskThresholds: jsonb("risk_thresholds").default(sql`'{"low": 0, "medium": 25, "high": 50, "critical": 75}'::jsonb`),
  autoProfile: boolean("auto_profile").default(false),
  profileIntervalMinutes: integer("profile_interval_minutes").default(60),
  minSightingsForProfile: integer("min_sightings_for_profile").default(2),
  aiEnriched: boolean("ai_enriched").default(true),
  customPromptSuffix: text("custom_prompt_suffix"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_entity_profiling_configs_tenant").on(table.tenantId),
]);

export const insertEntityProfileSchema = createInsertSchema(entityProfiles).omit({ id: true, createdAt: true, updatedAt: true });
export const insertEntitySightingSchema = createInsertSchema(entitySightings).omit({ id: true, createdAt: true });
export const insertEntityProfilingConfigSchema = createInsertSchema(entityProfilingConfigs).omit({ id: true, createdAt: true, updatedAt: true });

export type EntityProfile = typeof entityProfiles.$inferSelect;
export type InsertEntityProfile = z.infer<typeof insertEntityProfileSchema>;
export type EntitySighting = typeof entitySightings.$inferSelect;
export type InsertEntitySighting = z.infer<typeof insertEntitySightingSchema>;
export type EntityProfilingConfig = typeof entityProfilingConfigs.$inferSelect;
export type InsertEntityProfilingConfig = z.infer<typeof insertEntityProfilingConfigSchema>;

// ── Agent Identity Service (AIS) ──────────────────────────────────────────────
// The registry behind zero-trust identity for AI agents. Each row is one running
// agent INSTANCE that registered a public key. ExSIEM plays the Agent Identity
// Service: it holds public keys, issues short-lived attestations signed with its
// own derived key, verifies request signatures against the registered key, and
// can revoke an instance (or a whole type) with instant effect.
//
// The private key never lives here — the agent holds it. That asymmetry is the
// whole point: a request signature ExSIEM can verify but could never have forged,
// because it never held the key that produced it. (ExSIEM's OWN in-process
// investigator is signed with an HMAC instead — see server/aiAgentIdentity.ts,
// which is honest that HMAC cannot attest a runtime sharing its address space.)
export const agentIdentities = pgTable("agent_identities", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),

  // Agent Type Identity — model family + version + fine-tune/config hash.
  agentType: text("agent_type").notNull(),          // e.g. "claude-4-agent-v2.3-tooluse"
  agentConfigHash: text("agent_config_hash"),       // hash of the fine-tune / config, when known

  // Instance Identity — unique per running instance; the public half of a key
  // pair the agent generated at spawn. `public_key` is Ed25519 SPKI, base64.
  instanceId: varchar("instance_id").notNull(),
  publicKey: text("public_key").notNull(),

  // Principal / Owner — who is accountable for this instance.
  ownerUserId: varchar("owner_user_id"),
  ownerPrincipal: text("owner_principal"),          // human, org, or higher-level system

  // Authorization context — the capabilities granted, least-privilege, and the
  // hash that binds them. An attestation token is only valid while its embedded
  // policy hash still matches this row.
  allowedCapabilities: jsonb("allowed_capabilities").notNull(),  // string[]
  policyHash: text("policy_hash").notNull(),

  // Session / Task context — the current goal the instance operates under.
  sessionContext: text("session_context"),

  // Lifecycle. Tokens are short-lived; the identity has a longer expiry and can
  // be revoked before it. Revocation is the containment channel.
  status: text("status", { enum: ["active", "revoked", "expired"] }).default("active").notNull(),
  issuedAt: timestamp("issued_at").defaultNow().notNull(),
  expiresAt: timestamp("expires_at").notNull(),
  lastAttestedAt: timestamp("last_attested_at"),
  revokedAt: timestamp("revoked_at"),
  revokedReason: text("revoked_reason"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (table) => [
  // No bare (tenant_id) index: all three composites below lead on it. Found
  // prefix-redundant by the 2.1313.0 audit (L-03); migrations/0033 drops it on
  // existing installs (0016 still creates it first on a fresh one, deliberately
  // unedited — its checksum would change and it would re-run everywhere).
  index("idx_agent_identities_status").on(table.tenantId, table.status),
  index("idx_agent_identities_type").on(table.tenantId, table.agentType),
  uniqueIndex("idx_agent_identities_instance_uniq").on(table.tenantId, table.instanceId),
]);

// Type-level revocation. When a whole agent type is found compromised (bad
// build, poisoned fine-tune), every instance of it must fail verification at
// once, without enumerating instances. Checked alongside the per-instance status.
export const agentTypeRevocations = pgTable("agent_type_revocations", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  agentType: text("agent_type").notNull(),
  reason: text("reason"),
  revokedBy: varchar("revoked_by"),
  revokedAt: timestamp("revoked_at").defaultNow().notNull(),
}, (table) => [
  uniqueIndex("idx_agent_type_revocations_uniq").on(table.tenantId, table.agentType),
]);

/**
 * Revocation by OWNING PRINCIPAL — the compromised-account case.
 *
 * The other two scopes answer "this agent is bad" (instance) and "this build is
 * bad" (type). Neither answers the one an incident responder actually reaches
 * for most often: a person's account is compromised, and everything spawned
 * under it must stop — including agents nobody has enumerated and agents spawned
 * after the revocation lands.
 *
 * Kept as a standing record rather than a sweep over agent_identities, and that
 * is the point: a sweep only stops the instances that exist at the moment it
 * runs, so an attacker holding the account simply registers a new agent a second
 * later. A standing revocation is checked on every verify, so it also covers
 * instances registered afterwards.
 */
export const agentPrincipalRevocations = pgTable("agent_principal_revocations", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  /** Stored lower-cased; principals are case-insensitive in practice and a
   *  revocation that misses on casing is a revocation that did not happen. */
  principal: text("principal").notNull(),
  reason: text("reason"),
  revokedBy: varchar("revoked_by"),
  revokedAt: timestamp("revoked_at").defaultNow().notNull(),
}, (table) => [
  uniqueIndex("idx_agent_principal_revocations_uniq").on(table.tenantId, table.principal),
]);

export const insertAgentIdentitySchema = createInsertSchema(agentIdentities).omit({ id: true, createdAt: true });
export const insertAgentTypeRevocationSchema = createInsertSchema(agentTypeRevocations).omit({ id: true, revokedAt: true });
export const insertAgentPrincipalRevocationSchema = createInsertSchema(agentPrincipalRevocations).omit({ id: true, revokedAt: true });
export type AgentIdentity = typeof agentIdentities.$inferSelect;
export type InsertAgentIdentity = z.infer<typeof insertAgentIdentitySchema>;
export type AgentTypeRevocation = typeof agentTypeRevocations.$inferSelect;

// ── System settings (key-value store for server-side config) ──────────────────
export const systemSettings = pgTable("system_settings", {
  key: varchar("key", { length: 255 }).primaryKey(),
  value: text("value"),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// ══════════════════════════════════════════════════════════════════════════════
// AI HARNESS TABLES
// ══════════════════════════════════════════════════════════════════════════════

// Detected hardware snapshots — drives tier classification and model routing
export const hardwareProfiles = pgTable("hardware_profiles", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  hostname: varchar("hostname"),
  osName: varchar("os_name"),
  cpuModel: varchar("cpu_model"),
  cpuCores: integer("cpu_cores"),
  ramGb: real("ram_gb"),
  diskFreeGb: real("disk_free_gb"),
  gpuAvailable: boolean("gpu_available").default(false),
  gpuVendor: varchar("gpu_vendor"),
  gpuModel: varchar("gpu_model"),
  gpuVramGb: real("gpu_vram_gb").default(0),
  cudaAvailable: boolean("cuda_available").default(false),
  recommendedTier: varchar("recommended_tier").default("cpu_small"),
  createdAt: timestamp("created_at").defaultNow(),
});

// Per-task routing rules — min/max tier, confidence thresholds, escalation policy
export const aiTaskPolicies = pgTable("ai_task_policies", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  taskType: varchar("task_type", { length: 50 }).notNull().unique(),
  defaultStrategy: varchar("default_strategy").default("small_first"),
  minimumTier: varchar("minimum_tier").default("cpu_small"),
  preferredTier: varchar("preferred_tier").default("gpu_small"),
  maxTier: varchar("max_tier").default("gpu_large"),
  confidenceThreshold: real("confidence_threshold").default(0.75),
  requireJson: boolean("require_json").default(true),
  maxRetries: integer("max_retries").default(2),
  timeoutSeconds: integer("timeout_seconds").default(60),
  escalateOnInvalidJson: boolean("escalate_on_invalid_json").default(true),
  escalateOnLowConfidence: boolean("escalate_on_low_confidence").default(true),
  escalateOnTimeout: boolean("escalate_on_timeout").default(true),
  isEnabled: boolean("is_enabled").default(true),
  updatedAt: timestamp("updated_at").defaultNow(),
});

// Full inference audit trail — captures escalation chain, confidence, routing reason
export const aiInferenceEvents = pgTable("ai_inference_events", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  userId: varchar("user_id"),
  taskType: varchar("task_type", { length: 50 }).notNull(),
  strategy: varchar("strategy").default("small_first"),
  inputHash: varchar("input_hash"),
  selectedModel: varchar("selected_model").notNull(),
  previousModels: text("previous_models").array().default([]),
  escalated: boolean("escalated").default(false),
  escalationReason: varchar("escalation_reason"),
  confidence: real("confidence"),
  valid: boolean("valid").default(false),
  latencyMs: integer("latency_ms"),
  routingReason: text("routing_reason"),
  resultSummary: text("result_summary"),
  error: text("error"),
  createdAt: timestamp("created_at").defaultNow(),
}, (t) => [
  index("idx_ai_inference_tenant_task").on(t.tenantId, t.taskType),
  // checkSmallModelExcellence in aiFeedbackService filters by
  // (tenantId, escalated, taskType, selectedModel). Without this composite
  // the planner falls back to scanning by tenant_task and post-filtering,
  // which is slow once the audit trail grows past a few million rows.
  index("idx_ai_inference_tenant_escalated_model").on(t.tenantId, t.escalated, t.selectedModel),
]);

// Analyst feedback on AI decisions — drives improvement recommendations
export const aiFeedbackEvents = pgTable("ai_feedback_events", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  inferenceEventId: varchar("inference_event_id")
    .references(() => aiInferenceEvents.id, { onDelete: "cascade" }),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  analystId: varchar("analyst_id"),
  rating: varchar("rating", { length: 20 }).notNull(),
  correctedSeverity: integer("corrected_severity"),
  falsePositive: boolean("false_positive").default(false),
  falseNegative: boolean("false_negative").default(false),
  notes: text("notes"),
  // What the rating is about when it is not one inference event: an agent run
  // (subjectId = the run id) or an AI playbook step (subjectId =
  // "<executionId>:<stepIndex>"). A row carries either this pair or
  // inferenceEventId. migrations/0043_ai_feedback_subject.sql mirrors these.
  subjectType: varchar("subject_type", { length: 40 }),
  subjectId: varchar("subject_id"),
  createdAt: timestamp("created_at").defaultNow(),
}, (t) => [
  index("idx_ai_feedback_inference").on(t.inferenceEventId),
  index("idx_ai_feedback_tenant_rating").on(t.tenantId, t.rating),
]);

// Self-healing audit — records when and why a model was disabled or swapped
export const aiHealthEvents = pgTable("ai_health_events", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  modelId: varchar("model_id"),
  componentType: varchar("component_type"),
  status: varchar("status"),
  errorDetail: text("error_detail"),
  healingAction: varchar("healing_action"),
  success: boolean("success").default(false),
  createdAt: timestamp("created_at").defaultNow(),
}, (t) => [
  // Recommendations engine filters by (status, createdAt) to surface recent
  // self-healing patterns; without this composite the scan would re-walk every
  // health-event row to find recent failures.
  index("idx_ai_health_status_created").on(t.status, t.createdAt),
]);

// Pending improvement recommendations generated from feedback patterns
export const aiImprovementRecommendations = pgTable("ai_improvement_recommendations", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id"),
  recommendationType: varchar("recommendation_type"),
  taskType: varchar("task_type", { length: 50 }),
  modelId: varchar("model_id"),
  currentValue: text("current_value"),
  recommendedValue: text("recommended_value"),
  reason: text("reason").notNull(),
  evidenceCount: integer("evidence_count").default(0),
  status: varchar("status").default("pending"),
  createdAt: timestamp("created_at").defaultNow(),
  reviewedAt: timestamp("reviewed_at"),
  reviewedBy: varchar("reviewed_by"),
});

// ── Saved Searches ─────────────────────────────────────────────────────────────
export const savedSearches = pgTable("saved_searches", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  query: text("query").notNull(),
  description: text("description"),
  schedule: text("schedule"),
  isEnabled: boolean("is_enabled").default(true).notNull(),
  alertOnResults: boolean("alert_on_results").default(false).notNull(),
  alertSeverity: text("alert_severity").default("medium").notNull(),
  alertMinResults: integer("alert_min_results").default(1).notNull(),
  tags: text("tags").array().default(sql`ARRAY[]::text[]`),
  // Policy propagation (tenant hierarchy, phase 2b). A saved search with
  // appliesToChildren is listed read-only in every tenant below its owner
  // whose link path has policy propagation on at every link (and parent
  // visible to child on, for it to be listed), and can be RUN there on demand
  // over the child's own events — from this one row, never a copy. Its
  // schedule, alerting and result cache stay with the owner's tenant.
  // childMayDisable lets a child opt out ("saved_search").
  appliesToChildren: boolean("applies_to_children").notNull().default(false),
  childMayDisable: boolean("child_may_disable").notNull().default(false),
  createdBy: varchar("created_by"),
  runCount: integer("run_count").default(0).notNull(),
  lastRunAt: timestamp("last_run_at"),
  lastRunResults: integer("last_run_results"),
  lastRunMs: integer("last_run_ms"),
  // Cached materialised result of the last run. Pinned searches in
  // dashboards / sidebars read this instead of re-executing the query —
  // analyst gets <10ms response on what was a 50–500ms ExQL query.
  // Capped at CACHED_RESULT_MAX_ROWS rows (see server/savedSearches.ts)
  // so a saved search that returns 100k rows still has a small cache row.
  cachedRows: jsonb("cached_rows"),
  cachedTotalCount: integer("cached_total_count"),
  cachedAt: timestamp("cached_at"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
}, (table) => [
  // idx_saved_searches_tenant removed: strict prefix of idx_saved_searches_tenant_enabled. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_saved_searches_tenant_enabled").on(table.tenantId, table.isEnabled),
]);

export const insertSavedSearchSchema = createInsertSchema(savedSearches).omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  runCount: true,
  lastRunAt: true,
  lastRunResults: true,
  lastRunMs: true,
});

export type InsertSavedSearch = z.infer<typeof insertSavedSearchSchema>;
export type SavedSearchRecord = typeof savedSearches.$inferSelect;

// Investigation notebooks (server/notebooks.ts): an analyst's working record of
// an investigation — Markdown notes and ExQL query cells, each query cell
// keeping a snapshot of what it returned when it was run, so the notebook says
// what was seen at the time and not only what a query would return today.
// case_id links it to a case; `cases` is created at runtime (caseRoutes.ts), so
// the link is checked on every write rather than by a foreign key.
export const investigationNotebooks = pgTable("investigation_notebooks", { // server/notebooks.ts
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`), tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  title: text("title").notNull(), caseId: varchar("case_id"), cells: jsonb("cells").notNull().default(sql`'[]'::jsonb`),
  createdBy: varchar("created_by"), updatedBy: varchar("updated_by"), createdAt: timestamp("created_at").defaultNow().notNull(), updatedAt: timestamp("updated_at").defaultNow().notNull(),
}, (t) => [index("idx_inv_notebooks_tenant_updated").on(t.tenantId, t.updatedAt), index("idx_inv_notebooks_case").on(t.caseId)]);
export type InvestigationNotebook = typeof investigationNotebooks.$inferSelect;

// ── Hunt Workbench: Saved Hunts ────────────────────────────────────────────────
export const savedHunts = pgTable("saved_hunts", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  name: text("name").notNull(),
  description: text("description"),
  query: text("query").notNull(),
  tags: text("tags").array().default(sql`ARRAY[]::text[]`),
  schedule: text("schedule"),
  alertOnResults: boolean("alert_on_results").default(false).notNull(),
  alertThreshold: integer("alert_threshold").default(1).notNull(),
  createdBy: varchar("created_by"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  lastRunAt: timestamp("last_run_at"),
  lastRunCount: integer("last_run_count").default(0),
  isActive: boolean("is_active").default(true).notNull(),
}, (table) => [
  // idx_saved_hunts_tenant removed: strict prefix of idx_saved_hunts_active. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_saved_hunts_active").on(table.tenantId, table.isActive),
  index("idx_saved_hunts_schedule").on(table.schedule),
]);

export const insertSavedHuntSchema = createInsertSchema(savedHunts).omit({
  id: true,
  createdAt: true,
  lastRunAt: true,
  lastRunCount: true,
});
export type InsertSavedHunt = z.infer<typeof insertSavedHuntSchema>;
export type SavedHunt = typeof savedHunts.$inferSelect;

// ── Hunt Workbench: Hunt Run Results ──────────────────────────────────────────
export const huntResults = pgTable("hunt_results", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  huntId: varchar("hunt_id").references(() => savedHunts.id, { onDelete: "cascade" }).notNull(),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  ranAt: timestamp("ran_at").defaultNow().notNull(),
  resultCount: integer("result_count").notNull(),
  triggered: boolean("triggered").default(false).notNull(),
  durationMs: integer("duration_ms"),
  sampleResults: text("sample_results"),
  // Why a run produced no result: the engine REFUSED the query (a parse
  // error, an unsupported field, a timeout). A refused run used to be
  // stored as resultCount 0 and read back as a clean "0 events" — and the
  // alert threshold was then checked against that 0.
  error: text("error"),
}, (table) => [
  // idx_hunt_results_hunt removed: strict prefix of idx_hunt_results_ran_at. Declaring it here also
  // re-created it on every db:push, undoing dbOptimize's drop each deploy.
  index("idx_hunt_results_tenant").on(table.tenantId),
  index("idx_hunt_results_ran_at").on(table.huntId, table.ranAt),
]);

export const insertHuntResultSchema = createInsertSchema(huntResults).omit({
  id: true,
  ranAt: true,
});
export type InsertHuntResult = z.infer<typeof insertHuntResultSchema>;
export type HuntResult = typeof huntResults.$inferSelect;

// ── SOAR One-Click Actions ──────────────────────────────────────────────────
export const soarActions = pgTable("soar_actions", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  alertId: text("alert_id"),
  offenseId: text("offense_id"),
  actionType: text("action_type").notNull(),
  target: text("target").notNull(),
  playbookName: text("playbook_name"),
  status: text("status").notNull().default("pending"),
  result: text("result"),
  executedBy: text("executed_by"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
  completedAt: timestamp("completed_at"),
}, (table) => [
  index("idx_soar_actions_tenant").on(table.tenantId),
  index("idx_soar_actions_alert").on(table.alertId),
  index("idx_soar_actions_offense").on(table.offenseId),
]);

export const insertSoarActionSchema = createInsertSchema(soarActions).omit({ id: true, createdAt: true });
export type InsertSoarAction = z.infer<typeof insertSoarActionSchema>;
export type SoarAction = typeof soarActions.$inferSelect;


// ── Hourly Log Rollup (dashboard acceleration) ──────────────────────────────
// Pre-aggregated counts per (tenant, hour, source, level, category) so the
// hot dashboards ("top sources today", "events over time", "errors by hour")
// hit constant-time index seeks instead of full table aggregations.
//
// Refresh strategy: a worker re-aggregates the trailing 2-hour window once
// per minute and UPSERTs the deltas. Late-arriving events (clock skew,
// retries) get re-counted on the next refresh — accuracy converges within
// 2 minutes of the latest event timestamp.
//
// Pure Postgres — we don't depend on TimescaleDB. Sized for ~5M rollup
// rows over 90 days of retention even at 1000-source environments.
export const logRollupHourly = pgTable("log_rollup_hourly", {
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  hourBucket: timestamp("hour_bucket").notNull(),
  source: text("source").notNull(),
  level: text("level").notNull(),
  category: text("category").notNull(),
  count: integer("count").notNull().default(0),
  lastRefreshed: timestamp("last_refreshed").notNull().defaultNow(),
}, (table) => [
  // The dimension tuple IS the primary key — no surrogate id needed and
  // makes the ON CONFLICT upsert path index-driven.
  uniqueIndex("idx_log_rollup_hourly_pk").on(
    table.tenantId, table.hourBucket, table.source, table.level, table.category,
  ),
  // Most dashboards filter by tenant + time range first.
  index("idx_log_rollup_hourly_tenant_bucket").on(table.tenantId, table.hourBucket),
]);

export type LogRollupHourly = typeof logRollupHourly.$inferSelect;

// Distinct-cardinality rollup. Same dimension keys as log_rollup_hourly, but
// each cell holds a HyperLogLog sketch (BYTEA) instead of a count. Sketches
// are mergeable: a 7-day "unique users" panel UNIONs 168 buckets' sketches
// then asks for cardinality — constant space per bucket regardless of the
// underlying distinct count.
//
// The sketch payload is either:
//   - the postgres-hll extension's native `hll` type (cast to bytea), or
//   - our pure-TS HLL serialization (16388-byte sketch, p=14, ~0.81% error).
//
// distinctRollupRefresher.ts picks whichever path is available at startup.
export const logRollupDistinctHourly = pgTable("log_rollup_distinct_hourly", {
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }).notNull(),
  hourBucket: timestamp("hour_bucket").notNull(),
  source: text("source").notNull(),
  level: text("level").notNull(),
  category: text("category").notNull(),
  distinctUsersHll: bytea("distinct_users_hll"),
  distinctSourceIpsHll: bytea("distinct_source_ips_hll"),
  lastRefreshed: timestamp("last_refreshed").notNull().defaultNow(),
}, (table) => [
  uniqueIndex("idx_log_rollup_distinct_hourly_pk").on(
    table.tenantId, table.hourBucket, table.source, table.level, table.category,
  ),
  index("idx_log_rollup_distinct_hourly_tenant_bucket").on(table.tenantId, table.hourBucket),
]);

export type LogRollupDistinctHourly = typeof logRollupDistinctHourly.$inferSelect;

// NetFlow / IPFIX flow records (see server/netflowCollector.ts for the UDP
// collector and server/netflowRoutes.ts for the REST API). Declared here so a
// clean `db:push` creates the relation — when this table lived inline in the
// collector module, a fresh install had no network_flows relation and every
// /api/netflow endpoint returned 500 (Build 50 audit, B50-UI-001).
export const networkFlows = pgTable("network_flows", {
  id:            varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId:      varchar("tenant_id"),
  collectorIp:   text("collector_ip").notNull(),
  srcIp:         text("src_ip").notNull(),
  dstIp:         text("dst_ip").notNull(),
  srcPort:       integer("src_port").default(0),
  dstPort:       integer("dst_port").default(0),
  protocol:      integer("protocol").default(0),
  protocolName:  text("protocol_name").default("OTHER"),
  bytes:         bigint("bytes", { mode: "number" }).default(0),
  packets:       bigint("packets", { mode: "number" }).default(0),
  durationMs:    integer("duration_ms").default(0),
  tcpFlags:      integer("tcp_flags").default(0),
  tos:           integer("tos").default(0),
  srcAsn:        integer("src_asn").default(0),
  dstAsn:        integer("dst_asn").default(0),
  flowVersion:   integer("flow_version").default(5),
  flowDirection: text("flow_direction").default("unknown"),
  threatScore:   real("threat_score").default(0),
  isAnomalous:   boolean("is_anomalous").default(false),
  tags:          jsonb("tags").default(sql`'[]'::jsonb`),
  flowStartAt:   timestamp("flow_start_at"),
  flowEndAt:     timestamp("flow_end_at"),
  createdAt:     timestamp("created_at").defaultNow(),
}, (t) => [
  index("idx_network_flows_tenant").on(t.tenantId),
  index("idx_network_flows_src_ip").on(t.srcIp),
  index("idx_network_flows_dst_ip").on(t.dstIp),
  index("idx_network_flows_anomalous").on(t.isAnomalous),
  index("idx_network_flows_created").on(t.createdAt),
]);

export type NetworkFlow = typeof networkFlows.$inferSelect;

// ── SOAR: protected assets, and the containments held because of them ───────
// server/soarProtectedAssets.ts. `value` is stored normalised (lower-case host
// or account, canonical address/network), so the unique index is on the column.
export const soarProtectedAssets = pgTable("soar_protected_assets", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").notNull(),
  kind: text("kind", { enum: ["host", "ip", "user"] }).notNull(),
  value: text("value").notNull(),
  note: text("note"),
  createdBy: varchar("created_by"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (t) => [
  uniqueIndex("uq_soar_protected_assets").on(t.tenantId, t.kind, t.value),
]);
export type SoarProtectedAsset = typeof soarProtectedAssets.$inferSelect;

export const soarHeldActions = pgTable("soar_held_actions", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").notNull(),
  verb: text("verb", { enum: ["block_ip", "isolate_host", "disable_user"] }).notNull(),
  target: text("target").notNull(),
  protectedReason: text("protected_reason").notNull(),
  actionReason: text("action_reason"),
  hostHint: text("host_hint"),
  requestedBy: varchar("requested_by"),
  executionId: varchar("execution_id"),
  playbookName: text("playbook_name"),
  stepName: text("step_name"),
  status: text("status", { enum: ["pending", "approved", "rejected"] }).default("pending").notNull(),
  decidedBy: varchar("decided_by"),
  decidedAt: timestamp("decided_at"),
  decisionNote: text("decision_note"),
  outcome: jsonb("outcome"),
  expiresAt: timestamp("expires_at").notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
}, (t) => [
  index("idx_soar_held_actions_tenant_status").on(t.tenantId, t.status, t.createdAt),
]);
export type SoarHeldAction = typeof soarHeldActions.$inferSelect;
