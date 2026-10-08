import {
  pgTable, text, varchar, timestamp, jsonb, integer, real, boolean, index, uniqueIndex,
} from "drizzle-orm/pg-core";
import { sql, eq, and, desc, asc, gte, lte, inArray, count, like } from "drizzle-orm";
import { randomUUID } from "crypto";
import { db } from "./db";
import { tenants, users } from "@shared/schema";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation, requestTenantId } from "./security";
import { workerId } from "./cluster";
import { requireAnalyst } from "./rbac";
import { createChildLogger } from "./logger";
import { buildAnalystCoverage } from "./analystCoverage";
import type { Express } from "express";

const gamLog = createChildLogger("soc-gamification");

// ─── Table Definitions ────────────────────────────────────────────────────────

export const socAnalystMetrics = pgTable("soc_analyst_metrics", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  userId: varchar("user_id"),
  periodStart: timestamp("period_start").notNull(),
  periodEnd: timestamp("period_end").notNull(),
  periodType: text("period_type", {
    enum: ["daily", "weekly", "monthly", "all_time"],
  }).notNull().default("all_time"),
  alertsTriaged: integer("alerts_triaged").default(0),
  alertsCorrectlyClosed: integer("alerts_correctly_closed").default(0),
  falsePositives: integer("false_positives").default(0),
  // Count of false positives the analyst CORRECTLY identified (a rewarded action).
  // Kept separate from `falsePositives` (analyst-produced noise, used in the
  // team-summary FP-rate weakness) so good work doesn't inflate that rate.
  falsePositivesIdentified: integer("false_positives_identified").default(0),
  falseNegatives: integer("false_negatives").default(0),
  offensesCreated: integer("offenses_created").default(0),
  offensesResolved: integer("offenses_resolved").default(0),
  // Cases brought to resolved/closed. Cases are the unit of work an analyst
  // actually spends a shift on, and until this column existed a full day of
  // case work moved no counter and earned no point.
  casesResolved: integer("cases_resolved").default(0),
  playbooksExecuted: integer("playbooks_executed").default(0),
  meanTimeToAcknowledge: real("mean_time_to_acknowledge").default(0),
  meanTimeToResolve: real("mean_time_to_resolve").default(0),
  // Number of resolutions that actually carried an MTTR sample. This is the
  // correct denominator for the running meanTimeToResolve — offensesResolved
  // over-counts (resolutions recorded without an mttrMinutes were folded in as
  // 0-minute samples, dragging the average toward zero).
  mttrSampleCount: integer("mttr_sample_count").default(0),
  threatHuntsCompleted: integer("threat_hunts_completed").default(0),
  truePositivesFound: integer("true_positives_found").default(0),
  streakDays: integer("streak_days").default(0),
  score: integer("score").default(0),
  rank: text("rank").default("Intern"),
  badges: jsonb("badges").default([]),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  // NOT declared: (tenant_id) alone. It is the leading column of the UNIQUE
  // (tenant_id, user_id, period_type) index created in ensureTables, so a
  // separate index on it can serve no query the composite cannot, and would
  // add a write per metrics update for nothing. NOT declared: (period_type)
  // alone — three distinct values (daily/weekly/all_time), so the planner
  // will seq-scan regardless. Both used to be declared and neither has ever
  // existed in a database; removing the declaration is the honest fix, since
  // a declaration nothing applies reads as a promise that was kept.
  index("idx_soc_metrics_user").on(table.userId),
  index("idx_soc_metrics_score").on(table.score),
  // One metrics row per analyst per period. Without this, getOrCreateAllTimeRecord's
  // check-then-insert raced under concurrency (two parallel /record calls or two
  // cluster workers) into DUPLICATE all-time rows, fragmenting the analyst's score
  // across them and defeating the /record handler's SELECT … FOR UPDATE (which locks
  // whichever duplicate id it happened to read). Backstops the ON CONFLICT below.
  uniqueIndex("soc_analyst_metrics_tenant_user_period_uniq").on(table.tenantId, table.userId, table.periodType),
]);

export const socAchievements = pgTable("soc_achievements", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  userId: varchar("user_id"),
  achievementId: text("achievement_id").notNull(),
  achievementName: text("achievement_name").notNull(),
  description: text("description"),
  iconEmoji: text("icon_emoji"),
  earnedAt: timestamp("earned_at").defaultNow(),
}, (table) => [
  // NOT declared: (tenant_id) alone — leading column of the UNIQUE
  // (tenant_id, user_id, achievement_id) index, same reasoning as above.
  index("idx_soc_achievements_user").on(table.userId),
  // One row per analyst per achievement. The award path (below) inserts with
  // onConflictDoNothing() but had no unique key to conflict on, so an analyst could
  // accumulate duplicate rows for the same badge on repeated qualifying actions.
  uniqueIndex("soc_achievements_tenant_user_achievement_uniq").on(table.tenantId, table.userId, table.achievementId),
]);

/**
 * One row per (tenant, user, action, entity) the server has ALREADY scored.
 * POST /record awards points only for an action it can verify against the
 * product's own record (see verifyClaim), and this table is what stops the
 * same verified action being claimed twice: the INSERT runs inside the scoring
 * transaction with ON CONFLICT DO NOTHING, and no inserted row means no points.
 */
export const socScoredActions = pgTable("soc_scored_actions", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  userId: varchar("user_id").notNull(),
  action: text("action").notNull(),
  entityId: varchar("entity_id").notNull(),
  points: integer("points").notNull().default(0),
  evidence: text("evidence"),
  createdAt: timestamp("created_at").defaultNow(),
}, (table) => [
  uniqueIndex("soc_scored_actions_tenant_user_action_entity_uniq").on(table.tenantId, table.userId, table.action, table.entityId),
]);

// ─── Types ────────────────────────────────────────────────────────────────────

export interface AnalystMetrics {
  id: string;
  tenantId: string;
  userId: string;
  periodStart: Date;
  periodEnd: Date;
  periodType: "daily" | "weekly" | "monthly" | "all_time";
  alertsTriaged: number;
  alertsCorrectlyClosed: number;
  falsePositives: number;
  falsePositivesIdentified: number;
  falseNegatives: number;
  offensesCreated: number;
  offensesResolved: number;
  casesResolved: number;
  playbooksExecuted: number;
  meanTimeToAcknowledge: number;
  meanTimeToResolve: number;
  mttrSampleCount: number;
  threatHuntsCompleted: number;
  truePositivesFound: number;
  streakDays: number;
  score: number;
  rank: string;
  badges: Badge[];
  createdAt: Date;
  updatedAt: Date;
}

export interface Badge {
  badge: string;
  earnedAt: string;
}

export interface Achievement {
  id: string;
  achievementId: string;
  achievementName: string;
  description: string;
  iconEmoji: string;
  requirement: string;
  category: string;
}

// ─── Rank System ──────────────────────────────────────────────────────────────

const RANKS: { threshold: number; name: string; color: string }[] = [
  { threshold: 0, name: "Intern", color: "#9CA3AF" },
  { threshold: 500, name: "Analyst I", color: "#60A5FA" },
  { threshold: 2000, name: "Analyst II", color: "#34D399" },
  { threshold: 5000, name: "Senior Analyst", color: "#A78BFA" },
  { threshold: 10000, name: "Lead Analyst", color: "#F59E0B" },
  { threshold: 25000, name: "Principal Analyst", color: "#EF4444" },
  { threshold: 50000, name: "SOC Manager", color: "#EC4899" },
  { threshold: 100000, name: "Threat Hunter", color: "#F97316" },
  { threshold: 250000, name: "Red Team", color: "#DC2626" },
  { threshold: 1000000, name: "CISO", color: "#7C3AED" },
];

export function getRankForScore(score: number): { name: string; color: string; nextThreshold: number; progress: number } {
  let current = RANKS[0];
  let nextThreshold = RANKS[1].threshold;

  for (let i = 0; i < RANKS.length; i++) {
    if (score >= RANKS[i].threshold) {
      current = RANKS[i];
      nextThreshold = RANKS[i + 1]?.threshold ?? Infinity;
    }
  }

  const prevThreshold = current.threshold;
  const progress = nextThreshold === Infinity
    ? 100
    : Math.min(100, Math.floor(((score - prevThreshold) / (nextThreshold - prevThreshold)) * 100));

  return { name: current.name, color: current.color, nextThreshold, progress };
}

// ─── Scoring ──────────────────────────────────────────────────────────────────

type AnalystAction =
  | "alert_triaged"
  | "alert_correctly_closed"
  | "false_positive_identified"
  | "offense_resolved"
  | "case_resolved"
  | "offense_created_from_hunt"
  | "mttr_under_30min"
  | "mttr_under_5min"
  | "streak_day"
  | "playbook_executed"
  | "true_positive_found"
  | "threat_hunt_completed";

const ACTION_POINTS: Record<AnalystAction, number> = {
  alert_triaged: 2,
  alert_correctly_closed: 5,
  false_positive_identified: 3,
  offense_resolved: 15,
  // Equal to an offense: both are an investigation carried to a conclusion, and
  // a case is the one an analyst is usually judged on.
  case_resolved: 15,
  offense_created_from_hunt: 20,
  mttr_under_30min: 10,
  mttr_under_5min: 25,
  streak_day: 5,
  playbook_executed: 3,
  true_positive_found: 8,
  threat_hunt_completed: 12,
};

// ─── Achievements ─────────────────────────────────────────────────────────────

export const ALL_ACHIEVEMENTS: Achievement[] = [
  {
    id: "first_blood",
    achievementId: "first_blood",
    achievementName: "First Blood",
    description: "Triaged your first alert",
    iconEmoji: "🩸",
    requirement: "Triage 1 alert",
    category: "milestone",
  },
  {
    id: "speed_demon",
    achievementId: "speed_demon",
    achievementName: "Speed Demon",
    description: "Resolved 3 incidents in under 5 minutes each",
    iconEmoji: "⚡",
    requirement: "MTTR < 5 minutes × 3",
    category: "performance",
  },
  {
    id: "bloodhound",
    achievementId: "bloodhound",
    achievementName: "Bloodhound",
    description: "Found 10 true positives",
    iconEmoji: "🐕",
    requirement: "10 true positives found",
    category: "hunting",
  },
  {
    id: "ghost_buster",
    achievementId: "ghost_buster",
    achievementName: "Ghost Buster",
    description: "Correctly identified 50 false positives",
    iconEmoji: "👻",
    requirement: "50 false positives identified",
    category: "accuracy",
  },
  {
    id: "paranoid_android",
    achievementId: "paranoid_android",
    achievementName: "Paranoid Android",
    description: "Active for 30 consecutive days",
    iconEmoji: "🤖",
    requirement: "30-day streak",
    category: "dedication",
  },
  {
    id: "playbook_maestro",
    achievementId: "playbook_maestro",
    achievementName: "Playbook Maestro",
    description: "Executed 100 playbooks",
    iconEmoji: "📖",
    requirement: "100 playbooks executed",
    category: "automation",
  },
  {
    id: "hunt_master",
    achievementId: "hunt_master",
    achievementName: "Hunt Master",
    description: "Completed 10 threat hunts",
    iconEmoji: "🎯",
    requirement: "10 threat hunts completed",
    category: "hunting",
  },
  {
    id: "zero_day_hero",
    achievementId: "zero_day_hero",
    achievementName: "Zero Day Hero",
    description: "Created an offense for a 0-day vulnerability",
    iconEmoji: "🦸",
    requirement: "Create offense for 0-day",
    category: "milestone",
  },
  {
    id: "night_owl",
    achievementId: "night_owl",
    achievementName: "Night Owl",
    description: "Conducted 20 investigations between midnight and 6am",
    iconEmoji: "🦉",
    requirement: "20 investigations 12am-6am",
    category: "dedication",
  },
  {
    id: "the_closer",
    achievementId: "the_closer",
    achievementName: "The Closer",
    description: "Resolved 100 offenses",
    iconEmoji: "🔒",
    requirement: "100 offenses resolved",
    category: "milestone",
  },
  {
    id: "case_closed",
    achievementId: "case_closed",
    achievementName: "Case Closed",
    description: "Brought 25 cases to a conclusion",
    iconEmoji: "🗂️",
    requirement: "25 cases resolved",
    category: "milestone",
  },
  {
    id: "ioc_hunter",
    achievementId: "ioc_hunter",
    achievementName: "IOC Hunter",
    description: "Added 50 IOCs to threat intelligence",
    iconEmoji: "🔍",
    requirement: "50 IOCs added",
    category: "hunting",
  },
];

function checkAchievements(metrics: AnalystMetrics): string[] {
  const earned: string[] = [];
  const earnedIds = new Set((metrics.badges || []).map((b: Badge) => b.badge));

  if (!earnedIds.has("first_blood") && metrics.alertsTriaged >= 1) earned.push("first_blood");
  if (!earnedIds.has("bloodhound") && metrics.truePositivesFound >= 10) earned.push("bloodhound");
  if (!earnedIds.has("ghost_buster") && metrics.falsePositivesIdentified >= 50) earned.push("ghost_buster");
  if (!earnedIds.has("paranoid_android") && metrics.streakDays >= 30) earned.push("paranoid_android");
  if (!earnedIds.has("playbook_maestro") && metrics.playbooksExecuted >= 100) earned.push("playbook_maestro");
  if (!earnedIds.has("hunt_master") && metrics.threatHuntsCompleted >= 10) earned.push("hunt_master");
  if (!earnedIds.has("the_closer") && metrics.offensesResolved >= 100) earned.push("the_closer");
  if (!earnedIds.has("case_closed") && metrics.casesResolved >= 25) earned.push("case_closed");

  return earned;
}

// ─── Seed Table Helper ────────────────────────────────────────────────────────

export async function ensureTables(): Promise<void> {
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS soc_analyst_metrics (
      id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id varchar REFERENCES tenants(id) ON DELETE CASCADE,
      user_id varchar,
      period_start timestamp NOT NULL,
      period_end timestamp NOT NULL,
      period_type text NOT NULL DEFAULT 'all_time',
      alerts_triaged integer DEFAULT 0,
      alerts_correctly_closed integer DEFAULT 0,
      false_positives integer DEFAULT 0,
      false_positives_identified integer DEFAULT 0,
      false_negatives integer DEFAULT 0,
      offenses_created integer DEFAULT 0,
      offenses_resolved integer DEFAULT 0,
      cases_resolved integer DEFAULT 0,
      playbooks_executed integer DEFAULT 0,
      mean_time_to_acknowledge real DEFAULT 0,
      mean_time_to_resolve real DEFAULT 0,
      mttr_sample_count integer DEFAULT 0,
      threat_hunts_completed integer DEFAULT 0,
      true_positives_found integer DEFAULT 0,
      streak_days integer DEFAULT 0,
      score integer DEFAULT 0,
      rank text DEFAULT 'Intern',
      badges jsonb DEFAULT '[]',
      created_at timestamp DEFAULT now(),
      updated_at timestamp DEFAULT now()
    )
  `);
  // Add the new counters to already-existing tables (upgrade path).
  await db.execute(sql`ALTER TABLE soc_analyst_metrics ADD COLUMN IF NOT EXISTS false_positives_identified integer DEFAULT 0`).catch(() => {});
  await db.execute(sql`ALTER TABLE soc_analyst_metrics ADD COLUMN IF NOT EXISTS mttr_sample_count integer DEFAULT 0`).catch(() => {});
  await db.execute(sql`ALTER TABLE soc_analyst_metrics ADD COLUMN IF NOT EXISTS cases_resolved integer DEFAULT 0`).catch(() => {});

  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS soc_achievements (
      id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id varchar REFERENCES tenants(id) ON DELETE CASCADE,
      user_id varchar,
      achievement_id text NOT NULL,
      achievement_name text NOT NULL,
      description text,
      icon_emoji text,
      earned_at timestamp DEFAULT now()
    )
  `);

  // ── Uniqueness backstop for the check-then-insert / onConflict paths ──────────
  // getOrCreateAllTimeRecord and the achievement-award insert both assumed a unique
  // key that never existed, so concurrency produced duplicate rows. Consolidate any
  // pre-existing duplicates (created before this index shipped) to one canonical row
  // per group, THEN add the unique index so the ON CONFLICT below is enforceable.
  // Idempotent + leader-gated (ensureTables runs only under workerId() <= 1).
  //
  // Metrics: keep the most-progressed row per (tenant,user,period) — highest score,
  // then most-recently-updated — and drop the rest (a duplicate is fragmentation of
  // one analyst's history; the winner is the fullest copy).
  await db.execute(sql`
    DELETE FROM soc_analyst_metrics a USING (
      SELECT id, ROW_NUMBER() OVER (
        PARTITION BY tenant_id, user_id, period_type
        ORDER BY score DESC NULLS LAST, updated_at DESC NULLS LAST, id
      ) AS rn
      FROM soc_analyst_metrics
      WHERE tenant_id IS NOT NULL AND user_id IS NOT NULL
    ) d
    WHERE a.id = d.id AND d.rn > 1
  `).catch((e: any) => gamLog.warn(`metrics dedup skipped: ${e?.message ?? String(e)}`));
  await db.execute(sql`
    CREATE UNIQUE INDEX IF NOT EXISTS soc_analyst_metrics_tenant_user_period_uniq
      ON soc_analyst_metrics (tenant_id, user_id, period_type)
  `).catch((e: any) => gamLog.warn(`metrics unique index skipped: ${e?.message ?? String(e)}`));

  // Achievements: keep the earliest earned row per (tenant,user,achievement).
  await db.execute(sql`
    DELETE FROM soc_achievements a USING (
      SELECT id, ROW_NUMBER() OVER (
        PARTITION BY tenant_id, user_id, achievement_id
        ORDER BY earned_at ASC NULLS LAST, id
      ) AS rn
      FROM soc_achievements
      WHERE tenant_id IS NOT NULL AND user_id IS NOT NULL
    ) d
    WHERE a.id = d.id AND d.rn > 1
  `).catch((e: any) => gamLog.warn(`achievements dedup skipped: ${e?.message ?? String(e)}`));
  await db.execute(sql`
    CREATE UNIQUE INDEX IF NOT EXISTS soc_achievements_tenant_user_achievement_uniq
      ON soc_achievements (tenant_id, user_id, achievement_id)
  `).catch((e: any) => gamLog.warn(`achievements unique index skipped: ${e?.message ?? String(e)}`));

  // The scored-action ledger (dedup for POST /record). Declared in this file,
  // so — like everything above — created here, not by drizzle-kit push.
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS soc_scored_actions (
      id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id varchar REFERENCES tenants(id) ON DELETE CASCADE,
      user_id varchar NOT NULL,
      action text NOT NULL,
      entity_id varchar NOT NULL,
      points integer NOT NULL DEFAULT 0,
      evidence text,
      created_at timestamp DEFAULT now()
    )
  `);
  await db.execute(sql`
    CREATE UNIQUE INDEX IF NOT EXISTS soc_scored_actions_tenant_user_action_entity_uniq
      ON soc_scored_actions (tenant_id, user_id, action, entity_id)
  `).catch((e: any) => gamLog.warn(`scored-actions unique index skipped: ${e?.message ?? String(e)}`));

  // These three are declared on the pgTables above and had never existed: a
  // `pgTable` declared in server/ rather than shared/schema.ts is invisible to
  // `drizzle-kit push`, so nothing applies its `index(...)` clauses. Each answers
  // a query the composite UNIQUE indexes cannot — user_id and score are not
  // leading columns of either.
  for (const ddl of [
    `CREATE INDEX IF NOT EXISTS idx_soc_metrics_user ON soc_analyst_metrics(user_id)`,
    `CREATE INDEX IF NOT EXISTS idx_soc_metrics_score ON soc_analyst_metrics(score)`,
    `CREATE INDEX IF NOT EXISTS idx_soc_achievements_user ON soc_achievements(user_id)`,
  ]) {
    await db.execute(sql.raw(ddl)).catch((e: any) => gamLog.warn(`index ${ddl} skipped: ${e?.message ?? String(e)}`));
  }
}

// ─── All-Time Record Helpers ──────────────────────────────────────────────────

export async function getOrCreateAllTimeRecord(userId: string, tenantId: string): Promise<any> {
  const selectRow = () =>
    db.select().from(socAnalystMetrics).where(and(
      eq(socAnalystMetrics.userId, userId),
      eq(socAnalystMetrics.tenantId, tenantId),
      eq(socAnalystMetrics.periodType, "all_time"),
    ));

  const [existing] = await selectRow();
  if (existing) return existing;

  const epoch = new Date("2020-01-01");
  const far = new Date("2099-12-31");

  // Atomic insert-or-ignore. The old check-then-insert (SELECT → if-missing INSERT)
  // let two concurrent first-time callers both see "no row" and both INSERT, creating
  // duplicate all-time rows that fragmented the analyst's score and broke the caller's
  // FOR UPDATE serialization (it locked whichever duplicate id it read). ON CONFLICT on
  // the (tenant,user,period) unique index makes the loser a no-op; we then re-select so
  // both winner and loser return the ONE canonical row for the caller's row lock.
  await db.insert(socAnalystMetrics).values({
    id: randomUUID(),
    tenantId,
    userId,
    periodStart: epoch,
    periodEnd: far,
    periodType: "all_time",
    alertsTriaged: 0,
    alertsCorrectlyClosed: 0,
    falsePositives: 0,
    falseNegatives: 0,
    offensesCreated: 0,
    offensesResolved: 0,
    playbooksExecuted: 0,
    meanTimeToAcknowledge: 0,
    meanTimeToResolve: 0,
    threatHuntsCompleted: 0,
    truePositivesFound: 0,
    streakDays: 0,
    score: 0,
    rank: "Intern",
    badges: [],
  }).onConflictDoNothing({
    target: [socAnalystMetrics.tenantId, socAnalystMetrics.userId, socAnalystMetrics.periodType],
  });

  const [row] = await selectRow();
  return row;
}

function rowToMetrics(row: any): AnalystMetrics {
  return {
    id: row.id,
    tenantId: row.tenantId,
    userId: row.userId,
    periodStart: new Date(row.periodStart),
    periodEnd: new Date(row.periodEnd),
    periodType: row.periodType,
    alertsTriaged: row.alertsTriaged ?? 0,
    alertsCorrectlyClosed: row.alertsCorrectlyClosed ?? 0,
    falsePositives: row.falsePositives ?? 0,
    falsePositivesIdentified: row.falsePositivesIdentified ?? 0,
    falseNegatives: row.falseNegatives ?? 0,
    offensesCreated: row.offensesCreated ?? 0,
    offensesResolved: row.offensesResolved ?? 0,
    casesResolved: row.casesResolved ?? 0,
    playbooksExecuted: row.playbooksExecuted ?? 0,
    meanTimeToAcknowledge: row.meanTimeToAcknowledge ?? 0,
    meanTimeToResolve: row.meanTimeToResolve ?? 0,
    mttrSampleCount: row.mttrSampleCount ?? 0,
    threatHuntsCompleted: row.threatHuntsCompleted ?? 0,
    truePositivesFound: row.truePositivesFound ?? 0,
    streakDays: row.streakDays ?? 0,
    score: row.score ?? 0,
    rank: row.rank ?? "Intern",
    badges: (row.badges as Badge[]) ?? [],
    createdAt: new Date(row.createdAt),
    updatedAt: new Date(row.updatedAt),
  };
}

// ─── Demo Data Purge ──────────────────────────────────────────────────────────

/**
 * This module used to ship a DEMO_ANALYSTS roster — "Alex Chen", "Jordan Park",
 * "Sam Reyes" and seven more — and seedDemoAnalysts() INSERTED all ten into
 * soc_analyst_metrics the first time anyone opened the leaderboard or the team
 * summary for a tenant. They were written to the real table with invented
 * scores, alert counts, offense counts, hunt counts and MTTRs, and they
 * persisted: every subsequent read ranked ten people who do not exist above the
 * tenant's actual analysts, and the team summary averaged their fabricated
 * numbers into the real ones. An MSSP demoing this to a client showed a roster
 * of that client's staff that was entirely invented.
 *
 * The seeder is gone. This removes rows a previous version wrote, so an install
 * that already has them recovers on the next read rather than displaying
 * fictional colleagues forever. It only ever matches the userId shape that
 * seeder generated (`demo_<name>_<tenantId>`), so operator data is untouched.
 */
const demoPurgeDone = new Set<string>();
async function purgeSeededDemoAnalysts(tenantId: string): Promise<void> {
  // Once per tenant per process: this DELETE ran on every leaderboard and
  // team-summary GET — a write plus a row-lock scan per dashboard poll.
  if (demoPurgeDone.has(tenantId)) return;
  demoPurgeDone.add(tenantId);
  try {
    const removed = await db
      .delete(socAnalystMetrics)
      .where(and(
        eq(socAnalystMetrics.tenantId, tenantId),
        like(socAnalystMetrics.userId, "demo\\_%"),
      ))
      .returning({ userId: socAnalystMetrics.userId });
    if (removed.length > 0) {
      gamLog.warn(
        `[soc-metrics] Removed ${removed.length} synthetic demo analyst record(s) for tenant ${tenantId} ` +
        `that an earlier version seeded into soc_analyst_metrics.`,
      );
    }
  } catch (err: any) {
    gamLog.error(`[soc-metrics] Failed to purge demo analyst rows: ${err?.message ?? String(err)}`);
  }
}

// ─── Verified scoring ─────────────────────────────────────────────────────────
//
// POST /record used to accept `{ action }` and award ACTION_POINTS[action] to the
// caller on their say-so: an analyst could POST `offense_resolved` with
// `metadata.mttrMinutes: 1` in a loop and collect 40 points per request for
// offenses that did not exist. Nothing in the product ever called that endpoint
// — every point it awarded came from a hand-made request.
//
// A claim now names the ENTITY the action was performed on, and the server
// checks the product's own record that THIS user performed THAT action on it
// recently: the alert row's assignee and the alert_notes trail the acknowledge/
// resolve/feedback paths write; the offense row's resolution and the durable
// audit event the PATCH writes; the hunt's assignee and conclusion; the
// execution's trigger/approver. The points are the catalogue's, never the
// body's; MTTR is derived from the offense's own timestamps; a streak is
// derived from the metrics row's last verified activity; and a (user, action,
// entity) that was already scored is refused.

type ClaimableAction = Exclude<AnalystAction, "mttr_under_30min" | "mttr_under_5min" | "streak_day">;
const CLAIMABLE_ACTIONS: ReadonlySet<string> = new Set<ClaimableAction>([
  "alert_triaged", "alert_correctly_closed", "false_positive_identified", "true_positive_found",
  "offense_resolved", "case_resolved", "offense_created_from_hunt", "threat_hunt_completed", "playbook_executed",
]);
// Awarded by derivation only (see the handler), never by claim.
const DERIVED_ACTIONS: ReadonlySet<string> = new Set<AnalystAction>(["mttr_under_30min", "mttr_under_5min", "streak_day"]);
// How recent the verified action must be. Long enough that a Friday's work can
// be claimed on Monday; short enough that an old record cannot be mined.
export const CLAIM_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;

export type ClaimVerdict =
  | { ok: true; evidence: string; actedAt: Date; mttrMinutes?: number }
  | { ok: false; notFound?: boolean; reason: string };

const rowsOf = (r: any): any[] => (r?.rows ?? r) as any[];

/**
 * Does the product's own record show that `userId` performed `action` on
 * `entityId`, in `tenantId`, within the claim window?
 *
 * Every branch is tenant-scoped on the entity first (an entity outside the
 * caller's workspace is `notFound`, exactly as the by-id routes answer), then
 * looks for the actor evidence that the real code path leaves behind.
 */
export async function verifyClaim(action: ClaimableAction, entityId: string, userId: string, tenantId: string): Promise<ClaimVerdict> {
  const since = new Date(Date.now() - CLAIM_WINDOW_MS);
  const recent = (d: Date | null | undefined) => !!d && new Date(d).getTime() >= since.getTime();

  switch (action) {
    case "alert_triaged":
    case "alert_correctly_closed":
    case "false_positive_identified":
    case "true_positive_found": {
      const [alert] = rowsOf(await db.execute(sql`
        SELECT id, status, assigned_to, acknowledged_at, resolved_at, metadata
        FROM alerts WHERE id = ${entityId} AND tenant_id = ${tenantId} LIMIT 1
      `));
      if (!alert) return { ok: false, notFound: true, reason: "alert not found in this workspace" };
      // The acknowledge, resolve and feedback paths each write an alert_notes
      // row carrying the acting user: that is the trail.
      const notes = rowsOf(await db.execute(sql`
        SELECT note_type, content, created_at FROM alert_notes
        WHERE alert_id = ${entityId} AND user_id = ${userId} AND created_at >= ${since}
        ORDER BY created_at DESC LIMIT 20
      `));
      const noteOf = (pred: (n: any) => boolean) => notes.find(pred);

      if (action === "alert_triaged") {
        const ack = noteOf((n) => n.note_type === "status_change");
        if (alert.assigned_to === userId && recent(alert.acknowledged_at)) {
          return { ok: true, evidence: "alerts.assigned_to = caller and acknowledged_at within window", actedAt: new Date(alert.acknowledged_at) };
        }
        if (ack) return { ok: true, evidence: "alert_notes status_change by caller", actedAt: new Date(ack.created_at) };
        return { ok: false, reason: "no record of this user acknowledging this alert within the window" };
      }
      if (action === "alert_correctly_closed") {
        if (alert.status !== "resolved" && alert.status !== "closed") return { ok: false, reason: `alert is ${alert.status}, not resolved/closed` };
        if (!recent(alert.resolved_at)) return { ok: false, reason: "alert was not resolved within the window" };
        const act = noteOf((n) => n.note_type === "action" || n.note_type === "status_change");
        if (act) return { ok: true, evidence: "alert resolved; alert_notes action by caller", actedAt: new Date(alert.resolved_at) };
        if (alert.assigned_to === userId) return { ok: true, evidence: "alert resolved; alerts.assigned_to = caller", actedAt: new Date(alert.resolved_at) };
        return { ok: false, reason: "no record of this user resolving this alert" };
      }
      if (action === "false_positive_identified") {
        if (alert.status !== "false_positive") return { ok: false, reason: `alert is ${alert.status}, not false_positive` };
        const fp = noteOf((n) => n.note_type === "action");
        if (fp) return { ok: true, evidence: "alert false_positive; alert_notes action by caller", actedAt: new Date(fp.created_at) };
        return { ok: false, reason: "no record of this user marking this alert a false positive" };
      }
      // true_positive_found: only the explicit feedback verdict counts — a plain
      // "resolved" says nothing about whether the detection was true.
      const tp = noteOf((n) => n.note_type === "action" && /^Marked as true positive/.test(String(n.content ?? "")));
      const fb = alert.metadata?.feedback;
      if (tp && fb && fb.isFalsePositive === false) return { ok: true, evidence: "feedback verdict true positive by caller", actedAt: new Date(tp.created_at) };
      return { ok: false, reason: "no true-positive feedback by this user on this alert within the window" };
    }

    case "offense_resolved": {
      const [off] = rowsOf(await db.execute(sql`
        SELECT id, status, assigned_to, resolved_at, created_at
        FROM offenses WHERE id = ${entityId} AND tenant_id = ${tenantId} LIMIT 1
      `));
      if (!off) return { ok: false, notFound: true, reason: "offense not found in this workspace" };
      if (off.status !== "resolved" && off.status !== "closed") return { ok: false, reason: `offense is ${off.status}, not resolved/closed` };
      if (!recent(off.resolved_at)) return { ok: false, reason: "offense was not resolved within the window" };
      // MTTR from the offense's own clock — never from the body.
      const mttrMinutes = (new Date(off.resolved_at).getTime() - new Date(off.created_at).getTime()) / 60_000;
      if (off.assigned_to === userId) {
        return { ok: true, evidence: "offense resolved; offenses.assigned_to = caller", actedAt: new Date(off.resolved_at), mttrMinutes };
      }
      // PATCH /api/offenses/:id writes a durable `offense_updated` audit event
      // naming the caller and the changed fields.
      const [ev] = rowsOf(await db.execute(sql`
        SELECT created_at FROM security_audit_events
        WHERE event_type = 'offense_updated' AND user_id = ${userId} AND resource_id = ${entityId}
          AND tenant_id = ${tenantId} AND created_at >= ${since}
          AND (details -> 'changes') ? 'status'
        ORDER BY created_at DESC LIMIT 1
      `));
      if (ev) return { ok: true, evidence: "offense resolved; offense_updated audit event by caller changed status", actedAt: new Date(off.resolved_at), mttrMinutes };
      return { ok: false, reason: "no record of this user resolving this offense" };
    }

    case "case_resolved": {
      const [kase] = rowsOf(await db.execute(sql`
        SELECT id, status, assigned_to, closed_by, closed_at, created_at
        FROM cases WHERE id = ${entityId} AND tenant_id = ${tenantId} LIMIT 1
      `));
      if (!kase) return { ok: false, notFound: true, reason: "case not found in this workspace" };
      if (kase.status !== "resolved" && kase.status !== "closed") return { ok: false, reason: `case is ${kase.status}, not resolved/closed` };
      if (!recent(kase.closed_at)) return { ok: false, reason: "case was not resolved within the window" };
      // MTTR from the case's own clock — never from the body.
      const mttrMinutes = (new Date(kase.closed_at).getTime() - new Date(kase.created_at).getTime()) / 60_000;
      // closed_by is stamped by statusTransitionUpdates() from the AUTHENTICATED
      // user on every terminal transition, so it is the strongest evidence.
      if (kase.closed_by === userId) {
        return { ok: true, evidence: "case resolved; cases.closed_by = caller", actedAt: new Date(kase.closed_at), mttrMinutes };
      }
      // The chain-of-custody timeline is the fallback: the PATCH and the shared
      // applyCaseStatusChange both write a status_change row naming the actor.
      const [act] = rowsOf(await db.execute(sql`
        SELECT created_at FROM case_activities
        WHERE case_id = ${entityId} AND tenant_id = ${tenantId} AND performed_by = ${userId}
          AND activity_type = 'status_change' AND new_value IN ('resolved', 'closed')
          AND created_at >= ${since}
        ORDER BY created_at DESC LIMIT 1
      `));
      if (act) return { ok: true, evidence: "case resolved; case_activities status_change to terminal by caller", actedAt: new Date(act.created_at), mttrMinutes };
      // Assignment alone is NOT enough here: an automated close (ticket sync,
      // the SLA sweeper) leaves the case assigned to whoever owned it without
      // that person having done the closing.
      return { ok: false, reason: "no record of this user resolving this case" };
    }

    case "offense_created_from_hunt": {
      const [off] = rowsOf(await db.execute(sql`
        SELECT o.id, o.created_by, o.created_at,
               EXISTS (SELECT 1 FROM threat_hunts h WHERE h.related_offense_id = o.id AND h.tenant_id = o.tenant_id) AS from_hunt
        FROM offenses o WHERE o.id = ${entityId} AND o.tenant_id = ${tenantId} LIMIT 1
      `));
      if (!off) return { ok: false, notFound: true, reason: "offense not found in this workspace" };
      if (off.created_by !== userId) return { ok: false, reason: "offense was not created by this user" };
      if (!recent(off.created_at)) return { ok: false, reason: "offense was not created within the window" };
      if (!off.from_hunt) return { ok: false, reason: "no threat hunt escalated to this offense" };
      return { ok: true, evidence: "offense created by caller from a hunt (threat_hunts.related_offense_id)", actedAt: new Date(off.created_at) };
    }

    case "threat_hunt_completed": {
      const [hunt] = rowsOf(await db.execute(sql`
        SELECT id, status, assigned_to, concluded_at
        FROM threat_hunts WHERE id = ${entityId} AND tenant_id = ${tenantId} LIMIT 1
      `));
      if (!hunt) return { ok: false, notFound: true, reason: "hunt not found in this workspace" };
      if (hunt.status !== "concluded") return { ok: false, reason: `hunt is ${hunt.status}, not concluded` };
      if (!recent(hunt.concluded_at)) return { ok: false, reason: "hunt was not concluded within the window" };
      if (hunt.assigned_to !== userId) return { ok: false, reason: "hunt is not assigned to this user" };
      return { ok: true, evidence: "hunt concluded; threat_hunts.assigned_to = caller", actedAt: new Date(hunt.concluded_at) };
    }

    case "playbook_executed": {
      const [ex] = rowsOf(await db.execute(sql`
        SELECT id, status, triggered_by, approved_by, completed_at
        FROM soar_playbook_executions WHERE id = ${entityId} AND tenant_id = ${tenantId} LIMIT 1
      `));
      if (ex) {
        if (ex.status !== "completed" && ex.status !== "success") return { ok: false, reason: `execution is ${ex.status}, not completed` };
        if (!recent(ex.completed_at)) return { ok: false, reason: "execution did not complete within the window" };
        if (ex.triggered_by === userId) return { ok: true, evidence: "execution completed; triggered_by = caller", actedAt: new Date(ex.completed_at) };
        if (ex.approved_by === userId) return { ok: true, evidence: "execution completed; approved_by = caller", actedAt: new Date(ex.completed_at) };
        return { ok: false, reason: "execution was neither triggered nor approved by this user" };
      }
      const [legacy] = rowsOf(await db.execute(sql`
        SELECT id, status, triggered_by, end_time
        FROM playbook_executions WHERE id = ${entityId} AND tenant_id = ${tenantId} LIMIT 1
      `));
      if (!legacy) return { ok: false, notFound: true, reason: "execution not found in this workspace" };
      if (legacy.status !== "completed" && legacy.status !== "success") return { ok: false, reason: `execution is ${legacy.status}, not completed` };
      if (!recent(legacy.end_time)) return { ok: false, reason: "execution did not complete within the window" };
      if (legacy.triggered_by !== userId) return { ok: false, reason: "execution was not triggered by this user" };
      return { ok: true, evidence: "execution completed; triggered_by = caller", actedAt: new Date(legacy.end_time) };
    }
  }
  return { ok: false, reason: "action is not claimable" };
}

const dayKey = (d: Date) => new Date(d).toISOString().slice(0, 10);

// ─── Awarding, as a function the PRODUCT can call ─────────────────────────────
//
// WHY THIS IS NOT JUST A ROUTE. POST /api/soc-metrics/record was the only way
// points could ever be awarded, and nothing in the product called it — no
// server path, no page. So an analyst could work a full shift, resolve cases,
// close offenses, conclude hunts, and their score stayed at zero: the
// leaderboard, the ranks, the badges and the streak were all real code
// measuring nothing. A scoreboard that never moves does not make anyone faster;
// it teaches them the scoreboard is decoration.
//
// The award is therefore a function. The route calls it; so does every real
// work path (see AUTO_CREDITED). The verification is unchanged and not
// bypassed — creditAnalystAction still goes through verifyClaim, so a wired
// call site that fires for the wrong user, on the wrong entity, or outside the
// window awards nothing.

export interface AwardOutcome {
  duplicate: boolean;
  pointsEarned: number;
  newScore: number;
  newRank?: string;
  newAchievements?: string[];
  rankInfo?: ReturnType<typeof getRankForScore>;
  streakExtended?: boolean;
}

/**
 * Apply a VERIFIED action to an analyst's record. `verdict` must be an `ok`
 * verdict from verifyClaim() — this function does not re-verify, it applies.
 *
 * Idempotent per (tenant, user, action, entity) through soc_scored_actions:
 * a second call for the same work returns `duplicate: true` and changes
 * nothing. That is what makes it safe to call from a route the user can retry
 * AND from a write path that may run twice.
 */
export async function awardVerifiedAction(
  tenantId: string,
  userId: string,
  action: ClaimableAction,
  entityId: string,
  verdict: Extract<ClaimVerdict, { ok: true }>,
): Promise<AwardOutcome> {
  const points = ACTION_POINTS[action as AnalystAction] ?? 0;

  // Ensure the all-time record exists (its own, pre-existing create path), then
  // do the whole read-modify-write UNDER A ROW LOCK inside a transaction. This
  // endpoint recomputes every counter as an ABSOLUTE value from the row it read
  // (score = read + points, streakDays = read + 1, the MTTR running average, the
  // badges JSONB merge) — so two concurrent record calls for the same analyst
  // (bulk-triage UI firing in parallel, or two cluster workers) both read the
  // same starting value and the second write silently clobbers the first (lost
  // update). Re-selecting the row `.for("update")` serializes them: the second
  // txn blocks until the first commits, then reads the already-incremented value.
  const base = await getOrCreateAllTimeRecord(userId, tenantId);

  const outcome = await db.transaction(async (tx: any) => {
    const [record] = await tx
      .select()
      .from(socAnalystMetrics)
      .where(and(eq(socAnalystMetrics.id, base.id), eq(socAnalystMetrics.tenantId, tenantId)))
      .for("update");
    if (!record) throw new Error("all-time metrics row not found under lock");
    const metrics = rowToMetrics(record);

    // Dedup FIRST, under the same row lock: the ledger insert either lands
    // (this is the first time this verified action is scored) or conflicts
    // (it was scored before), and only the first case continues.
    const inserted = await tx.insert(socScoredActions).values({
      id: randomUUID(), tenantId, userId, action, entityId, points, evidence: verdict.evidence,
    }).onConflictDoNothing({
      target: [socScoredActions.tenantId, socScoredActions.userId, socScoredActions.action, socScoredActions.entityId],
    }).returning({ id: socScoredActions.id });
    if (inserted.length === 0) return { duplicate: true as const, score: metrics.score || 0 };

    // Apply increments
    const updates: any = {
      score: (metrics.score || 0) + points,
      updatedAt: new Date(),
    };
    let bonus = 0;

    switch (action) {
      case "alert_triaged":
        updates.alertsTriaged = (metrics.alertsTriaged || 0) + 1;
        break;
      case "alert_correctly_closed":
        updates.alertsCorrectlyClosed = (metrics.alertsCorrectlyClosed || 0) + 1;
        break;
      case "false_positive_identified":
        // A correctly-identified FP is GOOD work — count it in its own column,
        // not `falsePositives` (which the team-summary treats as analyst-produced
        // noise and flags "review detection rules" on). Conflating them made good
        // work inflate the FP-rate weakness.
        updates.falsePositivesIdentified = (metrics.falsePositivesIdentified || 0) + 1;
        break;
      case "offense_resolved":
      case "case_resolved":
        if (action === "case_resolved") updates.casesResolved = (metrics.casesResolved || 0) + 1;
        else updates.offensesResolved = (metrics.offensesResolved || 0) + 1;
        {
          // MTTR is DERIVED by verifyClaim from the offense's own resolved_at −
          // created_at; the body cannot supply it. Still clamp to a finite,
          // non-negative value: a skewed clock could make the difference
          // negative, which would both earn the fast-MTTR bonus and drag the
          // running average below zero.
          const rawMttr = Number(verdict.mttrMinutes);
          const mttrMinutes = Number.isFinite(rawMttr) && rawMttr >= 0 ? rawMttr : undefined;
          if (mttrMinutes !== undefined) {
            // Weight by the count of resolutions that actually carried an MTTR,
            // NOT offensesResolved — the latter includes resolutions recorded
            // without an mttrMinutes, which were folding in as 0-minute samples
            // and dragging the running average toward zero.
            const measured = metrics.mttrSampleCount || 0;
            const newMttr = measured === 0
              ? mttrMinutes
              : (metrics.meanTimeToResolve * measured + mttrMinutes) / (measured + 1);
            updates.meanTimeToResolve = newMttr;
            updates.mttrSampleCount = measured + 1;

            // Bonus for fast MTTR
            if (mttrMinutes < 5) {
              bonus += ACTION_POINTS["mttr_under_5min"];
            } else if (mttrMinutes < 30) {
              bonus += ACTION_POINTS["mttr_under_30min"];
            }
          }
        }
        break;
      case "offense_created_from_hunt":
        updates.offensesCreated = (metrics.offensesCreated || 0) + 1;
        break;
      case "playbook_executed":
        updates.playbooksExecuted = (metrics.playbooksExecuted || 0) + 1;
        break;
      case "threat_hunt_completed":
        updates.threatHuntsCompleted = (metrics.threatHuntsCompleted || 0) + 1;
        break;
      case "true_positive_found":
        updates.truePositivesFound = (metrics.truePositivesFound || 0) + 1;
        break;
    }

    // Streak: derived from the row's last VERIFIED activity (updatedAt only
    // moves here). A verified action on the day after the last one extends
    // the streak and earns the streak points; the same day changes nothing;
    // a gap starts over at one.
    const prevStreak = metrics.streakDays || 0;
    const today = dayKey(new Date());
    const last = dayKey(metrics.updatedAt);
    const yesterday = dayKey(new Date(Date.now() - 86_400_000));
    let streakExtended = false;
    if (prevStreak > 0 && last === yesterday) {
      updates.streakDays = prevStreak + 1;
      bonus += ACTION_POINTS["streak_day"];
      streakExtended = true;
    } else if (prevStreak > 0 && last === today) {
      // same day: unchanged
    } else {
      updates.streakDays = 1;
    }
    updates.score += bonus;

    // Update rank
    const rank = getRankForScore(updates.score);
    updates.rank = rank.name;

    // Update record
    const updatedMetrics = { ...metrics, ...updates };
    const achievements = checkAchievements(updatedMetrics as AnalystMetrics);

    if (achievements.length > 0) {
      const badgesToAdd = achievements.map(id => ({
        badge: id,
        earnedAt: new Date().toISOString(),
      }));
      updates.badges = [...(metrics.badges || []), ...badgesToAdd];

      // Batch insert all new achievement records (N inserts → 1)
      const achievementRows = achievements
        .map(achievementId => ALL_ACHIEVEMENTS.find(a => a.achievementId === achievementId))
        .filter(Boolean)
        .map(achievementDef => ({
          id: randomUUID(),
          tenantId,
          userId,
          achievementId: achievementDef!.achievementId,
          achievementName: achievementDef!.achievementName,
          description: achievementDef!.description,
          iconEmoji: achievementDef!.iconEmoji,
          earnedAt: new Date(),
        }));
      if (achievementRows.length > 0) {
        await tx.insert(socAchievements).values(achievementRows).onConflictDoNothing({
          target: [socAchievements.tenantId, socAchievements.userId, socAchievements.achievementId],
        });
      }
    }

    await tx
      .update(socAnalystMetrics)
      .set(updates)
      .where(and(eq(socAnalystMetrics.id, record.id), eq(socAnalystMetrics.tenantId, tenantId)));

    return { duplicate: false as const, newScore: updates.score, newRank: updates.rank, newAchievements: achievements, rankInfo: rank, bonus, streakExtended };
  });

  if (outcome.duplicate) return { duplicate: true, pointsEarned: 0, newScore: outcome.score };
  return {
  duplicate: false,
  pointsEarned: points + outcome.bonus,
  newScore: outcome.newScore,
  newRank: outcome.newRank,
  newAchievements: outcome.newAchievements,
  rankInfo: outcome.rankInfo,
  streakExtended: outcome.streakExtended,
  };
}

/**
 * Verify, then award. The single entry point for both the HTTP claim and the
 * product's own write paths, so there is exactly one implementation of "did
 * this person really do this, and what is it worth".
 */
export async function recordVerifiedAction(
  tenantId: string,
  userId: string,
  action: ClaimableAction,
  entityId: string,
): Promise<{ awarded: false; reason: string; notFound?: boolean } | ({ awarded: true } & AwardOutcome & { verdict: Extract<ClaimVerdict, { ok: true }> })> {
  const verdict = await verifyClaim(action, entityId, userId, tenantId);
  if (!verdict.ok) return { awarded: false, reason: verdict.reason, notFound: verdict.notFound };
  const outcome = await awardVerifiedAction(tenantId, userId, action, entityId, verdict);
  return { awarded: true, ...outcome, verdict };
}

/**
 * The actions the product credits BY ITSELF, from the code path that performed
 * the work — no button, no claim, no analyst remembering to ask for points.
 *
 * tests/gamification-credits-real-work.test.ts requires every entry here to
 * have a creditAnalystAction() call site outside this module, which is the
 * check that would have caught the endpoint nothing called.
 */
export const AUTO_CREDITED: ReadonlySet<ClaimableAction> = new Set<ClaimableAction>([
  "case_resolved",
  "offense_resolved",
  "threat_hunt_completed",
  "playbook_executed",
  "false_positive_identified",
  "true_positive_found",
]);

/**
 * How long a work path will wait for its own evidence to become visible, and
 * how often it looks.
 *
 * WHY A RETRY AT ALL. The evidence verifyClaim reads is not always written by
 * the time the work path calls this. PATCH /api/offenses/:id is the case that
 * proved it: for an offense with no assignee the only actor evidence is the
 * durable `offense_updated` row, and auditLog dual-writes that with
 * `void (async () => …)` — deliberately, so a database blip cannot fail the
 * request. The credit fired first about half the time and the analyst simply
 * did not get paid for work they had just done, silently and unreproducibly.
 *
 * So the credit looks again, briefly. The window is short, bounded, and only
 * entered when the entity EXISTS but its actor evidence has not appeared: a
 * genuinely unverifiable claim is refused on the first pass and never retried.
 */
const CREDIT_EVIDENCE_TRIES = 6;
const CREDIT_EVIDENCE_DELAY_MS = 250;

/**
 * Fire-and-forget credit from a work path.
 *
 * NEVER throws and never blocks the caller's own write: scoring is a side
 * effect of finishing an investigation, and an investigation must not fail
 * because a leaderboard did. A refusal (unverifiable, already scored, no user)
 * is normal and silent; only an unexpected error is logged.
 */
export function creditAnalystAction(
  tenantId: string | null | undefined,
  userId: string | null | undefined,
  action: ClaimableAction,
  entityId: string | null | undefined,
): void {
  if (!tenantId || !userId || !entityId) return;
  void (async () => {
    for (let attempt = 0; attempt < CREDIT_EVIDENCE_TRIES; attempt++) {
      const r = await recordVerifiedAction(tenantId, userId, action, entityId);
      if (r.awarded) {
        if (!r.duplicate) {
          gamLog.info(`[soc-metrics] credited ${action} to ${userId}`, { points: r.pointsEarned, entityId, evidence: r.verdict.evidence });
        }
        return;
      }
      // The entity is not in this workspace, or is not in a state this action
      // could ever apply to. Waiting cannot change either — stop.
      if (r.notFound) return;
      if (attempt + 1 < CREDIT_EVIDENCE_TRIES) {
        await new Promise((res) => setTimeout(res, CREDIT_EVIDENCE_DELAY_MS));
      }
    }
    // Nothing verifiable after the window. Normal for an automated action with
    // no human actor; noteworthy enough to record at debug for a real one.
    gamLog.debug(`[soc-metrics] ${action} on ${entityId} stayed unverifiable for ${userId} — no credit`);
  })().catch((err: any) => {
    gamLog.error(`[soc-metrics] credit for ${action} failed: ${err?.message ?? String(err)}`);
  });
}

// ─── Route Registration ───────────────────────────────────────────────────────

export function registerSOCGamificationRoutes(app: Express): void {
  // Create tables once at startup on worker ≤1 only to avoid DDL race conditions
  if (workerId() <= 1) ensureTables().catch(() => {});

  // Tenant isolation for every route. Without it req.tenantId is undefined, so
  // metric reads/writes (and /analyst/:userId) operate on a shared null-tenant
  // namespace — cross-tenant readable/writable by enumerating userId.
  app.use("/api/soc-metrics", isAuthenticated, enforceTenantIsolation);

  // GET /api/soc-metrics/leaderboard
  app.get("/api/soc-metrics/leaderboard", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {

      const tenantId = (req as any).tenantId;
      if (!tenantId) return res.status(400).json({ error: "No tenant ID" });

      await purgeSeededDemoAnalysts(tenantId);

      const period = (req.query.period as string) || "all_time";
      const validPeriods = ["daily", "weekly", "monthly", "all_time"];
      const safePeriod = validPeriods.includes(period) ? period : "all_time";

      // Query the REQUESTED period, falling back to all_time only when that period has no
      // rows — so daily/weekly/monthly all behave consistently. The monthly branch
      // previously hard-coded periodType="all_time" (and computed unused month boundaries),
      // so "This Month" silently returned all-time cumulative standings.
      let rows: any[] = await db
        .select()
        .from(socAnalystMetrics)
        .where(and(
          eq(socAnalystMetrics.tenantId, tenantId),
          eq(socAnalystMetrics.periodType, safePeriod as any),
        ))
        .orderBy(desc(socAnalystMetrics.score))
        .limit(10);

      // The fallback is fine; a SILENT fallback is not: the client used to
      // render all-time standings under its "This Month" toggle with nothing
      // saying so. Name the period actually answered so the page can say it.
      let answeredPeriod = safePeriod;
      if (rows.length === 0 && safePeriod !== "all_time") {
        answeredPeriod = "all_time";
        rows = await db
          .select()
          .from(socAnalystMetrics)
          .where(and(
            eq(socAnalystMetrics.tenantId, tenantId),
            eq(socAnalystMetrics.periodType, "all_time"),
          ))
          .orderBy(desc(socAnalystMetrics.score))
          .limit(10);
      }

      // Enrich with user names — look up real users, fall back to demo names
      const realUserIds = rows.map(r => r.userId).filter((id): id is string => !!id && !id.startsWith("demo_"));
      const realUsers = realUserIds.length > 0
        ? await db.select({ id: users.id, firstName: users.firstName, lastName: users.lastName, email: users.email }).from(users).where(inArray(users.id, realUserIds))
        : [];
      type UserRow = { id: string; firstName: string | null; lastName: string | null; email: string | null };
      const userMap = new Map<string, string>((realUsers as UserRow[]).map(u => [u.id, ([u.firstName, u.lastName].filter(Boolean).join(" ") || u.email || u.id) as string]));

      const leaderboard = rows.map((row, index) => {
        const metrics = rowToMetrics(row);
        const rankInfo = getRankForScore(metrics.score);

        let displayName: string = row.userId ?? "Unknown";
        if (userMap.has(row.userId)) displayName = userMap.get(row.userId)!;

        return {
          position: index + 1,
          ...metrics,
          userId: row.userId,
          displayName,
          rankInfo,
          truePositiveRate: metrics.alertsTriaged > 0
            ? Math.round((metrics.truePositivesFound / metrics.alertsTriaged) * 100)
            : 0,
        };
      });

      res.setHeader("X-Leaderboard-Period", answeredPeriod);
      res.json(leaderboard);
    } catch (err: any) {
      gamLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/soc-metrics/analyst/:userId
  app.get("/api/soc-metrics/analyst/:userId", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;

      const rows = await db
        .select()
        .from(socAnalystMetrics)
        .where(and(
          eq(socAnalystMetrics.userId, req.params.userId),
          eq(socAnalystMetrics.tenantId, tenantId),
        ))
        .orderBy(desc(socAnalystMetrics.createdAt));

      const achievements = await db
        .select()
        .from(socAchievements)
        .where(and(
          eq(socAchievements.userId, req.params.userId),
          eq(socAchievements.tenantId, tenantId),
        ));

      const allTime = rows.find((r: any) => r.periodType === "all_time");
      const rankInfo = allTime ? getRankForScore(allTime.score ?? 0) : getRankForScore(0);

      res.json({
        metrics: rows.map(rowToMetrics),
        allTime: allTime ? rowToMetrics(allTime) : null,
        rankInfo,
        achievements,
      });
    } catch (err: any) {
      gamLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/soc-metrics/me
  app.get("/api/soc-metrics/me", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const userId = req.user?.id || req.user?.claims?.sub;
      if (!userId) return res.status(400).json({ error: "No user ID" });

      const record = await getOrCreateAllTimeRecord(userId, tenantId);
      const metrics = rowToMetrics(record);
      const rankInfo = getRankForScore(metrics.score);

      const achievements = await db
        .select()
        .from(socAchievements)
        .where(and(
          eq(socAchievements.userId, userId),
          eq(socAchievements.tenantId, tenantId),
        ));

      // Build 30-day deterministic score history (linear growth to current score)
      const now = new Date();
      const history: { date: string; score: number; events: number }[] = [];
      const startScore = Math.max(0, metrics.score - Math.floor(metrics.score * 0.2));
      for (let i = 29; i >= 0; i--) {
        const d = new Date(now.getTime() - i * 86400000);
        const fraction = (29 - i) / 29;
        history.push({
          date: d.toISOString().split("T")[0],
          score: Math.round(startScore + fraction * (metrics.score - startScore)),
          events: metrics.alertsTriaged > 0 ? Math.round(metrics.alertsTriaged / 30) : 0,
        });
      }

      res.json({ metrics, rankInfo, achievements, history });
    } catch (err: any) {
      gamLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/soc-metrics/achievements
  app.get("/api/soc-metrics/achievements", isAuthenticated, enforceTenantIsolation, async (_req, res) => {
    try {
      res.json(ALL_ACHIEVEMENTS);
    } catch (err: any) {
      gamLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/soc-metrics/achievements/earned
  app.get("/api/soc-metrics/achievements/earned", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;

      const earned = await db
        .select()
        .from(socAchievements)
        .where(eq(socAchievements.tenantId, tenantId))
        .orderBy(desc(socAchievements.earnedAt));

      res.json(earned);
    } catch (err: any) {
      gamLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // POST /api/soc-metrics/record — score a VERIFIED analyst action.
  //
  // Body: { action, entityId }. The action must be one of CLAIMABLE_ACTIONS and
  // the entity must be the alert / offense / hunt / execution it was performed
  // on; verifyClaim() checks the product's own record that this caller did it
  // within CLAIM_WINDOW_MS. Points come from ACTION_POINTS only. The MTTR bonus
  // and the streak are derived here, never claimed. A (user, action, entity)
  // already in soc_scored_actions is refused with 409.
  app.post("/api/soc-metrics/record", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = requestTenantId(req);
      const userId = req.user?.id || req.user?.claims?.sub;
      if (!userId) return res.status(400).json({ error: "No user ID" });
      if (!tenantId) return res.status(400).json({ error: "Tenant context required" });

      const body = (req.body ?? {}) as { action?: unknown; entityId?: unknown };
      const action = typeof body.action === "string" ? body.action : "";
      const entityId = typeof body.entityId === "string" ? body.entityId.trim() : "";
      if (DERIVED_ACTIONS.has(action)) {
        return res.status(400).json({ error: `${action} is derived by the server (from the offense's own timestamps, or from consecutive days of verified activity) and cannot be claimed` });
      }
      if (!CLAIMABLE_ACTIONS.has(action)) {
        return res.status(400).json({ error: "Unknown action", claimable: [...CLAIMABLE_ACTIONS] });
      }
      if (!entityId || entityId.length > 200) {
        return res.status(400).json({ error: "entityId is required: the alert, offense, hunt or playbook execution the action was performed on" });
      }

      const verdict = await verifyClaim(action as ClaimableAction, entityId, userId, tenantId);
      if (!verdict.ok) {
        if (verdict.notFound) return res.status(404).json({ error: "Entity not found", reason: verdict.reason });
        return res.status(403).json({ error: "Action not verifiable for this user", reason: verdict.reason, pointsEarned: 0 });
      }
      const out = await awardVerifiedAction(tenantId, userId, action as ClaimableAction, entityId, verdict);
      if (out.duplicate) {
        return res.status(409).json({ error: "Already scored: this action on this entity has been credited to you before", pointsEarned: 0, newScore: out.newScore });
      }
      res.json({
        pointsEarned: out.pointsEarned,
        newScore: out.newScore,
        newRank: out.newRank,
        newAchievements: out.newAchievements,
        rankInfo: out.rankInfo,
        verified: { action, entityId, evidence: verdict.evidence, actedAt: verdict.actedAt.toISOString() },
        streakExtended: out.streakExtended,
      });
    } catch (err: any) {
      gamLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/soc-metrics/team-summary
  app.get("/api/soc-metrics/team-summary", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;

      await purgeSeededDemoAnalysts(tenantId);

      const rows = await db
        .select()
        .from(socAnalystMetrics)
        .where(and(
          eq(socAnalystMetrics.tenantId, tenantId),
          eq(socAnalystMetrics.periodType, "all_time"),
        ));

      if (rows.length === 0) {
        return res.json({
          totalAnalysts: 0,
          totalAlertsTriaged: 0,
          totalOffensesResolved: 0,
          totalThreatHunts: 0,
          avgMttr: 0,
          avgFalsePositiveRate: 0,
          totalScore: 0,
          topPerformer: null,
          coverageGrid: [],
          coverage: { windowDays: 7, since: new Date(Date.now() - 7 * 86_400_000).toISOString(), timezone: "UTC", activityRows: 0, analysts: 0, sources: [], measured: false },
          weaknesses: [],
        });
      }

      // Single-pass aggregation over rows — the prior implementation ran
      // 7 separate reduce() calls over the same array (6 sums + 1 max),
      // each a full N-iteration scan. One walk computes all of them.
      let totalAlertsTriaged = 0;
      let totalOffensesResolved = 0;
      let totalHunts = 0;
      let sumMttr = 0;
      let sumFp = 0;
      let totalScore = 0;
      let top: any = rows[0];
      let mttrContributors = 0;
      for (const r of rows as any[]) {
        totalAlertsTriaged += r.alertsTriaged ?? 0;
        totalOffensesResolved += r.offensesResolved ?? 0;
        totalHunts += r.threatHuntsCompleted ?? 0;
        // Only fold analysts who actually resolved something into the team MTTR.
        // Averaging over every row counted non-resolvers (default mttr=0,
        // sampleCount=0) as 0-minute resolvers, halving the true team MTTR and
        // hiding the "consider playbook automation" signal.
        if ((r.mttrSampleCount ?? 0) > 0) { sumMttr += r.meanTimeToResolve ?? 0; mttrContributors++; }
        sumFp += r.falsePositives ?? 0;
        totalScore += r.score ?? 0;
        if ((r.score ?? 0) > (top.score ?? 0)) top = r;
      }
      const avgMttr = mttrContributors > 0 ? sumMttr / mttrContributors : 0;
      const avgFpRate = totalAlertsTriaged > 0 ? (sumFp / totalAlertsTriaged) * 100 : 0;
      // Look up real user name for top performer
      let topDisplayName: string = top.userId || "Unknown";
      if (top.userId) {
        const [topUser] = await db.select({ firstName: users.firstName, lastName: users.lastName, email: users.email }).from(users).where(eq(users.id, top.userId));
        if (topUser) topDisplayName = [topUser.firstName, topUser.lastName].filter(Boolean).join(" ") || topUser.email || top.userId;
      }

      // The 7-day coverage grid is MEASURED from recorded analyst activity
      // (server/analystCoverage.ts). It used to be filled with
      // round(analysts × 0.7) on weekday 08–18 and 0 elsewhere, which made the
      // overnight weakness below unconditional.
      const coverage = await buildAnalystCoverage(tenantId);
      const coverageGrid = coverage.grid;

      // Identify weaknesses
      const weaknesses: string[] = [];
      if (avgMttr > 60) weaknesses.push("Mean time to resolve exceeds 60 minutes — consider playbook automation");
      if (avgFpRate > 20) weaknesses.push(`High false positive rate (${avgFpRate.toFixed(0)}%) — review detection rules`);
      if (totalHunts < 5) weaknesses.push("Low threat hunt activity this period — schedule proactive hunting sessions");
      if (coverage.overnightGap) {
        weaknesses.push(`No analyst activity recorded between 00:00 and 06:00 UTC in the last ${coverage.meta.windowDays} days`);
      }

      res.json({
        totalAnalysts: rows.length,
        totalAlertsTriaged,
        totalOffensesResolved,
        totalThreatHunts: totalHunts,
        avgMttr: Math.round(avgMttr * 10) / 10,
        avgFalsePositiveRate: Math.round(avgFpRate * 10) / 10,
        totalScore,
        topPerformer: {
          userId: top.userId,
          displayName: topDisplayName,
          score: top.score,
          rank: top.rank,
        },
        coverageGrid,
        coverage: coverage.meta,
        weaknesses,
      });
    } catch (err: any) {
      gamLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });
}
