import {
  pgTable, text, varchar, timestamp, jsonb, integer, real, boolean, index, uniqueIndex,
} from "drizzle-orm/pg-core";
import { sql, eq, and, desc, asc, gte, lte, inArray, count } from "drizzle-orm";
import { randomUUID } from "crypto";
import { db } from "./db";
import { tenants, users } from "@shared/schema";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { workerId } from "./cluster";
import { requireAnalyst } from "./rbac";
import { createChildLogger } from "./logger";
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
  index("idx_soc_metrics_tenant").on(table.tenantId),
  index("idx_soc_metrics_user").on(table.userId),
  index("idx_soc_metrics_period_type").on(table.periodType),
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
  index("idx_soc_achievements_user").on(table.userId),
  index("idx_soc_achievements_tenant").on(table.tenantId),
  // One row per analyst per achievement. The award path (below) inserts with
  // onConflictDoNothing() but had no unique key to conflict on, so an analyst could
  // accumulate duplicate rows for the same badge on repeated qualifying actions.
  uniqueIndex("soc_achievements_tenant_user_achievement_uniq").on(table.tenantId, table.userId, table.achievementId),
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

// ─── Demo Data Seeder ─────────────────────────────────────────────────────────

const DEMO_ANALYSTS = [
  { name: "Alex Chen", score: 15420, alerts: 312, offenses: 87, hunts: 24, mttr: 18.4 },
  { name: "Jordan Park", score: 12080, alerts: 278, offenses: 74, hunts: 18, mttr: 22.1 },
  { name: "Sam Reyes", score: 9650, alerts: 245, offenses: 61, hunts: 15, mttr: 31.2 },
  { name: "Taylor Kim", score: 7420, alerts: 198, offenses: 48, hunts: 12, mttr: 41.8 },
  { name: "Morgan Liu", score: 5100, alerts: 156, offenses: 35, hunts: 8, mttr: 55.3 },
  { name: "Casey Walsh", score: 3800, alerts: 132, offenses: 28, hunts: 6, mttr: 72.5 },
  { name: "Riley Johnson", score: 2300, alerts: 98, offenses: 18, hunts: 4, mttr: 88.0 },
  { name: "Drew Martinez", score: 1200, alerts: 67, offenses: 9, hunts: 2, mttr: 104.2 },
  { name: "Quinn Thompson", score: 650, alerts: 43, offenses: 5, hunts: 1, mttr: 125.6 },
  { name: "Blake Anderson", score: 210, alerts: 24, offenses: 2, hunts: 0, mttr: 180.0 },
];

async function seedDemoAnalysts(tenantId: string): Promise<void> {
  const epoch = new Date("2020-01-01");
  const far = new Date("2099-12-31");

  // Batch dedup check: one SELECT for all demo analysts (N queries → 1)
  const demoUserIds = DEMO_ANALYSTS.map(a => `demo_${a.name.toLowerCase().replace(/\s+/g, "_")}_${tenantId}`);
  const existingRows = await db.select({ userId: socAnalystMetrics.userId })
    .from(socAnalystMetrics)
    .where(and(
      inArray(socAnalystMetrics.userId, demoUserIds),
      eq(socAnalystMetrics.periodType, "all_time"),
    ));
  const existingSet = new Set(existingRows.map((r: { userId: string }) => r.userId));

  const newRows = DEMO_ANALYSTS
    .map((analyst, i) => ({ analyst, userId: demoUserIds[i], rank: getRankForScore(analyst.score) }))
    .filter(({ userId }) => !existingSet.has(userId))
    .map(({ analyst, userId, rank }) => ({
      id: randomUUID(),
      tenantId,
      userId,
      periodStart: epoch,
      periodEnd: far,
      periodType: "all_time" as const,
      alertsTriaged: analyst.alerts,
      alertsCorrectlyClosed: Math.floor(analyst.alerts * 0.85),
      falsePositives: Math.floor(analyst.alerts * 0.12),
      falseNegatives: Math.floor(analyst.alerts * 0.03),
      offensesCreated: Math.floor(analyst.offenses * 0.6),
      offensesResolved: analyst.offenses,
      playbooksExecuted: Math.floor(analyst.offenses * 1.4),
      meanTimeToAcknowledge: analyst.mttr * 0.3,
      meanTimeToResolve: analyst.mttr,
      threatHuntsCompleted: analyst.hunts,
      truePositivesFound: Math.floor(analyst.offenses * 0.7),
      streakDays: Math.min(20, Math.floor(analyst.alerts / 10)),
      score: analyst.score,
      rank: rank.name,
      badges: [],
    }));

  if (newRows.length > 0) {
    await db.insert(socAnalystMetrics).values(newRows).onConflictDoNothing({
      target: [socAnalystMetrics.tenantId, socAnalystMetrics.userId, socAnalystMetrics.periodType],
    });
  }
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

      // Seed demo data if empty
      const existingCount = await db
        .select({ c: count() })
        .from(socAnalystMetrics)
        .where(eq(socAnalystMetrics.tenantId, tenantId));

      if ((existingCount[0]?.c ?? 0) === 0) {
        await seedDemoAnalysts(tenantId);
      }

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

      if (rows.length === 0 && safePeriod !== "all_time") {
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
        const demoMatch = DEMO_ANALYSTS.find(a =>
          (row.userId ?? "").includes(a.name.toLowerCase().replace(/\s+/g, "_"))
        );
        if (demoMatch) displayName = demoMatch.name;
        else if (userMap.has(row.userId)) displayName = userMap.get(row.userId)!;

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

  // POST /api/soc-metrics/record — record an analyst action
  app.post("/api/soc-metrics/record", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const userId = req.user?.id || req.user?.claims?.sub;
      if (!userId) return res.status(400).json({ error: "No user ID" });

      const { action, metadata = {} } = req.body as { action: AnalystAction; metadata?: any };
      const points = ACTION_POINTS[action] ?? 0;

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

      const { newScore, newRank, newAchievements, rankInfo } = await db.transaction(async (tx: any) => {
        const [record] = await tx
          .select()
          .from(socAnalystMetrics)
          .where(and(eq(socAnalystMetrics.id, base.id), eq(socAnalystMetrics.tenantId, tenantId)))
          .for("update");
        if (!record) throw new Error("all-time metrics row not found under lock");
        const metrics = rowToMetrics(record);

        // Apply increments
        const updates: any = {
          score: (metrics.score || 0) + points,
          updatedAt: new Date(),
        };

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
            updates.offensesResolved = (metrics.offensesResolved || 0) + 1;
            {
              // Clamp the client-reported MTTR to a finite, non-negative value. A negative
              // value would both earn the fast-MTTR bonus and drag the running average
              // below zero; a NaN/Infinity would permanently corrupt meanTimeToResolve.
              const rawMttr = Number(metadata?.mttrMinutes);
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
                  updates.score += ACTION_POINTS["mttr_under_5min"];
                } else if (mttrMinutes < 30) {
                  updates.score += ACTION_POINTS["mttr_under_30min"];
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
          case "streak_day":
            updates.streakDays = (metrics.streakDays || 0) + 1;
            break;
        }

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

        return { newScore: updates.score, newRank: updates.rank, newAchievements: achievements, rankInfo: rank };
      });

      res.json({
        pointsEarned: points,
        newScore,
        newRank,
        newAchievements,
        rankInfo,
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

      // Seed if empty
      const existingCount = await db
        .select({ c: count() })
        .from(socAnalystMetrics)
        .where(eq(socAnalystMetrics.tenantId, tenantId));

      if ((existingCount[0]?.c ?? 0) === 0) {
        await seedDemoAnalysts(tenantId);
      }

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
      const topDemoMatch = DEMO_ANALYSTS.find(a => (top.userId ?? "").includes(a.name.toLowerCase().replace(/\s+/g, "_")));

      // Look up real user name for top performer
      let topDisplayName: string = topDemoMatch?.name || top.userId || "Unknown";
      if (!topDemoMatch && top.userId && !top.userId.startsWith("demo_")) {
        const [topUser] = await db.select({ firstName: users.firstName, lastName: users.lastName, email: users.email }).from(users).where(eq(users.id, top.userId));
        if (topUser) topDisplayName = [topUser.firstName, topUser.lastName].filter(Boolean).join(" ") || topUser.email || top.userId;
      }

      // Generate 7-day coverage grid (analysts active per hour)
      const coverageGrid: { day: string; hour: number; count: number }[] = [];
      const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
      for (const day of days) {
        for (let h = 0; h < 24; h++) {
          const isBusinessHour = h >= 8 && h <= 18;
          const isWeekend = day === "Sat" || day === "Sun";
          coverageGrid.push({
            day,
            hour: h,
            count: isBusinessHour && !isWeekend ? Math.max(0, Math.round(rows.length * 0.7)) : 0,
          });
        }
      }

      // Identify weaknesses
      const weaknesses: string[] = [];
      if (avgMttr > 60) weaknesses.push("Mean time to resolve exceeds 60 minutes — consider playbook automation");
      if (avgFpRate > 20) weaknesses.push(`High false positive rate (${avgFpRate.toFixed(0)}%) — review detection rules`);
      if (totalHunts < 5) weaknesses.push("Low threat hunt activity this period — schedule proactive hunting sessions");
      if (coverageGrid.filter(c => c.hour >= 0 && c.hour < 6).every(c => c.count === 0)) {
        weaknesses.push("No analyst coverage between midnight and 6am");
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
        weaknesses,
      });
    } catch (err: any) {
      gamLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });
}
