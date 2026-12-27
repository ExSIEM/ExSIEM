import {
  pgTable, text, varchar, timestamp, jsonb, integer, boolean, index,
} from "drizzle-orm/pg-core";
import { ownedRowExists } from "./lib/requestInputGuard";
import { sql, eq, and, desc } from "drizzle-orm";
import { randomUUID } from "crypto";
import { db } from "./db";
import { tenants, offenses, securityLogs } from "@shared/schema";
import { isAuthenticated } from "./auth";
import { enforceTenantIsolation } from "./security";
import { createChildLogger } from "./logger";

const breachLog = createChildLogger("breach-calculator");
import type { Express } from "express";
import { requireAnalyst } from "./rbac";

// ─── Table Definitions ────────────────────────────────────────────────────────

export const breachAssessments = pgTable("breach_assessments", {
  id: varchar("id").primaryKey().default(sql`gen_random_uuid()`),
  tenantId: varchar("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
  offenseId: varchar("offense_id"),
  alertId: varchar("alert_id"),
  assessmentName: text("assessment_name").notNull(),
  status: text("status", {
    enum: ["draft", "active", "finalized"],
  }).notNull().default("draft"),
  breachType: text("breach_type", {
    enum: ["data_exfiltration", "ransomware", "unauthorized_access", "insider_threat", "malware", "phishing", "supply_chain", "unknown"],
  }).notNull().default("unknown"),
  dataTypesExposed: jsonb("data_types_exposed").default([]),
  estimatedRecordsAffected: integer("estimated_records_affected").default(0),
  affectedCountries: jsonb("affected_countries").default([]),
  affectedUSStates: jsonb("affected_us_states").default([]),
  industryVertical: text("industry_vertical", {
    enum: ["healthcare", "finance", "retail", "government", "education", "technology", "other"],
  }).notNull().default("other"),
  annualRevenue: text("annual_revenue"),
  hasEncryption: boolean("has_encryption").default(false),
  hasDataBackups: boolean("has_data_backups").default(false),
  hasIncidentResponsePlan: boolean("has_incident_response_plan").default(false),
  hasPriorViolations: boolean("has_prior_violations").default(false),
  breachDiscoveredAt: timestamp("breach_discovered_at").defaultNow(),
  breachOccurredAt: timestamp("breach_occurred_at"),
  notificationDeadlines: jsonb("notification_deadlines").default({}),
  regulatoryExposure: jsonb("regulatory_exposure").default({}),
  totalMinFine: text("total_min_fine").default("0"),
  totalMaxFine: text("total_max_fine").default("0"),
  totalLikelyFine: text("total_likely_fine").default("0"),
  reputationScore: integer("reputation_score").default(50),
  mitigationFactors: jsonb("mitigation_factors").default([]),
  aiNarrative: text("ai_narrative"),
  createdAt: timestamp("created_at").defaultNow(),
  updatedAt: timestamp("updated_at").defaultNow(),
}, (table) => [
  index("idx_breach_assessments_tenant").on(table.tenantId),
  index("idx_breach_assessments_status").on(table.status),
]);

// ─── Types ────────────────────────────────────────────────────────────────────

export type DataType = "pii" | "phi" | "pci" | "financial" | "credentials" | "ip" | "government" | "children_data";
export type BreachType = "data_exfiltration" | "ransomware" | "unauthorized_access" | "insider_threat" | "malware" | "phishing" | "supply_chain" | "unknown";
export type IndustryVertical = "healthcare" | "finance" | "retail" | "government" | "education" | "technology" | "other";

export interface BreachAssessment {
  id: string;
  tenantId: string;
  offenseId?: string;
  alertId?: string;
  assessmentName: string;
  status: "draft" | "active" | "finalized";
  breachType: BreachType;
  dataTypesExposed: DataType[];
  estimatedRecordsAffected: number;
  affectedCountries: string[];
  affectedUSStates: string[];
  industryVertical: IndustryVertical;
  annualRevenue?: string;
  hasEncryption: boolean;
  hasDataBackups: boolean;
  hasIncidentResponsePlan: boolean;
  hasPriorViolations: boolean;
  breachDiscoveredAt: Date;
  breachOccurredAt?: Date;
  notificationDeadlines: Record<string, string>;
  regulatoryExposure: Record<string, RegulationExposure>;
  totalMinFine: string;
  totalMaxFine: string;
  totalLikelyFine: string;
  reputationScore: number;
  mitigationFactors: string[];
  aiNarrative?: string;
  createdAt: Date;
  updatedAt: Date;
}

export interface RegulationExposure {
  regulation: string;
  jurisdiction: string;
  applies: boolean;
  minFine: number;
  maxFine: number;
  likelyFine: number;
  currency: string;
  usdMinFine: number;
  usdMaxFine: number;
  usdLikelyFine: number;
  dataTypesTriggering: DataType[];
  notificationDeadlineDays: number;
  notificationDeadlineDate: string;
  tier?: string;
  notes: string[];
  mitigationsApplied: string[];
}

export interface CalculatedExposure {
  regulations: Record<string, RegulationExposure>;
  totalMinFineUSD: number;
  totalMaxFineUSD: number;
  totalLikelyFineUSD: number;
  reputationScore: number;
  mitigationFactors: string[];
  aiNarrative: string;
  notificationDeadlines: Record<string, string>;
}

// ─── Constants ────────────────────────────────────────────────────────────────

const EUR_TO_USD = 1.09;
const CAD_TO_USD = 0.74;
const BRL_TO_USD = 0.20;
const SGD_TO_USD = 0.74;

// ─── Fine Calculation Logic ───────────────────────────────────────────────────

function addDays(base: Date, days: number): string {
  const d = new Date(base.getTime());
  d.setDate(d.getDate() + days);
  return d.toISOString();
}

function calculateGDPR(a: BreachAssessment): RegulationExposure | null {
  const affectsEU =
    a.affectedCountries.some(c =>
      ["AT","BE","BG","HR","CY","CZ","DK","EE","FI","FR","DE","GR","HU","IE",
       "IT","LV","LT","LU","MT","NL","PL","PT","RO","SK","SI","ES","SE","EU"].includes(c)
    );
  if (!affectsEU) return null;

  const higherViolationTypes: DataType[] = ["pii","phi","financial","children_data","government"];
  const isHigherViolation = a.dataTypesExposed.some(d => higherViolationTypes.includes(d));

  // annualRevenue is a free-text column: parseFloat("1e400")/"Infinity" → Infinity.
  // GDPR uses Math.max (no upper cap), so an unbounded value would poison the whole
  // report (Infinity fines, "∞" narrative, "Infinity" persisted to numeric text cols).
  const _rawRevenue = parseFloat(a.annualRevenue || "0");
  const annualRevenue = Number.isFinite(_rawRevenue) && _rawRevenue > 0 ? _rawRevenue : 0;
  const turnoverRate = isHigherViolation ? 0.04 : 0.02;
  const flatFine = isHigherViolation ? 20_000_000 : 10_000_000;

  let baseMax = flatFine;
  if (annualRevenue > 0) {
    const turnoverFine = annualRevenue * turnoverRate;
    baseMax = Math.max(flatFine, turnoverFine);
  }

  const baseMin = baseMax * 0.05;
  let likelyFine = baseMax * (isHigherViolation ? 0.35 : 0.2);

  const mitigations: string[] = [];
  let mitigationMultiplier = 1.0;

  if (a.hasEncryption) {
    mitigationMultiplier *= 0.70;
    mitigations.push("Encryption at rest (-30%)");
  }
  const discoveredAt = new Date(a.breachDiscoveredAt);
  const notifyDeadline = new Date(discoveredAt.getTime() + 72 * 60 * 60 * 1000);
  const isPromptNotification = new Date() <= notifyDeadline;
  if (isPromptNotification) {
    mitigationMultiplier *= 0.80;
    mitigations.push("Prompt notification <72h (-20%)");
  }
  if (!a.hasPriorViolations) {
    mitigationMultiplier *= 0.90;
    mitigations.push("No prior violations (-10%)");
  }
  if (a.hasIncidentResponsePlan) {
    mitigationMultiplier *= 0.92;
    mitigations.push("Incident response plan in place (-8%)");
  }

  likelyFine *= mitigationMultiplier;

  const triggering = a.dataTypesExposed.filter(d =>
    ["pii","phi","financial","credentials","children_data","government"].includes(d)
  ) as DataType[];

  return {
    regulation: "GDPR",
    jurisdiction: "European Union",
    applies: true,
    minFine: Math.round(baseMin),
    maxFine: Math.round(baseMax),
    likelyFine: Math.round(likelyFine),
    currency: "EUR",
    usdMinFine: Math.round(baseMin * EUR_TO_USD),
    usdMaxFine: Math.round(baseMax * EUR_TO_USD),
    usdLikelyFine: Math.round(likelyFine * EUR_TO_USD),
    dataTypesTriggering: triggering,
    notificationDeadlineDays: 3,
    notificationDeadlineDate: addDays(new Date(a.breachDiscoveredAt), 3),
    tier: isHigherViolation ? "Article 83(5) — Higher" : "Article 83(4) — Lower",
    notes: [
      isHigherViolation
        ? "Higher violation: sensitive personal data or security failures"
        : "Lower violation: administrative/technical requirements",
      `Base fine: higher of €${flatFine.toLocaleString()} or ${turnoverRate * 100}% global turnover`,
    ],
    mitigationsApplied: mitigations,
  };
}

function calculateHIPAA(a: BreachAssessment): RegulationExposure | null {
  const affectsUS = a.affectedCountries.includes("US") || a.affectedCountries.length === 0;
  const hasPHI = a.dataTypesExposed.includes("phi");
  const isHealthcare = a.industryVertical === "healthcare";
  if (!affectsUS || (!hasPHI && !isHealthcare)) return null;

  const records = a.estimatedRecordsAffected || 1;

  let tier: string;
  let perViolationMin: number;
  let perViolationMax: number;
  let annualCap: number;

  if (!a.hasIncidentResponsePlan && !a.hasDataBackups) {
    tier = "Tier 4 — Willful neglect, uncorrected";
    perViolationMin = 50_000;
    perViolationMax = 50_000;
    annualCap = 1_500_000;
  } else if (!a.hasIncidentResponsePlan) {
    tier = "Tier 3 — Willful neglect, corrected";
    perViolationMin = 10_000;
    perViolationMax = 50_000;
    annualCap = 250_000;
  } else if (!a.hasEncryption) {
    tier = "Tier 2 — Reasonable cause";
    perViolationMin = 1_000;
    perViolationMax = 50_000;
    annualCap = 100_000;
  } else {
    tier = "Tier 1 — Unknowing";
    perViolationMin = 100;
    perViolationMax = 50_000;
    annualCap = 25_000;
  }

  const calcMin = Math.min(perViolationMin * records, annualCap);
  const calcMax = Math.min(perViolationMax * records, annualCap);
  // Clamp the prior-violations-boosted midpoint to calcMax (already ≤ annualCap), like
  // the CCPA/SHIELD siblings — the 1.5× multiplier otherwise pushes likely above max
  // (guaranteed in Tier 4 where calcMin==calcMax), breaking min ≤ likely ≤ max.
  const likelyFine = Math.min(calcMax, Math.round((calcMin + calcMax) / 2 * (a.hasPriorViolations ? 1.5 : 1.0)));

  const mitigations: string[] = [];
  if (a.hasEncryption) mitigations.push("PHI encrypted (may qualify for safe harbor)");
  if (a.hasIncidentResponsePlan) mitigations.push("Documented incident response plan");

  return {
    regulation: "HIPAA",
    jurisdiction: "United States",
    applies: true,
    minFine: calcMin,
    maxFine: calcMax,
    likelyFine: Math.min(likelyFine, annualCap),
    currency: "USD",
    usdMinFine: calcMin,
    usdMaxFine: calcMax,
    usdLikelyFine: Math.min(likelyFine, annualCap),
    dataTypesTriggering: ["phi"],
    notificationDeadlineDays: 60,
    notificationDeadlineDate: addDays(new Date(a.breachDiscoveredAt), 60),
    tier,
    notes: [
      `${records.toLocaleString()} records × $${perViolationMin}-${perViolationMax} per violation`,
      `Annual cap: $${annualCap.toLocaleString()}`,
      "HHS OCR also has authority to refer to DOJ for criminal penalties",
    ],
    mitigationsApplied: mitigations,
  };
}

function calculatePCIDSS(a: BreachAssessment): RegulationExposure | null {
  const hasPCI = a.dataTypesExposed.includes("pci");
  if (!hasPCI) return null;

  const monthlyMin = 5_000;
  const monthlyMax = 100_000;
  const assumedMonthsNoncompliant = a.hasIncidentResponsePlan ? 2 : 6;

  const minFine = monthlyMin * assumedMonthsNoncompliant;
  const maxFine = monthlyMax * assumedMonthsNoncompliant;

  const records = a.estimatedRecordsAffected || 1;
  const perTransactionFine = Math.min(records * 0.5, 500_000);

  const totalMin = minFine;
  const totalMax = maxFine + perTransactionFine;
  const likelyFine = Math.round((totalMin + totalMax) / 2);

  const mitigations: string[] = [];
  if (a.hasEncryption) mitigations.push("Cardholder data encryption (reduces card brand penalties)");

  return {
    regulation: "PCI-DSS",
    jurisdiction: "Global (card brands)",
    applies: true,
    minFine: totalMin,
    maxFine: totalMax,
    likelyFine,
    currency: "USD",
    usdMinFine: totalMin,
    usdMaxFine: totalMax,
    usdLikelyFine: likelyFine,
    dataTypesTriggering: ["pci"],
    notificationDeadlineDays: 1,
    notificationDeadlineDate: addDays(new Date(a.breachDiscoveredAt), 1),
    notes: [
      `$${monthlyMin.toLocaleString()}–$${monthlyMax.toLocaleString()}/month until compliant`,
      "Visa/Mastercard/Amex card brand penalties separate",
      `Per-transaction fine estimate: $${perTransactionFine.toLocaleString()} (${records.toLocaleString()} records × $0.50)`,
    ],
    mitigationsApplied: mitigations,
  };
}

function calculateCCPA(a: BreachAssessment): RegulationExposure | null {
  const affectsCA = a.affectedUSStates.includes("CA") || a.affectedCountries.includes("US");
  const hasPII = a.dataTypesExposed.some(d => ["pii","credentials","financial"].includes(d));
  if (!affectsCA || !hasPII) return null;

  const records = a.estimatedRecordsAffected || 1;
  const isIntentional = a.breachType === "data_exfiltration" || a.breachType === "insider_threat";
  const finePerRecord = isIntentional ? 7_500 : 2_500;

  const rawFine = records * finePerRecord;
  const minFine = Math.min(rawFine * 0.1, 2_500_000);
  const maxFine = Math.min(rawFine, 7_500 * records);
  // Average the min and the CAPPED max — not the uncapped rawFine. Averaging with
  // rawFine produced a "likely" fine ABOVE the reported statutory max, which is
  // legally impossible and is the headline number persisted/shown/embedded in the
  // AI narrative. Guarantee min<=likely<=max.
  const likelyFine = Math.round((minFine + maxFine) / 2);

  const mitigations: string[] = [];
  if (a.hasIncidentResponsePlan) mitigations.push("Documented incident response plan (demonstrates good faith)");
  if (!a.hasPriorViolations) mitigations.push("No prior CCPA violations");

  return {
    regulation: "CCPA",
    jurisdiction: "California, USA",
    applies: true,
    minFine: Math.round(minFine),
    maxFine: Math.round(maxFine),
    likelyFine: Math.round(likelyFine),
    currency: "USD",
    usdMinFine: Math.round(minFine),
    usdMaxFine: Math.round(maxFine),
    usdLikelyFine: Math.round(likelyFine),
    dataTypesTriggering: a.dataTypesExposed.filter(d => ["pii","credentials","financial"].includes(d)) as DataType[],
    notificationDeadlineDays: 30,
    notificationDeadlineDate: addDays(new Date(a.breachDiscoveredAt), 30),
    tier: isIntentional ? "Intentional ($7,500/record)" : "Unintentional ($2,500/record)",
    notes: [
      `${records.toLocaleString()} records × $${finePerRecord.toLocaleString()}/violation`,
      "AG may also seek injunctive relief",
      "Private right of action: $100-$750 per consumer per incident",
    ],
    mitigationsApplied: mitigations,
  };
}

function calculateNYSHIELD(a: BreachAssessment): RegulationExposure | null {
  const affectsNY = a.affectedUSStates.includes("NY");
  const hasPII = a.dataTypesExposed.some(d => ["pii","credentials","financial"].includes(d));
  if (!affectsNY || !hasPII) return null;

  const records = a.estimatedRecordsAffected || 1;
  const perRecordFine = 20;
  const RESIDENT_CAP = 250_000;
  const minFine = 5_000; // AG civil penalty floor (up to $5,000 per violation)
  // The $20/resident notification penalty (capped at $250k) can fall BELOW the
  // $5k floor for a small breach — e.g. 50 records → $1,000. Floor the ceiling at
  // minFine so the range is never inverted; the old code returned min=5000 >
  // max=1000, a legally-impossible range that was summed into the exposure
  // totals and rendered in the AI narrative. Guarantee min <= likely <= max
  // (same invariant calculateCCPA enforces).
  const calcFine = Math.min(records * perRecordFine, RESIDENT_CAP);
  const maxFine = Math.max(calcFine, minFine);
  const likelyFine = Math.round((minFine + maxFine) / 2);

  return {
    regulation: "NY SHIELD Act",
    jurisdiction: "New York, USA",
    applies: true,
    minFine,
    maxFine,
    likelyFine,
    currency: "USD",
    usdMinFine: minFine,
    usdMaxFine: maxFine,
    usdLikelyFine: likelyFine,
    dataTypesTriggering: a.dataTypesExposed.filter(d => ["pii","credentials","financial"].includes(d)) as DataType[],
    notificationDeadlineDays: 30,
    notificationDeadlineDate: addDays(new Date(a.breachDiscoveredAt), 30),
    notes: [
      `Up to $20/affected NY resident, max $250,000`,
      "AG enforcement — civil penalty up to $5,000 per violation",
    ],
    mitigationsApplied: [],
  };
}

function calculatePIPEDA(a: BreachAssessment): RegulationExposure | null {
  const affectsCA = a.affectedCountries.includes("CA");
  const hasPII = a.dataTypesExposed.some(d => ["pii","financial","credentials"].includes(d));
  if (!affectsCA || !hasPII) return null;

  const maxFineCAD = 100_000;
  const likelyFineCAD = a.hasPriorViolations ? 80_000 : 40_000;

  return {
    regulation: "PIPEDA",
    jurisdiction: "Canada",
    applies: true,
    minFine: 0,
    maxFine: maxFineCAD,
    likelyFine: likelyFineCAD,
    currency: "CAD",
    usdMinFine: 0,
    usdMaxFine: Math.round(maxFineCAD * CAD_TO_USD),
    usdLikelyFine: Math.round(likelyFineCAD * CAD_TO_USD),
    dataTypesTriggering: a.dataTypesExposed.filter(d => ["pii","financial","credentials"].includes(d)) as DataType[],
    notificationDeadlineDays: 1,
    notificationDeadlineDate: addDays(new Date(a.breachDiscoveredAt), 1),
    notes: [
      "Notification to OPC required as soon as feasible",
      "Fines for knowing violation of breach notification requirements",
    ],
    mitigationsApplied: [],
  };
}

function calculateLGPD(a: BreachAssessment): RegulationExposure | null {
  const affectsBR = a.affectedCountries.includes("BR");
  const hasPII = a.dataTypesExposed.some(d => ["pii","phi","financial"].includes(d));
  if (!affectsBR || !hasPII) return null;

  const annualRevenue = parseFloat(a.annualRevenue || "0");
  const maxFinePercent = 0.02;
  const maxFlatBRL = 50_000_000;

  let maxFine = maxFlatBRL;
  if (annualRevenue > 0) {
    const revenueBasedBRL = (annualRevenue / BRL_TO_USD) * maxFinePercent;
    maxFine = Math.min(revenueBasedBRL, maxFlatBRL);
  }

  const likelyFine = Math.round(maxFine * 0.2);

  return {
    regulation: "LGPD",
    jurisdiction: "Brazil",
    applies: true,
    minFine: 0,
    maxFine: Math.round(maxFine),
    likelyFine,
    currency: "BRL",
    usdMinFine: 0,
    usdMaxFine: Math.round(maxFine * BRL_TO_USD),
    usdLikelyFine: Math.round(likelyFine * BRL_TO_USD),
    dataTypesTriggering: a.dataTypesExposed.filter(d => ["pii","phi","financial"].includes(d)) as DataType[],
    notificationDeadlineDays: 2,
    notificationDeadlineDate: addDays(new Date(a.breachDiscoveredAt), 2),
    notes: [
      "2% of Brazilian revenue, up to R$50M per infraction",
      "ANPD (National Data Protection Authority) enforcement",
    ],
    mitigationsApplied: [],
  };
}

function calculatePDPA(a: BreachAssessment): RegulationExposure | null {
  const affectsSG = a.affectedCountries.includes("SG");
  const hasPII = a.dataTypesExposed.some(d => ["pii","financial","credentials"].includes(d));
  if (!affectsSG || !hasPII) return null;

  const maxFineSGD = 1_000_000;
  const likelyFineSGD = a.hasPriorViolations ? 400_000 : 150_000;

  return {
    regulation: "PDPA",
    jurisdiction: "Singapore",
    applies: true,
    minFine: 0,
    maxFine: maxFineSGD,
    likelyFine: likelyFineSGD,
    currency: "SGD",
    usdMinFine: 0,
    usdMaxFine: Math.round(maxFineSGD * SGD_TO_USD),
    usdLikelyFine: Math.round(likelyFineSGD * SGD_TO_USD),
    dataTypesTriggering: a.dataTypesExposed.filter(d => ["pii","financial","credentials"].includes(d)) as DataType[],
    notificationDeadlineDays: 3,
    notificationDeadlineDate: addDays(new Date(a.breachDiscoveredAt), 3),
    notes: [
      "Up to SGD $1M or 10% of annual turnover (whichever is higher) from 2022",
      "PDPC enforcement — mandatory data breach notification",
    ],
    mitigationsApplied: [],
  };
}

function calculateReputationScore(a: BreachAssessment): number {
  let score = 50;

  const severityMap: Record<BreachType, number> = {
    data_exfiltration: -25,
    ransomware: -20,
    insider_threat: -20,
    supply_chain: -18,
    unauthorized_access: -15,
    malware: -12,
    phishing: -8,
    unknown: -10,
  };
  score += severityMap[a.breachType] ?? -10;

  if (a.dataTypesExposed.includes("pii")) score -= 10;
  if (a.dataTypesExposed.includes("phi")) score -= 12;
  if (a.dataTypesExposed.includes("pci")) score -= 10;
  if (a.dataTypesExposed.includes("children_data")) score -= 15;
  if (a.dataTypesExposed.includes("credentials")) score -= 8;

  const records = a.estimatedRecordsAffected;
  if (records > 1_000_000) score -= 20;
  else if (records > 100_000) score -= 15;
  else if (records > 10_000) score -= 10;
  else if (records > 1_000) score -= 5;

  if (a.hasEncryption) score += 8;
  if (a.hasIncidentResponsePlan) score += 6;
  if (a.hasDataBackups) score += 4;
  if (!a.hasPriorViolations) score += 5;

  return Math.max(0, Math.min(100, score));
}

function buildMitigationFactors(a: BreachAssessment): string[] {
  const factors: string[] = [];
  if (a.hasEncryption) factors.push("Data encrypted at rest");
  if (a.hasDataBackups) factors.push("Secure data backups maintained");
  if (a.hasIncidentResponsePlan) factors.push("Documented incident response plan");
  if (!a.hasPriorViolations) factors.push("No prior regulatory violations");
  if (a.breachType === "phishing") factors.push("Breach from social engineering — not direct systems failure");
  return factors;
}

function buildAINarrative(a: BreachAssessment, exposure: CalculatedExposure): string {
  const dataTypesStr = a.dataTypesExposed.length > 0
    ? a.dataTypesExposed.map(d => d.toUpperCase().replace("_", " ")).join(", ")
    : "unclassified data";

  const recordsStr = a.estimatedRecordsAffected > 0
    ? `approximately ${a.estimatedRecordsAffected.toLocaleString()} records`
    : "an undetermined number of records";

  const regulationCount = Object.values(exposure.regulations).filter(r => r.applies).length;
  const regulationsStr = Object.values(exposure.regulations)
    .filter(r => r.applies)
    .map(r => r.regulation)
    .join(", ");

  const likelyStr = `$${exposure.totalLikelyFineUSD.toLocaleString()}`;
  const rangeStr = `$${exposure.totalMinFineUSD.toLocaleString()} to $${exposure.totalMaxFineUSD.toLocaleString()}`;

  let narrative = `This ${a.breachType.replace("_", " ")} breach exposed ${dataTypesStr} affecting ${recordsStr}`;

  if (a.affectedCountries.length > 0) {
    narrative += ` across ${a.affectedCountries.join(", ")}`;
  }

  narrative += `. Based on the data types exposed and affected jurisdictions, this incident triggers ${regulationCount} regulatory framework${regulationCount !== 1 ? "s" : ""} (${regulationsStr}).`;

  narrative += ` Total estimated regulatory exposure ranges from ${rangeStr}, with a likely fine of ${likelyStr}.`;

  if (exposure.mitigationFactors.length > 0) {
    narrative += ` Mitigating factors include: ${exposure.mitigationFactors.join("; ")}.`;
  }

  const deadlines = Object.entries(exposure.notificationDeadlines);
  if (deadlines.length > 0) {
    const earliest = deadlines.sort((a, b) => new Date(a[1]).getTime() - new Date(b[1]).getTime())[0];
    const daysRemaining = Math.ceil((new Date(earliest[1]).getTime() - Date.now()) / (1000 * 60 * 60 * 24));
    if (daysRemaining > 0) {
      narrative += ` The most urgent notification deadline is for ${earliest[0]} in ${daysRemaining} day${daysRemaining !== 1 ? "s" : ""}.`;
    } else {
      narrative += ` WARNING: The ${earliest[0]} notification deadline has passed — late notification increases fine exposure.`;
    }
  }

  if (a.reputationScore < 40) {
    narrative += ` Reputational damage risk is HIGH (score: ${a.reputationScore}/100) — consider proactive public disclosure strategy.`;
  }

  return narrative;
}

// ─── Public API ───────────────────────────────────────────────────────────────

export function calculateBreachExposure(assessment: BreachAssessment): CalculatedExposure {
  const regulations: Record<string, RegulationExposure> = {};

  const gdpr = calculateGDPR(assessment);
  if (gdpr) regulations["GDPR"] = gdpr;

  const hipaa = calculateHIPAA(assessment);
  if (hipaa) regulations["HIPAA"] = hipaa;

  const pci = calculatePCIDSS(assessment);
  if (pci) regulations["PCI-DSS"] = pci;

  const ccpa = calculateCCPA(assessment);
  if (ccpa) regulations["CCPA"] = ccpa;

  const nyshield = calculateNYSHIELD(assessment);
  if (nyshield) regulations["NY_SHIELD"] = nyshield;

  const pipeda = calculatePIPEDA(assessment);
  if (pipeda) regulations["PIPEDA"] = pipeda;

  const lgpd = calculateLGPD(assessment);
  if (lgpd) regulations["LGPD"] = lgpd;

  const pdpa = calculatePDPA(assessment);
  if (pdpa) regulations["PDPA"] = pdpa;

  let totalMin = 0, totalMax = 0, totalLikely = 0;
  const notificationDeadlines: Record<string, string> = {};

  for (const [key, reg] of Object.entries(regulations)) {
    totalMin += reg.usdMinFine;
    totalMax += reg.usdMaxFine;
    totalLikely += reg.usdLikelyFine;
    notificationDeadlines[reg.regulation] = reg.notificationDeadlineDate;
  }

  const mitigationFactors = buildMitigationFactors(assessment);
  const reputationScore = calculateReputationScore(assessment);

  const partialExposure: CalculatedExposure = {
    regulations,
    totalMinFineUSD: totalMin,
    totalMaxFineUSD: totalMax,
    totalLikelyFineUSD: totalLikely,
    reputationScore,
    mitigationFactors,
    aiNarrative: "",
    notificationDeadlines,
  };

  const assessmentWithScore = { ...assessment, reputationScore };
  partialExposure.aiNarrative = buildAINarrative(assessmentWithScore, partialExposure);

  return partialExposure;
}

// ─── Auto-detection from offense ─────────────────────────────────────────────

function detectDataTypesFromText(text: string): { dataTypes: DataType[]; estimatedRecords: number } {
  const dataTypes = new Set<DataType>();
  let estimatedRecords = 0;

  const lower = text.toLowerCase();

  // SSN pattern
  if (/\b\d{3}-\d{2}-\d{4}\b/.test(text) || lower.includes("ssn") || lower.includes("social security")) {
    dataTypes.add("pii");
    const matches = text.match(/\b\d{3}-\d{2}-\d{4}\b/g);
    if (matches) estimatedRecords = Math.max(estimatedRecords, matches.length);
  }

  // Credit card patterns
  if (/\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b/.test(text)
    || lower.includes("credit card") || lower.includes("cardholder") || lower.includes("pan ")) {
    dataTypes.add("pci");
  }

  // Medical / PHI
  if (lower.includes("patient") || lower.includes("diagnosis") || lower.includes("prescription")
    || lower.includes("medical record") || lower.includes("ehr") || lower.includes("hipaa")
    || lower.includes("healthcare") || lower.includes("clinical")) {
    dataTypes.add("phi");
  }

  // Password / credentials
  if (/password|passwd|credential|hash|bcrypt|sha256|md5|ldap|kerberos/i.test(text)) {
    dataTypes.add("credentials");
  }

  // Email addresses (PII indicator)
  const emailMatches = text.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g);
  if (emailMatches && emailMatches.length > 0) {
    dataTypes.add("pii");
    estimatedRecords = Math.max(estimatedRecords, emailMatches.length);
  }

  // Financial data
  if (lower.includes("bank account") || lower.includes("routing number") || lower.includes("wire transfer")
    || lower.includes("financial") || lower.includes("iban") || lower.includes("swift")) {
    dataTypes.add("financial");
  }

  // IP / intellectual property
  if (lower.includes("intellectual property") || lower.includes("trade secret") || lower.includes("proprietary")
    || lower.includes("source code") || lower.includes("blueprint")) {
    dataTypes.add("ip");
  }

  // Government data
  if (lower.includes("classified") || lower.includes("government") || lower.includes("federal")
    || lower.includes("fouo") || lower.includes("noforn")) {
    dataTypes.add("government");
  }

  // Children's data
  if (lower.includes("minor") || lower.includes("children") || lower.includes("coppa") || lower.includes("under 13")) {
    dataTypes.add("children_data");
  }

  // Estimate records from log count references
  const recordMatches = text.match(/(\d[\d,]+)\s+(?:records?|rows?|users?|accounts?|entries)/gi);
  if (recordMatches) {
    for (const match of recordMatches) {
      const num = parseInt(match.replace(/,/g, "").match(/\d+/)![0]);
      if (num > estimatedRecords) estimatedRecords = num;
    }
  }

  return { dataTypes: Array.from(dataTypes), estimatedRecords };
}

export async function createBreachAssessment(offenseId: string, tenantId: string): Promise<BreachAssessment> {
  let offenseData: any = null;
  let combinedText = "";

  try {
    const [offense] = await db
      .select()
      .from(offenses)
      .where(and(eq(offenses.id, offenseId), eq(offenses.tenantId, tenantId)));

    if (offense) {
      offenseData = offense;
      combinedText = [
        offense.description || "",
        offense.category || "",
        offense.severity || "",
      ].join(" ");
    }
  } catch (_) {
    // offense may not exist
  }

  const { dataTypes, estimatedRecords } = detectDataTypesFromText(combinedText);

  // Detect breach type from offense
  let breachType: BreachType = "unknown";
  const lower = combinedText.toLowerCase();
  if (lower.includes("ransomware") || lower.includes("encrypt") && lower.includes("ransom")) {
    breachType = "ransomware";
  } else if (lower.includes("exfil") || lower.includes("data theft") || lower.includes("exfiltrat")) {
    breachType = "data_exfiltration";
  } else if (lower.includes("insider") || lower.includes("employee")) {
    breachType = "insider_threat";
  } else if (lower.includes("phish")) {
    breachType = "phishing";
  } else if (lower.includes("malware") || lower.includes("trojan") || lower.includes("backdoor")) {
    breachType = "malware";
  } else if (lower.includes("supply chain") || lower.includes("third party")) {
    breachType = "supply_chain";
  } else if (lower.includes("unauthorized") || lower.includes("intrusion") || lower.includes("access")) {
    breachType = "unauthorized_access";
  }

  const assessmentName = offenseData
    ? `Breach Assessment — ${offenseData.description?.substring(0, 50) || offenseId}`
    : `Breach Assessment — ${new Date().toISOString().split("T")[0]}`;

  const newAssessment: Omit<BreachAssessment, "createdAt" | "updatedAt"> = {
    id: randomUUID(),
    tenantId,
    offenseId,
    assessmentName,
    status: "draft",
    breachType,
    dataTypesExposed: dataTypes,
    estimatedRecordsAffected: estimatedRecords,
    affectedCountries: [],
    affectedUSStates: [],
    industryVertical: "other",
    hasEncryption: false,
    hasDataBackups: false,
    hasIncidentResponsePlan: false,
    hasPriorViolations: false,
    breachDiscoveredAt: new Date(),
    notificationDeadlines: {},
    regulatoryExposure: {},
    totalMinFine: "0",
    totalMaxFine: "0",
    totalLikelyFine: "0",
    reputationScore: 50,
    mitigationFactors: [],
  };

  const exposure = calculateBreachExposure(newAssessment as BreachAssessment);

  const [created] = await db.insert(breachAssessments).values({
    id: newAssessment.id,
    tenantId,
    offenseId,
    assessmentName,
    status: "draft",
    breachType,
    dataTypesExposed: dataTypes,
    estimatedRecordsAffected: estimatedRecords,
    affectedCountries: [],
    affectedUSStates: [],
    industryVertical: "other",
    hasEncryption: false,
    hasDataBackups: false,
    hasIncidentResponsePlan: false,
    hasPriorViolations: false,
    breachDiscoveredAt: new Date(),
    notificationDeadlines: exposure.notificationDeadlines,
    regulatoryExposure: exposure.regulations,
    totalMinFine: String(exposure.totalMinFineUSD),
    totalMaxFine: String(exposure.totalMaxFineUSD),
    totalLikelyFine: String(exposure.totalLikelyFineUSD),
    reputationScore: exposure.reputationScore,
    mitigationFactors: exposure.mitigationFactors,
    aiNarrative: exposure.aiNarrative,
  }).returning();

  return dbRowToAssessment(created);
}

export async function getBreachAssessments(tenantId: string, limit = 200): Promise<BreachAssessment[]> {
  // Each row carries several jsonb blobs (regulatory exposure per regulation, an
  // AI narrative, notification deadlines), so an unbounded select ships megabytes
  // once a tenant has been running assessments for a while. Newest-first cap.
  const rows = await db
    .select()
    .from(breachAssessments)
    .where(eq(breachAssessments.tenantId, tenantId))
    .orderBy(desc(breachAssessments.createdAt))
    .limit(Math.min(Math.max(limit, 1), 1000));
  return rows.map(dbRowToAssessment);
}

function dbRowToAssessment(row: any): BreachAssessment {
  return {
    id: row.id,
    tenantId: row.tenantId,
    offenseId: row.offenseId || undefined,
    alertId: row.alertId || undefined,
    assessmentName: row.assessmentName,
    status: row.status,
    breachType: row.breachType,
    dataTypesExposed: (row.dataTypesExposed as DataType[]) || [],
    estimatedRecordsAffected: row.estimatedRecordsAffected || 0,
    affectedCountries: (row.affectedCountries as string[]) || [],
    affectedUSStates: (row.affectedUSStates as string[]) || [],
    industryVertical: row.industryVertical,
    annualRevenue: row.annualRevenue || undefined,
    hasEncryption: row.hasEncryption || false,
    hasDataBackups: row.hasDataBackups || false,
    hasIncidentResponsePlan: row.hasIncidentResponsePlan || false,
    hasPriorViolations: row.hasPriorViolations || false,
    breachDiscoveredAt: new Date(row.breachDiscoveredAt),
    breachOccurredAt: row.breachOccurredAt ? new Date(row.breachOccurredAt) : undefined,
    notificationDeadlines: (row.notificationDeadlines as Record<string, string>) || {},
    regulatoryExposure: (row.regulatoryExposure as Record<string, RegulationExposure>) || {},
    totalMinFine: row.totalMinFine || "0",
    totalMaxFine: row.totalMaxFine || "0",
    totalLikelyFine: row.totalLikelyFine || "0",
    reputationScore: row.reputationScore || 50,
    mitigationFactors: (row.mitigationFactors as string[]) || [],
    aiNarrative: row.aiNarrative || undefined,
    createdAt: new Date(row.createdAt),
    updatedAt: new Date(row.updatedAt),
  };
}

// ─── Route Registration ───────────────────────────────────────────────────────

export function registerBreachCalculatorRoutes(app: Express): void {


  // GET /api/breach-assessments
  app.get("/api/breach-assessments", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      await db.execute(sql`
        CREATE TABLE IF NOT EXISTS breach_assessments (
          id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
          tenant_id varchar REFERENCES tenants(id) ON DELETE CASCADE,
          offense_id varchar,
          alert_id varchar,
          assessment_name text NOT NULL,
          status text NOT NULL DEFAULT 'draft',
          breach_type text NOT NULL DEFAULT 'unknown',
          data_types_exposed jsonb DEFAULT '[]',
          estimated_records_affected integer DEFAULT 0,
          affected_countries jsonb DEFAULT '[]',
          affected_us_states jsonb DEFAULT '[]',
          industry_vertical text NOT NULL DEFAULT 'other',
          annual_revenue text,
          has_encryption boolean DEFAULT false,
          has_data_backups boolean DEFAULT false,
          has_incident_response_plan boolean DEFAULT false,
          has_prior_violations boolean DEFAULT false,
          breach_discovered_at timestamp DEFAULT now(),
          breach_occurred_at timestamp,
          notification_deadlines jsonb DEFAULT '{}',
          regulatory_exposure jsonb DEFAULT '{}',
          total_min_fine text DEFAULT '0',
          total_max_fine text DEFAULT '0',
          total_likely_fine text DEFAULT '0',
          reputation_score integer DEFAULT 50,
          mitigation_factors jsonb DEFAULT '[]',
          ai_narrative text,
          created_at timestamp DEFAULT now(),
          updated_at timestamp DEFAULT now()
        )
      `);
    // A `pgTable` declared HERE rather than in shared/schema.ts is invisible to
    // `drizzle-kit push`, which only reads shared/schema.ts. Its `index(...)`
    // clauses are therefore decorative: nothing ever applies them, and the
    // declaration reads as a promise the database never made. Measured across
    // server/*.ts, 21 of 50 such indexes did not exist in a live database.
    // Created explicitly here, in the same DDL that creates the table.
    for (const ddl of [
      `CREATE INDEX IF NOT EXISTS idx_breach_assessments_tenant ON breach_assessments(tenant_id)`,
      `CREATE INDEX IF NOT EXISTS idx_breach_assessments_status ON breach_assessments(status)`,
    ]) {
      await db.execute(sql.raw(ddl)).catch(() => {});
    }

      const tenantId = (req as any).tenantId;
      if (!tenantId) return res.status(400).json({ error: "No tenant ID" });
      const assessments = await getBreachAssessments(tenantId);
      res.json(assessments);
    } catch (err: any) {
      breachLog.error(`GET /api/breach-assessments failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // POST /api/breach-assessments

  app.post("/api/breach-assessments", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      if (!tenantId) return res.status(400).json({ error: "No tenant ID" });

      const body = req.body;
      const id = randomUUID();

      const assessmentInput: BreachAssessment = {
        id,
        tenantId,
        offenseId: body.offenseId,
        alertId: body.alertId,
        assessmentName: body.assessmentName || `Breach Assessment — ${new Date().toISOString().split("T")[0]}`,
        status: body.status || "draft",
        breachType: body.breachType || "unknown",
        dataTypesExposed: body.dataTypesExposed || [],
        // Clamp to a non-negative integer: a negative count flips fine ranges negative
        // and breaks the min ≤ likely ≤ max invariant across every regulation.
        estimatedRecordsAffected: Math.max(0, Math.trunc(Number(body.estimatedRecordsAffected) || 0)),
        affectedCountries: body.affectedCountries || [],
        affectedUSStates: body.affectedUSStates || [],
        industryVertical: body.industryVertical || "other",
        annualRevenue: body.annualRevenue,
        hasEncryption: body.hasEncryption || false,
        hasDataBackups: body.hasDataBackups || false,
        hasIncidentResponsePlan: body.hasIncidentResponsePlan || false,
        hasPriorViolations: body.hasPriorViolations || false,
        breachDiscoveredAt: body.breachDiscoveredAt ? new Date(body.breachDiscoveredAt) : new Date(),
        breachOccurredAt: body.breachOccurredAt ? new Date(body.breachOccurredAt) : undefined,
        notificationDeadlines: {},
        regulatoryExposure: {},
        totalMinFine: "0",
        totalMaxFine: "0",
        totalLikelyFine: "0",
        reputationScore: 50,
        mitigationFactors: [],
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const exposure = calculateBreachExposure(assessmentInput);

      const [created] = await db.insert(breachAssessments).values({
        id,
        tenantId,
        offenseId: assessmentInput.offenseId,
        alertId: assessmentInput.alertId,
        assessmentName: assessmentInput.assessmentName,
        status: assessmentInput.status,
        breachType: assessmentInput.breachType,
        dataTypesExposed: assessmentInput.dataTypesExposed,
        estimatedRecordsAffected: assessmentInput.estimatedRecordsAffected,
        affectedCountries: assessmentInput.affectedCountries,
        affectedUSStates: assessmentInput.affectedUSStates,
        industryVertical: assessmentInput.industryVertical,
        annualRevenue: assessmentInput.annualRevenue,
        hasEncryption: assessmentInput.hasEncryption,
        hasDataBackups: assessmentInput.hasDataBackups,
        hasIncidentResponsePlan: assessmentInput.hasIncidentResponsePlan,
        hasPriorViolations: assessmentInput.hasPriorViolations,
        breachDiscoveredAt: assessmentInput.breachDiscoveredAt,
        breachOccurredAt: assessmentInput.breachOccurredAt,
        notificationDeadlines: exposure.notificationDeadlines,
        regulatoryExposure: exposure.regulations,
        totalMinFine: String(exposure.totalMinFineUSD),
        totalMaxFine: String(exposure.totalMaxFineUSD),
        totalLikelyFine: String(exposure.totalLikelyFineUSD),
        reputationScore: exposure.reputationScore,
        mitigationFactors: exposure.mitigationFactors,
        aiNarrative: exposure.aiNarrative,
      }).returning();

      res.json({ ...dbRowToAssessment(created), exposure });
    } catch (err: any) {
      breachLog.error(`POST /api/breach-assessments failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // GET /api/breach-assessments/:id
  app.get("/api/breach-assessments/:id", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      if (!tenantId) return res.status(400).json({ error: "No tenant ID" });
      const [row] = await db
        .select()
        .from(breachAssessments)
        .where(and(eq(breachAssessments.id, req.params.id), eq(breachAssessments.tenantId, tenantId)));
      if (!row) return res.status(404).json({ error: "Not found" });
      const assessment = dbRowToAssessment(row);
      const exposure = calculateBreachExposure(assessment);
      res.json({ ...assessment, exposure });
    } catch (err: any) {
      breachLog.error(`GET /api/breach-assessments/:id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // PATCH /api/breach-assessments/:id

  app.patch("/api/breach-assessments/:id", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const body = req.body;

      const [existing] = await db
        .select()
        .from(breachAssessments)
        .where(and(eq(breachAssessments.id, req.params.id), eq(breachAssessments.tenantId, tenantId)));
      if (!existing) return res.status(404).json({ error: "Not found" });

      const merged = { ...dbRowToAssessment(existing), ...body };
      merged.breachDiscoveredAt = new Date(merged.breachDiscoveredAt);
      if (merged.breachOccurredAt) merged.breachOccurredAt = new Date(merged.breachOccurredAt);
      // Clamp like the POST path: a negative record count flips statutory fine ranges
      // negative and breaks the min ≤ likely ≤ max invariant (e.g. CCPA
      // 2500 × -1e6 → minFine > maxFine), which then persists and sums into totals.
      merged.estimatedRecordsAffected = Math.max(0, Math.trunc(Number(merged.estimatedRecordsAffected) || 0));

      const exposure = calculateBreachExposure(merged);

      const updateData: any = {
        assessmentName: merged.assessmentName,
        status: merged.status,
        breachType: merged.breachType,
        dataTypesExposed: merged.dataTypesExposed,
        estimatedRecordsAffected: merged.estimatedRecordsAffected,
        affectedCountries: merged.affectedCountries,
        affectedUSStates: merged.affectedUSStates,
        industryVertical: merged.industryVertical,
        annualRevenue: merged.annualRevenue,
        hasEncryption: merged.hasEncryption,
        hasDataBackups: merged.hasDataBackups,
        hasIncidentResponsePlan: merged.hasIncidentResponsePlan,
        hasPriorViolations: merged.hasPriorViolations,
        breachDiscoveredAt: merged.breachDiscoveredAt,
        breachOccurredAt: merged.breachOccurredAt,
        notificationDeadlines: exposure.notificationDeadlines,
        regulatoryExposure: exposure.regulations,
        totalMinFine: String(exposure.totalMinFineUSD),
        totalMaxFine: String(exposure.totalMaxFineUSD),
        totalLikelyFine: String(exposure.totalLikelyFineUSD),
        reputationScore: exposure.reputationScore,
        mitigationFactors: exposure.mitigationFactors,
        aiNarrative: exposure.aiNarrative,
        updatedAt: new Date(),
      };

      const [updated] = await db
        .update(breachAssessments)
        .set(updateData)
        .where(and(eq(breachAssessments.id, req.params.id), eq(breachAssessments.tenantId, tenantId)))
        .returning();

      res.json({ ...dbRowToAssessment(updated), exposure });
    } catch (err: any) {
      breachLog.error(`PATCH /api/breach-assessments/:id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // POST /api/breach-assessments/:id/recalculate

  app.post("/api/breach-assessments/:id/recalculate", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const [row] = await db
        .select()
        .from(breachAssessments)
        .where(and(eq(breachAssessments.id, req.params.id), eq(breachAssessments.tenantId, tenantId)));
      if (!row) return res.status(404).json({ error: "Not found" });

      const assessment = dbRowToAssessment(row);
      const exposure = calculateBreachExposure(assessment);

      await db.update(breachAssessments).set({
        notificationDeadlines: exposure.notificationDeadlines,
        regulatoryExposure: exposure.regulations,
        totalMinFine: String(exposure.totalMinFineUSD),
        totalMaxFine: String(exposure.totalMaxFineUSD),
        totalLikelyFine: String(exposure.totalLikelyFineUSD),
        reputationScore: exposure.reputationScore,
        mitigationFactors: exposure.mitigationFactors,
        aiNarrative: exposure.aiNarrative,
        updatedAt: new Date(),
      }).where(and(eq(breachAssessments.id, req.params.id), eq(breachAssessments.tenantId, tenantId)));

      res.json(exposure);
    } catch (err: any) {
      breachLog.error(`POST /api/breach-assessments/:id/recalculate failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // POST /api/breach-assessments/auto-detect/:offenseId

  app.post("/api/breach-assessments/auto-detect/:offenseId", isAuthenticated, requireAnalyst, enforceTenantIsolation, async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      if (!tenantId) return res.status(400).json({ error: "No tenant ID" });
      // An assessment used to be created — and stored — for an offense that did not exist.
      if (!(await ownedRowExists("offenses", req.params.offenseId, tenantId))) return res.status(404).json({ error: "Offense not found" });
      const assessment = await createBreachAssessment(req.params.offenseId, tenantId);
      const exposure = calculateBreachExposure(assessment);
      res.json({ ...assessment, exposure });
    } catch (err: any) {
      breachLog.error(`POST /api/breach-assessments/auto-detect/:offenseId failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      res.status(500).json({ error: "Internal server error" });
    }
  });
}
