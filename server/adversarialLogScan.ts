/**
 * The ingest side of adversarialLog.ts: look at one stored log, and raise the
 * alert when something in it was written to be misread.
 *
 * Called per log from the correlation flush, beside the honey-token scan. The
 * check is synchronous and cheap (one prefilter regex for the great majority
 * of lines); only a finding does any work, and that work is asynchronous and
 * can never fail ingest.
 */
import { db } from "./db";
import { alerts } from "@shared/schema";
import { createChildLogger } from "./logger";
import { findAdversarialText, adversarialAlert, shouldReportAdversarial, type AdversarialFinding } from "./adversarialLog";

const log = createChildLogger("adversarial-log");

/** Sources whose lines ARE analyst or model text, where a "note to the reader" is the content and not an attack on it. */
const READER_TEXT_CATEGORY = /^(ai[_-]?platform|case|ticket|audit|chat)/i;

export function scanLogForAdversarialText(entry: any): AdversarialFinding[] {
  const tenantId = entry?.tenantId;
  const message = entry?.message;
  if (!tenantId || typeof message !== "string") return [];
  let findings = findAdversarialText(message);
  if (findings.length === 0) return [];
  if (READER_TEXT_CATEGORY.test(String(entry.category ?? ""))) findings = findings.filter((f) => f.kind !== "note_to_reader");
  if (findings.length === 0) return [];
  const source = String(entry.source || entry.sourceIp || "unknown");
  if (!shouldReportAdversarial(tenantId, source, findings.map((f) => f.kind))) return findings;
  const a = adversarialAlert({ source, sourceIp: entry.sourceIp ?? null, findings });
  db.insert(alerts).values({
    tenantId,
    title: a.title,
    description: a.description,
    severity: a.severity,
    category: "other",
    status: "new",
    iocs: { adversarialLog: true, kinds: [...new Set(findings.map((f) => f.kind))], source, sourceIp: entry.sourceIp ?? null, logId: entry.id ?? null, findings },
    threatScore: a.severity === "high" ? 7.0 : 5.0,
  } as any).catch((err: any) => { log.warn(`could not raise the log-integrity alert: ${err?.message ?? String(err)}`); });
  return findings;
}
