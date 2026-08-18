/**
 * ExSIEM Forensic Evidence Bundle Exporter
 *
 * Produces a tamper-proof, cryptographically signed evidence bundle suitable
 * for regulatory submissions and legal/IR proceedings.
 *
 * No external npm dependencies — Node.js built-ins only (crypto, zlib, fs,
 * path, os).
 *
 * #StumpIndustriesLLC;)
 */

import crypto from "crypto";
import os from "os";
import { db } from "./db";
import { createChildLogger } from "./logger";
import { eq, and, inArray, or, desc } from "drizzle-orm";
import {
  offenses,
  offenseArtifacts,
  offenseActivities,
  offenseNotes,
  alerts,
  aiInsights,
  iocEntries,
} from "@shared/schema";

const log = createChildLogger("forensicExporter");

// ─── Public interfaces ────────────────────────────────────────────────────────

export interface ForensicBundle {
  bundleId: string;
  offenseId: string;
  tenantId: string;
  createdAt: string;
  createdBy: string;
  evidenceHash: string;     // SHA-256 of the full evidence JSON
  signatureB64: string;     // HMAC-SHA256 of the canonical envelope (bundleSignaturePayload)
  hashChain: HashChainEntry[];
  manifest: ManifestEntry[];
  manifestSignatureB64: string; // HMAC-SHA256 countersignature over signatureB64 + the
                                // COMPLETE manifest (see manifestSignaturePayload)
  generatedOnHost: string;  // hostname captured at export; signed + rendered so the
                            // HTML report is a deterministic function of signed data
}

export interface HashChainEntry {
  seq: number;
  itemType: string;         // offense | artifact | alert | insight | ioc | activity | note
  itemId: string;
  dataHash: string;         // SHA-256 of item JSON
  chainHash: string;        // SHA-256(prevChainHash + dataHash)
  timestamp: string;
}

export interface ManifestEntry {
  filename: string;
  description: string;
  sizeBytes: number;
  sha256: string;
}

export interface ForensicExportOptions {
  includeAlerts?: boolean;
  includeAiInsights?: boolean;
  includeActivities?: boolean;
  includeIocMatches?: boolean;
  redactPii?: boolean;
  exportFormat?: "json" | "html" | "both";
}

// ─── Internal types ───────────────────────────────────────────────────────────

interface EvidencePayload {
  offense: Record<string, unknown>;
  artifacts: Record<string, unknown>[];
  activities: Record<string, unknown>[];
  notes: Record<string, unknown>[];
  alerts: Record<string, unknown>[];
  aiInsights: Record<string, unknown>[];
  // True when more than the 50-insight cap of RELEVANT AI insights existed and were
  // omitted from the bundle. Part of the signed evidence so a legal/IR artifact never
  // silently presents a partial AI-analysis set as complete.
  aiInsightsTruncated: boolean;
  iocMatches: Record<string, unknown>[];
}

// ─── Crypto helpers ───────────────────────────────────────────────────────────

const GENESIS = crypto.createHash("sha256").update("EXSIEM-FORENSIC-GENESIS").digest("hex");
const _rawSignKey = process.env.FIELD_ENCRYPTION_KEY ?? process.env.SESSION_SECRET;
if (!_rawSignKey) throw new Error("FIELD_ENCRYPTION_KEY or SESSION_SECRET must be configured for forensic HMAC signing");
const SIGN_KEY: string = _rawSignKey;

function sha256(data: string): string {
  return crypto.createHash("sha256").update(data, "utf8").digest("hex");
}

function hmacSha256B64(data: string): string {
  return crypto.createHmac("sha256", SIGN_KEY).update(data, "utf8").digest("base64");
}

// The HMAC must bind the WHOLE bundle envelope, not just the evidence hash.
// Previously only `evidenceHash` was signed, so a recipient could edit the
// chain-of-custody timeline, the "Created By" attribution, or the timestamps
// (recomputing chainHashes from GENESIS needs no key) and still pass verification
// — forging custody/attribution on a legal/IR artifact. Canonical, order-fixed
// serialization so sign and verify agree byte-for-byte.
//
// `bundleId` and `generatedOnHost` are bound too: the HTML report renders both
// (and nothing else non-deterministic), so signing them makes the report a pure
// function of signed data — which is what lets the verifier regenerate the HTML
// and compare, bringing the human-readable report inside the HMAC boundary. Both
// are HTML-independent (the report embeds the signature, so the signature must
// not depend on the report's own bytes), so there is no signing circularity.
function bundleSignaturePayload(f: {
  evidenceHash: string; hashChain: unknown; createdBy: string;
  createdAt: string; offenseId: string; tenantId: string;
  bundleId: string; generatedOnHost: string;
}): string {
  return sha256(JSON.stringify({
    evidenceHash: f.evidenceHash,
    hashChain: f.hashChain ?? [],
    createdBy: f.createdBy ?? "",
    createdAt: f.createdAt ?? "",
    offenseId: f.offenseId ?? "",
    tenantId: f.tenantId ?? "",
    bundleId: f.bundleId ?? "",
    generatedOnHost: f.generatedOnHost ?? "",
  }));
}

// The manifest — the list of every file this bundle ships and its SHA-256 — was
// signed by nothing. It is appended after `signatureB64` is computed (the HTML
// report's entry cannot exist any earlier: the report embeds that signature), and
// nothing sealed it afterwards, so every hash in it was an attacker-editable number.
// Measured against the pre-countersignature exporter: rewriting the evidence entry's
// sha256, and replacing the whole manifest with [], BOTH returned valid:true.
//
// The recipient carries the loss. The manifest is the only tamper check this bundle's
// own printed instructions ask for — "hash this file and compare it against its
// manifest entry" — so an attacker who rewrites report_*.html and rewrites that
// entry's sha256/sizeBytes to match hands an analyst or a court a rewritten narrative
// that passes the exact procedure the artifact told them to run. (The automated
// verifier separately regenerates the report from signed data and did catch that one
// edit — but only for someone holding this code and the signing key, and
// verifyBundleIntegrity has no production caller. It is not the check the recipient
// was given.)
//
// The manifest cannot simply move into `bundleSignaturePayload`: it carries
// sha256(report_*.html), and the report embeds `signatureB64`, so one signature over
// both would have to exist before the bytes it signs. Hence a countersignature,
// computed after the report is rendered and CHAINED to the envelope signature.
// Chaining (rather than signing the manifest alone) is what stops a cut-and-paste: a
// manifest + countersignature lifted from another bundle signed with the same key
// would otherwise verify here, letting bundle A's evidence ship under bundle B's list
// of files. Binding signatureB64 transitively binds the whole envelope with it.
//
// Round-trip safety (the same trap that made buildHtmlReport render Dates two ways):
// every manifest field is a string or a small integer, so JSON.stringify of the array
// built at export and of the array re-parsed from the bundle JSON are byte-identical.
function manifestSignaturePayload(f: { signatureB64: string; manifest: unknown }): string {
  return sha256(JSON.stringify({
    signatureB64: f.signatureB64 ?? "",
    manifest: f.manifest ?? [],
  }));
}

// ─── Shipped-artifact naming ──────────────────────────────────────────────────

/**
 * The single place a shipped forensic artifact gets its filename.
 *
 * The manifest used to name its two entries `evidence_<offenseId>.json` and
 * `report_<offenseId>.html` while the download route delivered
 * `forensic_<offenseId>_<ts>.json` / `.html`. Neither name existed on the
 * recipient's disk under the other's spelling, so the chain-of-custody procedure
 * the report itself prints — "hash this file and compare it against its manifest
 * entry (filename report_ + offense id + .html)" — named a file the recipient did
 * not have, and the manifest listed hashes for two files nothing ever produced.
 * For an artifact whose only purpose is to be independently re-verified by an
 * analyst, a regulator or opposing counsel, verification instructions that cannot
 * be followed are the failure: the recipient either gives up or concludes the
 * bundle is incomplete. `verifyBundleIntegrity`'s own manifest lookup keyed on the
 * same never-shipped names, so its step-5 hash comparison only ever matched
 * because it built and checked both sides itself.
 *
 * Manifest, printed instructions, verifier and download route now all read their
 * names from here. `offenseId` and `createdAt` are both inside
 * `bundleSignaturePayload`, so the expected filenames are pinned by the envelope
 * signature — a recipient cannot be steered to a different entry by editing them.
 */
export function forensicArtifactNames(offenseId: string, createdAt: string): {
  baseFilename: string;
  evidenceFile: string;
  reportFile: string;
  bothFile: string;
} {
  // Defang the id before it reaches a Content-Disposition header. In practice a
  // CRLF/quote-bearing id never gets here (collectEvidence looks the offense up
  // tenant-scoped and throws first, and real ids are UUIDs), but the safety
  // shouldn't rely on that lookup — defang like the other download routes.
  const safeOffenseId = String(offenseId).replace(/[^a-zA-Z0-9._-]/g, "_");
  // "2026-08-18T02:14:33.000Z" -> "2026-08-18T02-14-33". Read from the bundle's own
  // signed createdAt, not a fresh clock read: the route used to call new Date() a few
  // milliseconds after assembly, which would make the delivered name unreproducible
  // from the bundle even once both sides agreed on the format.
  const ts = String(createdAt).replace(/[:.]/g, "-").slice(0, 19);
  const baseFilename = `forensic_${safeOffenseId}_${ts}`;
  return {
    baseFilename,
    evidenceFile: `${baseFilename}.json`,
    reportFile: `${baseFilename}.html`,
    // The "both" transport envelope carries the other two inside it, so it cannot be
    // listed in the manifest it contains; it names them in its own body instead.
    bothFile: `${baseFilename}_both.json`,
  };
}

// ─── PII redaction ────────────────────────────────────────────────────────────

const EMAIL_RE = /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g;
// Conservative full-name pattern: two or more capitalised words separated by a space
const NAME_RE = /\b([A-Z][a-z]{1,30})(?: [A-Z][a-z]{1,30}){1,3}\b/g;

function redactPii(value: unknown): unknown {
  if (typeof value === "string") {
    return value
      .replace(EMAIL_RE, (m) => `[REDACTED:${sha256(m).slice(0, 8)}]`)
      .replace(NAME_RE, (m) => `[REDACTED:${sha256(m).slice(0, 8)}]`);
  }
  if (Array.isArray(value)) {
    return value.map(redactPii);
  }
  // Preserve Date instances: Object.entries(date) is [] so the generic object
  // branch below would turn every timestamp into {}, destroying createdAt /
  // firstSeen / resolvedAt in the exported (and hashed) evidence bundle.
  if (value instanceof Date) {
    return value;
  }
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, redactPii(v)])
    );
  }
  return value;
}

function maybeRedact(data: unknown, redact: boolean): unknown {
  return redact ? redactPii(data) : data;
}

// ─── Hash chain builder ───────────────────────────────────────────────────────

interface ChainState {
  entries: HashChainEntry[];
  prev: string;
  seq: number;
}

function initChain(): ChainState {
  return { entries: [], prev: GENESIS, seq: 0 };
}

function addToChain(
  chain: ChainState,
  itemType: string,
  itemId: string,
  itemData: unknown
): void {
  const dataHash = sha256(JSON.stringify(itemData));
  const chainHash = sha256(chain.prev + dataHash);
  chain.entries.push({
    seq: chain.seq++,
    itemType,
    itemId,
    dataHash,
    chainHash,
    timestamp: new Date().toISOString(),
  });
  chain.prev = chainHash;
}

// ─── Data collection ──────────────────────────────────────────────────────────

async function collectEvidence(
  offenseId: string,
  tenantId: string,
  opts: Required<ForensicExportOptions>
): Promise<EvidencePayload> {
  // 1. Offense
  const [offense] = await db
    .select()
    .from(offenses)
    .where(and(eq(offenses.id, offenseId), eq(offenses.tenantId, tenantId)));

  if (!offense) {
    throw new Error(`Offense ${offenseId} not found for tenant ${tenantId}`);
  }

  // 2. Artifacts
  const artifacts = await db
    .select()
    .from(offenseArtifacts)
    .where(and(eq(offenseArtifacts.offenseId, offenseId), eq(offenseArtifacts.tenantId, tenantId)));

  // 3. Activities
  const activities = opts.includeActivities
    ? await db
        .select()
        .from(offenseActivities)
        // offense_activities has no tenant column; it is scoped by the globally-
        // unique offenseId, and the offense itself is tenant-verified above (throws
        // if not owned), so this cannot reach another tenant's rows.
        .where(eq(offenseActivities.offenseId, offenseId))
    : [];

  // 4. Notes — scoped to both offenseId and tenantId
  const notes = await db
    .select()
    .from(offenseNotes)
    .where(and(eq(offenseNotes.offenseId, offenseId), eq(offenseNotes.tenantId, tenantId)));

  // 5. Alerts linked to this offense (or whose IOCs overlap with artifact values)
  let relatedAlerts: Record<string, unknown>[] = [];
  if (opts.includeAlerts) {
    relatedAlerts = await db
      .select()
      .from(alerts)
      .where(
        and(
          eq(alerts.tenantId, tenantId),
          eq(alerts.offenseId, offenseId)
        )
      ) as Record<string, unknown>[];
  }

  // Artifact values for this offense — used to relevance-filter both IOC matches
  // and AI insights below so nothing unrelated to the offense enters the bundle.
  const artifactValues: string[] = (artifacts as Array<{ value?: string | null }>)
    .map((a) => a.value ?? "")
    .filter((v) => v.length > 0);

  // 6. AI insights. The ai_insights table has NO offense FK, so a plain
  // tenant-scoped fetch would fold up to 50 UNRELATED tenant-internal analyses
  // into a bundle that gets handed to regulators / outside counsel / customers —
  // over-disclosure past the incident's scope, and it pollutes the chain-of-
  // custody hash chain with non-evidence. Only include insights that actually
  // reference THIS offense (by id) or one of its artifact/IOC values.
  let insights: Record<string, unknown>[] = [];
  let aiInsightsTruncated = false;
  if (opts.includeAiInsights) {
    // Order the candidate window deterministically (most-recent first) so the same
    // offense exports the same insight set — required for a signed artifact whose HMAC
    // must re-derive identically on verify. Without orderBy the 500-row window was
    // arbitrary, so which insights survived the relevance filter varied run-to-run.
    const candidates = await db
      .select()
      .from(aiInsights)
      .where(eq(aiInsights.tenantId, tenantId))
      .orderBy(desc(aiInsights.createdAt))
      .limit(500) as Record<string, unknown>[];
    const needles = [offenseId, ...artifactValues].map((s) => String(s).toLowerCase()).filter(Boolean);
    const relevant = candidates.filter((ins) => {
      const hay = `${ins.title ?? ""} ${ins.description ?? ""}`.toLowerCase();
      return needles.some((n) => hay.includes(n));
    });
    insights = relevant.slice(0, 50);
    // Honesty flag (mirrors the backup path's truncatedTables): >50 relevant insights
    // were omitted, or the 500-candidate scan itself was saturated so relevant insights
    // could exist beyond the window. Either way the AI-analysis set is not complete.
    aiInsightsTruncated = relevant.length > 50 || candidates.length >= 500;
  }

  // 7. IOC entries whose values match any artifact value collected above
  let iocMatches: Record<string, unknown>[] = [];
  if (opts.includeIocMatches && artifacts.length > 0) {
    if (artifactValues.length > 0) {
      iocMatches = await db
        .select()
        .from(iocEntries)
        .where(
          and(
            eq(iocEntries.tenantId, tenantId),
            inArray(iocEntries.value, artifactValues)
          )
        ) as Record<string, unknown>[];
    }
  }

  return {
    offense: offense as unknown as Record<string, unknown>,
    artifacts: artifacts as unknown as Record<string, unknown>[],
    activities: activities as unknown as Record<string, unknown>[],
    notes: notes as unknown as Record<string, unknown>[],
    alerts: relatedAlerts,
    aiInsights: insights,
    aiInsightsTruncated,
    iocMatches,
  };
}

// ─── HTML report generator ────────────────────────────────────────────────────

function esc(v: unknown): string {
  return String(v ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function row(...cells: unknown[]): string {
  return `<tr>${cells.map((c) => `<td>${esc(c)}</td>`).join("")}</tr>`;
}

function sectionHeader(title: string): string {
  return `<h2 class="section-title">${esc(title)}</h2>`;
}

// What the report is allowed to read. The report embeds `signatureB64`, so its bytes
// exist only after the envelope is sealed — which means the manifest entry for
// report_*.html and the countersignature over the manifest are both derived FROM this
// function's output. Rendering either here would close a signing cycle, so they are
// excluded at the type level: a later edit that tries to print the manifest in the
// report fails to compile instead of quietly unsealing the bundle.
type ReportableBundle = Omit<ForensicBundle, "manifest" | "manifestSignatureB64">;

function buildHtmlReport(
  evidence: EvidencePayload,
  bundle: ReportableBundle
): string {
  const offense = evidence.offense;

  // Build a unified, sorted timeline from activities + notes + alerts
  interface TimelineEvent {
    ts: string;
    type: string;
    detail: string;
    actor: string;
  }
  const timeline: TimelineEvent[] = [];

  // createdAt columns come back as Date objects; String(Date) yields the JS
  // toString form ("Tue Jul 07 2026 …") which sorts lexicographically by
  // weekday name, scrambling the chain-of-custody order. Normalize to ISO-8601,
  // which sorts chronologically and displays cleanly.
  const toIso = (v: unknown): string => {
    if (v === null || v === undefined || v === "") return "";
    const d = new Date(v as any);
    return isNaN(d.getTime()) ? "" : d.toISOString();
  };

  for (const a of evidence.activities) {
    timeline.push({
      ts: toIso(a.createdAt),
      type: String(a.activityType ?? "activity"),
      detail: String(a.description ?? ""),
      actor: String(a.userId ?? "system"),
    });
  }
  for (const n of evidence.notes) {
    timeline.push({
      ts: toIso(n.createdAt),
      type: `note:${n.noteType ?? "general"}`,
      // Do NOT esc() here: every timeline cell is HTML-escaped once by row()/esc()
      // at render. Pre-escaping made note evidence double-escaped ("Ops &amp; IR" →
      // "Ops &amp;amp; IR") in the signed chain-of-custody bundle, and slicing AFTER
      // escaping could cut an entity mid-sequence. Slice the raw text; row() escapes.
      detail: `[${n.title ?? ""}] ${n.content ?? ""}`.slice(0, 200),
      actor: String(n.authorId ?? "unknown"),
    });
  }
  for (const al of evidence.alerts) {
    timeline.push({
      ts: toIso(al.createdAt),
      type: `alert:${al.severity ?? "?"}`,
      detail: String(al.title ?? ""),
      actor: "system",
    });
  }
  timeline.sort((a, b) => {
    // Rows with no/invalid timestamp (toIso -> "") sort to the END, not the top.
    // An empty string is lexicographically below every ISO-8601 value, so the old
    // comparator hoisted timestamp-less evidence above the genuinely-earliest
    // events, misrepresenting the chain-of-custody order.
    if (!a.ts && !b.ts) return 0;
    if (!a.ts) return 1;
    if (!b.ts) return -1;
    return a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0;
  });

  const severityColour: Record<string, string> = {
    critical: "#c0392b",
    high: "#e67e22",
    medium: "#f39c12",
    low: "#27ae60",
    informational: "#2980b9",
  };
  const offSev = String(offense.severity ?? "low");
  const sevColor = severityColour[offSev] ?? "#555";

  // The names the manifest gives the two shipped artifacts, and the names the export
  // route delivers them under — one function, so the recipe printed below points at
  // files the recipient actually has. Derived from bundle.offenseId + bundle.createdAt,
  // both of which are signed and neither of which depends on this report's own bytes,
  // so printing them keeps the report a deterministic function of signed data (the
  // property verifyBundleIntegrity's regeneration step relies on).
  const names = forensicArtifactNames(bundle.offenseId, bundle.createdAt);

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ExSIEM Forensic Bundle — ${esc(bundle.bundleId)}</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'Segoe UI', Arial, sans-serif; font-size: 13px; background: #f4f6f9; color: #333; }
    .page { max-width: 1100px; margin: 0 auto; padding: 24px; }
    header { background: #0d1b2a; color: #e0e6f0; padding: 24px 32px; border-radius: 6px 6px 0 0; }
    header .logo { font-size: 22px; font-weight: 700; letter-spacing: 2px; color: #4fc3f7; }
    header .sub { font-size: 11px; color: #90a4ae; margin-top: 4px; }
    .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; background: #fff; border: 1px solid #dde2ea; border-top: none; padding: 16px 24px; }
    .meta-item { display: flex; flex-direction: column; }
    .meta-label { font-size: 10px; text-transform: uppercase; color: #888; margin-bottom: 2px; }
    .meta-value { font-size: 13px; font-weight: 600; word-break: break-all; }
    .severity-badge { display: inline-block; padding: 2px 10px; border-radius: 10px; font-size: 11px; font-weight: 700; color: #fff; background: ${sevColor}; }
    .section-title { font-size: 15px; font-weight: 700; color: #0d1b2a; border-left: 4px solid #4fc3f7; padding-left: 10px; margin: 24px 0 10px; }
    table { width: 100%; border-collapse: collapse; background: #fff; border-radius: 4px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,.08); margin-bottom: 4px; }
    th { background: #e8edf4; text-align: left; padding: 8px 10px; font-size: 11px; text-transform: uppercase; color: #555; }
    td { padding: 7px 10px; border-top: 1px solid #f0f2f6; font-size: 12px; vertical-align: top; word-break: break-all; }
    tr:hover td { background: #f7f9fc; }
    .mono { font-family: 'Consolas', 'Courier New', monospace; font-size: 11px; color: #444; }
    .hash { font-family: monospace; font-size: 10px; color: #888; }
    .card { background: #fff; border: 1px solid #dde2ea; border-radius: 6px; padding: 16px 20px; margin-bottom: 12px; box-shadow: 0 1px 3px rgba(0,0,0,.06); }
    .card h3 { font-size: 13px; font-weight: 700; margin-bottom: 6px; }
    .card p { font-size: 12px; color: #555; line-height: 1.6; }
    .sig-box { background: #1a2535; color: #a8d8ea; font-family: monospace; font-size: 11px; padding: 14px 18px; border-radius: 4px; margin-top: 8px; word-break: break-all; line-height: 1.7; }
    footer { text-align: center; padding: 20px; font-size: 11px; color: #999; margin-top: 16px; }
    .tag { display: inline-block; background: #e3f2fd; color: #1565c0; border-radius: 3px; padding: 1px 6px; font-size: 10px; margin-right: 3px; }
    .ok { color: #27ae60; font-weight: 700; }
    .warn { color: #e67e22; font-weight: 700; }
  </style>
</head>
<body>
<div class="page">
  <header>
    <div class="logo">&#9632; ExSIEM</div>
    <div class="sub">Forensic Evidence Bundle &mdash; Chain of Custody Report</div>
    <div style="margin-top:12px; font-size:14px; font-weight:600;">${esc(offense.title ?? "Untitled Offense")}</div>
    <div style="margin-top:4px; font-size:11px; color:#90a4ae;">Bundle ID: ${esc(bundle.bundleId)}</div>
  </header>

  <div class="meta-grid">
    <div class="meta-item"><span class="meta-label">Bundle ID</span><span class="meta-value mono">${esc(bundle.bundleId)}</span></div>
    <div class="meta-item"><span class="meta-label">Offense ID</span><span class="meta-value mono">${esc(bundle.offenseId)}</span></div>
    <div class="meta-item"><span class="meta-label">Tenant</span><span class="meta-value">${esc(bundle.tenantId)}</span></div>
    <div class="meta-item"><span class="meta-label">Severity</span><span class="meta-value"><span class="severity-badge">${esc(offSev.toUpperCase())}</span></span></div>
    <div class="meta-item"><span class="meta-label">Status</span><span class="meta-value">${esc(offense.status ?? "")}</span></div>
    <div class="meta-item"><span class="meta-label">Category</span><span class="meta-value">${esc(offense.category ?? "")}</span></div>
    <div class="meta-item"><span class="meta-label">Created By</span><span class="meta-value">${esc(bundle.createdBy)}</span></div>
    <div class="meta-item"><span class="meta-label">Export Timestamp</span><span class="meta-value">${esc(bundle.createdAt)}</span></div>
  </div>

  ${sectionHeader("Offense Summary")}
  <div class="card">
    <h3>${esc(offense.title ?? "")}</h3>
    <p>${esc(offense.description ?? "")}</p>
    ${offense.impactAssessment ? `<p style="margin-top:8px;"><strong>Impact assessment:</strong> ${esc(offense.impactAssessment)}</p>` : ""}
    <p style="margin-top:8px;">
      Risk score: <strong>${esc(offense.riskScore ?? 0)}</strong>&nbsp;/&nbsp;100&nbsp;&nbsp;
      First seen: <strong>${esc(offense.firstSeen ?? "")}</strong>&nbsp;&nbsp;
      Last updated: <strong>${esc(offense.lastUpdated ?? "")}</strong>
    </p>
  </div>

  ${sectionHeader(`Timeline of Events (${timeline.length})`)}
  ${timeline.length > 0 ? `
  <table>
    <thead><tr><th>#</th><th>Timestamp</th><th>Type</th><th>Actor</th><th>Detail</th></tr></thead>
    <tbody>
      ${timeline.map((e, i) => row(i + 1, e.ts, e.type, e.actor, e.detail)).join("\n      ")}
    </tbody>
  </table>` : '<p style="color:#888;padding:8px;">No timeline events collected.</p>'}

  ${sectionHeader(`Artifacts (${evidence.artifacts.length})`)}
  ${evidence.artifacts.length > 0 ? `
  <table>
    <thead><tr><th>Type</th><th>Value</th><th>Confidence</th><th>Malicious</th><th>TI Match</th><th>Source</th><th>First Seen</th></tr></thead>
    <tbody>
      ${evidence.artifacts.map((a) => row(
        a.artifactType,
        a.value,
        `${a.confidence ?? 50}%`,
        a.isMalicious ? "YES" : "no",
        a.threatIntelMatch ? "YES" : "no",
        a.source,
        a.firstSeen
      )).join("\n      ")}
    </tbody>
  </table>` : '<p style="color:#888;padding:8px;">No artifacts collected.</p>'}

  ${evidence.aiInsights.length > 0 ? `
  ${sectionHeader(`AI Analysis (${evidence.aiInsights.length} insights${evidence.aiInsightsTruncated ? ", TRUNCATED — additional relevant insights were omitted (capped at 50)" : ""})`)}
  ${evidence.aiInsightsTruncated ? `<p style="color:#b45309;padding:8px;font-weight:bold;">⚠ This AI-analysis set is incomplete: more than 50 relevant insights existed and were capped. The primary evidence (offense, artifacts, activities, notes, alerts, IOC matches) is complete.</p>` : ""}
  <div>
    ${evidence.aiInsights.map((ins) => `
    <div class="card">
      <h3>${esc(ins.title ?? "Insight")} <span class="tag">${esc(ins.severity ?? "")}</span> <span class="tag">${esc(ins.category ?? "")}</span></h3>
      <p>${esc(ins.description ?? "")}</p>
      <p style="margin-top:6px; font-size:11px; color:#888;">
        Model: ${esc(ins.aiModel ?? "")} &nbsp;&nbsp;
        Confidence: ${esc(ins.confidence ?? "")} &nbsp;&nbsp;
        Threat score: ${esc(ins.threatScore ?? "N/A")}
      </p>
    </div>`).join("")}
  </div>` : ""}

  ${evidence.iocMatches.length > 0 ? `
  ${sectionHeader(`IOC Matches (${evidence.iocMatches.length})`)}
  <table>
    <thead><tr><th>Type</th><th>Value</th><th>Threat Level</th><th>Confidence</th><th>Source</th><th>TLP</th><th>Active</th></tr></thead>
    <tbody>
      ${evidence.iocMatches.map((ioc) => row(
        ioc.type,
        ioc.value,
        ioc.threatLevel,
        `${ioc.confidence ?? 50}%`,
        ioc.source,
        ioc.tlp,
        ioc.isActive ? "yes" : "no"
      )).join("\n      ")}
    </tbody>
  </table>` : ""}

  ${sectionHeader(`Chain of Custody (${bundle.hashChain.length} items)`)}
  <table>
    <thead><tr><th>Seq</th><th>Type</th><th>Item ID</th><th>Data Hash (first 16)</th><th>Chain Hash (first 16)</th><th>Timestamp</th></tr></thead>
    <tbody>
      ${bundle.hashChain.map((e) => row(
        e.seq,
        e.itemType,
        e.itemId,
        e.dataHash.slice(0, 16) + "…",
        e.chainHash.slice(0, 16) + "…",
        e.timestamp
      )).join("\n      ")}
    </tbody>
  </table>

  ${sectionHeader("Signature Verification")}
  <div class="card">
    <h3>Bundle Integrity &mdash; <span class="ok">HMAC-SHA256 Signed</span></h3>
    <p>This bundle is cryptographically signed. Any modification to the evidence data will produce a different evidence hash and invalidate the signature. A second signature seals the bundle manifest, so this report cannot be altered and re-listed either.</p>
    <div class="sig-box">
Evidence Hash (SHA-256):  ${esc(bundle.evidenceHash)}
HMAC-SHA256 Signature:    ${esc(bundle.signatureB64)}
Manifest Countersignature: field manifestSignatureB64 in the accompanying bundle JSON
Algorithm:                HMAC-SHA256 over SHA-256(canonical envelope)
Key Source:               FIELD_ENCRYPTION_KEY (or SESSION_SECRET if unset)
Genesis:                  SHA-256("EXSIEM-FORENSIC-GENESIS")

The signature binds the FULL evidence envelope (evidence hash + custody chain +
attribution + scope + bundle id + host), not the evidence hash alone.
To verify (Node.js), using the fields from the accompanying signed bundle manifest:
  const crypto = require('crypto');
  // SIGNING_KEY = the ExSIEM install's FIELD_ENCRYPTION_KEY (or SESSION_SECRET if unset)
  const envelope = JSON.stringify({
    evidenceHash, hashChain, createdBy, createdAt,
    offenseId, tenantId, bundleId, generatedOnHost,
  });
  const digest = crypto.createHash('sha256').update(envelope, 'utf8').digest('hex');
  const sig    = crypto.createHmac('sha256', SIGNING_KEY).update(digest, 'utf8').digest('base64');
  console.log(sig === bundleSignatureB64 ? 'VALID' : 'TAMPERED');

The manifest — every file shipped with this bundle and its SHA-256, THIS report
included — is sealed by a countersignature rather than by the envelope above,
because this report embeds that envelope signature and so cannot be hashed until
after it is computed. Verify it too, then hash this file and compare it against its
manifest entry. This export ships exactly two files, and the manifest and the
download name them identically:
  ${esc(names.evidenceFile)}   (the signed bundle JSON)
  ${esc(names.reportFile)}   (this report)
If you received a single *_both.json envelope instead, its jsonPackage and
htmlReport fields are those two files verbatim; save each under the name the
envelope's evidenceFilename / reportFilename field gives it before hashing.

Countersignature check:
  const mEnvelope = JSON.stringify({ signatureB64: bundleSignatureB64, manifest });
  const mDigest = crypto.createHash('sha256').update(mEnvelope, 'utf8').digest('hex');
  const mSig    = crypto.createHmac('sha256', SIGNING_KEY).update(mDigest, 'utf8').digest('base64');
  console.log(mSig === manifestSignatureB64 ? 'MANIFEST VALID' : 'MANIFEST TAMPERED');
    </div>
  </div>

  <footer>
    This document was generated by ExSIEM v0.8.3 and is cryptographically signed.<br>
    Bundle ID: ${esc(bundle.bundleId)} &mdash; Generated at ${esc(bundle.createdAt)} on ${esc(bundle.generatedOnHost ?? "")}
  </footer>
</div>
</body>
</html>`;

  return html;
}

// ─── Main export function ─────────────────────────────────────────────────────

export async function exportForensicBundle(
  offenseId: string,
  tenantId: string,
  requestedBy: string,
  options?: ForensicExportOptions
): Promise<{
  bundleJson: string;
  reportHtml: string;
  bundle: ForensicBundle;
}> {
  const opts: Required<ForensicExportOptions> = {
    includeAlerts: options?.includeAlerts ?? true,
    includeAiInsights: options?.includeAiInsights ?? true,
    includeActivities: options?.includeActivities ?? true,
    includeIocMatches: options?.includeIocMatches ?? true,
    redactPii: options?.redactPii ?? false,
    exportFormat: options?.exportFormat ?? "both",
  };

  log.info("Starting forensic export", { offenseId, tenantId, requestedBy });

  const evidence = await collectEvidence(offenseId, tenantId, opts);

  // Apply PII redaction to a copy of the evidence before signing
  const evidenceForExport = opts.redactPii
    ? (maybeRedact(evidence, true) as EvidencePayload)
    : evidence;

  const { bundleJson, reportHtml, bundle } = assembleForensicBundle(
    evidenceForExport, offenseId, tenantId, requestedBy,
  );

  log.info("Forensic export complete", {
    bundleId: bundle.bundleId,
    offenseId,
    itemsInChain: bundle.hashChain.length,
    evidenceHash: bundle.evidenceHash.slice(0, 16),
  });

  return { bundleJson, reportHtml, bundle };
}

// ─── Pure bundle assembly (no DB) ─────────────────────────────────────────────
// The sign + chain + manifest + HTML render, factored out of the DB-bound collect
// so the whole signed-envelope pipeline is unit-testable against hand-built
// evidence. `exportForensicBundle` = collect(→DB) + redact + assemble.
export function assembleForensicBundle(
  evidenceForExport: EvidencePayload,
  offenseId: string,
  tenantId: string,
  requestedBy: string,
): { bundleJson: string; reportHtml: string; bundle: ForensicBundle } {
  // Build hash chain
  const chain = initChain();

  addToChain(chain, "offense", offenseId, evidenceForExport.offense);

  for (const artifact of evidenceForExport.artifacts) {
    addToChain(chain, "artifact", String(artifact.id ?? "unknown"), artifact);
  }
  for (const activity of evidenceForExport.activities) {
    addToChain(chain, "activity", String(activity.id ?? "unknown"), activity);
  }
  for (const note of evidenceForExport.notes) {
    addToChain(chain, "note", String(note.id ?? "unknown"), note);
  }
  for (const alert of evidenceForExport.alerts) {
    addToChain(chain, "alert", String(alert.id ?? "unknown"), alert);
  }
  for (const insight of evidenceForExport.aiInsights) {
    addToChain(chain, "insight", String(insight.id ?? "unknown"), insight);
  }
  for (const ioc of evidenceForExport.iocMatches) {
    addToChain(chain, "ioc", String(ioc.id ?? "unknown"), ioc);
  }

  const evidenceHash = sha256(JSON.stringify(evidenceForExport));
  const bundleId = `FRN-${Date.now()}-${crypto.randomBytes(6).toString("hex").toUpperCase()}`;
  const createdAt = new Date().toISOString();
  const generatedOnHost = os.hostname();
  // Sign the full envelope (evidence hash + custody chain + attribution + scope +
  // bundle id + generating host). Binding id+host makes the HTML report — which
  // renders exactly those and no other non-deterministic value — regenerable and
  // therefore verifiable inside this HMAC boundary.
  const signatureB64 = hmacSha256B64(bundleSignaturePayload({
    evidenceHash, hashChain: chain.entries, createdBy: requestedBy, createdAt, offenseId, tenantId,
    bundleId, generatedOnHost,
  }));

  // Manifest. Entries are named by forensicArtifactNames — the same function the
  // download route names the delivered files with — so the list of shipped artifacts
  // this bundle attests to is the list the recipient actually holds.
  const names = forensicArtifactNames(offenseId, createdAt);
  const bundleJsonRaw = JSON.stringify(evidenceForExport, null, 2);
  const manifest: ManifestEntry[] = [
    {
      filename: names.evidenceFile,
      description: "Complete evidence payload (JSON)",
      sizeBytes: Buffer.byteLength(bundleJsonRaw, "utf8"),
      sha256: sha256(bundleJsonRaw),
    },
  ];

  const bundle: ForensicBundle = {
    bundleId,
    offenseId,
    tenantId,
    createdAt,
    createdBy: requestedBy,
    evidenceHash,
    signatureB64,
    hashChain: chain.entries,
    manifest,
    // Sealed below, once the manifest is complete — the HTML report's entry does not
    // exist yet. Empty here rather than absent, and never read by buildHtmlReport
    // (ReportableBundle excludes it), so the report can never depend on a value
    // derived from the report's own bytes.
    manifestSignatureB64: "",
    generatedOnHost,
  };

  // Generate HTML
  // Render from a JSON-normalized copy so timestamp columns (Drizzle Date objects:
  // offense firstSeen/lastUpdated, artifact firstSeen) render byte-identically to
  // the verify path, which regenerates from the re-parsed JSON bundle (ISO strings).
  // Without this, esc(Date) → "Wed Jul 15 2026 …" on export vs esc("2026-07-15T…")
  // on verify, so verifyBundleIntegrity falsely reported every real bundle TAMPERED.
  const reportHtml = buildHtmlReport(JSON.parse(JSON.stringify(evidenceForExport)), bundle);

  // Add HTML to manifest
  manifest.push({
    filename: names.reportFile,
    description: "Human-readable HTML forensic report",
    sizeBytes: Buffer.byteLength(reportHtml, "utf8"),
    sha256: sha256(reportHtml),
  });

  // The manifest is complete only at this point, so seal it only at this point. Every
  // artifact the bundle ships is now inside a signature: the evidence payload via
  // evidenceHash in the envelope, the HTML report via its (countersigned) manifest
  // entry. Assigned after buildHtmlReport by construction — see manifestSignaturePayload
  // for why this cannot be one signature — and before bundleJson is serialized below,
  // which is the copy every recipient actually receives.
  bundle.manifestSignatureB64 = hmacSha256B64(manifestSignaturePayload({
    signatureB64, manifest,
  }));

  // Final bundle JSON combines metadata + evidence
  const bundleJson = JSON.stringify({ bundle, evidence: evidenceForExport }, null, 2);

  return { bundleJson, reportHtml, bundle };
}

// ─── Bundle integrity verifier ────────────────────────────────────────────────

export async function verifyBundleIntegrity(bundleJson: string, reportHtml?: string): Promise<{
  valid: boolean;
  itemCount: number;
  issues: string[];
}> {
  const issues: string[] = [];
  let itemCount = 0;

  let parsed: { bundle?: ForensicBundle; evidence?: EvidencePayload };
  try {
    parsed = JSON.parse(bundleJson);
  } catch {
    return { valid: false, itemCount: 0, issues: ["Bundle JSON is malformed or unparseable."] };
  }

  const { bundle, evidence } = parsed;

  if (!bundle || !evidence) {
    issues.push("Bundle is missing required top-level keys: 'bundle' and/or 'evidence'.");
    return { valid: false, itemCount: 0, issues };
  }

  // 1. Verify evidence hash
  const recomputedHash = sha256(JSON.stringify(evidence));
  if (recomputedHash !== bundle.evidenceHash) {
    issues.push(
      `Evidence hash mismatch. Stored: ${bundle.evidenceHash.slice(0, 16)}… Computed: ${recomputedHash.slice(0, 16)}…`
    );
  }

  // 2. Verify HMAC signature — constant-time. A plain `!==` on the signature leaks, via
  // response timing, how many leading bytes matched, which (if this verifier is ever wired
  // to an import/verify endpoint) would let an attacker forge a signature byte-by-byte.
  const expectedSig = hmacSha256B64(bundleSignaturePayload({
    evidenceHash: bundle.evidenceHash,
    hashChain: bundle.hashChain ?? [],
    createdBy: bundle.createdBy,
    createdAt: bundle.createdAt,
    offenseId: bundle.offenseId,
    tenantId: bundle.tenantId,
    bundleId: bundle.bundleId,
    generatedOnHost: bundle.generatedOnHost,
  }));
  const expBuf = Buffer.from(expectedSig);
  const gotBuf = Buffer.from(String(bundle.signatureB64 ?? ""));
  const sigValid = expBuf.length === gotBuf.length && crypto.timingSafeEqual(expBuf, gotBuf);
  if (!sigValid) {
    issues.push("HMAC signature is invalid. Bundle may have been tampered with or signed with a different key.");
  }

  // 3. Verify the manifest countersignature. Fails CLOSED when the field is absent:
  // a bundle from the pre-countersignature exporter genuinely cannot have its manifest
  // authenticated, and accepting the absence would hand an attacker a one-field
  // downgrade — delete `manifestSignatureB64` and the bundle drops back to the
  // verification that let a rewritten HTML report pass. The issue text says
  // "superseded scheme", not "tampered", because calling a real old bundle forged is a
  // claim this verifier cannot support.
  const manifestEntries: ManifestEntry[] = Array.isArray(bundle.manifest) ? bundle.manifest : [];
  const gotManifestSig = String(bundle.manifestSignatureB64 ?? "");
  let manifestSigValid = false;
  if (gotManifestSig === "") {
    issues.push(
      "Bundle carries no manifest countersignature (manifestSignatureB64): it was produced by the " +
      "superseded pre-manifest-binding exporter, whose signature did not cover the manifest, so the " +
      "shipped artifacts it lists (including the HTML forensic report) cannot be authenticated. " +
      "This is not itself evidence of tampering — re-export the offense to obtain a manifest-bound bundle."
    );
  } else {
    const mExpBuf = Buffer.from(hmacSha256B64(manifestSignaturePayload({
      signatureB64: String(bundle.signatureB64 ?? ""),
      manifest: manifestEntries,
    })));
    const mGotBuf = Buffer.from(gotManifestSig);
    manifestSigValid = mExpBuf.length === mGotBuf.length && crypto.timingSafeEqual(mExpBuf, mGotBuf);
    if (!manifestSigValid) {
      issues.push(
        "Manifest countersignature is invalid. The bundle manifest (the list of shipped artifacts and " +
        "their hashes) was altered, or was countersigned with a different key."
      );
    }
  }

  // 4. Replay the hash chain
  const chain = bundle.hashChain ?? [];
  itemCount = chain.length;
  let prev = GENESIS;

  for (const entry of chain) {
    const expectedChainHash = sha256(prev + entry.dataHash);
    if (expectedChainHash !== entry.chainHash) {
      issues.push(
        `Chain break at seq ${entry.seq} (${entry.itemType} ${entry.itemId}). ` +
        `Expected chainHash: ${expectedChainHash.slice(0, 16)}… Got: ${entry.chainHash.slice(0, 16)}…`
      );
    }
    prev = entry.chainHash;
  }

  // 5. Hold every shipped artifact to its (now authenticated) manifest entry. Only
  // meaningful once the countersignature verifies — against an unsigned manifest the
  // attacker controls both the file and the hash it is compared to, which is exactly
  // the hole this closes.
  //
  // Byte-identity note: `JSON.stringify(evidence, null, 2)` is what the exporter
  // hashed, and the Drizzle Date columns it contained serialize through toJSON to the
  // same ISO strings the re-parsed bundle holds — so this recomputation matches an
  // authentic bundle instead of reporting it TAMPERED (the trap already recorded on
  // the HTML render path below).
  if (manifestSigValid) {
    const entryFor = (filename: string) => manifestEntries.find((m) => m?.filename === filename);
    // Same naming function the exporter and the download route use, fed from the
    // bundle's own signed offenseId + createdAt, so a recipient verifying by hand
    // (following the recipe printed in the report) and this verifier look up the
    // same entries for the same files.
    const names = forensicArtifactNames(bundle.offenseId, bundle.createdAt);

    const evidenceRaw = JSON.stringify(evidence, null, 2);
    const evidenceFile = names.evidenceFile;
    const evidenceEntry = entryFor(evidenceFile);
    if (!evidenceEntry) {
      issues.push(`Signed manifest does not list ${evidenceFile}; the evidence payload shipped in this bundle is unmanifested.`);
    } else {
      const evidenceRawHash = sha256(evidenceRaw);
      if (evidenceRawHash !== evidenceEntry.sha256) {
        issues.push(
          `Manifest hash mismatch for ${evidenceFile}. Manifest: ${String(evidenceEntry.sha256).slice(0, 16)}… ` +
          `Computed: ${evidenceRawHash.slice(0, 16)}…`
        );
      }
      const evidenceRawSize = Buffer.byteLength(evidenceRaw, "utf8");
      if (evidenceRawSize !== evidenceEntry.sizeBytes) {
        issues.push(
          `Manifest size mismatch for ${evidenceFile}. Manifest: ${evidenceEntry.sizeBytes} bytes, computed: ${evidenceRawSize} bytes.`
        );
      }
    }

    if (reportHtml !== undefined) {
      const reportFile = names.reportFile;
      const reportEntry = entryFor(reportFile);
      if (!reportEntry) {
        issues.push(`An HTML report was supplied but the signed manifest does not list ${reportFile}; it is not part of this bundle.`);
      } else {
        const reportHash = sha256(reportHtml);
        if (reportHash !== reportEntry.sha256) {
          issues.push(
            `Manifest hash mismatch for ${reportFile}. Manifest: ${String(reportEntry.sha256).slice(0, 16)}… ` +
            `Computed: ${reportHash.slice(0, 16)}…`
          );
        }
        const reportSize = Buffer.byteLength(reportHtml, "utf8");
        if (reportSize !== reportEntry.sizeBytes) {
          issues.push(
            `Manifest size mismatch for ${reportFile}. Manifest: ${reportEntry.sizeBytes} bytes, computed: ${reportSize} bytes.`
          );
        }
      }
    }
  }

  // 6. Bring the HTML report inside the boundary. The report is a pure function of
  // the now-signed data (evidence + bundle attribution/id/host + the signature it
  // embeds), so regenerating it from the verified bundle and comparing byte-for-byte
  // authenticates the human-readable artifact — the version an analyst or a court
  // actually reads — not just the JSON. Only meaningful once the signature verifies;
  // a bad signature is already reported above, so skip the (then-meaningless) diff.
  if (reportHtml !== undefined && sigValid) {
    const regenerated = buildHtmlReport(evidence, bundle);
    if (regenerated !== reportHtml) {
      issues.push(
        "HTML report does not match the signed bundle. The human-readable report was " +
        "altered independently of the evidence (regenerated report differs from the supplied one)."
      );
    }
  }

  return { valid: issues.length === 0, itemCount, issues };
}

// ─── HTTP route helper ────────────────────────────────────────────────────────

export interface ForensicExportResponse {
  /** The name the artifact is delivered under; for json/html it is its manifest entry. */
  filename: string;
  contentType: string;
  body: string;
}

/**
 * Shape one download from an assembled bundle. Split out of the route body because
 * the filename half of this file's chain of custody lived in code no test could
 * reach without a live database, which is how the delivered names and the manifest
 * names drifted apart in the first place; as a pure function it can be pinned.
 */
export function buildForensicExportResponse(
  bundle: ForensicBundle,
  bundleJson: string,
  reportHtml: string,
  format: "json" | "html" | "both",
): ForensicExportResponse {
  const names = forensicArtifactNames(bundle.offenseId, bundle.createdAt);

  if (format === "json") {
    return { filename: names.evidenceFile, contentType: "application/json", body: bundleJson };
  }
  if (format === "html") {
    return { filename: names.reportFile, contentType: "text/html; charset=utf-8", body: reportHtml };
  }

  // "both" — a single envelope carrying each artifact. It also carries the manifest
  // filename for each, because a recipient who only ever sees this envelope still has
  // to reproduce the two manifested files to check them against their hashes.
  const bothPayload = JSON.stringify(
    {
      bundleId: bundle.bundleId,
      evidenceHash: bundle.evidenceHash,
      signatureB64: bundle.signatureB64,
      evidenceFilename: names.evidenceFile,
      reportFilename: names.reportFile,
      jsonPackage: bundleJson,
      htmlReport: reportHtml,
    },
    null,
    2
  );
  return { filename: names.bothFile, contentType: "application/json", body: bothPayload };
}

export async function handleForensicExportRequest(
  offenseId: string,
  tenantId: string,
  userId: string,
  format: "json" | "html" | "both",
  res: any
): Promise<void> {
  try {
    const { bundleJson, reportHtml, bundle } = await exportForensicBundle(
      offenseId,
      tenantId,
      userId,
      { exportFormat: format }
    );

    // Filename, content type and body all come from buildForensicExportResponse, so
    // what is delivered carries the name the signed manifest gives it (and that the
    // report's printed verification recipe tells the recipient to look for). The
    // offense id is defanged and the timestamp taken from the bundle inside
    // forensicArtifactNames.
    const out = buildForensicExportResponse(bundle, bundleJson, reportHtml, format);

    res.setHeader("Content-Type", out.contentType);
    res.setHeader("Content-Disposition", `attachment; filename="${out.filename}"`);
    res.setHeader("X-Bundle-Id", bundle.bundleId);
    res.setHeader("X-Evidence-Hash", bundle.evidenceHash);
    res.status(200).send(out.body);
  } catch (err: any) {
    log.error(`Forensic export failed for offense ${offenseId} (tenant=${tenantId}, user=${userId}): ${err?.message ?? String(err)}`, { stack: err?.stack });
    if (!res.headersSent) {
      res.status(500).json({ error: "Forensic export failed" });
    }
  }
}
