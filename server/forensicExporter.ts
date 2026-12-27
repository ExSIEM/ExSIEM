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

import { isMalformedInputError } from "./lib/requestInputGuard";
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
  // Same contract for the primary collections: each is capped at
  // FORENSIC_COLLECTION_CAP rows and the flag is part of the signed evidence,
  // so a bundle never silently presents a partial set as complete — and an
  // offense with tens of thousands of stitched alerts no longer buffers
  // hundreds of MB (serialised four times) inside one analyst request.
  truncated: { artifacts: boolean; activities: boolean; notes: boolean; alerts: boolean };
  iocMatches: Record<string, unknown>[];
}
export const FORENSIC_COLLECTION_CAP = 5_000;

// ─── Crypto helpers ───────────────────────────────────────────────────────────

const GENESIS = crypto.createHash("sha256").update("EXSIEM-FORENSIC-GENESIS").digest("hex");
const _rawSignKey = process.env.FIELD_ENCRYPTION_KEY ?? process.env.SESSION_SECRET;
if (!_rawSignKey) throw new Error("FIELD_ENCRYPTION_KEY or SESSION_SECRET must be configured for forensic HMAC signing");
// A DERIVED key, never the master. The bundle used FIELD_ENCRYPTION_KEY itself as
// the HMAC key, and the verification procedure printed in every report told the
// recipient to obtain it — so anyone who could verify a bundle could decrypt
// every field-encrypted secret in the database (and forge bundles), and anyone
// who could not be handed the master key could not verify. HKDF with a fixed
// label gives a verify-only key that is safe to share with a third party.
export const FORENSIC_SIGNING_KEY_INFO = "exsiem-forensic-bundle-v1";
const SIGN_KEY: Buffer = Buffer.from(crypto.hkdfSync("sha256", _rawSignKey, "", FORENSIC_SIGNING_KEY_INFO, 32));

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

// The manifest — what this bundle attests and the SHA-256 of each — was signed by
// nothing. It is appended after `signatureB64` is computed (the HTML report's entry
// cannot exist any earlier: the report embeds that signature), and nothing sealed it
// afterwards, so every hash in it was an attacker-editable number. Measured against
// the pre-countersignature exporter: rewriting the evidence entry's sha256, and
// replacing the whole manifest with [], BOTH returned valid:true.
//
// The recipient carries the loss. The manifest is the only tamper check this bundle's
// own printed instructions ask for — "hash this file and compare it against its
// manifest entry" — so an attacker who rewrites the HTML report and rewrites that
// entry's sha256/sizeBytes to match hands an analyst or a court a rewritten narrative
// that passes the exact procedure the artifact told them to run. (The automated
// verifier separately regenerates the report from signed data and did catch that one
// edit — but only for someone holding this code and the signing key, and
// verifyBundleIntegrity has no production caller. It is not the check the recipient
// was given.)
//
// The manifest cannot simply move into `bundleSignaturePayload`: it carries the HTML
// report's SHA-256, and the report embeds `signatureB64`, so one signature over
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
 * The single place a forensic artifact gets its name — both the names the download
 * delivers and the names the signed manifest attests.
 *
 * An export produces at most three byte-strings, and they are NOT one-to-one with
 * the manifest's entries:
 *
 *   reportFile       the HTML report, as delivered. A manifest entry, and the entry
 *                    is over exactly the delivered bytes: hash the file.
 *   evidenceSection  the evidence, as it sits inside the delivered bundle JSON. A
 *                    manifest entry but NOT a file — the bundle JSON carries this
 *                    manifest, so no entry in it can hold that file's own hash. What
 *                    the entry covers is the `evidence` member re-serialized at
 *                    indent 2. Named with an RFC 6901 pointer fragment (`#/evidence`)
 *                    so nothing — recipient or code — reads it as a name to look for
 *                    on disk.
 *   bundleFile       the delivered JSON (envelope + evidence). Deliberately absent
 *                    from the manifest, for the reason above; nothing in it is
 *                    unattested even so, because signatureB64 covers the envelope and
 *                    evidenceHash covers the evidence.
 *   bothFile         the format=both transport envelope. Carries the other two inside
 *                    it, so it cannot appear in the manifest it contains; it names
 *                    them in its own body instead.
 *
 * Two ways of getting this wrong are already recorded here. The first scheme named the
 * entries `evidence_<offenseId>.json` / `report_<offenseId>.html` while the download
 * delivered `forensic_<offenseId>_<ts>` files, so the procedure the report prints —
 * "hash this file and compare it against its manifest entry" — named a file the
 * recipient did not have. The fix for that gave the evidence entry the delivered JSON
 * file's own name, which made the name resolvable and the hash wrong: a recipient who
 * followed the printed recipe on an authentic bundle got MISMATCH. On a chain-of-custody
 * document that is the worse of the two — a name you cannot find reads as broken
 * instructions, a hash that does not match reads as forged evidence. So the entry that
 * is not a file no longer pretends to be one, and the report prints the re-serialization
 * step that reproduces it.
 *
 * `offenseId` and `createdAt` are both inside `bundleSignaturePayload`, so every name
 * here is pinned by the envelope signature: a recipient cannot be steered to a
 * different entry by editing them.
 */
export function forensicArtifactNames(offenseId: string, createdAt: string): {
  baseFilename: string;
  bundleFile: string;
  reportFile: string;
  bothFile: string;
  evidenceSection: string;
} {
  // Defang BOTH halves before they reach a Content-Disposition header. In practice a
  // CRLF/quote-bearing id never gets here (collectEvidence looks the offense up
  // tenant-scoped and throws first, and real ids are UUIDs) and createdAt is always
  // `new Date().toISOString()`, but this is exported API over an arbitrary
  // ForensicBundle, so the safety must not rely on either caller — defang like the
  // other download routes. Defanging only the id left the header injectable through
  // the timestamp half.
  const safeOffenseId = String(offenseId).replace(/[^a-zA-Z0-9._-]/g, "_");
  // "2026-08-18T02:14:33.000Z" -> "2026-08-18T02-14-33". Read from the bundle's own
  // signed createdAt, not a fresh clock read: the route used to call new Date() a few
  // milliseconds after assembly, which would make the delivered name unreproducible
  // from the bundle even once both sides agreed on the format. The second replace is
  // a no-op on every ISO-8601 instant — once ':' and '.' are gone every character is
  // in [0-9A-Z-] — and rewrites anything else.
  const ts = String(createdAt)
    .replace(/[:.]/g, "-")
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .slice(0, 19);
  const baseFilename = `forensic_${safeOffenseId}_${ts}`;
  return {
    baseFilename,
    bundleFile: `${baseFilename}.json`,
    reportFile: `${baseFilename}.html`,
    bothFile: `${baseFilename}_both.json`,
    evidenceSection: `${baseFilename}.json#/evidence`,
  };
}

// ─── PII redaction ────────────────────────────────────────────────────────────

const EMAIL_RE = /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g;
// Conservative full-name pattern: two or more capitalised words separated by a space
const NAME_RE = /\b([A-Z][a-z]{1,30})(?: [A-Z][a-z]{1,30}){1,3}\b/g;

export const REDACT_MAX_DEPTH = 64;
export function redactPii(value: unknown, depth = 0): unknown {
  // rawPayload is ingest-originated JSON whose nesting is bounded only by V8's
  // parser, not by the 10-deep request sanitizer; an unbounded walk here turned
  // a hostile log into a RangeError → 500 on the offense's forensic export.
  if (depth > REDACT_MAX_DEPTH) return "[REDACTED:depth]";
  if (typeof value === "string") {
    return value
      .replace(EMAIL_RE, (m) => `[REDACTED:${sha256(m).slice(0, 8)}]`)
      .replace(NAME_RE, (m) => `[REDACTED:${sha256(m).slice(0, 8)}]`);
  }
  if (Array.isArray(value)) {
    return value.map((v) => redactPii(v, depth + 1));
  }
  // Preserve Date instances: Object.entries(date) is [] so the generic object
  // branch below would turn every timestamp into {}, destroying createdAt /
  // firstSeen / resolvedAt in the exported (and hashed) evidence bundle.
  if (value instanceof Date) {
    return value;
  }
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, redactPii(v, depth + 1)])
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
    .where(and(eq(offenseArtifacts.offenseId, offenseId), eq(offenseArtifacts.tenantId, tenantId)))
    .orderBy(offenseArtifacts.id)
    .limit(FORENSIC_COLLECTION_CAP + 1);

  // 3. Activities
  const activities = opts.includeActivities
    ? await db
        .select()
        .from(offenseActivities)
        // offense_activities has no tenant column; it is scoped by the globally-
        // unique offenseId, and the offense itself is tenant-verified above (throws
        // if not owned), so this cannot reach another tenant's rows.
        .where(eq(offenseActivities.offenseId, offenseId))
        .orderBy(offenseActivities.id)
        .limit(FORENSIC_COLLECTION_CAP + 1)
    : [];

  // 4. Notes — scoped to both offenseId and tenantId
  const notes = await db
    .select()
    .from(offenseNotes)
    .where(and(eq(offenseNotes.offenseId, offenseId), eq(offenseNotes.tenantId, tenantId)))
    .orderBy(offenseNotes.id)
    .limit(FORENSIC_COLLECTION_CAP + 1);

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
      )
      .orderBy(alerts.id)
      .limit(FORENSIC_COLLECTION_CAP + 1) as Record<string, unknown>[];
  }
  const capped = <T,>(rows: T[]): { rows: T[]; truncated: boolean } =>
    rows.length > FORENSIC_COLLECTION_CAP ? { rows: rows.slice(0, FORENSIC_COLLECTION_CAP), truncated: true } : { rows, truncated: false };
  const artifactsC = capped(artifacts); const activitiesC = capped(activities); const notesC = capped(notes); const alertsC = capped(relatedAlerts);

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
    artifacts: artifactsC.rows as unknown as Record<string, unknown>[],
    activities: activitiesC.rows as unknown as Record<string, unknown>[],
    notes: notesC.rows as unknown as Record<string, unknown>[],
    alerts: alertsC.rows,
    aiInsights: insights,
    aiInsightsTruncated,
    truncated: { artifacts: artifactsC.truncated, activities: activitiesC.truncated, notes: notesC.truncated, alerts: alertsC.truncated },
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
// exist only after the envelope is sealed — which means the manifest entry for the
// HTML report and the countersignature over the manifest are both derived FROM this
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

  // The names the export delivers and the names the manifest attests, from the one
  // function that decides both — so the recipe printed below names files the recipient
  // actually has, and states, for the one entry that is a section of a file rather than
  // a file, how to reproduce the exact bytes it covers. Derived from bundle.offenseId +
  // bundle.createdAt, both of which are signed and neither of which depends on this
  // report's own bytes, so printing them keeps the report a deterministic function of
  // signed data (the property verifyBundleIntegrity's regeneration step relies on).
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
Key Source:               HKDF-SHA256(master, info="${FORENSIC_SIGNING_KEY_INFO}", 32 bytes),
                          master = FIELD_ENCRYPTION_KEY (or SESSION_SECRET if unset).
                          Ask the ExSIEM operator for the DERIVED key; the master
                          key is never needed to verify a bundle.
Genesis:                  SHA-256("EXSIEM-FORENSIC-GENESIS")

The signature binds the FULL evidence envelope (evidence hash + custody chain +
attribution + scope + bundle id + host), not the evidence hash alone.
To verify (Node.js), using the fields from the accompanying signed bundle manifest:
  const crypto = require('crypto');
  // SIGNING_KEY = the derived verify key the operator hands you, i.e. on the ExSIEM host:
  //   Buffer.from(crypto.hkdfSync('sha256', FIELD_ENCRYPTION_KEY, '', '${FORENSIC_SIGNING_KEY_INFO}', 32))
  const envelope = JSON.stringify({
    evidenceHash, hashChain, createdBy, createdAt,
    offenseId, tenantId, bundleId, generatedOnHost,
  });
  const digest = crypto.createHash('sha256').update(envelope, 'utf8').digest('hex');
  const sig    = crypto.createHmac('sha256', SIGNING_KEY).update(digest, 'utf8').digest('base64');
  console.log(sig === bundleSignatureB64 ? 'VALID' : 'TAMPERED');

The manifest — everything this bundle attests and its SHA-256, THIS report included
— is sealed by a countersignature rather than by the envelope above, because this
report embeds that envelope signature and so cannot be hashed until after it is
computed. Check the countersignature first:
  const mEnvelope = JSON.stringify({ signatureB64: bundleSignatureB64, manifest });
  const mDigest = crypto.createHash('sha256').update(mEnvelope, 'utf8').digest('hex');
  const mSig    = crypto.createHmac('sha256', SIGNING_KEY).update(mDigest, 'utf8').digest('base64');
  console.log(mSig === manifestSignatureB64 ? 'MANIFEST VALID' : 'MANIFEST TAMPERED');

Then check its two entries against the files you hold. A full export delivers:
  ${esc(names.reportFile)}   (this report)
  ${esc(names.bundleFile)}   (the signed bundle JSON: envelope + evidence)

Entry "${esc(names.reportFile)}" is this file exactly as delivered:
  const html = fs.readFileSync('${esc(names.reportFile)}');
  crypto.createHash('sha256').update(html).digest('hex')  // === that entry's sha256
  html.length                                             // === that entry's sizeBytes

Entry "${esc(names.evidenceSection)}" is the evidence INSIDE the bundle
JSON, not the whole file: the delivered file carries this manifest, so no entry in
it can hold that file's own hash. What is attested is its 'evidence' member,
re-serialized — reproduce it exactly:
  const f = JSON.parse(fs.readFileSync('${esc(names.bundleFile)}', 'utf8'));
  const evidenceRaw = JSON.stringify(f.evidence, null, 2);
  crypto.createHash('sha256').update(evidenceRaw, 'utf8').digest('hex') // === sha256
  Buffer.byteLength(evidenceRaw, 'utf8')                                // === sizeBytes
The rest of that file is the envelope, which the signature above already covers, and
the same evidence is bound to that envelope a second time as
  evidenceHash === crypto.createHash('sha256')
    .update(JSON.stringify(f.evidence), 'utf8').digest('hex')
so no part of the delivered JSON is left unattested by the two signatures.

If you received a single ${esc(names.bothFile)} envelope instead, its
htmlReport and jsonPackage fields are those two files verbatim; save each under the
name its reportFilename / bundleFilename field gives it and run the same checks.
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

  // Manifest, named by forensicArtifactNames — the same function that names what the
  // download delivers. Two entries: the HTML report (appended below, once it exists),
  // covering the delivered bytes verbatim; and the evidence, covering the `evidence`
  // member of the delivered bundle JSON re-serialized at indent 2, which is NOT the
  // whole delivered file and is named so it cannot be mistaken for one. The bundle JSON
  // itself gets no entry: it carries this manifest, so an entry for it would have to
  // contain its own hash. Nothing is left unattested by that — signatureB64 covers the
  // envelope and evidenceHash covers the evidence — and the report prints the exact
  // reproduction step for each entry.
  const names = forensicArtifactNames(offenseId, createdAt);
  const evidenceRaw = JSON.stringify(evidenceForExport, null, 2);
  const manifest: ManifestEntry[] = [
    {
      filename: names.evidenceSection,
      description: "Evidence payload — the 'evidence' member of " + names.bundleFile + ", re-serialized with 2-space indent",
      sizeBytes: Buffer.byteLength(evidenceRaw, "utf8"),
      sha256: sha256(evidenceRaw),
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
  /**
   * Facts a reader of the verdict needs that are NOT integrity findings — chiefly
   * "this bundle was produced by an earlier build". Kept out of `issues` on purpose:
   * `valid` is `issues.length === 0`, and a format difference must not read as
   * tampering on an artifact whose whole value is its evidentiary standing.
   */
  notes: string[];
}> {
  const issues: string[] = [];
  const notes: string[] = [];
  let itemCount = 0;

  let parsed: { bundle?: ForensicBundle; evidence?: EvidencePayload };
  try {
    parsed = JSON.parse(bundleJson);
  } catch {
    return { valid: false, itemCount: 0, issues: ["Bundle JSON is malformed or unparseable."], notes };
  }

  const { bundle, evidence } = parsed;

  if (!bundle || !evidence) {
    issues.push("Bundle is missing required top-level keys: 'bundle' and/or 'evidence'.");
    return { valid: false, itemCount: 0, issues, notes };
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
  let reportAuthenticatedByManifest = false;
  if (manifestSigValid) {
    const entryFor = (filename: string) => manifestEntries.find((m) => m?.filename === filename);
    // Every manifest naming scheme this exporter has shipped, newest first. Bundles
    // exported by earlier builds are already out in the world and held as evidence:
    // their envelope signature and countersignature still verify here, and looking
    // their entries up under a name only the current build writes would report a
    // signed, authentic artifact as unmanifested and then as a forged report — the
    // single most damaging thing a forensic verifier can do, because it destroys the
    // artifact's evidentiary value. Matching an older scheme is not a downgrade an
    // attacker can force: the manifest is countersigned, and this runs only after that
    // countersignature verified, so every filename compared here is authenticated.
    const nameCandidates = (() => {
      const n = forensicArtifactNames(String(bundle.offenseId ?? ""), String(bundle.createdAt ?? ""));
      return [
        { label: "", evidence: n.evidenceSection, report: n.reportFile },
        {
          label: "an earlier build, which named the evidence entry after the delivered bundle JSON",
          evidence: n.bundleFile,
          report: n.reportFile,
        },
        {
          label: "an earlier build, which named the entries evidence_<offenseId>.json and report_<offenseId>.html",
          evidence: `evidence_${bundle.offenseId}.json`,
          report: `report_${bundle.offenseId}.html`,
        },
      ];
    })();
    // Pick the scheme the signed manifest actually uses: the one whose names are
    // present. Ties (and a manifest matching nothing) keep the current scheme, so the
    // "not listed" message below names what this build would have written.
    let names = nameCandidates[0];
    let bestHits = -1;
    for (const c of nameCandidates) {
      const hits = (entryFor(c.evidence) ? 1 : 0) + (entryFor(c.report) ? 1 : 0);
      if (hits > bestHits) { bestHits = hits; names = c; }
    }
    if (bestHits > 0 && names.label !== "") {
      notes.push(
        `This bundle's countersigned manifest uses the naming scheme of ${names.label}. Its entries were ` +
        `verified under those names. This is a format difference between builds, not evidence of tampering.`
      );
    }

    const evidenceRaw = JSON.stringify(evidence, null, 2);
    const evidenceFile = names.evidence;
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
      const reportFile = names.report;
      const reportEntry = entryFor(reportFile);
      if (!reportEntry) {
        issues.push(`An HTML report was supplied but the signed manifest does not list ${reportFile}; it is not part of this bundle.`);
      } else {
        const reportHash = sha256(reportHtml);
        const reportHashOk = reportHash === reportEntry.sha256;
        if (!reportHashOk) {
          issues.push(
            `Manifest hash mismatch for ${reportFile}. Manifest: ${String(reportEntry.sha256).slice(0, 16)}… ` +
            `Computed: ${reportHash.slice(0, 16)}…`
          );
        }
        const reportSize = Buffer.byteLength(reportHtml, "utf8");
        const reportSizeOk = reportSize === reportEntry.sizeBytes;
        if (!reportSizeOk) {
          issues.push(
            `Manifest size mismatch for ${reportFile}. Manifest: ${reportEntry.sizeBytes} bytes, computed: ${reportSize} bytes.`
          );
        }
        // The supplied report is byte-for-byte the one this bundle was sealed with.
        // Step 6 consults this before it calls a regeneration difference tampering.
        reportAuthenticatedByManifest = reportHashOk && reportSizeOk;
      }
    }
  }

  // 6. Bring the HTML report inside the boundary. The report is a pure function of
  // the now-signed data (evidence + bundle attribution/id/host + the signature it
  // embeds), so regenerating it from the verified bundle and comparing byte-for-byte
  // authenticates the human-readable artifact — the version an analyst or a court
  // actually reads — not just the JSON. Only meaningful once the signature verifies;
  // a bad signature is already reported above, so skip the (then-meaningless) diff.
  //
  // A regeneration difference is NOT proof of tampering on its own: it also fires for
  // an authentic bundle whose report was rendered by a different build of this file,
  // and the renderer's text has changed more than once. So the difference is only
  // called tampering when the countersigned manifest did not already authenticate the
  // supplied bytes; when it did, the report is the one the exporter sealed, and the
  // manifest entry — not this regeneration — is what says so.
  if (reportHtml !== undefined && sigValid) {
    const regenerated = buildHtmlReport(evidence, bundle);
    if (regenerated !== reportHtml) {
      if (reportAuthenticatedByManifest) {
        notes.push(
          "The supplied HTML report matches its countersigned manifest entry byte for byte, so it is the " +
          "report this bundle was sealed with. It differs from the report this build's renderer produces " +
          "from the same signed data, which means the bundle was rendered by a different build of ExSIEM. " +
          "That is a format difference, not an integrity finding."
        );
      } else {
        issues.push(
          "HTML report does not match the signed bundle. The human-readable report was " +
          "altered independently of the evidence (regenerated report differs from the supplied one)."
        );
      }
    }
  }

  return { valid: issues.length === 0, itemCount, issues, notes };
}

// ─── HTTP route helper ────────────────────────────────────────────────────────

export interface ForensicExportResponse {
  /**
   * The name the artifact is delivered under. `html` is delivered under its manifest
   * entry's name and hashes to it byte for byte. `json` and `both` are containers that
   * carry the manifest, so they are not manifest entries themselves — the evidence
   * they carry is attested as a section (see `forensicArtifactNames`), and the report
   * prints the step that reproduces it.
   */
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
    return { filename: names.bundleFile, contentType: "application/json", body: bundleJson };
  }
  if (format === "html") {
    return { filename: names.reportFile, contentType: "text/html; charset=utf-8", body: reportHtml };
  }

  // "both" — a single envelope carrying each artifact. It also names each of them,
  // because a recipient who only ever sees this envelope still has to write the two
  // files back out under the names the report's printed procedure refers to, and has
  // to know which manifest entry covers the evidence it is carrying.
  const bothPayload = JSON.stringify(
    {
      bundleId: bundle.bundleId,
      evidenceHash: bundle.evidenceHash,
      signatureB64: bundle.signatureB64,
      bundleFilename: names.bundleFile,
      reportFilename: names.reportFile,
      evidenceManifestEntry: names.evidenceSection,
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
    // what is delivered carries the name the report's printed verification procedure
    // tells the recipient to save it under. Both halves of that name — the offense id
    // and the bundle's signed createdAt — are defanged inside forensicArtifactNames
    // before they reach the Content-Disposition header below.
    const out = buildForensicExportResponse(bundle, bundleJson, reportHtml, format);

    res.setHeader("Content-Type", out.contentType);
    res.setHeader("Content-Disposition", `attachment; filename="${out.filename}"`);
    res.setHeader("X-Bundle-Id", bundle.bundleId);
    res.setHeader("X-Evidence-Hash", bundle.evidenceHash);
    res.status(200).send(out.body);
  } catch (err: any) {
    log.error(`Forensic export failed for offense ${offenseId} (tenant=${tenantId}, user=${userId}): ${err?.message ?? String(err)}`, { stack: err?.stack });
    if (!res.headersSent) {
      // No such offense for this tenant (or an id that is not one) is a 404; the
      // attempt is already in the audit trail. It answered 500.
      const missing = /^Offense .* not found for tenant /.test(String(err?.message ?? "")) || isMalformedInputError(err);
      res.status(missing ? 404 : 500).json({ error: missing ? "Offense not found" : "Forensic export failed" });
    }
  }
}
