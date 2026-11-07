/**
 * What a STRUCTURED transport record says about itself, read once by the
 * shared ExNorm normalizer (audit 110 ING-05).
 *
 * Beats, Fluent Bit, HEC and OTLP each hand the pipeline a structured record —
 * an ECS document, a Fluent Bit map, a HEC envelope's `event`/`fields`, OTLP
 * semantic-convention attributes. Each converter used to pick a handful of
 * typed fields by hand (an IPv4-only regex for HEC's address, no ports, no
 * protocol, no process/url/host document at all) and leave the rest to the
 * gate's re-parse of the MESSAGE TEXT. So a Beats document's explicit
 * `destination.port: 8443` was stored as the 22 the text happened to mention,
 * its `process.name` was gone, a HEC event's IPv6 source was dropped, and a
 * Fluent Bit record's nested `source.ip` lost to an address in its log line —
 * the raw record was kept, but the canonical columns and the document every
 * query and detection reads disagreed with it.
 *
 * Here the record goes through `normalizeLog` — the same reader the generic
 * and push routes use, whose key lists come from shared/exnorm.ts — and the
 * converter passes its typed fields AND its ExNorm document on to
 * `receivedRowColumns`, where the record's leaves win and the text parse only
 * fills what the record left empty (Ingest D4, docs/EXNORM.md). Addresses are
 * validated by the normalizer (lib/ipAddress endpointIp).
 */
import { normalizeLog } from "../logNormalizer";

export interface StructuredRecordFields {
  sourceIp?: string;
  destinationIp?: string;
  port?: number;
  protocol?: string;
  user?: string;
  action?: string;
  normalizedPayload?: Record<string, unknown>;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/** The typed fields and ExNorm document of one structured record; empty for a non-object. */
export function structuredRecordFields(rec: unknown): StructuredRecordFields {
  if (!isPlainObject(rec)) return {};
  const n = normalizeLog(rec);
  const doc = isPlainObject(n.normalizedPayload) && Object.keys(n.normalizedPayload).length > 0
    ? (n.normalizedPayload as Record<string, unknown>)
    : undefined;
  return {
    sourceIp: n.sourceIp,
    destinationIp: n.destinationIp,
    port: n.port,
    protocol: n.protocol,
    user: n.user,
    action: n.action,
    normalizedPayload: doc,
  };
}

/**
 * OpenTelemetry semantic-convention attributes → the ECS shape the normalizer
 * reads. OTLP names the peer that connected `client.*` (older: `net.peer.*`,
 * `source.*`) and the endpoint it reached `server.*`; ECS calls them source and
 * destination. Only keys present are emitted, and a `server.address` that is a
 * name rather than an address becomes `destination.domain`, not an IP.
 */
export function semconvToEcs(attrs: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const get = (...keys: string[]): unknown => {
    for (const k of keys) { const v = attrs[k]; if (v !== undefined && v !== null && v !== "") return v; }
    return undefined;
  };
  const set = (path: string, v: unknown) => {
    if (v === undefined) return;
    const parts = path.split(".");
    let cur: Record<string, unknown> = out;
    for (let i = 0; i < parts.length - 1; i++) {
      const next = cur[parts[i]];
      if (!isPlainObject(next)) cur[parts[i]] = {};
      cur = cur[parts[i]] as Record<string, unknown>;
    }
    cur[parts[parts.length - 1]] = v;
  };
  const looksLikeIp = (v: unknown) => typeof v === "string" && (/^[\d.]+$/.test(v) || v.includes(":"));
  const src = get("client.address", "source.address", "source.ip", "net.peer.ip", "net.sock.peer.addr");
  if (looksLikeIp(src)) set("source.ip", src); else if (src !== undefined) set("source.domain", src);
  set("source.port", get("client.port", "source.port", "net.peer.port", "net.sock.peer.port"));
  const dst = get("server.address", "destination.address", "destination.ip", "net.sock.host.addr", "net.host.ip");
  if (looksLikeIp(dst)) set("destination.ip", dst); else if (dst !== undefined) set("destination.domain", dst);
  set("destination.port", get("server.port", "destination.port", "net.host.port", "net.sock.host.port"));
  set("network.protocol", get("network.protocol.name", "net.protocol.name"));
  set("network.transport", get("network.transport", "net.transport"));
  set("user.name", get("user.name", "enduser.id", "user.id"));
  set("host.name", get("host.name", "host.hostname"));
  set("host.id", get("host.id"));
  set("process.name", get("process.executable.name", "process.name"));
  set("process.pid", get("process.pid"));
  set("process.executable", get("process.executable.path"));
  set("process.command_line", get("process.command_line"));
  set("url.full", get("url.full", "http.url"));
  set("url.original", get("url.original"));
  set("http.request.method", get("http.request.method", "http.method"));
  set("http.response.status_code", get("http.response.status_code", "http.status_code"));
  set("user_agent.original", get("user_agent.original", "http.user_agent"));
  set("event.action", get("event.action"));
  set("event.outcome", get("event.outcome"));
  return out;
}
