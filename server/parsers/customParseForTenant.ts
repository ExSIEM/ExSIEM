/**
 * Only the custom-parser step of parseLogLine, for one tenant (audit 110 ING-17).
 *
 * Returns exactly what parseLogLine would get from the custom-parser hook for
 * this line — same truncation, trim and the same two early exits that skip the
 * whole chain — or null when no custom parser claims it. For a path whose full
 * parse ran WITHOUT tenant context: the syslog listener parses on worker
 * threads, where no custom-parser hook exists, so a tenant's custom parser —
 * which owns its format on HTTP — never ran for the same line over syslog. The
 * listener asks this on the main thread after the workers return.
 *
 * Kept out of server/logParsers.ts, which is past the module-size ratchet's
 * baseline: logParsers only exposes the hook it already owns.
 */
import { getCustomParserHook } from "../logParsers";
import { _MAX_PARSE_BYTES, _hasLongUnbrokenRun, _isPlainUnstructured } from "../logParseGuards";
import type { NormalizedLog } from "./common";

export function customParseForTenant(line: string, tenantId?: string): NormalizedLog | null {
  const hook = getCustomParserHook();
  if (!hook) return null;
  const capped = line.length > _MAX_PARSE_BYTES ? line.slice(0, _MAX_PARSE_BYTES) + "…[truncated]" : line;
  const trimmed = capped.trim();
  if (!trimmed || _hasLongUnbrokenRun(trimmed) || _isPlainUnstructured(trimmed)) return null;
  try { return hook(trimmed, tenantId); } catch { return null; }
}
