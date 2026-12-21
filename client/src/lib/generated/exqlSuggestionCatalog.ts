/**
 * GENERATED FILE — do not hand-edit.
 *
 * Regenerate with `npx tsx tools/extract-exql-suggestion-catalog.ts --write`
 * after server/exqlEngine.ts's EXQL_SHORTCUT_SPECS or KV_ALLOWED_FIELDS
 * changes. tests/exql-suggestion-catalog-matches-source.test.ts fails the
 * build if this file drifts from the engine it mirrors.
 */
export interface ExqlShortcutEntry {
  id: string;
  names: string[];
}

export const EXQL_SUGGESTION_SHORTCUTS: readonly ExqlShortcutEntry[] = [
  { id: "host", names: ["host", "hostname"] },
  { id: "app", names: ["app"] },
  { id: "domain", names: ["domain"] },
  { id: "email", names: ["email"] },
  { id: "process", names: ["process"] },
  { id: "org", names: ["org", "dept"] },
  { id: "rule", names: ["rule"] },
  { id: "agent", names: ["agent"] },
  { id: "sensor", names: ["sensor"] },
  { id: "source", names: ["source"] },
  { id: "message", names: ["message", "msg", "log", "logtext"] },
  { id: "hour", names: ["hour", "hours"] },
  { id: "day", names: ["day", "days"] },
  { id: "tz", names: ["tz"] },
  { id: "net", names: ["net", "cidr"] },
  { id: "src", names: ["src", "src_ip", "srcip", "sourceIp", "source_ip"] },
  { id: "dst", names: ["dst", "dest", "destination", "dst_ip", "dstip", "destIp", "destinationIp", "destination_ip"] },
  { id: "mitre", names: ["mitre"] },
  { id: "mitre_tactic", names: ["mitre"] },
  { id: "ttp", names: ["ttp"] },
  { id: "tactic", names: ["tactic"] },
  { id: "technique", names: ["technique"] },
  { id: "hash", names: ["hash"] },
  { id: "cve", names: ["cve"] },
  { id: "actor", names: ["actor"] },
  { id: "sig", names: ["sig"] },
  { id: "family", names: ["family"] },
  { id: "verdict", names: ["verdict"] },
  { id: "asn", names: ["asn"] },
  { id: "os", names: ["os"] },
  { id: "country", names: ["country"] },
  { id: "eventid", names: ["eventid", "eid"] },
  { id: "logontype", names: ["logontype"] },
  { id: "cmdline", names: ["cmdline"] },
  { id: "regkey", names: ["regkey"] },
  { id: "filepath", names: ["filepath"] },
  { id: "sha256", names: ["sha256"] },
  { id: "sha1", names: ["sha1"] },
  { id: "md5", names: ["md5"] },
  { id: "file", names: ["file"] },
  { id: "cmd", names: ["cmd"] },
  { id: "url", names: ["url"] },
  { id: "status", names: ["status"] },
  { id: "method", names: ["method"] },
  { id: "bytes", names: ["bytes"] },
  { id: "alert", names: ["alert"] },
  { id: "offense", names: ["offense"] },
  { id: "id", names: ["id"] },
  { id: "storageTier", names: ["storageTier"] },
  { id: "tag", names: ["tag"] },
  { id: "flag_high", names: ["high"] },
  { id: "flag_medium", names: ["med", "medium"] },
  { id: "flag_low", names: ["low"] },
  { id: "flag_critical", names: ["crit", "critical"] },
  { id: "flag_warn", names: ["warn", "warning"] },
  { id: "flag_info", names: ["info", "informational"] },
  { id: "flag_error", names: ["err", "error", "errors"] },
  { id: "flag_allowed", names: ["allow", "allowed"] },
  { id: "flag_blocked", names: ["block", "blocked"] },
  { id: "flag_denied", names: ["deny", "denied"] },
  { id: "flag_failed", names: ["fail", "failed"] },
  { id: "flag_success", names: ["success", "successful"] },
  { id: "tenant", names: ["tenant"] },
];

export const EXQL_SUGGESTION_KV_FIELDS: readonly string[] = [
  "source", "level", "category", "sourceip", "destinationip", "user", "action", "protocol", "hostname", "severity", "status", "entity", "port", "type", "criticality", "risklevel", "assignedto", "ruletype", "threatscore", "threat_score", "riskscore", "confidence", "message", "issecurityrelevant", "is_security_relevant", "storagetier", "src_ip", "srcip", "src", "dst_ip", "dstip", "dst", "dest", "destination", "source_ip", "destination_ip", "src_port", "srcport", "dst_port", "dstport", "appname", "proc", "vendor", "product", "username", "account", "uname",
];
