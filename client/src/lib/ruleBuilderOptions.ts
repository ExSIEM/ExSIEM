// Shared field / operator / value metadata for every rule builder in the app
// (suppression rules, correlation rules, and any future condition builder).
//
// Keeping this in one place means the "Field", operator and "Value" pickers are
// populated and consistent everywhere, and the operator lists stay in lock-step
// with what each backend engine actually implements:
//   - suppression → server/suppressionEngine.ts  (camelCase operators)
//   - correlation → server/realtimePipeline.ts    (snake_case operators)
// The two engines use different operator spellings, so they get separate lists;
// the field lists and value suggestions are shared.

import { EXNORM_FIELDS } from "@shared/exnorm";

export interface FieldOption {
  value: string;
  label: string;
  description?: string;
}

export interface OperatorOption {
  value: string;
  label: string;
  /** true when the value is a comma-separated list (in / not in / contains any). */
  list?: boolean;
  /** true when the operator needs no value at all (exists / not exists). */
  noValue?: boolean;
}

// ── Fields ────────────────────────────────────────────────────────────────────

// Fields a SUPPRESSION rule can match on. These mirror the alertData object the
// suppression engine builds from the trigger log (server/realtimePipeline.ts), so
// every field offered here actually resolves at match time.
export const SUPPRESSION_FIELDS: FieldOption[] = [
  { value: "message",       label: "message",       description: "Full log / alert message text" },
  { value: "sourceIp",      label: "sourceIp",      description: "Source IP address" },
  { value: "destinationIp", label: "destinationIp", description: "Destination IP address" },
  { value: "category",      label: "category",      description: "Event category" },
  { value: "source",        label: "source",        description: "Log source / device" },
  { value: "level",         label: "level",         description: "Severity level (error/warn/info)" },
  { value: "user",          label: "user",          description: "Username associated with the event" },
  { value: "port",          label: "port",          description: "Network port" },
  { value: "protocol",      label: "protocol",      description: "Network protocol (tcp/udp/icmp)" },
  { value: "action",        label: "action",        description: "Action taken (allow/deny/block)" },
  { value: "threatScore",   label: "threatScore",   description: "Numeric threat score (0-100)" },
];

// Fields a CORRELATION rule condition can match on. The engine reads
// log[field] directly, so these are the common top-level log columns; power users
// can still type a custom payload path (the field control accepts free text).
export const CORRELATION_FIELDS: FieldOption[] = [
  { value: "message",        label: "message",        description: "Full log message text" },
  { value: "source",         label: "source",         description: "Log source / device" },
  { value: "level",          label: "level",          description: "Severity level (error/warn/info)" },
  { value: "category",       label: "category",       description: "Event category" },
  { value: "sourceIp",       label: "sourceIp",       description: "Source IP address" },
  { value: "destinationIp",  label: "destinationIp",  description: "Destination IP address" },
  { value: "port",           label: "port",           description: "Network port" },
  { value: "protocol",       label: "protocol",       description: "Network protocol" },
  { value: "action",         label: "action",         description: "Action taken (allow/deny/block)" },
  { value: "user",           label: "user",           description: "Username associated with the event" },
  { value: "hostname",       label: "hostname",       description: "Host where the event occurred" },
  { value: "threatScore",    label: "threatScore",    description: "Numeric threat score (0-100)" },
  // ECS event.type is a LIST (start, end, creation, deletion, access, change, allowed, denied, …): it matches by member, and the old "login, connection" copy named values no record carries (2026-10-13).
  { value: "event_type",     label: "event_type",     description: "Event type — ECS event.type list: start, end, creation, deletion, access, change, allowed, denied, …" },
  { value: "process_name",   label: "process_name",   description: "Process name" },
  { value: "parent_process", label: "parent_process", description: "Parent process name" },
  // Every ExNorm short name (shared/exnorm.ts) the engine resolves — cmdline,
  // dest_port, EventID's `event_id`, sha256, dns_query, … — after the columns
  // above, which keep their place. Any alias of these resolves too; the short
  // name is the one the picker offers.
  ...EXNORM_FIELDS
    .filter((x) => !["message", "source", "level", "category", "sourceIp", "destinationIp", "port", "protocol", "action", "user", "hostname", "threatScore", "event_type", "process_name", "parent_process"].includes(x.short))
    .map((x) => ({ value: x.short, label: x.short, description: `${x.label} (${x.name})` })),
];

// ── Operators ──────────────────────────────────────────────────────────────────

// Matches the camelCase switch in server/suppressionEngine.ts matchCondition.
export const SUPPRESSION_OPERATORS: OperatorOption[] = [
  { value: "equals",      label: "Equals" },
  { value: "notEquals",   label: "Not Equals" },
  { value: "contains",    label: "Contains" },
  { value: "notContains", label: "Not Contains" },
  { value: "startsWith",  label: "Starts With" },
  { value: "endsWith",    label: "Ends With" },
  { value: "regex",       label: "Regex" },
  { value: "in",          label: "In List", list: true },
  { value: "notIn",       label: "Not In List", list: true },
  { value: "gt",          label: "Greater Than (>)" },
  { value: "lt",          label: "Less Than (<)" },
  { value: "gte",         label: "Greater or Equal (≥)" },
  { value: "lte",         label: "Less or Equal (≤)" },
  { value: "exists",      label: "Exists", noValue: true },
  { value: "notExists",   label: "Not Exists", noValue: true },
];

// Matches the snake_case switch in server/realtimePipeline.ts evaluateCondition.
export const CORRELATION_OPERATORS: OperatorOption[] = [
  { value: "contains",           label: "Contains" },
  { value: "not_contains",       label: "Not Contains" },
  { value: "equals",             label: "Equals" },
  { value: "not_equals",         label: "Not Equals" },
  { value: "starts_with",        label: "Starts With" },
  { value: "ends_with",          label: "Ends With" },
  { value: "regex",              label: "Regex" },
  { value: "not_regex",          label: "Not Regex" },
  { value: "in",                 label: "In List", list: true },
  { value: "not_in",             label: "Not In List", list: true },
  { value: "contains_any",       label: "Contains Any", list: true },
  { value: "not_contains_any",   label: "Not Contains Any", list: true },
  { value: "gt",                 label: "Greater Than (>)" },
  { value: "lt",                 label: "Less Than (<)" },
  { value: "gte",                label: "Greater or Equal (≥)" },
  { value: "lte",                label: "Less or Equal (≤)" },
  { value: "in_referenceset",    label: "In Reference Set" },
  { value: "not_in_referenceset", label: "Not In Reference Set" },
  { value: "exists",             label: "Exists", noValue: true },
  { value: "not_exists",         label: "Not Exists", noValue: true },
];

// ── Value suggestions ───────────────────────────────────────────────────────────

// Common values offered for enum-like fields. The value control stays free-text
// (a datalist), so these are hints — a user can always type something else.
// NOTE: every key here must be a field one of the builders above actually
// offers. `severity` used to sit between `level` and `action`, and it is not a
// field in EITHER list — so the only way to reach it was to type `severity` into
// the free-text field control, at which point this map helpfully offered
// critical/high/medium/low and confirmed the guess. The suppression engine then
// rejected the rule at submit time (B53-UI-001). A suggestion for a field that
// does not exist is not a hint, it is a wrong answer with autocomplete.
export const FIELD_VALUE_SUGGESTIONS: Record<string, string[]> = {
  // Only what the store holds (shared/schema.ts level enum; parsers/common.ts):
  // `level equals critical` or `warning` could never match (2026-10-12).
  level:       ["error", "warn", "info", "debug"],
  action:      ["allow", "deny", "block", "drop", "accept", "reject", "alert"],
  protocol:    ["tcp", "udp", "icmp", "http", "https", "dns", "ssh", "smtp"],
  category:    ["authentication", "network", "endpoint", "malware", "firewall", "ids", "dns", "web", "email", "cloud"],
  event_type:  ["start", "end", "creation", "deletion", "access", "change", "allowed", "denied", "connection", "error", "info"],
  threatScore: ["50", "70", "80", "90", "100"],
  port:        ["22", "80", "443", "3389", "445", "53", "25", "8080"],
};

/** Suggestions for a field's value input, or [] if we have none. */
export function valueSuggestionsFor(field: string): string[] {
  if (!field) return [];
  return FIELD_VALUE_SUGGESTIONS[field] ?? [];
}

// ── Suppression field validation ───────────────────────────────────────────────

// The suppression engine matches against a CLOSED set (SUPPRESSION_ALERT_FIELDS
// in server/suppressionEngine.ts, mirrored by SUPPRESSION_FIELDS above), and
// rejects anything else at the door. Correlation is different on purpose — its
// engine reads log[field] directly, so a custom payload path is a feature there.
// These helpers exist so the suppression builder can hold its own contract at
// EDIT time instead of discovering it on submit.
const SUPPRESSION_FIELD_SET = new Set(SUPPRESSION_FIELDS.map((f) => f.value));

/** True when the suppression engine will accept this field name. */
export function isSuppressionField(field: string): boolean {
  return SUPPRESSION_FIELD_SET.has(field);
}

// Names an operator reasonably reaches for that the engine does not accept, and
// what to use instead. `severity` is the one the audit found, and it needs more
// than a redirect: alert severity reads critical/high/medium/low, while `level`
// carries the LOG level. Silently rewriting `severity equals high` to `level
// equals high` would build a rule that looks right and can never match, which is
// worse than the rejection it replaced — so this tells the operator the field
// AND its vocabulary, and lets them choose the value.
const SUPPRESSION_FIELD_ALIASES: Record<string, string> = {
  severity: "level",
  sev: "level",
  priority: "level",
  loglevel: "level",
  msg: "message",
  message_text: "message",
  src_ip: "sourceIp",
  srcip: "sourceIp",
  source_ip: "sourceIp",
  dst_ip: "destinationIp",
  dstip: "destinationIp",
  destination_ip: "destinationIp",
  destinationip: "destinationIp",
  username: "user",
  hostname: "source",
};

/**
 * Guidance for a suppression field the engine will not accept, or null when the
 * field is fine. Returned as prose because it is shown to the operator.
 */
export function suppressionFieldHint(field: string): string | null {
  if (!field || isSuppressionField(field)) return null;
  const suggested = SUPPRESSION_FIELD_ALIASES[field.toLowerCase()];
  if (suggested === "level") {
    return `Suppression matches the log's "level", not "${field}". ` +
      `Use level with error / warn / info / debug — alert severities like "high" never appear there.`;
  }
  if (suggested) return `Suppression has no "${field}" field. Use "${suggested}".`;
  return `Suppression cannot match on "${field}". Choose one of: ` +
    `${SUPPRESSION_FIELDS.map((f) => f.value).join(", ")}.`;
}
