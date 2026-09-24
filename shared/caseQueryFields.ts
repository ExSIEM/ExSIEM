/**
 * The vocabulary of case search — ONE list, read by the parser and by the UI.
 *
 * The server compiles a query with it, the search bar offers completions from
 * it, and the help panel is generated from it. A field the parser understands
 * but the UI never mentions is a feature nobody finds; a field the UI suggests
 * but the parser rejects is a search box that errors on its own suggestion.
 * tests/case-search.test.ts asserts the two halves cover each other exactly.
 *
 * #StumpIndustriesLLC;)
 */

export type CaseFieldKind =
  /** Fixed set of values. `values` lists them; the UI completes on them. */
  | "enum"
  /** An ordered enum — supports >= <= > < as well as : */
  | "ordered"
  /** Free text, matched case-insensitively as a substring. */
  | "text"
  /** A whole number; supports >= <= > < */
  | "number"
  /** A timestamp; supports >= <= > < and relative ages like 7d, 24h, 2w. */
  | "date"
  /** A person: an id, an email, a username, `me`, or `none`. */
  | "user"
  /** true / false. */
  | "boolean"
  /** Matches inside the case's child records rather than the case row. */
  | "child";

export interface CaseQueryField {
  /** Canonical token, as written in a query. */
  name: string;
  /** Other spellings that mean the same thing. */
  aliases?: readonly string[];
  kind: CaseFieldKind;
  /** One line, shown in the help panel and the completion list. */
  help: string;
  /** For enum/ordered — the accepted values, in order where order matters. */
  values?: readonly string[];
  /** A query fragment a human can read and copy. */
  example: string;
}

/** Severity and priority share one ordering, lowest first. */
export const CASE_SEVERITY_ORDER = ["low", "medium", "high", "critical"] as const;
export const CASE_STATUS_VALUES = ["open", "in_progress", "pending", "resolved", "closed"] as const;
export const CASE_DISPOSITION_VALUES = ["true_positive", "false_positive", "benign", "duplicate"] as const;

/**
 * `is:` and `has:` are the shorthands an analyst actually types. They are
 * listed as values rather than as fields so the completion list can offer them.
 */
export const CASE_IS_VALUES = [
  "open", "closed", "resolved", "active", "assigned", "unassigned", "mine",
  "breached", "at_risk", "overdue", "linked", "pinned", "escalated",
] as const;
export const CASE_HAS_VALUES = [
  "evidence", "attachment", "comment", "offense", "ticket", "sla",
  "disposition", "notes", "tag", "assignee",
] as const;

export const CASE_QUERY_FIELDS: readonly CaseQueryField[] = [
  { name: "status", kind: "enum", values: CASE_STATUS_VALUES,
    help: "Where the case sits in the workflow.", example: "status:open" },
  { name: "priority", kind: "ordered", values: CASE_SEVERITY_ORDER,
    help: "The priority a human set (or the default). Comparable: priority>=high.", example: "priority>=high" },
  { name: "severity", kind: "ordered", values: CASE_SEVERITY_ORDER,
    help: "How bad the underlying activity is. Comparable.", example: "severity:critical" },
  { name: "category", kind: "text",
    help: "The case's category, matched as a substring.", example: "category:phishing" },
  { name: "disposition", kind: "enum", values: CASE_DISPOSITION_VALUES,
    help: "The conclusion recorded when the case was resolved or closed.", example: "disposition:false_positive" },
  { name: "assignee", aliases: ["assigned", "owner"], kind: "user",
    help: "Who owns it. `me` is you; `none` is unassigned.", example: "assignee:me" },
  { name: "creator", aliases: ["createdby", "reporter"], kind: "user",
    help: "Who opened it.", example: "creator:me" },
  { name: "closedby", kind: "user",
    help: "Who closed it.", example: "closedby:me" },
  { name: "tag", aliases: ["tags", "label"], kind: "text",
    help: "One of the case's tags. Repeat the term to require several.", example: "tag:ransomware" },
  { name: "offense", kind: "text",
    help: "The linked offense's id, or `none` for cases with no offense.", example: "offense:none" },
  { name: "score", aliases: ["triage", "triagescore"], kind: "number",
    help: "The computed triage score, 0–100. Comparable.", example: "score>=75" },
  { name: "evidence", aliases: ["evidencecount"], kind: "number",
    help: "How many pieces of evidence are attached. Comparable.", example: "evidence>=3" },
  { name: "activity", aliases: ["activitycount"], kind: "number",
    help: "How many timeline entries it has. Comparable.", example: "activity:0" },
  { name: "created", aliases: ["opened", "age"], kind: "date",
    help: "When it was opened. `created:<7d` is the last week; `created:>30d` is older than a month.", example: "created:<7d" },
  { name: "updated", kind: "date",
    help: "When it last changed.", example: "updated:>14d" },
  { name: "closed", kind: "date",
    help: "When it was closed.", example: "closed:<24h" },
  { name: "due", aliases: ["sladeadline", "deadline"], kind: "date",
    help: "The SLA deadline. `due:<4h` is what is about to breach.", example: "due:<4h" },
  { name: "id", aliases: ["case"], kind: "text",
    help: "The case id, whole or a prefix, with or without the leading #.", example: "id:9f3c1a7e" },
  { name: "title", kind: "text",
    help: "Substring of the title only.", example: 'title:"failed logon"' },
  { name: "description", aliases: ["desc"], kind: "text",
    help: "Substring of the description only.", example: "description:powershell" },
  { name: "notes", aliases: ["resolution", "resolutionnotes"], kind: "text",
    help: "Substring of the resolution notes.", example: "notes:contained" },
  { name: "comment", aliases: ["activitytext", "timeline"], kind: "child",
    help: "Text in any timeline entry — what the analysts actually wrote.", example: 'comment:"escalated to IR"' },
  { name: "evidencetext", aliases: ["artifact"], kind: "child",
    help: "Text in any attached evidence record.", example: "evidencetext:mimikatz" },
  { name: "file", aliases: ["attachment", "filename"], kind: "child",
    help: "Name of any attached file.", example: "file:.eml" },
  { name: "question", kind: "child",
    help: "Text in an information request sent from the case.", example: "question:vpn" },
  { name: "answer", kind: "child",
    help: "Text in an answer that came back.", example: "answer:approved" },
  { name: "ticket", kind: "child",
    help: "The linked external ticket's key, or its provider.", example: "ticket:SEC-1042" },
  { name: "is", kind: "enum", values: CASE_IS_VALUES,
    help: "A state shorthand.", example: "is:unassigned" },
  { name: "has", kind: "enum", values: CASE_HAS_VALUES,
    help: "Whether the case carries something at all.", example: "has:ticket" },
];

/** Canonical name for a token the user typed, or null when it is not a field. */
export function resolveCaseField(token: string): CaseQueryField | null {
  const t = token.toLowerCase();
  for (const f of CASE_QUERY_FIELDS) {
    if (f.name === t || (f.aliases ?? []).includes(t)) return f;
  }
  return null;
}

/** Every spelling the parser accepts, for the UI's completion list. */
export const CASE_QUERY_TOKENS: readonly string[] =
  CASE_QUERY_FIELDS.flatMap((f) => [f.name, ...(f.aliases ?? [])]).sort();
