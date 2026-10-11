/**
 * One spelling per category concept.
 *
 * `security_logs.category` is a FILTER and GROUPING dimension, so two spellings
 * of one concept are two buckets: a query for one silently misses the other.
 * server/logParsers.ts therefore folds case and separators on every parsed line
 * (`AI-Platform`, `ai platform`, `ai-platform` → `ai_platform`) — a correct
 * change that fixed the storage side and silently broke the READING side,
 * because nothing folded the literals that code compares against.
 *
 * What that cost, measured against a live database before this module existed:
 *
 *   · server/uebaEngine.ts guarded three AI-agent detectors on
 *     `l.category !== "ai-platform"`. Every stored row says `ai_platform`, so
 *     all three were dead code — agent_tool_divergence and
 *     agent_server_divergence could not fire on any input.
 *   · server/autoInvestigationTrigger.ts compared the same hyphenated literal
 *     in isEligible(), and `ai-platform` is the DEFAULT scope. Autonomous
 *     investigation refused every offense on a stock install.
 *   · server/detectionCoverage.ts keyed CATEGORY_TO_CLASSES by seven hyphenated
 *     names. Each was unreachable, so telemetry in those categories earned no
 *     ATT&CK coverage credit.
 *
 * None of that failed anything. A detector that cannot fire looks exactly like
 * a quiet network.
 *
 * So the fold lives here, once, and both sides use it: the parser folds what it
 * writes, and every comparison folds what it compares. A literal written with
 * hyphens is then still correct, because it is canonicalised before use.
 *
 * #StumpIndustriesLLC;)
 */

/**
 * Canonical form of a log category: lower-cased, with runs of whitespace and
 * hyphens collapsed to a single underscore.
 *
 * Deliberately NOT a pass-list. server/logParsers.ts emits ~150 legitimate
 * vendor-specific categories beyond any house vocabulary, and dropping those to
 * a default would lose more than the duplicate spellings ever cost. This
 * normalises the SPELLING and nothing else.
 */
export function foldLogCategory(value: unknown): string {
  if (typeof value !== "string") return "";
  return value.trim().toLowerCase().replace(/[\s-]+/g, "_");
}

/** True when two category values name the same concept, whichever spelling. */
export function sameLogCategory(a: unknown, b: unknown): boolean {
  const fa = foldLogCategory(a);
  return fa !== "" && fa === foldLogCategory(b);
}

/**
 * Category names that appear in CODE — compared against, switched on, or used
 * as a lookup key. Already canonical, so a comparison against one of these
 * needs no fold at the call site.
 *
 * A category that is only ever WRITTEN by a parser does not belong here; the
 * parser folds it on the way out and nothing reads it by name.
 */
export const LOG_CATEGORY = {
  /** Anything the AI parsers or the Agent Identity Service produced. */
  AI_PLATFORM: "ai_platform",
} as const;

/**
 * The ECS `event.category` list for a house category, where the house name
 * determines one.
 *
 * `event.category` was populated on 66 of 3,255 corpus records, and all 66 came
 * from one source: the Windows/Sysmon event-id table in the normalizer, which
 * is the only thing that ever wrote it. Every record carries a house `category`
 * and none of them reached the ECS column — so a rule, dashboard or ExQL query
 * naming `event.category`, which the field catalogue advertises alongside the
 * house column, resolved to "" on 98% of the data.
 *
 * TWO WAYS TO FILL IT, and the other one is a trap. The normalizer holds the
 * whole normalised record, so a category could be inferred from WHICH SECTIONS
 * ARE POPULATED — a user and an auth action means authentication, a source and
 * destination address means network. Measured, that is manufacturing: of the
 * 1,164 records whose house category is `security`, 1,048 come from one
 * synthetic fixture whose every line carries the same boilerplate
 * (`user=jdoe src_ip=203.0.113.5 dst_ip=10.0.0.8 …`), and 801 of them would
 * have been categorised `user+src+dst` from that template rather than from
 * anything the event says. So this maps the house NAME, which is a table a
 * reader can audit, and refuses what the table cannot answer.
 *
 * WHAT IS REFUSED, and why it is not an oversight:
 *
 *   · `security` (1,164 records, the largest bucket) — ECS has no `security`
 *     category. It is the house's default for "a security product said
 *     something", which is every record here, so it narrows nothing.
 *   · `endpoint` / `edr` (98) — an EDR event may be a process, a file, a
 *     network connection or malware, and the house name does not say which.
 *     The Sysmon table already categorises the endpoint records that state an
 *     event id.
 *   · `cloud` / `cloud_security` / `siem` / `soar` / `monitoring` / `itsm` /
 *     `devops` / `mdm` / `ai_platform` / `ot_security` / `container_security` /
 *     `supply_chain_security` / `asset_management` / `application` / `system` /
 *     `syslog` / `dlp` — each names a PRODUCT CLASS or a deployment concern,
 *     not a kind of event, and ECS has no member that means any of them.
 *
 * An unmapped category leaves the column empty, which is the same trade the
 * protocol and action pass-lists make: a name nobody listed resolves to an
 * empty column rather than a wrong one.
 *
 * Multi-valued where the house name genuinely covers two ECS members — a WAF
 * inspects HTTP and detects intrusions, a proxy is network and web — which
 * `event.category` is an array to express.
 */
const ECS_CATEGORY_BY_HOUSE: Readonly<Record<string, readonly string[]>> = {
  // ── identity and access ──
  authentication: ["authentication"],
  identity: ["iam"],
  iam: ["iam"],
  privileged_access: ["iam"],
  // ── network ──
  network: ["network"],
  firewall: ["network"],
  vpn: ["network"],
  dns: ["network"],
  proxy: ["network", "web"],
  // ── detection ──
  ids: ["intrusion_detection"],
  waf: ["intrusion_detection", "web"],
  malware: ["malware"],
  threat: ["threat"],
  threat_intel: ["threat"],
  threat_detection: ["threat"],
  // ── the thing acted upon ──
  database: ["database"],
  email: ["email"],
  email_security: ["email"],
  // `email_threat` is the house category Barracuda and two others write, and it
  // was absent from this table — so five email records got no ECS category, and
  // the email harvest, which reads this table as half its witness, did not see
  // them as email records either.
  email_threat: ["email"],
  file: ["file"],
  storage: ["file"],
  process: ["process"],
  registry: ["registry"],
  web: ["web"],
  webserver: ["web"],
  api_gateway: ["api"],
  // ── posture ──
  vulnerability: ["vulnerability"],
  configuration: ["configuration"],
  compliance: ["configuration"],
};

/** The ECS categories the ECS specification allows, for the gate to read. */
export const ECS_EVENT_CATEGORIES: readonly string[] = [
  "api", "authentication", "configuration", "database", "driver", "email", "file", "host",
  "iam", "intrusion_detection", "library", "malware", "network", "package", "process",
  "registry", "session", "threat", "vulnerability", "web",
];

/**
 * The ECS `event.category` list a house category determines, or undefined.
 *
 * Folds the spelling first, so a parser that wrote `Email-Security` maps the
 * same as one that wrote `email_security` — the reason this module exists.
 */
export function ecsCategoriesForHouseCategory(value: unknown): readonly string[] | undefined {
  const folded = foldLogCategory(value);
  if (!folded) return undefined;
  return Object.prototype.hasOwnProperty.call(ECS_CATEGORY_BY_HOUSE, folded)
    ? ECS_CATEGORY_BY_HOUSE[folded]
    : undefined;
}
