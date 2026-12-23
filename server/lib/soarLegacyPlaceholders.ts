/**
 * The `$name` placeholders the first shipped playbooks were written with.
 *
 * The engine fills `{{path}}` and nothing else. Twelve of the out-of-box
 * playbooks predate that and say `$user`, `$attacker_ip`, `$user_email` — so a
 * run searched the logs for the literal text "user:$flagged_user", posted to
 * "/api/users/$user_id/suspend", and opened a ticket titled "Compromised
 * Credential - Account Secured: $user". Those rows are already in every
 * tenant's playbook table, and operators have copied and edited them, so
 * rewriting the shipped file would not reach them. The engine reads the old
 * spelling instead: each known name becomes the `{{triggerData.…}}` token for
 * the fact it meant, before interpolation.
 *
 * A name the trigger cannot supply (`$manager_email` — an alert does not know
 * anyone's manager) still becomes a `{{…}}` token. It then stays unresolved,
 * which every executor already treats as "absent": dropped from a recipient
 * list, stripped from a title, refused as a target. The step says what it
 * lacked instead of acting on a dollar sign.
 */

/** What each legacy name meant, as a trigger-data path. */
const LEGACY: Record<string, string> = {
  user: "triggerData.user",
  flagged_user: "triggerData.user",
  actor_identity: "triggerData.user",
  user_id: "triggerData.user",
  attacker_ip: "triggerData.sourceIp",
  host: "triggerData.sourceIp",
  c2_ip: "triggerData.destinationIp",
  c2_domain: "triggerData.domain",
  target_asset: "triggerData.hostname",
  user_email: "triggerData.userEmail",
  manager_email: "triggerData.managerEmail",
  sender_domain: "triggerData.senderDomain",
  phishing_subject: "triggerData.emailSubject",
  phishing_url: "triggerData.url",
  affected_users: "triggerData.affectedUsers",
  affected_resources: "triggerData.affectedResources",
};

const TOKEN = new RegExp(`\\$(${[...Object.keys(LEGACY), "date"].sort((a, b) => b.length - a.length).join("|")})(?![A-Za-z0-9_])`, "g");

/**
 * Step types whose text is a program, where `$host` or `$user` is the
 * language's own variable and must reach the interpreter untouched.
 */
const PROGRAM_STEPS = new Set(["run_script", "custom_script", "script"]);

function upgrade(value: unknown, today: string): unknown {
  if (typeof value === "string") {
    if (!value.includes("$")) return value;
    return value.replace(TOKEN, (_m, name: string) => (name === "date" ? today : `{{${LEGACY[name]}}}`));
  }
  if (Array.isArray(value)) return value.map((v) => upgrade(v, today));
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = upgrade(v, today);
    return out;
  }
  return value;
}

/** A step's settings with every legacy `$name` rewritten to the token the engine fills. */
export function upgradeLegacyPlaceholders<T extends Record<string, any>>(actionType: string, config: T, now: Date = new Date()): T {
  if (PROGRAM_STEPS.has(actionType)) return config;
  return upgrade(config, now.toISOString().slice(0, 10)) as T;
}

/** The legacy names this module understands, for the gate that checks the shipped playbooks use no others. */
export const LEGACY_PLACEHOLDER_NAMES: readonly string[] = [...Object.keys(LEGACY), "date"];
