/**
 * Shared password strength policy.
 *
 * Four independent call sites each carried their own bare `password.length < 8`
 * check (localAuth register + change-password, routes.ts admin create-user +
 * admin reset-password). A length floor alone accepts the passwords that
 * actually appear at the top of every breach corpus: verified against the
 * running server, `POST /api/users` happily created accounts with the password
 * `12345678` and with `password`. Those accounts hold SOC analyst access —
 * security telemetry plus response actions like isolate_host and block_ip — so
 * the weakest credentials in existence guarding them is a real exposure.
 *
 * This centralises the policy so the four sites cannot drift again, and adds
 * the cheap, high-value checks a length floor misses. It is deliberately NOT a
 * sprawling composition ruleset (forced symbol/digit classes push users toward
 * predictable `Password1!` shapes); it targets the specific failures that show
 * up in credential-stuffing lists:
 *
 *   • the well-known breached passwords themselves,
 *   • single-character repeats (`aaaaaaaa`, `11111111`),
 *   • straight keyboard/alphabet/digit runs (`12345678`, `abcdefgh`, `qwertyui`),
 *   • the account's own email local-part or name (a classic default).
 *
 * The 8-character minimum is unchanged, so nothing that previously passed for
 * length reasons alone starts failing except the cases above.
 */

/** Most-breached passwords, normalised to lowercase. Kept short and specific. */
const BREACHED = new Set([
  "password", "password1", "password123", "passw0rd", "p@ssword", "p@ssw0rd",
  "12345678", "123456789", "1234567890", "123456", "1234567",
  "qwerty", "qwerty123", "qwertyui", "qwertyuiop", "1qaz2wsx", "zaq12wsx",
  "letmein", "welcome", "welcome1", "iloveyou", "admin123", "administrator",
  "sunshine", "princess", "football", "baseball", "dragon", "monkey",
  "abc12345", "a1b2c3d4", "trustno1", "starwars", "whatever", "superman",
  "changeme", "changeit", "secret", "default", "temp1234", "test1234",
  "root1234", "toor1234", "passwort", "contrasena", "motdepasse",
]);

/** Ordered character runs that a sequential check should catch in either direction. */
const RUNS = [
  "abcdefghijklmnopqrstuvwxyz",
  "0123456789",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
];

export const PASSWORD_MIN_LENGTH = 8;

function isSingleCharRepeat(pw: string): boolean {
  return pw.length > 0 && new Set(pw).size === 1;
}

/** True when the whole password is a straight run off one of the rows above. */
function isSequentialRun(pw: string): boolean {
  const lower = pw.toLowerCase();
  if (lower.length < 4) return false;
  const reversed = [...lower].reverse().join("");
  return RUNS.some((row) => row.includes(lower) || row.includes(reversed));
}

/**
 * Returns a human-readable rejection reason, or null when the password is
 * acceptable. Callers should surface the reason directly — it tells the user
 * what to fix without revealing anything about other accounts.
 *
 * `identity` optionally carries the account's email / names so the password
 * can be rejected for being one of them.
 */
export function validatePasswordStrength(
  password: unknown,
  identity: { email?: string | null; firstName?: string | null; lastName?: string | null } = {},
): string | null {
  if (typeof password !== "string" || password.length < PASSWORD_MIN_LENGTH) {
    return `Password must be at least ${PASSWORD_MIN_LENGTH} characters`;
  }

  const lower = password.toLowerCase();

  // Check the raw value AND the form with trailing digits removed: appending a
  // digit or two is the single most common way a breached password is "made
  // strong" (letmein1, monkey12, dragon2024), and it defeats a plain lookup.
  const digitStripped = lower.replace(/\d+$/, "");
  if (BREACHED.has(lower) || (digitStripped.length >= 5 && BREACHED.has(digitStripped))) {
    return "Password is one of the most commonly breached passwords — choose something less predictable";
  }
  if (isSingleCharRepeat(password)) {
    return "Password cannot be a single repeated character";
  }
  if (isSequentialRun(password)) {
    return "Password cannot be a straight keyboard or alphabet sequence";
  }

  // The account's own identifiers are the first thing an attacker tries.
  const localPart = String(identity.email ?? "").split("@")[0].toLowerCase();
  const candidates = [localPart, String(identity.firstName ?? "").toLowerCase(), String(identity.lastName ?? "").toLowerCase()]
    .filter((c) => c.length >= 3);
  if (candidates.some((c) => lower === c || lower === `${c}123` || lower === `${c}1`)) {
    return "Password must not be your name or email address";
  }

  return null;
}
