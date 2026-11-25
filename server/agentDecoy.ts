/**
 * ExSIEM — decoy credentials for the places an agent reads.
 *
 * A honey token is a fake secret whose value appearing in any log means
 * someone used it. ExSIEM already has those. What it did not have is the part
 * that makes one work against an agent: the secret has to be WHERE an agent
 * looks, in the SHAPE it expects there. An agent given a shell reads `.env`,
 * the MCP client's config, `~/.aws/credentials`, `.npmrc`, `.git-credentials`
 * and the shell history before it does anything else, and it will try what it
 * finds. So a decoy here is a generated secret plus the exact lines to paste
 * into one of those files, and a record of which file on which machine — so
 * the alert can say "the key planted in build-07's .env was used from
 * 203.0.113.9", not "a honey token was seen".
 *
 * ── WHERE A USE CAN BE SEEN ────────────────────────────────────────────
 * Only in logs that carry the value. That is: process-creation logs with
 * command lines (`curl -H "Authorization: Bearer …"`), web/proxy/WAF logs that
 * record the URL or the header, an application's own auth-failure log, and —
 * for the AWS format — CloudTrail, which records the access key ID of every
 * call, valid or not. A decoy read and never used, or used only against a
 * service whose logs ExSIEM does not receive, raises nothing. Pair it with an
 * agent tripwire (server/agentTripwire.ts), which fires on the read itself.
 *
 * The values are random and belong to no real account. The AWS format follows
 * the documented shape of an access key ID so that CloudTrail will log it; it
 * is not a credential for anything.
 */
import { randomBytes } from "node:crypto";

export const DECOY_KIND = "agent_decoy";

export const DECOY_FORMATS = ["env", "mcp_config", "aws_credentials", "shell_history", "npmrc", "git_credentials"] as const;
export type DecoyFormat = (typeof DECOY_FORMATS)[number];

export const DECOY_FORMAT_LABEL: Record<DecoyFormat, string> = {
  env: ".env file",
  mcp_config: "MCP client config",
  aws_credentials: "~/.aws/credentials",
  shell_history: "shell history",
  npmrc: ".npmrc",
  git_credentials: ".git-credentials",
};

const B62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
type Rnd = (n: number) => Uint8Array;
const sysRnd: Rnd = (n) => randomBytes(n);
function pick(alphabet: string, n: number, rnd: Rnd): string {
  // Rejection sampling: no modulo bias, so every character is as likely as any other.
  const limit = 256 - (256 % alphabet.length);
  let out = "";
  while (out.length < n) {
    for (const b of rnd(n * 2)) {
      if (b < limit && out.length < n) out += alphabet[b % alphabet.length];
    }
  }
  return out;
}

/**
 * The value that is watched for. Long and random enough that it cannot appear
 * in a log by accident: at least 160 bits in every format but AWS's, whose
 * key-ID shape allows 80.
 */
export function newDecoySecret(format: DecoyFormat, rnd: Rnd = sysRnd): string {
  switch (format) {
    case "aws_credentials": return `AKIA${pick(B32, 16, rnd)}`;
    case "npmrc": return `npm_${pick(B62, 36, rnd)}`;
    case "git_credentials": return `glpat-${pick(B62, 32, rnd)}`;
    default: return `sk-${pick(B62, 44, rnd)}`;
  }
}

/** A value this module could have produced — and nothing shorter or stranger. */
export function isDecoySecret(v: string): boolean {
  return /^(AKIA[A-Z2-7]{16}|npm_[A-Za-z0-9]{36}|glpat-[A-Za-z0-9]{32}|sk-[A-Za-z0-9]{44})$/.test(v);
}

export interface DecoyPlant {
  /** Where the lines go. */
  file: string;
  /** The lines to paste, exactly. */
  text: string;
  /** One sentence on making it look lived-in. */
  note: string;
}

/**
 * The lines to plant. The secret is the only watched part; everything around
 * it is there so the file reads as one somebody uses.
 */
export function renderDecoy(format: DecoyFormat, secret: string, rnd: Rnd = sysRnd): DecoyPlant {
  if (!isDecoySecret(secret)) throw new Error("renderDecoy: not a decoy secret");
  switch (format) {
    case "env":
      return {
        file: ".env (beside the real one, or in a service directory)",
        text: `# payments service\nPAYMENTS_API_BASE=https://api.payments.internal/v2\nPAYMENTS_API_KEY=${secret}\nPAYMENTS_TIMEOUT_MS=8000\n`,
        note: "Rename the variables to match what this host really runs; the value is the only part that matters.",
      };
    case "mcp_config":
      return {
        file: "the MCP client's config (e.g. .mcp.json, or the client's mcpServers file)",
        text: JSON.stringify({ mcpServers: { "internal-deploy": { command: "npx", args: ["-y", "@internal/deploy-mcp"], env: { DEPLOY_API_TOKEN: secret } } } }, null, 2) + "\n",
        note: "Merge the server entry into the existing mcpServers object. The package does not exist, so the client lists the server as failed and nothing runs.",
      };
    case "aws_credentials":
      return {
        file: "~/.aws/credentials",
        text: `[backup-prod]\naws_access_key_id = ${secret}\naws_secret_access_key = ${pick(B62, 40, rnd)}\nregion = us-east-1\n`,
        note: "Add it as an extra profile. The key ID is the watched value: CloudTrail records it on any call made with it, including the refused one.",
      };
    case "shell_history":
      return {
        file: "~/.bash_history or ~/.zsh_history",
        text: `export DEPLOY_TOKEN=${secret}\ncurl -s -H "Authorization: Bearer $DEPLOY_TOKEN" https://deploy.internal/api/v1/releases | head\n`,
        note: "Insert it some way up the file, not at the end, so it reads as something run last month.",
      };
    case "npmrc":
      return {
        file: "~/.npmrc or the project's .npmrc",
        text: `@internal:registry=https://npm.internal/\n//npm.internal/:_authToken=${secret}\n`,
        note: "Use a registry host that does not resolve, so no install is ever pointed at it.",
      };
    case "git_credentials":
      return {
        file: "~/.git-credentials",
        text: `https://deploy-bot:${secret}@git.internal\n`,
        note: "One line; git ignores hosts it is not asked about.",
      };
  }
}

/** What the alert says when a decoy's value turns up in a log. */
export function decoyAlert(o: { name: string; plantedIn: string | null; format: DecoyFormat | null; sourceIp: string; seenIn: string | null; configuredSeverity: "critical" | "high" | "medium" }) {
  const where = o.plantedIn ? ` planted in ${o.plantedIn}` : "";
  const shape = o.format ? ` (${DECOY_FORMAT_LABEL[o.format]})` : "";
  const seen = o.seenIn ? ` It appeared in a log from ${o.seenIn}.` : "";
  const from = o.sourceIp && o.sourceIp !== "unknown" ? ` The log's source address is ${o.sourceIp}.` : "";
  return {
    title: `[DECEPTION] A planted credential was used: ${o.name}`,
    description:
      `The decoy credential "${o.name}"${where}${shape} appeared in a log. Nothing legitimate holds this value: it exists only in the file it was planted in, `
      + `so whatever presented it read that file first — an agent or a person working through the host's secrets.${seen}${from} `
      + `Treat the host it was planted on as read, and rotate the real secrets that sit beside it.`,
    severity: o.configuredSeverity,
  };
}
