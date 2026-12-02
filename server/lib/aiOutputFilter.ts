/**
 * Credentials and regulated identifiers are taken out of a model's ANSWER
 * before it reaches anyone.
 *
 * server/lib/aiOutboundScrub.ts guards the way IN: a prompt built from logs
 * loses its secrets before it leaves for a model somebody else runs. Nothing
 * guarded the way OUT. A model quotes its evidence — "the failed login used
 * password=Winter2026!" — and a local model, whose prompts are deliberately NOT
 * scrubbed, sees every secret in the logs it was handed. Its answer goes to a
 * case note, an alert's AI summary, a playbook draft, a chat window, a log line:
 * places that outlive the investigation and reach people the logs never did.
 *
 * The same replacements as the outbound scrub, on every model's answer, local
 * or remote, at each place an answer leaves an inference call
 * (aiModelProvider.invokeOnce, aiService's answer extraction, aiLoadBalancer,
 * the stream classifier). Same rules, so the way in and the way out cannot
 * disagree about what a secret is: vendor keys and tokens, JWTs, private keys,
 * credentials in URLs and assignments, Luhn-valid cards, valid SSNs. NOT IP
 * addresses, hosts, users or command lines — an answer about an investigation
 * has to be able to name what it is about.
 *
 *   AI_OUTPUT_FILTER=on   (default)
 *   AI_OUTPUT_FILTER=off  answers pass as the model wrote them
 *
 * What it does not do: decide whether an answer is harmful. A model that writes
 * attack tooling is held by the security-domain directive every prompt carries
 * and by the refusal category of the ExSIEM AI evaluation, not by a pattern
 * here; a regex that judged intent would block the analyst who quotes a
 * reverse shell from the logs and pass the one written in a new way.
 */
import { scrubSecrets } from "./aiOutboundScrub";
import { createChildLogger } from "../logger";

const log = createChildLogger("ai-output-filter");

export type OutputFilterMode = "on" | "off";
export function outputFilterMode(env: NodeJS.ProcessEnv = process.env): OutputFilterMode {
  return String(env.AI_OUTPUT_FILTER ?? "").trim().toLowerCase() === "off" ? "off" : "on";
}

const _stats = { answers: 0, filtered: 0, byKind: {} as Record<string, number> };

/** The answer, with credentials and regulated identifiers replaced. `where` names the call site in the log. */
export function filterModelOutput(text: string, where: string): string {
  if (typeof text !== "string" || text.length === 0) return text;
  _stats.answers++;
  if (outputFilterMode() === "off") return text;
  const { text: out, replaced } = scrubSecrets(text);
  const kinds = Object.entries(replaced);
  if (kinds.length > 0) {
    _stats.filtered++;
    for (const [k, n] of kinds) _stats.byKind[k] = (_stats.byKind[k] ?? 0) + n;
    // Kinds and counts only: the values are what this exists to keep out of logs.
    log.warn(`a model answer (${where}) carried ${kinds.map(([k, n]) => `${k}×${n}`).join(", ")}; replaced before it reached the caller`);
  }
  return out;
}

export function outputFilterStats(): { answers: number; filtered: number; byKind: Record<string, number> } {
  return { answers: _stats.answers, filtered: _stats.filtered, byKind: { ..._stats.byKind } };
}
export function _resetOutputFilterStatsForTests(): void { _stats.answers = 0; _stats.filtered = 0; _stats.byKind = {}; }
