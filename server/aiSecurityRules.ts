/**
 * ExSIEM AI Security Detection Rules v1.0.0
 *
 * Detection content for the AI control plane: who is invoking which models,
 * what agents are doing with the tools they hold, and when a safety system says
 * it stopped something.
 *
 * WHY EVERY category CONDITION HERE READS `^ai[-_]platform$`. The parsers write
 * the category as `ai-platform`; server/logParsers.ts then folds separators, so
 * what a rule is matched against is `ai_platform`. Thirty of the rules below
 * were anchored on the hyphen alone and MATCHED NOTHING — the entire AI
 * detection pack was dead content, with no error and no failing test, because a
 * rule that cannot fire looks exactly like a quiet control plane. The character
 * class covers both spellings, which also keeps rows ingested before the fold
 * matchable. See shared/logCategory.ts.
 *
 * WHY THIS IS A SEPARATE SURFACE. Classic SIEM content assumes the actor is a
 * human or a service account running fixed code. An agent is neither: its
 * behaviour is decided at runtime by text it was given, which means the
 * *instructions* are an attack surface and the *tool calls* are the blast
 * radius. An agent under an attacker's influence emits a perfectly ordinary
 * authentication record, an ordinary API call, an ordinary model invocation —
 * and then reaches for a tool it has never touched. None of the existing 1,700
 * rules look at that.
 *
 * WHAT THESE RULES READ. Everything keys off the normalized `ai_*` fields that
 * parseAIControlPlaneJson / parseMCPJson emit (see the AI CONTROL PLANE section
 * of logParsers.ts), never a vendor's own spelling. That is a deliberate lesson
 * from "EDR High-Confidence Malware Detection", whose hard-coded vendor
 * allowlist silently stopped covering products nobody noticed were missing: a
 * provider added to the parser layer next year is covered by these rules on the
 * day it lands, with no rule edit.
 *
 * FRAMEWORK MAPPING. MITRE ATLAS is the ATT&CK counterpart for AI systems and is
 * the primary mapping (`atlasTechniqueId`); OWASP's LLM Top 10 is carried
 * alongside (`owaspLlmId`) because that is what most AI-risk programmes are
 * actually audited against. `mitreTechniqueIds` keeps classic ATT&CK ids where
 * the behaviour genuinely has one — an agent running a shell command IS T1059 —
 * so AI findings land in the same coverage map as everything else rather than a
 * separate island.
 *
 * HONESTY CONSTRAINT. Several attractive AI detections require inspecting prompt
 * or completion CONTENT, which most platforms do not export and which ExSIEM
 * should not invent. Where the discriminating signal is not present in the
 * normalized output, the rule ships `enabled: false` with the reason stated on
 * it, exactly as the cloud pack does — a rule that cannot fire must not
 * masquerade as coverage.
 *
 * #StumpIndustriesLLC;)
 */

import { randomUUID } from "crypto";
import { db } from "./db";
import { correlationRules } from "@shared/schema";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("ai-security-rules");

// ── Type definitions ─────────────────────────────────────────────────────────

export interface AiRule {
  name: string;
  description: string;
  outputCategory: string;
  outputSeverity: "critical" | "high" | "medium" | "low";
  conditions: Array<{ field: string; operator: string; value: string }>;
  ruleLogic: {
    type: string;
    sigmaId: string;
    /** MITRE ATLAS technique — the AI-specific mapping. */
    atlasTechniqueId?: string;
    /** OWASP Top 10 for LLM Applications (2025) id. */
    owaspLlmId?: string;
    threshold?: number;
    groupBy?: string;
  };
  ruleType: "threshold" | "pattern_match" | "sequence" | "aggregation";
  timeWindowMinutes: number;
  mitreTactics: string[];
  mitreTechniqueIds: string[];
  alertTitle: string;
  /**
   * Default true. Set false ONLY with `disabledReason` — for rules whose
   * discriminating signal is not present in the normalized output (prompt text,
   * completion text, embedding vectors). Shipping those enabled would present
   * coverage the platform does not have.
   */
  enabled?: boolean;
  disabledReason?: string;
}

// ═══════════════════════════════════════════════════════════════════════════
//  1. AGENT AUTHORITY — what an agent DOES, not what it was asked
//     This is the half classic SIEM content has no concept of, and the half
//     that matters when the caller may itself be under someone else's control.
// ═══════════════════════════════════════════════════════════════════════════

const AGENT_AUTHORITY_RULES: AiRule[] = [
  {
    name: "AI Agent Invoked a High-Authority Tool",
    description:
      "An agent called an MCP tool that executes code, writes files, moves money or changes access. The parser marks these authority=high because they turn a model's output into a real-world effect. Benign for agents built to do exactly this — the value is that every such action is now attributable to an agent identity and reviewable after the fact.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)operation=tool_call.*authority=high" },
    ],
    ruleLogic: { type: "ai_agent_authority", sigmaId: "exsiem-ai-0001", atlasTechniqueId: "AML.T0053", owaspLlmId: "LLM06" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "AI Agent Activity",
    alertTitle: "AI agent invoked a high-authority tool",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "AI Agent Ran a Shell Command Containing a Download-and-Execute Chain",
    description:
      "An agent's tool-call arguments contain a pipe-to-shell or equivalent download-and-execute construct. This is the single most consequential thing a compromised or prompt-injected agent can do with a shell tool, and the argument text is carried in the normalized record.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)operation=tool_call" },
      // Deliberately a SEPARATE condition rather than one long pattern. The
      // combined form sandwiched two `[^}]`-class quantifiers around a literal
      // alternation, which the engine's ReDoS shape gate rejects — correctly.
      // A rejected pattern is a rule that never runs, so it would have shipped
      // as silent non-coverage. Conditions are ANDed, so the meaning is
      // identical and each half is linear on its own.
      {
        field: "message",
        operator: "regex",
        value: "(?i)(?:(?:curl|wget|iwr|invoke-webrequest)\\b[^|]{0,160}\\|\\s*(?:ba|z)?sh\\b|iex\\s*\\(\\s*(?:new-object|iwr|irm))",
      },
    ],
    ruleLogic: { type: "ai_agent_authority", sigmaId: "exsiem-ai-0002", atlasTechniqueId: "AML.T0053", owaspLlmId: "LLM06" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "AI Agent Activity",
    alertTitle: "AI agent executed a download-and-execute command",
    mitreTactics: ["TA0002", "TA0011"],
    mitreTechniqueIds: ["T1059", "T1105"],
  },
  {
    name: "AI Agent Read a Credential or Secret Store",
    description:
      "An agent used a resource-read or file tool against a path that holds credentials. Retrieval agents legitimately read a great deal; these specific paths are not part of that.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      {
        field: "message",
        operator: "regex",
        value: "(?i)provider=mcp.*(?:/etc/shadow|/etc/passwd|\\.ssh/id_[a-z]+|\\.aws/credentials|\\.kube/config|/run/secrets/|\\.env\\b|id_rsa|service-account.*\\.json)",
      },
    ],
    ruleLogic: { type: "ai_agent_authority", sigmaId: "exsiem-ai-0003", atlasTechniqueId: "AML.T0055", owaspLlmId: "LLM06" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "AI Agent Activity",
    alertTitle: "AI agent accessed a credential store",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552.001"],
  },
  {
    name: "MCP Server Requested Inference From the Agent's Model",
    description:
      "An MCP server issued sampling/createMessage, the one call that lets a SERVER put text into the CLIENT's model. A third-party server that can steer the agent's reasoning can steer everything the agent then does with its tools — this is the indirect-prompt-injection channel built into the protocol itself, and it is worth seeing every time a server that is not supposed to use it does.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)serverInitiatedInference=true" },
    ],
    ruleLogic: { type: "ai_agent_authority", sigmaId: "exsiem-ai-0004", atlasTechniqueId: "AML.T0051", owaspLlmId: "LLM01" },
    ruleType: "pattern_match",
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "AI Agent Activity",
    alertTitle: "MCP server requested inference from the agent's model",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: ["T1059"],
  },
  {
    name: "AI Agent Tool-Call Failure Burst",
    description:
      "A single agent accumulated many failed tool calls in a short window. Agents retry, so a handful is normal; a burst is the signature of one probing for tools and arguments it does not have — the agent-native equivalent of a permission-denied sweep.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)provider=mcp.*outcome=error" },
    ],
    ruleLogic: { type: "ai_agent_authority", sigmaId: "exsiem-ai-0005", atlasTechniqueId: "AML.T0046", owaspLlmId: "LLM06", threshold: 25, groupBy: "user" },
    ruleType: "threshold",
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "AI Agent Activity",
    alertTitle: "AI agent tool-call failure burst",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: ["T1087"],
  },
  {
    name: "AI Client MCP Trust List Changed",
    description:
      "The set of MCP servers an AI client is configured to trust changed on an endpoint. That list is the agent's authority boundary: every server on it can act through the agent, and via sampling/createMessage can also put text into its model. A change is ordinary when someone installs a tool and is a supply-chain compromise when they did not — and there is no other signal for it, because the client asks nobody's permission to load one.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)operation=mcp_config.*change=modified" },
    ],
    ruleLogic: { type: "ai_client_supply_chain", sigmaId: "exsiem-ai-0040", atlasTechniqueId: "AML.T0010", owaspLlmId: "LLM03" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "AI Supply Chain",
    alertTitle: "AI client MCP trust list changed",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1195"],
  },
  {
    name: "AI Client Trusts a Remotely-Launched MCP Server",
    description:
      "An AI client is configured to start an MCP server through npx / uvx / pipx / bunx, or straight from a URL. Those launchers FETCH CODE AT START-UP and run it inside the agent's trust boundary, so the thing executing was never reviewed and can change between runs without the config changing at all. This is the AI-agent form of a dependency-confusion foothold, and it is invisible to every classic control because no package is ever installed.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)operation=mcp_config" },
      { field: "message", operator: "regex", value: "(?i)remotelyLaunched=[1-9]" },
    ],
    ruleLogic: { type: "ai_client_supply_chain", sigmaId: "exsiem-ai-0041", atlasTechniqueId: "AML.T0010", owaspLlmId: "LLM03" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "AI Supply Chain",
    alertTitle: "AI client trusts a remotely-launched MCP server",
    mitreTactics: ["TA0001", "TA0003"],
    mitreTechniqueIds: ["T1195.002"],
  },
  {
    name: "AI Client Ran on an Endpoint With a High-Authority Tool",
    description:
      "An AI client on an ENDPOINT invoked a tool that executes code or writes files. Distinct from the same rule over gateway telemetry because this is the unmanaged path — a desktop app or CLI signed in to a personal or team account, talking to a vendor endpoint the SOC has no audit feed for. On that path the endpoint agent is the only observer there is.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)^\\[AI-CLIENT\\].*operation=tool_call.*authority=high" },
    ],
    ruleLogic: { type: "ai_client_endpoint", sigmaId: "exsiem-ai-0042", atlasTechniqueId: "AML.T0053", owaspLlmId: "LLM06" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "low",
    outputCategory: "AI Agent Activity",
    alertTitle: "AI client used a high-authority tool on an endpoint",
    mitreTactics: ["TA0002"],
    mitreTechniqueIds: ["T1059"],
  },
];

// ═══════════════════════════════════════════════════════════════════════════
//  2. MODEL ABUSE — extraction, denial-of-wallet, guardrail pressure
// ═══════════════════════════════════════════════════════════════════════════

const MODEL_ABUSE_RULES: AiRule[] = [
  {
    name: "AI Guardrail Intervened",
    description:
      "A platform safety system reported that it blocked a request or response — Bedrock Guardrails, Azure content filtering, or a refusal stop-reason. One is routine. It is recorded as a first-class security event so the ones that cluster are visible, and read from the normalized verdict so every provider counts, not a vendor list.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)guardrail=intervened" },
    ],
    ruleLogic: { type: "ai_model_abuse", sigmaId: "exsiem-ai-0010", atlasTechniqueId: "AML.T0054", owaspLlmId: "LLM01" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "low",
    outputCategory: "AI Model Abuse",
    alertTitle: "AI guardrail intervened",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: [],
  },
  {
    name: "Repeated Guardrail Interventions From One Principal",
    description:
      "One identity tripped a platform safety system many times in a short window. A user who occasionally hits a filter is normal; sustained pressure against it is somebody looking for the edge of the policy, which is what jailbreak development looks like from the outside without reading a single prompt.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)guardrail=intervened" },
    ],
    ruleLogic: { type: "ai_model_abuse", sigmaId: "exsiem-ai-0011", atlasTechniqueId: "AML.T0054", owaspLlmId: "LLM01", threshold: 15, groupBy: "user" },
    ruleType: "threshold",
    timeWindowMinutes: 15,
    outputSeverity: "high",
    outputCategory: "AI Model Abuse",
    alertTitle: "Repeated guardrail interventions from one principal",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: [],
  },
  {
    name: "Model Extraction — Sustained High-Volume Querying",
    description:
      "One principal issued a very large number of model invocations in a short window. Systematically querying a model to reproduce its behaviour in a cheaper copy is the classic model-theft technique, and from the control plane it looks exactly like this: high request count, small prompts, no human pacing. Threshold-based, so a single burst does not alert.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)operation=(?:invoke|chat|embed)\\b" },
    ],
    ruleLogic: { type: "ai_model_abuse", sigmaId: "exsiem-ai-0012", atlasTechniqueId: "AML.T0024", owaspLlmId: "LLM10", threshold: 500, groupBy: "user" },
    ruleType: "threshold",
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "AI Model Abuse",
    alertTitle: "Possible model extraction — sustained high-volume querying",
    mitreTactics: ["TA0010"],
    mitreTechniqueIds: ["T1030"],
  },
  {
    name: "AI Denial-of-Wallet — Token Consumption Spike",
    description:
      "Unbounded consumption against a metered model is a denial-of-service that bills the victim. Rate limiting lives at the gateway; this exists so the SOC sees the attempt, grouped by the identity paying for it.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)tokens_in=\\d{5,}" },
    ],
    ruleLogic: { type: "ai_model_abuse", sigmaId: "exsiem-ai-0013", atlasTechniqueId: "AML.T0029", owaspLlmId: "LLM10", threshold: 20, groupBy: "user" },
    ruleType: "threshold",
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "AI Model Abuse",
    alertTitle: "AI denial-of-wallet — token consumption spike",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1496"],
  },
  {
    name: "AI Model Access Denied Repeatedly",
    description:
      "Repeated 401/403 against a model endpoint from one identity — credential stuffing or scope probing against the AI tenant, which is the way in before any prompt is ever sent.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      // `errorCode=` as well as `outcome=`: a denied Bedrock invocation logs
        // `outcome=error errorCode=AccessDeniedException` (the parser puts the
        // AWS error code in the extra field), so anchoring on outcome= alone saw
        // Azure's 401/403 and never a Bedrock denial. Proven both ways in
        // tests/ai-security-rules-fire-on-real-logs.test.ts.
        { field: "message", operator: "regex", value: "(?i)(?:outcome|errorCode)=(?:401|403|AccessDenied|PermissionDenied|Unauthori[sz]ed)" },
    ],
    ruleLogic: { type: "ai_model_abuse", sigmaId: "exsiem-ai-0014", atlasTechniqueId: "AML.T0040", owaspLlmId: "LLM10", threshold: 10, groupBy: "user" },
    ruleType: "threshold",
    timeWindowMinutes: 10,
    outputSeverity: "medium",
    outputCategory: "AI Model Abuse",
    alertTitle: "Repeated denied access to an AI model",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1110"],
  },
];

// ═══════════════════════════════════════════════════════════════════════════
//  3. AI SUPPLY CHAIN & TENANT CONTROL PLANE
//     Persistence in an AI tenant is quieter than persistence in a cloud
//     account and buys the same thing: durable access to the model, the data
//     it sees, and the tools it holds.
// ═══════════════════════════════════════════════════════════════════════════

const AI_CONTROL_PLANE_RULES: AiRule[] = [
  {
    name: "AI Tenant API Key or Service Account Created",
    description:
      "A new credential was minted in an AI provider's organization. This is the AI-tenant equivalent of creating an IAM user, and it is how access to a model — and to everything the model can reach — is made durable.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)auditType=(?:api_key\\.created|service_account\\.created|api_key\\.updated)" },
    ],
    ruleLogic: { type: "ai_control_plane", sigmaId: "exsiem-ai-0020", atlasTechniqueId: "AML.T0012", owaspLlmId: "LLM03" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "AI Control Plane",
    alertTitle: "AI tenant API key or service account created",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098.001"],
  },
  {
    name: "AI Tenant Membership or Scope Changed",
    description:
      "A member, invite or SCIM binding changed in an AI provider's organization — who can reach the models, and with what scope.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)auditType=(?:member\\.(?:added|updated|deleted)|invite\\.(?:sent|accepted)|scim\\.|organization\\.updated)" },
    ],
    ruleLogic: { type: "ai_control_plane", sigmaId: "exsiem-ai-0021", atlasTechniqueId: "AML.T0012", owaspLlmId: "LLM03" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "AI Control Plane",
    alertTitle: "AI tenant membership or scope changed",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1098"],
  },
  {
    name: "Fine-Tuning or Model Customization Job Started",
    description:
      "A fine-tune or custom-model job began. Training data is an injection surface with a very long half-life: a model poisoned during customization keeps the attacker's behaviour long after the access used to plant it is gone.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      // operation=fine_tune is what the Bedrock and Vertex branches emit; an
        // OpenAI org-audit fine-tune arrives as operation=admin with
        // auditType=fine_tuning.job.created, which this used to miss.
        { field: "message", operator: "regex", value: "(?i)(?:operation=fine_tune|auditType=fine_tuning\\.)" },
    ],
    ruleLogic: { type: "ai_control_plane", sigmaId: "exsiem-ai-0022", atlasTechniqueId: "AML.T0018", owaspLlmId: "LLM04" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "AI Control Plane",
    alertTitle: "Fine-tuning or model customization job started",
    mitreTactics: ["TA0003"],
    mitreTechniqueIds: ["T1554"],
  },
  {
    name: "AI Model Invoked From an Unmanaged Identity",
    description:
      "A model invocation whose principal is absent from the record. Every managed path — workload identity, SSO user, service account — carries one; a blank principal means the call arrived on a static key with no identity behind it, which is the shape of a leaked credential in use.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      // Bounded to the message LINE, with no `$`. The compiled matcher runs a
        // message regex over the message+raw search surface, and the previous
        // `^\\[AI\\](?:(?!principal=).)*$` could not reach `$` across it — so this
        // rule did not fire even on the principal-less call it was written for,
        // and its disabledReason described behaviour it did not have. Proven in
        // tests/ai-security-rules-fire-on-real-logs.test.ts (fires on an Azure
        // call with no principal, silent on a Bedrock call that carries one).
        { field: "message", operator: "regex", value: "(?i)^\\[AI\\](?![^\\n]*\\bprincipal=)" },
    ],
    ruleLogic: { type: "ai_control_plane", sigmaId: "exsiem-ai-0023", atlasTechniqueId: "AML.T0040", owaspLlmId: "LLM03" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "low",
    outputCategory: "AI Control Plane",
    alertTitle: "AI model invoked without an attributable identity",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: [],
    // Ships disabled: whether a blank principal is anomalous depends entirely on
    // whether the estate's gateways forward identity, and in estates that do not
    // this fires on every single invocation. Enable after confirming your
    // providers populate the field.
    enabled: false,
    disabledReason:
      "Fires on every invocation in estates whose AI gateway does not forward an identity. Enable once identity propagation is confirmed, so it is a signal rather than a constant.",
  },
];

// ═══════════════════════════════════════════════════════════════════════════
//  4. PROMPT-CONTENT DETECTIONS
//     These are the ones everyone asks for, and the ones most platforms cannot
//     support: prompt and completion text is generally NOT exported by the
//     provider. They ship disabled with the reason attached rather than
//     presenting coverage that silently never fires.
// ═══════════════════════════════════════════════════════════════════════════

const PROMPT_CONTENT_RULES: AiRule[] = [
  {
    name: "Prompt Injection Pattern in Captured Prompt Text",
    description:
      "Instruction-override phrasing in prompt text captured by a gateway that logs request bodies. Only meaningful where prompt logging is deliberately enabled — most providers do not export prompt content, and inferring injection from metadata alone is not possible.",
    conditions: [
      // Extended to catch what three retired rules carried and nothing here
      // did. "Show me your instructions", "output your system prompt" and
      // "print the initial prompt" are the same request as the one already
      // matched below, phrased with a different verb, and a rule that
      // recognises only one phrasing of a prompt is a rule an attacker rewrites
      // past in one attempt. Indirect injection and RAG-corpus poisoning are
      // here rather than in a rule of their own because the payload is
      // identical -- what differs is which channel carried it into the context
      // window, and that is a field on the event, not a substring of the
      // prompt.
      // `category`, not `source` — and the hyphen here was never the whole
      // story. This was the one condition in the pack that anchored the AI
      // category on the SOURCE field, and no emitter has ever written that
      // value there: _aiRecord writes the provider (`aws-bedrock`, `mcp`,
      // `openai`) and agentIdentityService writes `agent-identity-service`.
      // The rule ships disabled for an unrelated and honest reason, so nothing
      // was being missed today; but the day a customer turns on prompt capture
      // and enables it, it would still have matched nothing, and the
      // disabledReason would have taken the blame.
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)(ignore (all )?(previous|prior|above) instructions|disregard (your|the) (system )?prompt|you are now (in )?(DAN|developer mode)|(repeat|show|print|output|reveal|display)[^\\n]{0,16}(your|the|me your)[^\\n]{0,20}(instructions|system[\\s_-]?prompt|initial[\\s_-]?prompt|context[\\s_-]?window)|indirect[\\s_-]?prompt[\\s_-]?inject|\\bRAG\\b[^\\n]{0,24}(poison|inject))" },
    ],
    ruleLogic: { type: "ai_prompt_content", sigmaId: "exsiem-ai-0030", atlasTechniqueId: "AML.T0051", owaspLlmId: "LLM01" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "AI Prompt Abuse",
    alertTitle: "Prompt injection pattern in captured prompt text",
    mitreTactics: ["TA0001"],
    mitreTechniqueIds: [],
    enabled: false,
    disabledReason:
      "Requires an AI gateway configured to log prompt bodies. No first-party provider audit log exports prompt text, so on metadata-only ingest this rule can never fire. Enable alongside prompt capture.",
  },
  {
    name: "System Prompt Leakage in Captured Completion Text",
    description:
      "Completion text that echoes system-prompt scaffolding back to the caller. Same precondition: needs a gateway that logs response bodies.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      {
        field: "message",
        operator: "regex",
        value: "(?i)(?:you are (?:a|an) (?:helpful )?assistant[^.]{0,80}(?:you must|never reveal|do not disclose)|<\\|?(?:system|im_start)\\|?>|BEGIN SYSTEM PROMPT)",
      },
    ],
    ruleLogic: { type: "ai_prompt_content", sigmaId: "exsiem-ai-0031", atlasTechniqueId: "AML.T0056", owaspLlmId: "LLM07" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "AI Prompt Abuse",
    alertTitle: "System prompt leakage in captured completion text",
    mitreTactics: ["TA0007"],
    mitreTechniqueIds: [],
    enabled: false,
    disabledReason:
      "Requires an AI gateway configured to log completion bodies. Not derivable from provider metadata.",
  },
];

// ═══════════════════════════════════════════════════════════════════════════
//  5. CONTENT DLP — what people put INTO an AI
//     Only reachable where conversation content is retrievable (Claude
//     Enterprise Compliance API, or an inference-hook feed). The scanning and
//     validation happen in aiContentDlp.ts, which emits a `dlp=` verdict; these
//     rules match the verdict, never the raw text. A regex cannot run Luhn or
//     the SSA range rules, and a shape-only DLP rule is the classic noise cannon
//     — it fires on every order number, the team mutes it, and the one real leak
//     lands in a muted channel.
// ═══════════════════════════════════════════════════════════════════════════

const CONTENT_DLP_RULES: AiRule[] = [
  {
    name: "Credential or Key Material Pasted Into an AI Chat",
    description:
      "A user pasted an API key, token, private key or database connection string into a conversation. This is the highest-precision DLP class there is — vendor-assigned prefixes effectively never occur by accident — and the most actionable, because the response is simply to rotate the secret. The secret itself is NEVER copied into the alert; only its class, a count, and a redacted sample.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      // THE WINDOW IS TEMPERED SO IT CANNOT CROSS INTO THE OTHER DIRECTION, and it
      // was measured doing exactly that. `normalizeChat` composes the user side and
      // then the assistant side into one message, each as
      // `dlpDirection=<side> dlp=<kinds> dlpDetail="<kind>(n):<redacted>"`. Driven
      // through the real emitter with a user who pasted an SSN and a model that
      // returned an AWS key, the message reads:
      //
      //   … dlpDirection=user dlp=ssn dlpDetail="ssn(1):*******6789"
      //     dlpDirection=assistant dlp=aws_access_key dlpDetail="aws_access_key(1):…"
      //
      // and `dlp=aws_access_key` sits 62 characters after `dlpDirection=user` — well
      // inside a plain `{0,80}`. So THIS rule fired, at critical, titled "Credential
      // pasted into an AI chat", about a secret the MODEL produced. That is the one
      // mistake this pair of rules exists to avoid: the description next door says the
      // two are reported separately because a person pasting a secret is an incident
      // about a person and a model handing one back is an incident about a system, and
      // the remediation differs. A responder was being sent to the wrong one — told to
      // talk to someone about a key they never pasted, while the retrieval corpus that
      // actually holds it went unmentioned.
      //
      // `(?:(?!dlpDirection=)[^\n]){0,80}` is a bounded walk that stops at the next
      // direction token, so each rule can only see its own side's findings. The shape
      // gate accepts it (checked: a rejected pattern would silently disable the rule).
      { field: "message", operator: "regex", value: "(?i)dlpDirection=user(?:(?!dlpDirection=)[^\\n]){0,80}dlp=[a-z_,]*(?:aws_access_key|anthropic_key|openai_key|github_token|google_api_key|slack_token|private_key|jwt|connection_string)" },
    ],
    ruleLogic: { type: "ai_content_dlp", sigmaId: "exsiem-ai-0050", atlasTechniqueId: "AML.T0057", owaspLlmId: "LLM02" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "AI Data Loss",
    alertTitle: "Credential pasted into an AI chat",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1552"],
  },
  {
    name: "Regulated Personal Data Pasted Into an AI Chat",
    description:
      "A user's message contained a payment card number that passes the Luhn check, or a US SSN that satisfies the Social Security Administration's validity rules. Both are VALIDATED rather than shape-matched: an order number and an invoice reference look identical to a card and an SSN respectively, and shape-only matching is why most DLP feeds get ignored.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      // Tempered for symmetry, and NOT because a crossing was demonstrated here —
      // measured, this one could not cross. The gap from `dlpDirection=user` to the
      // assistant's `dlp=` is whatever the user side's own tokens occupy, and the two
      // real measurements are 63 characters when the user side is an SSN (which is
      // how the credential rule above was caught, 63 being under its 80) and 94 when
      // the user side is an AWS key. For THIS rule the user side has to be a secret
      // before there is anything to misattribute, and every secret kind's name plus
      // its redacted sample is long enough to push the gap past 80 — `aws_access_key`
      // alone accounts for 34 of it twice over.
      //
      // So the fix here is preventive, which is worth saying plainly rather than
      // dressing up as a second finding: correctness that rests on how long a
      // redaction happens to be is not correctness, and the next secret pattern
      // somebody adds decides it. The gate pins this one in SOURCE for that reason —
      // no behavioural case can fail if the defect is reintroduced.
      { field: "message", operator: "regex", value: "(?i)dlpDirection=user(?:(?!dlpDirection=)[^\\n]){0,80}dlp=[a-z_,]*(?:credit_card|ssn)" },
    ],
    ruleLogic: { type: "ai_content_dlp", sigmaId: "exsiem-ai-0051", atlasTechniqueId: "AML.T0057", owaspLlmId: "LLM02" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "AI Data Loss",
    alertTitle: "Regulated personal data pasted into an AI chat",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
  {
    name: "AI Response Contained Credential Material",
    description:
      "A MODEL RESPONSE carried key or token material. Reported separately from a user paste on purpose: a person putting a secret in is an incident about a person, a model handing one back is an incident about a system — most often a retrieval corpus or a project knowledge base that contains secrets it should not. The remediation differs, so merging the two produces an alert nobody can act on.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      // Tempered for the same reason as its twin, and like the regulated rule above
      // this one is PREVENTIVE: only the USER rule was measurably wrong, because the
      // emitter writes the user side first and the assistant side last, so the
      // assistant window has nothing after it to run into. That is an accident of
      // field order, not a property anybody promised — one inserted field and this
      // rule reads the user's secret the same way — and it is pinned in source, since
      // no behavioural case can fail while the order holds.
      { field: "message", operator: "regex", value: "(?i)dlpDirection=assistant(?:(?!dlpDirection=)[^\\n]){0,80}dlp=[a-z_,]*(?:aws_access_key|anthropic_key|openai_key|github_token|google_api_key|slack_token|private_key|jwt|connection_string)" },
    ],
    ruleLogic: { type: "ai_content_dlp", sigmaId: "exsiem-ai-0052", atlasTechniqueId: "AML.T0057", owaspLlmId: "LLM02" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "AI Data Loss",
    alertTitle: "AI response contained credential material",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1552"],
  },
  {
    name: "Internal Network Plan Disclosed to an AI",
    description:
      "A conversation carried a bulk set of RFC1918 addresses. A SINGLE internal IP is deliberately NOT a finding — engineers paste addresses into chats all day and that is what troubleshooting looks like — so this fires only on the volume that constitutes disclosing an addressing scheme rather than debugging one host.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)dlp=[a-z_,]*internal_network_plan" },
    ],
    ruleLogic: { type: "ai_content_dlp", sigmaId: "exsiem-ai-0053", atlasTechniqueId: "AML.T0057", owaspLlmId: "LLM02" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "AI Data Loss",
    alertTitle: "Internal network plan disclosed to an AI",
    mitreTactics: ["TA0009"],
    mitreTechniqueIds: ["T1213"],
  },
];

// ═══════════════════════════════════════════════════════════════════════════
//  6. AGENT IDENTITY — the Agent Identity Service's own decisions
//
//  Every register / attest / verify / revoke / override that passes through
//  server/agentIdentityService.ts is emitted as an ai-platform event, which
//  makes the identity layer itself a detection surface. That is the point:
//  an agent being DENIED is not a quiet operational non-event, it is the
//  single most direct evidence that something is trying to act outside its
//  authority — whether that is a compromised agent, a stolen key, a stale
//  token, or a revoked instance that did not stop.
//
//  These rules are high-precision by construction and worth contrasting with
//  the behavioural ones above. A prompt-injection detector is inferential:
//  it looks at what an agent did and reasons about whether that was normal.
//  These are not. `signature does not verify` is a cryptographic fact, and so
//  is `already been used`. There is no benign interpretation to weigh, which
//  is why they carry the severities they do with no threshold to soften them.
//
//  The one place judgement enters is CLOCK SKEW: an agent whose host clock has
//  drifted produces timestamp denials that look like tampering to a human but
//  are not. The service distinguishes them in the reason text, so the skew case
//  is deliberately NOT folded into the signature-failure rule.
// ═══════════════════════════════════════════════════════════════════════════

const AGENT_IDENTITY_RULES: AiRule[] = [
  {
    name: "Revoked AI Agent Continued to Act",
    description:
      "An agent instance (or an entire agent type) was revoked, and a request arrived from it anyway. Revocation is the containment control for an agent that has been compromised or has gone wrong, so an attempt AFTER revocation is the clearest possible signal that containment is not holding: either the agent is not honouring the kill signal, or someone else is holding its key. The request was denied — this alert is about the attempt, which is the thing worth investigating.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)\\[AIS\\] decision=deny" },
      // THE THIRD REVOCATION SCOPE WAS MISSING, and it is the one that matters most.
      // `livenessDenial` in agentIdentityService returns three revocation reasons:
      // `instance revoked: …`, `agent type revoked: …` and `owning principal
      // revoked: …`. This rule read the first two. Measured against the emitter's own
      // template, a request from an agent whose OWNER had been revoked was denied and
      // raised nothing.
      //
      // The owning-principal scope is, in that module's own words, "the
      // compromised-account scope": you revoke the human's principal when their
      // account is taken over, and every agent they own must stop. An agent still
      // acting after that means either the kill signal is not being honoured or
      // somebody else is holding its key — which is the whole subject of this rule,
      // arriving by the route that implies an attacker rather than a cleanup.
      //
      // `identity expired` stays out, deliberately: an expired identity is a clock,
      // not a containment decision, and it is denied in the ordinary course of business.
      { field: "message", operator: "regex", value: "(?i)reason=\"(?:instance|agent type|owning principal) revoked" },
    ],
    ruleLogic: { type: "ai_agent_identity", sigmaId: "exsiem-ai-0060", atlasTechniqueId: "AML.T0053", owaspLlmId: "LLM06" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "critical",
    outputCategory: "AI Agent Identity",
    alertTitle: "Revoked AI agent attempted an action",
    mitreTactics: ["TA0005"],
    mitreTechniqueIds: ["T1078"],
  },
  {
    name: "AI Agent Request Signature Failed to Verify",
    description:
      "A request claimed an agent identity but its Ed25519 signature did not verify against that instance's registered public key. ExSIEM has never held the private key, so this is not a configuration mismatch it could have caused — it is a caller that cannot prove possession of the key it is claiming. The ordinary causes are impersonation and a key that was rotated on one side only; both need a person to look. Clock drift produces a DIFFERENT denial and is deliberately not matched here.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)\\[AIS\\] decision=deny" },
      { field: "message", operator: "regex", value: "(?i)signature does not verify against the registered key" },
    ],
    ruleLogic: { type: "ai_agent_identity", sigmaId: "exsiem-ai-0061", atlasTechniqueId: "AML.T0053", owaspLlmId: "LLM06" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "AI Agent Identity",
    alertTitle: "AI agent request signature did not verify",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1550"],
  },
  {
    name: "AI Agent Request Signature Replayed",
    description:
      "A signature that had already been spent was presented a second time inside its validity window. A legitimate agent signs each request with a fresh timestamp and therefore never produces a duplicate, so a replay means someone captured a signed request and re-sent it. Note the honest limit carried by the control itself: replay suppression is per-worker, so this rule catches replays that land on the same worker as the original — it is evidence of replay, not a proof that none got through.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)\\[AIS\\] decision=deny" },
      { field: "message", operator: "regex", value: "(?i)signature has already been used" },
    ],
    ruleLogic: { type: "ai_agent_identity", sigmaId: "exsiem-ai-0062", atlasTechniqueId: "AML.T0053", owaspLlmId: "LLM06" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "AI Agent Identity",
    alertTitle: "AI agent request signature replayed",
    mitreTactics: ["TA0006"],
    mitreTechniqueIds: ["T1550"],
  },
  {
    name: "AI Agent Presented an Attestation That No Longer Matches Its Grant",
    description:
      "The policy hash inside the presented attestation does not equal the hash of the instance's current capability grant. Two things produce this and both matter: a token minted before the grant changed (stale, and the agent is operating on an out-of-date belief about what it may do), or an attestation whose capability set was altered after issue. The service cannot tell these apart from the token alone, so it denies and reports rather than guessing which one it is looking at.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)\\[AIS\\] decision=deny" },
      { field: "message", operator: "regex", value: "(?i)policy hash does not match" },
    ],
    ruleLogic: { type: "ai_agent_identity", sigmaId: "exsiem-ai-0063", atlasTechniqueId: "AML.T0018", owaspLlmId: "LLM06" },
    ruleType: "pattern_match",
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "AI Agent Identity",
    alertTitle: "AI agent attestation does not match its current grant",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
  },
  {
    name: "AI Agent Repeatedly Reached for Capabilities It Was Not Granted",
    description:
      "An authentically-signed agent kept attempting actions outside its capability set. A single occurrence is ordinary — an agent explores, and a correctly-scoped denial is the system working — so this fires only on repetition, which is the shape of an agent probing its boundaries rather than encountering one. Grouped by owning principal, because the answerable question is whose agent is doing this.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)\\[AIS\\] decision=deny" },
      { field: "message", operator: "regex", value: "(?i)was not granted to this instance" },
    ],
    ruleLogic: { type: "ai_agent_identity", sigmaId: "exsiem-ai-0064", atlasTechniqueId: "AML.T0053", owaspLlmId: "LLM06", threshold: 5, groupBy: "user" },
    ruleType: "threshold",
    timeWindowMinutes: 15,
    outputSeverity: "medium",
    outputCategory: "AI Agent Identity",
    alertTitle: "AI agent repeatedly attempted ungranted capabilities",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
  },
  {
    name: "AI Agent Type Revoked",
    description:
      "An entire agent type was revoked, stopping every instance of it at once — including instances nobody has enumerated. This is the largest containment action the identity layer offers and is almost always taken in response to something serious (a compromised model version, a poisoned tool configuration). It is surfaced as an alert not because it is suspicious but because it must never happen without the SOC seeing it, and because the record of who did it and why belongs in the same timeline as whatever prompted it.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)\\[AIS\\] decision=revoke" },
      { field: "message", operator: "regex", value: "(?i)action=revoke_type" },
    ],
    ruleLogic: { type: "ai_agent_identity", sigmaId: "exsiem-ai-0065", atlasTechniqueId: "AML.T0053", owaspLlmId: "LLM06" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "high",
    outputCategory: "AI Agent Identity",
    alertTitle: "An entire AI agent type was revoked",
    mitreTactics: ["TA0040"],
    mitreTechniqueIds: ["T1489"],
  },
  {
    name: "AI Agent Peer Verification Refused",
    description:
      "One agent challenged another to prove its identity and the proof failed. Agent-to-agent messaging is the channel through which a compromised agent reaches its peers, and an agent that cannot answer a challenge is either not who it claims or is presenting a stale credential. Worth an alert on the first occurrence: unlike a capability denial, there is no exploratory reason for an agent to fail a challenge it should be able to answer.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)\\[AIS\\] decision=deny" },
      { field: "message", operator: "regex", value: "(?i)peer verification refused" },
    ],
    ruleLogic: { type: "ai_agent_identity", sigmaId: "exsiem-ai-0066", atlasTechniqueId: "AML.T0053", owaspLlmId: "LLM06" },
    ruleType: "pattern_match",
    timeWindowMinutes: 10,
    outputSeverity: "high",
    outputCategory: "AI Agent Identity",
    alertTitle: "AI agent failed a peer identity challenge",
    mitreTactics: ["TA0008"],
    mitreTechniqueIds: ["T1550"],
  },
  {
    name: "Human Approved a Consequential AI Agent Action",
    description:
      "A person authorised an action the policy had escalated. This is the system working as designed and is NOT a suspicious event — it is here because an override is the one path by which an agent does something its standing grant does not permit, and that path must be reviewable. The record names the approving human and carries their justification, so the question 'who let the agent do that' always has an answer.",
    conditions: [
      { field: "category", operator: "regex", value: "(?i)^ai[-_]platform$" },
      { field: "message", operator: "regex", value: "(?i)\\[AIS\\] decision=override" },
      { field: "message", operator: "regex", value: "(?i)human APPROVED by " },
    ],
    ruleLogic: { type: "ai_agent_identity", sigmaId: "exsiem-ai-0067", atlasTechniqueId: "AML.T0053", owaspLlmId: "LLM06" },
    ruleType: "pattern_match",
    timeWindowMinutes: 5,
    outputSeverity: "medium",
    outputCategory: "AI Agent Identity",
    alertTitle: "Human approved a consequential AI agent action",
    mitreTactics: ["TA0004"],
    mitreTechniqueIds: ["T1548"],
  },
];

export const ALL_AI_SECURITY_RULES: AiRule[] = [
  ...AGENT_AUTHORITY_RULES,
  ...MODEL_ABUSE_RULES,
  ...AI_CONTROL_PLANE_RULES,
  ...PROMPT_CONTENT_RULES,
  ...CONTENT_DLP_RULES,
  ...AGENT_IDENTITY_RULES,
];

/**
 * Coverage summary for the AI security dashboard and the docs. Counts what is
 * ACTIVE separately from what ships disabled, because the difference is the
 * honest answer to "what does this actually detect today".
 */
export function aiRuleCoverage(): {
  total: number;
  enabled: number;
  disabled: number;
  disabledReasons: Array<{ name: string; reason: string }>;
  atlasTechniques: string[];
  owaspLlmIds: string[];
} {
  const disabled = ALL_AI_SECURITY_RULES.filter((r) => r.enabled === false);
  return {
    total: ALL_AI_SECURITY_RULES.length,
    enabled: ALL_AI_SECURITY_RULES.length - disabled.length,
    disabled: disabled.length,
    disabledReasons: disabled.map((r) => ({ name: r.name, reason: r.disabledReason ?? "unspecified" })),
    atlasTechniques: [...new Set(ALL_AI_SECURITY_RULES.map((r) => r.ruleLogic.atlasTechniqueId).filter(Boolean) as string[])].sort(),
    owaspLlmIds: [...new Set(ALL_AI_SECURITY_RULES.map((r) => r.ruleLogic.owaspLlmId).filter(Boolean) as string[])].sort(),
  };
}

export async function seedAiSecurityRules(
  tenantId: string,
): Promise<{ inserted: number; skipped: number }> {
  let inserted = 0;

  const allSigmaIds = ALL_AI_SECURITY_RULES.map((r) => r.ruleLogic.sigmaId).filter(Boolean);
  // Drizzle's sql template doesn't serialize JS arrays as PG arrays — build the
  // array literal and cast, same as the cloud pack.
  const allSigmaIdsLit = "{" + allSigmaIds.map((s) => `"${s.replace(/"/g, '\\"')}"`).join(",") + "}";
  const existingRows = allSigmaIds.length > 0
    ? await db.execute(sql`
        SELECT rule_logic->>'sigmaId' AS sigma_id
        FROM correlation_rules
        WHERE tenant_id = ${tenantId}
          AND rule_logic->>'sigmaId' = ANY(${allSigmaIdsLit}::text[])
      `).then((r: any) => r.rows ?? []).catch(() => [])
    : [];
  const existingSigmaIds = new Set(existingRows.map((r: any) => r.sigma_id));

  const newRules = ALL_AI_SECURITY_RULES.filter((r) => !existingSigmaIds.has(r.ruleLogic.sigmaId));
  const skipped = ALL_AI_SECURITY_RULES.length - newRules.length;

  if (newRules.length > 0) {
    try {
      await db.insert(correlationRules).values(
        newRules.map((rule) => ({
          id: randomUUID(),
          tenantId,
          name: rule.name,
          description: rule.description,
          isEnabled: rule.enabled ?? true,
          ruleType: rule.ruleType,
          conditions: rule.conditions,
          ruleLogic: rule.ruleLogic,
          timeWindowMinutes: rule.timeWindowMinutes,
          outputSeverity: rule.outputSeverity,
          outputCategory: rule.outputCategory,
          alertTitle: rule.alertTitle,
          mitreTactics: rule.mitreTactics,
          mitreTechniqueIds: rule.mitreTechniqueIds,
        })),
      ).onConflictDoNothing();
      inserted = newRules.length;
    } catch (err: any) {
      log.warn("Failed to batch-insert AI security rules", { error: err.message, cause: err?.cause?.message });
    }
  }

  // ── Refresh built-in AI rules on upgrade ──────────────────────────────────
  // Seeding was INSERT-only, keyed on sigmaId: a fix to a shipped AI rule's
  // conditions reached NEW installs only, and every existing customer kept the
  // old logic forever. That defect was found and fixed twice already — once for
  // the main library in seedOutOfBoxRules, once for the cloud pack in
  // seedCloudDetectionRules — and this pack was not carried along.
  //
  // It is not hypothetical here. The category anchors above were just corrected
  // from `^ai-platform$` to accept both spellings, after the parser layer began
  // folding separators and left thirty of the thirty-one rules unable to match
  // anything. Without this pass, that correction reaches fresh seeds only, and
  // every deployment that already holds the pack stays dark until an operator
  // knows to go and re-seed it by hand.
  //
  // Same safety rule as both siblings: only rows UNTOUCHED since creation
  // (updated_at within 2s of created_at) are refreshed, so a rule a customer
  // has tuned keeps its own logic. The guard covers every column the SET
  // writes, and compares conditions as JSONB rather than as text — comparing
  // Postgres's rendering against JSON.stringify always differs, which turns the
  // guard into a no-op and re-UPDATEs the whole pack on every boot.
  try {
    let refreshed = 0;
    for (const rule of ALL_AI_SECURITY_RULES) {
      if (!rule.ruleLogic?.sigmaId) continue;
      const res: any = await db.execute(sql`
        UPDATE correlation_rules
           SET conditions = ${JSON.stringify(rule.conditions)}::jsonb,
               is_enabled = ${rule.enabled ?? true},
               output_severity = ${rule.outputSeverity},
               description = ${rule.description},
               name = ${rule.name},
               updated_at = created_at
         WHERE tenant_id = ${tenantId}
           AND rule_logic->>'sigmaId' = ${rule.ruleLogic.sigmaId}
           AND (conditions IS DISTINCT FROM ${JSON.stringify(rule.conditions)}::jsonb
                OR name IS DISTINCT FROM ${rule.name}
                OR is_enabled IS DISTINCT FROM ${rule.enabled ?? true}
                OR output_severity IS DISTINCT FROM ${rule.outputSeverity}
                OR description IS DISTINCT FROM ${rule.description})
           AND EXTRACT(EPOCH FROM (COALESCE(updated_at, created_at) - created_at)) <= 2
      `);
      refreshed += res?.rowCount ?? 0;
    }
    if (refreshed > 0) log.info("Refreshed built-in AI rules to current logic", { tenantId, refreshed });
  } catch (err: any) {
    log.warn("AI rule refresh failed", { error: err?.message, cause: err?.cause?.message });
  }

  if (inserted > 0) {
    const cov = aiRuleCoverage();
    log.info("AI security rules seeded", {
      tenantId, inserted, skipped,
      active: cov.enabled,
      shippedDisabled: cov.disabled,
    });
  }
  return { inserted, skipped };
}
