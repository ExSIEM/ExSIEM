/**
 * The local models ExSIEM knows how to recommend and pull.
 *
 * WHY A CATALOG AT ALL. Sizing a model ExSIEM has already discovered only helps
 * an operator who has already guessed right. The question they actually have is
 * "given this box, which model should I be running?" — and that cannot be answered
 * from the models present, only from a set of candidates including ones not yet
 * downloaded. This is that set.
 *
 * WHERE THE NUMBERS COME FROM, precisely, because two of the four columns are
 * facts and two are judgements:
 *
 *   paramsB / activeParamsB / contextTokens / quantization
 *       FACTS, published by the model's authors and visible in the Ollama
 *       manifest. Memory and speed are computed from these, so those estimates
 *       inherit no editorial opinion.
 *
 *   quality
 *       A JUDGEMENT — a 0-100 ordering distilled from the published evaluations
 *       these models report (MMLU, IFEval, and the instruction-following suites)
 *       plus how they behave on the specific work ExSIEM asks of them. ExSIEM does
 *       NOT run benchmarks to produce this and does not claim to have measured it:
 *       it is a curated ranking, maintained here, and an operator is free to
 *       disagree by picking a different model. It exists so the recommender can
 *       break ties between two models that both fit.
 *
 *   siemNotes
 *       What the model is good and bad at for THIS workload, which is the part a
 *       general-purpose leaderboard cannot tell you: whether it holds a long batch
 *       of log lines without losing the thread, whether it reliably emits parseable
 *       JSON for IOC extraction, whether it invents MITRE technique ids.
 *
 * Adding a model here is enough to make it recommendable and installable — the
 * pull route allowlists against this table precisely so that a model name arriving
 * from a browser can never become an arbitrary string handed to a shell or to
 * Ollama's registry client.
 */

export interface CatalogModel {
  /** Ollama tag — also the pull argument and the ai_models.name. */
  tag: string;
  displayName: string;
  family: string;
  /** Total parameters in billions (all experts, for MoE). */
  paramsB: number;
  /** Parameters actually read per token. Set only for MoE, where it is lower. */
  activeParamsB?: number;
  quantization: string;
  /** Native maximum context, tokens. */
  contextTokens: number;
  /** Curated 0-100 capability ordering — a judgement, not a measurement. */
  quality: number;
  /** Approximate download size, GB, for the "this will take a while" warning. */
  downloadGb: number;
  siemNotes: string;
  /** Tasks this model is a sensible default for. */
  goodFor: Array<"log_parse" | "ioc_extraction" | "severity_score" | "mitre_map" | "attack_chain_reasoning" | "executive_summary">;
}

export const MODEL_CATALOG: CatalogModel[] = [
  {
    tag: "llama3.2:1b", displayName: "Llama 3.2 1B", family: "llama",
    paramsB: 1.24, quantization: "Q4_K_M", contextTokens: 131072, quality: 48, downloadGb: 1.3,
    siemNotes: "Fast enough to sit in the ingest path on a CPU-only box. Adequate for field extraction and severity triage; not for reasoning about an attack chain.",
    goodFor: ["log_parse", "severity_score"],
  },
  {
    tag: "llama3.2:3b", displayName: "Llama 3.2 3B", family: "llama",
    paramsB: 3.21, quantization: "Q4_K_M", contextTokens: 131072, quality: 62, downloadGb: 2.0,
    siemNotes: "The smallest model that reliably returns well-formed JSON for IOC extraction. A good CPU-only default.",
    goodFor: ["log_parse", "ioc_extraction", "severity_score"],
  },
  {
    tag: "qwen2.5:3b", displayName: "Qwen 2.5 3B", family: "qwen",
    paramsB: 3.09, quantization: "Q4_K_M", contextTokens: 32768, quality: 64, downloadGb: 1.9,
    siemNotes: "Stronger than its size on structured extraction; shorter context than Llama 3.2, which matters when a prompt carries a large batch of log lines.",
    goodFor: ["log_parse", "ioc_extraction", "severity_score"],
  },
  {
    tag: "qwen2.5-coder:7b", displayName: "Qwen 2.5 Coder 7B", family: "qwen",
    paramsB: 7.62, quantization: "Q4_K_M", contextTokens: 32768, quality: 74,
    downloadGb: 4.7,
    siemNotes: "Trained on code, which is what a log line mostly is. The best of this size class at parsing unfamiliar formats and at writing detection-rule regexes.",
    goodFor: ["log_parse", "ioc_extraction"],
  },
  {
    tag: "mistral:7b", displayName: "Mistral 7B", family: "mistral",
    paramsB: 7.25, quantization: "Q4_0", contextTokens: 32768, quality: 71, downloadGb: 4.1,
    siemNotes: "Long-standing, predictable, permissively licensed. Weaker at long multi-step reasoning than the Qwen and Llama models of the same size.",
    goodFor: ["log_parse", "severity_score", "ioc_extraction"],
  },
  {
    tag: "llama3.1:8b", displayName: "Llama 3.1 8B", family: "llama",
    paramsB: 8.03, quantization: "Q4_K_M", contextTokens: 131072, quality: 77, downloadGb: 4.9,
    siemNotes: "The best balance for a single mid-range GPU: 128k context holds a large batch of events, and it maps MITRE techniques without inventing ids as often as smaller models.",
    goodFor: ["log_parse", "ioc_extraction", "severity_score", "mitre_map"],
  },
  {
    tag: "qwen2.5:7b", displayName: "Qwen 2.5 7B", family: "qwen",
    paramsB: 7.62, quantization: "Q4_K_M", contextTokens: 32768, quality: 78, downloadGb: 4.7,
    siemNotes: "Marginally stronger reasoning than Llama 3.1 8B at the same size, with a quarter of the context. Prefer it when prompts are short and analysis is deep.",
    goodFor: ["ioc_extraction", "severity_score", "mitre_map"],
  },
  {
    tag: "gemma2:9b", displayName: "Gemma 2 9B", family: "gemma",
    paramsB: 9.24, quantization: "Q4_K_M", contextTokens: 8192, quality: 76, downloadGb: 5.4,
    siemNotes: "Good summaries, but an 8k context is restrictive for batched log analysis — it is the first thing that will truncate under a real ingest prompt.",
    goodFor: ["severity_score", "executive_summary"],
  },
  {
    tag: "phi3:14b", displayName: "Phi-3 Medium 14B", family: "phi",
    paramsB: 14.0, quantization: "Q4_K_M", contextTokens: 131072, quality: 79, downloadGb: 7.9,
    siemNotes: "Reasoning-dense for its size with a full 128k window. Less world knowledge than Qwen 14B, which shows when a prompt names an unfamiliar vendor product.",
    goodFor: ["mitre_map", "attack_chain_reasoning", "severity_score"],
  },
  {
    tag: "qwen2.5:14b", displayName: "Qwen 2.5 14B", family: "qwen",
    paramsB: 14.8, quantization: "Q4_K_M", contextTokens: 32768, quality: 83, downloadGb: 9.0,
    siemNotes: "The point where attack-chain reasoning becomes genuinely useful rather than plausible-sounding. A strong default for a 16 GB card.",
    goodFor: ["mitre_map", "attack_chain_reasoning", "executive_summary", "ioc_extraction"],
  },
  {
    tag: "gemma2:27b", displayName: "Gemma 2 27B", family: "gemma",
    paramsB: 27.2, quantization: "Q4_K_M", contextTokens: 8192, quality: 84, downloadGb: 16.0,
    siemNotes: "Excellent prose for analyst-facing summaries. The 8k context is the binding constraint — do not choose this for batched ingest.",
    goodFor: ["executive_summary", "attack_chain_reasoning"],
  },
  {
    tag: "qwen2.5:32b", displayName: "Qwen 2.5 32B", family: "qwen",
    paramsB: 32.8, quantization: "Q4_K_M", contextTokens: 32768, quality: 87, downloadGb: 19.9,
    siemNotes: "Close to the 70B models on SIEM reasoning at under a third of the memory. The best value on a 24 GB card.",
    goodFor: ["mitre_map", "attack_chain_reasoning", "executive_summary"],
  },
  {
    tag: "mixtral:8x7b", displayName: "Mixtral 8x7B", family: "mixtral",
    paramsB: 46.7, activeParamsB: 12.9, quantization: "Q4_0", contextTokens: 32768, quality: 82, downloadGb: 26.0,
    siemNotes: "Mixture-of-experts: needs the memory of a 47B but generates at roughly the speed of a 13B. Choose it when there is VRAM to spare and latency matters.",
    goodFor: ["attack_chain_reasoning", "mitre_map", "executive_summary"],
  },
  {
    tag: "llama3.3:70b", displayName: "Llama 3.3 70B", family: "llama",
    paramsB: 70.6, quantization: "Q4_K_M", contextTokens: 131072, quality: 91, downloadGb: 43.0,
    siemNotes: "Best open-weight attack-chain reasoning with a 128k window. Needs a 48 GB card or two 24 GB cards; on anything less it spills to RAM and becomes unusably slow.",
    goodFor: ["attack_chain_reasoning", "mitre_map", "executive_summary", "severity_score"],
  },
  {
    tag: "qwen2.5:72b", displayName: "Qwen 2.5 72B", family: "qwen",
    paramsB: 72.7, quantization: "Q4_K_M", contextTokens: 32768, quality: 92, downloadGb: 47.0,
    siemNotes: "Peer of Llama 3.3 70B on reasoning, with a shorter context. Prefer Llama 3.3 unless prompts are short.",
    goodFor: ["attack_chain_reasoning", "mitre_map", "executive_summary"],
  },
  // ── Carried over from the name→score table this catalog replaced ──────────
  // These three were ranked there and nowhere here, so folding the two tables
  // into one had to bring them along rather than silently demote them to the
  // unvetted fallback.
  {
    tag: "llama3.1:70b", displayName: "Llama 3.1 70B", family: "llama",
    paramsB: 70.6, quantization: "Q4_K_M", contextTokens: 131072, quality: 89, downloadGb: 43.0,
    siemNotes: "Superseded by Llama 3.3 70B, which is the same size and stronger. Kept because installs already have it; prefer 3.3 for new deployments.",
    goodFor: ["attack_chain_reasoning", "mitre_map", "executive_summary", "severity_score"],
  },
  {
    tag: "deepseek-coder:33b", displayName: "DeepSeek Coder 33B", family: "deepseek",
    paramsB: 33.3, quantization: "Q4_K_M", contextTokens: 16384, quality: 78, downloadGb: 19.0,
    siemNotes: "Code-specialised, so strong on unfamiliar log grammars and on writing detection regexes. Weak at incident narrative and MITRE mapping — pair it with a general model rather than using it alone.",
    goodFor: ["log_parse", "ioc_extraction"],
  },
  {
    tag: "codellama:34b", displayName: "Code Llama 34B", family: "llama",
    paramsB: 33.7, quantization: "Q4_K_M", contextTokens: 16384, quality: 72, downloadGb: 19.0,
    siemNotes: "Older code model, largely superseded by Qwen 2.5 Coder at a fifth of the size. Kept for existing installs.",
    goodFor: ["log_parse"],
  },
];

/** Catalog lookup by exact Ollama tag. The pull route's allowlist. */
export function catalogModel(tag: string): CatalogModel | undefined {
  return MODEL_CATALOG.find((m) => m.tag === tag);
}

/**
 * Quality for any tag, catalogued or not — the SINGLE ranking of model capability.
 *
 * ollamaDiscovery used to keep a second, independent name→score table, and the two
 * disagreed on a THIRD of their shared pairs: it ranked `llama3.2:3b` (a 3B) above
 * `phi3:14b`, and `mistral:7b` above `gemma2:27b`. Worse, its fallback scanned for
 * a key whose name merely STARTS WITH the requested family, so `qwen2.5:32b` and
 * `qwen2.5:14b` both inherited the 72B's score, `gemma2:2b` inherited the 27B's,
 * and `llama3.2:1b` inherited the 3B's — while `llama3.3:70b`, matching no prefix,
 * fell to the unknown default. One table means those disagreements cannot exist.
 *
 * For a tag not in the catalog the fallback is SIZE-DERIVED rather than a name
 * scan, and deliberately capped below the curated models: a bigger unvetted model
 * is probably better than a smaller unvetted one, but neither has been assessed for
 * this workload, so neither should outrank something that has.
 */
export const UNVETTED_QUALITY_CEILING = 70;

export function qualityForTag(tag: string, paramsBHint?: number | null): { quality: number; vetted: boolean } {
  const exact = catalogModel(tag);
  if (exact) return { quality: exact.quality, vetted: true };

  // Parse a parameter count out of the tag ("…:32b", "…-8B-instruct") when the
  // caller did not supply one.
  const parsed = paramsBHint ?? (() => {
    const moe = /(\d+(?:\.\d+)?)\s*x\s*(\d+(?:\.\d+)?)\s*b\b/i.exec(tag);
    if (moe) return Number(moe[1]) * Number(moe[2]);
    const m = /(?:^|[^a-z0-9.])(\d+(?:\.\d+)?)\s*b(?![a-z0-9])/i.exec(tag);
    return m ? Number(m[1]) : null;
  })();

  if (parsed && parsed > 0) {
    // Log-scaled in parameters, because capability does not grow linearly with
    // size: 1B → ~40, 8B → ~57, 70B → ~70 (the ceiling).
    const q = Math.min(UNVETTED_QUALITY_CEILING, 40 + 7 * Math.log2(parsed + 1));
    return { quality: Math.round(q), vetted: false };
  }
  // Nothing to go on. Rank it last rather than guessing it is good.
  return { quality: 30, vetted: false };
}

/**
 * `ai_models.priority` is ASCENDING — "1 = highest", and every consumer sorts
 * `(a.priority || 999) - (b.priority || 999)` and takes the first. Discovery wrote
 * a quality score straight into it, where HIGHER meant better, so the whole order
 * ran backwards: on a 24 GB host holding a 14B, an 8B and a 3B, ExSIEM tried the
 * 3B first. This converts quality to that ascending scale.
 *
 * 1 is reserved for the model discovery explicitly elects as the default, so the
 * floor here is 2 — otherwise a top-quality model would tie with the elected one
 * and the tie-break would be insertion order.
 */
export const ELECTED_DEFAULT_PRIORITY = 1;

export function ascendingPriorityFor(tag: string, paramsBHint?: number | null): number {
  const { quality, vetted } = qualityForTag(tag, paramsBHint);
  const base = Math.max(2, Math.round(100 - quality));
  // An unvetted model sorts behind every catalogued one of comparable quality,
  // because "probably fine for its size" is not the same claim as "assessed".
  return vetted ? base : base + 40;
}
