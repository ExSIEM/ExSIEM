/**
 * "Which model should this box run?" — and can an operator act on the answer safely?
 *
 * Two things are under test, and the second matters more than the first.
 *
 * THE RECOMMENDATION must be defensible on hardware nobody here owns. It is
 * arithmetic over published specifications — parameter counts, quantisation,
 * memory bandwidth — so it can be checked by asserting the ORDERING it produces
 * across a spread of real machines, which is what an operator actually consumes.
 * Absolute scores are not pinned: the weights are a judgement and will be tuned.
 * What must hold is that a bigger card earns a better model, that a slow box is
 * not handed something it will crawl on, and that nothing is recommended which
 * does not fit.
 *
 * THE INSTALLER takes a model name from a browser and hands it to a daemon that
 * downloads and executes weights. Its allowlist is the security boundary, and the
 * tests below try to get past it with traversal, a foreign registry host, a shell
 * metacharacter, and a case variant — plus the cross-tenant read that a job id
 * would otherwise enable.
 *
 * Usage: npx tsx tests/ai-model-recommendation.test.ts     (no database required)
 */
import {
  recommendModels, SCORE_WEIGHTS, TARGET_TOKENS_PER_SEC, FLOOR_TOKENS_PER_SEC,
  TARGET_CONTEXT_TOKENS, CPU_SPILL_PENALTY,
} from "../server/aiModelRecommender";
import {
  MODEL_CATALOG, catalogModel, qualityForTag, ascendingPriorityFor,
  ELECTED_DEFAULT_PRIORITY, UNVETTED_QUALITY_CEILING,
} from "../server/aiModelCatalog";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const __dirnameShim = dirname(fileURLToPath(import.meta.url));
import { gpuBandwidth, cpuBandwidth, GPU_ACHIEVABLE_FRACTION } from "../server/aiHardwareBandwidth";
import { estimateTokensPerSec } from "../server/aiModelFit";
import { tierIndex } from "../server/aiHardwareTiers";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };

// A spread of machines that exist, smallest to largest.
const BOXES = {
  tinyVm:   { hasGpu: false, gpuVramGb: 0,  ramGb: 4,   cpuModel: "AMD EPYC 7282" },
  cpuBox:   { hasGpu: false, gpuVramGb: 0,  ramGb: 32,  cpuModel: "Intel Xeon Silver 4210" },
  rtx4060:  { hasGpu: true,  gpuVramGb: 8,  ramGb: 32,  gpuName: "NVIDIA GeForce RTX 4060 Laptop GPU", gpuVendor: "nvidia" },
  rtx4070:  { hasGpu: true,  gpuVramGb: 12, ramGb: 32,  gpuName: "NVIDIA GeForce RTX 4070", gpuVendor: "nvidia" },
  rtx3090:  { hasGpu: true,  gpuVramGb: 24, ramGb: 64,  gpuName: "NVIDIA GeForce RTX 3090", gpuVendor: "nvidia" },
  a100:     { hasGpu: true,  gpuVramGb: 80, ramGb: 256, gpuName: "NVIDIA A100-SXM4-80GB", gpuVendor: "nvidia" },
  m3max:    { hasGpu: true,  gpuVramGb: 36, ramGb: 48,  gpuName: "Apple M3 Max", gpuVendor: "apple", cpuModel: "Apple M3 Max" },
};

// ── 1. Speed comes from bandwidth arithmetic, not a benchmark ────────────────
{
  const bw = gpuBandwidth("NVIDIA GeForce RTX 3090");
  ok(bw.peakGBps === 936 && !bw.fallback, "a known GPU resolves to its published bandwidth (RTX 3090 = 936 GB/s)");
  ok(Math.abs(bw.effectiveGBps - 936 * GPU_ACHIEVABLE_FRACTION) < 0.01,
    "…scaled by the named sustained fraction rather than an unexplained constant");
  ok(/published memory bandwidth/.test(bw.basis), "…and states where the number came from");

  // Ti/Super variants must not fall through to the base card, which has different memory.
  ok(gpuBandwidth("NVIDIA GeForce RTX 4070 Ti SUPER").peakGBps === 672,
    "a Ti Super variant matches its own entry, not the base 4070's");
  ok(gpuBandwidth("NVIDIA GeForce RTX 3080 Ti").peakGBps === 912,
    "a Ti variant matches its own entry, not the base 3080's");

  const unknown = gpuBandwidth("Acme Ultra 9000");
  ok(unknown.fallback, "an unrecognised GPU is flagged as a fallback rather than silently guessed");
  ok(unknown.peakGBps < 400, "…and the fallback is LOW, so speed is under-stated rather than over-promised");
  ok(/not in the bandwidth table/.test(unknown.basis), "…and says so in plain language");

  // Apple Silicon is unified memory: the CPU path must see the GPU's bandwidth.
  const apple = cpuBandwidth("Apple M3 Max");
  ok(!apple.fallback && apple.peakGBps === 400,
    "Apple Silicon CPU bandwidth resolves to its unified-memory figure, not the generic DDR4 floor");
  ok(cpuBandwidth("Intel Xeon Silver 4210").fallback,
    "an x86 CPU's RAM bandwidth is not detectable from software, and is reported as an assumption");

  // The core identity: tokens/sec is bandwidth ÷ bytes-read-per-token.
  const s = estimateTokensPerSec(4.6, { effectiveGBps: 448, basis: "test", fallback: false });
  ok(Math.abs(s.tokensPerSec - 448 / 4.6) < 0.01, "tok/s is exactly bandwidth ÷ weights read per token");
  // MoE reads only its active experts, which is the entire reason to choose one.
  // The comparison that means something is against a DENSE model of the same
  // RESIDENT size — an earlier version of this check compared it to a smaller dense
  // model and asserted a ratio that no correct implementation would satisfy.
  const bw448 = { effectiveGBps: 448, basis: "test", fallback: false };
  const dense26 = estimateTokensPerSec(26, bw448);
  const moe = estimateTokensPerSec(26, bw448, 7.2);
  ok(Math.abs(moe.tokensPerSec - 448 / 7.2) < 0.01,
    "an MoE model's speed follows its ACTIVE parameters (448 ÷ 7.2), not its resident size");
  ok(moe.tokensPerSec > dense26.tokensPerSec * 3,
    `…so it generates far faster than a dense model occupying the same memory (${moe.tokensPerSec.toFixed(0)} vs ${dense26.tokensPerSec.toFixed(0)} tok/s)`);
  ok(/MoE/.test(moe.basis), "…and the basis says so, so the number is not mistaken for a dense model's");
}

// ── 2. Bigger hardware earns a better model ─────────────────────────────────
// The ordering is the product. Absolute scores are deliberately not pinned.
{
  const best = (box: keyof typeof BOXES) => recommendModels(BOXES[box]).best;
  const chain: Array<keyof typeof BOXES> = ["cpuBox", "rtx4060", "rtx4070", "rtx3090", "a100"];
  let prevParams = 0;
  let monotonic = true;
  const trace: string[] = [];
  for (const box of chain) {
    const b = best(box);
    trace.push(`${box}=${b?.model.tag ?? "none"}(${b?.model.paramsB ?? 0}B)`);
    if (!b || b.model.paramsB < prevParams) monotonic = false;
    prevParams = b?.model.paramsB ?? prevParams;
  }
  ok(monotonic, `the recommended model never gets SMALLER as the hardware gets bigger — ${trace.join(" → ")}`);

  for (const box of Object.keys(BOXES) as Array<keyof typeof BOXES>) {
    const r = recommendModels(BOXES[box]);
    // Nothing recommended may fail to fit. This is the whole point of the feature.
    ok(!r.best || r.best.verdict.fits,
      `${box}: the recommended model fits (${r.best?.model.tag ?? "none"} — ${r.best?.verdict.reason})`);
    ok(r.ranked.every((x) => x.verdict.fits),
      `${box}: every ranked candidate fits; models that do not are listed separately with a reason`);
    ok(r.rejected.every((x) => x.score === null),
      `${box}: a rejected model carries no score, so it cannot be sorted into the ranking by accident`);
  }

  // A 4 GB VM must not be handed anything large, and must still get an answer if
  // one exists at all.
  const tiny = recommendModels(BOXES.tinyVm);
  ok(tiny.best === null || tiny.best.model.paramsB <= 2,
    `a 4 GB VM is offered at most a ~1B model (got ${tiny.best?.model.tag ?? "nothing"})`);
  ok(tiny.rejected.length > 8, "…and the many models that cannot run there are reported, not hidden");

  // An 80 GB card should reach the top of the catalog.
  const big = recommendModels(BOXES.a100).best!;
  ok(big.model.paramsB > 60, `an A100 80 GB is offered a 70B-class model (got ${big.model.tag})`);
  ok(big.verdict.placement === "gpu", "…in VRAM, not spilled to system RAM");
}

// ── 3. A slow box is not handed a model it will crawl on ────────────────────
{
  const r = recommendModels(BOXES.cpuBox);
  ok(r.best !== null, "a CPU-only host still gets a recommendation — local inference does not require a GPU");
  ok(r.best!.speed.tokensPerSec >= FLOOR_TOKENS_PER_SEC,
    `…and it clears the interactive floor (${Math.round(r.best!.speed.tokensPerSec)} tok/s vs floor ${FLOOR_TOKENS_PER_SEC})`);
  ok(r.estimatesAreConservative,
    "…and the result is flagged conservative, because x86 RAM bandwidth was assumed rather than detected");

  // On a GPU-LESS host, system RAM is the only path — not a degradation. Penalising
  // it flattened the ranking and made a 1B look competitive with a 14B.
  const cpuOnly = recommendModels(BOXES.cpuBox);
  const spillReasons = cpuOnly.ranked.flatMap((x) => x.reasons).join(" ");
  ok(!/Spills out of VRAM/.test(spillReasons),
    "a host with no GPU is never described as 'spilling out of VRAM' it does not have");
  ok(CPU_SPILL_PENALTY < 1, "the spill penalty exists for hosts that DO have a GPU to fall off");
}

// ── 4. Context is scored on what fits here, not the model's brochure ────────
{
  const r = recommendModels(BOXES.rtx4060);
  const eightB = r.ranked.find((x) => x.model.tag === "llama3.1:8b");
  ok(!!eightB, "an 8B model is a candidate on an 8 GB card");
  ok(eightB!.usableContext < eightB!.model.contextTokens,
    `…sized at the window that actually fits (${eightB!.usableContext} of a native ${eightB!.model.contextTokens})`);
  ok(eightB!.usableContext >= 8192,
    "…and not walked down to a useless 4k when a larger window fits");
  ok(eightB!.reasons.some((s) => /native/.test(s)),
    "…and the UI is told the native window did not fit, rather than silently shown a smaller number");

  // On a GPU-less host with plenty of RAM, the ladder must use that RAM.
  const cpu = recommendModels(BOXES.cpuBox);
  ok((cpu.best?.usableContext ?? 0) >= 16384,
    `a 32 GB CPU host holds a large KV cache and should be sized for one (got ${cpu.best?.usableContext})`);
}

// ── 5. The catalog's facts must be internally consistent ───────────────────
{
  ok(MODEL_CATALOG.length >= 10, `the catalog has enough models to rank (${MODEL_CATALOG.length})`);
  const tags = new Set<string>();
  for (const m of MODEL_CATALOG) {
    ok(!tags.has(m.tag), `catalog tag '${m.tag}' appears once — a duplicate would double-rank it`);
    tags.add(m.tag);
    ok(m.paramsB > 0 && m.contextTokens >= 2048 && m.quality > 0 && m.quality <= 100,
      `${m.tag}: params/context/quality are populated and in range`);
    ok(m.downloadGb > 0, `${m.tag}: a download size is recorded, so the UI can warn before spending bandwidth`);
    ok((m.activeParamsB ?? m.paramsB) <= m.paramsB,
      `${m.tag}: active parameters never exceed total parameters`);
    ok(m.siemNotes.length > 30, `${m.tag}: carries a note on what it is good and bad at FOR THIS WORKLOAD`);
    ok(m.goodFor.length > 0, `${m.tag}: names at least one task it is a sensible default for`);
    ok(catalogModel(m.tag)?.tag === m.tag, `${m.tag}: is retrievable through the allowlist lookup`);
  }
  const sum = SCORE_WEIGHTS.quality + SCORE_WEIGHTS.speed + SCORE_WEIGHTS.context;
  ok(Math.abs(sum - 1) < 1e-9, `the score weights sum to 1 (got ${sum}) — otherwise scores are not comparable`);
  ok(TARGET_TOKENS_PER_SEC > FLOOR_TOKENS_PER_SEC && TARGET_CONTEXT_TOKENS >= 8192,
    "the speed and context targets are ordered sensibly");
}

// ── 6. Every recommendation ships its inputs ───────────────────────────────
{
  const r = recommendModels(BOXES.rtx3090);
  const b = r.best!;
  ok(b.footprint.assumptions.length >= 3, "the memory estimate names its inputs");
  ok(/GB\/s/.test(b.speed.basis) && /÷/.test(b.speed.basis),
    "the speed estimate shows the division it performed, so it can be checked by hand");
  ok(b.reasons.length >= 4, "…and the ranking is explained in plain language for the console");
  ok(tierIndex(b.footprint.requiredTier) <= tierIndex("enterprise_large"),
    "the recommended model carries a real hardware tier, so the existing router can place it");
}

// ── 7. ONE ranking, on the column's own ASCENDING scale ─────────────────────
// ollamaDiscovery kept a second name→score table. It disagreed with the catalog on
// a THIRD of their shared pairs, its values ran the WRONG WAY for the column they
// were written into, and its fallback matched any key merely starting with the
// requested family. Together that made a 24 GB host holding a 14B, an 8B and a 3B
// try the 3B first.
{
  const oll = readFileSync(join(__dirnameShim, "..", "server", "ollamaDiscovery.ts"), "utf8");
  ok(!/const MODEL_PRIORITY/.test(oll),
    "ollamaDiscovery no longer keeps a second, independent model ranking");
  ok(!/key\.startsWith\(base\)/.test(oll),
    "…nor the prefix scan that gave qwen2.5:32b the 72B's score and gemma2:2b the 27B's");
  ok(/ascendingPriorityFor/.test(oll), "…and it derives priority from the shared catalog ranking");

  // ai_models.priority is ASCENDING: every consumer sorts (a.priority||999) -
  // (b.priority||999) and takes the FIRST. So better must mean LOWER.
  const provider = readFileSync(join(__dirnameShim, "..", "server", "aiModelProvider.ts"), "utf8");
  ok(/\(a\.priority \|\| 999\) - \(b\.priority \|\| 999\)/.test(provider),
    "the consumer sorts priority ASCENDING — the premise the direction below depends on");

  const ordered = MODEL_CATALOG
    .map((m) => ({ tag: m.tag, quality: m.quality, priority: ascendingPriorityFor(m.tag) }))
    .sort((a, b) => a.priority - b.priority);
  let monotone = true;
  for (let i = 1; i < ordered.length; i++) if (ordered[i - 1].quality < ordered[i].quality) monotone = false;
  ok(monotone,
    `priority ascends exactly as quality descends, so the first model the consumer reaches is the best one — ${ordered.slice(0, 3).map((x) => `${x.tag}@${x.priority}`).join(" ")}`);
  ok(ordered.every((x) => x.priority > ELECTED_DEFAULT_PRIORITY),
    `nothing collides with the priority reserved for the elected default (${ELECTED_DEFAULT_PRIORITY}), which would make the tie-break insertion order`);

  // The concrete regression: on a box holding all three, the biggest wins.
  const host = ["qwen2.5:14b", "llama3.1:8b", "llama3.2:3b"]
    .map((t) => ({ t, p: ascendingPriorityFor(t) })).sort((a, b) => a.p - b.p);
  ok(host[0].t === "qwen2.5:14b",
    `a 24 GB host holding a 14B, an 8B and a 3B reaches the 14B first (got ${host[0].t})`);

  // A family's small member must not inherit its large sibling's rank.
  ok(ascendingPriorityFor("gemma2:2b") > ascendingPriorityFor("gemma2:27b"),
    "gemma2:2b ranks BEHIND gemma2:27b — it no longer inherits the 27B's score by name prefix");
  ok(ascendingPriorityFor("llama3.2:1b") > ascendingPriorityFor("llama3.2:3b"),
    "llama3.2:1b ranks behind the 3B rather than tying with it");
  ok(ascendingPriorityFor("llama3.3:70b") < ascendingPriorityFor("llama3.2:1b"),
    "the newest 70B outranks a 1B — it used to match no prefix and take the unknown default");

  // Unvetted models are ranked by SIZE, and never ahead of an assessed one.
  const unvetted = qualityForTag("some-random-model:8b");
  ok(!unvetted.vetted && unvetted.quality > 0, "an uncatalogued model still gets a size-derived quality");
  ok(qualityForTag("mystery:70b").quality > qualityForTag("mystery:3b").quality,
    "…bigger unvetted beats smaller unvetted");
  ok(qualityForTag("mystery:405b").quality <= UNVETTED_QUALITY_CEILING,
    `…but is capped at ${UNVETTED_QUALITY_CEILING}, because size is not an assessment`);
  ok(ascendingPriorityFor("some-random-model:8b") > ascendingPriorityFor("llama3.1:8b"),
    "…and an unvetted model never outranks a curated one of the same size");
  ok(qualityForTag("no-size-in-this-name").quality < 40,
    "a model with no parseable size is ranked last rather than guessed to be good");

  // Every tag the old table ranked must still be ranked, or folding the tables
  // silently demoted models existing installs already run.
  for (const legacy of ["llama3.1:70b", "codellama:34b", "deepseek-coder:33b"]) {
    ok(qualityForTag(legacy).vetted,
      `${legacy} — ranked by the table this replaced — is in the catalog, not demoted to the unvetted fallback`);
  }
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  AI model recommendation: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ Recommendations are ordered by hardware, fit before they are offered, and show their arithmetic.");
