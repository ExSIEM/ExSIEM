/** ExSIEM — release regression test. */
/**
 * A machine with a graphics chip and no VRAM is a CPU machine.
 *
 * An operator ran ExSIEM on an i7-1255U laptop: no discrete GPU, integrated
 * Intel graphics, 31 GB of RAM, `llama3.2:1b` already pulled. The console's
 * model-recommendation panel produced this, verbatim:
 *
 *     Llama 3.2 1B  `llama3.2:1b`
 *     ~35 tok/s est. · 3.2 GB needed · 32k context (of 128k native) · runs on CPU
 *     · Spills out of VRAM into system RAM — too large for 0.0 GB VRAM (needs 3.2 GB)
 *       — would run on CPU from system RAM, far slower. Score reduced 65% because
 *       this is too slow for the ingest path.
 *     · ~35 tok/s generation — fast enough that an analyst is not waiting.
 *
 * Four separate faults, all downstream of one substitution: `hw.hasGpu` used
 * where "is there VRAM a model could be placed in?" was meant.
 *
 *   1. hardwareDetector cannot always put a number on VRAM: `lspci` states no
 *      memory size, so both its Intel path and its AMD fallback return a device
 *      with a HARDCODED `vramMB: 0`, and `hasGpu` is `gpus.length > 0`. The box
 *      arrives as `hasGpu: true, gpuVramGb: 0`, and the CPU-spill branch fires on
 *      a machine with no GPU memory to spill OUT OF. (A sibling change now keeps
 *      integrated Intel parts out of the GPU list entirely, which fixes the
 *      operator's specific machine; a discrete Arc or Radeon seen only through
 *      lspci still arrives here with 0 GB, so this branch stays load-bearing.)
 *   2. Every candidate then takes the same 65% cut. A penalty applied uniformly
 *      to every row is not a ranking signal; it just makes the numbers smaller.
 *   3. The two speed bullets disagreed inside one list: the first asserted a flat
 *      "too slow for the ingest path" that consulted no number, the second
 *      computed 35 tok/s against a 30 tok/s target and said "fast enough".
 *   4. The panel header quoted ~140 GB/s (gpuBandwidth's unrecognised-device
 *      fallback, 200 × 0.7) and called it "conservative … under-states speed",
 *      while every per-model figure below it was computed from cpuBandwidth's
 *      25 GB/s. One pool of DDR, two numbers, 5.6× apart, and the bigger one was
 *      labelled the cautious one.
 *
 * This gate drives the real recommender on the real catalog. It does not assert
 * absolute scores — the weights are a judgement — it asserts that a host with no
 * VRAM budget is reasoned about as the CPU host it is, and that the two speed
 * claims can never contradict each other again.
 *
 * Usage: npx tsx tests/ai-recommendation-zero-vram.test.ts     (no database required)
 */
import {
  recommendModels, TARGET_TOKENS_PER_SEC, CPU_SPILL_PENALTY,
} from "../server/aiModelRecommender";
import { VRAM_RESERVE_GB } from "../server/aiHardwareTiers";
import { cpuBandwidth, gpuBandwidth } from "../server/aiHardwareBandwidth";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) { passed++; } else { fails.push(msg); } };

/** The operator's machine, exactly as detectHardware() reports it. */
const IGPU_LAPTOP = {
  hasGpu: true,              // lspci listed a display device
  gpuVramGb: 0,              // …with a hardcoded 0 MB, because lspci cannot say
  ramGb: 31,
  gpuName: "Iris Xe Graphics",
  gpuVendor: "intel",
  cpuModel: "12th Gen Intel(R) Core(TM) i7-1255U",
};
/** The same box as an honest CPU-only host, for comparison. */
const CPU_ONLY = { hasGpu: false, gpuVramGb: 0, ramGb: 31, cpuModel: "12th Gen Intel(R) Core(TM) i7-1255U" };
/** A real, small, discrete GPU — here a spill IS a spill. */
const SMALL_DGPU = { hasGpu: true, gpuVramGb: 2, ramGb: 32, gpuName: "NVIDIA GeForce GT 1030", gpuVendor: "nvidia", cpuModel: "Intel Xeon Silver 4210" };

// ── 1. No VRAM budget → no spill language, no spill penalty ─────────────────
{
  const r = recommendModels(IGPU_LAPTOP);
  ok(r.noUsableVram === true,
    "a GPU reporting 0 GB VRAM is reported as having no usable VRAM, rather than silently treated as a GPU host");
  ok(r.vramBudgetGb === 0,
    `…and the budget it exposes is 0 GB, not the raw reading (reserve ${VRAM_RESERVE_GB} GB)`);

  const allReasons = r.ranked.flatMap((x) => x.reasons).join("\n");
  ok(!/Spills out of/.test(allReasons),
    "no candidate is described as spilling out of VRAM on a machine that has none");
  ok(!/too large for 0\.0 GB VRAM/.test(allReasons),
    "…and none quotes a 0.0 GB VRAM ceiling as the reason it is on the CPU");
  ok(!/Score reduced/.test(allReasons),
    "…and none carries a score penalty for running where it is the only place it can run");
  ok(/no usable VRAM/.test(allReasons) && /not a downgrade/.test(allReasons),
    "…the panel says WHY it is being sized as a CPU host, in words an operator can act on");

  // The penalty is what made the ranking meaningless: every row cut by the same
  // factor, so quality stopped separating them from the noise floor.
  const cpuOnly = recommendModels(CPU_ONLY);
  const sameOrder = r.ranked.map((x) => x.model.tag).join(",") === cpuOnly.ranked.map((x) => x.model.tag).join(",");
  ok(sameOrder, "an iGPU host and a GPU-less host of the same size rank the catalog identically");
  const sameScores = r.ranked.every((x, i) => Math.abs((x.score ?? 0) - (cpuOnly.ranked[i].score ?? 0)) < 1e-9);
  ok(sameScores, "…with the same scores: a 0 GB display adapter changes nothing about what this box can run");
}

// ── 2. One pool of memory, one bandwidth figure ─────────────────────────────
{
  const r = recommendModels(IGPU_LAPTOP);
  const sys = cpuBandwidth(IGPU_LAPTOP.cpuModel);
  ok(Math.abs(r.hardware.bandwidth.effectiveGBps - sys.effectiveGBps) < 1e-9,
    `the headline bandwidth is the SYSTEM RAM figure (${sys.effectiveGBps} GB/s), because that is the memory every model here reads from`);

  const stray = gpuBandwidth(IGPU_LAPTOP.gpuName, IGPU_LAPTOP.gpuVendor);
  ok(stray.fallback && stray.effectiveGBps > sys.effectiveGBps * 2,
    `…and NOT gpuBandwidth's unrecognised-device fallback (${stray.effectiveGBps} GB/s), which is ${(stray.effectiveGBps / sys.effectiveGBps).toFixed(1)}× larger`);
  ok(!/under-states speed/.test(r.hardware.bandwidth.basis),
    "…so the page no longer calls a 4× over-statement of an iGPU's bandwidth 'conservative'");

  // The header and the per-model arithmetic must quote the same number.
  const headline = Math.round(r.hardware.bandwidth.effectiveGBps);
  ok(r.ranked.every((x) => x.speed.basis.includes(`${headline} GB/s`)),
    `every model's speed basis shows the same ${headline} GB/s the header shows`);
}

// ── 3. The two speed bullets are one claim, against one named threshold ─────
// This held on the iGPU box only by accident; a genuinely spilling model on a
// genuinely small GPU is where the contradiction was structural.
{
  for (const [label, box] of [["iGPU laptop", IGPU_LAPTOP], ["small dGPU", SMALL_DGPU], ["CPU only", CPU_ONLY]] as const) {
    for (const rec of recommendModels(box).ranked) {
      const fastClaims = rec.reasons.filter((s) => /fast enough that an analyst is not waiting/.test(s));
      const slowClaims = rec.reasons.filter((s) => /too slow for (the ingest path|interactive use)/.test(s));
      ok(!(fastClaims.length > 0 && slowClaims.length > 0),
        `${label}/${rec.model.tag}: the reasons never say "fast enough" and "too slow" in the same list — ${rec.reasons.join(" | ")}`);
      // Whatever it claims, it claims against the ONE published threshold.
      const speedLine = rec.reasons.find((s) => /tok\/s generation/.test(s));
      ok(!!speedLine && speedLine.includes(`${TARGET_TOKENS_PER_SEC} tok/s`),
        `${label}/${rec.model.tag}: the speed bullet names the threshold it was judged against`);
    }
  }
}

// ── 4. A real spill still reads like one, and still costs ──────────────────
{
  const r = recommendModels(SMALL_DGPU);
  const spilled = r.ranked.filter((x) => x.verdict.placement === "cpu");
  ok(spilled.length > 0, "a 2 GB card cannot hold the catalog, so there is a real spill to describe");
  ok(spilled.every((x) => x.reasons.some((s) => /Spills out of 2\.0 GB VRAM/.test(s))),
    "…and the spill names the VRAM it fell out of, which on this box is a real number");
  ok(spilled.every((x) => x.reasons.some((s) => new RegExp(`Score reduced ${Math.round((1 - CPU_SPILL_PENALTY) * 100)}%`).test(s))),
    "…and the penalty is still applied and still declared, where a GPU path did exist to fall off");

  // The fast-but-spilled case: the penalty text must not claim it is slow.
  const fastSpill = spilled.find((x) => x.speed.tokensPerSec >= TARGET_TOKENS_PER_SEC);
  if (fastSpill) {
    const penaltyLine = fastSpill.reasons.find((s) => /Score reduced/.test(s))!;
    ok(/clears that bar/.test(penaltyLine),
      `a spilled model that DOES clear ${TARGET_TOKENS_PER_SEC} tok/s is not called too slow — ${penaltyLine}`);
    ok(!/too slow for the ingest path/.test(penaltyLine),
      "…which is the exact sentence that contradicted the bullet underneath it");
  }
  const slowSpill = spilled.find((x) => x.speed.tokensPerSec < TARGET_TOKENS_PER_SEC);
  if (slowSpill) {
    ok(/too slow for the ingest path/.test(slowSpill.reasons.find((s) => /Score reduced/.test(s))!),
      "…and one that does NOT clear it still says so");
  }
}

// ── 5. "Installed" is not "usable" ─────────────────────────────────────────
// The operator was shown a green "installed" tick for llama3.2:1b on a console
// whose harness banner said no model was enabled. Both were true: the row
// existed and was switched off.
{
  const installed = new Set(["llama3.2:1b"]);
  const none = recommendModels(IGPU_LAPTOP, installed, undefined, new Set());
  const best = none.best!;
  ok(best.model.tag === "llama3.2:1b", "the 1B is still the right answer for this box");
  ok(best.installed === true && best.enabled === false,
    "a registered-but-disabled model is reported as installed AND not enabled — two facts, not one");

  const on = recommendModels(IGPU_LAPTOP, installed, undefined, installed);
  ok(on.best!.enabled === true, "…and as enabled once it is switched on");

  const unknown = recommendModels(IGPU_LAPTOP, installed);
  ok(unknown.best!.enabled === null,
    "a caller that did not supply enablement gets null — unknown, never a cheerful default");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Zero-VRAM recommendation: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ A box with no VRAM budget is sized, scored and explained as the CPU box it is.");
