/** ExSIEM — release regression test. */
/**
 * An integrated GPU is not a GPU the harness can offload onto.
 *
 * `hardwareDetector.detectHardware()` sets `hasGpu` from the length of the GPU
 * list, and an integrated adapter has no memory of its own so it is listed with
 * `vramMB: 0`. The combination — `hasGpu: true`, `gpuVramGb: 0` — is a lie with
 * consequences: localAiDiscovery writes `gpuAccelerated: true` and
 * `gpuLayers: -1` ("offload EVERY layer", the llama.cpp convention) for any model
 * it could not size, onto a device with nothing to offload into.
 *
 * The filter that was supposed to prevent this was three product names:
 *
 *   /HD Graphics|UHD Graphics|Iris Pro Graphics/i
 *
 * written against Intel's pre-2017 naming and never revisited. It misses every
 * integrated part Intel has shipped since — including the Iris Xe in the
 * i7-1255U this report came from, which was reported as a DISCRETE accelerator
 * with 0 MB of VRAM.
 *
 * The lines below are real `lspci` output. The check reads the PCI address as
 * well as the name, because the address is a fact about the hardware (Intel's
 * integrated graphics are a function of the root complex and always enumerate at
 * 00:02.x) while the name is marketing that changes every generation.
 *
 * Usage: npx tsx tests/hardware-integrated-gpu.test.ts   (no database, no GPU)
 */
import { isIntegratedIntelGpu, intelGpusFrom } from "../server/hardwareDetector";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };

/** Real lspci lines. `true` = integrated, and must NOT make hasGpu true. */
const CASES: Array<[string, boolean, string]> = [
  ["00:02.0 VGA compatible controller: Intel Corporation Alder Lake-UP3 GT2 [Iris Xe Graphics] (rev 0c)",
    true, "Iris Xe on the i7-1255U this report came from"],
  ["00:02.0 VGA compatible controller: Intel Corporation TigerLake-LP GT2 [Iris Xe Graphics] (rev 01)",
    true, "Iris Xe, Tiger Lake"],
  ["00:02.0 VGA compatible controller: Intel Corporation Iris Plus Graphics 640 (rev 06)",
    true, "Iris Plus"],
  ["00:02.0 VGA compatible controller: Intel Corporation Meteor Lake-P [Intel Graphics] (rev 08)",
    true, "Core Ultra's Arc-branded iGPU, named only '[Intel Graphics]'"],
  ["00:02.0 VGA compatible controller: Intel Corporation UHD Graphics 620 (rev 07)",
    true, "UHD — the old filter did catch this one"],
  ["00:02.0 VGA compatible controller: Intel Corporation HD Graphics 530 (rev 06)",
    true, "HD"],
  ["00:02.0 Display controller: Intel Corporation Raptor Lake-S GT1 [UHD Graphics 770] (rev 04)",
    true, "UHD 770, bracketed form"],
  ["00:02.0 VGA compatible controller: Intel Corporation Iris Pro Graphics 580 (rev 09)",
    true, "Iris Pro"],
  ["00:02.0 VGA compatible controller: Intel Corporation Alder Lake-N [UHD Graphics] (rev 01)",
    true, "Alder Lake-N"],
  // Discrete. These DO have their own VRAM and must keep being reported.
  ["03:00.0 VGA compatible controller: Intel Corporation DG2 [Arc A770] (rev 08)",
    false, "Arc A770 — a real discrete card"],
  ["01:00.0 VGA compatible controller: Intel Corporation DG1 [Iris Xe MAX Graphics] (rev 01)",
    false, "Iris Xe MAX (DG1) is DISCRETE and its name contains the integrated 'Iris Xe Graphics' substring"],
  ["4b:00.0 Processing accelerators: Intel Corporation Data Center GPU Flex 170 (rev 08)",
    false, "Data Center GPU Flex"],
];

for (const [line, integrated, why] of CASES) {
  ok(isIntegratedIntelGpu(line) === integrated,
    `${integrated ? "integrated" : "DISCRETE"} — ${why}: ${line.slice(0, 90)}`);
}

// Name-only input (no bus:device prefix) still has to be classified: some lspci
// wrappers and `lspci -mm` forms drop the address.
ok(isIntegratedIntelGpu("Intel Corporation Alder Lake-UP3 GT2 [Iris Xe Graphics]"),
  "an Iris Xe line with no PCI address is still integrated");
ok(!isIntegratedIntelGpu("Intel Corporation DG2 [Arc A770]"),
  "an Arc line with no PCI address is still discrete");
ok(!isIntegratedIntelGpu(""), "an empty line is not claimed as an integrated GPU");

// The load-bearing property, stated as itself: anything on bus 0 device 2 is the
// processor's own graphics, whatever Intel calls it next.
for (const rev of ["Some Future Lake [Xe3 Graphics]", "Panther Lake-H [Intel Arc Graphics]"]) {
  ok(isIntegratedIntelGpu(`00:02.0 VGA compatible controller: Intel Corporation ${rev} (rev 01)`),
    `a device at 00:02.0 is integrated whatever it is called — ${rev}`);
}

// ── The whole point: an integrated-only box must report NO GPU ───────────────
// `detectHardware` sets hasGpu from the length of this list, and everything
// downstream branches on that. The old tail was
// `discrete.length > 0 ? discrete : lines` — report the integrated adapter anyway
// when it is the only Intel device, which is exactly the operator's box.
{
  const igpuOnly = "00:02.0 VGA compatible controller: Intel Corporation Alder Lake-UP3 GT2 [Iris Xe Graphics] (rev 0c)";
  ok(intelGpusFrom(igpuOnly).length === 0,
    `a box whose only Intel display device is integrated must report NO GPU — got ${JSON.stringify(intelGpusFrom(igpuOnly))}`);

  const arc = "03:00.0 VGA compatible controller: Intel Corporation DG2 [Arc A770] (rev 08)";
  ok(intelGpusFrom(arc).length === 1 && intelGpusFrom(arc)[0].vendor === "intel",
    "a real Arc card is still reported");

  const both = `${igpuOnly}\n${arc}`;
  const mixed = intelGpusFrom(both);
  ok(mixed.length === 1 && /Arc A770/.test(mixed[0].name),
    `a laptop with both reports only the discrete card — got ${JSON.stringify(mixed.map(g => g.name))}`);

  ok(intelGpusFrom("").length === 0, "no lspci output reports no GPU");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Integrated GPU detection: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ Integrated Intel graphics do not make ExSIEM believe it has a GPU to offload onto.");
