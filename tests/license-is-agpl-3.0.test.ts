/** ExSIEM — release regression test. */
/**
 * ExSIEM is licensed AGPL-3.0-only, and every place that states the licence
 * says so.
 *
 * ExSIEM was relicensed from GPL-2.0-only to AGPL-3.0-only by its owner,
 * Stump Industries, LLC (every commit was the owner's or made on its behalf,
 * so no outside consent was needed). A relicensing is exactly the change this
 * repository's working agreements warn about: it reaches LICENSE and one or
 * two documents, while a package.json, an OpenAPI header, an installer banner
 * or the in-app notice keeps telling users the old licence. This gate holds:
 *
 *   A. LICENSE is the AGPLv3 text, byte for byte, and nothing else — so
 *      GitHub's licence detection (licensee) reports "AGPL-3.0". A copyright
 *      header in front of the text is enough to make detection fail, which is
 *      why the notice that used to head LICENSE now lives in LICENSING.md.
 *      The hash is of the GNU text as published by choosealicense.com
 *      (word-identical to SPDX's AGPL-3.0-only).
 *   B. The machine-readable licence fields say AGPL-3.0-only: package.json,
 *      agent/package.json, the root entry of package-lock.json,
 *      shared/brand.ts' BRAND_LICENSE, and the OpenAPI document + generator.
 *   C. No tracked file still states GPLv2 / GPL-2.0 as the licence, outside
 *      the release history (CHANGELOG.md, docs/RELEASE_HISTORY.md — written by
 *      the release tool, never edited) and the eBPF kernel program. A mention
 *      that explains the eBPF exception or the relicensing itself is allowed;
 *      the context window around it has to say which. Third-party data
 *      (sample log lines in tests/fixtures/, dependency entries in lockfiles)
 *      is not a statement about ExSIEM and is not scanned.
 *   D. The eBPF exception stays an exception: the kernel program still
 *      declares GPL (the kernel refuses GPL-only helpers otherwise), and
 *      LICENSING.md says why.
 *   E. The licensing documents carry the real contact, not a `.example`
 *      placeholder.
 *
 * No database. Run:  npx tsx tests/license-is-agpl-3.0.test.ts
 */
import { createHash } from "crypto";
import { execFileSync } from "child_process";
import { readFileSync, existsSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; failures.push(label); console.log(`  ✗ ${label}`); }
}

// sha256 of https://choosealicense.com/licenses/agpl-3.0/ (the GNU AGPLv3 text,
// 661 lines, LF endings, trailing newline).
const AGPL3_SHA256 = "8486a10c4393cee1c25392769ddd3b2d6c242d6ec7928e1414efff7dfb2f07ef";
const SPDX = "AGPL-3.0-only";

// ── A ──────────────────────────────────────────────────────────────────────
console.log("\n── A. LICENSE is the AGPLv3 text and nothing else ──");
{
  const bytes = readFileSync(join(ROOT, "LICENSE"));
  const sha = createHash("sha256").update(bytes).digest("hex");
  const text = bytes.toString("utf8");
  ok(text.trimStart().startsWith("GNU AFFERO GENERAL PUBLIC LICENSE"),
    "LICENSE opens with the licence title — no header in front of it for a detector to trip on");
  ok(/Version 3, 19 November 2007/.test(text.slice(0, 200)), "…Version 3, 19 November 2007");
  ok(sha === AGPL3_SHA256, `LICENSE is byte-identical to the AGPLv3 text (sha256 ${sha.slice(0, 16)}…)`);
  ok(!/Stump Industries|ExSIEM/.test(text), "LICENSE carries no project text (the notice lives in LICENSING.md)");
  ok(/Copyright \(C\) \d{4}-\d{4} Stump Industries, LLC/.test(read("LICENSING.md")),
    "LICENSING.md carries the copyright notice LICENSE used to");
}

// ── B ──────────────────────────────────────────────────────────────────────
console.log("\n── B. machine-readable licence fields ──");
{
  ok(JSON.parse(read("package.json")).license === SPDX, `package.json license is ${SPDX}`);
  ok(JSON.parse(read("agent/package.json")).license === SPDX, `agent/package.json license is ${SPDX}`);
  const lock = JSON.parse(read("package-lock.json"));
  ok(lock.packages?.[""]?.license === SPDX, `package-lock.json's root package license is ${SPDX}`);
  ok(new RegExp(`export const BRAND_LICENSE = "${SPDX}";`).test(read("shared/brand.ts")),
    `shared/brand.ts BRAND_LICENSE is ${SPDX}`);
  ok(/license:\s*\n\s*name: AGPL-3\.0-only\s*\n\s*url: "https:\/\/www\.gnu\.org\/licenses\/agpl-3\.0\.html"/.test(read("docs/openapi-spec.yaml")),
    "docs/openapi-spec.yaml declares AGPL-3.0-only");
  ok(/license: \{ name: "AGPL-3\.0-only", url: "https:\/\/www\.gnu\.org\/licenses\/agpl-3\.0\.html" \}/.test(read("scripts/generate-openapi.ts")),
    "…and so does the generator that writes it");
}

// ── C ──────────────────────────────────────────────────────────────────────
console.log("\n── C. nothing current still states the GPLv2 ──");
{
  const HISTORY = new Set(["CHANGELOG.md", "docs/RELEASE_HISTORY.md"]);
  const SELF = "tests/license-is-agpl-3.0.test.ts";
  const isEbpfProgram = (f: string) => /^agent-addons\/ebpf-linux\/bpf\/[^/]+\.c$/.test(f);
  // Third-party data, not statements about ExSIEM: sample log lines under
  // tests/fixtures/ (a vulnerability scan listing a scanned package's licence)
  // and the lockfiles' entries for dependencies (B checks the root entry).
  const isThirdPartyData = (f: string) =>
    f.startsWith("tests/fixtures/") || f === "package-lock.json" || f === "pnpm-lock.yaml" || /(?:^|\/)go\.sum$/.test(f);
  const GPL2 = /\bGPLv2\b|\bGPL v2\b|\bGPL-2\.0(?:-only|-or-later)?\b|old-licenses\/gpl-2\.0|GNU General Public License,? (?:v(?:ersion)?\s*)?2\b|GNU GPL,? (?:v(?:ersion)?\s*)?2\b/g;
  // A mention is fine when the text around it is explaining the eBPF exception
  // or the relicensing — never when it states the licence of ExSIEM today.
  const EXPLAINS = /eBPF|\bBPF\b|kernel|relicens|Earlier releases|Version 1\.0 referred|while (?:the project|this repo) was|before it\)|was GPL-2\.0-only|was told GPLv2/;
  const WINDOW = 120;
  const files = execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8" })
    .split("\0").filter(Boolean)
    .filter((f) => !HISTORY.has(f) && f !== SELF && !isEbpfProgram(f) && !isThirdPartyData(f))
    .filter((f) => !/\.(?:jpe?g|png|gif|ico|webp|pdf|zip|gz|woff2?|ttf|otf|exe|msi|o)$/i.test(f));
  const offenders: string[] = [];
  let scanned = 0;
  for (const f of files) {
    const p = join(ROOT, f);
    if (!existsSync(p)) continue;
    let text: string;
    try { text = readFileSync(p, "utf8"); } catch { continue; }
    if (text.includes("\0")) continue;
    scanned++;
    for (const m of text.matchAll(GPL2)) {
      const i = m.index ?? 0;
      const around = text.slice(Math.max(0, i - WINDOW), i + WINDOW);
      if (!EXPLAINS.test(around)) {
        const line = text.slice(0, i).split("\n").length;
        offenders.push(`${f}:${line}  ${JSON.stringify(text.slice(Math.max(0, i - 40), i + 40).replace(/\s+/g, " "))}`);
      }
    }
  }
  ok(scanned > 1000, `scanned the tracked text files (${scanned})`);
  ok(offenders.length === 0,
    `no tracked file states GPLv2/GPL-2.0 as the current licence${offenders.length ? ":\n      " + offenders.slice(0, 20).join("\n      ") : ""}`);
}

// ── D ──────────────────────────────────────────────────────────────────────
console.log("\n── D. the eBPF kernel program stays GPL, and says why ──");
{
  const bpf = read("agent-addons/ebpf-linux/bpf/exsiem_ktel.bpf.c");
  ok(/^\/\/ SPDX-License-Identifier: GPL-2\.0/.test(bpf), "the eBPF program keeps its GPL-2.0 SPDX header");
  ok(/char LICENSE\[\] SEC\("license"\) = "GPL";/.test(bpf),
    "…and declares \"GPL\" to the kernel (GPL-only helpers are refused otherwise)");
  const lic = read("LICENSING.md").replace(/\s+/g, " ");
  ok(/agent-addons\/ebpf-linux\/bpf/.test(lic) && /GPL-only helpers/.test(lic),
    "LICENSING.md names the eBPF exception and the reason for it");
}

// ── E ──────────────────────────────────────────────────────────────────────
console.log("\n── E. the licensing documents carry the real contact ──");
for (const f of ["LICENSE", "LICENSING.md", "ULA.md", "SECURITY.md"]) {
  const t = read(f);
  ok(!/@[\w.-]+\.example\b|https?:\/\/[\w.-]+\.example\b/.test(t), `${f} has no .example placeholder address`);
}
for (const f of ["LICENSING.md", "ULA.md", "SECURITY.md"]) {
  ok(read(f).includes("beta@exsiem.com"), `${f} gives beta@exsiem.com as the contact`);
}
ok(/https:\/\/exsiem\.com\b/.test(read("LICENSING.md")) && /https:\/\/exsiem\.com\b/.test(read("ULA.md")),
  "LICENSING.md and ULA.md link https://exsiem.com");

console.log("\n═══════════════════════════════════════════════════");
console.log(`  license is AGPL-3.0-only: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) {
  console.log("\nFailures:\n  - " + failures.join("\n  - "));
  process.exit(1);
}
