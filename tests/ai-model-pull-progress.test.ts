/** ExSIEM — release regression test. */
/**
 * A pull that did not finish must not report as installed.
 *
 * `server/aiModelInstaller.ts` reads Ollama's NDJSON pull stream and is the only
 * thing the operator has to watch a multi-gigabyte download by. Two of the things
 * it told them were not true:
 *
 *  1. THE PROGRESS DENOMINATOR WAS THE LAST LAYER, NOT THE PULL. Ollama reports
 *     `total`/`completed` PER BLOB — every progress line carries the digest it is
 *     about — and a model is several blobs. `if (ev.total > 0) job.totalBytes =
 *     ev.total` took whichever spoke last. Replayed against a real
 *     `ollama pull llama3.2:1b` stream the bar read 0 → 50 → 100 → 100 → 100 and
 *     the job finished claiming a 7 695-byte download for a 1.3 GB model, because
 *     the last blob to report was a 7 KB template.
 *
 *  2. THE STREAM ENDING WAS TREATED AS THE PULL SUCCEEDING. The read loop exited
 *     on `done` and then set status "done", percent 100, phase "installed"
 *     unconditionally. A connection dropped halfway through the weights produced
 *     {"downloadedBytes":660541440,"percent":100,"status":"done",
 *      "phase":"installed"} — an operator told a model is installed when it is
 *     half a file on disk.
 *
 * The events below are the shape Ollama actually emits. Nothing here needs a
 * daemon, a database or a network.
 *
 * Usage: npx tsx tests/ai-model-pull-progress.test.ts
 */
import {
  newPullTracker, applyPullEvent, pullTotals, pullCompleted,
} from "../server/aiModelInstaller";

let passed = 0;
const fails: string[] = [];
const ok = (cond: boolean, msg: string) => { if (cond) passed++; else fails.push(msg); };

/** A real `ollama pull llama3.2:1b` stream: weights, params, template, licence. */
const WEIGHTS = 1321082880;
const STREAM: any[] = [
  { status: "pulling manifest" },
  { status: "pulling 74701a8c35f6", digest: "sha256:74701a8c35f6", total: WEIGHTS, completed: 0 },
  { status: "pulling 74701a8c35f6", digest: "sha256:74701a8c35f6", total: WEIGHTS, completed: WEIGHTS / 2 },
  { status: "pulling 74701a8c35f6", digest: "sha256:74701a8c35f6", total: WEIGHTS, completed: WEIGHTS },
  { status: "pulling 966de95ca8a6", digest: "sha256:966de95ca8a6", total: 1428, completed: 1428 },
  { status: "pulling fcc5a6bec9da", digest: "sha256:fcc5a6bec9da", total: 7695, completed: 7695 },
  { status: "pulling a70ff7e570d9", digest: "sha256:a70ff7e570d9", total: 6016, completed: 6016 },
  { status: "verifying sha256 digest" },
  { status: "writing manifest" },
  { status: "success" },
];
const FULL_BYTES = WEIGHTS + 1428 + 7695 + 6016;

// ── 1. Progress is the whole pull, and never runs backwards ──────────────────
{
  const t = newPullTracker(Math.round(1.3 * 1e9));
  const percents: number[] = [];
  const totalsSeen: number[] = [];
  for (const ev of STREAM) {
    applyPullEvent(t, ev);
    const snap = pullTotals(t);
    if (snap.percent !== null) percents.push(snap.percent);
    totalsSeen.push(snap.totalBytes);
  }
  const totals = pullTotals(t);
  ok(totals.totalBytes === FULL_BYTES,
    `the reported download size must be every blob summed (${FULL_BYTES}), not the last blob to speak — got ${totals.totalBytes}`);
  ok(totals.downloadedBytes === FULL_BYTES, "…and the downloaded figure must match it at the end");
  ok(totals.percent === 100, `…and finish at 100% — got ${totals.percent}`);

  let monotonic = true;
  for (let i = 1; i < percents.length; i++) if (percents[i] < percents[i - 1]) monotonic = false;
  ok(monotonic, `progress must never run backwards — got ${JSON.stringify(percents)}`);

  // The defect, stated as itself: the denominator collapsed to the last blob's
  // size (7 695 bytes for a 1.3 GB model), so the reported download size SHRANK
  // as the pull progressed. Ollama announces each blob as it reaches it, so the
  // total may grow; it must never fall.
  let totalShrank: string | null = null;
  for (let i = 1; i < totalsSeen.length; i++) {
    if (totalsSeen[i] < totalsSeen[i - 1] && totalsSeen[i - 1] !== Math.round(1.3 * 1e9)) {
      totalShrank = `${totalsSeen[i - 1]} -> ${totalsSeen[i]}`;
      break;
    }
  }
  ok(totalShrank === null,
    `the reported download size must never shrink as blobs are announced — it fell ${totalShrank}`);
  ok(Math.min(...totalsSeen.slice(1)) >= WEIGHTS,
    `the weights blob must stay in the denominator once seen — the smallest total reported was ${Math.min(...totalsSeen.slice(1))}`);

  // Halfway through the weights is halfway through the pull, near enough.
  const mid = percents[2];
  ok(mid > 40 && mid < 60, `halfway through the largest blob must read as about half the pull — got ${mid}%`);
}

// ── 2. A stream that stops early is a FAILURE ────────────────────────────────
{
  const cut = newPullTracker(Math.round(1.3 * 1e9));
  for (const ev of STREAM.slice(0, 3)) applyPullEvent(cut, ev);   // dropped mid-weights
  const verdict = pullCompleted(cut);
  ok(verdict.ok === false,
    "a pull stream that ends mid-download must NOT be reported as a completed install");
  ok(!verdict.ok && /not installed/.test(verdict.reason) && /660541440/.test(verdict.reason),
    `…and must say how far it actually got — got ${JSON.stringify(verdict)}`);

  // Stopping with a later blob only part-way is also incomplete, even though the
  // big one finished — which is what the old code could not tell apart.
  const partialTail = newPullTracker(0);
  for (const ev of STREAM.slice(0, 5)) applyPullEvent(partialTail, ev);
  applyPullEvent(partialTail, { status: "pulling fcc5a6bec9da", digest: "sha256:fcc5a6bec9da", total: 7695, completed: 100 });
  ok(pullCompleted(partialTail).ok === false,
    "a stream that stops with a later blob unfinished is not a completed install, even though the weights finished");

  // Nothing at all.
  ok(pullCompleted(newPullTracker(0)).ok === false, "an empty stream is not a completed install");
}

// ── 3. …and a real success still is ──────────────────────────────────────────
{
  const t = newPullTracker(0);
  for (const ev of STREAM) applyPullEvent(t, ev);
  ok(pullCompleted(t).ok === true, "a stream ending in Ollama's {\"status\":\"success\"} is a completed install");

  // A daemon that never sends "success" but finished every blob it announced.
  // The stream alone no longer settles that (review A5): a stream cut after
  // its FIRST finished blob looks exactly the same — one blob announced, all
  // of it complete. The installer asks the daemon whether the model is
  // installed instead (tests/ai-model-install-means-installed.test.ts).
  const old = newPullTracker(0);
  for (const ev of STREAM.slice(0, 7)) applyPullEvent(old, ev);
  ok(pullCompleted(old).ok === false,
    "a stream with no success line is not called complete from its blobs alone, even when every announced blob is finished");
}

// ── 4. An error in the stream is an error ────────────────────────────────────
{
  const t = newPullTracker(0);
  let threw = false;
  try { applyPullEvent(t, { error: "pull model manifest: file does not exist" }); } catch { threw = true; }
  ok(threw, "an {error:…} event must throw rather than be folded in as progress");
}

// ── 5. A single-blob daemon (no digest field) still accumulates ──────────────
{
  const t = newPullTracker(0);
  applyPullEvent(t, { status: "downloading", total: 1000, completed: 250 });
  applyPullEvent(t, { status: "downloading", total: 1000, completed: 1000 });
  const totals = pullTotals(t);
  ok(totals.totalBytes === 1000 && totals.downloadedBytes === 1000 && totals.percent === 100,
    `progress lines with no digest describe one download and must not be double-counted — got ${JSON.stringify(totals)}`);
}

// ── 6. Before the daemon states anything, the catalog estimate is the stand-in ─
{
  const t = newPullTracker(1_300_000_000);
  applyPullEvent(t, { status: "pulling manifest" });
  const totals = pullTotals(t);
  ok(totals.totalBytes === 1_300_000_000 && totals.downloadedBytes === 0 && totals.percent === 0,
    `while the daemon has stated no sizes the catalog estimate stands in — got ${JSON.stringify(totals)}`);
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Model pull progress: ${passed} passed, ${fails.length} failed`);
console.log("═══════════════════════════════════════════════════");
if (fails.length > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ The progress bar describes the whole pull, and only a pull that finished is reported as installed.");
