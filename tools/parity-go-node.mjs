#!/usr/bin/env node
/**
 * Go↔Node parser parity harness — the firehose-lane fidelity contract.
 *
 * The Go processor (go-processor/) is the PB-scale parse lane: it knows the
 * structural formats (CEF/LEEF/syslog/JSON/weblog/…) and punts everything it
 * can't claim to the Node full chain via PUNT_TOPIC. That division is only
 * safe if the Go lane never MIS-CLAIMS: whenever Go does extract an identity
 * field (source/dest IP, port, user) from a line, it must not contradict what
 * the Node vendor chain extracts for the same line.
 *
 * This harness runs every line of the CI corpus (tests/fixtures/parser-corpus)
 * through BOTH parsers and enforces:
 *   - Go may return parserUsed="raw" (a punt) — always OK;
 *   - a claimed line's non-empty identity fields must AGREE with Node's
 *     non-empty identity fields (empty-vs-value is fine — Go extracts less).
 *
 * Usage:
 *   cd go-processor && go build -o /tmp/exsiem-parity ./cmd/parity && cd ..
 *   npx esbuild server/logParsers.ts --bundle --platform=node --format=esm \
 *     --outfile=/tmp/parsers-standalone.mjs --log-level=error
 *   node tools/parity-go-node.mjs
 *
 * Exit 0 when the contract holds for every corpus line, 1 otherwise.
 */
import { readFileSync, readdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { parseLogLine } from "/tmp/parsers-standalone.mjs";

const GO_BIN = process.env.PARITY_GO_BIN || "/tmp/exsiem-parity";
const CORPUS_DIR = new URL("../tests/fixtures/parser-corpus/", import.meta.url).pathname;

const lines = [];
for (const f of readdirSync(CORPUS_DIR).filter(f => f.endsWith(".json"))) {
  for (const c of JSON.parse(readFileSync(CORPUS_DIR + f, "utf8"))) {
    if (c?.line) lines.push({ label: c.label ?? "?", line: c.line });
  }
}

// One batch through the Go binary (NDJSON out, line-aligned).
const goOut = execFileSync(GO_BIN, { input: lines.map(l => l.line.replace(/\n/g, " ")).join("\n"), maxBuffer: 64 * 1024 * 1024 })
  .toString().trim().split("\n").map(s => JSON.parse(s));
if (goOut.length !== lines.length) {
  console.error(`go binary returned ${goOut.length} results for ${lines.length} lines`);
  process.exit(2);
}

const IDENTITY = [
  ["sourceIp", (r) => r.sourceIp],
  ["destIp", (r) => r.destinationIp ?? r.destIp],
  ["port", (r) => r.port],
  ["user", (r) => r.user],
  // protocol was NOT compared, so the two lanes drifted on it unnoticed: Node
  // folded FortiGate/CEF proto=6 to "tcp" while Go still emitted "6", and every
  // vendor's own casing ("TCP"/"Tcp") survived on whichever lane handled the line.
  // Both lanes now normalise (safeProto / normProto); this keeps them together.
  ["protocol", (r) => r.protocol],
];

let punted = 0, claimed = 0, agreed = 0;
const violations = [];
const routing = [];
for (let i = 0; i < lines.length; i++) {
  const go = goOut[i];
  if (go.parserUsed === "raw") { punted++; continue; }
  claimed++;
  const node = parseLogLine(lines[i].line) || {};
  const diffs = [];
  const sameParser = String(go.parserUsed) === String(node.parserUsed);
  for (const [name, get] of IDENTITY) {
    const gv = name === "destIp" ? go.destIp : go[name];
    const nv = get(node);
    const goHas = gv != null && gv !== "" && gv !== 0;
    const nodeHas = nv != null && nv !== "" && nv !== 0;
    // The comparison used to require BOTH sides non-empty, which silently
    // exempted the more dangerous direction: the Go lane INVENTING a field the
    // Node reference withholds. A device that writes `suser=-` or
    // `usrName=N/A` is saying "no user"; Node's safeUser rejects those and Go
    // published them as real principals, so the fast path minted an account
    // that alerts, dashboards and threshold rules then grouped by — and this
    // gate reported zero mis-claims the whole time.
    //
    // Asymmetric on purpose. Go extracting LESS than Node is the documented
    // design (it punts detail to the Node chain), so an empty Go field against
    // a populated Node one is not a contradiction. Go extracting something
    // Node does not is.
    if (goHas && !nodeHas) {
      // Only a contradiction when BOTH lanes claimed the same parser. When Go's
      // generic `json` lane meets one of Node's dedicated vendor parsers, a
      // presence difference is a ROUTING difference, not a disagreement about
      // the same reading: Node's generic extractor treats `actor` as a user key
      // too (server/parsers/common.ts), and only avoids calling GreyNoise's
      // `actor: "Mirai"` a principal because it has a GreyNoise parser and Go
      // does not. Failing the build on that would be asking the Go lane to know
      // the Node vendor list. Reported below instead, so it is not lost.
      if (sameParser) {
        diffs.push(`${name}: go=${gv} node=<none> (go invented a field its own parser withholds)`);
      } else {
        routing.push(`${lines[i].label} [go=${go.parserUsed} node=${node.parserUsed}] ${name}: go=${gv} node=<none>`);
      }
    } else if (goHas && nodeHas && String(gv) !== String(nv)) {
      diffs.push(`${name}: go=${gv} node=${nv}`);
    }
  }
  if (diffs.length) violations.push({ label: lines[i].label, go: go.parserUsed, node: node.parserUsed, diffs });
  else agreed++;
}

console.log(`corpus lines: ${lines.length}`);
console.log(`  go punts (raw → Node full chain): ${punted} (${(punted / lines.length * 100).toFixed(1)}%)`);
console.log(`  go claims: ${claimed} — identity fields agree with Node: ${agreed}`);
console.log(`  MIS-CLAIMS (contract violations): ${violations.length}`);
// Not failures — but not swept under the rug either. Each line here is one the
// Go fast path claims generically while Node hands it to a vendor parser, so
// which lane processes it decides what gets stored.
if (routing.length) {
  console.log(`  routing divergences (go generic vs node vendor, reported not failed): ${routing.length}`);
  for (const r of routing.slice(0, 25)) console.log(`    · ${r}`);
}
for (const v of violations.slice(0, 25)) {
  console.log(`    ✗ ${v.label} [go=${v.go} node=${v.node}] ${v.diffs.join("; ")}`);
}
process.exit(violations.length === 0 ? 0 : 1);
