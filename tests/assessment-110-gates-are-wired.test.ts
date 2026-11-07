/** ExSIEM — release regression test. */
/**
 * Every gate written for external Assessment 110 (ExSIEM 2.1402.0) runs in CI.
 *
 * A gate that exists only in tests/ protects nothing: the 2.1402.0 remediation
 * added ~50 gate files across eight domains, and the agents that wrote them
 * were not allowed to edit ci.yml concurrently, so wiring was a separate step
 * that could silently miss one. This pins the list against the workflow:
 * each file must appear in an uncommented `run:` line of
 * .github/workflows/ci.yml, and the native-agent job that gives the Go/eBPF
 * gates a toolchain must be a required check in the main ruleset.
 */
import { readFileSync, existsSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const GATES = [
  // access-control
  "aggregate-row-permission-recheck.test.ts",
  "mcp-honours-api-key-action-scopes.test.ts",
  "report-download-enforces-data-scope.test.ts",
  "session-assurance-every-channel.test.ts",
  "tenant-scope-vary-and-cors.test.ts",
  // query
  "exql-boolean-one-grammar-every-tier.test.ts",
  "exql-historical-residuals-hold.test.ts",
  "exql-tier-order-and-paging.test.ts",
  "search-receipts-and-analyst-surfaces.test.ts",
  // detection
  "a-grouped-threshold-counts-document-only-rows.test.ts",
  "exsiem-110-r04-shipped-4625-burst-raises-brute-force.test.ts",
  "r07-two-shipped-patterns-keep-their-headroom-on-a-slow-host.test.ts",
  "rule-precision-near-misses-stay-quiet.test.ts",
  "soar-acts-as-its-approver-and-stops-when-cancelled.test.ts",
  "the-recount-counts-what-the-trigger-matched.test.ts",
  // installation
  "installer-lifecycle-safety.test.sh",
  "uninstall-teardown-safety.test.sh",
  "update-rollback-lifecycle.test.sh",
  // ingestion
  "exsiem-110-r08-community-shares-prefix-index.test.ts",
  "ingest-ack-follows-retention.test.ts",
  "ingest-decoders-are-bounded-and-complete.test.ts",
  "ingest-transport-parity.test.ts",
  "syslog-honours-tenant-custom-parsers.test.ts",
  // agents-native
  "agents-a-failed-upgrade-is-rolled-back-even-when-it-cannot-load.test.ts",
  "agents-an-https-proxy-is-spoken-to-over-tls.test.ts",
  "agents-dependency-walk-says-what-it-could-not-read.test.ts",
  "agents-ebpf-sidecar-builds-its-object-and-reports-setuid-as-an-attempt.test.ts",
  "agents-flatpak-appstream-is-read-in-one-bounded-pass.test.ts",
  "agents-go-processor-commits-only-durable-offsets.test.ts",
  "agents-unix-installer-trusts-node-before-running-it.test.ts",
  // operations
  "ops-audit-canonical-injective.test.ts",
  "ops-backup-restore-integrity.test.ts",
  "ops-cold-read-completeness.test.ts",
  "ops-correlation-obligations-awaited.test.ts",
  "ops-durable-archive-writes.test.ts",
  "ops-event-queue-admission.test.ts",
  "ops-hierarchy-cross-node-invalidation.test.ts",
  "ops-ingest-queue-schema-reconcile.test.ts",
  "ops-kafka-lanes-identity-and-replication.test.ts",
  "ops-legal-hold-raw-ttl.test.ts",
  "ops-migration-index-integrity.test.ts",
  "ops-nvd-partial-product.test.ts",
  "ops-osv-mirror-completeness.test.ts",
  "ops-proxy-egress-pins-checked-address.test.ts",
  // release-governance
  "a-release-missing-assets-is-repaired-not-skipped.test.ts",
  "container-build-inputs-are-content-locked.test.ts",
  "docker-dependency-layer-fails-closed.test.ts",
  "no-retired-product-name.test.ts",
  "npm-and-pnpm-resolve-the-same-direct-versions.test.ts",
  "release-age-claims-match-what-is-enforced.test.ts",
  "release-assets-are-built-from-the-released-commit.test.ts",
  // round 2 (2.1404.0)
  "agents-ebpf-setuid-reports-the-kernel-verdict.test.ts",
  "agents-installed-agents-adopt-the-bootstrap.test.ts",
  "det-26-batch-secret-retrieval-counts-each-secret.test.ts",
  "exql-document-array-path-parity.test.ts",
  "exql-tie-order-and-cold-early-stop.test.ts",
  "ops-backup-recovery-references.test.ts",
  "ops-kafka-raise-existing-replication.test.ts",
  "shellcheck-backlog-only-shrinks.test.ts",
  "soar-host-steps-are-governed.test.ts",
  "ui-flow-harness-matches-the-suppression-dialog.test.ts",
  // round 3 (2.1405.0)
  "agent-multiline-start-pattern-redos.test.ts",
  "agents-installed-agents-adopt-the-bootstrap-on-every-platform.test.ts",
  "comment-scan-pool-reports-what-a-serial-scan-reports.test.ts",
  "deployment-recovery-roundtrip.test.sh",
  "file-tailer-glob-linear-time.test.ts",
  "fixed-advisories-stay-fixed.test.ts",
  "lint-ratchet-pool-matches-serial.test.ts",
  "local-storage-path-is-the-tenants-own.test.ts",
  "log-management-log-type-is-not-a-regex.test.ts",
  "predetect-adjacent-quantifier-redos.test.ts",
  "process-wide-routes-superadmin-only.test.ts",
  "semgrep-triage-ratchet.test.ts",
  "vite-dev-refused-path-keeps-serving.test.ts",
  // this file
  "assessment-110-gates-are-wired.test.ts",
];

const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8")
  .split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
const runText = ci.replace(/#.*$/gm, "");

for (const g of GATES) {
  ok(existsSync(join(ROOT, "tests", g)), `tests/${g} exists`);
  const runner = g.endsWith(".sh") ? "bash" : "npx tsx";
  const re = new RegExp(`(^|\\n)\\s*(- )?(run: )?(\\|\\s*\\n\\s*)?${runner.replace(" ", "\\s+")}\\s+tests/${g.replace(/[.]/g, "\\.")}\\b`);
  ok(re.test(runText), `ci.yml runs tests/${g}`);
}

// The Go/clang gates print a skip without a toolchain; the job that has one must
// exist and must be a required check, or their failures would never block main.
ok(/^\s{2}native-agent-gates:\s*$/m.test(ci), "ci.yml defines the native-agent-gates job");
const ruleset = JSON.parse(readFileSync(join(ROOT, ".github/rulesets/main-ci-gate.json"), "utf8"));
const contexts = JSON.stringify(ruleset).match(/"context":\s*"[^"]+"/g) ?? [];
ok(contexts.some((c) => c.includes('"native-agent-gates"')), "native-agent-gates is a required check on main");

console.log(`\nassessment-110-gates-are-wired: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
