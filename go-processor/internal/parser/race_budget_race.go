//go:build race

package parser

// The race detector instruments every memory access, which costs a roughly
// constant 10-15x on this package (measured: a linear 2 MB parse goes from
// ~207ms to ~2.6s). The adversarial corpus' hang detector is a wall-clock
// bound, so under -race a legitimately linear parse crossed a fixed 2s
// threshold and failed the build — which is why the Go lane could not adopt
// -race at all. Scale the budget by the instrumentation factor rather than
// loosening it for normal runs: a genuinely superlinear parse still fails.
const timeBudgetFactor = 12
