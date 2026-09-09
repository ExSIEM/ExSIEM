//go:build !race

package parser

// Uninstrumented builds get the tight budget.
const timeBudgetFactor = 1
