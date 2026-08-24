// Literal prefilter for the MITRE pattern set.
//
// Running all ~31 compiled regexes against every log line costs ~98µs/line on a
// small 4-vCPU box (measured, BenchmarkMatch before this file existed) — ~12×
// the cost of the entire format parse, capping a core near 10K EPS. But almost
// every pattern requires one of a small set of literal substrings ("mimikatz",
// "psexec", "vssadmin", …) to match at all, so the automaton work is wasted on
// the overwhelmingly benign majority of traffic.
//
// This file derives those required literals FROM THE PATTERNS THEMSELVES via
// regexp/syntax, so the gate can never drift from the regex it guards: a new
// pattern added to defs gets its triggers computed at init, or — if no literal
// set can be proven — runs ungated exactly as before. Soundness is by
// construction: a trigger group is only emitted when every path through the
// regex must consume one of its literals, so skipping the regex when no
// trigger is present can never suppress a real match. False trigger hits cost
// one extra regex run, never correctness. TestPrefilterParity pins this
// against a gate-free full scan.
package mitre

import (
	"regexp/syntax"
	"strings"
)

// triggerGroups derives conjunctive trigger groups for a pattern: the matched
// text must contain at least one literal from EVERY group. nil means no group
// could be proven and the caller must always run the regex.
//
// Groups come from concatenation (all parts of a concat appear in the match),
// and the literals within a group from alternation (any one branch matched).
// A branch that yields no provable literal poisons its whole alternation; an
// unprovable concat element is simply skipped (its siblings still gate).
func triggerGroups(expr string) [][]string {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil
	}
	return groupsFor(re)
}

func groupsFor(re *syntax.Regexp) [][]string {
	switch re.Op {
	case syntax.OpLiteral:
		s := strings.ToLower(string(re.Rune))
		if s == "" {
			return nil
		}
		return [][]string{{s}}
	case syntax.OpCapture:
		return groupsFor(re.Sub[0])
	case syntax.OpPlus:
		// Sub matches at least once, so its groups are required.
		return groupsFor(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return groupsFor(re.Sub[0])
		}
		return nil
	case syntax.OpConcat:
		var groups [][]string
		for _, sub := range re.Sub {
			groups = append(groups, groupsFor(sub)...)
		}
		return groups
	case syntax.OpAlternate:
		// Every branch must contribute a provable literal set; the union of the
		// best set per branch forms one disjunctive group. (Distributing each
		// branch's full conjunction would explode combinatorially; collapsing
		// to the branch's single best group stays sound — it is still a literal
		// the branch must contain.)
		var union []string
		for _, sub := range re.Sub {
			best := bestGroup(groupsFor(sub))
			if best == nil {
				return nil
			}
			union = append(union, best...)
		}
		return [][]string{dedupe(union)}
	default:
		// Char classes, any-char, boundaries, star/quest, … prove nothing.
		return nil
	}
}

// bestGroup picks the most selective group: the one whose SHORTEST literal is
// longest (a group is only as selective as its weakest member), tie-broken by
// fewer alternatives.
func bestGroup(groups [][]string) []string {
	var best []string
	bestMin := -1
	for _, g := range groups {
		m := minLen(g)
		if m > bestMin || (m == bestMin && len(g) < len(best)) {
			best, bestMin = g, m
		}
	}
	return best
}

func minLen(g []string) int {
	m := int(^uint(0) >> 1)
	for _, s := range g {
		if len(s) < m {
			m = len(s)
		}
	}
	return m
}

func dedupe(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := in[:0]
	for _, s := range in {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// triggersHit reports whether lower (a pre-lowercased line) satisfies every
// trigger group — the precondition for the pattern's regex to possibly match.
func triggersHit(lower string, groups [][]string) bool {
	for _, g := range groups {
		hit := false
		for _, lit := range g {
			if strings.Contains(lower, lit) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}
