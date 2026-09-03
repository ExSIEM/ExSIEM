package parser

import "testing"

// safeUser must agree with safeUser() in server/parsers/common.ts. The Go lane
// had no user normalizer at all: it assigned kv["suser"] and friends raw, so it
// disagreed with the Node reference on trimming, on placeholder principals, and
// on backslash escaping — and the parity corpus only ever exercised the last.
//
// Each case below is a shape a real device emits, not a synthetic string.
func TestSafeUserMirrorsTheNodeReference(t *testing.T) {
	cases := []struct{ name, in, want string }{
		// CEF and LEEF both escape a backslash in an extension value, so a
		// Windows principal arrives doubled. `CORP\\jdoe` and `CORP\jdoe` are
		// different strings, so one person becomes two identities: a rule
		// grouped by user counts one principal as two and neither half reaches
		// its threshold.
		{"escaped domain backslash", `CORP\\jdoe`, `CORP\jdoe`},
		{"already single", `CORP\jdoe`, `CORP\jdoe`},
		{"triple collapses too", `CORP\\\jdoe`, `CORP\jdoe`},
		{"no backslash untouched", "jdoe", "jdoe"},

		// "no user" spelled the many ways devices spell it. Storing the literal
		// makes an account that alerts and dashboards then group by.
		{"dash", "-", ""},
		{"long dash run", "---", ""},
		{"n/a", "N/A", ""},
		{"na", "na", ""},
		{"null", "NULL", ""},
		{"none", "none", ""},
		{"unknown", "Unknown", ""},
		{"undefined", "undefined", ""},
		{"nil", "nil", ""},
		{"question marks", "???", ""},
		{"asterisks", "*", ""},
		{"empty word", "empty", ""},
		{"angle none", "<none>", ""},
		{"not_available", "not_available", ""},

		// Trimming, including the BOM that Go's unicode.IsSpace does not treat
		// as space and JavaScript's trim() does.
		{"surrounding space", "  jdoe  ", "jdoe"},
		{"leading bom", "\ufeffjdoe", "jdoe"},
		{"bom then escaped domain", "\ufeffCORP\\\\jdoe", `CORP\jdoe`},
		{"whitespace only", "   ", ""},
		{"empty", "", ""},

		// A placeholder must not be rescued by surrounding whitespace, and a
		// real user that merely contains a placeholder word must survive.
		{"padded placeholder", "  -  ", ""},
		{"user containing none", "jnone", "jnone"},
		{"user named nullify", "nullify", "nullify"},
	}
	for _, c := range cases {
		if got := safeUser(c.in); got != c.want {
			t.Errorf("%s: safeUser(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}
