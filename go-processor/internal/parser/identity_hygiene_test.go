package parser

import "testing"

// applyIdentityHygiene must agree with splitPrincipal() in
// server/parsers/identityHygiene.ts: the account reaches User, the domain
// reaches Fields["userDomain"], and anything that is not DOMAIN\\account is
// left exactly as it was.
func TestIdentityHygieneSplitsADomainQualifiedPrincipalLikeNode(t *testing.T) {
	cases := []struct{ name, in, wantUser, wantDomain string }{
		{"NetBIOS domain", `CORP\jdoe`, "jdoe", "CORP"},
		{"lowercase domain", `corp\wpayne`, "wpayne", "corp"},
		{"WORKGROUP", `WORKGROUP\admin`, "admin", "WORKGROUP"},
		{"dotted domain", `corp.example\asmith`, "asmith", "corp.example"},
		{"domain with one interior space", `NT AUTHORITY\SYSTEM`, "SYSTEM", "NT AUTHORITY"},
		{"account with spaces keeps them", `CORP\Backup Operator`, "Backup Operator", "CORP"},
		// Not domain-qualified: untouched, no userDomain.
		{"plain account", "jdoe", "jdoe", ""},
		{"UPN is not split", "jdoe@corp.example", "jdoe@corp.example", ""},
		{"two backslashes is a path, not a principal", `a\b\c`, `a\b\c`, ""},
		{"leading backslash", `\jdoe`, `\jdoe`, ""},
		{"trailing backslash", `CORP\`, `CORP\`, ""},
		{"too long for a domain", `abcdefghijklmnopqrstuvwxyz0123456789\x`, `abcdefghijklmnopqrstuvwxyz0123456789\x`, ""},
	}
	for _, c := range cases {
		p := &ParsedLog{User: c.in}
		applyIdentityHygiene(p)
		if p.User != c.wantUser {
			t.Errorf("%s: User = %q, want %q", c.name, p.User, c.wantUser)
		}
		got := ""
		if p.Fields != nil {
			got = p.Fields["userDomain"]
		}
		if got != c.wantDomain {
			t.Errorf("%s: userDomain = %q, want %q", c.name, got, c.wantDomain)
		}
	}
}

// The split runs on the public entry point, after the vendor parser — the
// same placement as Node's end-of-parseLogLine pass — so a CEF or LEEF line
// whose extension carries a (doubly escaped) domain principal comes out as the
// account. These two are corpus shapes the parity harness flagged.
func TestParseAppliesIdentityHygieneAfterTheVendorParser(t *testing.T) {
	cef := `CEF:0|Palo Alto Networks|Cortex XDR|3.0|Malware|Malware detected|8|src=10.60.13.5 suser=acme\\rgreen`
	if p := Parse(cef); p == nil || p.User != "rgreen" || p.Fields["userDomain"] != "acme" {
		t.Fatalf("CEF: got %+v", p)
	}
	leef := "LEEF:2.0|Palo Alto Networks|Cortex XDR|3.0|Malware|cat=Malware\tsev=8\tsrc=10.60.13.5\tusrName=corp\\wpayne\tresource=WIN10-XDR-22"
	if p := Parse(leef); p == nil || p.User != "wpayne" || p.Fields["userDomain"] != "corp" {
		t.Fatalf("LEEF: got %+v", p)
	}
	// An existing userDomain (a custom parser's own) is never overwritten.
	p := &ParsedLog{User: `CORP\jdoe`, Fields: map[string]string{"userDomain": "already"}}
	applyIdentityHygiene(p)
	if p.User != "jdoe" || p.Fields["userDomain"] != "already" {
		t.Fatalf("existing userDomain: got %+v", p)
	}
}
