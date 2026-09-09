package parser

import (
	"math/rand"
	"strings"
	"testing"
	"time"
)

// safeParse recovers any panic from Parse and reports it as a test failure so a
// single crafted line can never take down the go-processor worker.
func safeParse(t *testing.T, label, line string) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Parse panicked on %s: %v", label, r)
		}
	}()
	start := time.Now()
	_ = Parse(line)
	if budget := 2 * time.Second * timeBudgetFactor; time.Since(start) > budget {
		t.Fatalf("Parse hung on %s: %v (budget %v)", label, time.Since(start), budget)
	}
}

func TestParseAdversarialCorpus(t *testing.T) {
	rep := strings.Repeat
	cases := map[string]string{
		// truncated / partial
		"cef-trunc":        "CEF:0|V|P",
		"cef-trunc-ext":    "CEF:0|V|P|1|100|Name|5|src=1.2.3.4 dst=",
		"leef-trunc":       "LEEF:1.0|V|P|1|",
		"leef2-trunc":      "LEEF:2.0|V|P|1|100|",
		"syslog5424-trunc": "<134>1 2026-01-01T00:00:00Z host",
		"json-trunc":       `{"event":"login","user":"al`,
		// oversized
		"huge-field":    "msg=" + rep("A", 5_000_000),
		"many-kv":       rep("k=v ", 200_000),
		"long-unbroken": rep("a", 2_000_000),
		"deep-json":     "{" + rep(`"a":{`, 20000) + "1" + rep("}", 20000) + "}",
		"wide-json":     "{" + rep(`"k":"v",`, 50000) + `"z":"y"}`,
		// injection / delimiters
		"cef-ext-smuggle": "CEF:0|V|P|1|1|N|5|request=http://x/?a=1&src=6.6.6.6 act=ok",
		"leef-hex-delim":  "LEEF:2.0|V|P|1|100|x0000|src=1.2.3.4",
		"leef-bad-hex":    "LEEF:2.0|V|P|1|100|xZZZZ|src=1.2.3.4",
		"leef-big-hex":    "LEEF:2.0|V|P|1|100|x7FFFFFFF|src=1.2.3.4",
		"nullbyte":        "src=1.2.3.4\x00suser=root action=allow",
		"crlf":            "src=1.2.3.4\r\nsuser=inj action=allow",
		"json-proto":      `{"__proto__":{"x":1},"message":"hi","level":"info"}`,
		// encodings
		"lone-surrogate": "message=\xed\xa0\x80 user=admin",
		"invalid-utf8":   "msg=\xff\xfe\xfd src=1.2.3.4 act=x",
		"bom-json":       "\xef\xbb\xbf{\"message\":\"x\",\"level\":\"info\"}",
		// numeric edges
		"cef-sev-nan":     "CEF:0|V|P|1|1|N|NaN|src=1.2.3.4",
		"cef-sev-huge":    "CEF:0|V|P|1|1|N|999999999999999999999|src=1.2.3.4",
		"cef-sev-neg":     "CEF:0|V|P|1|1|N|-5|src=1.2.3.4",
		"port-huge":       "src=1.2.3.4 dpt=999999999999 action=deny",
		"port-neg":        "src=1.2.3.4 dpt=-1 action=deny",
		"syslog-pri-huge": "<9999999999>1 2026-01-01T00:00:00Z host app - - msg",
		// empty / whitespace
		"empty":   "",
		"ws":      "   \t  ",
		"nl-only": "\n\n\n",
	}
	for label, line := range cases {
		safeParse(t, label, line)
	}
}

// TestParseRandomBytes throws random and structured-random byte strings at the
// dispatcher; any panic fails the test.
func TestParseRandomBytes(t *testing.T) {
	r := rand.New(rand.NewSource(0xC0FFEE))
	// alphabet biased toward parser-significant delimiters
	alpha := []byte("CEF:LEEF|=<>{}[]\"\\ \t\r\n0123456789abcxyz.@/-src=dst=proto")
	for i := 0; i < 20000; i++ {
		n := r.Intn(300)
		b := make([]byte, n)
		for j := range b {
			b[j] = alpha[r.Intn(len(alpha))]
		}
		safeParse(t, "random-"+string(rune('A'+i%26)), string(b))
	}
	// prefix-seeded fuzzing: force entry into each format branch
	prefixes := []string{"CEF:0|", "LEEF:2.0|", "LEEF:1.0|", "<134>1 ", "<13>", "{", "[", "Jan  1 00:00:00 "}
	for _, p := range prefixes {
		for i := 0; i < 5000; i++ {
			n := r.Intn(200)
			b := make([]byte, n)
			for j := range b {
				b[j] = alpha[r.Intn(len(alpha))]
			}
			safeParse(t, "seeded-"+p, p+string(b))
		}
	}
}
