// Command parity reads log lines from stdin and emits one JSON object per
// line describing how THIS processor's parser routes it. It exists for
// tools/parity-go-node.mjs, which enforces the firehose-lane fidelity
// contract against the real Node parser chain over the CI corpus:
//
//	the Go lane may PUNT a line (ParserUsed=="raw" → forwarded to Node),
//	but it must never MIS-CLAIM one — any field it does extract must not
//	contradict what the Node vendor chain extracts for the same line.
package main

import (
	"bufio"
	"encoding/json"
	"os"

	"github.com/ExSIEM/ExSIEM-fixed/go-processor/internal/parser"
)

type out struct {
	ParserUsed string `json:"parserUsed"`
	SourceIP   string `json:"sourceIp,omitempty"`
	DestIP     string `json:"destIp,omitempty"`
	Port       int    `json:"port,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Action     string `json:"action,omitempty"`
	User       string `json:"user,omitempty"`
	Level      string `json:"level,omitempty"`
}

func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 1024*1024), 1024*1024)
	enc := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		p := parser.Parse(sc.Text())
		_ = enc.Encode(out{
			ParserUsed: p.ParserUsed,
			SourceIP:   p.SourceIP,
			DestIP:     p.DestIP,
			Port:       p.Port,
			Protocol:   p.Protocol,
			Action:     p.Action,
			User:       p.User,
			Level:      p.Level,
		})
	}
}
