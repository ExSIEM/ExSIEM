package parser

// High-volume vendor formats ported from the Node chain (Round 282) so the
// firehose lane claims the real-world traffic kings instead of punting them:
// Cisco ASA/FTD/IOS, sshd/sudo auth logs, Palo Alto CSV, FortiGate kv,
// SonicWall kv, Juniper RT_FLOW, Meraki. Identity-field extraction (source/
// dest IP, port, user) deliberately MIRRORS server/logParsers.ts — the
// tools/parity-go-node.mjs contract fails CI if this lane ever contradicts
// the Node chain on a corpus line. When unsure, extract LESS: an empty field
// can never violate parity, a wrong one can.

import (
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ipOrEmpty returns s only if it is a valid IPv4/IPv6 literal, else "". The
// firehose lane extracts key=value fields verbatim, so a placeholder or garbage
// value in an address field (e.g. FortiGate `srcip=` carrying a non-address on
// a malformed record) would otherwise land in SourceIP/DestIP as-is. The Node
// full chain runs every address through safeIp(), which drops non-addresses;
// without this the two lanes disagree on identity for such a line, which the
// Go/Node parity harness flags as a mis-claim. net.ParseIP is the same accept
// set — valid literals pass through untouched, so real addresses are unaffected.
func ipOrEmpty(s string) string {
	if s == "" || net.ParseIP(s) == nil {
		return ""
	}
	return s
}

var (
	reCiscoFac = regexp.MustCompile(`%(\w+)-(\d)-([\w_]+):\s*(.*)`)
	// Cisco category by facility/mnemonic family, mirroring Node parseCiscoSyslog.
	// The Go port left category "network" and only ever flipped to "firewall" on a
	// keyword, so SEC/AAA auth, BGP/OSPF routing and LINK link-state events were all
	// filed as generic "network", and "Built"/"permit" lines were over-claimed as
	// firewall (Node keeps their facility category; firewall is deny/drop/teardown only).
	reCiscoAuthFac  = regexp.MustCompile(`^(SEC|AAA|AUTH|LOGIN|SSH)`)
	reCiscoAuthMnem = regexp.MustCompile(`AUTH|LOGIN|PASSWORD`)
	reCiscoRouteFac = regexp.MustCompile(`^(BGP|OSPF|EIGRP|ISIS|RIP)`)
	reCiscoLinkFac  = regexp.MustCompile(`^(LINK|LINE|ETHER|IF|PORT)`)
	reCiscoFwMsg    = regexp.MustCompile(`(?i)deny|drop|teardown`)
	reAsaConn       = regexp.MustCompile(`\bfor\s+\w+:([\d.]+)/(\d+).*?\bto\s+\w+:([\d.]+)/(\d+)`)
	reFtdKV         = regexp.MustCompile(`\b(SrcIP|DstIP|SrcPort|DstPort|Protocol):\s*([^,\s]+)`)
	// (?i) + the "by <admin> on console/vty/tty" shape, both mirroring Node's
	// /i-flagged regexes — the Go port was case-SENSITIVE, so "USER = bob" or
	// "user <jsmith>" (lowercase U) extracted a user in Node but not here.
	reCiscoUser  = regexp.MustCompile(`(?i)\bUser\s*<([^>]+)>|\[user:\s*([^\]]+)\]|\buser\s*=\s*([\w.@\\-]+)|\bby\s+([\w.@\\-]+)\s+on\s+(?:console|vty|tty)`)
	reCiscoUsrIP = regexp.MustCompile(`(?i)\buser\s+IP\s*=?\s*<?(\d{1,3}(?:\.\d{1,3}){3})>?|\bIP\s*<(\d{1,3}(?:\.\d{1,3}){3})>`)
	reIPv4Find   = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

	reAuthHdr    = regexp.MustCompile(`^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s+(.*)$`)
	reAuthFrom   = regexp.MustCompile(`\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})`)
	reAuthPort   = regexp.MustCompile(`\bport\s+(\d{1,5})\b`)
	reAuthInvUsr = regexp.MustCompile(`\bfor\s+invalid\s+user\s+(\S+?)\s+from\b`)
	reAuthUser   = regexp.MustCompile(`\bfor\s+(\S+?)\s+from\b`)
	reSudoUser   = regexp.MustCompile(`^([\w._\-]+)\s*:\s*TTY=`)
	reSessUser   = regexp.MustCompile(`\bSession\s+\d+\s+of\s+user\s+(\S+)`)
	reCronUser   = regexp.MustCompile(`^\((\S+)\)\s+CMD\b`)
	rePamUser    = regexp.MustCompile(`\bfor\s+user\s+(\S+?)(?:\s+by\b|\s*$)`)
	reTrailPunct = regexp.MustCompile(`[.,;:]+$`)
	reJunosUI    = regexp.MustCompile(`UI_(LOGIN|LOGOUT|AUTH|CMDLINE_READ|COMMIT)\w*:\s*(.*)`)
	reJunosUser  = regexp.MustCompile(`[Uu]ser\s+'([^']+)'`)

	reRtFlow     = regexp.MustCompile(`RT_FLOW[_-](\w+).*?(\d+\.\d+\.\d+\.\d+)/(\d+)->(\d+\.\d+\.\d+\.\d+)/(\d+)`)
	reKVQuoted   = regexp.MustCompile(`(\w+)=(?:"([^"]*)"|(\S+))`)
	reMerakiPair = regexp.MustCompile(`\bsrc=(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?\s.*?\bdst=(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?`)

	// reProcSep splits a syslog process tag into its constituent tokens
	// (systemd-logind → "systemd","logind") for the auth-daemon allowlist below.
	reProcSep = regexp.MustCompile(`[^a-z0-9]+`)

	// reAuthFailBody was previously compiled INSIDE parseAuthLogLine — once per
	// line, on the parser that claims every sshd/sudo/su/cron event in the
	// firehose. regexp.MustCompile walks the whole compile pipeline each call,
	// so the hottest auth path paid a fresh compile per log line.
	reAuthFailBody = regexp.MustCompile(`(?i)fail|invalid|error|denied`)

	// Cisco generic-branch enrichment (Node parseCiscoSyslog parity). Port
	// preference is Node's exactly — IP/port, then IOS-ACL IP(port), then
	// DstPort:, then SrcPort: LAST (the ephemeral client port must never win
	// over the service port detections pivot on).
	reCiscoProtoKV  = regexp.MustCompile(`(?i)\bProtocol:\s*(\w+)`)
	reCiscoProtoTok = regexp.MustCompile(`(?i)\b(TCP|UDP|ICMP|ICMPV6|GRE|ESP|AH|SCTP)\b`)
	// `src <if>:<ip>/<port> dst <if>:<ip>/<port>` (ASA 106023 and its family):
	// the first "/port" is the SOURCE's ephemeral port. The destination's is the
	// one the event is about — same rule, same order, as Node.
	reCiscoDstSlash   = regexp.MustCompile(`(?i)\bdst\s+[\w.-]+:\d{1,3}(?:\.\d{1,3}){3}/(\d{1,5})`)
	reCiscoPortSlash  = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}/(\d{1,5})`)
	reCiscoDstParen   = regexp.MustCompile(`->\s*\d{1,3}(?:\.\d{1,3}){3}\((\d{1,5})\)`)
	reCiscoPortParen  = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}\((\d{1,5})\)`)
	reCiscoDstPortKV  = regexp.MustCompile(`(?i)\bDstPort:\s*(\d{1,5})`)
	reCiscoSrcPortKV  = regexp.MustCompile(`(?i)\bSrcPort:\s*(\d{1,5})`)
	reCiscoActBlocked = regexp.MustCompile(`(?i)\bden(?:y|ied)\b|\bdrop|\breject|\bblock(?:ed)?\b`)
	reCiscoActTear    = regexp.MustCompile(`(?i)\bteardown\b|\bterminat`)
	reCiscoActAllowed = regexp.MustCompile(`(?i)\bpermit|\ballow(?:ed)?\b|\bbuilt\b|\bbuild\b|\baccept`)
	reCiscoActFailed  = regexp.MustCompile(`(?i)\bfail(?:ed|ure)?\b`)
)

// authProcSet is the set of syslog process tags whose events parseAuthLogLine
// claims. It is matched against the tag's TOKENS (split on separators) rather
// than as raw substrings: the old strings.Contains(proc,"login") / Contains
// (proc,"su") also fired for a DISTINCT VENDOR whose tag merely ends in an auth
// word — OneLogin's "onelogin:" tag contains "login", so its key=value SSO line
// ("event_type=user_locked_out user_name=jdoe ipaddr=203.0.113.40 …") was
// mis-claimed as generic authlog with EVERY identity field DROPPED (the Node
// onelogin-syslog parser keeps user=jdoe + the IP). Because a claim suppresses
// the punt to the Node vendor chain, those fields were lost for good, and the
// event was mis-leveled/mis-categorized. Token matching keeps every genuine
// auth daemon (sshd, sudo, su, login, systemd-logind, CRON/crond, pam) while a
// glued vendor name like "onelogin" no longer matches and is punted instead.
var authProcSet = map[string]bool{
	"sshd": true, "sudo": true, "su": true, "login": true, "logind": true,
	"pam": true, "systemd": true, "cron": true, "crond": true,
}

func isAuthProc(proc string) bool {
	for _, tok := range reProcSep.Split(strings.ToLower(proc), -1) {
		if authProcSet[tok] {
			return true
		}
	}
	return false
}

// parseVendorLine tries the ported vendor formats in order. Called from
// Parse() after the structural formats (CEF/LEEF/JSON/syslog) have declined.
func parseVendorLine(line string) *ParsedLog {
	if p := parseCiscoIOS(line); p != nil {
		return p
	}
	if p := parseAuthLogLine(line); p != nil {
		return p
	}
	if p := parsePaloAltoCSV(line); p != nil {
		return p
	}
	if p := parseFortiGateKV(line); p != nil {
		return p
	}
	if p := parseSonicWallKV(line); p != nil {
		return p
	}
	if p := parseJuniperFlow(line); p != nil {
		return p
	}
	if p := parseMerakiLine(line); p != nil {
		return p
	}
	return nil
}

// ── Cisco IOS/ASA/FTD (%FACILITY-SEV-MNEMONIC) ───────────────────────────────
func parseCiscoIOS(line string) *ParsedLog {
	// reCiscoFac requires a literal '%'; IndexByte gates the unanchored scan.
	if strings.IndexByte(line, '%') < 0 {
		return nil
	}
	m := reCiscoFac.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	facility, sevStr, mnemonic, msg := m[1], m[2], m[3], m[4]
	sev, _ := strconv.Atoi(sevStr)
	level := "info"
	if sev <= 3 {
		level = "error"
	} else if sev <= 5 {
		level = "warn"
	}
	// Category from facility/mnemonic family (Node parity), derived BEFORE any
	// firewall keyword check; firewall is deny/drop/teardown only.
	facUp := strings.ToUpper(facility)
	category := "network"
	switch {
	case reCiscoAuthFac.MatchString(facUp) || reCiscoAuthMnem.MatchString(strings.ToUpper(mnemonic)):
		category = "authentication"
	case reCiscoRouteFac.MatchString(facUp):
		category = "routing"
	case reCiscoLinkFac.MatchString(facUp):
		category = "network_link"
	case reCiscoFwMsg.MatchString(msg):
		category = "firewall"
	}
	p := &ParsedLog{
		Timestamp: time.Now().UTC(), Source: "cisco-" + strings.ToLower(facility),
		Level: level, Category: category, Message: msg,
		ParserUsed: "cisco", RawLine: line,
	}
	// ASA connection lines: directional "for outside:IP/port to inside:IP/port"
	// (mirrors Node's dedicated parseCiscoASASyslog — src from `for`, dst from `to`).
	if c := reAsaConn.FindStringSubmatch(line); c != nil {
		p.SourceIP, p.DestIP = c[1], c[3]
		if n, err := strconv.Atoi(c[4]); err == nil && n > 0 && n < 65536 {
			p.Port = n
		}
	} else if strings.Contains(line, "SrcIP:") || strings.Contains(line, "DstIP:") {
		// FTD structured "Key: Value" fields. DstPort preferred over SrcPort —
		// the service port is what detections pivot on (matches Node).
		kv := map[string]string{}
		for _, f := range reFtdKV.FindAllStringSubmatch(line, -1) {
			kv[f[1]] = f[2]
		}
		p.SourceIP, p.DestIP = kv["SrcIP"], kv["DstIP"]
		port := kv["DstPort"]
		if port == "" {
			port = kv["SrcPort"]
		}
		if n, err := strconv.Atoi(port); err == nil && n > 0 && n < 65536 {
			p.Port = n
		}
		p.Protocol = strings.ToLower(kv["Protocol"])
	} else {
		// AAA/WebVPN-style lines: named client IP wins; else first IP on the line
		// (same preference order as the Node generic cisco parser).
		if u := reCiscoUsrIP.FindStringSubmatch(msg); u != nil {
			if u[1] != "" {
				p.SourceIP = u[1]
			} else {
				p.SourceIP = u[2]
			}
		} else if ips := reIPv4Find.FindAllString(msg, 2); len(ips) > 0 {
			p.SourceIP = ips[0]
			// Node: destinationIp = the second IP on the line, only when the
			// client IP was NOT named (a named client IP means the other IPs
			// are AAA servers/interfaces, not a flow destination).
			if len(ips) > 1 {
				p.DestIP = ips[1]
			}
		}
		// Port and protocol were extracted by Node's generic cisco parser and
		// dropped entirely here — an IOS ACL "denied tcp ... 1.2.3.4(443)" line
		// had its service port on the Node lane and nothing on the firehose.
		// Same four-shape preference chain as Node, DstPort before SrcPort.
		if m := reCiscoDstSlash.FindStringSubmatch(msg); m != nil {
			p.Port = atoiPort(m[1])
		} else if m := reCiscoPortSlash.FindStringSubmatch(msg); m != nil {
			p.Port = atoiPort(m[1])
		} else if m := reCiscoDstParen.FindStringSubmatch(msg); m != nil {
			// IOS access-list logging: src(sport) -> dst(dport).
			p.Port = atoiPort(m[1])
		} else if m := reCiscoPortParen.FindStringSubmatch(msg); m != nil {
			p.Port = atoiPort(m[1])
		} else if m := reCiscoDstPortKV.FindStringSubmatch(msg); m != nil {
			p.Port = atoiPort(m[1])
		} else if m := reCiscoSrcPortKV.FindStringSubmatch(msg); m != nil {
			p.Port = atoiPort(m[1])
		}
		if m := reCiscoProtoKV.FindStringSubmatch(msg); m != nil {
			p.Protocol = strings.ToLower(m[1])
		} else if m := reCiscoProtoTok.FindStringSubmatch(msg); m != nil {
			p.Protocol = strings.ToLower(m[1])
		}
	}
	if u := reCiscoUser.FindStringSubmatch(msg); u != nil {
		for _, g := range u[1:] {
			if g != "" {
				p.User = g
				break
			}
		}
	}
	// Action is informational (not a parity-checked field) and is set independently
	// of category: a "permit"/"Built" line records action=allowed but keeps its
	// facility category (Node does not reclassify those as firewall). Tier order
	// and regexes mirror Node exactly — the old version matched "Teardown"/"Built"
	// case-SENSITIVELY and had no "failed" tier at all, so a "%ASA-6-113005 AAA
	// authentication failed" line carried action=failed in Node and nothing here.
	switch {
	case reCiscoActBlocked.MatchString(msg):
		p.Action = "blocked"
	case reCiscoActTear.MatchString(msg):
		p.Action = "teardown"
	case reCiscoActAllowed.MatchString(msg):
		p.Action = "allowed"
	case reCiscoActFailed.MatchString(msg):
		p.Action = "failed"
	}
	return p
}

// ── Linux auth log (sshd/sudo/su, BSD-headed, no PRI) ────────────────────────
func parseAuthLogLine(line string) *ParsedLog {
	m := reAuthHdr.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	host, proc, body := m[1], strings.TrimRight(m[2], ":"), m[3]
	if !isAuthProc(proc) {
		return nil
	}
	failed := reAuthFailBody.MatchString(body)
	level := "info"
	action := "login_success"
	if failed {
		level = "warn"
		action = "login_failed"
	}
	p := &ParsedLog{
		Timestamp: time.Now().UTC(), Source: host, Hostname: host,
		Level: level, Category: "authentication", Message: body,
		Action: action, Application: proc,
		ParserUsed: "authlog", RawLine: line,
	}
	// User preference order mirrors Node's parseAuthLog: invalid-user form
	// first (plain `for X from` would capture the word "invalid").
	if u := reAuthInvUsr.FindStringSubmatch(body); u != nil {
		p.User = u[1]
	} else if u := reAuthUser.FindStringSubmatch(body); u != nil {
		p.User = u[1]
	} else if u := reSudoUser.FindStringSubmatch(body); u != nil {
		p.User = u[1]
	} else if u := reSessUser.FindStringSubmatch(body); u != nil {
		p.User = u[1]
	} else if u := rePamUser.FindStringSubmatch(body); u != nil {
		p.User = u[1]
	} else if u := reCronUser.FindStringSubmatch(body); u != nil {
		p.User = u[1]
	}
	// Node strips trailing punctuation from captured users ("root." → "root").
	p.User = reTrailPunct.ReplaceAllString(p.User, "")
	if ip := reAuthFrom.FindStringSubmatch(body); ip != nil {
		p.SourceIP = ip[1]
	}
	if pt := reAuthPort.FindStringSubmatch(body); pt != nil {
		if n, err := strconv.Atoi(pt[1]); err == nil && n > 0 && n < 65536 {
			p.Port = n
		}
	}
	return p
}

// ── Palo Alto PAN-OS CSV (TRAFFIC/THREAT only — SYSTEM/CONFIG punt) ──────────
// Column positions mirror Node's parsePaloAlto exactly: type=f[3], src=f[7],
// dst=f[8], user=f[12], port=f[25], proto=f[29], action=f[30].
func parsePaloAltoCSV(line string) *ParsedLog {
	if !strings.Contains(line, ",TRAFFIC,") && !strings.Contains(line, ",THREAT,") {
		return nil
	}
	// SplitN caps the fragment count: a plain strings.Split on an attacker line that
	// merely CONTAINS the ",TRAFFIC,"/",THREAT," marker (the only gate above) allocates
	// an N+1-element slice for N commas — a ~10 MB line (the Kafka MaxBytes limit) of
	// commas explodes to ~180 MB of transient headers per line, per worker → GC thrash /
	// OOM. Real PAN-OS TRAFFIC/THREAT records have far fewer than 256 CSV fields (the
	// highest position read is f[30], plus f[len(f)-1]), so the 256 cap preserves every
	// parsed field for genuine logs while folding a pathological tail into the last
	// element (a substring of the input, not a new N-element array). Same discipline as
	// splitKVDelim's 1000-fragment cap.
	f := strings.SplitN(line, ",", 256)
	if len(f) < 31 || (f[3] != "TRAFFIC" && f[3] != "THREAT") {
		return nil
	}
	// Level + category MUST match Node's parsePaloAlto (logParsers.ts) — the
	// Go firehose and the TS pipeline may each ingest the SAME raw line, and a
	// THREAT record (detected vulnerability/malware) that normalizes to a lower
	// level in one lane under-alerts on any retention/alert gate keyed on level.
	// Node: THREAT → error/threat, TRAFFIC → info/firewall.
	level := "info"
	category := "firewall"
	if f[3] == "THREAT" {
		level = "error"
		category = "threat"
	}
	p := &ParsedLog{
		Timestamp: time.Now().UTC(), Source: "paloalto", Hostname: f[2],
		Level: level, Category: category,
		Message:  "PAN-OS " + f[3] + "/" + f[4] + ": " + f[len(f)-1],
		SourceIP: f[7], DestIP: f[8], User: safeUser(f[12]),
		Protocol: normProto(f[29]), Action: firstNonEmpty(f[30], f[4]),
		ParserUsed: "paloalto", RawLine: line,
	}
	if n, err := strconv.Atoi(f[25]); err == nil && n > 0 && n < 65536 {
		p.Port = n
	}
	return p
}

// fortinetCategories mirrors FORTINET_CATEGORIES in the Node reference
// (logParsers.ts parseFortinet). Category is derived from subtype, then type,
// then defaults to "firewall" — the Go port previously hardcoded "firewall", so
// a subtype=ips IPS hit was category=firewall in the firehose vs ids in Node
// (and virus→malware, webfilter→web_filtering, dlp→data_loss_prevention, …),
// silently missing any detection/retention gate keyed on those categories.
var fortinetCategories = map[string]string{
	"traffic": "firewall", "utm": "threat", "event": "system", "anomaly": "ids",
	"virus": "malware", "webfilter": "web_filtering", "ips": "ids", "appctrl": "application_control",
	"dlp": "data_loss_prevention", "emailfilter": "email_security", "waf": "waf",
	"dns": "dns_security", "ssh": "encrypted_traffic", "ssl": "encrypted_traffic",
	"voip": "voip", "gtp": "mobile_security", "icap": "content_inspection",
	"attack": "waf", "spam": "email_security",
	"history": "email_security", "encrypt": "email_security",
	"malware": "malware", "sandbox": "sandbox", "filefilter": "file_security",
	"authentication": "authentication", "endpoint": "edr",
}

// ── FortiGate kv (devname=/logid= + srcip=/dstip=) ───────────────────────────
func parseFortiGateKV(line string) *ParsedLog {
	if !strings.Contains(line, "devname=") && !strings.Contains(line, "logid=") {
		return nil
	}
	// srcip/dstip present on traffic/utm records; event-subtype records
	// (logins, config changes) legitimately lack them — still claim when both
	// FortiGate markers are present (empty network fields can't break parity).
	if !strings.Contains(line, "srcip=") && !strings.Contains(line, "dstip=") &&
		!(strings.Contains(line, "devname=") && strings.Contains(line, "logid=")) {
		return nil
	}
	kv := map[string]string{}
	for _, f := range reKVQuoted.FindAllStringSubmatch(line, -1) {
		v := f[2]
		if v == "" {
			v = f[3]
		}
		kv[f[1]] = v
	}
	// Level mirrors the LIVE Node reference `parseFortinet` (logParsers.ts), which is
	// dispatched BEFORE parseFortiGateSyslog for any line carrying logid=/devname=/
	// devid= — i.e. every real FortiGate syslog line. It derives level from the explicit
	// severity field (level → severity → pri), defaulting to "notice" (→ warn) when all
	// are absent, and does NOT use action keywords. The Round-358 action+subtype
	// heuristic mirrored parseFortiGateSyslog, a SHADOWED function, so e.g. a
	// `level=alert action=dropped` IPS hit was warn in Go but error in Node, and a
	// `level=notice action=accept` line was info in Go but warn in Node. Read the
	// explicit severity so the same raw line gets the same level in both pipelines.
	sev := kv["level"]
	if sev == "" {
		sev = kv["severity"]
	}
	if sev == "" {
		sev = kv["pri"]
	}
	if sev == "" {
		sev = "notice"
	}
	level := normalizeLevel(sev)
	// Category from subtype→type→"firewall", mirroring Node parseFortinet.
	category := "firewall"
	if c, ok := fortinetCategories[strings.ToLower(kv["subtype"])]; ok {
		category = c
	} else if c, ok := fortinetCategories[strings.ToLower(kv["type"])]; ok {
		category = c
	}
	p := &ParsedLog{
		Timestamp: time.Now().UTC(), Source: "fortigate", Hostname: kv["devname"],
		Level: level, Category: category, Message: line,
		SourceIP: ipOrEmpty(kv["srcip"]), DestIP: ipOrEmpty(kv["dstip"]), User: safeUser(kv["user"]),
		Action: kv["action"], ParserUsed: "fortigate", RawLine: line,
	}
	if n, err := strconv.Atoi(kv["dstport"]); err == nil && n > 0 && n < 65536 {
		p.Port = n
	}
	return p
}

// ── SonicWall kv (id=firewall/sslvpn, src=IP:port:iface) ─────────────────────
func parseSonicWallKV(line string) *ParsedLog {
	if !strings.Contains(line, "id=firewall") && !strings.Contains(line, "id=sslvpn") {
		return nil
	}
	kv := map[string]string{}
	for _, f := range reKVQuoted.FindAllStringSubmatch(line, -1) {
		v := f[2]
		if v == "" {
			v = f[3]
		}
		kv[f[1]] = v
	}
	ipOf := func(v string) (string, int) {
		parts := strings.Split(v, ":")
		ip := parts[0]
		if reIPv4Find.MatchString(ip) && len(parts) > 1 {
			if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 && n < 65536 {
				return ip, n
			}
		}
		return ip, 0
	}
	srcIP, srcPort := ipOf(kv["src"])
	dstIP, dstPort := ipOf(kv["dst"])
	// SonicWall carries a bare 0-7 `pri=` severity. The old code hardcoded
	// level:"info", so a pri=1 "Ping of death blocked" and a pri=4 web-filter block
	// were leveled info in the Go firehose vs error/warn in the Node lane
	// (parseSonicWall → parseSeverityFromPRI) — under-alerting on level-keyed gates.
	// priToLevel(pri%8) matches parseSeverityFromPRI(pri&7) exactly.
	level := "info"
	if pr, err := strconv.Atoi(kv["pri"]); err == nil {
		level = priToLevel(pr)
	}
	// Category mirrors Node parseSonicWall: an SSL-VPN record (id=sslvpn) is
	// category "vpn", everything else "firewall". The Go port hardcoded "firewall",
	// so an SSL-VPN login was category=firewall in the firehose vs vpn in Node.
	category := "firewall"
	if kv["id"] == "sslvpn" {
		category = "vpn"
	}
	p := &ParsedLog{
		Timestamp: time.Now().UTC(), Source: "sonicwall",
		Level: level, Category: category, Message: kv["msg"],
		SourceIP: srcIP, DestIP: dstIP,
		Protocol:   normProto(strings.Split(kv["proto"], "/")[0]),
		ParserUsed: "sonicwall", RawLine: line,
	}
	if p.Message == "" {
		p.Message = line
	}
	// Port preference mirrors Node: dstport field, else dst triple, else src.
	if n, err := strconv.Atoi(kv["dstport"]); err == nil && n > 0 && n < 65536 {
		p.Port = n
	} else if dstPort != 0 {
		p.Port = dstPort
	} else if srcPort != 0 {
		p.Port = srcPort
	}
	return p
}

// ── Juniper RT_FLOW (SESSION_CREATE/DENY/CLOSE) + Junos UI auth events ───────
func parseJuniperFlow(line string) *ParsedLog {
	// reRtFlow requires "RT_FLOW", reJunosUI requires "UI_" — gate both scans.
	if !strings.Contains(line, "RT_FLOW") && !strings.Contains(line, "UI_") {
		return nil
	}
	m := reRtFlow.FindStringSubmatch(line)
	if m == nil {
		// Junos management-plane auth events (UI_LOGIN_EVENT etc.)
		if ui := reJunosUI.FindStringSubmatch(line); ui != nil {
			level := "info"
			if strings.Contains(strings.ToLower(ui[2]), "fail") ||
				strings.Contains(strings.ToLower(ui[2]), "denied") {
				level = "warn"
			}
			p := &ParsedLog{
				Timestamp: time.Now().UTC(), Source: "juniper",
				Level: level, Category: "authentication", Message: ui[2],
				ParserUsed: "juniper", RawLine: line,
			}
			if u := reJunosUser.FindStringSubmatch(ui[2]); u != nil {
				p.User = u[1]
			}
			return p
		}
		return nil
	}
	level, action := "info", "allowed"
	if strings.Contains(m[1], "DENY") {
		level, action = "warn", "blocked"
	} else if strings.Contains(m[1], "CLOSE") {
		level = "warn"
	}
	p := &ParsedLog{
		Timestamp: time.Now().UTC(), Source: "juniper",
		Level: level, Category: "firewall", Message: line,
		SourceIP: m[2], DestIP: m[4], Action: action,
		ParserUsed: "juniper", RawLine: line,
	}
	if n, err := strconv.Atoi(m[5]); err == nil && n > 0 && n < 65536 {
		p.Port = n
	}
	return p
}

// ── Cisco Meraki (events/flows src=IP:port dst=IP:port) ──────────────────────
func parseMerakiLine(line string) *ParsedLog {
	if !strings.Contains(line, "_MX") && !strings.Contains(line, "_MR") &&
		!strings.Contains(line, " events ") && !strings.Contains(line, " flows ") &&
		!strings.Contains(line, "meraki") {
		return nil
	}
	m := reMerakiPair.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	p := &ParsedLog{
		Timestamp: time.Now().UTC(), Source: "meraki",
		Level: "info", Category: "firewall", Message: line,
		SourceIP: m[1], DestIP: m[3],
		ParserUsed: "meraki", RawLine: line,
	}
	if n, err := strconv.Atoi(m[4]); err == nil && n > 0 && n < 65536 {
		p.Port = n
	}
	// Mirror Node parseMeraki: an IDS / security event (ids-alerts | security_event |
	// air_marshal) is category=ids / level=warn; everything else stays firewall/info.
	// The old code had NO IDS branch, so a Meraki IPS signature hit ("security_event
	// ids_alerted") was silently info/firewall in Go vs warn/ids in Node. It also set
	// level=warn on any deny/block — an over-claim Node does NOT make (Node records
	// action=block but keeps level=info for a non-IDS flow deny).
	if strings.Contains(line, "ids-alerts") || strings.Contains(line, "security_event") || strings.Contains(line, "air_marshal") {
		p.Category = "ids"
		p.Level = "warn"
	}
	if strings.Contains(line, "deny") || strings.Contains(line, "block") {
		p.Action = "blocked"
	}
	return p
}
