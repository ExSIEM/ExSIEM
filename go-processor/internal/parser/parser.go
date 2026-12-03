// Package parser implements high-performance log format detection and field extraction.
// Ported from ExSIEM's 78-parser TypeScript logParsers.ts for Go performance.
// Processes 500K+ lines/sec on a single goroutine; use multiple goroutines for scale.
package parser

import (
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// truncRunes caps s to at most maxBytes without splitting a multi-byte rune, so
// the stored message stays valid UTF-8 (a raw byte-slice cut can leave a partial
// rune that downstream JSON re-encoders reject).
func truncRunes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// ParsedLog is the normalized output of any parser.
type ParsedLog struct {
	Timestamp   time.Time
	Source      string
	Level       string // "error" | "warn" | "info" | "debug"
	Category    string
	Message     string
	SourceIP    string
	DestIP      string
	Port        int
	Protocol    string
	Action      string
	User        string
	Hostname    string
	Application string
	RawLine     string
	ParserUsed  string
	// Fields carries custom (non-core) fields extracted by tenant custom
	// parsers (see custom.go). Persisted to the security_logs.custom_fields
	// Map column by the ClickHouse writer.
	Fields map[string]string
}

// ── Compiled Regex Patterns ──────────────────────────────────────────────────

var (
	// CEF. Severity (group 6) is captured as [^|]* not \d+: CEF permits the string
	// severities Unknown|Low|Medium|High|Very-High (Microsoft/Imperva/some Palo Alto),
	// which a \d+ group failed to match, dumping the whole line to the raw parser.
	reCEF = regexp.MustCompile(`^CEF:\d+\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$`)
	// LEEF 1.0 / 2.0 (5-header form). Extensions are tab- or pipe-delimited and the
	// kv boundaries are recovered by extractKV.
	reLEEF = regexp.MustCompile(`^LEEF:(\d+\.\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$`)
	// LEEF 2.0 with an EXPLICIT delimiter field (6-header form):
	//   LEEF:2.0|Vendor|Product|Version|EventID|<delim>|k=v<delim>k=v...
	// The delimiter (a literal char or a hex escape like x09 / 0x09) is a real header
	// field, NOT part of the extensions — the 5-header regex above would fold it into
	// the first value (src=1.2.3.4^ instead of src=1.2.3.4). Version is pinned to 2.x so
	// LEEF 1.0 and 5-header 2.0 lines fall through to the form above. Mirrors the Node
	// reference parser (server/logParsers.ts parseLEEF) so both lanes agree.
	reLEEF2        = regexp.MustCompile(`^LEEF:(2(?:\.\d+)?)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$`)
	reLEEFHexDelim = regexp.MustCompile(`^0?[xX]([0-9a-fA-F]{2})$`)
	// RFC 5424. SD (group 7) is either NILVALUE '-' or one-or-more bracketed elements
	// whose params contain spaces and quotes; the old `(\S+)?` stopped at the first
	// space and spilled the rest of the SD into the message field. Match the full SD
	// like the TS parseSyslog5424 so group 8 (message) is clean.
	reSys5424 = regexp.MustCompile(`^<(\d+)>1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(-|(?:\[(?:[^\]\\]|\\.)*\])+)\s*(.*)$`)
	// RFC 3164
	// Exclude '[' from the app-name class so the optional (?:\[\d+\])? PID group can
	// actually strip the "[pid]" — with [^\s:]+ the tag class swallowed "sshd[22795]"
	// whole, leaking the PID into Source/Application (a distinct value per process).
	reSys3164 = regexp.MustCompile(`^<(\d+)>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[\d+\])?:\s*(.*)$`)
	// JSON generic
	reJSON = regexp.MustCompile(`^\s*\{`)
	// Apache/Nginx combined
	reWebLog = regexp.MustCompile(`^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d{3})\s+(\d+|-)`)
	// Auditd
	reAudit = regexp.MustCompile(`^type=(\w+)\s+msg=audit\([\d.]+:\d+\):\s+(.*)$`)
	// auditd category/level derive from the record TYPE (m[1]), mirroring Node
	// parseAuditd: USER_AUTH/… → authentication, EXECVE/SYSCALL/PROCTITLE → process,
	// and USER_ERR/ANOM/AVC/SELINUX_ERR → warn. The Go port hardcoded category
	// "audit" and inferred level from the message body, so every auth/exec record was
	// filed under generic "audit" and AVC/USER_ERR denials were downgraded to info.
	reAuditAuthType = regexp.MustCompile(`USER_AUTH|USER_LOGIN|USER_ACCT|CRED_ACQ|USER_ERR`)
	reAuditExecType = regexp.MustCompile(`EXECVE|SYSCALL|PROCTITLE`)
	reAuditWarnType = regexp.MustCompile(`USER_ERR|ANOM|AVC|SELINUX_ERR`)
	// Windows Event (text)
	reWinText = regexp.MustCompile(`EventID:(\d+)`)
	// Windows Event (XML)
	reWinXML = regexp.MustCompile(`<Event[^>]*>`)
	// Sysmon
	reSysmon = regexp.MustCompile(`<Provider[^>]*Microsoft-Windows-Sysmon`)
	// iptables/UFW/nftables. Also match the generic netfilter kernel-LOG signature
	// (IN=… OUT=… …DPT=) which carries none of the UFW/iptables literal tokens — those
	// lines were misrouted to the raw parser, dropping dst/proto/port/action.
	reIPTables = regexp.MustCompile(`\b(UFW|iptables|IPTABLES|nftables)\b|kernel:.*\[UFW|\bIN=\S+.*\bDPT=`)
	// Suricata EVE
	reSuricata = regexp.MustCompile(`"event_type"\s*:\s*"`)
	// Zeek TSV. An optional leading log-type marker (dns/ssl/conn/http/…) covers
	// Zeek forwarded via syslog, where field 0 names the log and every column
	// shifts right by one — Node handles the same shift (parseZeek "v13 QA #11").
	// The IPv4 requirement on the orig_h column stays: it is what makes this
	// gate safe against claiming arbitrary float-led TSV as network telemetry
	// (an IPv6-only Zeek line falls through to the Node lane — extract-less).
	reZeek = regexp.MustCompile(`^(?:(?:conn|dns|ssl|http|x509|files|weird|notice)\t)?\d+\.\d+\t\S+\t\d+\.\d+\.\d+\.\d+`)
	// KV pairs
	reKV = regexp.MustCompile(`\b(\w+)=`)
	// IP
	reIP = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	// Severity keywords
	// Kept byte-identical to the TS _INFER_ERROR in server/parsers/common.ts;
	// security-regression compares the two strings. `panic`, `segfault`,
	// `oom-killer` and `out of memory` were added together in both lanes: a
	// kernel panic and an OOM kill were grading `info` in each of them.
	reError = regexp.MustCompile(`\b(error|critical|fatal|emerg|crit|alert|panic|segfault|oom-killer|out of memory)\b`)
	reWarn  = regexp.MustCompile(`\b(warn|warning|notice)\b`)
	// Auth failure
	reAuthFail = regexp.MustCompile(`\b(failed|failure|invalid|incorrect)\s+(password|credential|login|auth)\b`)
	// Auth success
	reAuthOK = regexp.MustCompile(`\b(accept(ed)?|success(ful)?|authenticated|logged\s+in)\b`)
	// Blocked action
	reBlocked = regexp.MustCompile(`\b(block|blocked|deny|denied|reject|rejected|drop|dropped|forbid)\b`)
	// Windows Event XML field extraction (hot path — must be compiled once, not per-line)
	reWinEventID  = regexp.MustCompile(`<EventID>(\d+)</EventID>`)
	reWinComputer = regexp.MustCompile(`<Computer>([^<]+)</Computer>`)
)

// ── Level Detection ──────────────────────────────────────────────────────────

func inferLevel(msg string) string {
	return inferLevelLower(strings.ToLower(msg))
}

// inferLevelLower is inferLevel over an already-lowercased string, so callers
// that need the lowered form for other checks (parseRaw) lower only once.
func inferLevelLower(lower string) string {
	if reError.MatchString(lower) {
		return "error"
	}
	if reWarn.MatchString(lower) || reAuthFail.MatchString(lower) {
		return "warn"
	}
	return "info"
}

func cefSeverityToLevel(sev int) string {
	// Match the TS normalizeLevel numeric buckets (logParsers.ts) exactly so a CEF/LEEF
	// event gets the SAME level regardless of which pipeline ingested it: 8-10 error,
	// 4-7 warn, 0-1 debug, 2-3 info. The old boundary put sev 7 at error (TS: warn) and
	// sev 0-1 at info (TS: debug), so identical lines were leveled differently.
	switch {
	case sev >= 8:
		return "error"
	case sev >= 4:
		return "warn"
	case sev <= 1:
		return "debug"
	default:
		return "info"
	}
}

// ── KV Extraction ────────────────────────────────────────────────────────────

// Bounds on attacker-shaped input. A Kafka message may be up to MaxBytes
// (10 MiB); one CEF line of 5M "a=" pairs cost ~936 MB and 5 s per worker in
// extractKV (measured), and PROCESSOR_WORKERS defaults to GOMAXPROCS. The
// sibling caps (splitKVDelim 1000 fragments, Palo Alto SplitN 256) existed;
// this path — also used by iptables and auditd — did not.
const (
	maxKVInputBytes = 64 * 1024
	maxKVPairs      = 1024
	// maxMessageBytes bounds ParsedLog.Message the way main.go bounds RawLine:
	// several parsers set Message to the whole line, mitre.Match lower-cases
	// it, and the column stores it — the 64 KiB RawLine cap was bypassed.
	maxMessageBytes = 64 * 1024
)

// capUTF8 truncates s to at most maxBytes on a rune boundary.
func capUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && cut < len(s) && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}

func extractKV(s string) map[string]string {
	m := make(map[string]string, 16)
	s = capUTF8(s, maxKVInputBytes)
	// Find all "key=" boundaries, then take each value as the text up to the start
	// of the next key. This mirrors the TS reference parser (parseCEF), so values
	// that contain spaces — notably CEF/LEEF "msg=worm stopped" — are preserved
	// rather than truncated at the first space, which a bare `\S+` value pattern did.
	idx := reKV.FindAllStringSubmatchIndex(s, maxKVPairs)
	for i, loc := range idx {
		// loc = [matchStart, matchEnd, keyStart, keyEnd]; matchEnd is just past '='.
		key := s[loc[2]:loc[3]]
		valStart := loc[1]
		valEnd := len(s)
		if i+1 < len(idx) {
			valEnd = idx[i+1][0] // '\b' boundary of the next "key="
		}
		v := strings.TrimSpace(s[valStart:valEnd])
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		m[key] = v
	}
	return m
}

// splitKVDelim splits a LEEF 2.0 extension string on an EXPLICIT delimiter char (from
// the 6-header form), mirroring server/logParsers.ts parseLEEF byte-for-byte: split on
// the delimiter, cap at 1000 fragments (a malformed line with 100k fragments must not
// allocate unbounded), and take the first '=' per pair with a non-empty key. No
// whitespace trim / quote strip here — the Node reference does not trim on this path, so
// matching it keeps the two lanes in parity.
func splitKVDelim(s, delim string) map[string]string {
	m := make(map[string]string, 16)
	parts := strings.Split(s, delim)
	if len(parts) > 1000 {
		parts = parts[:1000]
	}
	for _, pair := range parts {
		if eq := strings.Index(pair, "="); eq > 0 {
			m[pair[:eq]] = pair[eq+1:]
		}
	}
	return m
}

// ── Parser Implementations ───────────────────────────────────────────────────

// deviceTime returns the event time a CEF/LEEF record carries in its own
// extension — `rt` / `end` (CEF, epoch milliseconds or a date string) or
// `devTime` (LEEF) — falling back to receive time only when none parses. The
// Node lane has read these since the beginning; this lane stamped time.Now()
// on every record, so a forwarder lag of N minutes put every ArcSight/PAN/
// QRadar event N minutes late in the Kafka lane and time-window rules and
// searches disagreed between the two lanes.
func deviceTime(kv map[string]string) time.Time {
	now := time.Now().UTC()
	for _, key := range []string{"rt", "end", "devTime", "start"} {
		v := strings.TrimSpace(kv[key])
		if v == "" {
			continue
		}
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			var t time.Time
			switch {
			case n > 1e12: // epoch milliseconds
				t = time.UnixMilli(n).UTC()
			case n > 1e9: // epoch seconds
				t = time.Unix(n, 0).UTC()
			default:
				continue
			}
			if plausibleEventTime(t, now) {
				return t
			}
			continue
		}
		for _, layout := range []string{
			time.RFC3339Nano, time.RFC3339,
			"2006-01-02 15:04:05.000", "2006-01-02 15:04:05",
			"Jan 02 2006 15:04:05.000 MST", "Jan 02 2006 15:04:05 MST",
			"Jan 02 2006 15:04:05.000", "Jan 02 2006 15:04:05",
			"Jan 2 2006 15:04:05", "02/Jan/2006:15:04:05 -0700",
		} {
			if t, err := time.Parse(layout, v); err == nil {
				t = t.UTC()
				if plausibleEventTime(t, now) {
					return t
				}
				break
			}
		}
		// The CEF spec's yearless shapes (`Nov 14 22:13:20[.123]`): the year is
		// inferred with the RFC-3164 rule, as the Node lane does
		// (server/parsers/cefLeefTime.ts), instead of falling to receive time.
		for _, layout := range []string{"Jan 2 15:04:05.000", "Jan 2 15:04:05"} {
			if t, err := time.Parse(layout, v); err == nil {
				return yearlessUTC(t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), syslogTZOffsetMin)
			}
		}
	}
	return now
}

// plausibleEventTime mirrors the Node clamp: at most a year ahead, at most
// fifty years back — anything else is a parse of the wrong field.
func plausibleEventTime(t, now time.Time) bool {
	return !t.After(now.Add(365*24*time.Hour)) && !t.Before(now.Add(-50*365*24*time.Hour))
}

func parseCEF(line string) *ParsedLog {
	m := reCEF.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	kv := extractKV(m[7])
	msg := kv["msg"]
	if msg == "" {
		msg = m[5]
	}
	// Severity may be numeric (0-10) or a CEF string level — map each to a log level.
	level := normalizeLevel(m[6])
	if sev, err := strconv.Atoi(strings.TrimSpace(m[6])); err == nil {
		level = cefSeverityToLevel(sev)
	}
	return &ParsedLog{
		Timestamp:  deviceTime(kv),
		Source:     m[1] + "/" + m[2],
		Level:      level,
		Category:   "security",
		Message:    msg,
		SourceIP:   ipOrEmpty(kv["src"]),
		DestIP:     ipOrEmpty(kv["dst"]),
		Port:       atoiPort(kv["dpt"]),
		Protocol:   normProto(kv["proto"]),
		User:       safeUser(cefListUser(kv["suser"])),
		Action:     actionFromKV(kv),
		ParserUsed: "cef",
		RawLine:    line,
	}
}

// atoiPort parses a numeric port from the leading token of s (the space-delimited kv
// extractor can trail a non-key word, e.g. "DPT=22 ACCEPT"). Returns 0 on empty/invalid.
// jsonNumField reads a JSON numeric (or numeric-string) field as a valid port int.
// json.Unmarshal decodes numbers to float64; anything out of the 0-65535 port range
// (or a non-number) yields 0, matching atoiPort's guard.
func jsonNumField(obj map[string]interface{}, key string) int {
	switch v := obj[key].(type) {
	case float64:
		if v >= 0 && v <= 65535 && v == float64(int(v)) {
			return int(v)
		}
	case string:
		return atoiPort(v)
	}
	return 0
}

func atoiPort(s string) int {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		s = s[:i]
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 65535 {
		return 0
	}
	return n
}

func parseLEEF(line string) *ParsedLog {
	var vendor, product, eventID string
	var kv map[string]string
	// LEEF 2.0 with an explicit delimiter field takes precedence: the delimiter is a
	// header field, so the extensions must be split on IT, not recovered by extractKV
	// (which would leave the delimiter glued to every value — src=1.2.3.4^). Mirrors
	// server/logParsers.ts parseLEEF so the Go firehose and Node lanes extract the same
	// sourceIp/user/action for an identical line.
	if m2 := reLEEF2.FindStringSubmatch(line); m2 != nil {
		vendor, product, eventID = m2[2], m2[3], m2[5]
		delim := m2[6]
		if delim == "" {
			delim = "\t"
		} else if hx := reLEEFHexDelim.FindStringSubmatch(delim); hx != nil {
			if b, err := strconv.ParseInt(hx[1], 16, 32); err == nil {
				delim = string(rune(b))
			}
		}
		kv = splitKVDelim(m2[7], delim)
	} else {
		m := reLEEF.FindStringSubmatch(line)
		if m == nil {
			return nil
		}
		vendor, product, eventID = m[2], m[3], m[5]
		// 5-header LEEF: extensions are TAB-delimited by default, but real LEEF 1.0
		// emitters also use '|'. Detect the same way the Node reference does
		// (tab if any tab is present, else pipe) and split on it — NOT via extractKV,
		// whose \b\w+= boundary scan leaves the pipe glued to each value
		// (src=1.2.3.4| instead of 1.2.3.4) and mis-splits values that contain '='.
		delim := "\t"
		if !strings.Contains(m[6], "\t") {
			delim = "|"
		}
		kv = splitKVDelim(m[6], delim)
	}
	// `msg` is a standard LEEF predefined attribute carrying the human-readable
	// event text; prefer it over the header EventID, mirroring parseCEF. Without this,
	// every LEEF event's Message was the numeric event code and the descriptive text
	// survived only in RawLine.
	msg := kv["msg"]
	if msg == "" {
		msg = eventID
	}
	return &ParsedLog{
		Timestamp:  deviceTime(kv),
		Source:     vendor + "/" + product,
		Level:      kvLevel(kv),
		Category:   "security",
		Message:    msg,
		SourceIP:   ipOrEmpty(kv["src"]),
		DestIP:     ipOrEmpty(kv["dst"]),
		Port:       atoiPort(firstNonEmpty(kv["dstPort"], kv["dpt"])),
		Protocol:   normProto(kv["proto"]),
		User:       safeUser(kv["usrName"]),
		Action:     actionFromKV(kv),
		ParserUsed: "leef",
		RawLine:    line,
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// stripSyslogPri removes a leading RFC3164/5424 priority marker "<N>" from a
// line, returning the remainder (the BSD "Mon DD HH:MM:SS host app: msg" body).
// Used to hand the inner payload to the vendor chain without the <PRI> that the
// vendor parsers' header anchors (parseAuthLogLine's "^\w{3} …") don't expect.
// Returns the input unchanged when there is no well-formed leading PRI.
func stripSyslogPri(line string) string {
	if len(line) < 3 || line[0] != '<' {
		return line
	}
	i := 1
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	if i == 1 || i >= len(line) || line[i] != '>' {
		return line // no digits, or missing closing '>'
	}
	return line[i+1:]
}

func parseSyslog5424(line string) *ParsedLog {
	m := reSys5424.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	// Kernel firewall logs (UFW/iptables/nftables) are also forwarded over
	// RFC5424 (rsyslog's RSYSLOG_SyslogProtocol23Format), and reSys5424 is
	// checked BEFORE reSys3164 in Parse()'s dispatch — so without this the
	// netfilter payload is parsed as plain syslog and every firewall field
	// (SRC/DST/DPT/PROTO/action) is dropped with the level taken from the PRI
	// instead of the verdict. This mirrors the RFC3164 delegation below; m[8]
	// is the RFC5424 message field.
	if len(m) > 8 && reIPTables.MatchString(m[8]) {
		if p := parseIPTables(line); p != nil {
			return p
		}
	}
	// CEF/LEEF forwarded over syslog (ArcSight/Palo-Alto "CEF over syslog") arrives
	// wrapped in this RFC5424 envelope, so the bare-prefix dispatch in Parse() never
	// sees it and the security fields (src/dst/dpt/proto/act/suser) + the CEF severity
	// are all lost, with level taken from the syslog PRI instead. Delegate to parseCEF/
	// parseLEEF on the substring from the marker (reCEF/reLEEF are ^-anchored). Mirrors
	// the iptables delegation above and the TS reference (parseSyslog5424 re-dispatch).
	if idx := strings.Index(line, "CEF:"); idx >= 0 {
		if p := parseCEF(line[idx:]); p != nil {
			return p
		}
	}
	if idx := strings.Index(line, "LEEF:"); idx >= 0 {
		if p := parseLEEF(line[idx:]); p != nil {
			return p
		}
	}
	// Vendor formats forwarded inside an RFC5424 envelope — same shadowing/parity
	// concern as the RFC3164 path (see parseSyslog3164). The 5424 message field
	// (m[8]) carries the raw vendor payload (e.g. a Cisco "%ASA-6-…:" record), so
	// run the vendor chain on it and, on a hit, return the full-fidelity parse with
	// the original line preserved as RawLine.
	if len(m) > 8 {
		if p := parseVendorLine(m[8]); p != nil {
			p.RawLine = line
			return p
		}
	}
	pri, _ := strconv.Atoi(m[1])
	ts, _ := time.Parse(time.RFC3339, m[2])
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	msg := m[8]
	return &ParsedLog{
		Timestamp:   ts,
		Source:      m[4], // app-name
		Level:       priToLevel(pri),
		Category:    "syslog",
		Message:     msg,
		Hostname:    m[3],
		Application: m[4],
		ParserUsed:  "syslog5424",
		RawLine:     line,
	}
}

func parseSyslog3164(line string) *ParsedLog {
	m := reSys3164.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	// Kernel firewall logs (UFW/iptables/nftables) are commonly forwarded over syslog,
	// so they arrive wrapped in an RFC3164 <PRI>+header envelope and match reSys3164
	// FIRST in Parse()'s dispatch — shadowing parseIPTables and dropping every firewall
	// field (SRC/DST/DPT/PROTO/action) while deriving level from the syslog PRI instead
	// of the verdict (a blocked event mislabeled info). If the payload carries the
	// netfilter signature, delegate to parseIPTables, which KV-scans the whole line and
	// recovers the fields (and sets level from the verdict) even with the envelope present.
	if len(m) > 5 && reIPTables.MatchString(m[5]) {
		if p := parseIPTables(line); p != nil {
			return p
		}
	}
	// CEF/LEEF forwarded over RFC3164 syslog — see parseSyslog5424 above. The 3164
	// header ends before the message, and splitting on the `CEF:`/`LEEF:` colon would
	// otherwise leave Application="CEF" and Message="0|…". Delegate on the marker
	// substring so the full CEF/LEEF record (fields + severity) is recovered.
	if idx := strings.Index(line, "CEF:"); idx >= 0 {
		if p := parseCEF(line[idx:]); p != nil {
			return p
		}
	}
	if idx := strings.Index(line, "LEEF:"); idx >= 0 {
		if p := parseLEEF(line[idx:]); p != nil {
			return p
		}
	}
	// Vendor formats (Cisco %FAC-SEV-MNEM, sshd/sudo/su auth, Palo Alto CSV,
	// FortiGate/SonicWall kv, Juniper RT_FLOW, Meraki) are routinely forwarded
	// inside a 3164 <PRI>+header envelope. Any whose payload begins with an
	// "appname:" token (Cisco "%ASA-6-…:", "sshd[pid]:") matches reSys3164 FIRST
	// and is stored as generic syslog with EVERY identity field (src/dst/port/
	// user/action) dropped and level taken from the PRI — while the Node lane
	// (parseLogLine's recursive re-parse of the inner payload) claims it with the
	// real vendor parser and extracts those fields. Same raw line, different
	// fidelity per transport (the F-03 telemetry-completeness class). Strip only
	// the <PRI> (keeping the BSD date+host the auth parser anchors on) and let the
	// vendor chain claim it, mirroring the Node re-dispatch and the iptables/CEF/
	// LEEF delegations above. parseVendorLine's parsers carry distinctive
	// signatures, so a genuine plain-syslog line is not mis-claimed (it returns
	// nil and we fall through to the generic parse below).
	if inner := stripSyslogPri(line); inner != line {
		if p := parseVendorLine(inner); p != nil {
			p.RawLine = line
			return p
		}
	}
	pri, _ := strconv.Atoi(m[1])
	ts, _ := time.Parse("Jan  2 15:04:05", m[2])
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		// RFC-3164 syslog carries no year, so time.Parse yields year 0000.
		// AddDate(Year(),..) is wrong — its first arg is a year *delta*, which
		// pushed every timestamp ~2000 years into the future. The year has to be
		// inferred instead; see yearlessUTC for the rule and why "current year"
		// is not it. Node _yearlessUtcMs parity.
		//
		// The device-local-time correction (SYSLOG_TZ_OFFSET_MINUTES, |14h|
		// clamped, mirrored in init below) is applied INSIDE the inference so
		// both lanes decide the year from the same corrected instant — otherwise
		// a line within hours of a year boundary could land on different years.
		ts = yearlessUTC(ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), ts.Nanosecond(), syslogTZOffsetMin)
	}
	return &ParsedLog{
		Timestamp:   ts,
		Source:      m[4],
		Level:       priToLevel(pri),
		Category:    "syslog",
		Message:     m[5],
		Hostname:    m[3],
		Application: m[4],
		ParserUsed:  "syslog3164",
		RawLine:     line,
	}
}

func parseWebLog(line string) *ParsedLog {
	m := reWebLog.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	status, _ := strconv.Atoi(m[5])
	level := statusToLevel(status)
	user := m[2]
	if user == "-" { // access-log ident/auth "-" means no user, not a literal username
		user = ""
	}
	// Mirror Node parseWebAccessLog: a 401/403 access-log entry is an auth failure /
	// forbidden, category "authentication" (not "web"), and the source is "webserver".
	// The Go port emitted source "web" / category "web" for every line, so a brute-force
	// / authz detection keyed on category=authentication or source=webserver missed
	// Go-ingested 401/403s.
	category := "web"
	if status == 401 || status == 403 {
		category = "authentication"
	}
	return &ParsedLog{
		Timestamp:  time.Now().UTC(),
		Source:     "webserver",
		Level:      level,
		Category:   category,
		Message:    m[4],
		SourceIP:   m[1],
		User:       safeUser(user),
		Action:     strings.Split(m[4], " ")[0],
		ParserUsed: "web",
		RawLine:    line,
	}
}

func parseAuditd(line string) *ParsedLog {
	m := reAudit.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	kv := extractKV(m[2])
	// User resolution MUST mirror Node parseAuditd exactly, or the firehose and
	// full-chain lanes disagree on identity for every auditd record — which the
	// Go/Node parity harness (tools/parity-go-node.mjs) flags as a mis-claim.
	// Node: prefer the account NAME; otherwise the first of [auid, uid] that is
	// neither the UNSET sentinel (4294967295 = 0xFFFFFFFF) nor "?", rendered as
	// "uid=<n>" so a bare number is never mistaken for a username. auid (the
	// login uid — the human behind a privilege change) is preferred over the
	// effective uid, which on a `sudo`/SYSCALL record is 0. Reading `uid` alone
	// (the old code) both lost that attribution and emitted a bare "0".
	user := kv["acct"]
	if user == "?" {
		user = ""
	}
	if user == "" {
		const auditUnset = "4294967295"
		for _, v := range []string{kv["auid"], kv["uid"]} {
			if v != "" && v != auditUnset && v != "?" {
				user = "uid=" + v
				break
			}
		}
	}
	// Category + level from the record type (Node parity), not the message body.
	auditType := m[1]
	category := "audit"
	if reAuditAuthType.MatchString(auditType) {
		category = "authentication"
	} else if reAuditExecType.MatchString(auditType) {
		category = "process"
	}
	level := "info"
	if reAuditWarnType.MatchString(auditType) {
		level = "warn"
	}
	return &ParsedLog{
		Timestamp:  time.Now().UTC(),
		Source:     "auditd",
		Level:      level,
		Category:   category,
		Message:    m[2],
		User:       safeUser(user),
		Action:     kv["op"],
		ParserUsed: "auditd",
		RawLine:    line,
	}
}

func parseIPTables(line string) *ParsedLog {
	kv := extractKV(line)
	src := kv["SRC"]
	if src == "" {
		src = kv["src"]
	}
	// netfilter/UFW verdicts: iptables -j REJECT and UFW's own "[UFW ALLOW]" /
	// "[UFW BLOCK]" log prefixes routinely appear alongside (or instead of) the
	// ACCEPT/DROP verbs. REJECT/DENY are denials (→ blocked); ALLOW/PERMIT are
	// permits (→ allowed). Mirror actionFromKV's normalization so an iptables
	// verdict maps the same way its CEF/LEEF equivalent does — otherwise a REJECT
	// was labeled "unknown"/"info", under-alerting a blocked firewall event.
	up := strings.ToUpper(line)
	action := "unknown"
	switch {
	case strings.Contains(up, "BLOCK") || strings.Contains(up, "DROP") ||
		strings.Contains(up, "REJECT") || strings.Contains(up, "DENY"):
		action = "blocked"
	case strings.Contains(up, "ACCEPT") || strings.Contains(up, "ALLOW") ||
		strings.Contains(up, "PERMIT"):
		action = "allowed"
	}
	// Level tracks the decision — allowed traffic is info, not warn (over-alerting).
	level := "info"
	if action == "blocked" {
		level = "warn"
	}
	return &ParsedLog{
		Timestamp:  time.Now().UTC(),
		Source:     "iptables",
		Level:      level,
		Category:   "firewall",
		Message:    line,
		SourceIP:   src,
		DestIP:     kv["DST"],
		Port:       atoiPort(kv["DPT"]),
		Protocol:   normProto(kv["PROTO"]),
		Action:     action,
		ParserUsed: "iptables",
		RawLine:    line,
	}
}

// suricataCorroborated mirrors the Node parseSuricataEVE guard (logParsers.ts):
// `event_type` alone is insufficient to claim a line as Suricata — Duo, Box,
// Malwarebytes, PingFederate, JumpCloud and other vendors also emit an
// `event_type` field. Require at least one Suricata-specific corroborating field
// (src_ip / dest_ip / alert / proto / flow_id). Without this, those vendor JSON
// lines were mis-claimed as source=suricata / category=ids / level=info instead
// of falling through to the honest generic-JSON classification, so any filter or
// retention gate keyed on source/category/level saw the wrong values.
func suricataCorroborated(obj map[string]interface{}) bool {
	if s, _ := obj["src_ip"].(string); s != "" {
		return true
	}
	if s, _ := obj["dest_ip"].(string); s != "" {
		return true
	}
	if _, ok := obj["alert"]; ok {
		return true
	}
	if _, ok := obj["proto"]; ok {
		return true
	}
	if _, ok := obj["flow_id"]; ok {
		return true
	}
	return false
}

func parseJSON(line string) *ParsedLog {
	var obj map[string]interface{}
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		return nil
	}

	// Suricata EVE JSON — event_type AND a corroborating Suricata field (see
	// suricataCorroborated); event_type alone is claimed by other vendors too.
	// Every field below mirrors the Node reference (server/logParsers.ts
	// parseSuricataEVE) EXACTLY so the firehose and Node lanes agree — the old branch
	// hard-coded level="warn" for ALL alerts (ignoring alert.severity), category="ids"
	// for ALL event types, and never populated port/proto/action, so a Priority-1
	// (severity 1) malware alert was downgraded error→warn and a severity-3/absent alert
	// was inflated info→warn on the Go lane only, and any detection keyed on
	// port/proto/action saw empty values.
	if et, ok := obj["event_type"].(string); ok && suricataCorroborated(obj) {
		srcIP, _ := obj["src_ip"].(string)
		dstIP, _ := obj["dest_ip"].(string)
		isAlert := et == "alert"
		sig := ""
		level := "info" // Node: absent severity → info (NOT warn)
		if alert, ok := obj["alert"].(map[string]interface{}); ok {
			sig, _ = alert["signature"].(string)
			if isAlert {
				if sev, ok := alert["severity"].(float64); ok {
					switch {
					case sev <= 1:
						level = "error"
					case sev <= 2:
						level = "warn"
					default:
						level = "info"
					}
				}
			}
		}
		// message: alert signature, else "<event_type>: <src> → <dst>" (mirrors Node)
		msg := sig
		if msg == "" {
			msg = et + ": " + srcIP + " → " + dstIP
		}
		// category: alert → ids, dns → dns, http → web, else the event_type (mirrors Node)
		category := et
		switch {
		case isAlert:
			category = "ids"
		case et == "dns":
			category = "dns"
		case et == "http":
			category = "web"
		}
		// NB: Action is intentionally left empty. Node's final action verb is
		// NORMALIZED downstream (allowed→allow, default→detect); the Go lane does not
		// run that normalizer, so emitting the raw alert.action here would create a NEW
		// divergence. Empty (Go extracts less) is parity-safe. Level/port are the fields
		// that were actually WRONG and are now populated to match Node.
		proto, _ := obj["proto"].(string)
		ts := parseTimestamp(obj)
		return &ParsedLog{
			Timestamp: ts, Source: "suricata", Level: level,
			Category: category, Message: msg,
			SourceIP: srcIP, DestIP: dstIP, Port: jsonNumField(obj, "dest_port"),
			Protocol:   normProto(proto),
			ParserUsed: "suricata", RawLine: line,
		}
	}

	// CloudTrail — require eventName AND an AWS-distinctive corroborating field, and
	// derive level from errorCode / a failed ConsoleLogin (mirrors Node parseCloudTrail).
	// The old gate (`eventSource` present-as-string, incl. "") claimed non-AWS audit
	// records — e.g. a Jira Cloud audit line carries eventSource:"" and no AWS shape —
	// and hardcoded level:"info", so every AccessDenied / UnauthorizedOperation / failed
	// ConsoleLogin (the security-relevant events) dropped to info in the firehose.
	if name, ok := obj["eventName"].(string); ok && name != "" && cloudTrailCorroborated(obj) {
		src, _ := obj["eventSource"].(string)
		ts := parseTimestamp(obj)
		uid := ""
		if identity, ok := obj["userIdentity"].(map[string]interface{}); ok {
			uid, _ = identity["userName"].(string)
		}
		// ipOrEmpty, because CloudTrail's sourceIPAddress is NOT always an address:
		// for a call AWS makes on your behalf it holds the SERVICE DNS NAME
		// ("ec2.amazonaws.com"), which is how an AssumeRole by a service appears.
		// Stored raw it put a hostname in an IP column — geo lookup, IP correlation
		// and blocklist matching all take a value that is not an address. The Node
		// reference withholds it; this lane published it.
		ipRaw, _ := obj["sourceIPAddress"].(string)
		ip := ipOrEmpty(ipRaw)
		errCode, _ := obj["errorCode"].(string)
		level := "info"
		if errCode != "" || cloudTrailConsoleLoginFailed(obj) {
			level = "warn"
		}
		category := "cloud"
		if reCloudTrailSecurity.MatchString(src + " " + name + " " + errCode) {
			category = "authentication"
		}
		source := src
		if source == "" {
			source = "cloudtrail"
		}
		return &ParsedLog{
			Timestamp: ts, Source: source, Level: level,
			Category: category, Message: name,
			SourceIP: ip, User: safeUser(uid), ParserUsed: "cloudtrail", RawLine: line,
		}
	}

	// rspamd milter verdict — a specialized email-security format the Node full
	// chain has a dedicated parser for (parseRspamdJson), which maps the SIEM
	// "user" to the message SENDER (`from`), not the literal `user` field (the
	// authenticated submitter). Generic JSON below would grab `user` verbatim and
	// disagree with Node on identity — a parity-contract mis-claim. The signature
	// is unmistakable (a `symbols` map plus `action` and `required_score`), so
	// punt it to Node rather than claim it wrong. Same posture as the suricata
	// corroboration gate above: the firehose lane claims only what it can render
	// identically to the reference chain.
	if _, ok := obj["symbols"].(map[string]interface{}); ok {
		_, hasAction := obj["action"].(string)
		_, hasReq := obj["required_score"]
		if hasAction && hasReq {
			return nil
		}
	}

	// Generic JSON: try common field names
	msg := stringField(obj, "message", "msg", "log", "text", "description")
	if msg == "" {
		msg = truncRunes(line, 200)
	}
	// Punt enrichment documents. A GreyNoise IP-context record is not an event —
	// it is a dossier ABOUT an address — and its `actor` field names the adversary,
	// not a principal. Read generically, "Mirai" became the user on a threat-intel
	// lookup, and every alert and dashboard that groups by user then had a malware
	// family in it. Node has a parser for this shape; punting hands the line to it,
	// which is what this lane does whenever it cannot represent a record faithfully.
	if v, ok := obj["greynoise_ip_context"].(bool); ok && v {
		return nil
	}

	level := normalizeLevel(levelField(obj, "level", "severity", "log_level", "s"))
	// ipOrEmpty for the same reason CEF and LEEF use it a few hundred lines up: a
	// generic reader has no idea whether the key it just matched holds an address,
	// and SourceIP is consumed as one everywhere downstream.
	ip := ipOrEmpty(stringField(obj, "src_ip", "source_ip", "ClientIP", "ipAddress", "callerIp"))
	// Actor-ish keys BEFORE subject/member-ish ones: audit records (GitHub
	// et al) carry both the actor ("actor") and the affected account ("user")
	// — the security-relevant identity is who PERFORMED the action, and the
	// Node vendor chain extracts the actor. Preferring "user" first made this
	// lane contradict Node on such lines (a parity-contract mis-claim).
	user := stringField(obj, "actor", "principal", "user", "username")
	ts := parseTimestamp(obj)

	return &ParsedLog{
		Timestamp: ts, Source: stringField(obj, "source", "service", "host"),
		Level: level, Category: "json", Message: msg,
		SourceIP: ip, User: safeUser(user), ParserUsed: "json", RawLine: line,
	}
}

// ── Main Entry Point ─────────────────────────────────────────────────────────

// Parse detects the log format and returns a normalized ParsedLog.
// Parse runs the built-in format chain and bounds the retained Message.
func Parse(line string) *ParsedLog {
	p := parseUncapped(line)
	if p != nil && len(p.Message) > maxMessageBytes {
		p.Message = capUTF8(p.Message, maxMessageBytes)
	}
	applyIdentityHygiene(p)
	return p
}

// reDomainQualified mirrors DOMAIN_QUALIFIED in server/parsers/identityHygiene.ts:
// a NetBIOS/AD domain (letters, digits, `._-`, one optional interior space),
// one backslash, then the account.
var reDomainQualified = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,30}(?: [A-Za-z0-9._-]{1,30})?)\\([^\\]+)$`)

// applyIdentityHygiene mirrors applyIdentityHygiene() in
// server/parsers/identityHygiene.ts, which runs once at the END of Node's
// parseLogLine: a domain-qualified principal is split so `user` carries the
// account and the domain travels alongside it as userDomain. Node has done this
// since the CORP\mallory fix (one person was two grouping keys — a threshold
// rule counting events per account never reached its threshold, and a search
// for the account returned half its activity). The Go lane kept emitting
// `CORP\mallory`, so a line Go claimed and a line Node parsed filed the same
// person under different keys — exactly the split the Node fix removed — and
// the Go↔Node parity harness reported it as 13 identity mis-claims.
func applyIdentityHygiene(p *ParsedLog) {
	if p == nil || p.User == "" {
		return
	}
	m := reDomainQualified.FindStringSubmatch(p.User)
	if m == nil {
		return
	}
	name := strings.TrimSpace(m[2])
	if name == "" {
		return
	}
	p.User = name
	if p.Fields == nil {
		p.Fields = map[string]string{}
	}
	if _, ok := p.Fields["userDomain"]; !ok {
		p.Fields["userDomain"] = m[1]
	}
}

func parseUncapped(line string) *ParsedLog {
	line = strings.TrimSpace(line)
	if line == "" {
		return &ParsedLog{
			Timestamp: time.Now().UTC(), Level: "info",
			Source: "unknown", Category: "raw", Message: "",
			ParserUsed: "raw", RawLine: line,
		}
	}

	// Try structured parsers first (cheap regex checks). CEF/LEEF are matched
	// by CONTAINS, not prefix: real-world CEF/LEEF almost always arrives with a
	// syslog header in front ("<13>Jul 21 ... host CEF:0|..."), and the old
	// prefix-only gate punted every such line to the Node chain.
	if i := strings.Index(line, "CEF:"); i >= 0 {
		if p := parseCEF(line[i:]); p != nil {
			p.RawLine = line
			return p
		}
	}
	if i := strings.Index(line, "LEEF:"); i >= 0 {
		if p := parseLEEF(line[i:]); p != nil {
			p.RawLine = line
			return p
		}
	}
	// Cheap literal prescreens gate each regex below: a regex only runs when a
	// substring it REQUIRES is present (memchr-fast Contains/IndexByte), so a
	// line that ends up at parseRaw no longer pays every regex in the chain.
	// Each gate must be provably implied by its regex — a gate that can skip a
	// line its regex matches changes routing, which the format/route tests and
	// the Go↔Node parity harness would flag.
	if reJSON.MatchString(line) {
		if p := parseJSON(line); p != nil {
			return p
		}
	}
	// Sysmon and generic Windows Event XML both route to parseWindowsXML. reWinXML
	// (<Event…>) is specific enough to check up front; the looser text form
	// (EventID:N) is checked LATE (just before raw) so structured formats win first.
	// Gate: reSysmon requires the literal "<Provider", reWinXML requires "<Event".
	if strings.Contains(line, "<Event") || strings.Contains(line, "<Provider") {
		if reSysmon.MatchString(line) || reWinXML.MatchString(line) {
			return parseWindowsXML(line)
		}
	}
	// Both syslog regexes are anchored on a leading '<PRI>'.
	if line[0] == '<' {
		if reSys5424.MatchString(line) {
			if p := parseSyslog5424(line); p != nil {
				return p
			}
		}
		if reSys3164.MatchString(line) {
			if p := parseSyslog3164(line); p != nil {
				return p
			}
		}
	}
	// High-volume vendor formats (Round 282): claimed here at firehose speed
	// so the punt lane carries only the genuine long tail. Identity-field
	// parity with the Node chain is CI-enforced (tools/parity-go-node.mjs).
	if p := parseVendorLine(line); p != nil {
		return p
	}
	// Gate: reAudit is anchored `^type=`.
	if strings.HasPrefix(line, "type=") && reAudit.MatchString(line) {
		if p := parseAuditd(line); p != nil {
			return p
		}
	}
	// Web/proxy access logs are checked BEFORE iptables: reIPTables matches the bare
	// words "iptables"/"nftables" ANYWHERE in a line, so an Apache/Nginx access-log
	// line whose request path contains e.g. /docs/iptables was misrouted to the
	// firewall parser (client IP/user/status dropped, a 500 mislabeled info). reWebLog
	// is strongly anchored (^IP ident user [date] "request" NNN bytes), so no genuine
	// firewall log matches it — checking it first is safe and removes the shadowing.
	// Gate: reWebLog requires a `"request"` segment, so a '"' must be present.
	if strings.IndexByte(line, '"') >= 0 && reWebLog.MatchString(line) {
		if p := parseWebLog(line); p != nil {
			return p
		}
	}
	// Gate: every reIPTables alternative requires one of these literals
	// (`[UFW` contains `UFW`; the netfilter form requires `DPT=`).
	if strings.Contains(line, "UFW") || strings.Contains(line, "iptables") ||
		strings.Contains(line, "IPTABLES") || strings.Contains(line, "nftables") ||
		strings.Contains(line, "DPT=") {
		if reIPTables.MatchString(line) {
			if p := parseIPTables(line); p != nil {
				return p
			}
		}
	}
	// Gate: reZeek is tab-separated by construction.
	if strings.IndexByte(line, '\t') >= 0 && reZeek.MatchString(line) {
		return parseZeek(line)
	}
	// Text-form Windows Event (EventID:N) — loose pattern, so checked only after all
	// structured formats have had a chance to claim the line. Previously compiled but
	// never dispatched, so plain Windows Event lines fell to raw (no EventID/level).
	if strings.Contains(line, "EventID:") && reWinText.MatchString(line) {
		return parseWindowsXML(line)
	}

	// Raw fallback with IP extraction
	return parseRaw(line)
}

func parseRaw(line string) *ParsedLog {
	ip := ""
	ips := reIP.FindStringSubmatch(line)
	if len(ips) > 0 {
		ip = ips[0]
	}
	lower := strings.ToLower(line)
	level := inferLevelLower(lower)
	// A block/deny keyword marks a noteworthy security action, so escalate a
	// merely-informational line to "warn". It must ONLY escalate, never lower an
	// already-derived error/warn: reBlocked's tokens (reject|deny|drop|…) co-occur
	// constantly with real errors ("ERROR: token rejected", "fatal: packet dropped"),
	// and clobbering error→warn silently under-alerts on those lines.
	if level == "info" && reBlocked.MatchString(lower) {
		level = "warn"
	}
	msg := truncRunes(line, 500)
	return &ParsedLog{
		Timestamp: time.Now().UTC(), Source: "raw",
		Level: level, Category: "raw", Message: msg,
		SourceIP: ip, ParserUsed: "raw", RawLine: line,
	}
}

func parseWindowsXML(line string) *ParsedLog {
	// Extract EventID from the XML form (<EventID>N</EventID>), falling back to the
	// text form (EventID:N) so plain Windows Event lines extract an EventID too.
	eventID := ""
	if m := reWinEventID.FindStringSubmatch(line); m != nil {
		eventID = m[1]
	} else if m := reWinText.FindStringSubmatch(line); m != nil {
		eventID = m[1]
	}
	computer := ""
	if m := reWinComputer.FindStringSubmatch(line); m != nil {
		computer = m[1]
	}
	// Sysmon keeps its label (pinned by tests); other Windows events are windows_event.
	parserName := "windows_event"
	if reSysmon.MatchString(line) {
		parserName = "sysmon"
	}
	level := eventIDToLevel(eventID)
	msg := "Windows Event " + eventID
	return &ParsedLog{
		Timestamp: time.Now().UTC(), Source: "windows",
		Level: level, Category: "windows", Message: msg,
		Hostname: computer, ParserUsed: parserName, RawLine: line,
	}
}

// zeekLogTypes mirrors Node's ZEEK_LOG_TYPES — the markers a syslog-forwarded
// Zeek line may carry in field 0, shifting every column right by one.
var zeekLogTypes = map[string]bool{
	"conn": true, "dns": true, "ssl": true, "http": true,
	"x509": true, "files": true, "weird": true, "notice": true,
}

var reHTTPMethod = regexp.MustCompile(`(?i)^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)$`)

// The set of transport tokens Zeek actually emits in the proto column. Anything
// else in that slot belongs to a different log type's layout and must not be
// stored as a protocol. Mirrors Node parseZeek's protoToken allowlist.
var reZeekTransport = regexp.MustCompile(`(?i)^(?:tcp|udp|icmp|icmp6|ipv6-icmp|gre|esp|ah|sctp|unknown_transport)$`)

// isDottedQuadV4 accepts only a literal a.b.c.d with every octet ≤ 255 — the
// same shape test Node's parseZeek uses, so both lanes agree on whether a
// record is conn-shaped.
// ianaProto maps the numeric IP protocol values a device may send instead of a
// name. FortiGate writes proto=6, CEF and LEEF pass the number straight through,
// OPNsense emits IPv6 extension numbers. Mirrors Node's _IANA_PROTO.
var ianaProto = map[string]string{
	"0": "hopopt", "1": "icmp", "2": "igmp", "4": "ipv4", "6": "tcp", "8": "egp",
	"9": "igp", "17": "udp", "27": "rdp", "33": "dccp", "41": "ipv6", "43": "ipv6-route",
	"44": "ipv6-frag", "46": "rsvp", "47": "gre", "50": "esp", "51": "ah",
	"58": "ipv6-icmp", "59": "ipv6-nonxt", "60": "ipv6-opts", "88": "eigrp",
	"89": "ospf", "94": "ipip", "103": "pim", "112": "vrrp", "115": "l2tp",
	"132": "sctp", "136": "udplite", "137": "mpls-in-ip",
}

// normProto folds a protocol field to ONE canonical spelling: case-insensitive,
// IANA numbers resolved to their name, empty or unknown-numeric dropped rather
// than stored as a meaningless digit string. Mirrors Node's safeProto — without
// it the SAME raw line yields "tcp" on one lane and "6" on the other, and a rule
// written protocol=tcp matches only whichever lane happened to handle it.
// ── User normalization ───────────────────────────────────────────────────────

// safeUser mirrors safeUser() in server/parsers/common.ts. The Go lane had no
// user normalizer at all and assigned kv["suser"] and friends raw, so it
// disagreed with the Node reference on three counts — and the parity corpus only
// ever exercised the third.
//
// The one it caught: a Windows domain name cannot contain a backslash, so
// `CORP\\jdoe` is never a principal — it is an escaping artifact picked up in
// transport (CEF and LEEF both escape `\` in extension values). But it is a
// DIFFERENT STRING from `CORP\jdoe`, so the same person lands in storage under
// two identities: a rule grouped by user counts one principal as two and neither
// half reaches its threshold, and a search for the account returns half its
// activity. Collapsing runs of backslashes cannot lose a valid user, because no
// valid user has two.
//
// The two it did not: Node also trims, and rejects placeholder principals — a
// device that writes `suser=-` or `suser=unknown` is saying "no user", and
// storing that string makes a fake account that alerts and dashboards then group
// by. The Go lane published those as real users. No corpus line happened to pair
// a placeholder with a Go-claimed parser, which is why the gate stayed quiet
// about two thirds of the divergence; the corpus now covers all three.
var reUserPlaceholder = regexp.MustCompile(`(?i)^(?:-+|n/?a|null|none|unknown|undefined|nil|\?+|\*+|empty|<none>|not_available)$`)
var reUserBackslashRun = regexp.MustCompile(`\\{2,}`)

// jsSpace matches what JavaScript's String.prototype.trim strips. Go's
// unicode.IsSpace covers it apart from U+FEFF, which JS trims and Go does not —
// and a BOM riding on the front of a field is an ordinary transport artifact, so
// without this the two lanes would disagree on exactly the input that looks
// identical when printed. (Go additionally treats U+0085 NEL as space where JS
// does not; that direction is left alone — it cannot manufacture a user, only
// tidy one, and no log format in the corpus emits it.)
func jsSpace(r rune) bool { return unicode.IsSpace(r) || r == '\uFEFF' }

// cefListUser mirrors cefListUser() in server/parsers/vendorForms.ts. Cortex XDR
// writes its CEF user fields as a Python list literal — suser=['CORP\\mreyes'] —
// and the brackets and quotes are not part of anyone's name. Reduced to the
// first name in the list; anything that is not a list literal is returned as is.
var reCefListUser = regexp.MustCompile(`^\[\s*\\?['"]?(.*?)\\?['"]?\s*(?:,.*)?\]$`)

func cefListUser(v string) string {
	if len(v) == 0 || v[0] != '[' {
		return v
	}
	m := reCefListUser.FindStringSubmatch(v)
	if m == nil {
		return v
	}
	name := strings.TrimSpace(reUserBackslashRun.ReplaceAllString(m[1], `\`))
	if name == "None" || name == "N/A" {
		return ""
	}
	return name
}

func safeUser(v string) string {
	s := strings.TrimFunc(v, jsSpace)
	if s == "" || reUserPlaceholder.MatchString(s) {
		return ""
	}
	return reUserBackslashRun.ReplaceAllString(s, `\`)
}

func normProto(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if isAllDigits(v) {
		return ianaProto[v] // "" when unknown — a bare number is not a protocol name
	}
	v = strings.ToLower(v)
	if len(v) > 24 {
		return ""
	}
	return v
}

func isDottedQuadV4(s string) bool {
	n := 0
	for len(s) > 0 {
		i := strings.IndexByte(s, '.')
		var oct string
		if i < 0 {
			oct, s = s, ""
		} else {
			oct, s = s[:i], s[i+1:]
			if s == "" {
				return false // trailing dot
			}
		}
		if len(oct) < 1 || len(oct) > 3 || !isAllDigits(oct) {
			return false
		}
		v, _ := strconv.Atoi(oct)
		if v > 255 {
			return false
		}
		n++
		if n > 4 {
			return false
		}
	}
	return n == 4
}

// isPortNumeric mirrors Node's /^\d{1,5}$/ column test — shape only, so the
// conn-shape decision does not depend on port-range validation.
func isPortNumeric(s string) bool {
	return len(s) >= 1 && len(s) <= 5 && isAllDigits(s)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseZeek(line string) *ParsedLog {
	parts := strings.Split(line, "\t")
	// Node requires ≥8 tab fields before claiming a line as Zeek; a shorter TSV
	// is not a conn record, and extracting positional fields from it would be
	// noise presented as telemetry.
	off := 0
	if len(parts) > 0 && zeekLogTypes[parts[0]] {
		off = 1
	}
	if len(parts) < 8+off {
		return parseRaw(line)
	}
	logType := "conn"
	if off == 1 {
		logType = parts[0]
	}
	ts := time.Now().UTC()
	if t, err := strconv.ParseFloat(parts[off], 64); err == nil {
		sec := int64(t)
		ns := int64((t - float64(sec)) * 1e9)
		ts = time.Unix(sec, ns).UTC()
	}
	// Zeek's TSV logs do NOT share one column layout. conn/dns/ssl/http put
	// (orig_h, orig_p, resp_h, resp_p) at off+2..off+5, but dhcp.log is
	// (client_addr, server_addr, mac, host_name) and files.log is
	// (fuid, tx_hosts, rx_hosts, conn_uids) — so a positional read of an
	// UNMARKED record wrote a MAC ("00:0c:29:aa:bb:cc") and a Zeek UID
	// ("Cxyz789") into DestIP, and a hostname into Protocol. Verify the record
	// actually has conn shape (IP, numeric port, IP, numeric port) before
	// trusting those positions; otherwise recover the addresses by scanning and
	// emit no port/protocol rather than inventing them from the wrong columns.
	// Mirrors Node parseZeek — without it the two lanes disagree on DestIP for
	// the same raw dhcp/files line (the same-line-different-fidelity class).
	at := func(i int) string {
		if i >= 0 && i < len(parts) {
			return parts[i]
		}
		return ""
	}
	connShaped := isDottedQuadV4(at(off+2)) && isPortNumeric(at(off+3)) &&
		isDottedQuadV4(at(off+4)) && isPortNumeric(at(off+5))
	var srcIP, dstIP, proto string
	dstPort := 0
	if connShaped {
		srcIP, dstIP = at(off+2), at(off+4)
		dstPort = atoiPort(at(off + 5))
		proto = at(off + 6)
	} else {
		for _, f := range parts {
			if !isDottedQuadV4(f) {
				continue
			}
			if srcIP == "" {
				srcIP = f
			} else {
				dstIP = f
				break
			}
		}
	}
	// Unmarked http.log is column-compatible with conn.log until the proto slot,
	// which holds trans_depth (a small integer) followed by the HTTP method —
	// mirror Node's disambiguation so http.log is not read as a connection.
	if logType == "conn" && off+7 < len(parts) && isAllDigits(proto) && reHTTPMethod.MatchString(parts[off+7]) {
		logType = "http"
	}
	// Protocol mirrors Node: http.log speaks http; ssl.log's proto column holds
	// the TLS VERSION (TLSv12), not a transport — SSL is always TCP, and writing
	// the version into protocol corrupts protocol analytics.
	switch logType {
	case "http":
		proto = "http"
	case "ssl":
		proto = "tcp"
	default:
		// off+6 is a transport only in conn/dns/ssl-shaped records. weird.log is
		// conn-shaped through off+5 but puts the WEIRD NAME there
		// ("unknown_HTTP_method"), and unmarked http.log puts trans_depth ("1").
		// The RAW value was needed just above to tell http.log from conn.log, so
		// the transport allowlist is applied here, at emission, not earlier.
		if !reZeekTransport.MatchString(proto) {
			proto = ""
		}
	}
	category := "network"
	switch logType {
	case "dns":
		category = "dns"
	case "ssl":
		category = "encrypted"
	}
	// Port and protocol are the fields the old port DROPPED entirely — it
	// emitted "Zeek conn" with the two IPs only, so any detection keyed on dest
	// port or protocol (the two most common network-rule predicates) missed
	// every Go-lane Zeek line while the Node lane matched the same raw line
	// (the F-03 same-line-different-fidelity class).
	return &ParsedLog{
		Timestamp: ts, Source: "zeek",
		Level: "info", Category: category,
		Message:  "zeek " + logType + ": " + srcIP + " -> " + dstIP,
		SourceIP: srcIP, DestIP: dstIP,
		Port: dstPort, Protocol: normProto(proto),
		ParserUsed: "zeek", RawLine: line,
	}
}

// How far ahead of "now" a year-less stamp may legitimately land before we
// conclude it belongs to the previous year. Must comfortably exceed real device
// clock skew and timezone misconfiguration — SYSLOG_TZ_OFFSET_MINUTES itself
// permits |14h| — so a genuinely-current event is never pushed back a year.
// Mirrors Node's _YEARLESS_FUTURE_TOLERANCE_MS / _YEARLESS_STALE_MS.
const (
	yearlessFutureTolerance = 26 * time.Hour
	yearlessStale           = 300 * 24 * time.Hour
)

// yearlessUTC chooses the year for a timestamp format that does not carry one.
//
// Stamping the CURRENT year unconditionally is wrong whenever the month/day is
// later in the year than today: an "Oct 15" line read on Aug 1 is from LAST
// October — this October has not happened yet. That is the normal case for a
// spool replay after an outage, a re-forwarded archive, or any device catching
// up, and the consequence is severe: a future-stamped event sorts to the top of
// every time-ordered view, falls outside every retention window, and can never
// be joined by time-windowed correlation. The old rule special-cased only
// December-arriving-in-January, so every other backdated month was stamped
// months into the future.
//
// The rule is now "the most recent occurrence of this month/day that is not
// meaningfully in the future", with a symmetric forward roll that only engages
// within ~a day of a New Year boundary (a "Jan 01 00:05" line read at 23:59 on
// Dec 31 belongs to the year about to start, not the one ending).
func yearlessUTC(mon time.Month, day, hh, mi, ss, ns, offsetMin int) time.Time {
	now := time.Now().UTC()
	stamp := func(y int) time.Time {
		return time.Date(y, mon, day, hh, mi, ss, ns, time.UTC).
			Add(-time.Duration(offsetMin) * time.Minute)
	}
	t := stamp(now.Year())
	if t.Sub(now) > yearlessFutureTolerance {
		return stamp(now.Year() - 1)
	}
	if now.Sub(t) > yearlessStale {
		if fwd := stamp(now.Year() + 1); fwd.Sub(now) <= yearlessFutureTolerance {
			return fwd
		}
	}
	return t
}

// syslogTZOffsetMin mirrors Node's _SYSLOG_TZ_OFFSET_MIN (logParsers.ts): the
// SYSLOG_TZ_OFFSET_MINUTES env corrects RFC-3164 timestamps from fleets whose
// devices emit local wall-clock time. Same clamp as Node: |offset| ≤ 14h, else 0.
var syslogTZOffsetMin = func() int {
	v, err := strconv.Atoi(os.Getenv("SYSLOG_TZ_OFFSET_MINUTES"))
	if err != nil || v < -14*60 || v > 14*60 {
		return 0
	}
	return v
}()

// ── Helpers ──────────────────────────────────────────────────────────────────

func priToLevel(pri int) string {
	severity := pri % 8
	switch severity {
	// RFC 5424 numerical severity: 0=emerg 1=alert 2=crit 3=err 4=warning
	// 5=notice 6=info 7=debug. Must match the TS pipeline (syslogWorker.ts
	// SEVERITY_LEVEL, logParsers.ts parseSeverityFromPRI), which map 4-5→warn,
	// 6→info, 7→debug — otherwise the SAME raw line gets a different level depending
	// on which pipeline handled it. The old `default→info` swallowed 5 (should be
	// warn) and 7 (should be debug), so the debug tier was unreachable and
	// notice-severity events were under-levelled.
	case 0, 1, 2, 3:
		return "error"
	case 4, 5:
		return "warn"
	case 7:
		return "debug"
	default:
		return "info"
	}
}

func statusToLevel(code int) string {
	switch {
	case code >= 500:
		return "error"
	case code >= 400:
		return "warn"
	default:
		return "info"
	}
}

// reCloudTrailSecurity mirrors the Node parseCloudTrail isSecurity test — a security-
// relevant AWS API call (IAM/STS/auth/login/console/access/key/policy) → authentication.
var reCloudTrailSecurity = regexp.MustCompile("(?i)IAM|STS|Auth|Login|Console|Access|Key|Policy|Security")

// cloudTrailCorroborated mirrors the Node parseCloudTrail `looksAws` gate — eventName
// alone is insufficient (other audit vendors emit it); require an AWS-distinctive field.
func cloudTrailCorroborated(obj map[string]interface{}) bool {
	if s, _ := obj["eventSource"].(string); strings.HasSuffix(s, "amazonaws.com") {
		return true
	}
	if _, ok := obj["eventVersion"]; ok {
		return true
	}
	if id, ok := obj["userIdentity"].(map[string]interface{}); ok {
		if _, ok := id["arn"]; ok {
			return true
		}
		if _, ok := id["type"]; ok {
			return true
		}
	}
	if _, ok := obj["requestParameters"]; ok {
		return true
	}
	if _, ok := obj["recipientAccountId"]; ok {
		return true
	}
	_, hasTime := obj["eventTime"]
	_, hasIP := obj["sourceIPAddress"]
	_, hasID := obj["userIdentity"]
	return hasTime && hasIP && hasID
}

// cloudTrailConsoleLoginFailed mirrors Node: responseElements.ConsoleLogin == "Failure"
// (a failed console login carries no errorCode, so level must key on this too).
func cloudTrailConsoleLoginFailed(obj map[string]interface{}) bool {
	if re, ok := obj["responseElements"].(map[string]interface{}); ok {
		if cl, ok := re["ConsoleLogin"].(string); ok {
			return strings.EqualFold(cl, "failure")
		}
	}
	return false
}

func eventIDToLevel(id string) string {
	switch id {
	// audit log cleared / replay attack detected / account lockout / Kerberos
	// pre-auth failed — error tier. 4740 (lockout) was missing → under-leveled to
	// info vs the Node windows parser. 4771 (Kerberos pre-authentication failed —
	// a brute-force / password-spray indicator) was in the warn case → under-alert
	// vs Node WIN_EVENT_MAP (error).
	case "1102", "4649", "4740", "4771":
		return "error"
	// Failed logon / explicit-credential logon / special privileges / account &
	// group management — warn tier, matching WIN_EVENT_MAP. 4776 (DC validated
	// NTLM credentials) and 4688 (new process created — the single highest-volume
	// Windows security event) are Node `info`, so they are NOT listed here and fall
	// through to the info default; keeping them in warn over-alerted the firehose.
	case "4625", "4648", "4672", "4720", "4728", "4732", "4756":
		return "warn"
	default:
		return "info"
	}
}

func normalizeLevel(s string) string {
	// Numeric severity strings must map the SAME way the Node normalizeLevel
	// (server/logParsers.ts) does — its regex maps "8".."10"→error, "4".."7"→warn,
	// "0"/"1"→debug, and everything else (incl. "2"/"3" and out-of-range) →info.
	// Without this, a numeric severity reaching normalizeLevel on the Go side
	// (FortiGate `pri=4`, a generic-JSON `"severity":"5"`, etc.) fell through to the
	// default "info", so the SAME line was leveled info in the Go firehose but
	// warn/error in the Node lane — a level-parity break on any level-keyed gate.
	// Bounded to 0..10 so an out-of-range number matches Node's "info" (not the
	// unbounded cefSeverityToLevel buckets, which the CEF path applies separately).
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		switch {
		case n >= 8 && n <= 10:
			return "error"
		case n >= 4 && n <= 7:
			return "warn"
		case n >= 0 && n <= 1:
			return "debug"
		default:
			return "info"
		}
	}
	switch strings.ToLower(s) {
	// Include the full-word / vendor spellings (emergency/alert/panic) alongside the
	// abbrevs — otherwise a top-severity structured level ("level":"alert"/"panic",
	// or a CEF "emergency") fell through to the default and was under-leveled to info.
	// Matches inferLevel's reError (which maps alert) and priToLevel (alert/emerg→error).
	// severe/disaster/blocker are three vendors' TOP severity — Microsoft Defender
	// and Symantec (Severe), Zabbix (Disaster), SonarQube (Blocker) — and each fell
	// through to the default info. Added alongside the Node normalizeLevel
	// (server/parsers/common.ts) in the same change, so the two lanes cannot
	// disagree: a Defender "Severity: Severe" line must not be error in Node and
	// info in the Go firehose.
	case "error", "err", "critical", "crit", "fatal", "emerg", "emergency", "alert", "panic",
		"severe", "disaster", "blocker":
		return "error"
	// major/important/average are the second tier of the X.733 alarm scale, the
	// Microsoft/Red Hat security rating and the Zabbix scale respectively — the
	// same tier `high` occupies. `minor` is deliberately left at info; see the
	// Node normalizeLevel for why that boundary is the one that folds.
	case "warn", "warning", "notice", "notification", "high", "very-high",
		"major", "important", "average":
		// CEF string severities High/Very-High map to warn (Low/Medium/Unknown → info).
		// `notification` is FortiOS/syslog severity 5 — the same tier as `notice`/PRI-5,
		// which map to warn everywhere else — so it must warn here too, matching the Node
		// normalizeLevel (logParsers.ts). Without it a routine FortiGate `level=notification`
		// line was `info` in the Go firehose but `warn` in Node, so a `level>=warn` gate
		// fired non-deterministically depending on which lane claimed the line.
		return "warn"
	case "debug", "trace", "verbose":
		return "debug"
	default:
		return "info"
	}
}

func kvLevel(kv map[string]string) string {
	// LEEF's `sev` is a NUMERIC severity (1-10). normalizeLevel only understands
	// textual tokens and returns "info" for any digit string, so every LEEF event
	// (e.g. sev=9) was silently downgraded to "info" — the same class of bug the
	// RFC-5424 priToLevel path already fixed. Map a numeric sev the way CEF does;
	// fall back to textual normalization for non-numeric values.
	sev := strings.TrimSpace(kv["sev"])
	if n, err := strconv.Atoi(sev); err == nil {
		return cefSeverityToLevel(n)
	}
	return normalizeLevel(sev)
}

func actionFromKV(kv map[string]string) string {
	act := strings.ToLower(kv["act"])
	if act == "" {
		act = strings.ToLower(kv["action"])
	}
	if strings.Contains(act, "block") || strings.Contains(act, "deny") || strings.Contains(act, "drop") || strings.Contains(act, "reject") {
		return "blocked"
	}
	if strings.Contains(act, "allow") || strings.Contains(act, "permit") || strings.Contains(act, "accept") {
		return "allowed"
	}
	return act
}

func stringField(obj map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := obj[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// levelField reads a log-level field the way the Node reference (_buildGenericJsonResult
// in logParsers.ts) does: as a string OR a JSON number. JSON numbers decode to float64,
// and Node stringifies a numeric severity/level via _str(number) before normalizeLevel —
// so an event carrying `"severity":9` (numeric) normalizes to error in Node. The old
// stringField-only read dropped every numeric level/severity, under-leveling those events
// to "info" in the Go firehose while Node leveled them error/warn/debug — a level-parity
// break on any retention/alert gate keyed on level. Key names + order mirror Node exactly
// (level → severity → log_level → s), including the MongoDB-style single-letter "s".
func levelField(obj map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		switch v := obj[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case float64:
			// Render like JS String(number): an integral value prints with no decimal
			// point (String(9) === "9"), which is all normalizeLevel's 0..10 buckets
			// care about; anything else stringifies and falls through to "info" in both
			// lanes, so the exact rendering is immaterial to the leveled outcome.
			if v == float64(int64(v)) && v >= -1e15 && v <= 1e15 {
				return strconv.FormatInt(int64(v), 10)
			}
			return strconv.FormatFloat(v, 'g', -1, 64)
		}
	}
	return ""
}

func parseTimestamp(obj map[string]interface{}) time.Time {
	for _, key := range []string{"timestamp", "time", "@timestamp", "eventTime", "createdDateTime", "eventCreationTime", "published"} {
		if v, ok := obj[key]; ok {
			switch val := v.(type) {
			case string:
				// Include colon-less zone offsets (+0100) and fractional seconds:
				// Suricata EVE emits "2023-06-01T12:00:00.000000+0100", which
				// RFC3339/RFC3339Nano (require +01:00) all reject — so it silently
				// fell through to time.Now(), stamping ingest time on every alert.
				for _, layout := range []string{
					time.RFC3339, time.RFC3339Nano, "2006-01-02T15:04:05Z",
					"2006-01-02T15:04:05.999999999-0700", "2006-01-02T15:04:05-0700",
					"2006-01-02 15:04:05", "2006-01-02 15:04:05.999999",
				} {
					if t, err := time.Parse(layout, val); err == nil {
						return t.UTC()
					}
				}
			case float64:
				// Detect the epoch unit by magnitude: many JSON producers (JS
				// Date.now(), incl. this repo's TS side) emit MILLISECONDS. Treating
				// ms as seconds put events ~50,000 years in the future.
				return epochToTime(val).UTC()
			}
		}
	}
	return time.Now().UTC()
}

// epochToTime interprets a numeric epoch, detecting the unit by magnitude so a
// millisecond/microsecond/nanosecond timestamp isn't mistaken for seconds.
func epochToTime(val float64) time.Time {
	switch {
	case val >= 1e17: // nanoseconds
		return time.Unix(0, int64(val))
	case val >= 1e14: // microseconds
		return time.Unix(0, int64(val*1e3))
	case val >= 1e11: // milliseconds
		return time.Unix(0, int64(val*1e6))
	default: // seconds (with optional fraction)
		sec := int64(val)
		ns := int64((val - float64(sec)) * 1e9)
		return time.Unix(sec, ns)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
