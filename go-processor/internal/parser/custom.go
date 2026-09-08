// Custom parser execution for the Go lane.
//
// Mirrors the Node engine (server/customParserEngine.ts): tenant-defined
// regex parsers — including AI-generated ones — are tried BEFORE the built-in
// format parsers, so the high-throughput Redpanda→ClickHouse path applies the
// same custom parsing as the Node ingest path.
//
// The active set arrives over the compacted `exsiem.custom-parsers` control
// topic: the Node engine publishes the FULL raw definition set after each
// refresh, and SetCustomParsersFromJSON hot-swaps the compiled set here.
//
// Safety model: Go's regexp is RE2 — linear time by construction — so the
// ReDoS gate the Node side needs does not apply here. The inverse hazard is
// syntax: RE2 rejects lookarounds/backreferences that JS accepts, so any
// pattern that fails to compile is SKIPPED (parser-level for detectRegex,
// rule-level for a field regex) and counted, never a startup error. A parser
// skipped here still runs on the Node lane via the punt path.
package parser

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ── Definitions (JSON wire format, published by customParserEngine.ts) ───────

type CustomFieldRule struct {
	Field   string            `json:"field"`
	Regex   string            `json:"regex,omitempty"`
	Group   *int              `json:"group,omitempty"`
	Value   *string           `json:"value,omitempty"`
	Default string            `json:"default,omitempty"`
	Map     map[string]string `json:"map,omitempty"`
	Type    string            `json:"type,omitempty"` // "string" | "number"
}

type CustomParserDef struct {
	ID              string            `json:"id"`
	TenantID        string            `json:"tenantId"`
	Name            string            `json:"name"`
	Priority        int               `json:"priority"`
	DetectRegex     string            `json:"detectRegex"`
	DetectContains  string            `json:"detectContains,omitempty"`
	FieldRules      []CustomFieldRule `json:"fieldRules"`
	DefaultSource   string            `json:"defaultSource,omitempty"`
	DefaultCategory string            `json:"defaultCategory,omitempty"`
	DefaultLevel    string            `json:"defaultLevel,omitempty"`
	TimestampField  string            `json:"timestampField,omitempty"`
	TimestampFormat string            `json:"timestampFormat,omitempty"`
}

type customParserSetMessage struct {
	Version int64             `json:"version"`
	Count   int               `json:"count"`
	Parsers []CustomParserDef `json:"parsers"`
}

// ── Compiled form ────────────────────────────────────────────────────────────

type compiledCustomRule struct {
	def CustomFieldRule
	re  *regexp.Regexp // nil for static-value rules or rules whose regex RE2 rejects
}

type compiledCustomParser struct {
	def    CustomParserDef
	detect *regexp.Regexp
	rules  []compiledCustomRule
}

type customParserSet struct {
	byTenant map[string][]*compiledCustomParser
	global   []*compiledCustomParser
	version  int64
	loaded   int
	skipped  int // parsers whose detectRegex RE2 rejected
}

var activeCustomParsers atomic.Pointer[customParserSet]

// Same guard rails as the Node engine: custom field names must be sane
// identifiers, never structural/prototype names, and bounded per event.
var customFieldNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)

var reservedCustomFieldNames = map[string]struct{}{
	"__proto__": {}, "constructor": {}, "prototype": {},
	"rawLine": {}, "parserUsed": {}, "iocs": {}, "fields": {},
}

const (
	maxCustomFields        = 32
	maxCustomFieldValueLen = 512
)

var coreCustomFieldNames = map[string]struct{}{
	"timestamp": {}, "source": {}, "level": {}, "category": {}, "message": {},
	"sourceIp": {}, "destinationIp": {}, "port": {}, "protocol": {}, "action": {},
	"user": {}, "hostname": {}, "application": {},
}

// SetCustomParsersFromJSON replaces the active custom parser set from a
// control-topic message. Returns (loaded, skipped, error).
func SetCustomParsersFromJSON(payload []byte) (int, int, error) {
	var msg customParserSetMessage
	if err := json.Unmarshal(payload, &msg); err != nil {
		return 0, 0, err
	}
	return SetCustomParsers(msg.Parsers, msg.Version)
}

// SetCustomParsers compiles and atomically swaps the active set.
func SetCustomParsers(defs []CustomParserDef, version int64) (int, int, error) {
	set := &customParserSet{byTenant: make(map[string][]*compiledCustomParser), version: version}
	for _, def := range defs {
		cp := compileCustomParser(def)
		if cp == nil {
			set.skipped++
			continue
		}
		set.loaded++
		if def.TenantID != "" {
			set.byTenant[def.TenantID] = append(set.byTenant[def.TenantID], cp)
		} else {
			set.global = append(set.global, cp)
		}
	}
	// Buckets arrive priority-sorted from the publisher (ORDER BY priority ASC);
	// nothing re-sorts here so publication order is honored, mirroring Node.
	activeCustomParsers.Store(set)
	return set.loaded, set.skipped, nil
}

// CustomParserStats reports the active set for the health endpoint.
func CustomParserStats() (loaded, skipped int, version int64) {
	set := activeCustomParsers.Load()
	if set == nil {
		return 0, 0, 0
	}
	return set.loaded, set.skipped, set.version
}

func compileCustomParser(def CustomParserDef) *compiledCustomParser {
	if def.DetectRegex == "" || len(def.FieldRules) == 0 {
		return nil
	}
	detect, err := regexp.Compile(def.DetectRegex)
	if err != nil {
		return nil // JS-only syntax (lookaround/backref) — Node lane still runs it
	}
	rules := make([]compiledCustomRule, 0, len(def.FieldRules))
	for _, r := range def.FieldRules {
		cr := compiledCustomRule{def: r}
		if r.Regex != "" {
			re, err := regexp.Compile(r.Regex)
			if err != nil {
				continue // skip just this rule
			}
			cr.re = re
		} else if r.Value == nil {
			continue // neither regex nor static value — nothing to execute
		}
		rules = append(rules, cr)
	}
	if len(rules) == 0 {
		return nil
	}
	return &compiledCustomParser{def: def, detect: detect, rules: rules}
}

// ── Execution ────────────────────────────────────────────────────────────────

// ParseWithTenant tries the tenant's custom parsers (then the global bucket)
// before the built-in format chain. This is the Go-lane analog of Node's
// "custom parsers FIRST" dispatch.
func ParseWithTenant(line, tenantID string) *ParsedLog {
	if p := tryCustomParsers(line, tenantID); p != nil {
		if len(p.Message) > maxMessageBytes {
			p.Message = capUTF8(p.Message, maxMessageBytes)
		}
		return p
	}
	return Parse(line)
}

func tryCustomParsers(line, tenantID string) *ParsedLog {
	set := activeCustomParsers.Load()
	if set == nil || (len(set.global) == 0 && len(set.byTenant) == 0) {
		return nil
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil
	}
	if tenantID != "" {
		for _, cp := range set.byTenant[tenantID] {
			if p := executeCustomParser(cp, trimmed); p != nil {
				return p
			}
		}
	}
	for _, cp := range set.global {
		if p := executeCustomParser(cp, trimmed); p != nil {
			return p
		}
	}
	return nil
}

// parseIntPrefix mirrors JS parseInt: leading integer, else 0.
var reIntPrefix = regexp.MustCompile(`^[+-]?\d+`)

func parseIntPrefix(s string) int {
	m := reIntPrefix.FindString(strings.TrimSpace(s))
	if m == "" {
		return 0
	}
	n, err := strconv.Atoi(m)
	if err != nil {
		return 0
	}
	return n
}

func executeCustomParser(cp *compiledCustomParser, line string) *ParsedLog {
	if cp.def.DetectContains != "" && !strings.Contains(line, cp.def.DetectContains) {
		return nil
	}
	if !cp.detect.MatchString(line) {
		return nil
	}

	extracted := make(map[string]string, len(cp.rules))
	numeric := make(map[string]int)

	for _, rule := range cp.rules {
		var value string
		if rule.def.Value != nil {
			value = *rule.def.Value
		} else if rule.re != nil {
			m := rule.re.FindStringSubmatch(line)
			if m != nil {
				// `group` default 1; explicit 0 = whole match; out-of-bounds
				// yields no value so `default` applies — same as Node.
				groupIdx := 1
				if rule.def.Group != nil {
					groupIdx = *rule.def.Group
				}
				if groupIdx >= 0 && groupIdx < len(m) {
					value = m[groupIdx]
				}
			}
		}

		// Value mapping: exact key, then lowercased key, else pass through.
		// Go maps have no prototype chain, so Node's own-key guard is moot.
		if value != "" && rule.def.Map != nil {
			if mapped, ok := rule.def.Map[value]; ok {
				value = mapped
			} else if mapped, ok := rule.def.Map[strings.ToLower(value)]; ok {
				value = mapped
			}
		}

		if value == "" && rule.def.Default != "" {
			value = rule.def.Default
		}
		if value == "" {
			continue
		}
		if rule.def.Type == "number" {
			numeric[rule.def.Field] = parseIntPrefix(value)
			extracted[rule.def.Field] = strconv.Itoa(numeric[rule.def.Field])
		} else {
			extracted[rule.def.Field] = value
		}
	}

	// Timestamp: declared format first, native layouts as fallback, ingest time last.
	ts := time.Now().UTC()
	rawTs := ""
	if cp.def.TimestampField != "" {
		rawTs = extracted[cp.def.TimestampField]
	}
	if rawTs == "" {
		rawTs = extracted["timestamp"]
	}
	if rawTs != "" {
		if t, ok := parseCustomTimestamp(rawTs, cp.def.TimestampFormat); ok {
			ts = t
		}
	}

	level := extracted["level"]
	switch level {
	case "error", "warn", "info", "debug":
	default:
		if cp.def.DefaultLevel != "" {
			level = cp.def.DefaultLevel
		} else {
			level = "info"
		}
	}

	source := extracted["source"]
	if source == "" {
		source = cp.def.DefaultSource
	}
	if source == "" {
		source = "custom"
	}
	category := extracted["category"]
	if category == "" {
		category = cp.def.DefaultCategory
	}
	if category == "" {
		category = "custom"
	}
	message := extracted["message"]
	if message == "" {
		message = truncRunes(line, 500)
	}

	port := numeric["port"]
	if port == 0 && extracted["port"] != "" {
		port = parseIntPrefix(extracted["port"])
	}
	if port < 0 || port > 65535 {
		port = 0
	}

	// Custom (non-core) fields — bounded and name-guarded like the Node engine.
	var fields map[string]string
	for k, v := range extracted {
		if _, core := coreCustomFieldNames[k]; core {
			continue
		}
		if _, reserved := reservedCustomFieldNames[k]; reserved {
			continue
		}
		if !customFieldNameRe.MatchString(k) || v == "" {
			continue
		}
		if fields == nil {
			fields = make(map[string]string)
		} else if len(fields) >= maxCustomFields {
			break
		}
		if len(v) > maxCustomFieldValueLen {
			v = truncRunes(v, maxCustomFieldValueLen)
		}
		fields[k] = v
	}

	return &ParsedLog{
		Timestamp:   ts,
		Source:      source,
		Level:       level,
		Category:    category,
		Message:     message,
		SourceIP:    extracted["sourceIp"],
		DestIP:      extracted["destinationIp"],
		Port:        port,
		Protocol:    extracted["protocol"],
		Action:      extracted["action"],
		User:        safeUser(extracted["user"]),
		Hostname:    extracted["hostname"],
		Application: extracted["application"],
		RawLine:     line,
		ParserUsed:  "custom:" + cp.def.Name,
		Fields:      fields,
	}
}

// ── Timestamp-format parsing (port of Node parseTimestampWithFormat) ─────────

var customTsMonths = map[string]time.Month{
	"jan": time.January, "feb": time.February, "mar": time.March, "apr": time.April,
	"may": time.May, "jun": time.June, "jul": time.July, "aug": time.August,
	"sep": time.September, "oct": time.October, "nov": time.November, "dec": time.December,
}

type tsToken struct {
	tok string
	re  string
	key string
}

// Ordered longest-first so multi-char tokens win over their single-char prefixes.
var customTsTokens = []tsToken{
	{"YYYY", `(\d{4})`, "year"},
	{"MMMM", `([A-Za-z]+)`, "monthName"},
	{"MMM", `([A-Za-z]{3,})`, "monthName"},
	{"SSS", `(\d{1,3})`, "ms"},
	{"YY", `(\d{2})`, "year2"},
	{"MM", `(\d{2})`, "month"},
	{"DD", `(\d{2})`, "day"},
	{"HH", `(\d{2})`, "hour24"},
	{"hh", `(\d{2})`, "hour12"},
	{"mm", `(\d{2})`, "minute"},
	{"ss", `(\d{2})`, "second"},
	{"ZZ", `([+-]\d{2}:?\d{2}|Z)`, "offset"},
	{"M", `(\d{1,2})`, "month"},
	{"D", `(\d{1,2})`, "day"},
	{"H", `(\d{1,2})`, "hour24"},
	{"h", `(\d{1,2})`, "hour12"},
	{"m", `(\d{1,2})`, "minute"},
	{"s", `(\d{1,2})`, "second"},
	{"A", `(AM|PM|am|pm)`, "ampm"},
	{"Z", `([+-]\d{2}:?\d{2}|Z)`, "offset"},
}

var customTsRegexEscape = regexp.MustCompile(`[.*+?^${}()|\[\]\\]`)

// Native fallback layouts (Node falls back to `new Date(raw)`).
var nativeTsLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02T15:04:05",
	"2006/01/02 15:04:05",
	time.RFC1123Z,
	time.RFC1123,
	time.ANSIC,
	time.UnixDate,
}

func parseCustomTimestamp(value, format string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 100 {
		return time.Time{}, false
	}
	if format != "" {
		if t, ok := parseTimestampWithFormat(value, format); ok {
			return t, true
		}
	}
	for _, layout := range nativeTsLayouts {
		if t, err := time.Parse(layout, value); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseTimestampWithFormat(value, format string) (time.Time, bool) {
	// Epoch shortcuts.
	if format == "X" || format == "x" {
		n, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return time.Time{}, false
		}
		ms := int64(n)
		if format == "X" {
			ms = int64(n * 1000)
		}
		return time.UnixMilli(ms).UTC(), true
	}

	keys := make([]string, 0, 8)
	var sb strings.Builder
	sb.WriteString("^")
	for i := 0; i < len(format); {
		matched := false
		for _, t := range customTsTokens {
			if strings.HasPrefix(format[i:], t.tok) {
				sb.WriteString(t.re)
				keys = append(keys, t.key)
				i += len(t.tok)
				matched = true
				break
			}
		}
		if !matched {
			sb.WriteString(customTsRegexEscape.ReplaceAllString(string(format[i]), `\$0`))
			i++
		}
	}
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		return time.Time{}, false
	}
	m := re.FindStringSubmatch(value)
	if m == nil {
		return time.Time{}, false
	}
	c := make(map[string]string, len(keys))
	for i, k := range keys {
		c[k] = m[i+1]
	}

	year := time.Now().UTC().Year() // year-less formats (RFC3164) mean current year
	if v, ok := c["year"]; ok {
		year, _ = strconv.Atoi(v)
	} else if v, ok := c["year2"]; ok {
		y, _ := strconv.Atoi(v)
		if y < 70 {
			year = 2000 + y
		} else {
			year = 1900 + y
		}
	}

	var month time.Month
	if v, ok := c["month"]; ok {
		n, _ := strconv.Atoi(v)
		if n < 1 || n > 12 {
			return time.Time{}, false
		}
		month = time.Month(n)
	} else if v, ok := c["monthName"]; ok {
		if len(v) < 3 {
			return time.Time{}, false
		}
		mm, ok := customTsMonths[strings.ToLower(v[:3])]
		if !ok {
			return time.Time{}, false
		}
		month = mm
	} else {
		return time.Time{}, false // month required
	}

	dv, ok := c["day"]
	if !ok {
		return time.Time{}, false // day required
	}
	day, _ := strconv.Atoi(dv)

	hour := 0
	if v, ok := c["hour24"]; ok {
		hour, _ = strconv.Atoi(v)
	} else if v, ok := c["hour12"]; ok {
		hour, _ = strconv.Atoi(v)
		if ap, ok := c["ampm"]; ok {
			pm := strings.EqualFold(ap, "pm")
			if pm && hour < 12 {
				hour += 12
			}
			if !pm && hour == 12 {
				hour = 0
			}
		}
	}
	minute := 0
	if v, ok := c["minute"]; ok {
		minute, _ = strconv.Atoi(v)
	}
	second := 0
	if v, ok := c["second"]; ok {
		second, _ = strconv.Atoi(v)
	}
	ms := 0
	if v, ok := c["ms"]; ok {
		padded := (v + "000")[:3]
		ms, _ = strconv.Atoi(padded)
	}

	if day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59 {
		return time.Time{}, false
	}

	t := time.Date(year, month, day, hour, minute, second, ms*int(time.Millisecond), time.UTC)
	if off, ok := c["offset"]; ok && off != "Z" && off != "" {
		sign := 1
		if off[0] == '-' {
			sign = -1
		}
		digits := strings.ReplaceAll(off[1:], ":", "")
		if len(digits) >= 4 {
			hh, _ := strconv.Atoi(digits[:2])
			mi, _ := strconv.Atoi(digits[2:4])
			t = t.Add(time.Duration(-sign*(hh*60+mi)) * time.Minute)
		}
	}
	return t, true
}
