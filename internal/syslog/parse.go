// Package syslog receives syslog messages over UDP and TCP, parses RFC 5424 and RFC 3164
// (BSD) messages, matches them to known devices and hands them to the log store.
package syslog

import (
	"bytes"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Message is one parsed syslog message.
type Message struct {
	Facility int    // 0-23
	Severity int    // 0 (emerg) - 7 (debug)
	Format   string // rfc5424, rfc3164 or raw (no PRI)
	// DeviceTime is the timestamp the sender wrote, exactly as sent. RFC 3164 timestamps have no
	// year or time zone, so the receive time is used as the entry's time and this is kept as text.
	DeviceTime string
	Hostname   string
	AppName    string
	ProcID     string
	MsgID      string
	Structured string // RFC 5424 structured data, as sent ("" when NILVALUE)
	Msg        string
}

// Default PRI when a message has none: user.notice (RFC 3164 section 4.3.3).
const defaultPRI = 13

var severityNames = [...]string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

var facilityNames = [...]string{
	"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
	"ntp", "security", "console", "solaris-cron", "local0", "local1", "local2", "local3", "local4",
	"local5", "local6", "local7",
}

// SeverityName returns the keyword for a severity (0-7).
func SeverityName(s int) string {
	if s < 0 || s >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

// FacilityName returns the keyword for a facility (0-23).
func FacilityName(f int) string {
	if f < 0 || f >= len(facilityNames) {
		return strconv.Itoa(f)
	}
	return facilityNames[f]
}

// Parse parses one syslog message. It never fails: anything it cannot make sense of is kept
// as the message text with the default facility and severity.
func Parse(b []byte) Message {
	b = bytes.TrimRight(b, "\r\n\x00")
	m := Message{Format: "raw"}
	pri, rest, ok := parsePRI(b)
	if !ok {
		pri = defaultPRI
		rest = b
	}
	m.Facility, m.Severity = pri/8, pri%8
	if ok {
		if len(rest) > 2 && rest[0] >= '1' && rest[0] <= '9' && parse5424(&m, rest) {
			m.Format = "rfc5424"
			return m
		}
		m.Format = "rfc3164"
	}
	parse3164(&m, rest)
	return m
}

func parsePRI(b []byte) (int, []byte, bool) {
	if len(b) < 3 || b[0] != '<' {
		return 0, nil, false
	}
	end := bytes.IndexByte(b[:min(len(b), 5)], '>')
	if end < 2 {
		return 0, nil, false
	}
	n, err := strconv.Atoi(string(b[1:end]))
	if err != nil || n < 0 || n > 191 {
		return 0, nil, false
	}
	return n, b[end+1:], true
}

// parse5424 fills m from "VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD [SP MSG]".
// It returns false when the header does not have that shape.
func parse5424(m *Message, b []byte) bool {
	fields := make([]string, 0, 6)
	rest := b
	for range 6 {
		i := bytes.IndexByte(rest, ' ')
		if i <= 0 {
			return false
		}
		fields = append(fields, string(rest[:i]))
		rest = rest[i+1:]
	}
	if _, err := strconv.Atoi(fields[0]); err != nil {
		return false
	}
	if fields[1] != "-" {
		if _, err := time.Parse(time.RFC3339Nano, fields[1]); err != nil {
			return false
		}
	}
	nil5424 := func(s string) string {
		if s == "-" {
			return ""
		}
		return s
	}
	m.DeviceTime = nil5424(fields[1])
	m.Hostname = nil5424(fields[2])
	m.AppName = nil5424(fields[3])
	m.ProcID = nil5424(fields[4])
	m.MsgID = nil5424(fields[5])

	sd, rest, ok := splitSD(rest)
	if !ok {
		return false
	}
	if sd != "-" {
		m.Structured = sd
	}
	rest = bytes.TrimPrefix(rest, []byte{0xEF, 0xBB, 0xBF}) // UTF-8 BOM
	m.Msg = toText(rest)
	return true
}

// splitSD splits STRUCTURED-DATA from the message that follows it. SD is "-" or one or more
// [id param="value"...] elements; values may contain escaped \" \] and \\.
func splitSD(b []byte) (string, []byte, bool) {
	if len(b) == 0 {
		return "", nil, false
	}
	if b[0] == '-' {
		if len(b) == 1 {
			return "-", nil, true
		}
		if b[1] != ' ' {
			return "", nil, false
		}
		return "-", b[2:], true
	}
	if b[0] != '[' {
		return "", nil, false
	}
	i := 0
	for i < len(b) && b[i] == '[' {
		inQuote := false
		j := i + 1
		closed := false
		for ; j < len(b); j++ {
			c := b[j]
			if inQuote {
				if c == '\\' {
					j++
					continue
				}
				if c == '"' {
					inQuote = false
				}
				continue
			}
			if c == '"' {
				inQuote = true
			} else if c == ']' {
				closed = true
				break
			}
		}
		if !closed {
			return "", nil, false
		}
		i = j + 1
	}
	sd := toText(b[:i])
	rest := b[i:]
	if len(rest) > 0 {
		if rest[0] != ' ' {
			return "", nil, false
		}
		rest = rest[1:]
	}
	return sd, rest, true
}

var months = map[string]bool{"Jan": true, "Feb": true, "Mar": true, "Apr": true, "May": true, "Jun": true, "Jul": true, "Aug": true, "Sep": true, "Oct": true, "Nov": true, "Dec": true}

// parse3164 fills m from "[TIMESTAMP SP] [HOSTNAME SP] [TAG[PID]: ]MSG". Real senders vary a
// lot, so every part is optional and the parser falls back to keeping text in Msg.
func parse3164(m *Message, b []byte) {
	s := toText(b)
	ts, rest := split3164Time(s)
	m.DeviceTime = ts
	if ts == "" {
		// No timestamp: hostname detection would only be a guess, so look for a tag only.
		m.AppName, m.ProcID, m.Msg = splitTag(s)
		return
	}
	// The token after the timestamp is the hostname, unless it already looks like a tag
	// ("app:" or "app[123]:"), which some senders write without a hostname.
	tok, after, _ := strings.Cut(rest, " ")
	if tok != "" && !isTagToken(tok) {
		m.Hostname = tok
		rest = after
	}
	m.AppName, m.ProcID, m.Msg = splitTag(rest)
}

// split3164Time removes a leading timestamp. Accepted forms: "Mmm dd hh:mm:ss",
// "Mmm dd yyyy hh:mm:ss", the same with fractional seconds, and RFC 3339.
func split3164Time(s string) (string, string) {
	if len(s) >= 15 && months[s[:3]] && s[3] == ' ' {
		// "Mmm dd hh:mm:ss" with dd space padded, optionally followed by a year or fraction.
		i := 4
		if s[i] == ' ' {
			i++
		}
		j := i
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j == i || j-i > 2 || j >= len(s) || s[j] != ' ' {
			return "", s
		}
		k := j + 1
		// Optional year.
		if len(s) >= k+5 && isDigits(s[k:k+4]) && s[k+4] == ' ' {
			k += 5
		}
		if len(s) < k+8 || !isClock(s[k:k+8]) {
			return "", s
		}
		k += 8
		if k < len(s) && s[k] == '.' {
			k++
			for k < len(s) && s[k] >= '0' && s[k] <= '9' {
				k++
			}
		}
		ts := s[:k]
		rest := strings.TrimPrefix(s[k:], " ")
		return ts, rest
	}
	if len(s) >= 20 && isDigits(s[:4]) && s[4] == '-' {
		tok, rest, _ := strings.Cut(s, " ")
		if _, err := time.Parse(time.RFC3339Nano, tok); err == nil {
			return tok, rest
		}
	}
	return "", s
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func isClock(s string) bool {
	return len(s) == 8 && isDigits(s[0:2]) && s[2] == ':' && isDigits(s[3:5]) && s[5] == ':' && isDigits(s[6:8])
}

// isTagToken reports whether tok is "name:" or "name[pid]:" with a plausible program name.
func isTagToken(tok string) bool {
	if !strings.HasSuffix(tok, ":") {
		return false
	}
	name, _, _ := strings.Cut(strings.TrimSuffix(tok, ":"), "[")
	return validTag(name)
}

// validTag allows the characters program names use; this keeps "CEF:0|Ubiquiti|..." and
// "http://..." from being read as tags.
func validTag(name string) bool {
	if name == "" || len(name) > 48 {
		return false
	}
	for _, r := range name {
		ok := r == '-' || r == '_' || r == '.' || r == '/' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	return true
}

// splitTag splits "app[pid]: msg" or "app: msg". Text without a valid tag is returned as msg.
func splitTag(s string) (app, pid, msg string) {
	end := strings.IndexAny(s, ":[ ")
	if end <= 0 {
		return "", "", s
	}
	name := s[:end]
	if !validTag(name) || strings.HasPrefix(s, "CEF:") {
		return "", "", s
	}
	rest := s[end:]
	if rest[0] == '[' {
		close := strings.IndexByte(rest, ']')
		if close < 0 {
			return "", "", s
		}
		pid = rest[1:close]
		rest = rest[close+1:]
		if !strings.HasPrefix(rest, ":") {
			// "app[pid] msg" without a colon is still clearly a tag.
			if strings.HasPrefix(rest, " ") {
				return name, pid, rest[1:]
			}
			return "", "", s
		}
	}
	if !strings.HasPrefix(rest, ":") {
		return "", "", s
	}
	return name, pid, strings.TrimPrefix(rest[1:], " ")
}

// toText returns b as a string, replacing invalid UTF-8 so the JSON sent to the store is valid.
func toText(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return strings.ToValidUTF8(string(b), "�")
}

// CEF holds the header of an ArcSight Common Event Format message, which UniFi uses.
type CEF struct {
	Vendor, Product, Version, SignatureID, Name, Severity string
}

// ParseCEF reads the CEF header from msg ("CEF:0|vendor|product|version|id|name|severity|ext").
func ParseCEF(msg string) (CEF, bool) {
	i := strings.Index(msg, "CEF:")
	if i < 0 || i > 64 {
		return CEF{}, false
	}
	parts := make([]string, 0, 8)
	cur := strings.Builder{}
	s := msg[i+4:]
	for j := 0; j < len(s) && len(parts) < 7; j++ {
		c := s[j]
		if c == '\\' && j+1 < len(s) {
			cur.WriteByte(s[j+1])
			j++
			continue
		}
		if c == '|' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if len(parts) < 7 {
		return CEF{}, false
	}
	return CEF{Vendor: parts[1], Product: parts[2], Version: parts[3], SignatureID: parts[4], Name: parts[5], Severity: parts[6]}, true
}
