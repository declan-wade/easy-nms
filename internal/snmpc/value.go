// Package snmpc wraps gosnmp behind a small Source interface so the collector can run
// against a live device or a recorded snmpwalk file (for profile tests).
package snmpc

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

type Kind int

const (
	KindNull Kind = iota
	KindInteger
	KindCounter32
	KindCounter64
	KindGauge
	KindTimeTicks
	KindString
	KindOID
	KindIP
	KindNoSuch
)

// Value is one varbind.
type Value struct {
	OID   string // numeric, no leading dot
	Kind  Kind
	Num   uint64 // unsigned counters, gauges, timeticks
	Int   int64  // signed integers
	Bytes []byte // octet strings
	Str   string // OIDs and IPs as text
}

// Float returns a numeric view of the value. Strings are parsed when they contain a number
// (UCD laLoad is a DisplayString like "0.15").
func (v Value) Float() (float64, bool) {
	switch v.Kind {
	case KindInteger:
		return float64(v.Int), true
	case KindCounter32, KindCounter64, KindGauge, KindTimeTicks:
		return float64(v.Num), true
	case KindString:
		s := strings.TrimSpace(strings.TrimRight(string(v.Bytes), "\x00"))
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	}
	return 0, false
}

// String returns a printable view.
func (v Value) String() string {
	switch v.Kind {
	case KindString:
		if isPrintable(v.Bytes) {
			return strings.TrimRight(string(v.Bytes), "\x00")
		}
		return hexColon(v.Bytes)
	case KindOID, KindIP:
		return v.Str
	case KindInteger:
		return strconv.FormatInt(v.Int, 10)
	case KindCounter32, KindCounter64, KindGauge, KindTimeTicks:
		return strconv.FormatUint(v.Num, 10)
	}
	return ""
}

// MAC formats a 6-byte octet string as aa:bb:cc:dd:ee:ff.
func (v Value) MAC() string {
	if v.Kind != KindString || len(v.Bytes) != 6 {
		return ""
	}
	return hexColon(v.Bytes)
}

// IsCounter reports whether rates should be computed for the value.
func (v Value) IsCounter() bool { return v.Kind == KindCounter32 || v.Kind == KindCounter64 }

func isPrintable(b []byte) bool {
	b = []byte(strings.TrimRight(string(b), "\x00"))
	for _, c := range b {
		if c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func hexColon(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02x", c)
	}
	return strings.Join(parts, ":")
}

// NormOID strips a leading dot.
func NormOID(o string) string { return strings.TrimPrefix(strings.TrimSpace(o), ".") }

// HasPrefix reports whether oid is under (or equal to) root, on arc boundaries.
func HasPrefix(oid, root string) bool {
	oid, root = NormOID(oid), NormOID(root)
	return oid == root || strings.HasPrefix(oid, root+".")
}

// Source is anything that can answer GET and WALK.
type Source interface {
	Get(oids []string) ([]Value, error)
	Walk(root string) ([]Value, error)
}
