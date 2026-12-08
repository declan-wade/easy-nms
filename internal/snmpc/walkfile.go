package snmpc

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// WalkFile is a Source backed by a recorded walk. It accepts:
//   - net-snmp snmpwalk/snmpbulkwalk output with numeric OIDs (-On), e.g.
//     .1.3.6.1.2.1.1.1.0 = STRING: "Linux UCG-Max ..."
//   - snmpsim .snmprec files: 1.3.6.1.2.1.1.1.0|4|Linux ...
//
// Recommended capture: snmpbulkwalk -v2c -c COMMUNITY -On -Oe -Ot -OU HOST .1 > device.walk
type WalkFile struct {
	vals  []Value
	index map[string]int
}

var walkLine = regexp.MustCompile(`^\.?([0-9]+(?:\.[0-9]+)+)\s*=\s*(.*)$`)
var hexLine = regexp.MustCompile(`^([0-9A-Fa-f]{2} ?)+$`)
var bareNum = regexp.MustCompile(`^-?[0-9]+$`)

func ParseWalk(r io.Reader) (*WalkFile, error) {
	w := &WalkFile{index: map[string]int{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	lineNo := 0
	var last *Value
	lastHex := false
	for sc.Scan() {
		lineNo++
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if parts := strings.SplitN(line, "|", 3); len(parts) == 3 && !strings.Contains(parts[0], " ") && isNumericOID(parts[0]) {
			v, err := parseSnmprec(parts)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNo, err)
			}
			w.add(v)
			last = nil
			continue
		}
		m := walkLine.FindStringSubmatch(line)
		if m == nil && lastHex && hexLine.MatchString(strings.TrimSpace(line)) {
			// Continuation of a multi-line Hex-STRING value.
			b, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(line), " ", ""))
			if err == nil {
				w.vals[len(w.vals)-1].Bytes = append(w.vals[len(w.vals)-1].Bytes, b...)
			}
			continue
		}
		if m == nil {
			// Continuation of a multi-line STRING value.
			if last != nil && last.Kind == KindString {
				last.Bytes = append(last.Bytes, '\n')
				last.Bytes = append(last.Bytes, []byte(strings.TrimSuffix(line, `"`))...)
				continue
			}
			if strings.Contains(line, "No more variables") || strings.Contains(line, "End of MIB") {
				continue
			}
			return nil, fmt.Errorf("line %d: cannot parse %q (capture with -On for numeric OIDs)", lineNo, truncate(line, 80))
		}
		v, err := parseTyped(m[1], m[2])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		if v.Kind == KindNoSuch {
			continue
		}
		idx := w.add(v)
		last = &w.vals[idx]
		lastHex = strings.HasPrefix(strings.TrimSpace(m[2]), "Hex-STRING:") && idx == len(w.vals)-1
		_, after, _ := strings.Cut(m[2], ":")
		if v.Kind == KindString && strings.HasPrefix(strings.TrimSpace(after), `"`) && !closedQuote(m[2]) {
			// Open multi-line string; keep last for continuation lines.
		} else {
			last = nil
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Slice(w.vals, func(i, j int) bool { return CompareOID(w.vals[i].OID, w.vals[j].OID) < 0 })
	for i, v := range w.vals {
		w.index[v.OID] = i
	}
	return w, nil
}

func (w *WalkFile) add(v Value) int {
	if i, ok := w.index[v.OID]; ok {
		w.vals[i] = v
		return i
	}
	w.vals = append(w.vals, v)
	w.index[v.OID] = len(w.vals) - 1
	return len(w.vals) - 1
}

func closedQuote(s string) bool {
	i := strings.Index(s, `"`)
	if i < 0 {
		return true
	}
	rest := s[i+1:]
	return strings.HasSuffix(strings.TrimSpace(rest), `"`)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func isNumericOID(s string) bool {
	s = NormOID(s)
	if s == "" {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

// Len reports how many varbinds the walk holds.
func (w *WalkFile) Len() int { return len(w.vals) }

func (w *WalkFile) Get(oids []string) ([]Value, error) {
	out := make([]Value, 0, len(oids))
	for _, o := range oids {
		o = NormOID(o)
		if i, ok := w.index[o]; ok {
			out = append(out, w.vals[i])
		} else {
			out = append(out, Value{OID: o, Kind: KindNoSuch})
		}
	}
	return out, nil
}

func (w *WalkFile) Walk(root string) ([]Value, error) {
	root = NormOID(root)
	i := sort.Search(len(w.vals), func(i int) bool { return CompareOID(w.vals[i].OID, root) >= 0 })
	var out []Value
	for ; i < len(w.vals); i++ {
		if !HasPrefix(w.vals[i].OID, root) {
			break
		}
		out = append(out, w.vals[i])
	}
	return out, nil
}

// CompareOID orders OIDs arc by arc.
func CompareOID(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, _ := strconv.ParseUint(pa[i], 10, 64)
		y, _ := strconv.ParseUint(pb[i], 10, 64)
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return len(pa) - len(pb)
}

var parenNum = regexp.MustCompile(`\((-?[0-9]+)\)`)

func parseTyped(oid, rest string) (Value, error) {
	v := Value{OID: NormOID(oid)}
	rest = strings.TrimSpace(rest)
	if rest == `""` || rest == "" {
		v.Kind = KindString
		return v, nil
	}
	if strings.HasPrefix(rest, "No Such") || strings.HasPrefix(rest, "No more") {
		v.Kind = KindNoSuch
		return v, nil
	}
	if bareNum.MatchString(rest) {
		// -Ot prints Timeticks as a bare number with no type.
		n, err := strconv.ParseInt(rest, 10, 64)
		if err != nil {
			return v, err
		}
		if n < 0 {
			v.Kind, v.Int = KindInteger, n
		} else {
			v.Kind, v.Num = KindTimeTicks, uint64(n)
		}
		return v, nil
	}
	typ, val, ok := strings.Cut(rest, ":")
	if !ok {
		return v, fmt.Errorf("no type in %q", truncate(rest, 60))
	}
	val = strings.TrimSpace(val)
	switch strings.TrimSpace(typ) {
	case "STRING":
		v.Kind = KindString
		v.Bytes = []byte(unquote(val))
	case "Hex-STRING":
		v.Kind = KindString
		b, err := hex.DecodeString(strings.ReplaceAll(strings.ReplaceAll(val, " ", ""), "\n", ""))
		if err != nil {
			return v, fmt.Errorf("bad Hex-STRING: %w", err)
		}
		v.Bytes = b
	case "INTEGER":
		v.Kind = KindInteger
		n, err := leadingInt(val)
		if err != nil {
			return v, err
		}
		v.Int = n
	case "Counter32":
		v.Kind = KindCounter32
		n, err := leadingInt(val)
		v.Num = uint64(n)
		if err != nil {
			return v, err
		}
	case "Counter64":
		v.Kind = KindCounter64
		n, err := strconv.ParseUint(strings.Fields(val)[0], 10, 64)
		if err != nil {
			return v, err
		}
		v.Num = n
	case "Gauge32", "Unsigned32", "UInteger32":
		v.Kind = KindGauge
		n, err := leadingInt(val)
		if err != nil {
			return v, err
		}
		v.Num = uint64(n)
	case "Timeticks":
		v.Kind = KindTimeTicks
		n, err := leadingInt(val)
		if err != nil {
			return v, err
		}
		v.Num = uint64(n)
	case "OID":
		v.Kind = KindOID
		v.Str = NormOID(val)
	case "IpAddress", "Network Address":
		v.Kind = KindIP
		v.Str = val
	case "BITS":
		v.Kind = KindString
		fields := strings.Fields(val)
		var b []byte
		for _, f := range fields {
			if x, err := strconv.ParseUint(f, 16, 8); err == nil && len(f) == 2 {
				b = append(b, byte(x))
			} else {
				break
			}
		}
		v.Bytes = b
	case "Opaque":
		v.Kind = KindString
		// Opaque: Float: 1.23 -> keep the numeric text so Float() works.
		if i := strings.LastIndex(val, ":"); i >= 0 {
			val = strings.TrimSpace(val[i+1:])
		}
		v.Bytes = []byte(val)
	default:
		return v, fmt.Errorf("unknown type %q", typ)
	}
	return v, nil
}

// leadingInt reads "123", "up(1)", "(123) 0:00:01.23" or "123 seconds".
func leadingInt(s string) (int64, error) {
	if m := parenNum.FindStringSubmatch(s); m != nil {
		return strconv.ParseInt(m[1], 10, 64)
	}
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0, fmt.Errorf("empty number")
	}
	return strconv.ParseInt(f[0], 10, 64)
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	} else if strings.HasPrefix(s, `"`) {
		s = s[1:]
	}
	return strings.ReplaceAll(s, `\"`, `"`)
}

func parseSnmprec(p []string) (Value, error) {
	v := Value{OID: NormOID(p[0])}
	typ := strings.TrimRight(p[1], "xe:") // 4x = hex encoded octet string
	hexEnc := strings.HasSuffix(p[1], "x")
	val := p[2]
	switch typ {
	case "2":
		n, err := strconv.ParseInt(val, 10, 64)
		v.Kind, v.Int = KindInteger, n
		return v, err
	case "4":
		v.Kind = KindString
		if hexEnc {
			b, err := hex.DecodeString(val)
			v.Bytes = b
			return v, err
		}
		v.Bytes = []byte(val)
	case "5":
		v.Kind = KindNull
	case "6":
		v.Kind, v.Str = KindOID, NormOID(val)
	case "64":
		v.Kind, v.Str = KindIP, val
		if hexEnc {
			b, err := hex.DecodeString(val)
			if err == nil && len(b) == 4 {
				v.Str = fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
			}
		}
	case "65", "66", "67", "70":
		n, err := strconv.ParseUint(val, 10, 64)
		if err != nil {
			return v, err
		}
		v.Num = n
		v.Kind = map[string]Kind{"65": KindCounter32, "66": KindGauge, "67": KindTimeTicks, "70": KindCounter64}[typ]
	default:
		return v, fmt.Errorf("unknown snmprec type %q", p[1])
	}
	return v, nil
}
