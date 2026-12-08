package profile

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/declan-wade/easy-nms/internal/snmpc"
)

// Standard OIDs.
const (
	OIDSysDescr    = "1.3.6.1.2.1.1.1.0"
	OIDSysObjectID = "1.3.6.1.2.1.1.2.0"
	OIDSysUpTime   = "1.3.6.1.2.1.1.3.0"
	OIDSysContact  = "1.3.6.1.2.1.1.4.0"
	OIDSysName     = "1.3.6.1.2.1.1.5.0"
	OIDSysLocation = "1.3.6.1.2.1.1.6.0"
	// snmpEngineTime-free uptime that does not wrap at 497 days: hrSystemUptime.
	OIDHrSystemUptime = "1.3.6.1.2.1.25.1.1.0"

	oidIfEntry  = "1.3.6.1.2.1.2.2.1"
	oidIfXEntry = "1.3.6.1.2.1.31.1.1.1"
)

type System struct {
	Descr       string `json:"descr"`
	ObjectID    string `json:"object_id"`
	Name        string `json:"name"`
	Location    string `json:"location"`
	Contact     string `json:"contact"`
	UptimeTicks uint64 `json:"uptime_ticks"` // hundredths of a second
}

// Counter is a raw counter reading with its bit width for wrap handling.
type Counter struct {
	Value uint64
	Bits  int // 32 or 64
}

type IfStat struct {
	Index    int
	Name     string
	Descr    string
	Alias    string
	Type     int
	SpeedBps int64
	MAC      string
	Admin    int
	Oper     int
	Counters map[string]Counter // in_octets, out_octets, in_errors, out_errors, in_discards, out_discards, in_ucast_pkts, out_ucast_pkts
}

// Sample is one metric value.
type Sample struct {
	Metric  string
	Labels  map[string]string
	Value   float64
	Unit    string
	Counter *Counter // set for counters; the poller turns them into rates
}

// LabelKey returns a stable string for the label set.
func (s Sample) LabelKey() string { return LabelString(s.Labels) }

// LabelString renders labels as k=v,k=v sorted by key.
func LabelString(l map[string]string) string {
	if len(l) == 0 {
		return ""
	}
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + l[k]
	}
	return strings.Join(parts, ",")
}

type Result struct {
	System     System
	Info       map[string]string
	Samples    []Sample
	Interfaces []*IfStat
	// Missing lists profile entries that returned no data (for profile validation).
	Missing []string
	// Found lists profile entries that returned data.
	Found []string
}

// ReadSystem fetches the system group.
func ReadSystem(src snmpc.Source) (System, error) {
	vals, err := src.Get([]string{OIDSysDescr, OIDSysObjectID, OIDSysUpTime, OIDSysContact, OIDSysName, OIDSysLocation})
	if err != nil {
		return System{}, err
	}
	var s System
	got := false
	for _, v := range vals {
		if v.Kind == snmpc.KindNoSuch || v.Kind == snmpc.KindNull {
			continue
		}
		got = true
		switch v.OID {
		case OIDSysDescr:
			s.Descr = v.String()
		case OIDSysObjectID:
			s.ObjectID = v.Str
		case OIDSysUpTime:
			s.UptimeTicks = v.Num
		case OIDSysContact:
			s.Contact = v.String()
		case OIDSysName:
			s.Name = v.String()
		case OIDSysLocation:
			s.Location = v.String()
		}
	}
	if !got {
		return s, fmt.Errorf("device returned no system group")
	}
	return s, nil
}

// Collect runs a resolved profile against src. Partial failures are recorded in Missing, not returned as errors;
// an error is returned only if the system group cannot be read.
func Collect(src snmpc.Source, p *Resolved) (*Result, error) {
	sys, err := ReadSystem(src)
	if err != nil {
		return nil, err
	}
	res := &Result{System: sys, Info: map[string]string{}}

	// Info strings.
	if len(p.Info) > 0 {
		oids := make([]string, len(p.Info))
		for i, in := range p.Info {
			oids[i] = in.OID
		}
		vals, err := src.Get(oids)
		if err == nil {
			byOID := map[string]snmpc.Value{}
			for _, v := range vals {
				byOID[v.OID] = v
			}
			for _, in := range p.Info {
				v, ok := byOID[in.OID]
				if !ok || v.Kind == snmpc.KindNoSuch || v.Kind == snmpc.KindNull || v.String() == "" {
					res.Missing = append(res.Missing, "info:"+in.Name)
					continue
				}
				res.Info[in.Name] = strings.TrimSpace(v.String())
				res.Found = append(res.Found, "info:"+in.Name)
			}
		}
	}

	// Scalars.
	if len(p.Scalars) > 0 {
		oids := make([]string, len(p.Scalars))
		for i, m := range p.Scalars {
			oids[i] = m.OID
		}
		vals, err := src.Get(oids)
		if err == nil {
			byOID := map[string]snmpc.Value{}
			for _, v := range vals {
				byOID[v.OID] = v
			}
			for _, m := range p.Scalars {
				v, ok := byOID[m.OID]
				if s, ok2 := sampleFrom(m, v, ok, nil); ok2 {
					res.Samples = append(res.Samples, s)
					res.Found = append(res.Found, "scalar:"+m.Name)
				} else {
					res.Missing = append(res.Missing, "scalar:"+m.Name)
				}
			}
		} else {
			for _, m := range p.Scalars {
				res.Missing = append(res.Missing, "scalar:"+m.Name)
			}
		}
	}

	// Tables.
	for _, t := range p.Tables {
		n := collectTable(src, t, res)
		if n == 0 {
			res.Missing = append(res.Missing, "table:"+t.Name)
		} else {
			res.Found = append(res.Found, fmt.Sprintf("table:%s (%d rows)", t.Name, n))
		}
	}

	if p.Interfaces {
		ifs, err := collectInterfaces(src)
		if err == nil && len(ifs) > 0 {
			res.Interfaces = ifs
			res.Found = append(res.Found, fmt.Sprintf("interfaces (%d)", len(ifs)))
		} else {
			res.Missing = append(res.Missing, "interfaces")
		}
	}
	return res, nil
}

func sampleFrom(m Metric, v snmpc.Value, ok bool, row map[string]snmpc.Value) (Sample, bool) {
	if !ok || v.Kind == snmpc.KindNoSuch || v.Kind == snmpc.KindNull {
		return Sample{}, false
	}
	s := Sample{Metric: m.Name, Unit: m.Unit}
	if m.Type == "counter" {
		if !v.IsCounter() {
			// Some agents expose counters as Gauge or Integer; treat as 64-bit to avoid false wraps.
			f, ok := v.Float()
			if !ok || f < 0 {
				return Sample{}, false
			}
			s.Counter = &Counter{Value: uint64(f), Bits: 64}
		} else {
			bits := 64
			if v.Kind == snmpc.KindCounter32 {
				bits = 32
			}
			s.Counter = &Counter{Value: v.Num, Bits: bits}
		}
		scale := m.Scale
		if scale == 0 {
			scale = 1
		}
		s.Value = float64(s.Counter.Value) * scale
		return s, true
	}
	var f float64
	if m.Map != nil && v.Kind == snmpc.KindInteger {
		mv, ok := m.Map[v.Int]
		if !ok {
			return Sample{}, false
		}
		f = mv
	} else {
		var ok bool
		f, ok = v.Float()
		if !ok {
			return Sample{}, false
		}
	}
	if m.MultiplyByColumn != "" && row != nil {
		mv, ok := row[m.MultiplyByColumn]
		if !ok {
			return Sample{}, false
		}
		mf, ok := mv.Float()
		if !ok {
			return Sample{}, false
		}
		f *= mf
	}
	if m.Scale != 0 {
		f *= m.Scale
	}
	s.Value = f
	return s, true
}

// collectTable walks each needed column and returns the number of rows that produced samples.
func collectTable(src snmpc.Source, t Table, res *Result) int {
	cols := map[string]bool{}
	for _, m := range t.Metrics {
		cols[m.Column] = true
		if m.MultiplyByColumn != "" {
			cols[m.MultiplyByColumn] = true
		}
	}
	for _, l := range t.Labels {
		if l.Column != "" {
			cols[l.Column] = true
		}
	}
	// rows[index][column] = value
	rows := map[string]map[string]snmpc.Value{}
	var order []string
	for col := range cols {
		root := t.OID + "." + col
		vals, err := src.Walk(root)
		if err != nil {
			continue
		}
		for _, v := range vals {
			idx := strings.TrimPrefix(v.OID, root+".")
			if idx == v.OID {
				continue
			}
			r, ok := rows[idx]
			if !ok {
				r = map[string]snmpc.Value{}
				rows[idx] = r
				order = append(order, idx)
			}
			r[col] = v
		}
	}
	// Labels from other tables (same index).
	ext := map[string]map[string]snmpc.Value{}
	for _, l := range t.Labels {
		if l.OID == "" {
			continue
		}
		vals, err := src.Walk(l.OID)
		if err != nil {
			continue
		}
		m := map[string]snmpc.Value{}
		for _, v := range vals {
			m[strings.TrimPrefix(v.OID, l.OID+".")] = v
		}
		ext[l.Name] = m
	}
	sort.Slice(order, func(i, j int) bool { return snmpc.CompareOID(order[i], order[j]) < 0 })

	type agg struct {
		sum, max, min float64
		n             int
		unit          string
	}
	aggs := map[string]*agg{}
	count := 0
	for _, idx := range order {
		row := rows[idx]
		labels := map[string]string{}
		for _, l := range t.Labels {
			switch {
			case l.Index:
				labels[l.Name] = idx
			case l.Column != "":
				if v, ok := row[l.Column]; ok {
					labels[l.Name] = cleanLabel(v.String())
				}
			case l.OID != "":
				if v, ok := ext[l.Name][idx]; ok {
					labels[l.Name] = cleanLabel(v.String())
				}
			}
		}
		if len(t.Labels) == 0 {
			labels["index"] = idx
		}
		if !passFilters(t.Filters, labels) {
			continue
		}
		for _, l := range t.Labels {
			if l.Hidden {
				delete(labels, l.Name)
			}
		}
		produced := false
		for _, m := range t.Metrics {
			v, ok := row[m.Column]
			s, ok := sampleFrom(m, v, ok, row)
			if !ok {
				continue
			}
			produced = true
			s.Labels = labels
			for _, a := range t.Aggregates {
				if a.Metric != m.Name {
					continue
				}
				x := aggs[a.Name]
				if x == nil {
					x = &agg{min: s.Value, max: s.Value, unit: a.Unit}
					if x.unit == "" {
						x.unit = m.Unit
					}
					aggs[a.Name] = x
				}
				x.sum += s.Value
				x.n++
				x.max = max(x.max, s.Value)
				x.min = min(x.min, s.Value)
			}
			if !t.DropRows {
				res.Samples = append(res.Samples, s)
			}
		}
		if produced {
			count++
		}
	}
	for _, a := range t.Aggregates {
		x := aggs[a.Name]
		if x == nil || x.n == 0 {
			continue
		}
		var v float64
		switch a.Func {
		case "avg":
			v = x.sum / float64(x.n)
		case "sum":
			v = x.sum
		case "max":
			v = x.max
		case "min":
			v = x.min
		}
		res.Samples = append(res.Samples, Sample{Metric: a.Name, Value: v, Unit: x.unit})
	}
	return count
}

func cleanLabel(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 128 {
		s = s[:128]
	}
	return s
}

func passFilters(fs []Filter, labels map[string]string) bool {
	for _, f := range fs {
		m := f.re.MatchString(labels[f.Label])
		if f.Exclude && m {
			return false
		}
		if !f.Exclude && !m {
			return false
		}
	}
	return true
}

func collectInterfaces(src snmpc.Source) ([]*IfStat, error) {
	byIdx := map[int]*IfStat{}
	get := func(idx string) *IfStat {
		n, err := strconv.Atoi(idx)
		if err != nil {
			return nil
		}
		i, ok := byIdx[n]
		if !ok {
			i = &IfStat{Index: n, Counters: map[string]Counter{}}
			byIdx[n] = i
		}
		return i
	}
	walk := func(root string, fn func(i *IfStat, v snmpc.Value)) error {
		vals, err := src.Walk(root)
		if err != nil {
			return err
		}
		for _, v := range vals {
			idx := strings.TrimPrefix(v.OID, root+".")
			if i := get(idx); i != nil {
				fn(i, v)
			}
		}
		return nil
	}
	// ifDescr defines the set of interfaces.
	if err := walk(oidIfEntry+".2", func(i *IfStat, v snmpc.Value) { i.Descr = v.String() }); err != nil {
		return nil, err
	}
	if len(byIdx) == 0 {
		return nil, nil
	}
	c32 := func(name string) func(i *IfStat, v snmpc.Value) {
		return func(i *IfStat, v snmpc.Value) {
			if _, has := i.Counters[name]; !has && v.IsCounter() {
				i.Counters[name] = Counter{Value: v.Num, Bits: 32}
			}
		}
	}
	c64 := func(name string) func(i *IfStat, v snmpc.Value) {
		return func(i *IfStat, v snmpc.Value) {
			if v.IsCounter() {
				i.Counters[name] = Counter{Value: v.Num, Bits: 64}
			}
		}
	}
	steps := []struct {
		oid string
		fn  func(i *IfStat, v snmpc.Value)
	}{
		{oidIfEntry + ".3", func(i *IfStat, v snmpc.Value) { i.Type = int(v.Int) }},
		{oidIfEntry + ".5", func(i *IfStat, v snmpc.Value) {
			if i.SpeedBps == 0 {
				i.SpeedBps = int64(v.Num)
			}
		}},
		{oidIfEntry + ".6", func(i *IfStat, v snmpc.Value) { i.MAC = v.MAC() }},
		{oidIfEntry + ".7", func(i *IfStat, v snmpc.Value) { i.Admin = int(v.Int) }},
		{oidIfEntry + ".8", func(i *IfStat, v snmpc.Value) { i.Oper = int(v.Int) }},
		// 64-bit HC counters first so 32-bit ones only fill gaps.
		{oidIfXEntry + ".1", func(i *IfStat, v snmpc.Value) { i.Name = v.String() }},
		{oidIfXEntry + ".6", c64("in_octets")},
		{oidIfXEntry + ".10", c64("out_octets")},
		{oidIfXEntry + ".7", c64("in_ucast_pkts")},
		{oidIfXEntry + ".11", c64("out_ucast_pkts")},
		{oidIfXEntry + ".15", func(i *IfStat, v snmpc.Value) {
			if v.Num > 0 {
				i.SpeedBps = int64(v.Num) * 1_000_000
			}
		}},
		{oidIfXEntry + ".18", func(i *IfStat, v snmpc.Value) { i.Alias = v.String() }},
		{oidIfEntry + ".10", c32("in_octets")},
		{oidIfEntry + ".16", c32("out_octets")},
		{oidIfEntry + ".11", c32("in_ucast_pkts")},
		{oidIfEntry + ".17", c32("out_ucast_pkts")},
		{oidIfEntry + ".13", c32("in_discards")},
		{oidIfEntry + ".14", c32("in_errors")},
		{oidIfEntry + ".19", c32("out_discards")},
		{oidIfEntry + ".20", c32("out_errors")},
	}
	for _, s := range steps {
		_ = walk(s.oid, s.fn)
	}
	// ifHighSpeed is walked after ifSpeed, so it wins when present; ifSpeed saturates at 4.29 Gbps.
	out := make([]*IfStat, 0, len(byIdx))
	for _, i := range byIdx {
		if i.Name == "" {
			i.Name = i.Descr
		}
		out = append(out, i)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Index < out[b].Index })
	return out, nil
}
