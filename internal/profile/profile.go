// Package profile loads device profiles (YAML files that map numeric OIDs to named metrics)
// and runs them against an snmpc.Source to produce samples.
//
// Profiles never reference MIB names at runtime. Each profile is matched on sysObjectID
// prefix and/or sysDescr regex; the highest-priority match wins and inherits from its
// `extends` chain (ending at "generic").
package profile

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/declan-wade/easy-nms/internal/snmpc"
)

//go:embed builtin/*.yaml
var builtinFS embed.FS

type Match struct {
	// SysObjectID prefixes; any may match.
	SysObjectID []string `yaml:"sys_object_id" json:"sys_object_id"`
	// SysDescr regular expressions; any may match.
	SysDescr []string `yaml:"sys_descr" json:"sys_descr"`
	// SysObjectIDAndDescr requires both lists to match when both are set (default: either).
	RequireBoth bool `yaml:"require_both" json:"require_both"`
	// Probe OIDs: profile matches only if a GET of this OID returns a value.
	ProbeOID string `yaml:"probe_oid" json:"probe_oid"`

	descr []*regexp.Regexp
}

// Metric is a scalar (oid) or a table column (column).
type Metric struct {
	Name   string  `yaml:"name" json:"name"`
	OID    string  `yaml:"oid" json:"oid,omitempty"`
	Column string  `yaml:"column" json:"column,omitempty"` // suffix under the table entry OID, e.g. "6"
	Type   string  `yaml:"type" json:"type"`               // gauge | counter
	Unit   string  `yaml:"unit" json:"unit,omitempty"`
	Scale  float64 `yaml:"scale" json:"scale,omitempty"` // multiply raw value; 0 means 1
	// MultiplyByColumn multiplies the value by another column of the same row (hrStorageAllocationUnits).
	MultiplyByColumn string `yaml:"multiply_by_column" json:"multiply_by_column,omitempty"`
	// Map converts enumerated integers to numbers (e.g. zpool health to 0/1).
	Map map[int64]float64 `yaml:"map" json:"map,omitempty"`
	// Help is a short human description.
	Help string `yaml:"help" json:"help,omitempty"`
	// Unverified marks OIDs not yet checked against a real walk from the target hardware.
	Unverified bool `yaml:"unverified" json:"unverified,omitempty"`
}

type Label struct {
	Name   string `yaml:"name" json:"name"`
	Column string `yaml:"column" json:"column,omitempty"` // column of the same table
	OID    string `yaml:"oid" json:"oid,omitempty"`       // another table indexed the same way
	// Index uses the row index (or part of it) as the label value.
	Index bool `yaml:"index" json:"index,omitempty"`
	// Hidden labels are available to filters but not attached to samples.
	Hidden bool `yaml:"hidden" json:"hidden,omitempty"`
}

type Filter struct {
	Label   string `yaml:"label" json:"label"`
	Regex   string `yaml:"regex" json:"regex"`
	Exclude bool   `yaml:"exclude" json:"exclude,omitempty"`
	re      *regexp.Regexp
}

type Aggregate struct {
	Name   string `yaml:"name" json:"name"`
	Metric string `yaml:"metric" json:"metric"`
	Func   string `yaml:"func" json:"func"` // avg | sum | max | min
	Unit   string `yaml:"unit" json:"unit,omitempty"`
}

type Table struct {
	Name       string      `yaml:"name" json:"name"`
	OID        string      `yaml:"oid" json:"oid"` // table entry OID
	Labels     []Label     `yaml:"labels" json:"labels"`
	Metrics    []Metric    `yaml:"metrics" json:"metrics"`
	Filters    []Filter    `yaml:"filters" json:"filters,omitempty"`
	Aggregates []Aggregate `yaml:"aggregates" json:"aggregates,omitempty"`
	// KeepRaw=false with aggregates drops per-row samples (e.g. per-core CPU on a 64-core box).
	DropRows   bool `yaml:"drop_rows" json:"drop_rows,omitempty"`
	Unverified bool `yaml:"unverified" json:"unverified,omitempty"`
}

// Info is a string property shown on the device page (model, firmware, serial).
type Info struct {
	Name       string `yaml:"name" json:"name"`
	OID        string `yaml:"oid" json:"oid"`
	Unverified bool   `yaml:"unverified" json:"unverified,omitempty"`
}

type Profile struct {
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description" json:"description"`
	Extends     string   `yaml:"extends" json:"extends,omitempty"`
	Priority    int      `yaml:"priority" json:"priority"`
	Match       Match    `yaml:"match" json:"match"`
	Interfaces  *bool    `yaml:"interfaces" json:"interfaces,omitempty"`
	Info        []Info   `yaml:"info" json:"info,omitempty"`
	Scalars     []Metric `yaml:"scalars" json:"scalars,omitempty"`
	Tables      []Table  `yaml:"tables" json:"tables,omitempty"`
	// Disable removes inherited scalars/tables by name.
	Disable []string `yaml:"disable" json:"disable,omitempty"`
	Notes   string   `yaml:"notes" json:"notes,omitempty"`

	Source string `yaml:"-" json:"source"` // builtin | user
}

// Resolved is a profile with its inheritance chain flattened.
type Resolved struct {
	Name       string
	Chain      []string
	Interfaces bool
	Info       []Info
	Scalars    []Metric
	Tables     []Table
}

// Registry holds all known profiles.
type Registry struct {
	mu       sync.RWMutex
	profiles map[string]*Profile
	resolved map[string]*Resolved
}

// Load reads built-in profiles and then user profiles from dir (which may not exist).
// A user profile with the same name replaces the built-in.
func Load(userDir string) (*Registry, error) {
	r := &Registry{profiles: map[string]*Profile{}, resolved: map[string]*Resolved{}}
	if err := r.loadFS(builtinFS, "builtin", "builtin"); err != nil {
		return nil, err
	}
	if userDir != "" {
		if st, err := os.Stat(userDir); err == nil && st.IsDir() {
			if err := r.loadFS(os.DirFS(userDir), ".", "user"); err != nil {
				return nil, err
			}
		}
	}
	if _, ok := r.profiles["generic"]; !ok {
		return nil, fmt.Errorf("generic profile missing")
	}
	for name := range r.profiles {
		if _, err := r.resolve(name, nil); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *Registry) loadFS(fsys fs.FS, dir, source string) error {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !(strings.HasSuffix(n, ".yaml") || strings.HasSuffix(n, ".yml")) {
			continue
		}
		b, err := fs.ReadFile(fsys, filepath.ToSlash(filepath.Join(dir, n)))
		if err != nil {
			return err
		}
		p, err := Parse(b)
		if err != nil {
			return fmt.Errorf("profile %s: %w", n, err)
		}
		p.Source = source
		r.profiles[p.Name] = p
	}
	return nil
}

// Parse decodes and validates one profile.
func Parse(b []byte) (*Profile, error) {
	p := &Profile{}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(p); err != nil {
		return nil, err
	}
	if p.Name == "" {
		return nil, fmt.Errorf("name is required")
	}
	if p.Name != "generic" && p.Extends == "" {
		p.Extends = "generic"
	}
	for _, d := range p.Match.SysDescr {
		re, err := regexp.Compile(d)
		if err != nil {
			return nil, fmt.Errorf("sys_descr regex %q: %w", d, err)
		}
		p.Match.descr = append(p.Match.descr, re)
	}
	for i := range p.Match.SysObjectID {
		p.Match.SysObjectID[i] = snmpc.NormOID(p.Match.SysObjectID[i])
	}
	check := func(m *Metric, table bool) error {
		if m.Name == "" {
			return fmt.Errorf("metric without name")
		}
		if table && m.Column == "" {
			return fmt.Errorf("table metric %s needs column", m.Name)
		}
		if !table && m.OID == "" {
			return fmt.Errorf("scalar %s needs oid", m.Name)
		}
		if m.Type == "" {
			m.Type = "gauge"
		}
		if m.Type != "gauge" && m.Type != "counter" {
			return fmt.Errorf("metric %s: type must be gauge or counter", m.Name)
		}
		m.OID = snmpc.NormOID(m.OID)
		return nil
	}
	for i := range p.Scalars {
		if err := check(&p.Scalars[i], false); err != nil {
			return nil, err
		}
	}
	for i := range p.Info {
		p.Info[i].OID = snmpc.NormOID(p.Info[i].OID)
	}
	for ti := range p.Tables {
		t := &p.Tables[ti]
		if t.Name == "" || t.OID == "" {
			return nil, fmt.Errorf("table needs name and oid")
		}
		t.OID = snmpc.NormOID(t.OID)
		for i := range t.Metrics {
			if err := check(&t.Metrics[i], true); err != nil {
				return nil, err
			}
		}
		for i := range t.Labels {
			t.Labels[i].OID = snmpc.NormOID(t.Labels[i].OID)
		}
		for i := range t.Filters {
			re, err := regexp.Compile(t.Filters[i].Regex)
			if err != nil {
				return nil, fmt.Errorf("table %s filter: %w", t.Name, err)
			}
			t.Filters[i].re = re
		}
		for _, a := range t.Aggregates {
			switch a.Func {
			case "avg", "sum", "max", "min":
			default:
				return nil, fmt.Errorf("table %s aggregate %s: func must be avg|sum|max|min", t.Name, a.Name)
			}
		}
	}
	return p, nil
}

func (r *Registry) resolve(name string, seen []string) (*Resolved, error) {
	if rs, ok := r.resolved[name]; ok {
		return rs, nil
	}
	p, ok := r.profiles[name]
	if !ok {
		return nil, fmt.Errorf("profile %q not found (chain %v)", name, seen)
	}
	for _, s := range seen {
		if s == name {
			return nil, fmt.Errorf("profile inheritance loop: %v", append(seen, name))
		}
	}
	rs := &Resolved{Name: name, Interfaces: true}
	if p.Extends != "" {
		parent, err := r.resolve(p.Extends, append(seen, name))
		if err != nil {
			return nil, err
		}
		rs.Chain = append(rs.Chain, parent.Chain...)
		rs.Interfaces = parent.Interfaces
		rs.Info = append(rs.Info, parent.Info...)
		rs.Scalars = append(rs.Scalars, parent.Scalars...)
		rs.Tables = append(rs.Tables, parent.Tables...)
	}
	rs.Chain = append(rs.Chain, name)
	if p.Interfaces != nil {
		rs.Interfaces = *p.Interfaces
	}
	disabled := map[string]bool{}
	for _, d := range p.Disable {
		disabled[d] = true
	}
	// Child entries with the same name override the parent's.
	rs.Info = mergeByName(rs.Info, p.Info, func(i Info) string { return i.Name }, disabled)
	rs.Scalars = mergeByName(rs.Scalars, p.Scalars, func(m Metric) string { return m.Name }, disabled)
	rs.Tables = mergeByName(rs.Tables, p.Tables, func(t Table) string { return t.Name }, disabled)
	r.resolved[name] = rs
	return rs, nil
}

func mergeByName[T any](parent, child []T, key func(T) string, disabled map[string]bool) []T {
	out := make([]T, 0, len(parent)+len(child))
	override := map[string]T{}
	for _, c := range child {
		override[key(c)] = c
	}
	used := map[string]bool{}
	for _, p := range parent {
		k := key(p)
		if disabled[k] {
			continue
		}
		if c, ok := override[k]; ok {
			out = append(out, c)
			used[k] = true
			continue
		}
		out = append(out, p)
	}
	for _, c := range child {
		if !used[key(c)] && !disabled[key(c)] {
			out = append(out, c)
		}
	}
	return out
}

// Get returns a resolved profile by name, falling back to generic.
func (r *Registry) Get(name string) *Resolved {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if rs, ok := r.resolved[name]; ok {
		return rs
	}
	return r.resolved["generic"]
}

// List returns raw profiles sorted by name.
func (r *Registry) List() []*Profile {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Profile, 0, len(r.profiles))
	for _, p := range r.profiles {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Raw returns the unresolved profile.
func (r *Registry) Raw(name string) (*Profile, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.profiles[name]
	return p, ok
}

// Select picks the best profile for a device identity. probe is called for profiles with a probe OID
// and may be nil (probe profiles are then skipped).
func (r *Registry) Select(sysObjectID, sysDescr string, probe func(oid string) bool) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	type cand struct {
		name string
		prio int
		spec int
	}
	var cands []cand
	for _, p := range r.profiles {
		if p.Name == "generic" {
			continue
		}
		ok, spec := p.Match.matches(sysObjectID, sysDescr)
		if !ok {
			continue
		}
		if p.Match.ProbeOID != "" {
			if probe == nil || !probe(p.Match.ProbeOID) {
				continue
			}
			spec += 1000
		}
		cands = append(cands, cand{p.Name, p.Priority, spec})
	}
	if len(cands) == 0 {
		return "generic"
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].prio != cands[j].prio {
			return cands[i].prio > cands[j].prio
		}
		if cands[i].spec != cands[j].spec {
			return cands[i].spec > cands[j].spec
		}
		return cands[i].name < cands[j].name
	})
	return cands[0].name
}

// matches returns whether the rule matches and a specificity score (longest OID prefix).
func (m *Match) matches(oid, descr string) (bool, int) {
	oid = snmpc.NormOID(oid)
	oidOK, spec := false, 0
	for _, p := range m.SysObjectID {
		if snmpc.HasPrefix(oid, p) {
			oidOK = true
			if len(p) > spec {
				spec = len(p)
			}
		}
	}
	descrOK := false
	for _, re := range m.descr {
		if re.MatchString(descr) {
			descrOK = true
			break
		}
	}
	hasOID, hasDescr := len(m.SysObjectID) > 0, len(m.descr) > 0
	switch {
	case !hasOID && !hasDescr:
		return m.ProbeOID != "", 0
	case m.RequireBoth && hasOID && hasDescr:
		return oidOK && descrOK, spec + 1
	case hasOID && hasDescr:
		if oidOK && descrOK {
			return true, spec + 1
		}
		return oidOK || descrOK, spec
	case hasOID:
		return oidOK, spec
	default:
		return descrOK, 1
	}
}
