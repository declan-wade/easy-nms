package profile

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/declan-wade/easy-nms/internal/snmpc"
)

// WalkProbe returns a probe function that reports whether any OID exists under a prefix.
func WalkProbe(src snmpc.Source) func(string) bool {
	return func(oid string) bool {
		vals, err := src.Walk(oid)
		return err == nil && len(vals) > 0
	}
}

// CheckReport summarises how a profile performed against a source.
type CheckReport struct {
	Profile    string
	Chain      []string
	System     System
	Info       map[string]string
	Found      []string
	Missing    []string
	Unverified []string
	Samples    []Sample
	Interfaces []*IfStat
}

// Check selects a profile for src (or uses force) and collects once.
func (r *Registry) Check(src snmpc.Source, force string) (*CheckReport, error) {
	sys, err := ReadSystem(src)
	if err != nil {
		return nil, err
	}
	name := force
	if name == "" {
		name = r.Select(sys.ObjectID, sys.Descr, WalkProbe(src))
	}
	p := r.Get(name)
	res, err := Collect(src, p)
	if err != nil {
		return nil, err
	}
	rep := &CheckReport{Profile: p.Name, Chain: p.Chain, System: res.System, Info: res.Info, Found: res.Found, Missing: res.Missing, Samples: res.Samples, Interfaces: res.Interfaces}
	for _, t := range p.Tables {
		if t.Unverified {
			rep.Unverified = append(rep.Unverified, "table:"+t.Name)
		}
	}
	for _, i := range p.Info {
		if i.Unverified {
			rep.Unverified = append(rep.Unverified, "info:"+i.Name)
		}
	}
	return rep, nil
}

// Print writes a human-readable report.
func (c *CheckReport) Print(w io.Writer) {
	fmt.Fprintf(w, "sysDescr:    %s\n", strings.ReplaceAll(c.System.Descr, "\n", " "))
	fmt.Fprintf(w, "sysObjectID: %s\n", c.System.ObjectID)
	fmt.Fprintf(w, "sysName:     %s\n", c.System.Name)
	fmt.Fprintf(w, "profile:     %s (chain: %s)\n\n", c.Profile, strings.Join(c.Chain, " -> "))
	if len(c.Info) > 0 {
		fmt.Fprintln(w, "info:")
		keys := make([]string, 0, len(c.Info))
		for k := range c.Info {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "  %-12s %s\n", k, c.Info[k])
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, "found:")
	for _, f := range c.Found {
		fmt.Fprintf(w, "  + %s\n", f)
	}
	fmt.Fprintln(w, "\nmissing (no data in this walk):")
	for _, m := range c.Missing {
		fmt.Fprintf(w, "  - %s\n", m)
	}
	if len(c.Unverified) > 0 {
		fmt.Fprintln(w, "\nmarked unverified in the profile:")
		for _, u := range c.Unverified {
			fmt.Fprintf(w, "  ? %s\n", u)
		}
	}
	fmt.Fprintln(w, "\nsamples:")
	for _, s := range c.Samples {
		kind := "gauge"
		if s.Counter != nil {
			kind = fmt.Sprintf("counter%d", s.Counter.Bits)
		}
		fmt.Fprintf(w, "  %-34s {%s} = %g %s [%s]\n", s.Metric, s.LabelKey(), s.Value, s.Unit, kind)
	}
	fmt.Fprintf(w, "\ninterfaces: %d\n", len(c.Interfaces))
	for _, i := range c.Interfaces {
		fmt.Fprintf(w, "  %3d %-20s admin=%d oper=%d speed=%d alias=%q counters=%d\n", i.Index, i.Name, i.Admin, i.Oper, i.SpeedBps, i.Alias, len(i.Counters))
	}
}
