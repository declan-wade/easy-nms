package profile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/declan-wade/easy-nms/internal/snmpc"
)

func load(t *testing.T, path string) *snmpc.WalkFile {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w, err := snmpc.ParseWalk(f)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return w
}

func sampleMap(rep *CheckReport) map[string][]Sample {
	m := map[string][]Sample{}
	for _, s := range rep.Samples {
		m[s.Metric] = append(m[s.Metric], s)
	}
	return m
}

func TestBuiltinsLoad(t *testing.T) {
	r, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"generic", "net-snmp", "ubiquiti-unifi", "ubiquiti-unifi-ap", "truenas-scale"} {
		if _, ok := r.Raw(n); !ok {
			t.Errorf("missing builtin %s", n)
		}
	}
}

func TestSyntheticLinux(t *testing.T) {
	r, _ := Load("")
	rep, err := r.Check(load(t, "testdata/synthetic/linux.walk"), "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Profile != "net-snmp" {
		t.Fatalf("profile %s", rep.Profile)
	}
	m := sampleMap(rep)
	if v := m["cpu_percent"]; len(v) != 1 || v[0].Value != 20 {
		t.Errorf("cpu_percent %+v", v)
	}
	if len(m["cpu_core_percent"]) != 0 {
		t.Errorf("drop_rows should drop per-core samples")
	}
	if v := m["storage_used_bytes"]; len(v) != 2 {
		t.Errorf("storage should skip /run: %+v", v)
	} else if v[0].Value != 4000000*1024 {
		t.Errorf("multiply_by_column: %v", v[0].Value)
	}
	if v := m["mem_total_bytes"]; len(v) != 1 || v[0].Value != 8000000*1024 {
		t.Errorf("mem_total %+v", v)
	}
	if v := m["load1"]; len(v) != 1 || v[0].Value != 0.5 {
		t.Errorf("load1 %+v", v)
	}
	if v := m["temperature_celsius"]; len(v) != 1 || v[0].Value != 45 || v[0].Labels["sensor"] != "coretemp" {
		t.Errorf("temp %+v", v)
	}
	if v := m["cpu_idle_ticks"]; len(v) != 1 || v[0].Counter == nil || v[0].Counter.Bits != 32 {
		t.Errorf("counter %+v", v)
	}
	if len(rep.Interfaces) != 2 {
		t.Fatalf("interfaces %d", len(rep.Interfaces))
	}
	eth := rep.Interfaces[1]
	if eth.Name != "eth0" || eth.Alias != "uplink" || eth.SpeedBps != 10_000_000_000 || eth.MAC != "00:11:22:33:44:55" {
		t.Errorf("eth0 %+v", eth)
	}
	if c := eth.Counters["in_octets"]; c.Bits != 64 || c.Value != 123456789012 {
		t.Errorf("HC counter should win: %+v", c)
	}
	if c := eth.Counters["in_errors"]; c.Bits != 32 || c.Value != 3 {
		t.Errorf("errors %+v", c)
	}
}

func TestSyntheticUnifiAP(t *testing.T) {
	r, _ := Load("")
	rep, err := r.Check(load(t, "testdata/synthetic/unifi-ap.walk"), "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Profile != "ubiquiti-unifi-ap" {
		t.Fatalf("profile %s", rep.Profile)
	}
	m := sampleMap(rep)
	if v := m["wifi_clients_total"]; len(v) != 1 || v[0].Value != 12 {
		t.Errorf("clients %+v", v)
	}
	if rep.Info["model"] != "U6+" || rep.Info["firmware"] != "6.6.77" {
		t.Errorf("info %+v", rep.Info)
	}
	if len(m["cpu_percent"]) != 1 {
		t.Errorf("inherited cpu missing")
	}
}

func TestSyntheticTrueNAS(t *testing.T) {
	r, _ := Load("")
	rep, err := r.Check(load(t, "testdata/synthetic/truenas.walk"), "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Profile != "truenas-scale" {
		t.Fatalf("profile %s", rep.Profile)
	}
	m := sampleMap(rep)
	if v := m["zpool_used_bytes"]; len(v) != 1 || v[0].Value != 400000*4096 || v[0].Labels["pool"] != "tank" {
		t.Errorf("zpool %+v", v)
	}
	if v := m["dataset_used_bytes"]; len(v) != 1 {
		t.Errorf("dataset filter: %+v", v)
	}
	if v := m["disk_temperature_celsius"]; len(v) != 1 || v[0].Value != 38 {
		t.Errorf("disk temp %+v", v)
	}
}

func TestUserOverride(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "net-snmp.yaml"), []byte("name: net-snmp\nextends: generic\npriority: 10\nmatch:\n  sys_object_id: [1.3.6.1.4.1.8072.3.2.10]\ndisable: [cpu]\n"), 0o644)
	r, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := r.Raw("net-snmp")
	if p.Source != "user" {
		t.Fatal("user profile should override builtin")
	}
	for _, tb := range r.Get("net-snmp").Tables {
		if tb.Name == "cpu" {
			t.Fatal("disable should remove inherited table")
		}
	}
}

// TestRealWalks runs every capture in testdata/walks against its expectations.
func TestRealWalks(t *testing.T) {
	r, _ := Load("")
	files, _ := filepath.Glob("testdata/walks/*.walk")
	if len(files) == 0 {
		t.Skip("no real walks yet; see testdata/walks/README.md")
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			var exp struct {
				Profile string   `yaml:"profile"`
				Require []string `yaml:"require"`
			}
			b, err := os.ReadFile(strings.TrimSuffix(f, ".walk") + ".expect.yaml")
			if err != nil {
				t.Fatalf("missing expect file: %v", err)
			}
			if err := yaml.Unmarshal(b, &exp); err != nil {
				t.Fatal(err)
			}
			rep, err := r.Check(load(t, f), "")
			if err != nil {
				t.Fatal(err)
			}
			if exp.Profile != "" && rep.Profile != exp.Profile {
				t.Errorf("selected profile %s, want %s", rep.Profile, exp.Profile)
			}
			m := sampleMap(rep)
			for _, req := range exp.Require {
				if len(m[req]) == 0 {
					t.Errorf("required metric %s produced no samples", req)
				}
			}
		})
	}
}
