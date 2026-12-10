package alert

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/declan-wade/easy-nms/internal/secret"
	"github.com/declan-wade/easy-nms/internal/store"
)

type sent struct {
	mu   sync.Mutex
	msgs []string
}

func setup(t *testing.T) (*Engine, *store.Store, *store.Device, *sent) {
	t.Helper()
	st, err := store.OpenPath(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, _ := secret.New("test key")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := NewNotifier(st, box, log)
	s := &sent{}
	n.send = func(url, msg string) error { s.mu.Lock(); s.msgs = append(s.msgs, msg); s.mu.Unlock(); return nil }
	ctx := context.Background()
	u, _ := box.Seal("generic+https://example.invalid/hook")
	ch := &store.Channel{Name: "test", URLEnc: u, Enabled: true}
	if err := st.SaveChannel(ctx, ch); err != nil {
		t.Fatal(err)
	}
	rules, _ := st.ListRules(ctx)
	for _, r := range rules {
		r.ChannelIDs = []int64{ch.ID}
		st.SaveRule(ctx, r)
	}
	st.SaveRule(ctx, &store.Rule{Name: "CPU high", Kind: "threshold", Metric: "cpu_percent", Op: ">", Value: 90, ForS: 120, Severity: "warning", ChannelIDs: []int64{ch.ID}, Enabled: true})
	d := &store.Device{Host: "10.0.0.1", Name: "sw1"}
	if err := st.CreateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(st, n, nil, log)
	if err := e.Load(ctx); err != nil {
		t.Fatal(err)
	}
	return e, st, d, s
}

func openAlerts(t *testing.T, st *store.Store) []*store.Alert {
	a, err := st.ListAlerts(context.Background(), true, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestDeviceDownAfterThreeFailures(t *testing.T) {
	e, st, d, _ := setup(t)
	ctx := context.Background()
	now := time.Now()
	for i := 0; i < 2; i++ {
		e.Evaluate(ctx, &PollResult{Device: d, Reachable: false, Error: "timeout", TS: now})
	}
	if len(openAlerts(t, st)) != 0 {
		t.Fatal("should not fire before 3 failures")
	}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: false, Error: "timeout", TS: now})
	a := openAlerts(t, st)
	if len(a) != 1 || a[0].RuleName != "Device unreachable" {
		t.Fatalf("got %+v", a)
	}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, TS: now})
	if len(openAlerts(t, st)) != 0 {
		t.Fatal("should resolve when reachable")
	}
}

func TestThresholdForDuration(t *testing.T) {
	e, st, d, _ := setup(t)
	ctx := context.Background()
	t0 := time.Now()
	hot := []Sample{{Name: "cpu_percent", Value: 95}}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Samples: hot, TS: t0})
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Samples: hot, TS: t0.Add(60 * time.Second)})
	if len(openAlerts(t, st)) != 0 {
		t.Fatal("fired before for_s elapsed")
	}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Samples: hot, TS: t0.Add(120 * time.Second)})
	if len(openAlerts(t, st)) != 1 {
		t.Fatal("should fire after for_s")
	}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Samples: []Sample{{Name: "cpu_percent", Value: 10}}, TS: t0.Add(180 * time.Second)})
	if len(openAlerts(t, st)) != 0 {
		t.Fatal("should resolve")
	}
}

func TestInterfaceDownAndTrap(t *testing.T) {
	e, st, d, s := setup(t)
	ctx := context.Background()
	ifs := []*store.Interface{{IfIndex: 1, Name: "eth0", AdminStatus: 1, OperStatus: 2}, {IfIndex: 2, Name: "eth1", AdminStatus: 2, OperStatus: 2}}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Interfaces: ifs, TS: time.Now()})
	a := openAlerts(t, st)
	if len(a) != 1 || a[0].Subject != "if:eth0" {
		t.Fatalf("got %+v", a)
	}
	e.HandleTrap(ctx, &Trap{Device: d, TrapOID: "1.3.6.1.6.3.1.1.5.3", Varbinds: map[string]string{"1.3.6.1.2.1.2.2.1.1.5": "5"}, TS: time.Now()})
	if len(openAlerts(t, st)) != 2 {
		t.Fatal("linkDown trap should fire")
	}
	ev, _ := st.ListEvents(ctx, d.ID, "trap", 10)
	if len(ev) != 1 {
		t.Fatal("trap should be stored as event")
	}
	time.Sleep(50 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.msgs) != 2 {
		t.Fatalf("notifications: %v", s.msgs)
	}
}

func TestThresholdMessageTracksValue(t *testing.T) {
	e, st, d, _ := setup(t)
	ctx := context.Background()
	t0 := time.Now()
	for i, v := range []float64{95, 95, 95, 97} {
		e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Samples: []Sample{{Name: "cpu_percent", Value: v}}, TS: t0.Add(time.Duration(i) * 60 * time.Second)})
	}
	a := openAlerts(t, st)
	if len(a) != 1 || a[0].Value != 97 || a[0].Message != "cpu_percent on sw1 is 97 (> 90)" {
		t.Fatalf("got %+v", a)
	}
}

func TestThresholdResolvesWhenSampleDisappears(t *testing.T) {
	e, st, d, _ := setup(t)
	ctx := context.Background()
	t0 := time.Now()
	hot := []Sample{{Name: "cpu_percent", Value: 95}}
	for i := 0; i < 3; i++ {
		e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Samples: hot, TS: t0.Add(time.Duration(i) * 60 * time.Second)})
	}
	if len(openAlerts(t, st)) != 1 {
		t.Fatal("should fire")
	}
	for i := 0; i < DownAfter-1; i++ {
		e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, TS: t0.Add(time.Duration(3+i) * 60 * time.Second)})
	}
	if len(openAlerts(t, st)) != 1 {
		t.Fatal("should tolerate a few missed samples")
	}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, TS: t0.Add(10 * 60 * time.Second)})
	if len(openAlerts(t, st)) != 0 {
		t.Fatal("should resolve once the sample has been gone for DownAfter polls")
	}
}

func TestInterfaceAlertResolvesWhenRemoved(t *testing.T) {
	e, st, d, _ := setup(t)
	ctx := context.Background()
	down := []*store.Interface{{IfIndex: 1, Name: "eth0", AdminStatus: 1, OperStatus: 2}}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Interfaces: down, TS: time.Now()})
	if len(openAlerts(t, st)) != 1 {
		t.Fatal("should fire")
	}
	gone := []*store.Interface{{IfIndex: 1, Name: "eth0", AdminStatus: 1, OperStatus: 2, Removed: true}}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Interfaces: gone, TS: time.Now()})
	if len(openAlerts(t, st)) != 0 {
		t.Fatal("removed interface should resolve its alert")
	}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Interfaces: down, TS: time.Now()})
	notPresent := []*store.Interface{{IfIndex: 1, Name: "eth0", AdminStatus: 1, OperStatus: 6}}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Interfaces: notPresent, TS: time.Now()})
	if len(openAlerts(t, st)) != 0 {
		t.Fatal("notPresent interface should resolve its alert")
	}
}

func TestDisabledRuleResolvesAlerts(t *testing.T) {
	e, st, d, _ := setup(t)
	ctx := context.Background()
	down := []*store.Interface{{IfIndex: 1, Name: "eth0", AdminStatus: 1, OperStatus: 2}}
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Interfaces: down, TS: time.Now()})
	a := openAlerts(t, st)
	if len(a) != 1 {
		t.Fatal("should fire")
	}
	r, _ := st.GetRule(ctx, a[0].RuleID)
	r.Enabled = false
	st.SaveRule(ctx, r)
	e.Load(ctx)
	e.Evaluate(ctx, &PollResult{Device: d, Reachable: true, Interfaces: down, TS: time.Now()})
	if len(openAlerts(t, st)) != 0 {
		t.Fatal("disabled rule should resolve its alerts")
	}
}

func TestResolveDevice(t *testing.T) {
	e, st, d, _ := setup(t)
	ctx := context.Background()
	for i := 0; i < DownAfter; i++ {
		e.Evaluate(ctx, &PollResult{Device: d, Reachable: false, Error: "timeout", TS: time.Now()})
	}
	if len(openAlerts(t, st)) != 1 {
		t.Fatal("should fire")
	}
	e.ResolveDevice(ctx, d, "device disabled")
	if len(openAlerts(t, st)) != 0 {
		t.Fatal("disabling a device should resolve its alerts")
	}
}
