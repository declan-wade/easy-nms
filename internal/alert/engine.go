// Package alert evaluates alert rules against each poll result and trap, records state
// transitions as events, and sends notifications.
package alert

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/declan-wade/easy-nms/internal/events"
	"github.com/declan-wade/easy-nms/internal/store"
)

// DownAfter is the number of consecutive failed polls before a device is declared unreachable.
const DownAfter = 3

type Sample struct {
	Name   string
	Labels map[string]string
	Value  float64
}

type PollResult struct {
	Device        *store.Device
	Reachable     bool
	Error         string
	Rebooted      bool
	EngineChanged bool
	OldEngine     string
	NewEngine     string
	Interfaces    []*store.Interface
	Samples       []Sample
	TS            time.Time
}

type Trap struct {
	Device   *store.Device
	TrapOID  string
	Varbinds map[string]string
	TS       time.Time
}

type alertKey struct {
	rule    int64
	device  int64
	subject string
}

type Engine struct {
	st  *store.Store
	n   *Notifier
	bus *events.Bus
	log *slog.Logger

	mu       sync.Mutex
	rules    []*store.Rule
	patterns map[int64]*regexp.Regexp
	open     map[alertKey]*store.Alert
	pending  map[alertKey]time.Time
	missing  map[alertKey]int // consecutive polls in which an open threshold alert's sample was absent
	failures map[int64]int
	now      func() time.Time
}

func NewEngine(st *store.Store, n *Notifier, bus *events.Bus, log *slog.Logger) *Engine {
	return &Engine{st: st, n: n, bus: bus, log: log, now: time.Now,
		open: map[alertKey]*store.Alert{}, pending: map[alertKey]time.Time{}, missing: map[alertKey]int{}, failures: map[int64]int{}, patterns: map[int64]*regexp.Regexp{}}
}

// Load reads rules and open alerts from the database. Call at start and after rule changes.
func (e *Engine) Load(ctx context.Context) error {
	rules, err := e.st.ListRules(ctx)
	if err != nil {
		return err
	}
	open, err := e.st.ListAlerts(ctx, true, 0, 1000)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = rules
	e.patterns = map[int64]*regexp.Regexp{}
	for _, r := range rules {
		if r.Scope.IfPattern != "" {
			if re, err := regexp.Compile(r.Scope.IfPattern); err == nil {
				e.patterns[r.ID] = re
			}
		}
	}
	e.open = map[alertKey]*store.Alert{}
	for _, a := range open {
		e.open[alertKey{a.RuleID, a.DeviceID, a.Subject}] = a
	}
	return nil
}

func (e *Engine) inScope(r *store.Rule, d *store.Device) bool {
	if len(r.Scope.DeviceIDs) > 0 {
		ok := false
		for _, id := range r.Scope.DeviceIDs {
			if id == d.ID {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.Scope.Tags) > 0 {
		ok := false
		for _, t := range r.Scope.Tags {
			for _, dt := range d.Tags {
				if strings.EqualFold(t, dt) {
					ok = true
				}
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func compare(op string, a, b float64) bool {
	switch op {
	case ">":
		return a > b
	case ">=":
		return a >= b
	case "<":
		return a < b
	case "<=":
		return a <= b
	case "==":
		return a == b
	case "!=":
		return a != b
	}
	return false
}

// ValidOps lists comparison operators for threshold rules.
var ValidOps = []string{">", ">=", "<", "<=", "==", "!="}

// Evaluate processes one poll result.
func (e *Engine) Evaluate(ctx context.Context, res *PollResult) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d := res.Device
	if res.Reachable {
		e.failures[d.ID] = 0
	} else {
		e.failures[d.ID]++
	}
	for _, r := range e.rules {
		if !r.Enabled || !e.inScope(r, d) {
			// A rule that was disabled or no longer covers this device cannot clear its
			// own alerts, so close them here instead of leaving them open forever.
			if r.Kind != "trap" {
				e.resolveStale(ctx, r, d, nil, "no longer applies (rule disabled or out of scope)")
			}
			continue
		}
		switch r.Kind {
		case "builtin":
			e.evalBuiltin(ctx, r, res)
		case "threshold":
			if res.Reachable {
				e.evalThreshold(ctx, r, res)
			}
		}
	}
}

func (e *Engine) evalBuiltin(ctx context.Context, r *store.Rule, res *PollResult) {
	d := res.Device
	switch r.Builtin {
	case "device_down":
		k := alertKey{r.ID, d.ID, ""}
		if !res.Reachable && e.failures[d.ID] >= DownAfter {
			e.fire(ctx, r, d, k, float64(e.failures[d.ID]), fmt.Sprintf("%s is unreachable: %s", d.DisplayName(), res.Error))
		} else if res.Reachable {
			e.resolve(ctx, r, d, k, fmt.Sprintf("%s is reachable again", d.DisplayName()))
		}
	case "interface_down":
		if !res.Reachable {
			return
		}
		re := e.patterns[r.ID]
		seen := map[alertKey]bool{}
		for _, i := range res.Interfaces {
			if i.Removed {
				continue
			}
			if re != nil && !re.MatchString(i.Name) {
				continue
			}
			k := alertKey{r.ID, d.ID, "if:" + i.Name}
			seen[k] = true
			// ifOperStatus 2=down, 7=lowerLayerDown; admin 1=up.
			if i.AdminStatus == 1 && (i.OperStatus == 2 || i.OperStatus == 7) {
				e.fire(ctx, r, d, k, float64(i.OperStatus), fmt.Sprintf("Interface %s on %s is down (admin up)", i.Name, d.DisplayName()))
			} else if i.OperStatus == 1 || i.AdminStatus == 2 {
				e.resolve(ctx, r, d, k, fmt.Sprintf("Interface %s on %s is up", i.Name, d.DisplayName()))
			} else if i.OperStatus == 5 || i.OperStatus == 6 {
				// 5=dormant, 6=notPresent: no longer down in the sense this rule fires on.
				e.resolve(ctx, r, d, k, fmt.Sprintf("Interface %s on %s is no longer down", i.Name, d.DisplayName()))
			}
		}
		// Interfaces that were removed from the device, or no longer match the rule's
		// pattern, will never report "up" again, so close their alerts.
		e.resolveStale(ctx, r, d, seen, "interface removed or no longer matched by the rule")
	case "rebooted":
		k := alertKey{r.ID, d.ID, ""}
		if res.Rebooted {
			e.fire(ctx, r, d, k, 0, fmt.Sprintf("%s rebooted (uptime went backwards)", d.DisplayName()))
		} else if res.Reachable {
			e.resolve(ctx, r, d, k, "")
		}
	case "engine_changed":
		k := alertKey{r.ID, d.ID, ""}
		if res.EngineChanged {
			e.fire(ctx, r, d, k, 0, fmt.Sprintf("SNMPv3 engine ID of %s changed from %s to %s (device replaced or reset?)", d.DisplayName(), res.OldEngine, res.NewEngine))
		} else if res.Reachable {
			e.resolve(ctx, r, d, k, "")
		}
	}
}

func (e *Engine) evalThreshold(ctx context.Context, r *store.Rule, res *PollResult) {
	d := res.Device
	re := e.patterns[r.ID]
	seen := map[alertKey]bool{}
	for _, s := range res.Samples {
		if s.Name != r.Metric {
			continue
		}
		if re != nil {
			if n, ok := s.Labels["ifName"]; ok && !re.MatchString(n) {
				continue
			}
		}
		match := true
		for k, v := range r.Scope.Labels {
			if s.Labels[k] != v {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		subj := labelSubject(s.Labels)
		k := alertKey{r.ID, d.ID, subj}
		seen[k] = true
		if compare(r.Op, s.Value, r.Value) {
			since, ok := e.pending[k]
			if !ok {
				since = res.TS
				e.pending[k] = since
			}
			if res.TS.Sub(since) >= time.Duration(r.ForS)*time.Second {
				what := r.Metric
				if subj != "" {
					what += " (" + subj + ")"
				}
				e.fire(ctx, r, d, k, s.Value, fmt.Sprintf("%s on %s is %.4g (%s %g)", what, d.DisplayName(), s.Value, r.Op, r.Value))
			}
		} else {
			delete(e.pending, k)
			e.resolve(ctx, r, d, k, fmt.Sprintf("%s on %s is back to %.4g", r.Metric, d.DisplayName(), s.Value))
		}
	}
	_ = seen
	// An open alert whose sample stops being reported (sensor, disk or interface gone)
	// would otherwise stay open forever. Allow a few missed polls before closing it so a
	// single skipped rate sample does not cause a resolve/fire flap.
	for k := range seen {
		delete(e.missing, k)
	}
	for k := range e.open {
		if k.rule != r.ID || k.device != d.ID || seen[k] {
			continue
		}
		delete(e.pending, k)
		e.missing[k]++
		if e.missing[k] >= DownAfter {
			delete(e.missing, k)
			e.resolve(ctx, r, d, k, fmt.Sprintf("%s no longer reported (%s)", r.Metric, e.open[k].Message))
		}
	}
}

// resolveStale closes open alerts for rule r on device d whose key is not in keep.
func (e *Engine) resolveStale(ctx context.Context, r *store.Rule, d *store.Device, keep map[alertKey]bool, why string) {
	for k, a := range e.open {
		if k.rule != r.ID || k.device != d.ID || keep[k] {
			continue
		}
		delete(e.missing, k)
		e.resolve(ctx, r, d, k, fmt.Sprintf("%s: %s", a.Message, why))
	}
}

func labelSubject(l map[string]string) string {
	if n, ok := l["ifName"]; ok {
		return n
	}
	var parts []string
	for _, k := range []string{"storage", "sensor", "pool", "dataset", "disk", "ssid", "radio"} {
		if v, ok := l[k]; ok {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

func (e *Engine) fire(ctx context.Context, r *store.Rule, d *store.Device, k alertKey, value float64, msg string) {
	now := e.now()
	if a, ok := e.open[k]; ok {
		a.Value = value
		a.Message = msg // keep the shown text in step with the current value
		if a.State == "firing" && r.CooldownS > 0 && now.Unix()-a.LastNotifiedAt >= int64(r.CooldownS) {
			a.LastNotifiedAt = now.Unix()
			e.n.Dispatch(r.ChannelIDs, fmt.Sprintf("[STILL FIRING] %s: %s", r.Severity, msg))
		}
		_ = e.st.UpdateAlert(ctx, a)
		return
	}
	a := &store.Alert{RuleID: r.ID, DeviceID: d.ID, Subject: k.subject, State: "firing", Value: value, Message: msg, StartedAt: now.Unix(), LastNotifiedAt: now.Unix(),
		RuleName: r.Name, Severity: r.Severity, DeviceName: d.DisplayName()}
	if err := e.st.CreateAlert(ctx, a); err != nil {
		e.log.Error("create alert", "err", err)
		return
	}
	e.open[k] = a
	e.record(ctx, d.ID, r.Severity, "FIRING: "+msg, a)
	if e.n != nil {
		e.n.Dispatch(r.ChannelIDs, fmt.Sprintf("[FIRING] %s: %s", r.Severity, msg))
	}
}

func (e *Engine) resolve(ctx context.Context, r *store.Rule, d *store.Device, k alertKey, msg string) {
	a, ok := e.open[k]
	if !ok {
		return
	}
	delete(e.open, k)
	a.State = "resolved"
	a.ResolvedAt = e.now().Unix()
	_ = e.st.UpdateAlert(ctx, a)
	if msg == "" {
		msg = a.Message
	}
	e.record(ctx, d.ID, "info", "RESOLVED: "+msg, a)
	if e.n != nil {
		e.n.Dispatch(r.ChannelIDs, fmt.Sprintf("[RESOLVED] %s", msg))
	}
}

func (e *Engine) record(ctx context.Context, deviceID int64, sev, msg string, a *store.Alert) {
	data, _ := json.Marshal(map[string]any{"alert_id": a.ID, "rule_id": a.RuleID, "subject": a.Subject})
	id := deviceID
	ev := &store.Event{DeviceID: &id, Kind: "alert", Severity: sev, Message: msg, Data: string(data)}
	_ = e.st.AddEvent(ctx, ev)
	if e.bus != nil {
		e.bus.Publish(events.Message{Type: "alert", Data: a})
		e.bus.Publish(events.Message{Type: "event", Data: ev})
	}
}

// HandleTrap records a trap as an event and fires any trap rules matching its OID.
// Trap alerts stay open until resolved by a user.
func (e *Engine) HandleTrap(ctx context.Context, t *Trap) {
	vb, _ := json.Marshal(map[string]any{"trap_oid": t.TrapOID, "varbinds": t.Varbinds})
	var devID *int64
	name := "unknown device"
	if t.Device != nil {
		id := t.Device.ID
		devID = &id
		name = t.Device.DisplayName()
	}
	ev := &store.Event{TS: t.TS.Unix(), DeviceID: devID, Kind: "trap", Severity: "info", Message: fmt.Sprintf("Trap %s from %s", t.TrapOID, name), Data: string(vb)}
	_ = e.st.AddEvent(ctx, ev)
	if e.bus != nil {
		e.bus.Publish(events.Message{Type: "event", Data: ev})
	}
	if t.Device == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.rules {
		if r.Kind != "trap" || !r.Enabled || !e.inScope(r, t.Device) {
			continue
		}
		if strings.TrimPrefix(r.TrapOID, ".") != t.TrapOID {
			continue
		}
		subj := t.TrapOID
		// linkDown/linkUp carry ifIndex; include it so each port gets its own alert.
		for oid, v := range t.Varbinds {
			if strings.HasPrefix(oid, "1.3.6.1.2.1.2.2.1.1.") {
				subj += " ifIndex " + v
			}
		}
		e.fire(ctx, r, t.Device, alertKey{r.ID, t.Device.ID, subj}, 0, fmt.Sprintf("%s received from %s", r.Name, name))
	}
}

// Acknowledge marks an open alert acknowledged; it stops re-notification but stays open.
func (e *Engine) Acknowledge(ctx context.Context, id int64, user string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range e.open {
		if a.ID == id {
			a.State = "acknowledged"
			a.AckedBy = user
			if err := e.st.UpdateAlert(ctx, a); err != nil {
				return err
			}
			e.record(ctx, a.DeviceID, "info", fmt.Sprintf("Acknowledged by %s: %s", user, a.Message), a)
			return nil
		}
	}
	return store.ErrNotFound
}

// Resolve closes an open alert by hand (used for trap alerts).
func (e *Engine) Resolve(ctx context.Context, id int64, user string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, a := range e.open {
		if a.ID == id {
			delete(e.open, k)
			a.State = "resolved"
			a.ResolvedAt = e.now().Unix()
			if err := e.st.UpdateAlert(ctx, a); err != nil {
				return err
			}
			e.record(ctx, a.DeviceID, "info", fmt.Sprintf("Resolved by %s: %s", user, a.Message), a)
			return nil
		}
	}
	return store.ErrNotFound
}

// ForgetDevice clears in-memory state for a deleted device.
func (e *Engine) ForgetDevice(id int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.failures, id)
	for k := range e.open {
		if k.device == id {
			delete(e.open, k)
		}
	}
	for k := range e.pending {
		if k.device == id {
			delete(e.pending, k)
		}
	}
	for k := range e.missing {
		if k.device == id {
			delete(e.missing, k)
		}
	}
}

// ResolveDevice closes a device's open poll-based alerts, for example when the device is
// disabled and will no longer be polled. Trap alerts stay open until a user resolves them.
func (e *Engine) ResolveDevice(ctx context.Context, d *store.Device, why string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.failures, d.ID)
	for _, r := range e.rules {
		if r.Kind == "trap" {
			continue
		}
		e.resolveStale(ctx, r, d, nil, why)
	}
	for k := range e.pending {
		if k.device == d.ID {
			delete(e.pending, k)
		}
	}
}
