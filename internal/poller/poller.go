// Package poller schedules and runs SNMP polls, turns counters into rates, writes metrics,
// keeps latest values in the database and hands results to the alert engine.
package poller

import (
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/declan-wade/easy-nms/internal/alert"
	"github.com/declan-wade/easy-nms/internal/events"
	"github.com/declan-wade/easy-nms/internal/metrics"
	"github.com/declan-wade/easy-nms/internal/ping"
	"github.com/declan-wade/easy-nms/internal/profile"
	"github.com/declan-wade/easy-nms/internal/secret"
	"github.com/declan-wade/easy-nms/internal/snmpc"
	"github.com/declan-wade/easy-nms/internal/store"
)

type Options struct {
	Interval       time.Duration
	Workers        int
	InventoryEvery time.Duration
}

type devState struct {
	next       time.Time
	running    bool
	lastUptime uint64
	engineID   string
	ifaceCount int
}

type Poller struct {
	st     *store.Store
	box    *secret.Box
	reg    *profile.Registry
	vm     *metrics.Client
	alerts *alert.Engine
	bus    *events.Bus
	pinger *ping.Pinger
	log    *slog.Logger
	opt    Options
	rates  *RateCalc

	mu     sync.Mutex
	states map[int64]*devState
	sem    chan struct{}
	wake   chan struct{}
}

func New(st *store.Store, box *secret.Box, reg *profile.Registry, vm *metrics.Client, alerts *alert.Engine, bus *events.Bus, pinger *ping.Pinger, log *slog.Logger, opt Options) *Poller {
	if opt.Interval <= 0 {
		opt.Interval = time.Minute
	}
	if opt.Workers <= 0 {
		opt.Workers = 256
	}
	return &Poller{st: st, box: box, reg: reg, vm: vm, alerts: alerts, bus: bus, pinger: pinger, log: log, opt: opt,
		rates: NewRateCalc(), states: map[int64]*devState{}, sem: make(chan struct{}, opt.Workers), wake: make(chan struct{}, 1)}
}

// Registry exposes the profile registry.
func (p *Poller) Registry() *profile.Registry { return p.reg }

func (p *Poller) interval(d *store.Device) time.Duration {
	if d.PollIntervalS > 0 {
		return time.Duration(d.PollIntervalS) * time.Second
	}
	return p.opt.Interval
}

// jitter spreads first polls evenly across the interval by hashing the device ID.
func jitter(id int64, iv time.Duration) time.Duration {
	h := fnv.New32a()
	h.Write([]byte(strconv.FormatInt(id, 10)))
	return time.Duration(uint64(h.Sum32()) % uint64(iv))
}

// Run schedules polls until ctx is done.
func (p *Poller) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-p.wake:
		}
		devs, err := p.st.ListDevices(ctx)
		if err != nil {
			p.log.Error("list devices", "err", err)
			continue
		}
		now := time.Now()
		p.mu.Lock()
		alive := map[int64]bool{}
		for _, d := range devs {
			alive[d.ID] = true
			if d.Disabled {
				continue
			}
			s, ok := p.states[d.ID]
			if !ok {
				s = &devState{next: now.Add(jitter(d.ID, p.interval(d))), lastUptime: uint64(d.UptimeS) * 100, engineID: d.EngineID}
				if d.LastPollAt == 0 {
					s.next = now // never polled: poll straight away
				}
				p.states[d.ID] = s
			}
			if s.running || now.Before(s.next) {
				continue
			}
			s.running = true
			s.next = now.Add(p.interval(d))
			dev := d
			go func() {
				p.sem <- struct{}{}
				defer func() { <-p.sem }()
				p.PollDevice(ctx, dev)
				p.mu.Lock()
				if st, ok := p.states[dev.ID]; ok {
					st.running = false
				}
				p.mu.Unlock()
			}()
		}
		for id := range p.states {
			if !alive[id] {
				delete(p.states, id)
				p.rates.Forget(fmt.Sprintf("%d/", id))
			}
		}
		p.mu.Unlock()
	}
}

// PollNow schedules an immediate poll of a device (and inventory if force is true).
func (p *Poller) PollNow(id int64, inventory bool) {
	p.mu.Lock()
	if s, ok := p.states[id]; ok {
		s.next = time.Time{}
	}
	p.mu.Unlock()
	if inventory {
		ctx := context.Background()
		if d, err := p.st.GetDevice(ctx, id); err == nil {
			d.LastInventoryAt = 0
			_ = p.st.UpdateDeviceIdentity(ctx, d)
		}
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Dial opens an SNMP session to a device using its credential set.
func (p *Poller) Dial(ctx context.Context, d *store.Device) (*snmpc.Client, *store.Credential, error) {
	if d.CredentialID == nil {
		return nil, nil, fmt.Errorf("no credential set assigned")
	}
	c, err := p.st.GetCredential(ctx, *d.CredentialID)
	if err != nil {
		return nil, nil, fmt.Errorf("credential set: %w", err)
	}
	params, err := Params(p.box, c, d.Host, d.Port)
	if err != nil {
		return nil, nil, err
	}
	cl, err := snmpc.Dial(params)
	return cl, c, err
}

// Inventory identifies the device, picks its profile and syncs its interface list.
func (p *Poller) Inventory(ctx context.Context, d *store.Device, src snmpc.Source) error {
	sys, err := profile.ReadSystem(src)
	if err != nil {
		return err
	}
	prev := d.Profile
	d.SysName, d.SysDescr, d.SysObjectID, d.SysLocation, d.SysContact = sys.Name, sys.Descr, sys.ObjectID, sys.Location, sys.Contact
	d.Profile = p.reg.Select(sys.ObjectID, sys.Descr, profile.WalkProbe(src))
	d.LastInventoryAt = time.Now().Unix()
	res, err := profile.Collect(src, p.reg.Get(d.Profile))
	if err != nil {
		return err
	}
	if s := res.Info["serial"]; s != "" {
		d.Serial = s
	}
	if err := p.st.UpdateDeviceIdentity(ctx, d); err != nil {
		return err
	}
	if prev != "" && prev != d.Profile {
		p.event(ctx, d, "info", fmt.Sprintf("Profile changed from %s to %s", prev, d.Profile))
	}
	if dup, _ := p.st.FindDuplicate(ctx, d.ID, d.SysName, d.Serial); dup != nil {
		p.event(ctx, d, "warning", fmt.Sprintf("Possible duplicate of %s (%s): same sysName and serial", dup.DisplayName(), dup.Host))
	}
	ifs := make([]*store.Interface, 0, len(res.Interfaces))
	for _, i := range res.Interfaces {
		ifs = append(ifs, &store.Interface{IfIndex: i.Index, Name: i.Name, Descr: i.Descr, Alias: i.Alias, IfType: i.Type, SpeedBps: i.SpeedBps, MAC: i.MAC, AdminStatus: i.Admin, OperStatus: i.Oper})
	}
	added, err := p.st.SyncInterfaces(ctx, d.ID, ifs)
	if err != nil {
		return err
	}
	if added > 0 && prev != "" {
		p.event(ctx, d, "info", fmt.Sprintf("%d new interface(s) found", added))
	}
	return nil
}

func (p *Poller) event(ctx context.Context, d *store.Device, sev, msg string) {
	id := d.ID
	ev := &store.Event{DeviceID: &id, Kind: "device", Severity: sev, Message: msg}
	_ = p.st.AddEvent(ctx, ev)
	p.bus.Publish(events.Message{Type: "event", Data: ev})
}

// PollDevice runs one complete poll.
func (p *Poller) PollDevice(ctx context.Context, d *store.Device) {
	start := time.Now()
	res := &alert.PollResult{Device: d, TS: start}

	var pingMs float64 = -1
	var pingWG sync.WaitGroup
	if p.pinger != nil {
		pingWG.Add(1)
		go func() {
			defer pingWG.Done()
			if ms, err := p.pinger.Ping(d.Host); err == nil {
				pingMs = ms
			}
		}()
	}

	result, pollErr := p.collect(ctx, d)
	pingWG.Wait()
	d.PingMs = pingMs
	d.LastPollAt = start.Unix()
	d.LastPollMs = time.Since(start).Milliseconds()

	labels := map[string]string{"device": d.DisplayName(), "device_id": strconv.FormatInt(d.ID, 10)}
	points := []metrics.Point{{Name: "ping_ms", Labels: labels, Value: pingMs, TS: start}}

	if pollErr != nil {
		d.Status = "down"
		d.LastError = pollErr.Error()
		res.Reachable = false
		res.Error = d.LastError
		points = append(points, metrics.Point{Name: "up", Labels: labels, Value: 0, TS: start})
	} else {
		d.Status = "up"
		d.LastError = ""
		res.Reachable = true
		p.applyResult(ctx, d, result, labels, start, res, &points)
		points = append(points, metrics.Point{Name: "up", Labels: labels, Value: 1, TS: start})
	}
	points = append(points, metrics.Point{Name: "poll_duration_ms", Labels: labels, Value: float64(d.LastPollMs), TS: start})
	if pingMs >= 0 {
		res.Samples = append(res.Samples, alert.Sample{Name: "ping_ms", Value: pingMs})
	}
	if p.vm != nil {
		p.vm.Write(points)
	}
	if err := p.st.UpdateDevicePoll(ctx, d); err != nil {
		p.log.Error("save poll", "device", d.Host, "err", err)
	}
	if p.alerts != nil {
		p.alerts.Evaluate(ctx, res)
	}
	p.bus.Publish(events.Message{Type: "device", Data: d})
}

type collected struct {
	res      *profile.Result
	engineID string
}

func (p *Poller) collect(ctx context.Context, d *store.Device) (*collected, error) {
	cl, _, err := p.Dial(ctx, d)
	if err != nil {
		return nil, err
	}
	defer cl.Close()
	if d.Profile == "" || p.opt.InventoryEvery > 0 && time.Since(time.Unix(d.LastInventoryAt, 0)) > p.opt.InventoryEvery {
		if err := p.Inventory(ctx, d, cl); err != nil {
			return nil, err
		}
	}
	r, err := profile.Collect(cl, p.reg.Get(d.Profile))
	if err != nil {
		return nil, err
	}
	return &collected{res: r, engineID: cl.EngineID()}, nil
}

func (p *Poller) applyResult(ctx context.Context, d *store.Device, c *collected, labels map[string]string, ts time.Time, res *alert.PollResult, points *[]metrics.Point) {
	r := c.res
	prefix := fmt.Sprintf("%d/", d.ID)

	p.mu.Lock()
	st := p.states[d.ID]
	if st == nil {
		st = &devState{}
		p.states[d.ID] = st
	}
	// Reboot: uptime went backwards (ignore sysUpTime's 497-day wrap, where the old value is near 2^32).
	if st.lastUptime > 0 && r.System.UptimeTicks < st.lastUptime && st.lastUptime < 4_200_000_000 {
		res.Rebooted = true
	}
	st.lastUptime = r.System.UptimeTicks
	if c.engineID != "" {
		if st.engineID != "" && st.engineID != c.engineID {
			res.EngineChanged, res.OldEngine, res.NewEngine = true, st.engineID, c.engineID
		}
		st.engineID = c.engineID
	}
	newIfCount := len(r.Interfaces)
	ifChanged := st.ifaceCount != 0 && st.ifaceCount != newIfCount
	st.ifaceCount = newIfCount
	p.mu.Unlock()

	if res.Rebooted {
		p.rates.Forget(prefix)
	}
	d.UptimeS = int64(r.System.UptimeTicks / 100)
	d.EngineID = c.engineID
	if r.System.Name != "" && r.System.Name != d.SysName {
		d.SysName = r.System.Name
	}
	*points = append(*points, metrics.Point{Name: "uptime_seconds", Labels: labels, Value: float64(d.UptimeS), TS: ts})
	res.Samples = append(res.Samples, alert.Sample{Name: "uptime_seconds", Value: float64(d.UptimeS)})

	// Profile samples.
	latest := make([]store.Latest, 0, len(r.Samples)+len(r.Info))
	for _, s := range r.Samples {
		l := merge(labels, s.Labels)
		if s.Counter != nil {
			*points = append(*points, metrics.Point{Name: s.Metric + "_total", Labels: l, Value: s.Value, TS: ts})
			key := prefix + s.Metric + "|" + s.LabelKey()
			rate, ok := p.rates.Rate(key, *s.Counter, ts)
			if !ok {
				continue
			}
			name := s.Metric + "_per_sec"
			*points = append(*points, metrics.Point{Name: name, Labels: l, Value: rate, TS: ts})
			res.Samples = append(res.Samples, alert.Sample{Name: name, Labels: s.Labels, Value: rate})
			latest = append(latest, store.Latest{Metric: name, Labels: s.LabelKey(), Value: rate, Unit: s.Unit + "/s", UpdatedAt: ts.Unix()})
			continue
		}
		*points = append(*points, metrics.Point{Name: s.Metric, Labels: l, Value: s.Value, TS: ts})
		res.Samples = append(res.Samples, alert.Sample{Name: s.Metric, Labels: s.Labels, Value: s.Value})
		latest = append(latest, store.Latest{Metric: s.Metric, Labels: s.LabelKey(), Value: s.Value, Unit: s.Unit, UpdatedAt: ts.Unix()})
	}
	// Derived percentages that most people want to alert on.
	latest, res.Samples, *points = derive(latest, res.Samples, *points, labels, ts)
	for k, v := range r.Info {
		latest = append(latest, store.Latest{Metric: "info_" + k, Labels: v, Value: 1, UpdatedAt: ts.Unix()})
	}
	if err := p.st.ReplaceLatest(ctx, d.ID, latest); err != nil {
		p.log.Error("save latest", "device", d.Host, "err", err)
	}

	// Interfaces.
	ifs := make([]*store.Interface, 0, len(r.Interfaces))
	for _, i := range r.Interfaces {
		si := &store.Interface{IfIndex: i.Index, Name: i.Name, Alias: i.Alias, SpeedBps: i.SpeedBps, AdminStatus: i.Admin, OperStatus: i.Oper}
		il := merge(labels, map[string]string{"ifName": i.Name, "ifIndex": strconv.Itoa(i.Index), "ifAlias": i.Alias})
		al := map[string]string{"ifName": i.Name}
		*points = append(*points,
			metrics.Point{Name: "if_oper_status", Labels: il, Value: float64(i.Oper), TS: ts},
			metrics.Point{Name: "if_admin_status", Labels: il, Value: float64(i.Admin), TS: ts},
			metrics.Point{Name: "if_speed_bps", Labels: il, Value: float64(i.SpeedBps), TS: ts},
		)
		for name, cnt := range i.Counters {
			*points = append(*points, metrics.Point{Name: "if_" + name + "_total", Labels: il, Value: float64(cnt.Value), TS: ts})
			rate, ok := p.rates.Rate(fmt.Sprintf("%sif%d|%s", prefix, i.Index, name), cnt, ts)
			if !ok {
				continue
			}
			var metric string
			v := rate
			switch name {
			case "in_octets":
				metric, v = "if_in_bps", rate*8
				si.InBps = v
			case "out_octets":
				metric, v = "if_out_bps", rate*8
				si.OutBps = v
			case "in_errors":
				metric = "if_in_errors_per_sec"
				si.InErrorsPS = v
			case "out_errors":
				metric = "if_out_errors_per_sec"
				si.OutErrorsPS = v
			default:
				metric = "if_" + name + "_per_sec"
			}
			*points = append(*points, metrics.Point{Name: metric, Labels: il, Value: v, TS: ts})
			res.Samples = append(res.Samples, alert.Sample{Name: metric, Labels: al, Value: v})
		}
		if i.SpeedBps > 0 {
			for _, dir := range []struct {
				name string
				bps  float64
			}{{"if_in_util_percent", si.InBps}, {"if_out_util_percent", si.OutBps}} {
				u := dir.bps / float64(i.SpeedBps) * 100
				*points = append(*points, metrics.Point{Name: dir.name, Labels: il, Value: u, TS: ts})
				res.Samples = append(res.Samples, alert.Sample{Name: dir.name, Labels: al, Value: u})
			}
		}
		ifs = append(ifs, si)
	}
	if err := p.st.UpdateInterfaceLatest(ctx, d.ID, ifs); err != nil {
		p.log.Error("save interfaces", "device", d.Host, "err", err)
	}
	if ifChanged {
		// Interface count changed: refresh inventory on the next poll so new ports appear.
		d.LastInventoryAt = 0
		_ = p.st.UpdateDeviceIdentity(ctx, d)
	}
	stored, _ := p.st.ListInterfaces(ctx, d.ID)
	res.Interfaces = stored
}

func merge(a, b map[string]string) map[string]string {
	out := make(map[string]string, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// derive adds mem_used_percent, storage_used_percent and the like from raw values.
func derive(latest []store.Latest, samples []alert.Sample, points []metrics.Point, labels map[string]string, ts time.Time) ([]store.Latest, []alert.Sample, []metrics.Point) {
	val := map[string]float64{}
	for _, s := range samples {
		if len(s.Labels) == 0 {
			val[s.Name] = s.Value
		}
	}
	add := func(name string, l map[string]string, v float64) {
		points = append(points, metrics.Point{Name: name, Labels: merge(labels, l), Value: v, TS: ts})
		samples = append(samples, alert.Sample{Name: name, Labels: l, Value: v})
		latest = append(latest, store.Latest{Metric: name, Labels: profile.LabelString(l), Value: v, Unit: "percent", UpdatedAt: ts.Unix()})
	}
	if tot, ok := val["mem_total_bytes"]; ok && tot > 0 {
		avail := val["mem_avail_bytes"] + val["mem_buffer_bytes"] + val["mem_cached_bytes"]
		add("mem_used_percent", nil, (tot-avail)/tot*100)
	}
	if _, ok := val["cpu_percent"]; !ok {
		// No HOST-RESOURCES CPU: fall back to UCD raw ticks if rates are available.
		idle, ok1 := val["cpu_idle_ticks_per_sec"]
		user, ok2 := val["cpu_user_ticks_per_sec"]
		sys := val["cpu_system_ticks_per_sec"]
		wait := val["cpu_iowait_ticks_per_sec"]
		if ok1 && ok2 && idle+user+sys+wait > 0 {
			add("cpu_percent", nil, (user+sys+wait)/(idle+user+sys+wait)*100)
		}
	}
	// Per-row percentages for tables with size/used pairs.
	type pair struct{ size, used float64 }
	pairs := map[string]map[string]*pair{}
	labelsOf := map[string]map[string]string{}
	for _, s := range samples {
		for _, base := range []string{"storage", "zpool", "dataset"} {
			var isSize, isUsed bool
			switch s.Name {
			case base + "_size_bytes":
				isSize = true
			case base + "_used_bytes":
				isUsed = true
			default:
				continue
			}
			k := profile.LabelString(s.Labels)
			if pairs[base] == nil {
				pairs[base] = map[string]*pair{}
			}
			pp := pairs[base][k]
			if pp == nil {
				pp = &pair{}
				pairs[base][k] = pp
				labelsOf[base+"|"+k] = s.Labels
			}
			if isSize {
				pp.size = s.Value
			}
			if isUsed {
				pp.used = s.Value
			}
		}
	}
	for base, m := range pairs {
		for k, pp := range m {
			if pp.size > 0 {
				add(base+"_used_percent", labelsOf[base+"|"+k], pp.used/pp.size*100)
			}
		}
	}
	return latest, samples, points
}
