// Package trap receives SNMP v2c and v3 traps and informs on UDP and passes them to the alert engine.
package trap

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/declan-wade/easy-nms/internal/alert"
	"github.com/declan-wade/easy-nms/internal/poller"
	"github.com/declan-wade/easy-nms/internal/secret"
	"github.com/declan-wade/easy-nms/internal/snmpc"
	"github.com/declan-wade/easy-nms/internal/store"
)

const oidSnmpTrapOID = "1.3.6.1.6.3.1.1.4.1.0"

type Receiver struct {
	st     *store.Store
	box    *secret.Box
	alerts *alert.Engine
	log    *slog.Logger

	opts Options

	mu sync.Mutex
	tl *gosnmp.TrapListener

	// Per-source rate limiting, counted in fixed one-minute windows.
	rmu         sync.Mutex
	window      time.Time
	counts      map[string]int
	dropped     int
	communities map[string]bool
}

// Options controls which traps are accepted.
type Options struct {
	// Communities lists the v1/v2c communities to accept. Empty accepts any community.
	Communities []string
	// DropUnknown discards traps whose source address is not a known device.
	DropUnknown bool
	// RatePerMinute caps traps accepted from one source address per minute. 0 disables the cap.
	RatePerMinute int
}

func New(st *store.Store, box *secret.Box, alerts *alert.Engine, log *slog.Logger, opts Options) *Receiver {
	r := &Receiver{st: st, box: box, alerts: alerts, log: log, opts: opts, counts: map[string]int{}}
	if len(opts.Communities) > 0 {
		r.communities = map[string]bool{}
		for _, c := range opts.Communities {
			r.communities[c] = true
		}
	} else {
		log.Warn("trap receiver accepts v1/v2c traps with any community; set EASYNMS_TRAP_COMMUNITIES to restrict it")
	}
	return r
}

// allow applies the per-source rate limit. It returns false when the trap should be dropped.
func (r *Receiver) allow(host string, now time.Time) bool {
	if r.opts.RatePerMinute <= 0 {
		return true
	}
	r.rmu.Lock()
	defer r.rmu.Unlock()
	if now.Sub(r.window) >= time.Minute {
		if r.dropped > 0 {
			r.log.Warn("traps dropped by rate limit", "count", r.dropped, "limit_per_minute", r.opts.RatePerMinute)
		}
		r.window = now
		r.counts = map[string]int{}
		r.dropped = 0
	}
	r.counts[host]++
	if r.counts[host] > r.opts.RatePerMinute {
		r.dropped++
		return false
	}
	return true
}

// securityTable builds the v3 USM table from every v3 credential set, keyed by user name.
func (r *Receiver) securityTable(ctx context.Context) *gosnmp.SnmpV3SecurityParametersTable {
	t := gosnmp.NewSnmpV3SecurityParametersTable(gosnmp.NewLogger(log.New(io.Discard, "", 0)))
	creds, err := r.st.ListCredentials(ctx)
	if err != nil {
		return t
	}
	for _, c := range creds {
		if c.Version != "v3" {
			continue
		}
		p, err := poller.Params(r.box, c, "", 0)
		if err != nil {
			continue
		}
		usm, _, err := snmpc.USM(p)
		if err != nil {
			continue
		}
		if err := t.Add(c.V3User, usm); err != nil {
			r.log.Debug("trap v3 user not added", "user", c.V3User, "err", err)
		}
	}
	return t
}

// Run listens until ctx is done. addr is like ":162".
func (r *Receiver) Run(ctx context.Context, addr string) {
	for ctx.Err() == nil {
		tl := gosnmp.NewTrapListener()
		g := &gosnmp.GoSNMP{
			Version:       gosnmp.Version3,
			SecurityModel: gosnmp.UserSecurityModel,
			Logger:        gosnmp.NewLogger(log.New(io.Discard, "", 0)),
		}
		g.SetTrapSecurityParametersTable(r.securityTable(ctx))
		tl.Params = g
		tl.OnNewTrap = r.handle
		r.mu.Lock()
		r.tl = tl
		r.mu.Unlock()
		go func() {
			<-ctx.Done()
			tl.Close()
		}()
		r.log.Info("trap receiver listening", "addr", addr)
		err := tl.Listen(addr)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			r.log.Error("trap receiver stopped", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

// Reload rebuilds the v3 user table after credential changes.
func (r *Receiver) Reload(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tl != nil && r.tl.Params != nil {
		r.tl.Params.SetTrapSecurityParametersTable(r.securityTable(ctx))
	}
}

func (r *Receiver) handle(p *gosnmp.SnmpPacket, addr *net.UDPAddr) {
	ctx := context.Background()
	host := addr.IP.String()
	if p.Version != gosnmp.Version3 && r.communities != nil && !r.communities[p.Community] {
		r.log.Debug("trap dropped: community not accepted", "source", host)
		return
	}
	if !r.allow(host, time.Now()) {
		return
	}
	t := &alert.Trap{TS: time.Now(), Varbinds: map[string]string{}}
	for _, v := range p.Variables {
		oid := snmpc.NormOID(v.Name)
		val := trapValue(v)
		if oid == oidSnmpTrapOID {
			t.TrapOID = snmpc.NormOID(val)
			continue
		}
		t.Varbinds[oid] = val
	}
	if p.Version == gosnmp.Version1 {
		t.TrapOID = snmpc.NormOID(p.Enterprise)
	}
	if d, err := r.st.GetDeviceByHost(ctx, host); err == nil {
		t.Device = d
	} else {
		if r.opts.DropUnknown {
			r.log.Debug("trap dropped: unknown source", "source", host)
			return
		}
		t.Varbinds["source"] = host
	}
	r.alerts.HandleTrap(ctx, t)
}

func trapValue(v gosnmp.SnmpPDU) string {
	switch v.Type {
	case gosnmp.OctetString:
		if b, ok := v.Value.([]byte); ok {
			return string(b)
		}
	case gosnmp.ObjectIdentifier, gosnmp.IPAddress:
		return fmt.Sprint(v.Value)
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Counter64, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Uinteger32:
		return gosnmp.ToBigInt(v.Value).String()
	}
	if v.Value == nil {
		return ""
	}
	return fmt.Sprint(v.Value)
}
