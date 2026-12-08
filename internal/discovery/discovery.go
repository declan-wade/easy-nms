// Package discovery scans CIDR ranges for SNMP agents and tries credential sets in order.
package discovery

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/declan-wade/easy-nms/internal/events"
	"github.com/declan-wade/easy-nms/internal/poller"
	"github.com/declan-wade/easy-nms/internal/profile"
	"github.com/declan-wade/easy-nms/internal/secret"
	"github.com/declan-wade/easy-nms/internal/snmpc"
	"github.com/declan-wade/easy-nms/internal/store"
)

// MaxHosts caps one scan (a /20). The v1 target is under 50 devices.
const MaxHosts = 4096

// InFlight is how many hosts are probed at once.
const InFlight = 100

type Discovery struct {
	st   *store.Store
	box  *secret.Box
	poll *poller.Poller
	bus  *events.Bus
	log  *slog.Logger

	mu      sync.Mutex
	running bool
}

func New(st *store.Store, box *secret.Box, poll *poller.Poller, bus *events.Bus, log *slog.Logger) *Discovery {
	return &Discovery{st: st, box: box, poll: poll, bus: bus, log: log}
}

// Expand turns CIDRs or single addresses into host addresses (network and broadcast skipped for IPv4 /30 and larger).
func Expand(cidrs []string) ([]netip.Addr, error) {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, c := range cidrs {
		if a, err := netip.ParseAddr(c); err == nil {
			if !seen[a] {
				out = append(out, a)
				seen[a] = true
			}
			continue
		}
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q", c)
		}
		pfx = pfx.Masked()
		bits := pfx.Addr().BitLen() - pfx.Bits()
		if bits > 16 {
			return nil, fmt.Errorf("%s is too large (max %d hosts per scan)", c, MaxHosts)
		}
		first := pfx.Addr()
		a := first
		for pfx.Contains(a) {
			skip := pfx.Addr().Is4() && bits >= 2 && (a == first || !pfx.Contains(a.Next()))
			if !skip && !seen[a] {
				out = append(out, a)
				seen[a] = true
			}
			a = a.Next()
			if !a.IsValid() {
				break
			}
			if len(out) > MaxHosts {
				return nil, fmt.Errorf("scan exceeds %d hosts", MaxHosts)
			}
		}
	}
	return out, nil
}

// Probe tries each credential set against host and returns the first that answers, with sysName/sysObjectID.
func (d *Discovery) Probe(ctx context.Context, host string, port int, creds []*store.Credential, timeout time.Duration) (*store.Credential, *profile.System, error) {
	var lastErr error = fmt.Errorf("no credential sets to try")
	for _, c := range creds {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		p, err := poller.Params(d.box, c, host, port)
		if err != nil {
			lastErr = err
			continue
		}
		p.Timeout = timeout
		p.Retries = 0
		cl, err := snmpc.Dial(p)
		if err != nil {
			lastErr = err
			continue
		}
		sys, err := profile.ReadSystem(cl)
		cl.Close()
		if err == nil {
			return c, &sys, nil
		}
		lastErr = snmpc.ClassifyError(err)
	}
	return nil, nil, lastErr
}

// Start launches a scan job in the background and returns it.
func (d *Discovery) Start(ctx context.Context, cidrs []string, credIDs []int64, port int) (*store.DiscoveryJob, error) {
	if port <= 0 || port > 65535 {
		port = 161
	}
	d.mu.Lock()
	if d.running {
		d.mu.Unlock()
		return nil, fmt.Errorf("a scan is already running")
	}
	d.running = true
	d.mu.Unlock()
	release := func() { d.mu.Lock(); d.running = false; d.mu.Unlock() }

	hosts, err := Expand(cidrs)
	if err != nil {
		release()
		return nil, err
	}
	var creds []*store.Credential
	all, err := d.st.ListCredentials(ctx)
	if err != nil {
		release()
		return nil, err
	}
	if len(credIDs) == 0 {
		creds = all
	} else {
		byID := map[int64]*store.Credential{}
		for _, c := range all {
			byID[c.ID] = c
		}
		for _, id := range credIDs {
			if c, ok := byID[id]; ok {
				creds = append(creds, c)
			}
		}
	}
	if len(creds) == 0 {
		release()
		return nil, fmt.Errorf("add at least one credential set first")
	}
	job := &store.DiscoveryJob{CIDRs: cidrs, CredentialIDs: credIDs, Status: "running", Total: len(hosts)}
	if err := d.st.CreateJob(ctx, job); err != nil {
		release()
		return nil, err
	}
	go func() {
		defer release()
		d.run(context.Background(), job, hosts, creds, port)
	}()
	return job, nil
}

func (d *Discovery) run(ctx context.Context, job *store.DiscoveryJob, hosts []netip.Addr, creds []*store.Credential, port int) {
	sem := make(chan struct{}, InFlight)
	var mu sync.Mutex
	var wg sync.WaitGroup
	lastPub := time.Now()
	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(h netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()
			host := h.String()
			c, sys, err := d.Probe(ctx, host, port, creds, 2*time.Second)
			mu.Lock()
			job.Scanned++
			mu.Unlock()
			if err != nil {
				return
			}
			if _, err := d.st.GetDeviceByHost(ctx, host); err == nil {
				return // already known
			}
			cid := c.ID
			dev := &store.Device{Host: host, Port: port, CredentialID: &cid}
			if err := d.st.CreateDevice(ctx, dev); err != nil {
				return
			}
			mu.Lock()
			job.Found++
			mu.Unlock()
			id := dev.ID
			ev := &store.Event{DeviceID: &id, Kind: "discovery", Message: fmt.Sprintf("Discovered %s (%s) using credential set %q", sys.Name, host, c.Name)}
			_ = d.st.AddEvent(ctx, ev)
			d.bus.Publish(events.Message{Type: "event", Data: ev})
			d.poll.PollNow(dev.ID, true)
		}(h)
		mu.Lock()
		if time.Since(lastPub) > time.Second {
			lastPub = time.Now()
			_ = d.st.UpdateJob(ctx, job)
			d.bus.Publish(events.Message{Type: "discovery", Data: *job})
		}
		mu.Unlock()
	}
	wg.Wait()
	job.Status = "done"
	job.FinishedAt = time.Now().Unix()
	_ = d.st.UpdateJob(ctx, job)
	d.bus.Publish(events.Message{Type: "discovery", Data: *job})
	d.log.Info("discovery finished", "scanned", job.Scanned, "found", job.Found)
}
