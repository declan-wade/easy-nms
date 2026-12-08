// Package ping measures ICMP reachability and latency.
//
// It first tries unprivileged ICMP (datagram sockets). Docker sets
// net.ipv4.ping_group_range to allow this in containers by default (Docker 20.10+), so no
// NET_RAW capability should be needed. If that fails it tries raw sockets, and if both fail
// ping is reported as unavailable and polling continues on SNMP alone.
package ping

import (
	"errors"
	"net"
	"sync"
	"time"

	probing "github.com/prometheus-community/pro-bing"
)

var ErrUnavailable = errors.New("icmp not permitted in this environment")

type Pinger struct {
	mu         sync.Mutex
	privileged *bool // nil until the first successful mode is known
	disabled   bool
}

func New(enabled bool) *Pinger { return &Pinger{disabled: !enabled} }

// Ping sends 3 echo requests and returns the average RTT in milliseconds.
// It returns -1 and no error when the host does not answer.
func (p *Pinger) Ping(host string) (float64, error) {
	p.mu.Lock()
	if p.disabled {
		p.mu.Unlock()
		return -1, ErrUnavailable
	}
	mode := p.privileged
	p.mu.Unlock()

	// Resolve first so a bad hostname is not mistaken for ICMP being unavailable.
	if _, err := net.ResolveIPAddr("ip", host); err != nil {
		return -1, err
	}

	modes := []bool{false, true}
	if mode != nil {
		modes = []bool{*mode}
	}
	var lastErr error
	for _, priv := range modes {
		ms, err := run(host, priv)
		if err == nil {
			p.mu.Lock()
			v := priv
			p.privileged = &v
			p.mu.Unlock()
			return ms, nil
		}
		lastErr = err
	}
	if mode == nil {
		// Neither mode works: stop trying.
		p.mu.Lock()
		p.disabled = true
		p.mu.Unlock()
		return -1, ErrUnavailable
	}
	return -1, lastErr
}

func run(host string, privileged bool) (float64, error) {
	pg, err := probing.NewPinger(host)
	if err != nil {
		return -1, err
	}
	pg.SetPrivileged(privileged)
	pg.Count = 3
	pg.Interval = 200 * time.Millisecond
	pg.Timeout = 2 * time.Second
	if err := pg.Run(); err != nil {
		return -1, err
	}
	st := pg.Statistics()
	if st.PacketsRecv == 0 {
		return -1, nil
	}
	return float64(st.AvgRtt.Microseconds()) / 1000, nil
}
