package poller

import (
	"math"
	"strings"
	"sync"
	"time"

	"github.com/declan-wade/easy-nms/internal/profile"
)

type rateEntry struct {
	v  uint64
	ts time.Time
}

// RateCalc turns successive counter readings into per-second rates, handling 32/64-bit wrap
// and counter resets.
type RateCalc struct {
	mu   sync.Mutex
	prev map[string]rateEntry
}

func NewRateCalc() *RateCalc { return &RateCalc{prev: map[string]rateEntry{}} }

// Rate returns the per-second rate since the previous reading for key. ok is false on the first
// reading, after a reset, or when the interval is too short to be meaningful.
func (r *RateCalc) Rate(key string, c profile.Counter, ts time.Time) (float64, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, had := r.prev[key]
	r.prev[key] = rateEntry{c.Value, ts}
	if !had {
		return 0, false
	}
	dt := ts.Sub(p.ts).Seconds()
	if dt < 1 {
		return 0, false
	}
	var delta uint64
	if c.Value >= p.v {
		delta = c.Value - p.v
	} else if c.Bits == 32 && p.v > math.MaxUint32/2 {
		// 32-bit wrap: the previous value was in the top half, so assume a single wrap.
		delta = (math.MaxUint32 - p.v) + c.Value + 1
	} else {
		// 64-bit counters do not wrap in practice; a decrease is a reset (reboot, counter clear).
		return 0, false
	}
	return float64(delta) / dt, true
}

// Forget drops all state for keys starting with prefix (e.g. after a reboot).
func (r *RateCalc) Forget(prefix string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.prev {
		if strings.HasPrefix(k, prefix) {
			delete(r.prev, k)
		}
	}
}
