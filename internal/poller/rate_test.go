package poller

import (
	"math"
	"testing"
	"time"

	"github.com/declan-wade/easy-nms/internal/profile"
)

func TestRate(t *testing.T) {
	r := NewRateCalc()
	t0 := time.Unix(1000, 0)
	if _, ok := r.Rate("k", profile.Counter{Value: 100, Bits: 64}, t0); ok {
		t.Fatal("first reading has no rate")
	}
	v, ok := r.Rate("k", profile.Counter{Value: 700, Bits: 64}, t0.Add(60*time.Second))
	if !ok || v != 10 {
		t.Fatalf("got %v %v", v, ok)
	}
	// 32-bit wrap.
	r.Rate("w", profile.Counter{Value: math.MaxUint32 - 99, Bits: 32}, t0)
	v, ok = r.Rate("w", profile.Counter{Value: 500, Bits: 32}, t0.Add(10*time.Second))
	if !ok || v != 60 {
		t.Fatalf("wrap got %v %v", v, ok)
	}
	// Reset on 64-bit.
	r.Rate("x", profile.Counter{Value: 1000, Bits: 64}, t0)
	if _, ok := r.Rate("x", profile.Counter{Value: 10, Bits: 64}, t0.Add(10*time.Second)); ok {
		t.Fatal("reset should not yield a rate")
	}
	// Small 32-bit decrease (not near the top) is a reset, not a wrap.
	r.Rate("y", profile.Counter{Value: 1000, Bits: 32}, t0)
	if _, ok := r.Rate("y", profile.Counter{Value: 10, Bits: 32}, t0.Add(10*time.Second)); ok {
		t.Fatal("32-bit reset should not yield a rate")
	}
}
