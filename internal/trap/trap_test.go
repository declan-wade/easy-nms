package trap

import (
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestAllowRateLimit(t *testing.T) {
	r := New(nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{RatePerMinute: 3})
	now := time.Now()
	for i := 0; i < 3; i++ {
		if !r.allow("10.0.0.1", now) {
			t.Fatalf("trap %d dropped, want allowed", i+1)
		}
	}
	if r.allow("10.0.0.1", now) {
		t.Fatal("4th trap allowed, want dropped")
	}
	if !r.allow("10.0.0.2", now) {
		t.Fatal("other source dropped, want allowed")
	}
	if !r.allow("10.0.0.1", now.Add(time.Minute)) {
		t.Fatal("trap in next window dropped, want allowed")
	}
}

func TestAllowUnlimited(t *testing.T) {
	r := New(nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{})
	for i := 0; i < 1000; i++ {
		if !r.allow("10.0.0.1", time.Now()) {
			t.Fatal("dropped with no limit set")
		}
	}
}

func TestCommunities(t *testing.T) {
	r := New(nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{Communities: []string{"a", "b"}})
	if !r.communities["a"] || !r.communities["b"] || r.communities["public"] {
		t.Fatalf("communities = %v", r.communities)
	}
	if New(nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), Options{}).communities != nil {
		t.Fatal("empty list should accept any community")
	}
}
