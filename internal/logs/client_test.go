package logs

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeVL struct {
	mu    sync.Mutex
	lines []string
	fail  atomic.Bool
	ctype string
}

func (f *fakeVL) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.fail.Load() {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctype = r.Header.Get("Content-Type")
	sc := bufio.NewScanner(r.Body)
	for sc.Scan() {
		f.lines = append(f.lines, sc.Text())
	}
}

func (f *fakeVL) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.lines)
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestBufferSurvivesOutage(t *testing.T) {
	vl := &fakeVL{}
	vl.fail.Store(true)
	srv := httptest.NewServer(vl)
	defer srv.Close()
	c := New(srv.URL, 1<<20, quiet())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	for i := 0; i < 5000; i++ {
		if !c.Add(ctx, []byte(`{"_msg":"x"}`), false) {
			t.Fatalf("entry %d dropped", i)
		}
	}
	waitFor(t, func() bool { return c.Stats().WriteFailures > 0 })
	if vl.count() != 0 || c.Stats().Buffered != 5000 {
		t.Fatalf("stats %+v", c.Stats())
	}
	vl.fail.Store(false)
	waitFor(t, func() bool { return vl.count() == 5000 })
	s := c.Stats()
	if s.Buffered != 0 || s.BufferedBytes != 0 || s.Written != 5000 || !s.Healthy {
		t.Fatalf("stats %+v", s)
	}
	if vl.ctype != "application/stream+json" {
		t.Fatalf("content type %q", vl.ctype)
	}
}

func TestBufferLimit(t *testing.T) {
	c := New("http://127.0.0.1:1", 100, quiet())
	ctx := context.Background()
	line := []byte(`{"_msg":"0123456789012345678901234567890123456789"}`) // 51 bytes + newline
	if !c.Add(ctx, line, false) {
		t.Fatal("first entry dropped")
	}
	if c.Add(ctx, line, false) {
		t.Fatal("entry over the limit accepted")
	}
	if c.Stats().DroppedFull != 1 {
		t.Fatalf("stats %+v", c.Stats())
	}
	// A waiting Add gives up when its context ends.
	wctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if c.Add(wctx, line, true) {
		t.Fatal("waiting entry accepted without room")
	}
	if time.Since(start) < 90*time.Millisecond {
		t.Fatal("did not wait")
	}
}

func TestWaitingAddResumes(t *testing.T) {
	vl := &fakeVL{}
	srv := httptest.NewServer(vl)
	defer srv.Close()
	c := New(srv.URL, 200, quiet())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	line := []byte(`{"_msg":"0123456789012345678901234567890123456789"}`)
	for c.Add(ctx, line, false) {
	}
	added := make(chan bool)
	go func() { added <- c.Add(ctx, line, true) }()
	select {
	case <-added:
		t.Fatal("Add did not wait for room")
	case <-time.After(100 * time.Millisecond):
	}
	go c.Run(ctx)
	select {
	case ok := <-added:
		if !ok {
			t.Fatal("waiting Add dropped the entry")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiting Add never resumed")
	}
}
