package logs

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

// TestVictoriaLogs runs against a real VictoriaLogs when EASYNMS_TEST_VL_URL is set, e.g.
//
//	docker run --rm -p 9428:9428 victoriametrics/victoria-logs:v1.55.0
//	EASYNMS_TEST_VL_URL=http://127.0.0.1:9428 go test ./internal/logs -run VictoriaLogs
func TestVictoriaLogs(t *testing.T) {
	base := os.Getenv("EASYNMS_TEST_VL_URL")
	if base == "" {
		t.Skip("EASYNMS_TEST_VL_URL not set")
	}
	c := New(base, 1<<20, quiet())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()

	run := fmt.Sprint(time.Now().UnixNano())
	now := time.Now().UTC()
	add := func(msg, level, sev, dev string) {
		line := fmt.Sprintf(`{"_time":%q,"_msg":%q,"host":"10.9.9.%s","level":%s,"severity":%q,"run":%q`, now.Format(time.RFC3339Nano), msg, level, level, sev, run)
		if dev != "" {
			line += fmt.Sprintf(`,"device_id":%q`, dev)
		}
		line += "}"
		if !c.Add(ctx, []byte(line), false) {
			t.Fatal("dropped")
		}
	}
	add("Link DOWN on port 3", "3", "err", "5")
	add("dhcp lease granted to 10.1.2.3 (Phone)", "6", "info", "5")
	add(`panic: "quoted" [x]`, "2", "crit", "")
	cancel()
	<-done
	if s := c.Stats(); s.Written != 3 {
		t.Fatalf("stats %+v", s)
	}

	start, end := now.Add(-time.Minute), now.Add(time.Minute)
	count := func(f Filter) int {
		t.Helper()
		var rows []map[string]string
		var err error
		// Entries become searchable within about a second.
		for i := 0; i < 50; i++ {
			rows, err = c.Query(context.Background(), f.Query()+` run:=`+Quote(run)+` | sort by (_time desc) | limit 100`, start, end)
			if err != nil {
				t.Fatalf("%s: %v", f.Query(), err)
			}
			if len(rows) > 0 || i > 10 {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		return len(rows)
	}
	for _, tc := range []struct {
		f    Filter
		want int
	}{
		{Filter{MaxLevel: -1}, 3},
		{Filter{MaxLevel: 3}, 2},
		{Filter{MaxLevel: 2}, 1},
		{Filter{MaxLevel: -1, Device: "5"}, 2},
		{Filter{MaxLevel: -1, Device: "unknown"}, 1},
		{Filter{MaxLevel: -1, Text: "link down"}, 1},
		{Filter{MaxLevel: -1, Text: "10.1.2.3 (phone"}, 1},
		{Filter{MaxLevel: -1, Text: `"quoted" [x`}, 1},
		{Filter{MaxLevel: -1, Text: "10.9.9.6"}, 1}, // source address
		{Filter{MaxLevel: 3, Device: "5", Text: "port"}, 1},
		{Filter{MaxLevel: -1, Text: "nothing matches this"}, 0},
	} {
		if got := count(tc.f); got != tc.want {
			t.Errorf("%s: got %d entries, want %d", tc.f.Query(), got, tc.want)
		}
	}
	hits, err := c.Hits(context.Background(), `run:=`+Quote(run), start, end, Step(start, end), "severity")
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, h := range hits {
		total += h.Total
	}
	if len(hits) != 3 || total != 3 {
		t.Fatalf("hits %+v", hits)
	}
}
