package logs

import (
	"testing"
	"time"
)

func TestFilterQuery(t *testing.T) {
	cases := []struct {
		f    Filter
		want string
	}{
		{Filter{MaxLevel: -1}, "*"},
		{Filter{MaxLevel: 7}, "*"},
		{Filter{MaxLevel: 3}, "level:<=3"},
		{Filter{MaxLevel: -1, Device: "12"}, `device_id:="12"`},
		{Filter{MaxLevel: -1, Device: "unknown"}, `device_id:=""`},
		{Filter{MaxLevel: 0, Device: "1", Text: ` a"b(c) `}, `level:<=0 device_id:="1" (_msg:~"(?i)a\"b\\(c\\)" OR app:~"(?i)a\"b\\(c\\)" OR hostname:~"(?i)a\"b\\(c\\)" OR host:~"(?i)a\"b\\(c\\)")`},
	}
	for _, c := range cases {
		if got := c.f.Query(); got != c.want {
			t.Errorf("%+v:\n got  %s\n want %s", c.f, got, c.want)
		}
	}
}

func TestStep(t *testing.T) {
	now := time.Now()
	for r, want := range map[time.Duration]time.Duration{
		15 * time.Minute:     10 * time.Second,
		time.Hour:            30 * time.Second,
		24 * time.Hour:       30 * time.Minute,
		30 * 24 * time.Hour:  6 * time.Hour,
		365 * 24 * time.Hour: 24 * time.Hour,
	} {
		if got := Step(now.Add(-r), now); got != want {
			t.Errorf("Step(%v) = %v, want %v", r, got, want)
		}
	}
}
