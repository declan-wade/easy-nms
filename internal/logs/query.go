package logs

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Filter selects log entries. Every value comes from the user, so Query quotes them all.
type Filter struct {
	// MaxLevel keeps entries at this severity or more severe (0 emerg .. 7 debug). -1 keeps all.
	MaxLevel int
	// Device is a device id, "unknown" for sources that are not a known device, or "" for all.
	Device string
	// Text is a case-insensitive substring searched in the message, app name, reported hostname
	// and source address.
	Text string
}

// Query returns the LogsQL filter expression for f.
func (f Filter) Query() string {
	var parts []string
	if f.MaxLevel >= 0 && f.MaxLevel < 7 {
		parts = append(parts, "level:<="+strconv.Itoa(f.MaxLevel))
	}
	switch {
	case f.Device == "unknown":
		parts = append(parts, `device_id:=""`)
	case f.Device != "":
		parts = append(parts, "device_id:="+Quote(f.Device))
	}
	if t := strings.TrimSpace(f.Text); t != "" {
		re := Quote("(?i)" + regexp.QuoteMeta(t))
		parts = append(parts, "(_msg:~"+re+" OR app:~"+re+" OR hostname:~"+re+" OR host:~"+re+")")
	}
	if len(parts) == 0 {
		return "*"
	}
	return strings.Join(parts, " ")
}

// steps are the histogram bucket sizes, smallest first.
var steps = []time.Duration{
	10 * time.Second, 30 * time.Second, time.Minute, 5 * time.Minute, 10 * time.Minute, 30 * time.Minute,
	time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour,
}

// Step picks a histogram bucket size giving at most about 120 buckets for the range.
func Step(start, end time.Time) time.Duration {
	r := end.Sub(start)
	for _, s := range steps {
		if r/s <= 120 {
			return s
		}
	}
	return steps[len(steps)-1]
}
