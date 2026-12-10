package api

import (
	"context"
	"errors"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/declan-wade/easy-nms/internal/logs"
)

const (
	logsDefaultLimit = 500
	logsMaxLimit     = 5000
)

// logFilter reads start, end, level, device and q from the query string.
func logFilter(r *http.Request) (logs.Filter, time.Time, time.Time, error) {
	q := r.URL.Query()
	end := time.Now()
	start := end.Add(-time.Hour)
	parseTS := func(s string) (time.Time, error) {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
			return time.Time{}, errors.New("start and end must be unix seconds")
		}
		sec, frac := math.Modf(f)
		return time.Unix(int64(sec), int64(frac*1e9)), nil
	}
	var err error
	if s := q.Get("end"); s != "" {
		if end, err = parseTS(s); err != nil {
			return logs.Filter{}, start, end, err
		}
	}
	if s := q.Get("start"); s != "" {
		if start, err = parseTS(s); err != nil {
			return logs.Filter{}, start, end, err
		}
	} else {
		start = end.Add(-time.Hour)
	}
	// before is the time of the oldest entry already shown (RFC 3339 with nanoseconds, as
	// returned in entries); the next page ends just before it. Unix seconds as a float are not
	// precise enough to page through messages that arrive microseconds apart.
	if s := q.Get("before"); s != "" {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return logs.Filter{}, start, end, errors.New("before must be an RFC 3339 time")
		}
		end = t.Add(-time.Nanosecond)
	}
	if !start.Before(end) {
		return logs.Filter{}, start, end, errors.New("start must be before end")
	}
	f := logs.Filter{MaxLevel: -1, Device: q.Get("device"), Text: q.Get("q")}
	if s := q.Get("level"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 7 {
			return f, start, end, errors.New("level must be 0-7")
		}
		f.MaxLevel = n
	}
	if f.Device != "" && f.Device != "unknown" {
		if id, err := strconv.ParseInt(f.Device, 10, 64); err != nil || id <= 0 {
			return f, start, end, errors.New("device must be a device id or unknown")
		}
	}
	if len(f.Text) > 512 {
		return f, start, end, errors.New("search text is too long")
	}
	return f, start, end, nil
}

// LogEntry is one log line as returned to the UI.
type LogEntry struct {
	Time     string            `json:"time"`
	Msg      string            `json:"msg"`
	Severity string            `json:"severity"`
	Level    int               `json:"level"`
	Host     string            `json:"host"`
	DeviceID int64             `json:"device_id"`
	Device   string            `json:"device"`
	Hostname string            `json:"hostname"`
	App      string            `json:"app"`
	Fields   map[string]string `json:"fields"`
}

func (s *Server) listLogs(w http.ResponseWriter, r *http.Request) {
	if s.Logs == nil {
		writeErr(w, http.StatusServiceUnavailable, "log store not configured")
		return
	}
	f, start, end, err := logFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	limit := logsDefaultLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = min(limit, logsMaxLimit)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	q := f.Query() + " | sort by (_time desc) | limit " + strconv.Itoa(limit)
	rows, err := s.Logs.Query(ctx, q, start, end)
	if err != nil {
		s.logsErr(w, err)
		return
	}
	out := make([]LogEntry, 0, len(rows))
	for _, m := range rows {
		e := LogEntry{
			Time: m["_time"], Msg: m["_msg"], Severity: m["severity"], Host: m["host"], Device: m["device"],
			Hostname: m["hostname"], App: m["app"], Fields: map[string]string{},
		}
		e.Level, _ = strconv.Atoi(m["level"])
		e.DeviceID, _ = strconv.ParseInt(m["device_id"], 10, 64)
		for k, v := range m {
			switch k {
			case "_time", "_msg", "_stream", "_stream_id", "severity", "level", "host", "device", "device_id", "hostname", "app":
				continue
			}
			e.Fields[k] = v
		}
		out = append(out, e)
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out, "limit": limit, "more": len(out) == limit})
}

func (s *Server) logHits(w http.ResponseWriter, r *http.Request) {
	if s.Logs == nil {
		writeErr(w, http.StatusServiceUnavailable, "log store not configured")
		return
	}
	f, start, end, err := logFilter(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	step := logs.Step(start, end)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	series, err := s.Logs.Hits(ctx, f.Query(), start, end, step, "severity")
	if err != nil {
		s.logsErr(w, err)
		return
	}
	sort.Slice(series, func(i, j int) bool { return series[i].Value < series[j].Value })
	writeJSON(w, http.StatusOK, map[string]any{"step": int64(step / time.Second), "series": series})
}

func (s *Server) logStatus(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{"enabled": s.Syslog != nil, "listen": s.SyslogListen}
	if s.Syslog != nil {
		resp["receiver"] = s.Syslog.Stats()
	}
	if s.Logs != nil {
		resp["store"] = s.Logs.Stats()
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		resp["store_ok"] = s.Logs.Ping(ctx) == nil
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) logsErr(w http.ResponseWriter, err error) {
	if errors.Is(err, logs.ErrQuery) {
		writeErr(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), logs.ErrQuery.Error()+": "))
		return
	}
	s.Log.Warn("log query failed", "err", err)
	writeErr(w, http.StatusBadGateway, "log store unreachable")
}
