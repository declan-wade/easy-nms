// Package metrics writes samples to VictoriaMetrics and proxies queries to it.
package metrics

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Prefix is added to every metric name written by easy-nms.
const Prefix = "easynms_"

type Point struct {
	Name   string
	Labels map[string]string
	Value  float64
	TS     time.Time
}

// Client batches writes to VictoriaMetrics' Prometheus text import endpoint.
type Client struct {
	base string
	http *http.Client
	log  *slog.Logger

	mu      sync.Mutex
	buf     bytes.Buffer
	lines   int
	flushCh chan struct{}
	healthy bool
}

func New(base string, log *slog.Logger) *Client {
	return &Client{
		base:    strings.TrimRight(base, "/"),
		http:    &http.Client{Timeout: 30 * time.Second},
		log:     log,
		flushCh: make(chan struct{}, 1),
	}
}

// Run flushes the buffer every few seconds until ctx is done.
func (c *Client) Run(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			c.flush(context.Background())
			return
		case <-t.C:
			c.flush(ctx)
		case <-c.flushCh:
			c.flush(ctx)
		}
	}
}

// Write queues points. Non-finite values are dropped.
func (c *Client) Write(points []Point) {
	c.mu.Lock()
	for _, p := range points {
		if math.IsNaN(p.Value) || math.IsInf(p.Value, 0) {
			continue
		}
		writeLine(&c.buf, p)
		c.lines++
	}
	full := c.lines > 20000
	c.mu.Unlock()
	if full {
		select {
		case c.flushCh <- struct{}{}:
		default:
		}
	}
}

func (c *Client) flush(ctx context.Context) {
	c.mu.Lock()
	if c.lines == 0 {
		c.mu.Unlock()
		return
	}
	body := make([]byte, c.buf.Len())
	copy(body, c.buf.Bytes())
	c.buf.Reset()
	n := c.lines
	c.lines = 0
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/v1/import/prometheus", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "text/plain")
	resp, err := c.http.Do(req)
	if err != nil {
		c.setHealthy(false)
		c.log.Warn("victoriametrics write failed", "err", err, "points", n)
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		c.setHealthy(false)
		c.log.Warn("victoriametrics write rejected", "status", resp.StatusCode, "points", n)
		return
	}
	c.setHealthy(true)
}

func (c *Client) setHealthy(b bool) {
	c.mu.Lock()
	c.healthy = b
	c.mu.Unlock()
}

// Healthy reports whether the last write succeeded.
func (c *Client) Healthy() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.healthy
}

// Ping checks VictoriaMetrics is reachable.
func (c *Client) Ping(ctx context.Context) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/health", nil)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func writeLine(b *bytes.Buffer, p Point) {
	b.WriteString(SanitizeName(Prefix + p.Name))
	if len(p.Labels) > 0 {
		keys := make([]string, 0, len(p.Labels))
		for k := range p.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(SanitizeName(k))
			b.WriteString(`="`)
			b.WriteString(escapeLabel(p.Labels[k]))
			b.WriteByte('"')
		}
		b.WriteByte('}')
	}
	b.WriteByte(' ')
	b.WriteString(strconv.FormatFloat(p.Value, 'g', -1, 64))
	b.WriteByte(' ')
	b.WriteString(strconv.FormatInt(p.TS.UnixMilli(), 10))
	b.WriteByte('\n')
}

// SanitizeName makes a valid Prometheus metric or label name.
func SanitizeName(s string) string {
	var b strings.Builder
	for i, r := range s {
		ok := r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (i > 0 && r >= '0' && r <= '9') || r == ':'
		if ok {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func escapeLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

// QuoteLabel escapes a value for use inside a PromQL selector.
func QuoteLabel(s string) string { return `"` + escapeLabel(s) + `"` }

// Series is one line in a range query result.
type Series struct {
	Labels map[string]string `json:"labels"`
	Points [][2]float64      `json:"points"` // [unix seconds, value]
}

// QueryRange runs a PromQL/MetricsQL range query.
func (c *Client) QueryRange(ctx context.Context, query string, start, end time.Time, step time.Duration) ([]Series, error) {
	v := url.Values{}
	v.Set("query", query)
	v.Set("start", strconv.FormatInt(start.Unix(), 10))
	v.Set("end", strconv.FormatInt(end.Unix(), 10))
	v.Set("step", strconv.FormatInt(int64(step.Seconds()), 10)+"s")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/query_range?"+v.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var body struct {
		Status string `json:"status"`
		Error  string `json:"error"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Values [][2]any          `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := decodeJSON(resp.Body, &body); err != nil {
		return nil, err
	}
	if body.Status != "success" {
		return nil, fmt.Errorf("query failed: %s", body.Error)
	}
	out := make([]Series, 0, len(body.Data.Result))
	for _, r := range body.Data.Result {
		s := Series{Labels: r.Metric, Points: make([][2]float64, 0, len(r.Values))}
		for _, v := range r.Values {
			ts, _ := v[0].(float64)
			str, _ := v[1].(string)
			f, err := strconv.ParseFloat(str, 64)
			if err != nil {
				continue
			}
			s.Points = append(s.Points, [2]float64{ts, f})
		}
		out = append(out, s)
	}
	return out, nil
}

// Proxy forwards a read-only Prometheus API request (for Grafana) to VictoriaMetrics.
func (c *Client) Proxy(w http.ResponseWriter, r *http.Request, path string) {
	target := c.base + "/api/v1/" + path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	var body io.Reader
	if r.Method == http.MethodPost {
		body = r.Body
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		http.Error(w, "metrics store unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}
