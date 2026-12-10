// Package logs writes log entries to VictoriaLogs and queries them back.
//
// Writes go through a bounded in-memory buffer: receivers add entries without waiting on the
// network, and one flusher sends them in batches. If VictoriaLogs is slow or down the buffer
// holds entries (up to its byte limit) and the flusher retries with backoff, so short outages
// lose nothing.
package logs

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// StreamFields are the fields VictoriaLogs groups entries into streams by. They have low
// cardinality (one stream per source address).
const StreamFields = "host,device_id"

const (
	batchMaxEntries = 2000
	batchMaxBytes   = 4 << 20
	flushEvery      = time.Second
)

// Client buffers entries for VictoriaLogs and runs queries against it.
type Client struct {
	base string
	http *http.Client
	log  *slog.Logger

	mu       sync.Mutex
	cond     *sync.Cond
	buf      [][]byte // JSON lines waiting to be written, oldest first
	bufBytes int
	maxBytes int
	closed   bool

	healthy    atomic.Bool
	written    atomic.Uint64
	dropped    atomic.Uint64
	writeFails atomic.Uint64
	lastErr    atomic.Value // string
}

// New returns a client for the VictoriaLogs at base. maxBytes caps the memory used by entries
// waiting to be written.
func New(base string, maxBytes int, log *slog.Logger) *Client {
	c := &Client{
		base:     base,
		http:     &http.Client{Timeout: 30 * time.Second},
		log:      log,
		maxBytes: maxBytes,
	}
	c.cond = sync.NewCond(&c.mu)
	c.lastErr.Store("")
	return c
}

// Add queues one entry, encoded as a single JSON object without a trailing newline. When the
// buffer is full and wait is false the entry is dropped and Add returns false. When wait is
// true Add blocks until there is room or ctx is done; TCP receivers use this so the sender
// is slowed down instead of losing messages.
func (c *Client) Add(ctx context.Context, line []byte, wait bool) bool {
	n := len(line) + 1
	c.mu.Lock()
	defer c.mu.Unlock()
	if wait && c.bufBytes+n > c.maxBytes && !c.closed {
		stop := context.AfterFunc(ctx, func() {
			c.mu.Lock()
			c.cond.Broadcast()
			c.mu.Unlock()
		})
		for c.bufBytes+n > c.maxBytes && !c.closed && ctx.Err() == nil {
			c.cond.Wait()
		}
		stop()
	}
	if c.closed || c.bufBytes+n > c.maxBytes {
		c.dropped.Add(1)
		return false
	}
	c.buf = append(c.buf, line)
	c.bufBytes += n
	return true
}

// Run sends buffered entries until ctx is done, then makes a last attempt to send what is left.
func (c *Client) Run(ctx context.Context) {
	t := time.NewTicker(flushEvery)
	defer t.Stop()
	backoff := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			for c.flushOnce(sctx) > 0 {
			}
			cancel()
			c.mu.Lock()
			c.closed = true
			c.cond.Broadcast()
			c.mu.Unlock()
			return
		case <-t.C:
		}
		if backoff > 0 {
			select {
			case <-ctx.Done():
				continue
			case <-time.After(backoff):
			}
		}
		for {
			n := c.flushOnce(ctx)
			if n < 0 {
				backoff = min(max(backoff*2, time.Second), 30*time.Second)
				break
			}
			backoff = 0
			if n < batchMaxEntries {
				break
			}
		}
	}
}

// flushOnce sends up to one batch. It returns the number of entries sent, or -1 on failure
// (the entries stay buffered).
func (c *Client) flushOnce(ctx context.Context) int {
	c.mu.Lock()
	n, size := 0, 0
	for n < len(c.buf) && n < batchMaxEntries && size < batchMaxBytes {
		size += len(c.buf[n]) + 1
		n++
	}
	if n == 0 {
		c.mu.Unlock()
		return 0
	}
	var body bytes.Buffer
	body.Grow(size)
	for _, l := range c.buf[:n] {
		body.Write(l)
		body.WriteByte('\n')
	}
	c.mu.Unlock()

	if err := c.post(ctx, &body); err != nil {
		c.writeFails.Add(1)
		c.lastErr.Store(err.Error())
		if c.healthy.Swap(false) || c.writeFails.Load() == 1 {
			c.log.Warn("victorialogs write failed; keeping entries buffered", "err", err, "entries", n)
		}
		return -1
	}
	if !c.healthy.Swap(true) && c.writeFails.Load() > 0 {
		c.log.Info("victorialogs writes recovered")
	}
	c.lastErr.Store("")
	c.written.Add(uint64(n))

	c.mu.Lock()
	// Only this goroutine removes entries, so the first n are still the ones that were sent.
	for i := 0; i < n; i++ {
		c.bufBytes -= len(c.buf[i]) + 1
		c.buf[i] = nil
	}
	c.buf = c.buf[n:]
	if len(c.buf) == 0 {
		c.buf = nil // release the backing array after a burst
	}
	c.cond.Broadcast()
	c.mu.Unlock()
	return n
}

func (c *Client) post(ctx context.Context, body *bytes.Buffer) error {
	q := url.Values{}
	q.Set("_stream_fields", StreamFields)
	q.Set("_msg_field", "_msg")
	q.Set("_time_field", "_time")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/insert/jsonline?"+q.Encode(), body)
	if err != nil {
		return err
	}
	// VictoriaLogs reads a form-encoded body as form fields, so the type must be set.
	req.Header.Set("Content-Type", "application/stream+json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("status %d: %s", resp.StatusCode, bytes.TrimSpace(msg))
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// Stats describes the write path.
type Stats struct {
	Healthy       bool   `json:"healthy"`
	Written       uint64 `json:"written"`
	Buffered      int    `json:"buffered"`
	BufferedBytes int    `json:"buffered_bytes"`
	BufferLimit   int    `json:"buffer_limit_bytes"`
	DroppedFull   uint64 `json:"dropped_buffer_full"`
	WriteFailures uint64 `json:"write_failures"`
	LastError     string `json:"last_error"`
}

func (c *Client) Stats() Stats {
	c.mu.Lock()
	n, b := len(c.buf), c.bufBytes
	c.mu.Unlock()
	le, _ := c.lastErr.Load().(string)
	return Stats{
		Healthy: c.healthy.Load(), Written: c.written.Load(), Buffered: n, BufferedBytes: b, BufferLimit: c.maxBytes,
		DroppedFull: c.dropped.Load(), WriteFailures: c.writeFails.Load(), LastError: le,
	}
}

// Ping checks VictoriaLogs is reachable.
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

// ---------- queries ----------

// maxQueryBytes bounds how much of a query response is read.
const maxQueryBytes = 64 << 20

// Query runs a LogsQL query between start and end and returns the matching entries as maps of
// field name to value.
func (c *Client) Query(ctx context.Context, query string, start, end time.Time) ([]map[string]string, error) {
	v := url.Values{}
	v.Set("query", query)
	v.Set("start", start.UTC().Format(time.RFC3339Nano))
	v.Set("end", end.UTC().Format(time.RFC3339Nano))
	resp, err := c.select_(ctx, "/select/logsql/query", v)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out []map[string]string
	sc := bufio.NewScanner(io.LimitReader(resp.Body, maxQueryBytes))
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		m := map[string]string{}
		if err := json.Unmarshal(line, &m); err != nil {
			return nil, fmt.Errorf("decode log entry: %w", err)
		}
		out = append(out, m)
	}
	return out, sc.Err()
}

// HitSeries is the number of entries per step for one value of the grouping field.
type HitSeries struct {
	Value  string     `json:"value"`
	Points [][2]int64 `json:"points"` // [unix seconds, count]
	Total  int64      `json:"total"`
}

// Hits counts entries matching query per step between start and end, grouped by field.
func (c *Client) Hits(ctx context.Context, query string, start, end time.Time, step time.Duration, field string) ([]HitSeries, error) {
	v := url.Values{}
	v.Set("query", query)
	v.Set("start", start.UTC().Format(time.RFC3339Nano))
	v.Set("end", end.UTC().Format(time.RFC3339Nano))
	v.Set("step", strconv.FormatInt(int64(step/time.Second), 10)+"s")
	if field != "" {
		v.Set("field", field)
	}
	resp, err := c.select_(ctx, "/select/logsql/hits", v)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var body struct {
		Hits []struct {
			Fields     map[string]string `json:"fields"`
			Timestamps []string          `json:"timestamps"`
			Values     []int64           `json:"values"`
			Total      int64             `json:"total"`
		} `json:"hits"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxQueryBytes)).Decode(&body); err != nil {
		return nil, fmt.Errorf("decode hits: %w", err)
	}
	out := make([]HitSeries, 0, len(body.Hits))
	for _, h := range body.Hits {
		s := HitSeries{Value: h.Fields[field], Total: h.Total}
		for i, ts := range h.Timestamps {
			t, err := time.Parse(time.RFC3339Nano, ts)
			if err != nil || i >= len(h.Values) {
				continue
			}
			s.Points = append(s.Points, [2]int64{t.Unix(), h.Values[i]})
		}
		out = append(out, s)
	}
	return out, nil
}

// ErrQuery is returned when VictoriaLogs rejects a query.
var ErrQuery = errors.New("log query rejected")

func (c *Client) select_(ctx context.Context, path string, v url.Values) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewBufferString(v.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		resp.Body.Close()
		if resp.StatusCode == http.StatusBadRequest {
			return nil, fmt.Errorf("%w: %s", ErrQuery, bytes.TrimSpace(msg))
		}
		return nil, fmt.Errorf("victorialogs status %d: %s", resp.StatusCode, bytes.TrimSpace(msg))
	}
	return resp, nil
}

// Quote returns s as a LogsQL quoted string.
func Quote(s string) string { return strconv.Quote(s) }
