package syslog

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/declan-wade/easy-nms/internal/store"
)

// MaxMessage is the largest message accepted; longer messages are truncated.
const MaxMessage = 64 << 10

const (
	maxTCPConns    = 256
	tcpIdleTimeout = 10 * time.Minute
	udpReadBuffer  = 4 << 20
	udpQueue       = 65536
	udpQueueBytes  = 16 << 20
	maxRateSources = 10000
)

// Sink receives encoded log entries. logs.Client implements it.
type Sink interface {
	Add(ctx context.Context, line []byte, wait bool) bool
}

// DeviceLister is the part of the store the receiver needs.
type DeviceLister interface {
	ListDevices(ctx context.Context) ([]*store.Device, error)
	GetDeviceByHost(ctx context.Context, host string) (*store.Device, error)
}

// Options controls which messages are accepted.
type Options struct {
	// Allow lists source networks to accept. Empty accepts any source.
	Allow []netip.Prefix
	// DropUnknown discards messages whose source address is not a known device.
	DropUnknown bool
	// RatePerMinute caps messages accepted from one source address per minute. 0 disables the cap.
	RatePerMinute int
}

// ParseAllow turns addresses and CIDRs into prefixes.
func ParseAllow(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		if !strings.Contains(s, "/") {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, err
			}
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Receiver listens for syslog on UDP and TCP.
type Receiver struct {
	sink Sink
	devs *deviceMap
	log  *slog.Logger
	opts Options

	// Per-source rate limiting, counted in fixed one-minute windows.
	rmu    sync.Mutex
	window time.Time
	counts map[netip.Addr]int

	conns     atomic.Int32
	udpQueued atomic.Int64 // bytes of datagrams waiting for a worker
	stats     counters
}

type counters struct {
	received, accepted, droppedRate, droppedUnknown, droppedDenied, droppedFull, truncated, tcpRejected atomic.Uint64
}

// Stats are the receiver's counters since start.
type Stats struct {
	Received       uint64 `json:"received"`
	Accepted       uint64 `json:"accepted"`
	DroppedRate    uint64 `json:"dropped_rate_limit"`
	DroppedUnknown uint64 `json:"dropped_unknown_source"`
	DroppedDenied  uint64 `json:"dropped_not_allowed"`
	DroppedFull    uint64 `json:"dropped_buffer_full"`
	Truncated      uint64 `json:"truncated"`
	TCPConnections int32  `json:"tcp_connections"`
	TCPRejected    uint64 `json:"tcp_rejected"`
}

func New(sink Sink, devices DeviceLister, log *slog.Logger, opts Options) *Receiver {
	if len(opts.Allow) == 0 {
		log.Warn("syslog receiver accepts messages from any address; set EASYNMS_SYSLOG_ALLOW to restrict it")
	}
	return &Receiver{sink: sink, devs: newDeviceMap(devices, log), log: log, opts: opts, counts: map[netip.Addr]int{}}
}

func (r *Receiver) Stats() Stats {
	s := &r.stats
	return Stats{
		Received: s.received.Load(), Accepted: s.accepted.Load(), DroppedRate: s.droppedRate.Load(),
		DroppedUnknown: s.droppedUnknown.Load(), DroppedDenied: s.droppedDenied.Load(), DroppedFull: s.droppedFull.Load(),
		Truncated: s.truncated.Load(), TCPConnections: r.conns.Load(), TCPRejected: s.tcpRejected.Load(),
	}
}

// Run listens on UDP and TCP at addr (like ":1514") until ctx is done. A listener that fails is
// retried every 10 seconds, so a port conflict at start does not need a restart once fixed.
func (r *Receiver) Run(ctx context.Context, addr string) {
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); r.devs.run(ctx) }()
	go func() { defer wg.Done(); r.retry(ctx, "udp", addr, r.serveUDP) }()
	go func() { defer wg.Done(); r.retry(ctx, "tcp", addr, r.serveTCP) }()
	go func() { defer wg.Done(); r.report(ctx) }()
	wg.Wait()
}

func (r *Receiver) retry(ctx context.Context, proto, addr string, serve func(context.Context, string) error) {
	for ctx.Err() == nil {
		err := serve(ctx, addr)
		if ctx.Err() != nil {
			return
		}
		r.log.Error("syslog receiver stopped; retrying in 10s", "proto", proto, "addr", addr, "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

// report logs dropped message counts once a minute, so drops are visible without debug logging.
func (r *Receiver) report(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	var last Stats
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s := r.Stats()
		if d := s.DroppedRate - last.DroppedRate; d > 0 {
			r.log.Warn("syslog messages dropped by rate limit", "count", d, "limit_per_minute", r.opts.RatePerMinute)
		}
		if d := s.DroppedFull - last.DroppedFull; d > 0 {
			r.log.Warn("syslog messages dropped: write buffer full (is VictoriaLogs reachable?)", "count", d)
		}
		if d := s.DroppedDenied - last.DroppedDenied; d > 0 {
			r.log.Warn("syslog messages dropped: source not in EASYNMS_SYSLOG_ALLOW", "count", d)
		}
		if d := s.TCPRejected - last.TCPRejected; d > 0 {
			r.log.Warn("syslog TCP connections rejected: connection limit reached", "count", d, "limit", maxTCPConns)
		}
		last = s
	}
}

// udpPacket is a datagram waiting to be processed.
type udpPacket struct {
	data []byte
	src  netip.Addr
	at   time.Time
}

func (r *Receiver) serveUDP(ctx context.Context, addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	conn := pc.(*net.UDPConn)
	_ = conn.SetReadBuffer(udpReadBuffer) // best effort; the kernel caps it at net.core.rmem_max
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	r.log.Info("syslog receiver listening", "proto", "udp", "addr", addr)

	// The read loop only copies datagrams off the socket; parsing and queueing happen in
	// workers, so a burst is absorbed by this queue instead of overflowing the kernel buffer.
	queue := make(chan udpPacket, udpQueue)
	var wg sync.WaitGroup
	for range max(2, runtime.GOMAXPROCS(0)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range queue {
				r.udpQueued.Add(-int64(len(p.data)))
				// UDP has no flow control: when the write buffer is full the message is dropped
				// rather than stalling, which would only move the loss into the kernel.
				r.handleAt(ctx, p.data, p.src, "udp", false, p.at)
			}
		}()
	}
	defer wg.Wait()
	defer close(queue)

	buf := make([]byte, MaxMessage+1)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		if n > MaxMessage {
			n = MaxMessage
			r.stats.truncated.Add(1)
		}
		if r.udpQueued.Load()+int64(n) > udpQueueBytes {
			r.stats.received.Add(1)
			r.stats.droppedFull.Add(1)
			continue
		}
		p := udpPacket{data: append([]byte(nil), buf[:n]...), src: src.Addr(), at: time.Now()}
		select {
		case queue <- p:
			r.udpQueued.Add(int64(n))
		default:
			r.stats.received.Add(1)
			r.stats.droppedFull.Add(1)
		}
	}
}

func (r *Receiver) serveTCP(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	defer ln.Close()
	r.log.Info("syslog receiver listening", "proto", "tcp", "addr", addr)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		src := addrOf(c.RemoteAddr())
		if !r.allowed(src) {
			r.stats.droppedDenied.Add(1)
			c.Close()
			continue
		}
		if r.conns.Add(1) > maxTCPConns {
			r.conns.Add(-1)
			r.stats.tcpRejected.Add(1)
			c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer r.conns.Add(-1)
			r.serveConn(ctx, c, src)
		}()
	}
}

func addrOf(a net.Addr) netip.Addr {
	if ta, ok := a.(*net.TCPAddr); ok {
		return ta.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

func (r *Receiver) serveConn(ctx context.Context, c net.Conn, src netip.Addr) {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	defer c.Close()
	fr := newFrameReader(c)
	for {
		_ = c.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		msg, truncated, err := fr.next()
		if len(msg) > 0 {
			if truncated {
				r.stats.truncated.Add(1)
			}
			// TCP waits for buffer space, so a sender is slowed down instead of losing messages.
			r.handle(ctx, msg, src, "tcp", true)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				r.log.Debug("syslog tcp connection closed", "source", src, "err", err)
			}
			return
		}
	}
}

func (r *Receiver) allowed(a netip.Addr) bool {
	if len(r.opts.Allow) == 0 {
		return true
	}
	for _, p := range r.opts.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// allow applies the per-source rate limit. It returns false when the message should be dropped.
func (r *Receiver) allow(a netip.Addr, now time.Time) bool {
	if r.opts.RatePerMinute <= 0 {
		return true
	}
	r.rmu.Lock()
	defer r.rmu.Unlock()
	if now.Sub(r.window) >= time.Minute {
		r.window = now
		r.counts = map[netip.Addr]int{}
	}
	c, seen := r.counts[a]
	if !seen && len(r.counts) >= maxRateSources {
		// Bound memory when flooded from many (likely spoofed) addresses.
		return false
	}
	if c >= r.opts.RatePerMinute {
		return false
	}
	r.counts[a] = c + 1
	return true
}

// handle parses, filters and queues one message received now.
func (r *Receiver) handle(ctx context.Context, raw []byte, src netip.Addr, proto string, wait bool) {
	r.handleAt(ctx, raw, src, proto, wait, time.Now())
}

// handleAt parses, filters and queues one message received at now.
func (r *Receiver) handleAt(ctx context.Context, raw []byte, src netip.Addr, proto string, wait bool, now time.Time) {
	src = src.Unmap()
	r.stats.received.Add(1)
	if !r.allowed(src) {
		r.stats.droppedDenied.Add(1)
		return
	}
	if !r.allow(src, now) {
		r.stats.droppedRate.Add(1)
		return
	}
	dev, known := r.devs.lookup(src)
	if !known && r.opts.DropUnknown {
		r.stats.droppedUnknown.Add(1)
		return
	}
	m := Parse(raw)
	line := encode(m, now, src, proto, dev, known)
	if !r.sink.Add(ctx, line, wait) {
		r.stats.droppedFull.Add(1)
		return
	}
	r.stats.accepted.Add(1)
}

// entry is the JSON object stored in VictoriaLogs. Empty fields are left out: VictoriaLogs
// treats a missing field as an empty value, so filters still work.
type entry struct {
	Time        string `json:"_time"`
	Msg         string `json:"_msg"`
	Host        string `json:"host"`
	DeviceID    string `json:"device_id,omitempty"`
	Device      string `json:"device,omitempty"`
	Severity    string `json:"severity"`
	Level       int    `json:"level"`
	Facility    string `json:"facility"`
	Format      string `json:"format"`
	Proto       string `json:"proto"`
	Hostname    string `json:"hostname,omitempty"`
	App         string `json:"app,omitempty"`
	ProcID      string `json:"procid,omitempty"`
	MsgID       string `json:"msgid,omitempty"`
	SD          string `json:"sd,omitempty"`
	DeviceTime  string `json:"device_time,omitempty"`
	CEFVendor   string `json:"cef_vendor,omitempty"`
	CEFProduct  string `json:"cef_product,omitempty"`
	CEFName     string `json:"cef_name,omitempty"`
	CEFSeverity string `json:"cef_severity,omitempty"`
	CEFID       string `json:"cef_id,omitempty"`
}

// encode builds the JSON line stored in VictoriaLogs.
func encode(m Message, now time.Time, src netip.Addr, proto string, dev deviceRef, known bool) []byte {
	e := entry{
		Time: now.UTC().Format(time.RFC3339Nano), Msg: m.Msg, Host: src.String(),
		Severity: SeverityName(m.Severity), Level: m.Severity, Facility: FacilityName(m.Facility),
		Format: m.Format, Proto: proto, Hostname: m.Hostname, App: m.AppName, ProcID: m.ProcID,
		MsgID: m.MsgID, SD: m.Structured, DeviceTime: m.DeviceTime,
	}
	if e.Msg == "" {
		// VictoriaLogs needs a non-empty message field.
		e.Msg = "-"
	}
	if known {
		e.DeviceID = strconv.FormatInt(dev.ID, 10)
		e.Device = dev.Name
	}
	if cef, ok := ParseCEF(m.Msg); ok {
		e.CEFVendor, e.CEFProduct, e.CEFName, e.CEFSeverity, e.CEFID = cef.Vendor, cef.Product, cef.Name, cef.Severity, cef.SignatureID
	}
	b, _ := json.Marshal(e)
	return b
}

// ---------- TCP framing ----------

// frameReader splits a TCP stream into messages. Each frame is detected separately (RFC 6587):
// a frame starting with a digit is octet counted ("LEN SP MSG"), anything else is terminated by
// LF (with an optional CR) or NUL.
type frameReader struct {
	r *bufio.Reader
}

func newFrameReader(rd io.Reader) *frameReader {
	return &frameReader{r: bufio.NewReaderSize(rd, 64<<10)}
}

// next returns the next message. truncated is true when the message was longer than
// MaxMessage and the rest of it was discarded.
func (f *frameReader) next() (msg []byte, truncated bool, err error) {
	// Skip blank delimiters between frames.
	for {
		b, err := f.r.Peek(1)
		if err != nil {
			return nil, false, err
		}
		if b[0] != '\n' && b[0] != '\r' && b[0] != 0 && b[0] != ' ' {
			break
		}
		_, _ = f.r.ReadByte()
	}
	b, _ := f.r.Peek(1)
	if b[0] >= '1' && b[0] <= '9' {
		if n, ok := f.octetLen(); ok {
			return f.readCounted(n)
		}
	}
	return f.readDelimited()
}

// octetLen reads "LEN SP" when the frame has that form. If it does not, nothing is consumed.
func (f *frameReader) octetLen() (int, bool) {
	head, _ := f.r.Peek(11)
	sp := -1
	for i, c := range head {
		if c == ' ' {
			sp = i
			break
		}
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	if sp <= 0 {
		return 0, false
	}
	n, err := strconv.Atoi(string(head[:sp]))
	if err != nil || n <= 0 {
		return 0, false
	}
	_, _ = f.r.Discard(sp + 1)
	return n, true
}

func (f *frameReader) readCounted(n int) ([]byte, bool, error) {
	keep := min(n, MaxMessage)
	msg := make([]byte, keep)
	if _, err := io.ReadFull(f.r, msg); err != nil {
		return nil, false, err
	}
	if n > keep {
		if _, err := f.r.Discard(n - keep); err != nil {
			return msg, true, err
		}
		return msg, true, nil
	}
	return msg, false, nil
}

func (f *frameReader) readDelimited() ([]byte, bool, error) {
	var msg []byte
	truncated := false
	for {
		// Peek fills the buffer if it is empty; then scan everything already buffered.
		if _, err := f.r.Peek(1); err != nil {
			if len(msg) > 0 && errors.Is(err, io.EOF) {
				// A final message without a trailing delimiter.
				return trimCR(msg), truncated, io.EOF
			}
			return trimCR(msg), truncated, err
		}
		buf, _ := f.r.Peek(f.r.Buffered())
		end := -1
		for i, c := range buf {
			if c == '\n' || c == 0 {
				end = i
				break
			}
		}
		if end >= 0 {
			msg = appendCapped(msg, buf[:end], &truncated)
			_, _ = f.r.Discard(end + 1)
			return trimCR(msg), truncated, nil
		}
		msg = appendCapped(msg, buf, &truncated)
		_, _ = f.r.Discard(len(buf))
	}
}

func appendCapped(msg, data []byte, truncated *bool) []byte {
	room := MaxMessage - len(msg)
	if len(data) > room {
		*truncated = true
		data = data[:max(room, 0)]
	}
	return append(msg, data...)
}

func trimCR(b []byte) []byte {
	for len(b) > 0 && b[len(b)-1] == '\r' {
		b = b[:len(b)-1]
	}
	return b
}

// ---------- device lookup ----------

type deviceRef struct {
	ID   int64
	Name string
}

// deviceMap maps source addresses to devices. Devices added by hostname are resolved to their
// addresses. The map is rebuilt every minute. An address that is not in the map is looked up
// in the database straight away (so a device added a moment ago is matched at once), and the
// answer "not a device" is remembered for 10 s so unknown senders do not cost a query each.
type deviceMap struct {
	src DeviceLister
	log *slog.Logger

	mu      sync.Mutex
	byAddr  map[netip.Addr]deviceRef
	misses  map[netip.Addr]time.Time
	refresh chan struct{}
}

const missTTL = 10 * time.Second

func newDeviceMap(src DeviceLister, log *slog.Logger) *deviceMap {
	return &deviceMap{src: src, log: log, byAddr: map[netip.Addr]deviceRef{}, misses: map[netip.Addr]time.Time{}, refresh: make(chan struct{}, 1)}
}

func (d *deviceMap) lookup(a netip.Addr) (deviceRef, bool) {
	d.mu.Lock()
	ref, ok := d.byAddr[a]
	missed, wasMiss := d.misses[a]
	d.mu.Unlock()
	if ok {
		return ref, true
	}
	if wasMiss && time.Since(missed) < missTTL {
		return deviceRef{}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	dev, err := d.src.GetDeviceByHost(ctx, a.String())
	cancel()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err == nil {
		ref = deviceRef{ID: dev.ID, Name: displayName(dev)}
		d.byAddr[a] = ref
		delete(d.misses, a)
		return ref, true
	}
	if len(d.misses) >= maxRateSources {
		d.misses = map[netip.Addr]time.Time{}
	}
	d.misses[a] = time.Now()
	// The address may belong to a device that was added by hostname; re-resolve those soon.
	select {
	case d.refresh <- struct{}{}:
	default:
	}
	return deviceRef{}, false
}

func (d *deviceMap) run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	var last time.Time
	for {
		d.load(ctx)
		last = time.Now()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.refresh:
			// Unknown senders can ask for a reload on every miss; do it at most every 10 s.
			if wait := missTTL - time.Since(last); wait > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
		}
	}
}

func (d *deviceMap) load(ctx context.Context) {
	devs, err := d.src.ListDevices(ctx)
	if err != nil {
		if ctx.Err() == nil {
			d.log.Warn("syslog: list devices", "err", err)
		}
		return
	}
	m := make(map[netip.Addr]deviceRef, len(devs))
	for _, dev := range devs {
		ref := deviceRef{ID: dev.ID, Name: displayName(dev)}
		if a, err := netip.ParseAddr(dev.Host); err == nil {
			m[a.Unmap()] = ref
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		addrs, err := net.DefaultResolver.LookupNetIP(rctx, "ip", dev.Host)
		cancel()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if _, taken := m[a.Unmap()]; !taken {
				m[a.Unmap()] = ref
			}
		}
	}
	d.mu.Lock()
	d.byAddr = m
	d.misses = map[netip.Addr]time.Time{}
	d.mu.Unlock()
}

func displayName(d *store.Device) string {
	switch {
	case d.Name != "":
		return d.Name
	case d.SysName != "":
		return d.SysName
	}
	return d.Host
}
