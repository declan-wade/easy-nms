package syslog

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/declan-wade/easy-nms/internal/store"
)

func TestFrameReader(t *testing.T) {
	long := strings.Repeat("x", MaxMessage+10)
	in := "<13>first\n" + // LF
		"<13>second\r\n" + // CRLF
		"11 <13>counted" + // octet counting, directly followed by the next frame
		"<13>nul terminated\x00" +
		"\n\n" + // blank lines between frames
		fmt.Sprintf("%d %s", len(long), long) + // oversized counted frame
		long + "\n" + // oversized delimited frame
		"<13>last without newline"
	fr := newFrameReader(strings.NewReader(in))
	var got []string
	var trunc []bool
	for {
		m, tr, err := fr.next()
		if len(m) > 0 {
			got = append(got, string(m))
			trunc = append(trunc, tr)
		}
		if err != nil {
			if err != io.EOF {
				t.Fatal(err)
			}
			break
		}
	}
	want := []string{"<13>first", "<13>second", "<13>counted", "<13>nul terminated", long[:MaxMessage], long[:MaxMessage], "<13>last without newline"}
	if len(got) != len(want) {
		t.Fatalf("got %d frames %q, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("frame %d = %.40q, want %.40q", i, got[i], want[i])
		}
	}
	if !trunc[4] || !trunc[5] || trunc[0] {
		t.Errorf("truncation flags %v", trunc)
	}
}

func TestRateLimit(t *testing.T) {
	r := &Receiver{log: slog.New(slog.NewTextHandler(io.Discard, nil)), opts: Options{RatePerMinute: 3}, counts: map[netip.Addr]int{}}
	a := netip.MustParseAddr("10.0.0.1")
	b := netip.MustParseAddr("10.0.0.2")
	now := time.Now()
	for i := 0; i < 3; i++ {
		if !r.allow(a, now) {
			t.Fatalf("message %d dropped", i)
		}
	}
	if r.allow(a, now) {
		t.Fatal("4th message allowed")
	}
	if !r.allow(b, now) {
		t.Fatal("other source limited")
	}
	if !r.allow(a, now.Add(time.Minute)) {
		t.Fatal("not reset after a minute")
	}
}

func TestParseAllow(t *testing.T) {
	p, err := ParseAllow([]string{"192.168.1.0/24", "10.0.0.5", "fd00::/8"})
	if err != nil {
		t.Fatal(err)
	}
	r := &Receiver{opts: Options{Allow: p}}
	for addr, want := range map[string]bool{"192.168.1.77": true, "10.0.0.5": true, "10.0.0.6": false, "fd00::1": true, "8.8.8.8": false} {
		if got := r.allowed(netip.MustParseAddr(addr)); got != want {
			t.Errorf("allowed(%s) = %v", addr, got)
		}
	}
	if _, err := ParseAllow([]string{"nope"}); err == nil {
		t.Fatal("bad entry accepted")
	}
}

type memSink struct {
	mu    sync.Mutex
	lines []map[string]any
	full  bool
}

func (s *memSink) Add(_ context.Context, line []byte, _ bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.full {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		panic(err)
	}
	s.lines = append(s.lines, m)
	return true
}

func (s *memSink) wait(t *testing.T, n int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		if len(s.lines) >= n {
			out := append([]map[string]any(nil), s.lines...)
			s.mu.Unlock()
			return out
		}
		s.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d messages", n)
	return nil
}

type fakeDevices []*store.Device

func (f fakeDevices) ListDevices(context.Context) ([]*store.Device, error) { return f, nil }

func (f fakeDevices) GetDeviceByHost(_ context.Context, host string) (*store.Device, error) {
	for _, d := range f {
		if d.Host == host {
			return d, nil
		}
	}
	return nil, store.ErrNotFound
}

func freePort(t *testing.T) string {
	// A port free for both UDP and TCP.
	for i := 0; i < 20; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		l.Close()
		pc, err := net.ListenPacket("udp", addr)
		if err == nil {
			pc.Close()
			return addr
		}
	}
	t.Fatal("no free port")
	return ""
}

func TestReceiverEndToEnd(t *testing.T) {
	sink := &memSink{}
	devs := fakeDevices{{ID: 7, Host: "127.0.0.1", Name: "lab-gw"}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := New(sink, devs, log, Options{RatePerMinute: 100})
	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx, addr); close(done) }()
	defer func() { cancel(); <-done }()

	// Wait for the device map and both listeners.
	var tc net.Conn
	var err error
	for i := 0; i < 100; i++ {
		if tc, err = net.Dial("tcp", addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	for i := 0; i < 100; i++ {
		if _, ok := r.devs.lookup(netip.MustParseAddr("127.0.0.1")); ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	uc, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	if _, err := uc.Write([]byte("<11>Dec 10 01:02:03 gw kernel: udp message")); err != nil {
		t.Fatal(err)
	}
	msg := "<14>1 2026-12-10T01:02:03Z gw app 42 ID1 - tcp counted"
	if _, err := fmt.Fprintf(tc, "%d %s<13>tcp newline\n", len(msg), msg); err != nil {
		t.Fatal(err)
	}
	lines := sink.wait(t, 3)
	byMsg := map[string]map[string]any{}
	for _, l := range lines {
		byMsg[l["_msg"].(string)] = l
	}
	u := byMsg["udp message"]
	if u == nil || u["proto"] != "udp" || u["severity"] != "err" || u["level"] != float64(3) || u["device_id"] != "7" || u["device"] != "lab-gw" || u["app"] != "kernel" || u["host"] != "127.0.0.1" {
		t.Errorf("udp entry %v", u)
	}
	c := byMsg["tcp counted"]
	if c == nil || c["proto"] != "tcp" || c["format"] != "rfc5424" || c["procid"] != "42" || c["msgid"] != "ID1" {
		t.Errorf("tcp counted entry %v", c)
	}
	if byMsg["tcp newline"] == nil {
		t.Errorf("tcp newline entry missing: %v", lines)
	}
	if s := r.Stats(); s.Accepted != 3 || s.Received != 3 {
		t.Errorf("stats %+v", s)
	}
}

func TestHandleFilters(t *testing.T) {
	sink := &memSink{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	allow, _ := ParseAllow([]string{"10.0.0.0/8"})
	r := New(sink, fakeDevices{}, log, Options{Allow: allow, DropUnknown: true, RatePerMinute: 0})
	r.devs.byAddr = map[netip.Addr]deviceRef{netip.MustParseAddr("10.0.0.1"): {ID: 1, Name: "a"}}
	ctx := context.Background()
	r.handle(ctx, []byte("<13>known"), netip.MustParseAddr("10.0.0.1"), "udp", false)
	r.handle(ctx, []byte("<13>unknown"), netip.MustParseAddr("10.0.0.2"), "udp", false)
	r.handle(ctx, []byte("<13>denied"), netip.MustParseAddr("192.168.0.1"), "udp", false)
	// IPv4-mapped IPv6 sources are matched as IPv4.
	r.handle(ctx, []byte("<13>mapped"), netip.MustParseAddr("::ffff:10.0.0.1"), "udp", false)
	sink.full = true
	r.handle(ctx, []byte("<13>full"), netip.MustParseAddr("10.0.0.1"), "udp", false)
	if len(sink.lines) != 2 || sink.lines[0]["_msg"] != "known" || sink.lines[1]["host"] != "10.0.0.1" {
		t.Fatalf("lines %v", sink.lines)
	}
	s := r.Stats()
	if s.DroppedUnknown != 1 || s.DroppedDenied != 1 || s.DroppedFull != 1 || s.Accepted != 2 {
		t.Fatalf("stats %+v", s)
	}
}

func TestEncodeEmptyMessage(t *testing.T) {
	b := encode(Parse([]byte("<13>1 - - - - - -")), time.Now(), netip.MustParseAddr("10.0.0.9"), "udp", deviceRef{}, false)
	if !bytes.Contains(b, []byte(`"_msg":"-"`)) || bytes.Contains(b, []byte("device_id")) {
		t.Fatalf("%s", b)
	}
}

func TestDeviceMapLooksUpNewDevices(t *testing.T) {
	devs := fakeDevices{}
	dm := newDeviceMap(&devs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	a := netip.MustParseAddr("10.0.0.9")
	if _, ok := dm.lookup(a); ok {
		t.Fatal("unknown address matched")
	}
	// A device added after the miss is not seen until the negative entry expires...
	devs = append(devs, &store.Device{ID: 3, Host: "10.0.0.9", SysName: "sw"})
	if _, ok := dm.lookup(a); ok {
		t.Fatal("negative cache not used")
	}
	// ...and a device added before the first message is matched straight away.
	b := netip.MustParseAddr("10.0.0.10")
	devs = append(devs, &store.Device{ID: 4, Host: "10.0.0.10"})
	if ref, ok := dm.lookup(b); !ok || ref.ID != 4 || ref.Name != "10.0.0.10" {
		t.Fatalf("got %+v %v", ref, ok)
	}
	dm.misses[a] = time.Now().Add(-missTTL)
	if ref, ok := dm.lookup(a); !ok || ref.Name != "sw" {
		t.Fatalf("after expiry got %+v %v", ref, ok)
	}
}
