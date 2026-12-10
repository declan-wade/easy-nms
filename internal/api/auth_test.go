package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/declan-wade/easy-nms/internal/auth"
	"github.com/declan-wade/easy-nms/internal/secret"
	"github.com/declan-wade/easy-nms/internal/store"
)

func testServer(t *testing.T) (*Server, *store.User) {
	t.Helper()
	st, err := store.OpenPath(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, err := secret.New("test-key")
	if err != nil {
		t.Fatal(err)
	}
	h, _ := auth.HashPassword("correct horse battery")
	u := &store.User{Username: "admin", PasswordHash: h, Role: "admin"}
	if err := st.CreateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	s, err := New(Deps{Store: st, Box: box, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return s, u
}

func call(s *Server, h http.HandlerFunc, u *store.User, method, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = r.WithContext(context.WithValue(context.WithValue(r.Context(), keyUser, u), keyIP, "192.0.2.1"))
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

func reload(t *testing.T, s *Server, id int64) *store.User {
	t.Helper()
	u, err := s.Store.GetUser(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestTOTPNeedsPassword(t *testing.T) {
	s, u := testServer(t)
	if w := call(s, s.totpBegin, u, "POST", `{"password":"wrong"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("begin with wrong password: %d %s", w.Code, w.Body)
	}
	if w := call(s, s.totpBegin, u, "POST", `{"password":"correct horse battery"}`); w.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", w.Code, w.Body)
	}
	// Turn TOTP on directly (confirming needs a live code).
	u = reload(t, s, u.ID)
	u.TOTPSecret = strings.TrimPrefix(u.TOTPSecret, pendingTOTP)
	if err := s.Store.UpdateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	u = reload(t, s, u.ID)
	if !u.TOTPEnabled {
		t.Fatal("TOTP not enabled after confirm")
	}
	if w := call(s, s.totpBegin, u, "POST", `{"password":"correct horse battery"}`); w.Code != http.StatusConflict {
		t.Fatalf("begin while enabled: %d, want 409", w.Code)
	}
	if w := call(s, s.totpDisable, u, "DELETE", `{"password":"wrong"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("disable with wrong password: %d", w.Code)
	}
	if !reload(t, s, u.ID).TOTPEnabled {
		t.Fatal("TOTP turned off by a wrong password")
	}
	if w := call(s, s.totpDisable, u, "DELETE", `{"password":"correct horse battery"}`); w.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", w.Code, w.Body)
	}
	if reload(t, s, u.ID).TOTPEnabled {
		t.Fatal("TOTP still on after disable")
	}
}

func TestLoginLimiterSweep(t *testing.T) {
	l := newLoginLimiter()
	old := time.Now().Add(-2 * loginWindow)
	for i := 0; i < loginMaxTracked; i++ {
		l.fail[strings.Repeat("x", 1)+string(rune(i))] = []time.Time{old}
	}
	l.failed("192.0.2.9")
	if len(l.fail) != 1 {
		t.Fatalf("tracked %d addresses after sweep, want 1", len(l.fail))
	}
	if l.blocked("192.0.2.10") || len(l.fail) != 1 {
		t.Fatal("blocked() on an unknown address should not add an entry")
	}
}
