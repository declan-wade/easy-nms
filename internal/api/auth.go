package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/declan-wade/easy-nms/internal/auth"
	"github.com/declan-wade/easy-nms/internal/store"
)

const (
	cookieName  = "easynms_session"
	sessionTTL  = 7 * 24 * time.Hour
	csrfHeader  = "X-CSRF-Token"
	pendingTOTP = "pending_totp_"
)

func userOf(r *http.Request) *store.User {
	u, _ := r.Context().Value(keyUser).(*store.User)
	return u
}

func (s *Server) setupStatus(w http.ResponseWriter, r *http.Request) {
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"needs_setup": n == 0})
}

type credsReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTP     string `json:"totp,omitempty"`
}

// setup creates the first admin account. It only works while no users exist.
func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	var req credsReq
	if !decode(w, r, &req) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		writeErr(w, http.StatusBadRequest, "username is required")
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	n, err := s.Store.CountUsers(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if n > 0 {
		writeErr(w, http.StatusConflict, "setup already completed")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	u := &store.User{Username: req.Username, PasswordHash: hash, Role: "admin"}
	if err := s.Store.CreateUser(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(r.Context(), u.Username, "setup", "created first admin from "+ipOf(r))
	s.startSession(w, r, u)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip := ipOf(r)
	if s.limiter.blocked(ip) {
		writeErr(w, http.StatusTooManyRequests, "too many failed logins; try again later")
		return
	}
	var req credsReq
	if !decode(w, r, &req) {
		return
	}
	u, err := s.Store.GetUserByName(r.Context(), strings.TrimSpace(req.Username))
	if err != nil {
		// Spend the same time as a real check so usernames cannot be probed by timing.
		auth.CheckPassword("$argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g", req.Password)
		s.limiter.failed(ip)
		writeErr(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	if !auth.CheckPassword(u.PasswordHash, req.Password) {
		s.limiter.failed(ip)
		s.Store.Audit(r.Context(), u.Username, "login_failed", ip)
		writeErr(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	if u.TOTPEnabled && !strings.HasPrefix(u.TOTPSecret, pendingTOTP) {
		if req.TOTP == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "TOTP code required", "totp_required": true})
			return
		}
		sec, err := s.Box.Open(u.TOTPSecret)
		if err != nil || !auth.CheckTOTP(sec, req.TOTP, time.Now()) {
			s.limiter.failed(ip)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid TOTP code", "totp_required": true})
			return
		}
	}
	s.limiter.reset(ip)
	s.Store.Audit(r.Context(), u.Username, "login", ip)
	s.startSession(w, r, u)
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User) {
	tok := auth.RandomToken(32)
	se := &store.Session{TokenHash: auth.HashToken(tok), UserID: u.ID, CSRF: auth.RandomToken(24), ExpiresAt: time.Now().Add(sessionTTL).Unix()}
	if err := s.Store.CreateSession(r.Context(), se); err != nil {
		s.storeErr(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: s.SecureCookies || s.isHTTPS(r), Expires: time.Unix(se.ExpiresAt, 0),
	})
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "csrf": se.CSRF})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		_ = s.Store.DeleteSession(r.Context(), auth.HashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	se, _ := r.Context().Value(keySession).(*store.Session)
	csrf := ""
	if se != nil {
		csrf = se.CSRF
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": userOf(r), "csrf": csrf})
}

// authenticate accepts a session cookie (with CSRF header on writes) or an API bearer token.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		write := r.Method != http.MethodGet && r.Method != http.MethodHead
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
			t, err := s.Store.GetTokenByHash(ctx, auth.HashToken(tok))
			if err != nil {
				writeErr(w, http.StatusUnauthorized, "invalid token")
				return
			}
			u, err := s.Store.GetUser(ctx, t.UserID)
			if err != nil {
				writeErr(w, http.StatusUnauthorized, "invalid token")
				return
			}
			// Prometheus proxy POSTs are reads.
			if write && t.Scope != "write" && !strings.HasPrefix(r.URL.Path, "/prometheus/") {
				writeErr(w, http.StatusForbidden, "token is read-only")
				return
			}
			if t.Scope != "write" && u.Role == "admin" {
				// A read-only token never grants admin writes.
				cp := *u
				cp.Role = "viewer"
				u = &cp
			}
			ctx = context.WithValue(ctx, keyUser, u)
			ctx = context.WithValue(ctx, keyToken, t)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		c, err := r.Cookie(cookieName)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "not logged in")
			return
		}
		hash := auth.HashToken(c.Value)
		se, err := s.Store.GetSession(ctx, hash)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		if write && r.Header.Get(csrfHeader) != se.CSRF {
			writeErr(w, http.StatusForbidden, "missing or invalid CSRF token")
			return
		}
		u, err := s.Store.GetUser(ctx, se.UserID)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		// Sliding expiry, refreshed at most once an hour.
		if exp := time.Now().Add(sessionTTL); exp.Unix()-se.ExpiresAt > 3600 {
			_ = s.Store.TouchSession(ctx, hash, exp.Unix())
		}
		ctx = context.WithValue(ctx, keyUser, u)
		ctx = context.WithValue(ctx, keySession, se)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := userOf(r)
		if u == nil || u.Role != "admin" {
			writeErr(w, http.StatusForbidden, "admin role required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- current user ----------

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decode(w, r, &req) {
		return
	}
	u := userOf(r)
	if !auth.CheckPassword(u.PasswordHash, req.Current) {
		writeErr(w, http.StatusBadRequest, "current password is wrong")
		return
	}
	if err := auth.ValidatePassword(req.New); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	h, err := auth.HashPassword(req.New)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	u.PasswordHash = h
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	_ = s.Store.DeleteUserSessions(r.Context(), u.ID)
	s.Store.Audit(r.Context(), u.Username, "password_changed", "")
	s.startSession(w, r, u)
}

// reauth checks the current password sent with a sensitive account change.
func (s *Server) reauth(w http.ResponseWriter, r *http.Request, u *store.User) bool {
	var req struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &req) {
		return false
	}
	ip := ipOf(r)
	if s.limiter.blocked(ip) {
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts; try again later")
		return false
	}
	if !auth.CheckPassword(u.PasswordHash, req.Password) {
		s.limiter.failed(ip)
		writeErr(w, http.StatusBadRequest, "current password is wrong")
		return false
	}
	return true
}

// totpBegin stores a pending secret and returns it for the authenticator app.
func (s *Server) totpBegin(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	if u.TOTPEnabled {
		// Starting again would replace the active secret and turn TOTP off until confirmed.
		writeErr(w, http.StatusConflict, "TOTP is already on; turn it off first")
		return
	}
	if !s.reauth(w, r, u) {
		return
	}
	sec := auth.NewTOTPSecret()
	sealed, err := s.Box.Seal(sec)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	u.TOTPSecret = pendingTOTP + sealed
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": sec, "url": auth.TOTPURL(sec, u.Username)})
}

func (s *Server) totpConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &req) {
		return
	}
	u := userOf(r)
	if !strings.HasPrefix(u.TOTPSecret, pendingTOTP) {
		writeErr(w, http.StatusBadRequest, "start TOTP enrolment first")
		return
	}
	sealed := strings.TrimPrefix(u.TOTPSecret, pendingTOTP)
	sec, err := s.Box.Open(sealed)
	if err != nil || !auth.CheckTOTP(sec, req.Code, time.Now()) {
		writeErr(w, http.StatusBadRequest, "code does not match")
		return
	}
	u.TOTPSecret = sealed
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(r.Context(), u.Username, "totp_enabled", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) totpDisable(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	if !s.reauth(w, r, u) {
		return
	}
	u.TOTPSecret = ""
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(r.Context(), u.Username, "totp_disabled", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- API tokens ----------

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	t, err := s.Store.ListTokens(r.Context(), userOf(r).ID)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name  string `json:"name"`
		Scope string `json:"scope"`
	}
	if !decode(w, r, &req) {
		return
	}
	u := userOf(r)
	if req.Scope != "read" && req.Scope != "write" {
		writeErr(w, http.StatusBadRequest, "scope must be read or write")
		return
	}
	if req.Scope == "write" && u.Role != "admin" {
		writeErr(w, http.StatusForbidden, "only admins can create write tokens")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	tok := auth.APITokenPrefix + auth.RandomToken(32)
	t := &store.APIToken{UserID: u.ID, Name: strings.TrimSpace(req.Name), TokenHash: auth.HashToken(tok), Scope: req.Scope}
	if err := s.Store.CreateToken(r.Context(), t); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(r.Context(), u.Username, "token_created", t.Name+" ("+t.Scope+")")
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "info": t})
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteToken(r.Context(), userOf(r).ID, id); err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- users (admin) ----------

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	u, err := s.Store.ListUsers(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Role != "admin" && req.Role != "viewer" {
		writeErr(w, http.StatusBadRequest, "role must be admin or viewer")
		return
	}
	if strings.TrimSpace(req.Username) == "" {
		writeErr(w, http.StatusBadRequest, "username is required")
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	h, _ := auth.HashPassword(req.Password)
	u := &store.User{Username: strings.TrimSpace(req.Username), PasswordHash: h, Role: req.Role}
	if err := s.Store.CreateUser(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(r.Context(), userOf(r).Username, "user_created", u.Username+" ("+u.Role+")")
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var req struct {
		Role      string `json:"role"`
		Password  string `json:"password,omitempty"`
		ResetTOTP bool   `json:"reset_totp,omitempty"`
	}
	if !decode(w, r, &req) {
		return
	}
	u, err := s.Store.GetUser(r.Context(), id)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if req.Role != "" {
		if req.Role != "admin" && req.Role != "viewer" {
			writeErr(w, http.StatusBadRequest, "role must be admin or viewer")
			return
		}
		if u.Role == "admin" && req.Role != "admin" {
			if n, _ := s.Store.CountAdmins(r.Context()); n <= 1 {
				writeErr(w, http.StatusBadRequest, "cannot demote the last admin")
				return
			}
		}
		u.Role = req.Role
	}
	if req.Password != "" {
		if err := auth.ValidatePassword(req.Password); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		u.PasswordHash, _ = auth.HashPassword(req.Password)
		_ = s.Store.DeleteUserSessions(r.Context(), u.ID)
	}
	if req.ResetTOTP {
		u.TOTPSecret = ""
	}
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(r.Context(), userOf(r).Username, "user_updated", u.Username)
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	u, err := s.Store.GetUser(r.Context(), id)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if u.ID == userOf(r).ID {
		writeErr(w, http.StatusBadRequest, "you cannot delete yourself")
		return
	}
	if u.Role == "admin" {
		if n, _ := s.Store.CountAdmins(r.Context()); n <= 1 {
			writeErr(w, http.StatusBadRequest, "cannot delete the last admin")
			return
		}
	}
	if err := s.Store.DeleteUser(r.Context(), id); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(r.Context(), userOf(r).Username, "user_deleted", u.Username)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	a, err := s.Store.ListAudit(r.Context(), 500)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}
