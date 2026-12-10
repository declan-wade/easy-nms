// Package api serves the REST API, server-sent events, the Prometheus read proxy and the embedded UI.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/declan-wade/easy-nms/internal/alert"
	"github.com/declan-wade/easy-nms/internal/discovery"
	"github.com/declan-wade/easy-nms/internal/events"
	"github.com/declan-wade/easy-nms/internal/logs"
	"github.com/declan-wade/easy-nms/internal/metrics"
	"github.com/declan-wade/easy-nms/internal/poller"
	"github.com/declan-wade/easy-nms/internal/secret"
	"github.com/declan-wade/easy-nms/internal/store"
	"github.com/declan-wade/easy-nms/internal/syslog"
)

type Deps struct {
	Store          *store.Store
	Box            *secret.Box
	Poller         *poller.Poller
	Discovery      *discovery.Discovery
	Alerts         *alert.Engine
	Notifier       *alert.Notifier
	VM             *metrics.Client
	Bus            *events.Bus
	Log            *slog.Logger
	UI             fs.FS // built frontend (may be nil)
	TrustedProxies []string
	SecureCookies  bool
	Version        string
	OnCredsChanged func()
	Logs           *logs.Client     // VictoriaLogs (may be nil)
	Syslog         *syslog.Receiver // nil when the syslog receiver is disabled
	SyslogListen   string
}

type Server struct {
	Deps
	proxies []netip.Prefix
	limiter *loginLimiter
}

func New(d Deps) (*Server, error) {
	s := &Server{Deps: d, limiter: newLoginLimiter()}
	for _, p := range d.TrustedProxies {
		if !strings.Contains(p, "/") {
			if strings.Contains(p, ":") {
				p += "/128"
			} else {
				p += "/32"
			}
		}
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, err
		}
		s.proxies = append(s.proxies, pfx)
	}
	return s, nil
}

func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(s.withClientIP)
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders)

	r.Get("/healthz", s.healthz)

	r.Route("/api", func(r chi.Router) {
		r.Use(jsonOnly)
		r.Get("/setup/status", s.setupStatus)
		r.Post("/setup", s.setup)
		r.Post("/auth/login", s.login)
		r.Post("/auth/logout", s.logout)

		r.Group(func(r chi.Router) {
			r.Use(s.authenticate)
			r.Get("/auth/me", s.me)
			r.Get("/meta", s.meta)
			r.Get("/dashboard", s.dashboard)
			r.Get("/events/stream", s.stream)

			r.Get("/devices", s.listDevices)
			r.Get("/devices/{id}", s.getDevice)
			r.Get("/devices/{id}/graph", s.deviceGraph)
			r.Get("/interfaces", s.listAllInterfaces)
			r.Get("/interfaces/{id}", s.getInterface)
			r.Get("/interfaces/{id}/graph", s.interfaceGraph)
			r.Get("/credentials", s.listCredentials)
			r.Get("/discovery", s.listJobs)
			r.Get("/rules", s.listRules)
			r.Get("/alerts", s.listAlerts)
			r.Get("/channels", s.listChannels)
			r.Get("/events", s.listEvents)
			r.Get("/logs", s.listLogs)
			r.Get("/logs/hits", s.logHits)
			r.Get("/logs/status", s.logStatus)
			r.Get("/profiles", s.listProfiles)
			r.Get("/profiles/{name}", s.getProfile)
			r.Get("/tokens", s.listTokens)
			r.Post("/me/password", s.changePassword)
			r.Post("/me/totp", s.totpBegin)
			r.Post("/me/totp/confirm", s.totpConfirm)
			r.Delete("/me/totp", s.totpDisable)
			r.Post("/tokens", s.createToken)
			r.Delete("/tokens/{id}", s.deleteToken)

			r.Group(func(r chi.Router) {
				r.Use(s.requireAdmin)
				r.Post("/devices", s.createDevice)
				r.Put("/devices/{id}", s.updateDevice)
				r.Delete("/devices/{id}", s.deleteDevice)
				r.Post("/devices/{id}/poll", s.pollDevice)
				r.Post("/devices/{id}/rediscover", s.rediscoverDevice)
				r.Post("/credentials", s.saveCredential)
				r.Put("/credentials/{id}", s.saveCredential)
				r.Delete("/credentials/{id}", s.deleteCredential)
				r.Post("/credentials/test", s.testCredential)
				r.Post("/discovery", s.startDiscovery)
				r.Post("/rules", s.saveRule)
				r.Put("/rules/{id}", s.saveRule)
				r.Delete("/rules/{id}", s.deleteRule)
				r.Post("/alerts/{id}/ack", s.ackAlert)
				r.Post("/alerts/{id}/resolve", s.resolveAlert)
				r.Post("/channels", s.saveChannel)
				r.Put("/channels/{id}", s.saveChannel)
				r.Delete("/channels/{id}", s.deleteChannel)
				r.Post("/channels/{id}/test", s.testChannel)
				r.Get("/users", s.listUsers)
				r.Post("/users", s.createUser)
				r.Put("/users/{id}", s.updateUser)
				r.Delete("/users/{id}", s.deleteUser)
				r.Get("/audit", s.listAudit)
				r.Post("/config/export", s.exportConfig)
				r.Post("/config/import", s.importConfig)
			})
		})
		r.NotFound(func(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusNotFound, "not found") })
	})

	// Read-only Prometheus API for Grafana (auth: API token as bearer).
	r.Group(func(r chi.Router) {
		r.Use(s.authenticate)
		for _, p := range []string{"query", "query_range", "series", "labels", "label/{name}/values", "status/buildinfo", "metadata"} {
			path := p
			h := func(w http.ResponseWriter, r *http.Request) {
				pp := path
				if strings.Contains(pp, "{name}") {
					pp = strings.Replace(pp, "{name}", chi.URLParam(r, "name"), 1)
				}
				s.VM.Proxy(w, r, pp)
			}
			r.Get("/prometheus/api/v1/"+path, h)
			r.Post("/prometheus/api/v1/"+path, h)
		}
	})

	if s.UI != nil {
		r.Handle("/*", spaHandler(s.UI))
	}
	return r
}

type ctxKey int

const (
	keyIP ctxKey = iota
	keyUser
	keySession
	keyToken
)

func (s *Server) withClientIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyIP, s.clientIP(r))))
	})
}

func ipOf(r *http.Request) string {
	v, _ := r.Context().Value(keyIP).(string)
	return v
}

// clientIP returns the caller's IP, honouring X-Forwarded-For only from trusted proxies.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !s.trusted(addr) {
		return host
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		// Walk from the right, skipping trusted proxies.
		for i := len(parts) - 1; i >= 0; i-- {
			p := strings.TrimSpace(parts[i])
			a, err := netip.ParseAddr(p)
			if err != nil {
				break
			}
			if !s.trusted(a) {
				return p
			}
		}
	}
	return host
}

func (s *Server) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (s *Server) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if a, err := netip.ParseAddr(host); err == nil && s.trusted(a) {
		return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	}
	return false
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.Store.DB.PingContext(ctx); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "database: "+err.Error())
		return
	}
	// VictoriaMetrics being down is reported but does not fail the check: restarting easy-nms
	// would not fix it, and alerts and traps keep working without it.
	metricsStatus := "ok"
	if s.VM != nil {
		if err := s.VM.Ping(ctx); err != nil {
			metricsStatus = "error: " + err.Error()
		}
	}
	logsStatus := "disabled"
	if s.Logs != nil {
		logsStatus = "ok"
		if err := s.Logs.Ping(ctx); err != nil {
			logsStatus = "error: " + err.Error()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": s.Version, "metrics": metricsStatus, "logs": logsStatus})
}

func (s *Server) meta(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	vmErr := ""
	if err := s.VM.Ping(ctx); err != nil {
		vmErr = err.Error()
	}
	logsErr := ""
	if s.Logs != nil {
		if err := s.Logs.Ping(ctx); err != nil {
			logsErr = err.Error()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":        s.Version,
		"metrics_ok":     vmErr == "",
		"metrics_error":  vmErr,
		"logs_enabled":   s.Logs != nil,
		"logs_ok":        s.Logs != nil && logsErr == "",
		"logs_error":     logsErr,
		"auth_protocols": []string{"MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512"},
		"priv_protocols": []string{"DES", "AES", "AES192", "AES256", "AES192C", "AES256C"},
		"ops":            alert.ValidOps,
	})
}

// ---------- helpers ----------

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func jsonOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost || r.Method == http.MethodPut {
			ct := r.Header.Get("Content-Type")
			if r.ContentLength != 0 && !strings.HasPrefix(ct, "application/json") {
				writeErr(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

func idParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid id")
		return 0, false
	}
	return id, true
}

func (s *Server) storeErr(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if strings.Contains(err.Error(), "UNIQUE constraint") {
		writeErr(w, http.StatusConflict, "already exists")
		return
	}
	s.Log.Error("request failed", "err", err)
	writeErr(w, http.StatusInternalServerError, "internal error")
}

// ---------- login rate limiting ----------

type loginLimiter struct {
	mu   sync.Mutex
	fail map[string][]time.Time
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{fail: map[string][]time.Time{}} }

const loginWindow = 15 * time.Minute
const loginMaxFails = 10

// loginMaxTracked is how many addresses are kept before stale entries are swept.
const loginMaxTracked = 1024

func (l *loginLimiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-loginWindow)
	keep := l.fail[ip][:0]
	for _, t := range l.fail[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(l.fail, ip)
	} else {
		l.fail[ip] = keep
	}
	return len(keep) >= loginMaxFails
}

func (l *loginLimiter) failed(ip string) {
	l.mu.Lock()
	l.fail[ip] = append(l.fail[ip], time.Now())
	if len(l.fail) > loginMaxTracked {
		l.sweep(time.Now().Add(-loginWindow))
	}
	l.mu.Unlock()
}

// sweep drops addresses whose failures are all older than cut. Callers hold l.mu.
func (l *loginLimiter) sweep(cut time.Time) {
	for ip, ts := range l.fail {
		if len(ts) == 0 || !ts[len(ts)-1].After(cut) {
			delete(l.fail, ip)
		}
	}
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	delete(l.fail, ip)
	l.mu.Unlock()
}
