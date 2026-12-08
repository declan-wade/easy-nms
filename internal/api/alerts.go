package api

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/declan-wade/easy-nms/internal/alert"
	"github.com/declan-wade/easy-nms/internal/store"
)

// ---------- rules ----------

func (s *Server) listRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.Store.ListRules(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

var severities = map[string]bool{"info": true, "warning": true, "critical": true}

func (s *Server) saveRule(w http.ResponseWriter, r *http.Request) {
	var req store.Rule
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	rule := &store.Rule{Kind: req.Kind}
	if chi.URLParam(r, "id") != "" {
		id, ok := idParam(w, r)
		if !ok {
			return
		}
		var err error
		if rule, err = s.Store.GetRule(ctx, id); err != nil {
			s.storeErr(w, err)
			return
		}
	}
	if !severities[req.Severity] {
		writeErr(w, http.StatusBadRequest, "severity must be info, warning or critical")
		return
	}
	if req.Scope.IfPattern != "" {
		if _, err := regexp.Compile(req.Scope.IfPattern); err != nil {
			writeErr(w, http.StatusBadRequest, "interface pattern: "+err.Error())
			return
		}
	}
	rule.Severity, rule.Scope, rule.ChannelIDs, rule.Enabled, rule.CooldownS = req.Severity, req.Scope, req.ChannelIDs, req.Enabled, req.CooldownS
	if strings.TrimSpace(req.Name) != "" {
		rule.Name = strings.TrimSpace(req.Name)
	}
	if rule.CooldownS < 0 {
		rule.CooldownS = 0
	}
	switch rule.Kind {
	case "builtin":
		// Only scope, channels, severity and enabled can change on built-in rules.
	case "threshold":
		if !metricNameRe.MatchString(req.Metric) {
			writeErr(w, http.StatusBadRequest, "metric name is required (for example cpu_percent)")
			return
		}
		okOp := false
		for _, o := range alert.ValidOps {
			if o == req.Op {
				okOp = true
			}
		}
		if !okOp {
			writeErr(w, http.StatusBadRequest, "invalid comparison")
			return
		}
		if req.ForS < 0 {
			req.ForS = 0
		}
		rule.Metric, rule.Op, rule.Value, rule.ForS = req.Metric, req.Op, req.Value, req.ForS
	case "trap":
		oid := strings.TrimPrefix(strings.TrimSpace(req.TrapOID), ".")
		if !regexp.MustCompile(`^[0-9]+(\.[0-9]+)+$`).MatchString(oid) {
			writeErr(w, http.StatusBadRequest, "trap OID must be numeric (for example 1.3.6.1.6.3.1.1.5.3)")
			return
		}
		rule.TrapOID = oid
	default:
		writeErr(w, http.StatusBadRequest, "kind must be threshold or trap")
		return
	}
	if rule.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if err := s.Store.SaveRule(ctx, rule); err != nil {
		s.storeErr(w, err)
		return
	}
	_ = s.Alerts.Load(ctx)
	s.Store.Audit(ctx, userOf(r).Username, "rule_saved", rule.Name)
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	rule, err := s.Store.GetRule(r.Context(), id)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if rule.Kind == "builtin" {
		writeErr(w, http.StatusBadRequest, "built-in rules can be disabled but not deleted")
		return
	}
	if err := s.Store.DeleteRule(r.Context(), id); err != nil {
		s.storeErr(w, err)
		return
	}
	_ = s.Alerts.Load(r.Context())
	s.Store.Audit(r.Context(), userOf(r).Username, "rule_deleted", rule.Name)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- alerts ----------

func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request) {
	open := r.URL.Query().Get("open") != "0"
	dev, _ := strconv.ParseInt(r.URL.Query().Get("device_id"), 10, 64)
	a, err := s.Store.ListAlerts(r.Context(), open, dev, 500)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) ackAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if err := s.Alerts.Acknowledge(r.Context(), id, userOf(r).Username); err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) resolveAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if err := s.Alerts.Resolve(r.Context(), id, userOf(r).Username); err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- channels ----------

func (s *Server) listChannels(w http.ResponseWriter, r *http.Request) {
	ch, err := s.Store.ListChannels(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	for _, c := range ch {
		if raw, err := s.Box.Open(c.URLEnc); err == nil {
			c.Service = alert.ServiceOf(raw)
		}
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *Server) saveChannel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string  `json:"name"`
		URL     *string `json:"url,omitempty"`
		Enabled bool    `json:"enabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	c := &store.Channel{}
	if chi.URLParam(r, "id") != "" {
		id, ok := idParam(w, r)
		if !ok {
			return
		}
		var err error
		if c, err = s.Store.GetChannel(ctx, id); err != nil {
			s.storeErr(w, err)
			return
		}
	}
	c.Name, c.Enabled = strings.TrimSpace(req.Name), req.Enabled
	if c.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.URL != nil {
		if err := alert.Validate(*req.URL); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		sealed, err := s.Box.Seal(*req.URL)
		if err != nil {
			s.storeErr(w, err)
			return
		}
		c.URLEnc = sealed
	}
	if c.URLEnc == "" {
		writeErr(w, http.StatusBadRequest, "notification URL is required")
		return
	}
	if err := s.Store.SaveChannel(ctx, c); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(ctx, userOf(r).Username, "channel_saved", c.Name)
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) deleteChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if err := s.Store.DeleteChannel(r.Context(), id); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(r.Context(), userOf(r).Username, "channel_deleted", strconv.FormatInt(id, 10))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) testChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	c, err := s.Store.GetChannel(r.Context(), id)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if err := s.Notifier.SendTo(r.Context(), c, fmt.Sprintf("easy-nms test notification (%s)", time.Now().Format(time.RFC1123))); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------- events ----------

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	dev, _ := strconv.ParseInt(r.URL.Query().Get("device_id"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	ev, err := s.Store.ListEvents(r.Context(), dev, r.URL.Query().Get("kind"), limit)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

// stream pushes live updates as server-sent events.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	ch := s.Bus.Subscribe()
	defer s.Bus.Unsubscribe(ch)
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case m, ok := <-ch:
			if !ok {
				return
			}
			b, err := json.Marshal(m.Data)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", m.Type, b)
			fl.Flush()
		}
	}
}

// ---------- SPA ----------

// spaHandler serves static files and falls back to index.html for client-side routes.
func spaHandler(ui fs.FS) http.Handler {
	files := http.FileServer(http.FS(ui))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		if _, err := fs.Stat(ui, p); err != nil {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			w.Header().Set("Cache-Control", "no-cache")
			files.ServeHTTP(w, r2)
			return
		}
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
}
