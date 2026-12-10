package api

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/declan-wade/easy-nms/internal/metrics"
	"github.com/declan-wade/easy-nms/internal/poller"
	"github.com/declan-wade/easy-nms/internal/profile"
	"github.com/declan-wade/easy-nms/internal/snmpc"
	"github.com/declan-wade/easy-nms/internal/store"
)

// ---------- dashboard ----------

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	devs, err := s.Store.ListDevices(ctx)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	counts := map[string]int{"up": 0, "down": 0, "unknown": 0, "disabled": 0}
	for _, d := range devs {
		if d.Disabled {
			counts["disabled"]++
			continue
		}
		counts[d.Status]++
	}
	alerts, _ := s.Store.ListAlerts(ctx, true, 0, 50)
	evs, _ := s.Store.ListEvents(ctx, 0, "", 20)
	ifs, _ := s.Store.ListInterfaces(ctx, 0)
	names := map[int64]string{}
	for _, d := range devs {
		names[d.ID] = d.DisplayName()
	}
	type talker struct {
		*store.Interface
		DeviceName string `json:"device_name"`
	}
	var top []talker
	for _, i := range ifs {
		if i.Removed || i.InBps+i.OutBps <= 0 || i.IfType == 24 { // skip loopback
			continue
		}
		top = append(top, talker{i, names[i.DeviceID]})
	}
	sort.Slice(top, func(a, b int) bool { return top[a].InBps+top[a].OutBps > top[b].InBps+top[b].OutBps })
	if len(top) > 10 {
		top = top[:10]
	}
	if top == nil {
		top = []talker{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"counts": counts, "total": len(devs), "alerts": alerts, "events": evs, "top_talkers": top})
}

// ---------- devices ----------

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.ListDevices(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if d == nil {
		d = []*store.Device{}
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) getDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	d, err := s.Store.GetDevice(ctx, id)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	ifs, _ := s.Store.ListInterfaces(ctx, id)
	if ifs == nil {
		ifs = []*store.Interface{}
	}
	latest, _ := s.Store.ListLatest(ctx, id)
	alerts, _ := s.Store.ListAlerts(ctx, true, id, 100)
	evs, _ := s.Store.ListEvents(ctx, id, "", 50)
	var credName string
	if d.CredentialID != nil {
		if c, err := s.Store.GetCredential(ctx, *d.CredentialID); err == nil {
			credName = c.Name
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": d, "interfaces": ifs, "latest": latest, "alerts": alerts, "events": evs, "credential_name": credName})
}

type deviceReq struct {
	Host          string   `json:"host"`
	Port          int      `json:"port"`
	Name          string   `json:"name"`
	CredentialID  *int64   `json:"credential_id"`
	Tags          []string `json:"tags"`
	PollIntervalS int      `json:"poll_interval_s"`
	Disabled      bool     `json:"disabled"`
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9.\-:\[\]%]+$`)

func (req *deviceReq) validate() error {
	req.Host = strings.TrimSpace(req.Host)
	if req.Host == "" || !hostRe.MatchString(req.Host) {
		return fmt.Errorf("host must be an IP address or hostname")
	}
	if req.Port == 0 {
		req.Port = 161
	}
	if req.Port < 1 || req.Port > 65535 {
		return fmt.Errorf("invalid port")
	}
	if req.PollIntervalS != 0 && req.PollIntervalS < 10 {
		return fmt.Errorf("poll interval must be at least 10 seconds")
	}
	return nil
}

// createDevice adds a device. With no credential_id, every credential set is tried in order
// and the first that answers is recorded.
func (s *Server) createDevice(w http.ResponseWriter, r *http.Request) {
	var req deviceReq
	if !decode(w, r, &req) {
		return
	}
	if err := req.validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	if _, err := s.Store.GetDeviceByHost(ctx, req.Host); err == nil {
		writeErr(w, http.StatusConflict, "a device with this host already exists")
		return
	}
	var tried string
	if req.CredentialID == nil {
		creds, err := s.Store.ListCredentials(ctx)
		if err != nil {
			s.storeErr(w, err)
			return
		}
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		c, _, err := s.Discovery.Probe(pctx, req.Host, req.Port, creds, 3*time.Second)
		cancel()
		if err != nil {
			tried = err.Error()
		} else {
			id := c.ID
			req.CredentialID = &id
		}
	}
	d := &store.Device{Host: req.Host, Port: req.Port, Name: req.Name, CredentialID: req.CredentialID, Tags: req.Tags, PollIntervalS: req.PollIntervalS, Disabled: req.Disabled}
	if err := s.Store.CreateDevice(ctx, d); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(ctx, userOf(r).Username, "device_added", d.Host)
	s.Poller.PollNow(d.ID, true)
	writeJSON(w, http.StatusOK, map[string]any{"device": d, "warning": warnNoCred(d, tried)})
}

func warnNoCred(d *store.Device, tried string) string {
	if d.CredentialID != nil {
		return ""
	}
	if tried != "" {
		return "No credential set answered (" + tried + "). The device was added but will not be polled until a credential set is assigned."
	}
	return "No credential set assigned."
}

func (s *Server) updateDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var req deviceReq
	if !decode(w, r, &req) {
		return
	}
	if err := req.validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	d, err := s.Store.GetDevice(ctx, id)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	reinventory := d.Host != req.Host || !sameID(d.CredentialID, req.CredentialID)
	d.Host, d.Port, d.Name, d.CredentialID, d.Tags, d.PollIntervalS, d.Disabled = req.Host, req.Port, req.Name, req.CredentialID, req.Tags, req.PollIntervalS, req.Disabled
	if err := s.Store.UpdateDeviceSettings(ctx, d); err != nil {
		s.storeErr(w, err)
		return
	}
	if d.Disabled {
		// A disabled device is not polled, so its alerts would never clear on their own.
		s.Alerts.ResolveDevice(ctx, d, "device disabled")
	}
	s.Store.Audit(ctx, userOf(r).Username, "device_updated", d.Host)
	s.Poller.PollNow(d.ID, reinventory)
	writeJSON(w, http.StatusOK, d)
}

func sameID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	d, err := s.Store.GetDevice(r.Context(), id)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if err := s.Store.DeleteDevice(r.Context(), id); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Alerts.ForgetDevice(id)
	s.Store.Audit(r.Context(), userOf(r).Username, "device_deleted", d.Host)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) pollDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	s.Poller.PollNow(id, false)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) rediscoverDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	s.Poller.PollNow(id, true)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) listAllInterfaces(w http.ResponseWriter, r *http.Request) {
	ifs, err := s.Store.ListInterfaces(r.Context(), 0)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if ifs == nil {
		ifs = []*store.Interface{}
	}
	writeJSON(w, http.StatusOK, ifs)
}

func (s *Server) getInterface(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	i, err := s.Store.GetInterface(r.Context(), id)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	d, err := s.Store.GetDevice(r.Context(), i.DeviceID)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"interface": i, "device": d})
}

// ---------- graphs ----------

var ranges = map[string]time.Duration{
	"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, "1y": 365 * 24 * time.Hour,
}

// stepFor picks a step so a graph has at most ~300 points (no downsampling in VictoriaMetrics OSS).
func stepFor(d time.Duration) time.Duration {
	st := d / 300
	if st < time.Minute {
		st = time.Minute
	}
	return st.Round(time.Minute)
}

var metricNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
var labelNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func parseRange(r *http.Request) (time.Time, time.Time, time.Duration, error) {
	rg := r.URL.Query().Get("range")
	if rg == "" {
		rg = "24h"
	}
	d, ok := ranges[rg]
	if !ok {
		return time.Time{}, time.Time{}, 0, fmt.Errorf("range must be one of 1h, 6h, 24h, 7d, 30d, 1y")
	}
	step := stepFor(d)
	// Round the end up to the next step so the newest bucket includes the latest polls.
	end := time.Now().Truncate(step).Add(step)
	return end.Add(-d), end, step, nil
}

// deviceGraph returns series for one metric of a device. Extra query parameters l.<label>=<value> filter labels.
func (s *Server) deviceGraph(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	metric := r.URL.Query().Get("metric")
	if !metricNameRe.MatchString(metric) {
		writeErr(w, http.StatusBadRequest, "invalid metric")
		return
	}
	start, end, step, err := parseRange(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sel := []string{"device_id=" + metrics.QuoteLabel(strconv.FormatInt(id, 10))}
	for k, v := range r.URL.Query() {
		if strings.HasPrefix(k, "l.") && labelNameRe.MatchString(k[2:]) && len(v) > 0 {
			sel = append(sel, k[2:]+"="+metrics.QuoteLabel(v[0]))
		}
	}
	q := fmt.Sprintf("%s%s{%s}", metrics.Prefix, metric, strings.Join(sel, ","))
	if step > time.Minute {
		q = fmt.Sprintf("avg_over_time(%s[%ds])", q, int(step.Seconds()))
	}
	series, err := s.VM.QueryRange(r.Context(), q, start, end, step)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "metrics query failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"series": series, "step": int(step.Seconds()), "start": start.Unix(), "end": end.Unix()})
}

// interfaceGraph returns traffic, errors and discards for one interface.
func (s *Server) interfaceGraph(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	i, err := s.Store.GetInterface(r.Context(), id)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	start, end, step, err := parseRange(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sel := fmt.Sprintf(`{device_id=%s,ifIndex=%s}`, metrics.QuoteLabel(strconv.FormatInt(i.DeviceID, 10)), metrics.QuoteLabel(strconv.Itoa(i.IfIndex)))
	out := map[string][]metrics.Series{}
	for _, m := range []string{"if_in_bps", "if_out_bps", "if_in_errors_per_sec", "if_out_errors_per_sec", "if_in_discards_per_sec", "if_out_discards_per_sec"} {
		q := metrics.Prefix + m + sel
		if step > time.Minute {
			q = fmt.Sprintf("avg_over_time(%s[%ds])", q, int(step.Seconds()))
		}
		series, err := s.VM.QueryRange(r.Context(), q, start, end, step)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "metrics query failed: "+err.Error())
			return
		}
		out[m] = series
	}
	writeJSON(w, http.StatusOK, map[string]any{"series": out, "step": int(step.Seconds()), "start": start.Unix(), "end": end.Unix()})
}

// ---------- credentials ----------

func (s *Server) listCredentials(w http.ResponseWriter, r *http.Request) {
	c, err := s.Store.ListCredentials(r.Context())
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if c == nil {
		c = []*store.Credential{}
	}
	writeJSON(w, http.StatusOK, c)
}

type credReq struct {
	Name      string  `json:"name"`
	Version   string  `json:"version"`
	Community *string `json:"community,omitempty"`
	V3User    string  `json:"v3_user"`
	SecLevel  string  `json:"sec_level"`
	AuthProto string  `json:"auth_proto"`
	AuthPass  *string `json:"auth_pass,omitempty"`
	PrivProto string  `json:"priv_proto"`
	PrivPass  *string `json:"priv_pass,omitempty"`
	Context   string  `json:"context"`
	SortOrder int     `json:"sort_order"`
}

// apply validates req and merges it into c. Secrets are replaced only when supplied.
func (s *Server) applyCred(c *store.Credential, req *credReq) error {
	c.Name = strings.TrimSpace(req.Name)
	if c.Name == "" {
		return fmt.Errorf("name is required")
	}
	c.Version, c.V3User, c.SecLevel, c.AuthProto, c.PrivProto, c.Context, c.SortOrder =
		req.Version, strings.TrimSpace(req.V3User), req.SecLevel, strings.ToUpper(req.AuthProto), strings.ToUpper(req.PrivProto), req.Context, req.SortOrder
	seal := func(dst *string, v *string) error {
		if v == nil {
			return nil
		}
		sealed, err := s.Box.Seal(*v)
		if err != nil {
			return err
		}
		*dst = sealed
		return nil
	}
	switch c.Version {
	case "v2c":
		if err := seal(&c.CommunityEnc, req.Community); err != nil {
			return err
		}
		if c.CommunityEnc == "" {
			return fmt.Errorf("community is required")
		}
		c.V3User, c.SecLevel, c.AuthProto, c.PrivProto, c.AuthPassEnc, c.PrivPassEnc = "", "", "", "", "", ""
	case "v3":
		if c.V3User == "" {
			return fmt.Errorf("v3 user name is required")
		}
		if c.SecLevel == "" {
			c.SecLevel = "authPriv"
		}
		if err := seal(&c.AuthPassEnc, req.AuthPass); err != nil {
			return err
		}
		if err := seal(&c.PrivPassEnc, req.PrivPass); err != nil {
			return err
		}
		c.CommunityEnc = ""
		if c.SecLevel == "noAuthNoPriv" {
			c.AuthProto, c.PrivProto, c.AuthPassEnc, c.PrivPassEnc = "", "", "", ""
		}
		if c.SecLevel == "authNoPriv" {
			c.PrivProto, c.PrivPassEnc = "", ""
		}
		if c.SecLevel != "noAuthNoPriv" {
			if _, ok := snmpc.AuthProto(c.AuthProto); !ok || c.AuthProto == "" {
				return fmt.Errorf("auth protocol must be one of %v", snmpc.AuthProtocols)
			}
			if req.AuthPass != nil && len(*req.AuthPass) < 8 {
				return fmt.Errorf("auth passphrase must be at least 8 characters")
			}
			if c.AuthPassEnc == "" {
				return fmt.Errorf("auth passphrase is required")
			}
		}
		if c.SecLevel == "authPriv" {
			if _, ok := snmpc.PrivProto(c.PrivProto); !ok || c.PrivProto == "" {
				return fmt.Errorf("privacy protocol must be one of %v", snmpc.PrivProtocols)
			}
			if req.PrivPass != nil && len(*req.PrivPass) < 8 {
				return fmt.Errorf("privacy passphrase must be at least 8 characters")
			}
			if c.PrivPassEnc == "" {
				return fmt.Errorf("privacy passphrase is required")
			}
		}
		if _, err := snmpc.MsgFlags(c.SecLevel); err != nil {
			return err
		}
	default:
		return fmt.Errorf("version must be v2c or v3")
	}
	return nil
}

func (s *Server) saveCredential(w http.ResponseWriter, r *http.Request) {
	var req credReq
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	c := &store.Credential{}
	if chi.URLParam(r, "id") != "" {
		id, ok := idParam(w, r)
		if !ok {
			return
		}
		var err error
		if c, err = s.Store.GetCredential(ctx, id); err != nil {
			s.storeErr(w, err)
			return
		}
	}
	if err := s.applyCred(c, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Store.SaveCredential(ctx, c); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(ctx, userOf(r).Username, "credential_saved", c.Name)
	if s.OnCredsChanged != nil {
		s.OnCredsChanged()
	}
	c, _ = s.Store.GetCredential(ctx, c.ID)
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) deleteCredential(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	c, err := s.Store.GetCredential(r.Context(), id)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	if err := s.Store.DeleteCredential(r.Context(), id); err != nil {
		s.storeErr(w, err)
		return
	}
	s.Store.Audit(r.Context(), userOf(r).Username, "credential_deleted", c.Name)
	if s.OnCredsChanged != nil {
		s.OnCredsChanged()
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// testCredential runs a single GET of sysDescr with a saved or unsaved credential set.
func (s *Server) testCredential(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CredentialID *int64   `json:"credential_id"`
		Credential   *credReq `json:"credential"`
		Host         string   `json:"host"`
		Port         int      `json:"port"`
	}
	if !decode(w, r, &req) {
		return
	}
	dr := deviceReq{Host: req.Host, Port: req.Port}
	if err := dr.validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	c := &store.Credential{}
	if req.CredentialID != nil {
		var err error
		if c, err = s.Store.GetCredential(r.Context(), *req.CredentialID); err != nil {
			s.storeErr(w, err)
			return
		}
	}
	if req.Credential != nil {
		if err := s.applyCred(c, req.Credential); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	p, err := poller.Params(s.Box, c, dr.Host, dr.Port)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Timeout = 3 * time.Second
	start := time.Now()
	cl, err := snmpc.Dial(p)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": snmpc.ClassifyError(err).Error()})
		return
	}
	defer cl.Close()
	vals, err := cl.Get([]string{profile.OIDSysDescr, profile.OIDSysName})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	out := map[string]any{"ok": true, "ms": time.Since(start).Milliseconds()}
	for _, v := range vals {
		if v.OID == profile.OIDSysDescr {
			out["sys_descr"] = v.String()
		} else {
			out["sys_name"] = v.String()
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ---------- discovery ----------

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) {
	j, err := s.Store.ListJobs(r.Context(), 20)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, j)
}

func (s *Server) startDiscovery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CIDRs         []string `json:"cidrs"`
		CredentialIDs []int64  `json:"credential_ids"`
		Port          int      `json:"port"`
	}
	if !decode(w, r, &req) {
		return
	}
	var cidrs []string
	for _, c := range req.CIDRs {
		for _, part := range strings.FieldsFunc(c, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
			cidrs = append(cidrs, part)
		}
	}
	if len(cidrs) == 0 {
		writeErr(w, http.StatusBadRequest, "enter at least one CIDR range or address")
		return
	}
	job, err := s.Discovery.Start(r.Context(), cidrs, req.CredentialIDs, req.Port)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Store.Audit(r.Context(), userOf(r).Username, "discovery_started", strings.Join(cidrs, ","))
	writeJSON(w, http.StatusOK, job)
}

// ---------- profiles ----------

func (s *Server) listProfiles(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Poller.Registry().List())
}

func (s *Server) getProfile(w http.ResponseWriter, r *http.Request) {
	p, ok := s.Poller.Registry().Raw(chi.URLParam(r, "name"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profile": p, "resolved": s.Poller.Registry().Get(p.Name)})
}
