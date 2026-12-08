package api

import (
	"net/http"
	"time"

	"github.com/declan-wade/easy-nms/internal/confio"
)

func (s *Server) exportConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if r.ContentLength != 0 && !decode(w, r, &req) {
		return
	}
	if req.Passphrase != "" && len(req.Passphrase) < 10 {
		writeErr(w, http.StatusBadRequest, "passphrase must be at least 10 characters")
		return
	}
	b, err := confio.Export(r.Context(), s.Store, s.Box, req.Passphrase)
	if err != nil {
		s.storeErr(w, err)
		return
	}
	what := "without secrets"
	if req.Passphrase != "" {
		what = "with encrypted secrets"
	}
	s.Store.Audit(r.Context(), userOf(r).Username, "config_exported", what)
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Content-Disposition", `attachment; filename="easy-nms-`+time.Now().Format("20060102")+`.yaml"`)
	w.Write(b)
}

func (s *Server) importConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		YAML       string `json:"yaml"`
		Passphrase string `json:"passphrase"`
	}
	if !decode(w, r, &req) {
		return
	}
	sum, err := confio.Import(r.Context(), s.Store, s.Box, []byte(req.YAML), req.Passphrase)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.Alerts.Load(r.Context())
	if s.OnCredsChanged != nil {
		s.OnCredsChanged()
	}
	s.Store.Audit(r.Context(), userOf(r).Username, "config_imported", "")
	writeJSON(w, http.StatusOK, sum)
}
