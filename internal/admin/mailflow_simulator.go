package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"

	"hermex/internal/mailflow"
	"hermex/internal/objectstore"
)

func (s *Server) registerMailFlowSimulatorRoutes(mux *http.ServeMux) {
	mux.Handle("POST /admin/mailflow/simulate", s.protect(http.HandlerFunc(s.handleSimulateMailFlowREST)))
	mux.HandleFunc("GET /admin/ui/mailflow-simulator", s.handleUIMailFlowSimulatorPage)
	mux.HandleFunc("POST /admin/ui/mailflow-simulator/run", s.handleUIRunMailFlowSimulator)
}

func (s *Server) mailflowDir() (mailflow.Directory, bool) {
	d, ok := s.dir.(mailflow.Directory)
	return d, ok
}

func (s *Server) mailflowDeps(dir mailflow.Directory) mailflow.Deps {
	return mailflow.Deps{
		Dir:         dir,
		Hostname:    s.paths.ServerHostname(),
		LoadBayes:   s.loadAdminBayesModel,
		LoadSARules: s.loadAdminSARules,
		OpenStore:   objectstore.OpenExisting,
		Now:         time.Now,
	}
}

func (s *Server) authorizeMailFlowSimulation(userID int64, msg mailflow.PreparedMessage) (bool, string, error) {
	sc, err := s.callerComplianceScopes(userID, false)
	if err != nil {
		return false, "", err
	}
	if !sc.hasAnyRead() {
		return false, "forbidden: insufficient privileges", nil
	}
	if sc.allRead {
		return true, "", nil
	}
	return s.checkMailFlowScopedDomains(sc, msg)
}

func (s *Server) checkMailFlowScopedDomains(sc ruleAccessScopes, msg mailflow.PreparedMessage) (bool, string, error) {
	inScope := 0
	addrs := append([]string{msg.Sender}, msg.Recipients...)
	for i := range addrs {
		dom := mailflowDomainOf(addrs[i])
		if dom == "" {
			continue
		}
		domID, orgID, found, err := s.dir.DomainScope(dom)
		if err != nil {
			return false, "", err
		}
		if !found || orgID < 0 {
			continue
		}
		if !slices.Contains(sc.domReadIDs, domID) {
			return false, "forbidden: domain outside caller scope", nil
		}
		inScope++
	}
	if inScope == 0 {
		return false, "forbidden: simulation requires at least one domain inside caller scope", nil
	}
	return true, "", nil
}

func mailflowDomainOf(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return ""
	}
	if parsed, err := mail.ParseAddress(trimmed); err == nil {
		trimmed = parsed.Address
	}
	trimmed = strings.ToLower(strings.Trim(trimmed, "<> "))
	if idx := strings.LastIndexByte(trimmed, '@'); idx >= 0 && idx+1 < len(trimmed) {
		return trimmed[idx+1:]
	}
	return ""
}

func (s *Server) handleSimulateMailFlowREST(w http.ResponseWriter, r *http.Request) {
	dir, ok := s.mailflowDir()
	if !ok {
		http.Error(w, "mail flow simulator unavailable", http.StatusNotImplemented)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, mailflow.MaxRawBytes+65536)
	var req mailflow.SimulateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	prep, err := mailflow.PrepareMessage(req, time.Now().UTC())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	allowed, denyMsg, err := s.authorizeMailFlowSimulation(claimsOf(r).UserID, prep)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, denyMsg, http.StatusForbidden)
		return
	}
	res, err := mailflow.Simulate(r.Context(), s.mailflowDeps(dir), req)
	if err != nil {
		s.fail(w, "simulation failed", err, http.StatusBadRequest)
		return
	}
	writeJSON(w, res)
}

func (s *Server) handleUIMailFlowSimulatorPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.render(w, r, "mailflow_simulator.html", s.mailflowUIData(r, mailflow.SimulateRequest{Direction: "auto"}, nil, ""))
}

func (s *Server) handleUIRunMailFlowSimulator(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	req, errKey := parseMailFlowForm(w, r)
	if !validFormCSRF(r) {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	dir, supported := s.mailflowDir()
	if !supported {
		s.render(w, r, "mailflow_simulator.html", s.mailflowUIData(r, req, nil, "mailflowSim.unsupported"))
		return
	}
	if errKey != "" {
		s.render(w, r, "mailflow_simulator.html", s.mailflowUIData(r, req, nil, errKey))
		return
	}
	prep, err := mailflow.PrepareMessage(req, time.Now().UTC())
	if err != nil {
		s.render(w, r, "mailflow_simulator.html", s.mailflowUIData(r, req, nil, "mailflowSim.invalidInput"))
		return
	}
	allowed, denyMsg, aErr := s.authorizeMailFlowSimulation(cl.UserID, prep)
	if aErr != nil {
		s.fail(w, "server error", aErr, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, denyMsg, http.StatusForbidden)
		return
	}
	res, err := mailflow.Simulate(r.Context(), s.mailflowDeps(dir), req)
	if err != nil {
		s.render(w, r, "mailflow_simulator.html", s.mailflowUIData(r, req, nil, "mailflowSim.failed"))
		return
	}
	s.render(w, r, "mailflow_simulator.html", s.mailflowUIData(r, req, &res, ""))
}

func (s *Server) mailflowUIData(r *http.Request, req mailflow.SimulateRequest, res *mailflow.SimulateResponse, errKey string) map[string]any {
	data := map[string]any{
		"Nav":        "mailflowSim",
		"CSRF":       csrfCookieValue(r),
		"Req":        req,
		"Recipients": strings.Join(req.Recipients, ", "),
		"Cc":         strings.Join(req.Cc, ", "),
		"Result":     res,
		"ErrKey":     errKey,
	}
	if res != nil {
		rawJSON, err := json.MarshalIndent(res, "", "  ")
		if err == nil {
			data["ResultJSON"] = string(rawJSON)
		}
	}
	return data
}

func parseMailFlowForm(w http.ResponseWriter, r *http.Request) (mailflow.SimulateRequest, string) {
	r.Body = http.MaxBytesReader(w, r.Body, mailflow.MaxRawBytes+131072)
	if err := r.ParseMultipartForm(mailflow.MaxRawBytes); err != nil {
		if fErr := r.ParseForm(); fErr != nil {
			return mailflow.SimulateRequest{}, "mailflowSim.invalidInput"
		}
	}
	req := mailflow.SimulateRequest{
		Raw:             r.PostFormValue("raw"),
		From:            strings.TrimSpace(r.PostFormValue("from")),
		FromHeader:      strings.TrimSpace(r.PostFormValue("from_header")),
		Recipients:      splitMailFlowAddrs(r.PostFormValue("recipients")),
		Cc:              splitMailFlowAddrs(r.PostFormValue("cc")),
		Subject:         r.PostFormValue("subject"),
		Body:            r.PostFormValue("body"),
		ClientIP:        strings.TrimSpace(r.PostFormValue("client_ip")),
		HeloName:        strings.TrimSpace(r.PostFormValue("helo_name")),
		AuthUser:        strings.TrimSpace(r.PostFormValue("auth_user")),
		Direction:       strings.TrimSpace(r.PostFormValue("direction")),
		RunDNSChecks:    r.PostFormValue("run_dns_checks") == "1",
		SimulatedSPF:    strings.TrimSpace(r.PostFormValue("simulated_spf")),
		SimulatedDKIM:   strings.TrimSpace(r.PostFormValue("simulated_dkim")),
		SimulatedDMARC:  strings.TrimSpace(r.PostFormValue("simulated_dmarc")),
		SimulatedPolicy: strings.TrimSpace(r.PostFormValue("simulated_dmarc_policy")),
		SimulatedDNSBL:  r.PostFormValue("simulated_dnsbl_hit") == "1",
		SimulatedURIBL:  r.PostFormValue("simulated_uribl_hit") == "1",
	}
	return attachUploadedEML(r, req)
}

func attachUploadedEML(r *http.Request, req mailflow.SimulateRequest) (mailflow.SimulateRequest, string) {
	file, hdr, err := r.FormFile("eml_file")
	if err != nil {
		return req, ""
	}
	defer closeUploadedEML(file)
	if hdr.Size > mailflow.MaxRawBytes {
		return req, "mailflowSim.tooLarge"
	}
	raw, rErr := io.ReadAll(io.LimitReader(file, mailflow.MaxRawBytes+1))
	if rErr != nil || len(raw) > mailflow.MaxRawBytes {
		return req, "mailflowSim.tooLarge"
	}
	if len(raw) > 0 {
		req.Raw = string(raw)
	}
	return req, ""
}

func closeUploadedEML(c io.Closer) {
	if err := c.Close(); err != nil {
		return
	}
}

func splitMailFlowAddrs(raw string) []string {
	var out []string
	for part := range strings.FieldsFuncSeq(raw, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' }) {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
