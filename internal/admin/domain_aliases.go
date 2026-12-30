package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dkimsign"
)

// DomainAliasStore is the optional directory capability backing domain aliases.
type DomainAliasStore interface {
	CreateDomainAlias(aliasDomain string, targetDomainID int64, allowSendAs, mtaSTS, wkd, dane bool) (int64, error)
	GetDomainAlias(id int64) (directory.DomainAlias, bool, error)
	GetDomainAliasByName(aliasDomain string) (directory.DomainAlias, bool, error)
	ListDomainAliases() ([]directory.DomainAlias, error)
	ListDomainAliasesForDomain(targetDomainID int64) ([]directory.DomainAlias, error)
	UpdateDomainAlias(id int64, u directory.DomainAliasUpdate) (bool, error)
	DeleteDomainAlias(id int64) (bool, error)
}

func (s *Server) domainAliasStore() (DomainAliasStore, bool) {
	st, ok := s.dir.(DomainAliasStore)
	return st, ok
}

func (s *Server) registerDomainAliasRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/domain-aliases", s.protect(http.HandlerFunc(s.handleListDomainAliasesREST)))
	mux.Handle("POST /admin/domain-aliases", s.protect(s.requireSystem(s.handleCreateDomainAliasREST)))
	mux.Handle("GET /admin/domain-aliases/{id}", s.protect(http.HandlerFunc(s.handleGetDomainAliasREST)))
	mux.Handle("PUT /admin/domain-aliases/{id}", s.protect(http.HandlerFunc(s.handleUpdateDomainAliasREST)))
	mux.Handle("DELETE /admin/domain-aliases/{id}", s.protect(s.requireSystem(s.handleDeleteDomainAliasREST)))
	mux.Handle("GET /admin/domain-aliases/{id}/dns", s.protect(http.HandlerFunc(s.handleDomainAliasDNSREST)))
	mux.Handle("GET /admin/domain-aliases/{id}/dnscheck", s.protect(http.HandlerFunc(s.handleDomainAliasDNSCheckREST)))
	mux.Handle("POST /admin/domain-aliases/{id}/dkim/generate", s.protect(http.HandlerFunc(s.handleDomainAliasDKIMGenREST)))
	mux.Handle("PUT /admin/domain-aliases/{id}/dkim/enable", s.protect(http.HandlerFunc(s.handleDomainAliasDKIMEnableREST)))
	mux.Handle("POST /admin/domain-aliases/{id}/dkim/delete", s.protect(http.HandlerFunc(s.handleDomainAliasDKIMDeleteREST)))

	mux.HandleFunc("POST /admin/ui/domains/{domainID}/aliases", s.handleUICreateDomainAlias)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/aliases/{id}", s.handleUIUpdateDomainAlias)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/aliases/{id}/delete", s.handleUIDeleteDomainAlias)
	mux.HandleFunc("GET /admin/ui/domains/{domainID}/aliases/{id}/dns", s.handleUIDomainAliasDNS)
	mux.HandleFunc("GET /admin/ui/domains/{domainID}/aliases/{id}/dnscheck", s.handleUIDomainAliasDNSCheck)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/aliases/{id}/dkim/generate", s.handleUIDomainAliasDKIMGen)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/aliases/{id}/dkim/enable", s.handleUIDomainAliasDKIMEnable)
	mux.HandleFunc("POST /admin/ui/domains/{domainID}/aliases/{id}/dkim/delete", s.handleUIDomainAliasDKIMDelete)
}

func (s *Server) lookupDomainAliasForREST(w http.ResponseWriter, r *http.Request, write bool) (DomainAliasStore, directory.DomainAlias, bool) {
	st, ok := s.domainAliasStore()
	if !ok {
		http.Error(w, "domain aliases unavailable", http.StatusNotImplemented)
		return nil, directory.DomainAlias{}, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid domain alias id", http.StatusBadRequest)
		return nil, directory.DomainAlias{}, false
	}
	alias, found, err := st.GetDomainAlias(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return nil, directory.DomainAlias{}, false
	}
	if !found {
		http.Error(w, "no such domain alias", http.StatusNotFound)
		return nil, directory.DomainAlias{}, false
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	if write {
		if !domainWriteAllowed(perms, alias.TargetDomainID) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return nil, directory.DomainAlias{}, false
		}
	} else if !domainReadAllowed(perms, alias.TargetDomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return nil, directory.DomainAlias{}, false
	}
	return st, alias, true
}

func (s *Server) handleListDomainAliasesREST(w http.ResponseWriter, r *http.Request) {
	st, ok := s.domainAliasStore()
	if !ok {
		http.Error(w, "domain aliases unavailable", http.StatusNotImplemented)
		return
	}
	rawDomID := strings.TrimSpace(r.URL.Query().Get("domain_id"))
	var (
		list []directory.DomainAlias
		err  error
	)
	if rawDomID != "" {
		domID, pErr := strconv.ParseInt(rawDomID, 10, 64)
		if pErr != nil || domID <= 0 {
			http.Error(w, "invalid domain_id", http.StatusBadRequest)
			return
		}
		list, err = st.ListDomainAliasesForDomain(domID)
	} else {
		list, err = st.ListDomainAliases()
	}
	if err != nil {
		s.fail(w, "could not list domain aliases", err, http.StatusInternalServerError)
		return
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	out := make([]directory.DomainAlias, 0, len(list))
	for i := range list {
		if domainReadAllowed(perms, list[i].TargetDomainID) {
			out = append(out, list[i])
		}
	}
	writeJSON(w, out)
}

func (s *Server) handleCreateDomainAliasREST(w http.ResponseWriter, r *http.Request) {
	st, ok := s.domainAliasStore()
	if !ok {
		http.Error(w, "domain aliases unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		AliasDomain    string `json:"alias_domain"`
		TargetDomainID int64  `json:"target_domain_id"`
		AllowSendAs    *bool  `json:"allow_send_as"`
		MTASTSEnabled  bool   `json:"mta_sts_enabled"`
		WKDEnabled     bool   `json:"wkd_enabled"`
		DANEEnabled    bool   `json:"dane_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	allowSendAs := req.AllowSendAs == nil || *req.AllowSendAs
	id, err := st.CreateDomainAlias(req.AliasDomain, req.TargetDomainID, allowSendAs, req.MTASTSEnabled, req.WKDEnabled, req.DANEEnabled)
	if err != nil {
		s.fail(w, "could not create domain alias", err, http.StatusBadRequest)
		return
	}
	alias, found, gErr := st.GetDomainAlias(id)
	if gErr != nil || !found {
		s.fail(w, "created domain alias could not be reloaded", gErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "domain", Action: "domain_alias.create", TargetType: "domain_alias", Target: alias.AliasDomain, DomainID: alias.TargetDomainID,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"target_domain": alias.TargetDomain, "allow_send_as": allowSendAs}),
	})
	writeJSONStatus(w, http.StatusCreated, alias)
}

func (s *Server) handleGetDomainAliasREST(w http.ResponseWriter, r *http.Request) {
	_, alias, ok := s.lookupDomainAliasForREST(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, alias)
}

func (s *Server) handleUpdateDomainAliasREST(w http.ResponseWriter, r *http.Request) {
	st, cur, ok := s.lookupDomainAliasForREST(w, r, true)
	if !ok {
		return
	}
	var req struct {
		Status        *int  `json:"status"`
		AllowSendAs   *bool `json:"allow_send_as"`
		MTASTSEnabled *bool `json:"mta_sts_enabled"`
		WKDEnabled    *bool `json:"wkd_enabled"`
		DANEEnabled   *bool `json:"dane_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	upd := directory.DomainAliasUpdate{
		Status:        orKeep(req.Status, cur.Status),
		AllowSendAs:   orKeep(req.AllowSendAs, cur.AllowSendAs),
		MTASTSEnabled: orKeep(req.MTASTSEnabled, cur.MTASTSEnabled),
		WKDEnabled:    orKeep(req.WKDEnabled, cur.WKDEnabled),
		DANEEnabled:   orKeep(req.DANEEnabled, cur.DANEEnabled),
	}
	updated, err := st.UpdateDomainAlias(cur.ID, upd)
	if err != nil {
		s.fail(w, "could not update domain alias", err, http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "no such domain alias", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "domain", Action: "domain_alias.update", TargetType: "domain_alias", Target: cur.AliasDomain, DomainID: cur.TargetDomainID,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"status": upd.Status, "allow_send_as": upd.AllowSendAs}),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteDomainAliasREST(w http.ResponseWriter, r *http.Request) {
	st, cur, ok := s.lookupDomainAliasForREST(w, r, true)
	if !ok {
		return
	}
	removed, err := st.DeleteDomainAlias(cur.ID)
	if err != nil {
		s.fail(w, "could not delete domain alias", err, http.StatusInternalServerError)
		return
	}
	if !removed {
		http.Error(w, "no such domain alias", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "domain", Action: "domain_alias.delete", TargetType: "domain_alias", Target: cur.AliasDomain, DomainID: cur.TargetDomainID,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) buildAliasDNSRecords(alias directory.DomainAlias) ([]PrescribedRecord, error) {
	info, hasDKIM, err := s.dir.GetDKIMKeyInfo(alias.AliasDomain)
	if err != nil {
		return nil, err
	}
	var dkimName, dkimVal string
	if hasDKIM {
		dkimName = info.Selector + "._domainkey." + alias.AliasDomain
		dkimVal = info.PublicTXT
	}
	sts, found, err := s.dir.GetMTASTSSettings()
	if err != nil {
		return nil, err
	}
	if !found {
		sts = directory.MTASTSSettings{}
	}
	httpsRec, hasHTTPS := ComputeServerHTTPSRecord(s.dir, s.paths.ServerHostname())
	opts := DomainDNSOptions{
		MTASTSEnabled:       alias.MTASTSEnabled,
		WKDEnabled:          alias.WKDEnabled,
		DANEEnabled:         alias.DANEEnabled,
		TLSAValue:           ComputeServerTLSA(s.dir, s.paths.ServerHostname(), ""),
		EgressIPs:           s.domainEgressIPs(alias.TargetDomain),
		ACMEChallengeTarget: s.acmeChallengeTargetForDomain(alias.AliasDomain),
		ExtraDKIMKeys:       s.extraDKIMKeys(alias.AliasDomain),
		HTTPSRecordEnabled:  hasHTTPS,
		HTTPSRecordValue:    httpsRec,
	}
	return PrescribeDomainAliasDNS(alias, s.paths.ServerHostname(), dkimName, dkimVal, sts, opts), nil
}

func (s *Server) runAliasDNSCheck(ctx context.Context, alias directory.DomainAlias) (DNSReport, error) {
	selector, err := s.dkimSelectorOf(alias.AliasDomain)
	if err != nil {
		return DNSReport{}, err
	}
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	httpsRec, hasHTTPS := ComputeServerHTTPSRecord(s.dir, s.paths.ServerHostname())
	opts := DomainCheckOptions{
		MTASTSEnabled:       s.mtaSTSEnabled() && alias.MTASTSEnabled,
		WKDEnabled:          alias.WKDEnabled,
		DANEEnabled:         alias.DANEEnabled,
		ExpectedTLSA:        ComputeServerTLSA(s.dir, s.paths.ServerHostname(), ""),
		EgressIPs:           s.domainEgressIPs(alias.TargetDomain),
		ACMEChallengeTarget: s.acmeChallengeTargetForDomain(alias.AliasDomain),
		ExtraDKIMKeys:       s.extraDKIMKeys(alias.AliasDomain),
		HTTPSRecordEnabled:  hasHTTPS,
		ExpectedHTTPS:       httpsRec,
	}
	return checkDomainDNSWithOptions(qctx, s.resolver, alias.AliasDomain, s.paths.ServerHostname(), selector, opts), nil
}

func (s *Server) handleDomainAliasDNSREST(w http.ResponseWriter, r *http.Request) {
	_, alias, ok := s.lookupDomainAliasForREST(w, r, false)
	if !ok {
		return
	}
	recs, err := s.buildAliasDNSRecords(alias)
	if err != nil {
		s.fail(w, "could not compute DNS records", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, recs)
}

func (s *Server) handleDomainAliasDNSCheckREST(w http.ResponseWriter, r *http.Request) {
	_, alias, ok := s.lookupDomainAliasForREST(w, r, false)
	if !ok {
		return
	}
	rep, err := s.runAliasDNSCheck(r.Context(), alias)
	if err != nil {
		s.fail(w, "could not run DNS check", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}

func (s *Server) handleDomainAliasDKIMGenREST(w http.ResponseWriter, r *http.Request) {
	_, alias, ok := s.lookupDomainAliasForREST(w, r, true)
	if !ok {
		return
	}
	var req struct {
		Selector string `json:"selector"`
		KeyType  string `json:"key_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	sel, kt := strings.TrimSpace(req.Selector), strings.TrimSpace(req.KeyType)
	if sel == "" {
		sel = dkimSelector
	}
	if kt == "" {
		kt = dkimsign.KeyRSA
	}
	privPEM, txt, err := dkimsign.GenerateKey(kt)
	if err != nil {
		s.fail(w, "could not generate DKIM key", err, http.StatusBadRequest)
		return
	}
	if err := s.dir.SetDKIMKey(alias.AliasDomain, sel, privPEM, txt); err != nil {
		s.fail(w, "could not store DKIM key", err, http.StatusInternalServerError)
		return
	}
	writeJSONStatus(w, http.StatusCreated, map[string]string{"domain": alias.AliasDomain, "selector": sel, "public_txt": txt})
}

func (s *Server) handleDomainAliasDKIMEnableREST(w http.ResponseWriter, r *http.Request) {
	_, alias, ok := s.lookupDomainAliasForREST(w, r, true)
	if !ok {
		return
	}
	var req struct {
		Enabled  bool   `json:"enabled"`
		Selector string `json:"selector"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if sel := strings.TrimSpace(req.Selector); sel != "" {
		if err := s.dir.SetActiveDKIMKey(alias.AliasDomain, sel); err != nil {
			s.fail(w, "could not activate DKIM selector", err, http.StatusBadRequest)
			return
		}
	}
	if err := s.dir.SetDKIMEnabled(alias.AliasDomain, req.Enabled); err != nil {
		s.fail(w, "could not update DKIM status", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDomainAliasDKIMDeleteREST(w http.ResponseWriter, r *http.Request) {
	_, alias, ok := s.lookupDomainAliasForREST(w, r, true)
	if !ok {
		return
	}
	if err := s.dir.DeleteDKIMKey(alias.AliasDomain); err != nil {
		s.fail(w, "could not delete DKIM keys", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) uiDomainAliasAuth(w http.ResponseWriter, r *http.Request, write bool) bool {
	if write {
		_, ok := s.uiAuthorized(w, r)
		return ok
	}
	return s.uiRequireSystemPage(w, r)
}

func (s *Server) loadUIDomainAliasByParam(w http.ResponseWriter, st DomainAliasStore, domID int64, rawID string) (directory.DomainAlias, bool) {
	id, pErr := strconv.ParseInt(rawID, 10, 64)
	if pErr != nil || id <= 0 {
		http.Error(w, "invalid domain alias id", http.StatusBadRequest)
		return directory.DomainAlias{}, false
	}
	alias, found, gErr := st.GetDomainAlias(id)
	if gErr != nil || !found || alias.TargetDomainID != domID {
		http.Error(w, "no such domain alias", http.StatusNotFound)
		return directory.DomainAlias{}, false
	}
	return alias, true
}

func (s *Server) uiDomainAliasContext(w http.ResponseWriter, r *http.Request, write bool) (DomainAliasStore, int64, directory.DomainAlias, bool) {
	st, ok := s.domainAliasStore()
	if !ok {
		http.Error(w, "domain aliases unavailable", http.StatusNotImplemented)
		return nil, 0, directory.DomainAlias{}, false
	}
	domID, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil || domID <= 0 {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return nil, 0, directory.DomainAlias{}, false
	}
	if !s.uiDomainAliasAuth(w, r, write) {
		return nil, 0, directory.DomainAlias{}, false
	}
	rawID := r.PathValue("id")
	if rawID == "" {
		return st, domID, directory.DomainAlias{}, true
	}
	alias, loaded := s.loadUIDomainAliasByParam(w, st, domID, rawID)
	if !loaded {
		return nil, 0, directory.DomainAlias{}, false
	}
	return st, domID, alias, true
}

func (s *Server) renderDomainAliasesPanel(w http.ResponseWriter, r *http.Request, domID int64, errMsg string) {
	data := map[string]any{"CSRF": csrfCookieValue(r), "DomainID": domID, "Error": errMsg}
	st, ok := s.domainAliasStore()
	if !ok {
		s.render(w, r, "domain-aliases-panel", data)
		return
	}
	list, err := st.ListDomainAliasesForDomain(domID)
	if err != nil {
		data["AliasesError"] = s.listFailure("what.domainAliases", err)
	}
	dkimState := map[int64]bool{}
	for i := range list {
		if info, has, dErr := s.dir.GetDKIMKeyInfo(list[i].AliasDomain); dErr == nil && has {
			dkimState[list[i].ID] = info.Enabled
		}
	}
	data["DomainAliases"] = list
	data["AliasDKIMEnabled"] = dkimState
	s.render(w, r, "domain-aliases-panel", data)
}

func (s *Server) handleUICreateDomainAlias(w http.ResponseWriter, r *http.Request) {
	st, domID, _, ok := s.uiDomainAliasContext(w, r, true)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.PostFormValue("alias_domain"))
	var errMsg string
	if name == "" {
		errMsg = "domainDetail.aliasRequired"
	} else if _, err := st.CreateDomainAlias(name, domID, formChecked(r, "allow_send_as"), formChecked(r, "mta_sts_enabled"), formChecked(r, "wkd_enabled"), formChecked(r, "dane_enabled")); err != nil {
		errMsg = s.notice("domainDetail.aliasCreateFailed", err)
	}
	s.renderDomainAliasesPanel(w, r, domID, errMsg)
}

func (s *Server) handleUIUpdateDomainAlias(w http.ResponseWriter, r *http.Request) {
	st, domID, alias, ok := s.uiDomainAliasContext(w, r, true)
	if !ok {
		return
	}
	upd := directory.DomainAliasUpdate{
		Status:        formInt(r, "status"),
		AllowSendAs:   formChecked(r, "allow_send_as"),
		MTASTSEnabled: formChecked(r, "mta_sts_enabled"),
		WKDEnabled:    formChecked(r, "wkd_enabled"),
		DANEEnabled:   formChecked(r, "dane_enabled"),
	}
	var errMsg string
	if _, err := st.UpdateDomainAlias(alias.ID, upd); err != nil {
		errMsg = s.notice("domainDetail.aliasUpdateFailed", err)
	}
	s.renderDomainAliasesPanel(w, r, domID, errMsg)
}

func (s *Server) handleUIDeleteDomainAlias(w http.ResponseWriter, r *http.Request) {
	st, domID, alias, ok := s.uiDomainAliasContext(w, r, true)
	if !ok {
		return
	}
	var errMsg string
	if _, err := st.DeleteDomainAlias(alias.ID); err != nil {
		errMsg = s.notice("domainDetail.aliasDeleteFailed", err)
	}
	s.renderDomainAliasesPanel(w, r, domID, errMsg)
}

func (s *Server) handleUIDomainAliasDNS(w http.ResponseWriter, r *http.Request) {
	_, _, alias, ok := s.uiDomainAliasContext(w, r, false)
	if !ok {
		return
	}
	recs, err := s.buildAliasDNSRecords(alias)
	if err != nil {
		s.render(w, r, "notice", s.failNotice("domainDetail.dkimUnreadRecords", err))
		return
	}
	s.render(w, r, "domain-alias-dns", map[string]any{"Alias": alias, "Records": recs})
}

func (s *Server) handleUIDomainAliasDNSCheck(w http.ResponseWriter, r *http.Request) {
	_, _, alias, ok := s.uiDomainAliasContext(w, r, false)
	if !ok {
		return
	}
	rep, err := s.runAliasDNSCheck(r.Context(), alias)
	if err != nil {
		s.render(w, r, "notice", s.failNotice("dnsReport.dkimUnread", err))
		return
	}
	s.render(w, r, "dns-report", rep)
}

func (s *Server) handleUIDomainAliasDKIMGen(w http.ResponseWriter, r *http.Request) {
	_, domID, alias, ok := s.uiDomainAliasContext(w, r, true)
	if !ok {
		return
	}
	sel, valid := dkimSelectorFrom(r)
	if !valid {
		s.renderDomainAliasesPanel(w, r, domID, "dkim.badSelector")
		return
	}
	privPEM, txt, err := dkimsign.GenerateKey(dkimsign.KeyRSA)
	if err != nil {
		s.renderDomainAliasesPanel(w, r, domID, s.notice("dkim.generateFailed", err))
		return
	}
	if err := s.dir.SetDKIMKey(alias.AliasDomain, sel, privPEM, txt); err != nil {
		s.renderDomainAliasesPanel(w, r, domID, s.notice("dkim.generateFailed", err))
		return
	}
	s.renderDomainAliasesPanel(w, r, domID, "")
}

func (s *Server) handleUIDomainAliasDKIMEnable(w http.ResponseWriter, r *http.Request) {
	_, domID, alias, ok := s.uiDomainAliasContext(w, r, true)
	if !ok {
		return
	}
	var errMsg string
	if err := s.dir.SetDKIMEnabled(alias.AliasDomain, formChecked(r, "enabled")); err != nil {
		errMsg = s.notice("dkim.changeFailed", err)
	}
	s.renderDomainAliasesPanel(w, r, domID, errMsg)
}

func (s *Server) handleUIDomainAliasDKIMDelete(w http.ResponseWriter, r *http.Request) {
	_, domID, alias, ok := s.uiDomainAliasContext(w, r, true)
	if !ok {
		return
	}
	var errMsg string
	if err := s.dir.DeleteDKIMKey(alias.AliasDomain); err != nil {
		errMsg = s.notice("dkim.deleteFailed", err)
	}
	s.renderDomainAliasesPanel(w, r, domID, errMsg)
}
