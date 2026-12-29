package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/holidays"
	"hermex/internal/logging"
)

type holidayPackPatch struct {
	Name         string `json:"name"`
	NativeName   string `json:"native_name"`
	Timezone     string `json:"timezone"`
	DefaultColor string `json:"default_color"`
	Enabled      *bool  `json:"enabled"`
}

type holidayImportReq struct {
	Code         string `json:"code"`
	Name         string `json:"name"`
	NativeName   string `json:"native_name"`
	Timezone     string `json:"timezone"`
	DefaultColor string `json:"default_color"`
	ICS          string `json:"ics"`
}

type domainHolidayPacksReq struct {
	Packs []domainHolidayPackItem `json:"packs"`
	Codes []string                `json:"codes"`
}

type domainHolidayPackItem struct {
	PackCode string `json:"pack_code"`
	Color    string `json:"color"`
}

func (s *Server) registerHolidayRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/holiday-packs", s.protect(http.HandlerFunc(s.handleListHolidayPacksREST)))
	mux.Handle("POST /admin/holiday-packs/import", s.protect(s.requireSystem(s.handleImportHolidayPackREST)))
	mux.Handle("PUT /admin/holiday-packs/{code}", s.protect(s.requireSystem(s.handleUpdateHolidayPackREST)))
	mux.Handle("GET /admin/holiday-packs/{code}/ics", s.protect(http.HandlerFunc(s.handleExportHolidayPackICSREST)))
	mux.Handle("DELETE /admin/holiday-packs/{code}", s.protect(s.requireSystem(s.handleDeleteHolidayPackREST)))
	mux.Handle("GET /admin/domains/{domainID}/holiday-packs", s.protect(http.HandlerFunc(s.handleGetDomainHolidayPacksREST)))
	mux.Handle("PUT /admin/domains/{domainID}/holiday-packs", s.protect(http.HandlerFunc(s.handleSetDomainHolidayPacksREST)))

	mux.HandleFunc("POST /admin/ui/limits/holiday-packs/import", s.handleUIImportHolidayPack)
	mux.HandleFunc("POST /admin/ui/limits/holiday-packs/{code}/toggle", s.handleUIToggleHolidayPack)
	mux.HandleFunc("POST /admin/ui/limits/holiday-packs/{code}/delete", s.handleUIDeleteHolidayPack)
	mux.HandleFunc("GET /admin/ui/limits/holiday-packs/{code}/ics", s.handleUIExportHolidayPackICS)
	mux.HandleFunc("PUT /admin/ui/domains/{domainID}/holiday-packs", s.handleUISaveDomainHolidayPacks)
}

func (s *Server) canReadHolidayCatalog(userID int64) bool {
	if s.isSystemAdmin(userID) {
		return true
	}
	return len(s.adminPerms(userID)) > 0
}

func (s *Server) handleListHolidayPacksREST(w http.ResponseWriter, r *http.Request) {
	if !s.canReadHolidayCatalog(claimsOf(r).UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	enabledOnly := r.URL.Query().Get("enabled") == "1" || strings.EqualFold(r.URL.Query().Get("enabled"), "true")
	if !s.isSystemAdmin(claimsOf(r).UserID) {
		enabledOnly = true
	}
	packs, err := s.dir.ListHolidayPacks(enabledOnly)
	if err != nil {
		s.fail(w, "could not list holiday packs", err, http.StatusInternalServerError)
		return
	}
	if packs == nil {
		packs = []holidays.Pack{}
	}
	writeJSON(w, map[string]any{"packs": packs})
}

func (s *Server) handleUpdateHolidayPackREST(w http.ResponseWriter, r *http.Request) {
	code := r.PathValue("code")
	var in holidayPackPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	saved, found, err := s.dir.UpdateHolidayPack(code, directory.HolidayPackUpdate{
		Name:         in.Name,
		NativeName:   in.NativeName,
		Timezone:     in.Timezone,
		DefaultColor: in.DefaultColor,
		Enabled:      in.Enabled,
	})
	if err != nil {
		http.Error(w, "invalid holiday pack update", http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "holiday pack not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "holiday_pack_update", logging.Fields{
		"code": saved.Code, "enabled": saved.Enabled, "version": saved.Version,
	})
	writeJSON(w, saved)
}

func (s *Server) handleImportHolidayPackREST(w http.ResponseWriter, r *http.Request) {
	in, err := decodeHolidayImportRequest(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, err := s.importHolidayPackData(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "holiday_pack_import", logging.Fields{
		"code": saved.Code, "event_count": saved.EventCount, "version": saved.Version,
	})
	writeJSON(w, saved)
}

func decodeHolidayImportRequest(r *http.Request) (holidayImportReq, error) {
	var in holidayImportReq
	dec := json.NewDecoder(io.LimitReader(r.Body, holidays.MaxImportBytes+(1<<20)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return holidayImportReq{}, fmt.Errorf("invalid request body")
	}
	return in, nil
}

func (s *Server) importHolidayPackData(in holidayImportReq) (holidays.Pack, error) {
	evs, err := holidays.ParseICS(in.Code, []byte(in.ICS))
	if err != nil {
		return holidays.Pack{}, err
	}
	return s.dir.ImportHolidayPack(holidays.Pack{
		Code:         in.Code,
		Name:         in.Name,
		NativeName:   in.NativeName,
		Timezone:     in.Timezone,
		DefaultColor: in.DefaultColor,
	}, evs)
}

func (s *Server) handleExportHolidayPackICSREST(w http.ResponseWriter, r *http.Request) {
	if !s.canReadHolidayCatalog(claimsOf(r).UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.serveHolidayPackICS(w, r.PathValue("code"))
}

func (s *Server) serveHolidayPackICS(w http.ResponseWriter, rawCode string) {
	pack, found, err := s.dir.GetHolidayPack(rawCode)
	if errors.Is(err, holidays.ErrInvalidCode) {
		http.Error(w, "invalid holiday pack code", http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, "could not load holiday pack", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "holiday pack not found", http.StatusNotFound)
		return
	}
	evs, err := s.dir.ListHolidayPackEvents(pack.Code, "", "")
	if err != nil {
		s.fail(w, "could not load holiday events", err, http.StatusInternalServerError)
		return
	}
	body := holidays.FormatICS(pack, evs)
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.ics"`, holidays.CollectionName(pack.Code)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if _, err := w.Write(body); err != nil {
		return
	}
}

func (s *Server) handleDeleteHolidayPackREST(w http.ResponseWriter, r *http.Request) {
	code := r.PathValue("code")
	deleted, err := s.dir.DeleteHolidayPack(code)
	if errors.Is(err, directory.ErrHolidayPackBuiltin) || errors.Is(err, holidays.ErrInvalidCode) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, "could not delete holiday pack", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "holiday pack not found", http.StatusNotFound)
		return
	}
	norm, nErr := holidays.NormalizeCode(code)
	if nErr != nil {
		norm = strings.ToUpper(strings.TrimSpace(code))
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "holiday_pack_delete", logging.Fields{"code": norm})
	writeJSON(w, map[string]any{"deleted": true, "code": norm})
}

func (s *Server) handleGetDomainHolidayPacksREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "domainID", "domain id")
	if !ok {
		return
	}
	if !domainReadAllowed(s.adminPerms(claimsOf(r).UserID), id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "could not read domain", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "domain not found", http.StatusNotFound)
		return
	}
	items, err := s.dir.ListDomainHolidayPacks(dd.ID)
	if err != nil {
		s.fail(w, "could not list domain holiday packs", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []directory.DomainHolidayPack{}
	}
	writeJSON(w, map[string]any{"domain_id": dd.ID, "domain": dd.Name, "packs": items})
}

func (s *Server) handleSetDomainHolidayPacksREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "domainID", "domain id")
	if !ok {
		return
	}
	if !domainWriteAllowed(s.adminPerms(claimsOf(r).UserID), id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	if err != nil {
		s.fail(w, "could not read domain", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "domain not found", http.StatusNotFound)
		return
	}
	items, err := decodeDomainHolidayReq(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetDomainHolidayPacks(dd.ID, items); err != nil {
		http.Error(w, "invalid holiday pack selection", http.StatusBadRequest)
		return
	}
	saved, err := s.dir.ListDomainHolidayPacks(dd.ID)
	if err != nil {
		s.fail(w, "could not read domain holiday packs", err, http.StatusInternalServerError)
		return
	}
	if saved == nil {
		saved = []directory.DomainHolidayPack{}
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "domain_holiday_packs", logging.Fields{
		"domain_id": dd.ID, "domain": dd.Name, "count": len(saved),
	})
	writeJSON(w, map[string]any{"domain_id": dd.ID, "domain": dd.Name, "packs": saved})
}

func decodeDomainHolidayReq(r *http.Request) ([]directory.DomainHolidayPack, error) {
	var in domainHolidayPacksReq
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid request body")
	}
	out := make([]directory.DomainHolidayPack, 0, len(in.Packs)+len(in.Codes))
	for i := range in.Packs {
		out = append(out, directory.DomainHolidayPack{PackCode: in.Packs[i].PackCode, Color: in.Packs[i].Color})
	}
	for i := range in.Codes {
		out = append(out, directory.DomainHolidayPack{PackCode: in.Codes[i]})
	}
	return out, nil
}

func (s *Server) fillHolidayPacks(data map[string]any, failed readFailures) {
	packs, err := s.dir.ListHolidayPacks(false)
	if s.noteRead(failed, "holidayPacks", "holidays.title", err) {
		if packs == nil {
			packs = []holidays.Pack{}
		}
		data["HolidayPacks"] = packs
	}
}

func (s *Server) fillDomainHolidayPacks(data map[string]any, failed readFailures, domainID int64) {
	packs, pErr := s.dir.ListHolidayPacks(true)
	selected, sErr := s.dir.ListDomainHolidayPacks(domainID)
	if !s.noteRead(failed, "domainHolidays", "holidays.domainTitle", pErr) ||
		!s.noteRead(failed, "domainHolidays", "holidays.domainTitle", sErr) {
		return
	}
	selMap := make(map[string]bool, len(selected))
	for i := range selected {
		selMap[selected[i].PackCode] = true
	}
	data["AvailableHolidayPacks"] = packs
	data["DomainHolidaySelected"] = selMap
}

func (s *Server) handleUIToggleHolidayPack(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	code := r.PathValue("code")
	enabled := r.PostFormValue("enabled") == "1"
	saved, found, err := s.dir.UpdateHolidayPack(code, directory.HolidayPackUpdate{Enabled: &enabled})
	if err != nil || !found {
		s.render(w, r, "holiday-packs-panel", s.limitsPageData(r, errorNotice("holidays.failed")))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "holiday_pack_update", logging.Fields{
		"code": saved.Code, "enabled": saved.Enabled, "version": saved.Version,
	})
	s.render(w, r, "holiday-packs-panel", s.limitsPageData(r, okNotice("holidays.saved")))
}

func (s *Server) handleUIImportHolidayPack(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	in, err := parseHolidayImportForm(r)
	if err != nil {
		s.render(w, r, "holiday-packs-panel", s.limitsPageData(r, errorNotice("holidays.invalid")))
		return
	}
	saved, err := s.importHolidayPackData(in)
	if err != nil {
		s.render(w, r, "holiday-packs-panel", s.limitsPageData(r, errorNotice("holidays.invalid")))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "holiday_pack_import", logging.Fields{
		"code": saved.Code, "event_count": saved.EventCount, "version": saved.Version,
	})
	s.render(w, r, "holiday-packs-panel", s.limitsPageData(r, okNotice("holidays.imported")))
}

func parseHolidayImportForm(r *http.Request) (holidayImportReq, error) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(holidays.MaxImportBytes + (1 << 20)); err != nil {
			return holidayImportReq{}, err
		}
	}
	icsText := strings.TrimSpace(r.PostFormValue("ics_text"))
	if r.MultipartForm != nil {
		if fhs := r.MultipartForm.File["ics_file"]; len(fhs) > 0 {
			f, err := fhs[0].Open()
			if err != nil {
				return holidayImportReq{}, err
			}
			defer func() {
				if cErr := f.Close(); cErr != nil {
					return
				}
			}()
			raw, err := io.ReadAll(io.LimitReader(f, holidays.MaxImportBytes+1))
			if err != nil {
				return holidayImportReq{}, err
			}
			icsText = string(raw)
		}
	}
	if icsText == "" {
		return holidayImportReq{}, holidays.ErrEmptyICS
	}
	return holidayImportReq{
		Code:         strings.TrimSpace(r.PostFormValue("code")),
		Name:         strings.TrimSpace(r.PostFormValue("name")),
		NativeName:   strings.TrimSpace(r.PostFormValue("native_name")),
		Timezone:     strings.TrimSpace(r.PostFormValue("timezone")),
		DefaultColor: strings.TrimSpace(r.PostFormValue("default_color")),
		ICS:          icsText,
	}, nil
}

func (s *Server) handleUIDeleteHolidayPack(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	code := r.PathValue("code")
	deleted, err := s.dir.DeleteHolidayPack(code)
	if err != nil || !deleted {
		s.render(w, r, "holiday-packs-panel", s.limitsPageData(r, errorNotice("holidays.failed")))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "holiday_pack_delete", logging.Fields{"code": strings.ToUpper(strings.TrimSpace(code))})
	s.render(w, r, "holiday-packs-panel", s.limitsPageData(r, okNotice("holidays.deleted")))
}

func (s *Server) handleUIExportHolidayPackICS(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	if !s.canReadHolidayCatalog(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.serveHolidayPackICS(w, r.PathValue("code"))
}

func (s *Server) handleUISaveDomainHolidayPacks(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid domain id", http.StatusBadRequest)
		return
	}
	if !domainWriteAllowed(s.adminPerms(cl.UserID), id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": "holidays.domainFailed"})
		return
	}
	codes := r.PostForm["pack_code"]
	items := make([]directory.DomainHolidayPack, 0, len(codes))
	for i := range codes {
		items = append(items, directory.DomainHolidayPack{PackCode: codes[i]})
	}
	if err := s.dir.SetDomainHolidayPacks(id, items); err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": "holidays.domainFailed"})
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "domain_holiday_packs", logging.Fields{"domain_id": id, "count": len(items)})
	s.render(w, r, "user-status", map[string]any{"Notice": "holidays.domainSaved"})
}
