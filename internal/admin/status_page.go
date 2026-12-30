package admin

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

func (s *Server) registerStatusPageRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /status", s.handlePublicStatusPage)
	mux.HandleFunc("GET /status/{$}", s.handlePublicStatusPage)
	mux.HandleFunc("GET /status/json", s.handlePublicStatusJSON)

	mux.Handle("GET /admin/status-page/settings", s.protect(s.requireSystem(s.handleGetStatusPageSettings)))
	mux.Handle("PUT /admin/status-page/settings", s.protect(s.requireSystem(s.handleSetStatusPageSettings)))
	mux.Handle("GET /admin/status-page/snapshot", s.protect(s.requireSystem(s.handleGetStatusPageSnapshot)))
	mux.Handle("POST /admin/status-page/refresh", s.protect(s.requireSystem(s.handleRefreshStatusPage)))
	mux.Handle("GET /admin/status-page/incidents", s.protect(s.requireSystem(s.handleListStatusIncidents)))
	mux.Handle("POST /admin/status-page/incidents", s.protect(s.requireSystem(s.handleCreateStatusIncident)))
	mux.Handle("GET /admin/status-page/incidents/{id}", s.protect(s.requireSystem(s.handleGetStatusIncident)))
	mux.Handle("PUT /admin/status-page/incidents/{id}", s.protect(s.requireSystem(s.handleUpdateStatusIncident)))
	mux.Handle("POST /admin/status-page/incidents/{id}/updates", s.protect(s.requireSystem(s.handleAddStatusIncidentUpdate)))
	mux.Handle("DELETE /admin/status-page/incidents/{id}", s.protect(s.requireSystem(s.handleDeleteStatusIncident)))

	mux.HandleFunc("GET /admin/ui/status-page", s.handleUIStatusPage)
	mux.HandleFunc("POST /admin/ui/status-page/settings", s.handleUISaveStatusPageSettings)
	mux.HandleFunc("POST /admin/ui/status-page/refresh", s.handleUIRefreshStatusPage)
	mux.HandleFunc("POST /admin/ui/status-page/incidents", s.handleUICreateStatusIncident)
	mux.HandleFunc("POST /admin/ui/status-page/incidents/{id}/update", s.handleUIUpdateStatusIncident)
	mux.HandleFunc("POST /admin/ui/status-page/incidents/{id}/delete", s.handleUIDeleteStatusIncident)
}

type statusPageSettingsInput struct {
	Enabled               *bool   `json:"enabled"`
	Title                 *string `json:"title"`
	Description           *string `json:"description"`
	RefreshSeconds        *int    `json:"refresh_seconds"`
	AutoIncidentEnabled   *bool   `json:"auto_incident_enabled"`
	AutoIncidentThreshold *int    `json:"auto_incident_threshold"`
	IncidentHistoryDays   *int    `json:"incident_history_days"`
}

type statusIncidentReq struct {
	Kind           string   `json:"kind"`
	Title          string   `json:"title"`
	Status         string   `json:"status"`
	Impact         string   `json:"impact"`
	Components     []string `json:"components"`
	Message        string   `json:"message"`
	ScheduledStart int64    `json:"scheduled_start"`
	ScheduledEnd   int64    `json:"scheduled_end"`
}

type statusIncidentUpdateReq struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

type publicCompView struct {
	DisplayName    string
	PillClass      string
	StatusLabelKey string
}

type publicUpdateView struct {
	Status  string
	Message string
	When    string
}

type publicIncidentView struct {
	Kind       string
	Title      string
	Status     string
	PillClass  string
	Impact     string
	Components []string
	Window     string
	Updates    []publicUpdateView
}

func statusStateKey(state string) string {
	switch state {
	case directory.StatusCompOperational:
		return "statusPage.state_operational"
	case directory.StatusCompDegraded:
		return "statusPage.state_degraded"
	case directory.StatusCompPartialOutage:
		return "statusPage.state_partial_outage"
	case directory.StatusCompMajorOutage:
		return "statusPage.state_major_outage"
	case directory.StatusCompMaintenance:
		return "statusPage.state_maintenance"
	default:
		return "statusPage.state_unknown"
	}
}

func statusStateClass(state string) string {
	switch state {
	case directory.StatusCompOperational:
		return "s-operational"
	case directory.StatusCompDegraded, directory.StatusCompPartialOutage:
		return "s-degraded"
	case directory.StatusCompMajorOutage:
		return "s-major_outage"
	case directory.StatusCompMaintenance:
		return "s-maintenance"
	default:
		return "s-unknown"
	}
}

func incidentPillClass(inc directory.StatusIncident) string {
	if inc.Kind == directory.StatusKindMaintenance {
		return "s-maintenance"
	}
	if inc.Status == directory.StatusIncResolved {
		return "s-operational"
	}
	if inc.Impact == directory.StatusImpactCritical {
		return "s-major_outage"
	}
	return "s-degraded"
}

func toPublicCompViews(items []directory.StatusComponentPublic) []publicCompView {
	out := make([]publicCompView, 0, len(items))
	for i := range items {
		out = append(out, publicCompView{
			DisplayName:    items[i].DisplayName,
			PillClass:      statusStateClass(items[i].Status),
			StatusLabelKey: statusStateKey(items[i].Status),
		})
	}
	return out
}

func toPublicIncidentViews(items []directory.StatusIncident) []publicIncidentView {
	out := make([]publicIncidentView, 0, len(items))
	for i := range items {
		inc := items[i]
		upds := make([]publicUpdateView, 0, len(inc.Updates))
		for j := range inc.Updates {
			u := inc.Updates[j]
			upds = append(upds, publicUpdateView{
				Status:  u.Status,
				Message: u.Message,
				When:    formatPublicStatusTime(u.CreatedAt),
			})
		}
		window := ""
		if inc.ScheduledStart > 0 || inc.ScheduledEnd > 0 {
			window = formatPublicStatusTime(inc.ScheduledStart) + " -> " + formatPublicStatusTime(inc.ScheduledEnd)
		}
		out = append(out, publicIncidentView{
			Kind:       inc.Kind,
			Title:      inc.Title,
			Status:     inc.Status,
			PillClass:  incidentPillClass(inc),
			Impact:     inc.Impact,
			Components: inc.Components,
			Window:     window,
			Updates:    upds,
		})
	}
	return out
}

func (s *Server) handlePublicStatusPage(w http.ResponseWriter, r *http.Request) {
	snap, err := s.dir.BuildPublicStatusSnapshot(time.Now().UnixMilli())
	if err != nil {
		s.fail(w, "could not load status page", err, http.StatusInternalServerError)
		return
	}
	if !snap.Enabled {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Reporting-Endpoints", `hermex-csp="/_reports/csp"`)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; report-to hermex-csp")
	s.render(w, r, "status_public.html", map[string]any{
		"Snap":            snap,
		"Lang":            requestLang(r),
		"GeneratedAt":     formatPublicStatusTime(snap.GeneratedAt),
		"OverallClass":    statusStateClass(snap.OverallStatus),
		"OverallLabelKey": statusStateKey(snap.OverallStatus),
		"Components":      toPublicCompViews(snap.Components),
		"ActiveIncidents": toPublicIncidentViews(snap.ActiveIncidents),
		"Maintenances":    toPublicIncidentViews(snap.Maintenances),
		"RecentHistory":   toPublicIncidentViews(snap.RecentHistory),
	})
}

func (s *Server) handlePublicStatusJSON(w http.ResponseWriter, r *http.Request) {
	snap, err := s.dir.BuildPublicStatusSnapshot(time.Now().UnixMilli())
	if err != nil {
		s.fail(w, "could not load status page", err, http.StatusInternalServerError)
		return
	}
	if !snap.Enabled {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, snap)
}

func formatPublicStatusTime(ms int64) string {
	if ms <= 0 {
		return "-"
	}
	return time.UnixMilli(ms).UTC().Format("2006-01-02 15:04 UTC")
}

func (s *Server) handleGetStatusPageSettings(w http.ResponseWriter, _ *http.Request) {
	st, _, err := s.dir.GetStatusPageSettings()
	if err != nil {
		s.fail(w, "could not read status page settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetStatusPageSettings(w http.ResponseWriter, r *http.Request) {
	var in statusPageSettingsInput
	if !readJSON(w, r, &in) {
		return
	}
	cur, _, err := s.dir.GetStatusPageSettings()
	if err != nil {
		s.fail(w, "could not read status page settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeStatusPageSettings(cur, in)
	if err := s.dir.SetStatusPageSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated, _, err := s.dir.GetStatusPageSettings()
	if err != nil {
		s.fail(w, "could not reload status page settings", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "status_page.settings.update", logging.Fields{
		"enabled":               updated.Enabled,
		"auto_incident_enabled": updated.AutoIncidentEnabled,
	})
	writeJSON(w, updated)
}

func mergeStatusPageSettings(cur directory.StatusPageSettings, in statusPageSettingsInput) directory.StatusPageSettings {
	cur.Enabled = pickBool(in.Enabled, cur.Enabled)
	if in.Title != nil {
		cur.Title = strings.TrimSpace(*in.Title)
	}
	if in.Description != nil {
		cur.Description = strings.TrimSpace(*in.Description)
	}
	if in.RefreshSeconds != nil {
		cur.RefreshSeconds = *in.RefreshSeconds
	}
	cur.AutoIncidentEnabled = pickBool(in.AutoIncidentEnabled, cur.AutoIncidentEnabled)
	if in.AutoIncidentThreshold != nil {
		cur.AutoIncidentThreshold = *in.AutoIncidentThreshold
	}
	if in.IncidentHistoryDays != nil {
		cur.IncidentHistoryDays = *in.IncidentHistoryDays
	}
	return cur
}

func (s *Server) handleGetStatusPageSnapshot(w http.ResponseWriter, _ *http.Request) {
	snap, err := s.dir.BuildPublicStatusSnapshot(time.Now().UnixMilli())
	if err != nil {
		s.fail(w, "could not build status snapshot", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, snap)
}

func (s *Server) handleRefreshStatusPage(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	snap, err := s.RefreshPublicStatusSnapshot(ctx)
	if err != nil {
		s.fail(w, "could not refresh status page", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "status_page.refresh", logging.Fields{"overall_status": snap.OverallStatus})
	writeJSON(w, snap)
}

func (s *Server) handleListStatusIncidents(w http.ResponseWriter, r *http.Request) {
	flt := directory.StatusIncidentFilter{
		Kind:     strings.TrimSpace(r.URL.Query().Get("kind")),
		OpenOnly: r.URL.Query().Get("open_only") == "true",
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			http.Error(w, "invalid limit", http.StatusBadRequest)
			return
		}
		flt.Limit = n
	}
	rows, err := s.dir.ListStatusIncidents(flt)
	if err != nil {
		s.fail(w, "could not list status incidents", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rows)
}

func (s *Server) handleCreateStatusIncident(w http.ResponseWriter, r *http.Request) {
	var in statusIncidentReq
	if !readJSON(w, r, &in) {
		return
	}
	inc, err := s.dir.CreateStatusIncident(directory.StatusIncidentInput{
		Kind: in.Kind, Title: in.Title, Status: in.Status, Impact: in.Impact,
		Components: in.Components, Message: in.Message,
		ScheduledStart: in.ScheduledStart, ScheduledEnd: in.ScheduledEnd,
		CreatedBy: claimsOf(r).Login,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditAction(r, "status_page.incident.create", logging.Fields{"id": inc.ID, "kind": inc.Kind, "status": inc.Status})
	writeJSONStatus(w, http.StatusCreated, inc)
}

func (s *Server) handleGetStatusIncident(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	inc, found, err := s.dir.GetStatusIncident(id)
	if err != nil {
		s.fail(w, "could not read status incident", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "status incident not found", http.StatusNotFound)
		return
	}
	writeJSON(w, inc)
}

func (s *Server) handleUpdateStatusIncident(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	cur, found, err := s.dir.GetStatusIncident(id)
	if err != nil {
		s.fail(w, "could not read status incident", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "status incident not found", http.StatusNotFound)
		return
	}
	var in statusIncidentReq
	if !readJSON(w, r, &in) {
		return
	}
	next := mergeStatusIncidentReq(cur, in)
	updated, foundUpd, uErr := s.dir.UpdateStatusIncident(id, next)
	if uErr != nil {
		http.Error(w, uErr.Error(), http.StatusBadRequest)
		return
	}
	if !foundUpd {
		http.Error(w, "status incident not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "status_page.incident.update", logging.Fields{"id": id, "status": updated.Status})
	writeJSON(w, updated)
}

func mergeStatusIncidentReq(cur directory.StatusIncident, in statusIncidentReq) directory.StatusIncidentInput {
	out := directory.StatusIncidentInput{
		Kind: cur.Kind, Title: cur.Title, Status: cur.Status, Impact: cur.Impact,
		Components: cur.Components, ScheduledStart: cur.ScheduledStart, ScheduledEnd: cur.ScheduledEnd,
	}
	if strings.TrimSpace(in.Title) != "" {
		out.Title = in.Title
	}
	if strings.TrimSpace(in.Status) != "" {
		out.Status = in.Status
	}
	if strings.TrimSpace(in.Impact) != "" {
		out.Impact = in.Impact
	}
	if in.Components != nil {
		out.Components = in.Components
	}
	if in.ScheduledStart > 0 {
		out.ScheduledStart = in.ScheduledStart
	}
	if in.ScheduledEnd > 0 {
		out.ScheduledEnd = in.ScheduledEnd
	}
	return out
}

func (s *Server) handleAddStatusIncidentUpdate(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	var in statusIncidentUpdateReq
	if !readJSON(w, r, &in) {
		return
	}
	updated, found, err := s.dir.AddStatusIncidentUpdate(id, in.Status, in.Message, claimsOf(r).Login)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "status incident not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "status_page.incident.progress", logging.Fields{"id": id, "status": updated.Status})
	writeJSON(w, updated)
}

func (s *Server) handleDeleteStatusIncident(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIDParam(w, r, "id")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteStatusIncident(id)
	if err != nil {
		s.fail(w, "could not delete status incident", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "status incident not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "status_page.incident.delete", logging.Fields{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

// RefreshPublicStatusSnapshot probes cluster health targets once, persists sanitized
// component statuses, evaluates optional auto-incidents, and returns the updated snapshot.
func (s *Server) RefreshPublicStatusSnapshot(ctx context.Context) (directory.StatusPublicSnapshot, error) {
	st, _, err := s.dir.GetStatusPageSettings()
	if err != nil {
		return directory.StatusPublicSnapshot{}, err
	}
	comps, err := s.dir.ListStatusComponents()
	if err != nil {
		return directory.StatusPublicSnapshot{}, err
	}
	rep, err := s.probeClusterHealth(ctx)
	if err != nil {
		return directory.StatusPublicSnapshot{}, err
	}
	nowMs := time.Now().UnixMilli()
	for i := range comps {
		comp := comps[i]
		status := classifyComponentHealth(comp.TargetsCSV, rep.Flat)
		nextDown := 0
		if isDisruptedComponentStatus(status) {
			nextDown = comp.ConsecutiveDown + 1
		}
		if uErr := s.dir.UpdateStatusComponentSnapshot(comp.Slug, status, nextDown, nowMs); uErr != nil && s.logger != nil {
			s.logger.Warn(logging.Admin, "status_page.update_component_failed", logging.Fields{"slug": comp.Slug, "err": uErr.Error()})
		}
		if st.AutoIncidentEnabled {
			s.evaluateAutoStatusIncident(comp, status, nextDown, st.AutoIncidentThreshold)
		}
	}
	return s.dir.BuildPublicStatusSnapshot(nowMs)
}

func isDisruptedComponentStatus(status string) bool {
	return status == directory.StatusCompMajorOutage ||
		status == directory.StatusCompPartialOutage ||
		status == directory.StatusCompDegraded
}

func classifyComponentHealth(targetsCSV string, probes []healthResult) string {
	targets := splitTargetsCSV(targetsCSV)
	if len(targets) == 0 {
		return directory.StatusCompUnknown
	}
	matched, up, degraded, maint := 0, 0, 0, 0
	for i := range probes {
		if !targetMatches(targets, probes[i].Name) {
			continue
		}
		matched++
		switch {
		case probes[i].DrainState == directory.PodDrainStateMaintenance || probes[i].DrainState == directory.PodDrainStateDraining:
			maint++
		case probes[i].Status == "Up":
			up++
		case probes[i].Status == "Degraded":
			degraded++
		}
	}
	return computeComponentState(matched, up, degraded, maint)
}

func splitTargetsCSV(csv string) []string {
	var out []string
	for part := range strings.SplitSeq(csv, ",") {
		if trimmed := strings.ToLower(strings.TrimSpace(part)); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func targetMatches(targets []string, probeName string) bool {
	low := strings.ToLower(strings.TrimSpace(probeName))
	return slices.Contains(targets, low)
}

func computeComponentState(matched, up, degraded, maint int) string {
	if matched == 0 {
		return directory.StatusCompUnknown
	}
	if maint == matched {
		return directory.StatusCompMaintenance
	}
	if up == matched {
		return directory.StatusCompOperational
	}
	if up+maint == 0 && degraded == 0 {
		return directory.StatusCompMajorOutage
	}
	if up+maint == 0 {
		return directory.StatusCompDegraded
	}
	return directory.StatusCompPartialOutage
}

func (s *Server) evaluateAutoStatusIncident(comp directory.StatusComponent, status string, consecutiveDown, threshold int) {
	openInc, hasOpen, err := s.dir.FindOpenAutoIncident(comp.Slug)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn(logging.Admin, "status_page.find_auto_failed", logging.Fields{"slug": comp.Slug, "err": err.Error()})
		}
		return
	}
	if status == directory.StatusCompOperational && hasOpen {
		s.resolveAutoStatusIncident(openInc.ID, comp.DisplayName)
		return
	}
	if consecutiveDown >= threshold && !hasOpen {
		s.openAutoStatusIncident(comp, status, consecutiveDown)
	}
}

func (s *Server) resolveAutoStatusIncident(incidentID int64, displayName string) {
	if _, _, uErr := s.dir.AddStatusIncidentUpdate(incidentID, directory.StatusIncResolved, displayName+" is operational again.", "auto-monitor"); uErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "status_page.auto_resolve_failed", logging.Fields{"id": incidentID, "err": uErr.Error()})
	}
}

func (s *Server) openAutoStatusIncident(comp directory.StatusComponent, status string, consecutiveDown int) {
	impact := directory.StatusImpactMinor
	switch status {
	case directory.StatusCompMajorOutage:
		impact = directory.StatusImpactCritical
	case directory.StatusCompPartialOutage:
		impact = directory.StatusImpactMajor
	}
	if _, cErr := s.dir.CreateStatusIncident(directory.StatusIncidentInput{
		Kind:          directory.StatusKindIncident,
		Title:         fmt.Sprintf("%s service disruption", comp.DisplayName),
		Status:        directory.StatusIncInvestigating,
		Impact:        impact,
		Components:    []string{comp.Slug},
		Message:       fmt.Sprintf("Automated health checks detected %d consecutive failures for %s.", consecutiveDown, comp.DisplayName),
		AutoGenerated: true,
		AutoComponent: comp.Slug,
		CreatedBy:     "auto-monitor",
	}); cErr != nil && s.logger != nil {
		s.logger.Warn(logging.Admin, "status_page.auto_create_failed", logging.Fields{"slug": comp.Slug, "err": cErr.Error()})
	}
}

func (s *Server) handleUIStatusPage(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	s.render(w, r, "status_page.html", s.statusPageAdminData(r, panelNotice{}))
}

func (s *Server) statusPageAdminData(r *http.Request, notice panelNotice) map[string]any {
	data := map[string]any{
		"Nav":    "statusPage",
		"CSRF":   csrfCookieValue(r),
		"Notice": notice,
	}
	if st, _, err := s.dir.GetStatusPageSettings(); err != nil {
		data["SettingsError"] = s.notice("statusPage.readFailed", err)
	} else {
		data["Settings"] = st
	}
	if comps, err := s.dir.ListStatusComponents(); err == nil {
		data["Components"] = comps
	}
	if snap, err := s.dir.BuildPublicStatusSnapshot(time.Now().UnixMilli()); err == nil {
		data["Snap"] = snap
	}
	if rows, err := s.dir.ListStatusIncidents(directory.StatusIncidentFilter{Limit: 50}); err != nil {
		data["IncidentsError"] = s.notice("statusPage.readFailed", err)
	} else {
		data["Incidents"] = rows
	}
	return data
}

func (s *Server) handleUISaveStatusPageSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	next := directory.StatusPageSettings{
		Enabled:               r.FormValue("enabled") == "on",
		Title:                 strings.TrimSpace(r.FormValue("title")),
		Description:           strings.TrimSpace(r.FormValue("description")),
		RefreshSeconds:        formInt(r, "refresh_seconds"),
		AutoIncidentEnabled:   r.FormValue("auto_incident_enabled") == "on",
		AutoIncidentThreshold: formInt(r, "auto_incident_threshold"),
		IncidentHistoryDays:   formInt(r, "incident_history_days"),
	}
	if err := s.dir.SetStatusPageSettings(next); err != nil {
		s.render(w, r, "status-page-panel", s.statusPageAdminData(r, errorNotice(msg("statusPage.saveFailed", err.Error()))))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "status_page.settings.update", logging.Fields{"enabled": next.Enabled})
	s.render(w, r, "status-page-panel", s.statusPageAdminData(r, okNotice("statusPage.settingsSaved")))
}

func (s *Server) handleUIRefreshStatusPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if _, err := s.RefreshPublicStatusSnapshot(ctx); err != nil {
		s.render(w, r, "status-page-panel", s.statusPageAdminData(r, errorNotice(msg("statusPage.refreshFailed", err.Error()))))
		return
	}
	s.auditAction(r, "status_page.refresh", logging.Fields{"actor": cl.Login})
	s.render(w, r, "status-page-panel", s.statusPageAdminData(r, okNotice("statusPage.refreshed")))
}

func (s *Server) handleUICreateStatusIncident(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "status-page-panel", s.statusPageAdminData(r, errorNotice("statusPage.invalidForm")))
		return
	}
	startMs := parseDatetimeLocalMs(r.FormValue("scheduled_start"))
	endMs := parseDatetimeLocalMs(r.FormValue("scheduled_end"))
	inc, err := s.dir.CreateStatusIncident(directory.StatusIncidentInput{
		Kind:           strings.TrimSpace(r.FormValue("kind")),
		Title:          strings.TrimSpace(r.FormValue("title")),
		Status:         strings.TrimSpace(r.FormValue("status")),
		Impact:         strings.TrimSpace(r.FormValue("impact")),
		Components:     r.Form["components"],
		Message:        strings.TrimSpace(r.FormValue("message")),
		ScheduledStart: startMs,
		ScheduledEnd:   endMs,
		CreatedBy:      cl.Login,
	})
	if err != nil {
		s.render(w, r, "status-page-panel", s.statusPageAdminData(r, errorNotice(msg("statusPage.saveFailed", err.Error()))))
		return
	}
	s.auditAction(r, "status_page.incident.create", logging.Fields{"id": inc.ID, "kind": inc.Kind})
	s.render(w, r, "status-page-panel", s.statusPageAdminData(r, okNotice("statusPage.incidentCreated")))
}

func parseDatetimeLocalMs(raw string) int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	for _, layout := range []string{"2006-01-02T15:04", time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC().UnixMilli()
		}
	}
	return 0
}

func (s *Server) handleUIUpdateStatusIncident(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid incident id", http.StatusBadRequest)
		return
	}
	if _, found, uErr := s.dir.AddStatusIncidentUpdate(id, r.FormValue("status"), r.FormValue("message"), cl.Login); uErr != nil {
		s.render(w, r, "status-page-panel", s.statusPageAdminData(r, errorNotice(msg("statusPage.saveFailed", uErr.Error()))))
		return
	} else if !found {
		http.Error(w, "status incident not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "status_page.incident.progress", logging.Fields{"id": id})
	s.render(w, r, "status-page-panel", s.statusPageAdminData(r, okNotice("statusPage.incidentUpdated")))
}

func (s *Server) handleUIDeleteStatusIncident(w http.ResponseWriter, r *http.Request) {
	_, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid incident id", http.StatusBadRequest)
		return
	}
	if _, err := s.dir.DeleteStatusIncident(id); err != nil {
		s.render(w, r, "status-page-panel", s.statusPageAdminData(r, errorNotice(msg("statusPage.saveFailed", err.Error()))))
		return
	}
	s.auditAction(r, "status_page.incident.delete", logging.Fields{"id": id})
	s.render(w, r, "status-page-panel", s.statusPageAdminData(r, okNotice("statusPage.incidentDeleted")))
}
