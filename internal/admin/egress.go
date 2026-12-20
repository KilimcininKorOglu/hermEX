package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

type egressPoolInput struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	IsDefault      bool   `json:"is_default"`
	OverflowPoolID *int64 `json:"overflow_pool_id"`
	StrictLocal    bool   `json:"strict_local"`
	Enabled        *bool  `json:"enabled"`
}

type egressPoolUpdateInput struct {
	Name           *string `json:"name"`
	Description    *string `json:"description"`
	IsDefault      *bool   `json:"is_default"`
	OverflowPoolID *int64  `json:"overflow_pool_id"`
	StrictLocal    *bool   `json:"strict_local"`
	Enabled        *bool   `json:"enabled"`
}

type egressIPCreateInput struct {
	IP                      string `json:"ip"`
	HeloName                string `json:"helo_name"`
	PTRHost                 string `json:"ptr_host"`
	ServerID                *int   `json:"server_id"`
	Weight                  *int   `json:"weight"`
	Enabled                 *bool  `json:"enabled"`
	Paused                  bool   `json:"paused"`
	PauseReason             string `json:"pause_reason"`
	WarmupEnabled           bool   `json:"warmup_enabled"`
	WarmupProfile           string `json:"warmup_profile"`
	WarmupScheduleJSON      string `json:"warmup_schedule_json"`
	WarmupStartedAt         int64  `json:"warmup_started_at"`
	WarmupHourlyPacing      *bool  `json:"warmup_hourly_pacing"`
	WarmupAutoPause         bool   `json:"warmup_auto_pause"`
	WarmupErrorThresholdPct *int   `json:"warmup_error_threshold_pct"`
}

type egressIPUpdateInput struct {
	PoolID                  *int64  `json:"pool_id"`
	IP                      *string `json:"ip"`
	HeloName                *string `json:"helo_name"`
	PTRHost                 *string `json:"ptr_host"`
	ServerID                *int    `json:"server_id"`
	Weight                  *int    `json:"weight"`
	Enabled                 *bool   `json:"enabled"`
	Paused                  *bool   `json:"paused"`
	PauseReason             *string `json:"pause_reason"`
	WarmupEnabled           *bool   `json:"warmup_enabled"`
	WarmupProfile           *string `json:"warmup_profile"`
	WarmupScheduleJSON      *string `json:"warmup_schedule_json"`
	WarmupStartedAt         *int64  `json:"warmup_started_at"`
	WarmupHourlyPacing      *bool   `json:"warmup_hourly_pacing"`
	WarmupAutoPause         *bool   `json:"warmup_auto_pause"`
	WarmupErrorThresholdPct *int    `json:"warmup_error_threshold_pct"`
}

type egressPauseInput struct {
	Reason string `json:"reason"`
}

type egressAssignInput struct {
	PoolID int64 `json:"pool_id"`
}

func pathID64(w http.ResponseWriter, r *http.Request, name, label string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid "+label+" id", http.StatusBadRequest)
		return 0, false
	}
	return id, true
}

func (s *Server) handleListEgressPools(w http.ResponseWriter, r *http.Request) {
	if r == nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	pools, err := s.dir.ListEgressIPPools()
	if err != nil {
		s.fail(w, "could not list egress pools", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, pools)
}

func (s *Server) handleGetEgressPool(w http.ResponseWriter, r *http.Request) {
	poolID, ok := pathID64(w, r, "poolID", "pool")
	if !ok {
		return
	}
	det, found, err := s.dir.GetEgressIPPool(poolID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such egress pool", http.StatusNotFound)
		return
	}
	writeJSON(w, det)
}

func (s *Server) handleCreateEgressPool(w http.ResponseWriter, r *http.Request) {
	var in egressPoolInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	pool := directory.EgressIPPool{
		Name:           in.Name,
		Description:    in.Description,
		IsDefault:      in.IsDefault,
		OverflowPoolID: cleanOptionalPoolID(in.OverflowPoolID),
		StrictLocal:    in.StrictLocal,
		Enabled:        boolOrDefault(in.Enabled, true),
	}
	id, err := s.dir.CreateEgressIPPool(pool)
	if err != nil {
		s.fail(w, "could not create egress pool", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "egress_pool.create", TargetType: "egress_pool", Target: pool.Name,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"pool_id": id, "is_default": pool.IsDefault}),
	})
	writeJSONStatus(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) handleUpdateEgressPool(w http.ResponseWriter, r *http.Request) {
	poolID, ok := pathID64(w, r, "poolID", "pool")
	if !ok {
		return
	}
	curDet, found, err := s.dir.GetEgressIPPool(poolID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such egress pool", http.StatusNotFound)
		return
	}
	var in egressPoolUpdateInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	upd := mergeEgressPoolUpdate(curDet.Pool, in)
	updated, err := s.dir.UpdateEgressIPPool(upd)
	if err != nil {
		s.fail(w, "could not update egress pool", err, http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "no such egress pool", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "egress_pool.update", TargetType: "egress_pool", Target: upd.Name,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"pool_id": poolID, "is_default": upd.IsDefault}),
	})
	w.WriteHeader(http.StatusNoContent)
}

func mergeEgressPoolUpdate(cur directory.EgressIPPool, in egressPoolUpdateInput) directory.EgressIPPool {
	over := cur.OverflowPoolID
	if in.OverflowPoolID != nil {
		over = cleanOptionalPoolID(in.OverflowPoolID)
	}
	return directory.EgressIPPool{
		ID:             cur.ID,
		Name:           orKeep(in.Name, cur.Name),
		Description:    orKeep(in.Description, cur.Description),
		IsDefault:      orKeep(in.IsDefault, cur.IsDefault),
		OverflowPoolID: over,
		StrictLocal:    orKeep(in.StrictLocal, cur.StrictLocal),
		Enabled:        orKeep(in.Enabled, cur.Enabled),
	}
}

func (s *Server) handleDeleteEgressPool(w http.ResponseWriter, r *http.Request) {
	poolID, ok := pathID64(w, r, "poolID", "pool")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteEgressIPPool(poolID)
	if err != nil {
		s.fail(w, "could not delete egress pool", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no such egress pool", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "egress_pool.delete", TargetType: "egress_pool", Target: strconv.FormatInt(poolID, 10),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAddEgressIP(w http.ResponseWriter, r *http.Request) {
	poolID, ok := pathID64(w, r, "poolID", "pool")
	if !ok {
		return
	}
	var in egressIPCreateInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	ip := buildEgressIPFromCreate(poolID, in)
	id, err := s.dir.AddEgressIP(ip)
	if err != nil {
		s.fail(w, "could not add egress IP", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "egress_ip.add", TargetType: "egress_ip", Target: ip.IP,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"pool_id": poolID, "ip_id": id}),
	})
	writeJSONStatus(w, http.StatusCreated, map[string]int64{"id": id})
}

func buildEgressIPFromCreate(poolID int64, in egressIPCreateInput) directory.EgressIP {
	profile := strings.TrimSpace(in.WarmupProfile)
	if profile == "" {
		profile = directory.WarmupProfileStandard
	}
	return directory.EgressIP{
		PoolID:                  poolID,
		IP:                      in.IP,
		HeloName:                in.HeloName,
		PTRHost:                 in.PTRHost,
		ServerID:                cleanOptionalServerID(in.ServerID),
		Weight:                  intOrDefault(in.Weight, 100),
		Enabled:                 boolOrDefault(in.Enabled, true),
		Paused:                  in.Paused,
		PauseReason:             in.PauseReason,
		WarmupEnabled:           in.WarmupEnabled,
		WarmupProfile:           profile,
		WarmupScheduleJSON:      in.WarmupScheduleJSON,
		WarmupStartedAt:         in.WarmupStartedAt,
		WarmupHourlyPacing:      boolOrDefault(in.WarmupHourlyPacing, true),
		WarmupAutoPause:         in.WarmupAutoPause,
		WarmupErrorThresholdPct: intOrDefault(in.WarmupErrorThresholdPct, 25),
	}
}

func (s *Server) handleUpdateEgressIP(w http.ResponseWriter, r *http.Request) {
	ipID, ok := pathID64(w, r, "ipID", "egress IP")
	if !ok {
		return
	}
	cur, found, err := s.dir.GetEgressIP(ipID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such egress IP", http.StatusNotFound)
		return
	}
	var in egressIPUpdateInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	upd := mergeEgressIPUpdate(cur, in)
	updated, err := s.dir.UpdateEgressIP(upd)
	if err != nil {
		s.fail(w, "could not update egress IP", err, http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "no such egress IP", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "egress_ip.update", TargetType: "egress_ip", Target: upd.IP,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"ip_id": ipID}),
	})
	w.WriteHeader(http.StatusNoContent)
}

func mergeEgressIPUpdate(cur directory.EgressIP, in egressIPUpdateInput) directory.EgressIP {
	srv := cur.ServerID
	if in.ServerID != nil {
		srv = cleanOptionalServerID(in.ServerID)
	}
	return directory.EgressIP{
		ID:                      cur.ID,
		PoolID:                  orKeep(in.PoolID, cur.PoolID),
		IP:                      orKeep(in.IP, cur.IP),
		HeloName:                orKeep(in.HeloName, cur.HeloName),
		PTRHost:                 orKeep(in.PTRHost, cur.PTRHost),
		ServerID:                srv,
		Weight:                  orKeep(in.Weight, cur.Weight),
		Enabled:                 orKeep(in.Enabled, cur.Enabled),
		Paused:                  orKeep(in.Paused, cur.Paused),
		PauseReason:             orKeep(in.PauseReason, cur.PauseReason),
		WarmupEnabled:           orKeep(in.WarmupEnabled, cur.WarmupEnabled),
		WarmupProfile:           orKeep(in.WarmupProfile, cur.WarmupProfile),
		WarmupScheduleJSON:      orKeep(in.WarmupScheduleJSON, cur.WarmupScheduleJSON),
		WarmupStartedAt:         orKeep(in.WarmupStartedAt, cur.WarmupStartedAt),
		WarmupHourlyPacing:      orKeep(in.WarmupHourlyPacing, cur.WarmupHourlyPacing),
		WarmupAutoPause:         orKeep(in.WarmupAutoPause, cur.WarmupAutoPause),
		WarmupErrorThresholdPct: orKeep(in.WarmupErrorThresholdPct, cur.WarmupErrorThresholdPct),
	}
}

func (s *Server) handleDeleteEgressIP(w http.ResponseWriter, r *http.Request) {
	ipID, ok := pathID64(w, r, "ipID", "egress IP")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteEgressIP(ipID)
	if err != nil {
		s.fail(w, "could not delete egress IP", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no such egress IP", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "egress_ip.delete", TargetType: "egress_ip", Target: strconv.FormatInt(ipID, 10),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePauseEgressIP(w http.ResponseWriter, r *http.Request) {
	s.setEgressIPPauseREST(w, r, true)
}

func (s *Server) handleResumeEgressIP(w http.ResponseWriter, r *http.Request) {
	s.setEgressIPPauseREST(w, r, false)
}

func (s *Server) setEgressIPPauseREST(w http.ResponseWriter, r *http.Request, paused bool) {
	ipID, ok := pathID64(w, r, "ipID", "egress IP")
	if !ok {
		return
	}
	reason := ""
	if paused && r.ContentLength != 0 {
		var in egressPauseInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		reason = strings.TrimSpace(in.Reason)
	}
	found, err := s.dir.SetEgressIPPaused(ipID, paused, reason)
	if err != nil {
		s.fail(w, "could not update pause state", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such egress IP", http.StatusNotFound)
		return
	}
	action := "egress_ip.resume"
	if paused {
		action = "egress_ip.pause"
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: action, TargetType: "egress_ip", Target: strconv.FormatInt(ipID, 10),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleResetEgressWarmup(w http.ResponseWriter, r *http.Request) {
	ipID, ok := pathID64(w, r, "ipID", "egress IP")
	if !ok {
		return
	}
	found, err := s.dir.ResetEgressIPWarmup(ipID)
	if err != nil {
		s.fail(w, "could not reset warmup", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such egress IP", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "egress_ip.warmup_reset", TargetType: "egress_ip", Target: strconv.FormatInt(ipID, 10),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCheckEgressFCrDNS(w http.ResponseWriter, r *http.Request) {
	ipID, ok := pathID64(w, r, "ipID", "egress IP")
	if !ok {
		return
	}
	item, found, err := s.dir.GetEgressIP(ipID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such egress IP", http.StatusNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	writeJSON(w, CheckEgressIPFCrDNS(ctx, s.resolver, item.IP, item.HeloName, item.PTRHost))
}

func (s *Server) handleSetDomainEgressPool(w http.ResponseWriter, r *http.Request) {
	domID, ok := pathID64(w, r, "domainID", "domain")
	if !ok {
		return
	}
	dd, found, err := s.dir.GetDomain(domID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such domain", http.StatusNotFound)
		return
	}
	var in egressAssignInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := s.dir.SetEgressPoolAssignment(directory.EgressScopeDomain, domID, in.PoolID); err != nil {
		s.fail(w, "could not assign domain egress pool", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "egress_pool.assign_domain", TargetType: "domain", Target: dd.Name, DomainID: domID,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"pool_id": in.PoolID}),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetOrgEgressPool(w http.ResponseWriter, r *http.Request) {
	orgID, ok := pathID64(w, r, "orgID", "organization")
	if !ok {
		return
	}
	org, found, err := s.dir.GetOrg(orgID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such organization", http.StatusNotFound)
		return
	}
	var in egressAssignInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := s.dir.SetEgressPoolAssignment(directory.EgressScopeOrg, orgID, in.PoolID); err != nil {
		s.fail(w, "could not assign org egress pool", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "egress", Action: "egress_pool.assign_org", TargetType: "org", Target: org.Name,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"org_id": orgID, "pool_id": in.PoolID}),
	})
	w.WriteHeader(http.StatusNoContent)
}

// --- Web UI (htmx) ---

type egressPoolView struct {
	Pool              directory.EgressIPPool
	OverflowPoolIDVal int64
	IPs               []egressIPView
}

type egressIPView struct {
	directory.EgressIPWithUsage
	HasServerID bool
	ServerIDVal int
	HasDNSBL    bool
	DNSBL       directory.DNSBLIPStatus
}

func (s *Server) egressPageData(r *http.Request, userID int64, notice panelNotice) map[string]any {
	pools, err := s.dir.ListEgressIPPools()
	details := make([]egressPoolView, 0, len(pools))
	var loadErr error
	if err != nil {
		loadErr = err
	} else {
		details, loadErr = s.loadPoolViews(pools)
	}
	servers, srvErr := s.dir.ListServers()
	data := map[string]any{
		"Nav":            "egressPools",
		"CSRF":           csrfCookieValue(r),
		"Pools":          pools,
		"PoolViews":      details,
		"Servers":        servers,
		"ServersWarning": srvErr != nil,
		"Notice":         notice,
		"IsSystemAdmin":  s.isSystemAdmin(userID),
		"CanOperate":     s.canOperateQueue(userID),
	}
	if loadErr != nil {
		data["PoolsError"] = s.notice("egressPools.unread", loadErr)
	}
	return data
}

func (s *Server) loadPoolViews(pools []directory.EgressIPPool) ([]egressPoolView, error) {
	blMap := s.dnsblStatusMap()
	out := make([]egressPoolView, 0, len(pools))
	for i := range pools {
		det, found, err := s.dir.GetEgressIPPool(pools[i].ID)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		overVal := int64(0)
		if det.Pool.OverflowPoolID != nil {
			overVal = *det.Pool.OverflowPoolID
		}
		ipViews := make([]egressIPView, len(det.IPs))
		for j := range det.IPs {
			item := det.IPs[j]
			hasSrv, srvVal := false, 0
			if item.ServerID != nil {
				hasSrv, srvVal = true, *item.ServerID
			}
			bl, hasBL := blMap[item.IP]
			ipViews[j] = egressIPView{EgressIPWithUsage: item, HasServerID: hasSrv, ServerIDVal: srvVal, HasDNSBL: hasBL, DNSBL: bl}
		}
		out = append(out, egressPoolView{Pool: det.Pool, OverflowPoolIDVal: overVal, IPs: ipViews})
	}
	return out, nil
}

func (s *Server) handleUIEgressPools(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadQueue, w, r)
	if !ok {
		return
	}
	s.render(w, r, "egress_pools.html", s.egressPageData(r, cl.UserID, panelNotice{}))
}

func (s *Server) renderEgressPanel(w http.ResponseWriter, r *http.Request, userID int64, notice panelNotice) {
	s.render(w, r, "egress-pools-panel", s.egressPageData(r, userID, notice))
}

func (s *Server) handleUICreateEgressPool(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	pool := directory.EgressIPPool{
		Name:           r.PostFormValue("name"),
		Description:    r.PostFormValue("description"),
		IsDefault:      r.PostFormValue("is_default") == "1",
		OverflowPoolID: parseFormOptionalInt64(r.PostFormValue("overflow_pool_id")),
		StrictLocal:    r.PostFormValue("strict_local") == "1",
		Enabled:        r.PostFormValue("enabled") == "1",
	}
	newPoolID, err := s.dir.CreateEgressIPPool(pool)
	if err != nil || newPoolID <= 0 {
		s.renderEgressPanel(w, r, cl.UserID, s.failNotice("egressPools.poolSaveFailed", err))
		return
	}
	s.renderEgressPanel(w, r, cl.UserID, okNotice("egressPools.poolSaved"))
}

func (s *Server) handleUIUpdateEgressPool(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	poolID, err := strconv.ParseInt(r.PathValue("poolID"), 10, 64)
	if err != nil || poolID <= 0 {
		s.renderEgressPanel(w, r, cl.UserID, errorNotice("egressPools.invalidPool"))
		return
	}
	pool := directory.EgressIPPool{
		ID:             poolID,
		Name:           r.PostFormValue("name"),
		Description:    r.PostFormValue("description"),
		IsDefault:      r.PostFormValue("is_default") == "1",
		OverflowPoolID: parseFormOptionalInt64(r.PostFormValue("overflow_pool_id")),
		StrictLocal:    r.PostFormValue("strict_local") == "1",
		Enabled:        r.PostFormValue("enabled") == "1",
	}
	updated, err := s.dir.UpdateEgressIPPool(pool)
	if err != nil || !updated {
		s.renderEgressPanel(w, r, cl.UserID, s.failNotice("egressPools.poolSaveFailed", err))
		return
	}
	s.renderEgressPanel(w, r, cl.UserID, okNotice("egressPools.poolSaved"))
}

func (s *Server) handleUIDeleteEgressPool(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	poolID, err := strconv.ParseInt(r.PathValue("poolID"), 10, 64)
	if err != nil || poolID <= 0 {
		s.renderEgressPanel(w, r, cl.UserID, errorNotice("egressPools.invalidPool"))
		return
	}
	deleted, err := s.dir.DeleteEgressIPPool(poolID)
	if err != nil || !deleted {
		s.renderEgressPanel(w, r, cl.UserID, s.failNotice("egressPools.poolDeleteFailed", err))
		return
	}
	s.renderEgressPanel(w, r, cl.UserID, okNotice("egressPools.poolDeleted"))
}

func (s *Server) handleUIAddEgressIP(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	poolID, err := strconv.ParseInt(r.PathValue("poolID"), 10, 64)
	if err != nil || poolID <= 0 {
		s.renderEgressPanel(w, r, cl.UserID, errorNotice("egressPools.invalidPool"))
		return
	}
	ip := egressIPFromForm(r, poolID, 0)
	newIPID, err := s.dir.AddEgressIP(ip)
	if err != nil || newIPID <= 0 {
		s.renderEgressPanel(w, r, cl.UserID, s.failNotice("egressPools.ipSaveFailed", err))
		return
	}
	s.renderEgressPanel(w, r, cl.UserID, okNotice("egressPools.ipSaved"))
}

func (s *Server) handleUIUpdateEgressIP(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	ipID, err := strconv.ParseInt(r.PathValue("ipID"), 10, 64)
	if err != nil || ipID <= 0 {
		s.renderEgressPanel(w, r, cl.UserID, errorNotice("egressPools.invalidIP"))
		return
	}
	cur, found, err := s.dir.GetEgressIP(ipID)
	if err != nil || !found {
		s.renderEgressPanel(w, r, cl.UserID, errorNotice("egressPools.invalidIP"))
		return
	}
	ip := egressIPFromForm(r, cur.PoolID, ipID)
	ip.Paused = cur.Paused
	ip.PauseReason = cur.PauseReason
	updated, err := s.dir.UpdateEgressIP(ip)
	if err != nil || !updated {
		s.renderEgressPanel(w, r, cl.UserID, s.failNotice("egressPools.ipSaveFailed", err))
		return
	}
	s.renderEgressPanel(w, r, cl.UserID, okNotice("egressPools.ipSaved"))
}

func egressIPFromForm(r *http.Request, poolID, ipID int64) directory.EgressIP {
	weight := formInt(r, "weight")
	if strings.TrimSpace(r.PostFormValue("weight")) == "" {
		weight = 100
	}
	errPct := formInt(r, "warmup_error_threshold_pct")
	if strings.TrimSpace(r.PostFormValue("warmup_error_threshold_pct")) == "" {
		errPct = 25
	}
	return directory.EgressIP{
		ID:                      ipID,
		PoolID:                  poolID,
		IP:                      r.PostFormValue("ip"),
		HeloName:                r.PostFormValue("helo_name"),
		PTRHost:                 r.PostFormValue("ptr_host"),
		ServerID:                parseFormOptionalServerID(r.PostFormValue("server_id")),
		Weight:                  weight,
		Enabled:                 r.PostFormValue("enabled") == "1",
		WarmupEnabled:           r.PostFormValue("warmup_enabled") == "1",
		WarmupProfile:           r.PostFormValue("warmup_profile"),
		WarmupScheduleJSON:      r.PostFormValue("warmup_schedule_json"),
		WarmupHourlyPacing:      r.PostFormValue("warmup_hourly_pacing") == "1",
		WarmupAutoPause:         r.PostFormValue("warmup_auto_pause") == "1",
		WarmupErrorThresholdPct: errPct,
	}
}

func (s *Server) handleUIDeleteEgressIP(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	ipID, err := strconv.ParseInt(r.PathValue("ipID"), 10, 64)
	if err != nil || ipID <= 0 {
		s.renderEgressPanel(w, r, cl.UserID, errorNotice("egressPools.invalidIP"))
		return
	}
	deleted, err := s.dir.DeleteEgressIP(ipID)
	if err != nil || !deleted {
		s.renderEgressPanel(w, r, cl.UserID, s.failNotice("egressPools.ipDeleteFailed", err))
		return
	}
	s.renderEgressPanel(w, r, cl.UserID, okNotice("egressPools.ipDeleted"))
}

func (s *Server) handleUIPauseEgressIP(w http.ResponseWriter, r *http.Request) {
	s.handleUIPauseToggleEgressIP(w, r, true)
}

func (s *Server) handleUIResumeEgressIP(w http.ResponseWriter, r *http.Request) {
	s.handleUIPauseToggleEgressIP(w, r, false)
}

func (s *Server) handleUIPauseToggleEgressIP(w http.ResponseWriter, r *http.Request, paused bool) {
	cl, ok := s.uiRequireCapAction(s.canOperateQueue, w, r)
	if !ok {
		return
	}
	ipID, err := strconv.ParseInt(r.PathValue("ipID"), 10, 64)
	if err != nil || ipID <= 0 {
		s.renderEgressPanel(w, r, cl.UserID, errorNotice("egressPools.invalidIP"))
		return
	}
	updated, err := s.dir.SetEgressIPPaused(ipID, paused, r.PostFormValue("reason"))
	if err != nil || !updated {
		s.renderEgressPanel(w, r, cl.UserID, s.failNotice("egressPools.ipSaveFailed", err))
		return
	}
	msgKey := "egressPools.ipResumed"
	if paused {
		msgKey = "egressPools.ipPaused"
	}
	s.renderEgressPanel(w, r, cl.UserID, okNotice(msgKey))
}

func (s *Server) handleUIResetEgressWarmup(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	ipID, err := strconv.ParseInt(r.PathValue("ipID"), 10, 64)
	if err != nil || ipID <= 0 {
		s.renderEgressPanel(w, r, cl.UserID, errorNotice("egressPools.invalidIP"))
		return
	}
	updated, err := s.dir.ResetEgressIPWarmup(ipID)
	if err != nil || !updated {
		s.renderEgressPanel(w, r, cl.UserID, s.failNotice("egressPools.ipSaveFailed", err))
		return
	}
	s.renderEgressPanel(w, r, cl.UserID, okNotice("egressPools.warmupReset"))
}

func (s *Server) handleUICheckEgressFCrDNS(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadQueue, w, r)
	if !ok || cl.Login == "" {
		return
	}
	ipID, err := strconv.ParseInt(r.PathValue("ipID"), 10, 64)
	if err != nil || ipID <= 0 {
		http.Error(w, "invalid egress IP id", http.StatusBadRequest)
		return
	}
	item, found, err := s.dir.GetEgressIP(ipID)
	if err != nil || !found {
		http.Error(w, "no such egress IP", http.StatusNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res := CheckEgressIPFCrDNS(ctx, s.resolver, item.IP, item.HeloName, item.PTRHost)
	s.render(w, r, "egress-fcrdns-result", map[string]any{"Result": res})
}

func (s *Server) handleUISetDomainEgressPool(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok || cl.UserID <= 0 {
		return
	}
	dd, ok := s.dkimDomain(w, r)
	if !ok {
		return
	}
	poolID := int64(formInt(r, "pool_id"))
	notice := okNotice("domainDetail.egressSaved")
	if err := s.dir.SetEgressPoolAssignment(directory.EgressScopeDomain, dd.ID, poolID); err != nil {
		notice = s.failNotice("domainDetail.egressFailed", err)
	}
	data := map[string]any{"Domain": dd, "CSRF": csrfCookieValue(r), "EgressNotice": notice}
	failed := readFailures{}
	s.addDomainEgress(data, failed, dd)
	data["ReadFailed"] = failed
	s.render(w, r, "domain-egress-panel", data)
}

func (s *Server) handleUISetOrgEgressPool(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok || cl.UserID <= 0 {
		return
	}
	orgID, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	poolID := int64(formInt(r, "pool_id"))
	notice := okNotice("orgDetail.egressSaved")
	if err := s.dir.SetEgressPoolAssignment(directory.EgressScopeOrg, orgID, poolID); err != nil {
		notice = s.failNotice("orgDetail.egressFailed", err)
	}
	data := map[string]any{"Org": directory.OrgInfo{ID: orgID}, "CSRF": csrfCookieValue(r), "EgressNotice": notice}
	failed := readFailures{}
	s.addOrgEgress(data, failed, orgID)
	data["ReadFailed"] = failed
	s.render(w, r, "org-egress-panel", data)
}

func (s *Server) addDomainEgress(data map[string]any, failed readFailures, dd directory.DomainDetail) {
	pools, err := s.dir.ListEgressIPPools()
	if s.noteRead(failed, "egress", "what.egressPools", err) {
		data["EgressPools"] = pools
	}
	assigned, hasDomAssign, aErr := s.dir.GetEgressPoolAssignment(directory.EgressScopeDomain, dd.ID)
	if s.noteRead(failed, "egress", "what.egressPools", aErr) && hasDomAssign {
		data["DomainEgressPoolID"] = assigned
	}
	effName, effIPs, eErr := s.dir.ResolveDomainEgressIPs(dd.Name)
	if eErr == nil && (effName != "" || len(effIPs) > 0) {
		data["EffectiveEgressPoolName"] = effName
	}
}

func (s *Server) addOrgEgress(data map[string]any, failed readFailures, orgID int64) {
	pools, err := s.dir.ListEgressIPPools()
	if s.noteRead(failed, "egress", "what.egressPools", err) {
		data["EgressPools"] = pools
	}
	assigned, hasOrgAssign, aErr := s.dir.GetEgressPoolAssignment(directory.EgressScopeOrg, orgID)
	if s.noteRead(failed, "egress", "what.egressPools", aErr) && hasOrgAssign {
		data["OrgEgressPoolID"] = assigned
	}
}

func cleanOptionalPoolID(v *int64) *int64 {
	if v == nil || *v <= 0 {
		return nil
	}
	val := *v
	return &val
}

func cleanOptionalServerID(v *int) *int {
	if v == nil || *v < 0 {
		return nil
	}
	val := *v
	return &val
}

func parseFormOptionalInt64(raw string) *int64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || v <= 0 {
		return nil
	}
	return &v
}

func parseFormOptionalServerID(raw string) *int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v < 0 {
		return nil
	}
	return &v
}

func boolOrDefault(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

func intOrDefault(v *int, def int) int {
	if v == nil {
		return def
	}
	return *v
}
