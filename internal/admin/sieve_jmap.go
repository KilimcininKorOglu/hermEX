package admin

import (
	"encoding/json"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/sieve"
)

func defaultSieveSettings() directory.SieveSettings {
	return directory.SieveSettings{
		RuleMode:                    directory.DefaultSieveRuleMode,
		MaxScriptBytes:              directory.DefaultSieveMaxScriptBytes,
		MaxScripts:                  directory.DefaultSieveMaxScripts,
		MaxActions:                  directory.DefaultSieveMaxActions,
		MaxRedirects:                directory.DefaultSieveMaxRedirects,
		MinVacationSeconds:          sieve.DefaultMinVacationSeconds,
		MaxVacationSeconds:          sieve.DefaultMaxVacationSeconds,
		ENotifyMaxPerMessage:        directory.DefaultENotifyMaxPerMessage,
		ENotifyWebhookEnabled:       directory.DefaultENotifyWebhookEnabled,
		ENotifyWebhookAllowInternal: directory.DefaultENotifyWebhookInternal,
	}
}

func defaultJMAPSettings() directory.JMAPSettings {
	return directory.JMAPSettings{
		MaxRequestBytes:       directory.DefaultJMAPMaxRequestBytes,
		MaxUploadBytes:        directory.DefaultJMAPMaxUploadBytes,
		MaxConcurrentRequests: directory.DefaultJMAPMaxConcurrentReq,
		MaxCallsInRequest:     directory.DefaultJMAPMaxCallsInRequest,
		MaxObjectsInGet:       directory.DefaultJMAPMaxObjectsInGet,
		MaxObjectsInSet:       directory.DefaultJMAPMaxObjectsInSet,
		PushEnabled:           directory.DefaultJMAPPushEnabled,
		WebSocketEnabled:      directory.DefaultJMAPWebSocketEnabled,
		MaxSizeBlobSet:        directory.DefaultJMAPMaxSizeBlobSet,
		MaxPushSubscriptions:  directory.DefaultJMAPMaxPushSubscriptions,
	}
}

func resolvedSieveSettings(d Directory) (directory.SieveSettings, error) {
	def := defaultSieveSettings()
	s, found, err := d.GetSieveSettings()
	if err != nil || !found {
		return def, err
	}
	if !directory.ValidSieveRuleMode(s.RuleMode) {
		s.RuleMode = def.RuleMode
	}
	if s.MaxScriptBytes <= 0 {
		s.MaxScriptBytes = def.MaxScriptBytes
	}
	if s.MaxScripts <= 0 {
		s.MaxScripts = def.MaxScripts
	}
	if s.MaxActions <= 0 {
		s.MaxActions = def.MaxActions
	}
	if s.MaxRedirects <= 0 {
		s.MaxRedirects = def.MaxRedirects
	}
	if s.MaxVacationSeconds <= 0 {
		s.MinVacationSeconds = def.MinVacationSeconds
		s.MaxVacationSeconds = def.MaxVacationSeconds
	}
	if s.ENotifyMaxPerMessage <= 0 {
		s.ENotifyMaxPerMessage = def.ENotifyMaxPerMessage
	}
	return s, nil
}

func resolvedJMAPSettings(d Directory) (directory.JMAPSettings, error) {
	def := defaultJMAPSettings()
	s, found, err := d.GetJMAPSettings()
	if err != nil || !found {
		return def, err
	}
	fillPositive(&s.MaxRequestBytes, def.MaxRequestBytes)
	fillPositive(&s.MaxUploadBytes, def.MaxUploadBytes)
	fillPositive(&s.MaxConcurrentRequests, def.MaxConcurrentRequests)
	fillPositive(&s.MaxCallsInRequest, def.MaxCallsInRequest)
	fillPositive(&s.MaxObjectsInGet, def.MaxObjectsInGet)
	fillPositive(&s.MaxObjectsInSet, def.MaxObjectsInSet)
	fillPositive(&s.MaxSizeBlobSet, def.MaxSizeBlobSet)
	fillPositive(&s.MaxPushSubscriptions, def.MaxPushSubscriptions)
	return s, nil
}

func fillPositive[T ~int | ~int64](dst *T, fallback T) {
	if *dst <= 0 {
		*dst = fallback
	}
}

func validateSieveSettings(s directory.SieveSettings) bool {
	if s.DefaultIMAPSieveScript != "" {
		if err := directory.ValidateGlobalSieveScriptName(s.DefaultIMAPSieveScript); err != nil {
			return false
		}
	}
	return directory.ValidSieveRuleMode(s.RuleMode) &&
		s.MaxScriptBytes > 0 && s.MaxScripts > 0 && s.MaxActions > 0 && s.MaxRedirects > 0 &&
		validSieveVacationAndENotify(s)
}

func validSieveVacationAndENotify(s directory.SieveSettings) bool {
	return s.MinVacationSeconds >= 0 &&
		s.MaxVacationSeconds >= s.MinVacationSeconds &&
		s.MaxVacationSeconds <= sieve.MaxAllowedVacationSeconds &&
		s.ENotifyMaxPerMessage >= 1 &&
		s.ENotifyMaxPerMessage <= directory.MaxAllowedENotifyPerMessage
}

func validateJMAPSettings(s directory.JMAPSettings) bool {
	return s.MaxRequestBytes > 0 &&
		s.MaxUploadBytes > 0 &&
		s.MaxConcurrentRequests > 0 &&
		s.MaxCallsInRequest > 0 &&
		s.MaxObjectsInGet > 0 &&
		s.MaxObjectsInSet > 0 &&
		s.MaxSizeBlobSet > 0 &&
		s.MaxPushSubscriptions > 0
}

func (s *Server) handleGetSieveSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := resolvedSieveSettings(s.dir)
	if err != nil {
		s.fail(w, "could not read Sieve settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetSieveSettings(w http.ResponseWriter, r *http.Request) {
	cur, err := resolvedSieveSettings(s.dir)
	if err != nil {
		s.fail(w, "could not read Sieve settings", err, http.StatusInternalServerError)
		return
	}
	var req struct {
		RuleMode                    *string `json:"RuleMode"`
		MaxScriptBytes              *int64  `json:"MaxScriptBytes"`
		MaxScripts                  *int    `json:"MaxScripts"`
		MaxActions                  *int    `json:"MaxActions"`
		MaxRedirects                *int    `json:"MaxRedirects"`
		MinVacationSeconds          *int    `json:"MinVacationSeconds"`
		MaxVacationSeconds          *int    `json:"MaxVacationSeconds"`
		DefaultIMAPSieveScript      *string `json:"DefaultIMAPSieveScript"`
		ENotifyMaxPerMessage        *int    `json:"ENotifyMaxPerMessage"`
		ENotifyWebhookEnabled       *bool   `json:"ENotifyWebhookEnabled"`
		ENotifyWebhookAllowInternal *bool   `json:"ENotifyWebhookAllowInternal"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	setIf(&cur.RuleMode, req.RuleMode)
	setIf(&cur.MaxScriptBytes, req.MaxScriptBytes)
	setIf(&cur.MaxScripts, req.MaxScripts)
	setIf(&cur.MaxActions, req.MaxActions)
	setIf(&cur.MaxRedirects, req.MaxRedirects)
	setIf(&cur.MinVacationSeconds, req.MinVacationSeconds)
	setIf(&cur.MaxVacationSeconds, req.MaxVacationSeconds)
	setIf(&cur.DefaultIMAPSieveScript, req.DefaultIMAPSieveScript)
	setIf(&cur.ENotifyMaxPerMessage, req.ENotifyMaxPerMessage)
	setIf(&cur.ENotifyWebhookEnabled, req.ENotifyWebhookEnabled)
	setIf(&cur.ENotifyWebhookAllowInternal, req.ENotifyWebhookAllowInternal)
	cur.DefaultIMAPSieveScript = strings.TrimSpace(cur.DefaultIMAPSieveScript)
	if !validateSieveSettings(cur) {
		http.Error(w, "invalid Sieve settings", http.StatusBadRequest)
		return
	}
	if err := s.dir.SetSieveSettings(cur); err != nil {
		s.fail(w, "could not save Sieve settings", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetJMAPSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := resolvedJMAPSettings(s.dir)
	if err != nil {
		s.fail(w, "could not read JMAP settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetJMAPSettings(w http.ResponseWriter, r *http.Request) {
	cur, err := resolvedJMAPSettings(s.dir)
	if err != nil {
		s.fail(w, "could not read JMAP settings", err, http.StatusInternalServerError)
		return
	}
	var req struct {
		MaxRequestBytes       *int64 `json:"MaxRequestBytes"`
		MaxUploadBytes        *int64 `json:"MaxUploadBytes"`
		MaxConcurrentRequests *int   `json:"MaxConcurrentRequests"`
		MaxCallsInRequest     *int   `json:"MaxCallsInRequest"`
		MaxObjectsInGet       *int   `json:"MaxObjectsInGet"`
		MaxObjectsInSet       *int   `json:"MaxObjectsInSet"`
		PushEnabled           *bool  `json:"PushEnabled"`
		WebSocketEnabled      *bool  `json:"WebSocketEnabled"`
		MaxSizeBlobSet        *int64 `json:"MaxSizeBlobSet"`
		MaxPushSubscriptions  *int   `json:"MaxPushSubscriptions"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	setIf(&cur.MaxRequestBytes, req.MaxRequestBytes)
	setIf(&cur.MaxUploadBytes, req.MaxUploadBytes)
	setIf(&cur.MaxConcurrentRequests, req.MaxConcurrentRequests)
	setIf(&cur.MaxCallsInRequest, req.MaxCallsInRequest)
	setIf(&cur.MaxObjectsInGet, req.MaxObjectsInGet)
	setIf(&cur.MaxObjectsInSet, req.MaxObjectsInSet)
	setIf(&cur.PushEnabled, req.PushEnabled)
	setIf(&cur.WebSocketEnabled, req.WebSocketEnabled)
	setIf(&cur.MaxSizeBlobSet, req.MaxSizeBlobSet)
	setIf(&cur.MaxPushSubscriptions, req.MaxPushSubscriptions)
	if !validateJMAPSettings(cur) {
		http.Error(w, "invalid JMAP settings", http.StatusBadRequest)
		return
	}
	if err := s.dir.SetJMAPSettings(cur); err != nil {
		s.fail(w, "could not save JMAP settings", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) fillSieveSettings(data map[string]any, failed readFailures) {
	cfg, err := resolvedSieveSettings(s.dir)
	if !s.noteRead(failed, "sieve", "what.sieveSettings", err) {
		return
	}
	data["SieveRuleMode"] = cfg.RuleMode
	data["SieveMaxScriptKB"] = max(1, cfg.MaxScriptBytes>>10)
	data["SieveMaxScripts"] = cfg.MaxScripts
	data["SieveMaxActions"] = cfg.MaxActions
	data["SieveMaxRedirects"] = cfg.MaxRedirects
	data["SieveMinVacationSeconds"] = cfg.MinVacationSeconds
	data["SieveMaxVacationSeconds"] = cfg.MaxVacationSeconds
	data["SieveDefaultIMAPSieveScript"] = cfg.DefaultIMAPSieveScript
	data["SieveENotifyMax"] = cfg.ENotifyMaxPerMessage
	data["SieveENotifyWebhookEnabled"] = cfg.ENotifyWebhookEnabled
	data["SieveENotifyWebhookInternal"] = cfg.ENotifyWebhookAllowInternal
}

func (s *Server) fillJMAPSettings(data map[string]any, failed readFailures) {
	cfg, err := resolvedJMAPSettings(s.dir)
	if !s.noteRead(failed, "jmap", "what.jmapSettings", err) {
		return
	}
	data["JMAPMaxRequestMB"] = max(1, cfg.MaxRequestBytes>>20)
	data["JMAPMaxUploadMB"] = max(1, cfg.MaxUploadBytes>>20)
	data["JMAPMaxConcurrent"] = cfg.MaxConcurrentRequests
	data["JMAPMaxCalls"] = cfg.MaxCallsInRequest
	data["JMAPMaxObjectsGet"] = cfg.MaxObjectsInGet
	data["JMAPMaxObjectsSet"] = cfg.MaxObjectsInSet
	data["JMAPPushEnabled"] = cfg.PushEnabled
	data["JMAPWebSocketEnabled"] = cfg.WebSocketEnabled
	data["JMAPMaxBlobSetMB"] = max(1, cfg.MaxSizeBlobSet>>20)
	data["JMAPMaxPushSubs"] = cfg.MaxPushSubscriptions
}

func (s *Server) handleUISaveSieveSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	cur, err := resolvedSieveSettings(s.dir)
	if err != nil {
		cur = defaultSieveSettings()
	}
	kb := int64(formInt(r, "sieve_max_script_kb"))
	cfg := directory.SieveSettings{
		RuleMode:                    strings.TrimSpace(r.PostFormValue("sieve_rule_mode")),
		MaxScriptBytes:              kb << 10,
		MaxScripts:                  formInt(r, "sieve_max_scripts"),
		MaxActions:                  formInt(r, "sieve_max_actions"),
		MaxRedirects:                formInt(r, "sieve_max_redirects"),
		MinVacationSeconds:          formIntDefault(r, "sieve_min_vacation_seconds", cur.MinVacationSeconds),
		MaxVacationSeconds:          formIntDefault(r, "sieve_max_vacation_seconds", cur.MaxVacationSeconds),
		DefaultIMAPSieveScript:      formStrDefault(r, "sieve_default_imapsieve_script", cur.DefaultIMAPSieveScript),
		ENotifyMaxPerMessage:        formIntDefault(r, "sieve_enotify_max", cur.ENotifyMaxPerMessage),
		ENotifyWebhookEnabled:       formBoolDefault(r, "sieve_enotify_webhook_enabled", cur.ENotifyWebhookEnabled),
		ENotifyWebhookAllowInternal: formBoolDefault(r, "sieve_enotify_webhook_internal", cur.ENotifyWebhookAllowInternal),
	}
	if kb < 1 || !fitsInBytes(kb, 10) || !validateSieveSettings(cfg) {
		s.render(w, r, "sieve-panel", s.limitsPageData(r, errorNotice("limits.sieveInvalid")))
		return
	}
	if err := s.dir.SetSieveSettings(cfg); err != nil {
		s.render(w, r, "sieve-panel", s.limitsPageData(r, s.failNotice("limits.sieveFailed", err)))
		return
	}
	s.render(w, r, "sieve-panel", s.limitsPageData(r, okNotice("limits.sieveSaved")))
}

func formIntDefault(r *http.Request, key string, fallback int) int {
	if _, present := r.PostForm[key]; !present && strings.TrimSpace(r.FormValue(key)) == "" {
		return fallback
	}
	return formInt(r, key)
}

func formStrDefault(r *http.Request, key, fallback string) string {
	if _, present := r.PostForm[key]; !present {
		return fallback
	}
	return strings.TrimSpace(r.PostFormValue(key))
}

func formBoolDefault(r *http.Request, key string, fallback bool) bool {
	if _, hasAny := r.PostForm["sieve_enotify_present"]; !hasAny {
		return fallback
	}
	v := strings.TrimSpace(r.PostFormValue(key))
	return v != "" && v != "0" && !strings.EqualFold(v, "false")
}

func parseJMAPSettingsForm(r *http.Request) (directory.JMAPSettings, int64, int64, int64) {
	reqMB := int64(formInt(r, "jmap_max_request_mb"))
	upMB := int64(formInt(r, "jmap_max_upload_mb"))
	blobMB := int64(formInt(r, "jmap_max_blob_set_mb"))
	if r.PostFormValue("jmap_max_blob_set_mb") == "" {
		blobMB = directory.DefaultJMAPMaxSizeBlobSet >> 20
	}
	maxSubs := formInt(r, "jmap_max_push_subs")
	if r.PostFormValue("jmap_max_push_subs") == "" {
		maxSubs = directory.DefaultJMAPMaxPushSubscriptions
	}
	cfg := directory.JMAPSettings{
		MaxRequestBytes:       reqMB << 20,
		MaxUploadBytes:        upMB << 20,
		MaxConcurrentRequests: formInt(r, "jmap_max_concurrent"),
		MaxCallsInRequest:     formInt(r, "jmap_max_calls"),
		MaxObjectsInGet:       formInt(r, "jmap_max_get"),
		MaxObjectsInSet:       formInt(r, "jmap_max_set"),
		PushEnabled:           r.PostFormValue("jmap_push_enabled") != "",
		WebSocketEnabled:      r.PostFormValue("jmap_websocket_enabled") != "",
		MaxSizeBlobSet:        blobMB << 20,
		MaxPushSubscriptions:  maxSubs,
	}
	return cfg, reqMB, upMB, blobMB
}

func validJMAPFormMB(reqMB, upMB, blobMB int64) bool {
	return reqMB >= 1 && upMB >= 1 && blobMB >= 1 &&
		fitsInBytes(reqMB, 20) && fitsInBytes(upMB, 20) && fitsInBytes(blobMB, 20)
}

func (s *Server) handleUISaveJMAPSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	cfg, reqMB, upMB, blobMB := parseJMAPSettingsForm(r)
	if !validJMAPFormMB(reqMB, upMB, blobMB) || !validateJMAPSettings(cfg) {
		s.render(w, r, "jmap-panel", s.limitsPageData(r, errorNotice("limits.jmapInvalid")))
		return
	}
	if err := s.dir.SetJMAPSettings(cfg); err != nil {
		s.render(w, r, "jmap-panel", s.limitsPageData(r, s.failNotice("limits.jmapFailed", err)))
		return
	}
	s.render(w, r, "jmap-panel", s.limitsPageData(r, okNotice("limits.jmapSaved")))
}
