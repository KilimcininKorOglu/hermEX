package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/webhooks"
)

func (s *Server) registerWebhookRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/webhooks/events", s.protect(http.HandlerFunc(s.handleListWebhookEvents)))
	mux.Handle("GET /admin/webhooks/subscriptions", s.protect(http.HandlerFunc(s.handleListWebhookSubscriptions)))
	mux.Handle("POST /admin/webhooks/subscriptions", s.protect(http.HandlerFunc(s.handleCreateWebhookSubscription)))
	mux.Handle("GET /admin/webhooks/subscriptions/{id}", s.protect(http.HandlerFunc(s.handleGetWebhookSubscription)))
	mux.Handle("PUT /admin/webhooks/subscriptions/{id}", s.protect(http.HandlerFunc(s.handleUpdateWebhookSubscription)))
	mux.Handle("DELETE /admin/webhooks/subscriptions/{id}", s.protect(http.HandlerFunc(s.handleDeleteWebhookSubscription)))
	mux.Handle("POST /admin/webhooks/subscriptions/{id}/rotate-secret", s.protect(http.HandlerFunc(s.handleRotateWebhookSecret)))
	mux.Handle("POST /admin/webhooks/subscriptions/{id}/pause", s.protect(http.HandlerFunc(s.handlePauseWebhookSubscription)))
	mux.Handle("POST /admin/webhooks/subscriptions/{id}/resume", s.protect(http.HandlerFunc(s.handleResumeWebhookSubscription)))
	mux.Handle("POST /admin/webhooks/subscriptions/{id}/test", s.protect(http.HandlerFunc(s.handleTestWebhookSubscription)))
	mux.Handle("POST /admin/webhooks/subscriptions/{id}/replay-dead-letters", s.protect(http.HandlerFunc(s.handleReplayWebhookDeadLetters)))
	mux.Handle("GET /admin/webhooks/deliveries", s.protect(http.HandlerFunc(s.handleListWebhookDeliveries)))
	mux.Handle("POST /admin/webhooks/deliveries/{id}/replay", s.protect(http.HandlerFunc(s.handleReplayWebhookDelivery)))
	mux.Handle("POST /admin/webhooks/dispatch", s.protect(s.requireSystem(s.handleDispatchWebhooksNow)))

	mux.HandleFunc("GET /admin/ui/webhooks", s.handleUIWebhooks)
	mux.HandleFunc("GET /admin/ui/webhooks/panel", s.handleUIWebhooksPanel)
	mux.HandleFunc("POST /admin/ui/webhooks/subscriptions", s.handleUICreateWebhook)
	mux.HandleFunc("POST /admin/ui/webhooks/subscriptions/rotate", s.handleUIRotateWebhookSecret)
	mux.HandleFunc("POST /admin/ui/webhooks/subscriptions/toggle-pause", s.handleUITogglePauseWebhook)
	mux.HandleFunc("POST /admin/ui/webhooks/subscriptions/test", s.handleUITestWebhook)
	mux.HandleFunc("POST /admin/ui/webhooks/subscriptions/replay-dlq", s.handleUIReplayWebhookDLQ)
	mux.HandleFunc("POST /admin/ui/webhooks/subscriptions/delete", s.handleUIDeleteWebhook)
	mux.HandleFunc("POST /admin/ui/webhooks/deliveries/replay", s.handleUIReplayWebhookDelivery)
	mux.HandleFunc("POST /admin/ui/webhooks/dispatch", s.handleUIDispatchWebhooks)
}

func (s *Server) canReadAnyWebhook(userID int64) bool {
	return hasAnyDomainRead(s.adminPerms(userID))
}

func (s *Server) canWriteAnyWebhook(userID int64) bool {
	return hasAnyDomainWrite(s.adminPerms(userID))
}

func (s *Server) webhookReadScope(userID int64) (all bool, ids []int64) {
	perms := s.adminPerms(userID)
	if hasPerm(perms, directory.PermSystemAdmin, "") || hasPerm(perms, directory.PermSystemAdminRO, "") {
		return true, nil
	}
	allDom, domMap := s.scopedReadDomains(userID)
	if allDom {
		domains, err := s.dir.ListDomains()
		if err != nil {
			return false, nil
		}
		for i := range domains {
			ids = append(ids, domains[i].ID)
		}
		return false, ids
	}
	return false, slicesFromTrueMap(domMap)
}

func slicesFromTrueMap(m map[int64]bool) []int64 {
	var out []int64
	for id, ok := range m {
		if ok {
			out = append(out, id)
		}
	}
	return out
}

func (s *Server) canReadWebhookSub(userID int64, sub directory.WebhookSubscription) bool {
	if sub.ScopeType == directory.WebhookScopeGlobal {
		return s.isSystemReadAdmin(userID)
	}
	return domainReadAllowed(s.adminPerms(userID), sub.DomainID)
}

func (s *Server) canWriteWebhookSub(userID int64, sub directory.WebhookSubscription) bool {
	if sub.ScopeType == directory.WebhookScopeGlobal {
		return s.isSystemAdmin(userID)
	}
	return domainWriteAllowed(s.adminPerms(userID), sub.DomainID)
}

func redactWebhookSubscription(sub directory.WebhookSubscription) directory.WebhookSubscription {
	sub.SecretSet = sub.SecretSet || sub.Secret != ""
	sub.Secret = ""
	sub.PrevSecret = ""
	sub.CustomHeadersSet = sub.CustomHeadersSet || strings.TrimSpace(sub.CustomHeaders) != ""
	sub.CustomHeaders = ""
	return sub
}

type webhookCreateInput struct {
	Name           string   `json:"name"`
	ScopeType      string   `json:"scope_type,omitempty"`
	DomainID       int64    `json:"domain_id,omitempty"`
	Domain         string   `json:"domain,omitempty"`
	URL            string   `json:"url"`
	Secret         string   `json:"secret,omitempty"`
	Events         []string `json:"events"`
	CustomHeaders  string   `json:"custom_headers,omitempty"`
	Enabled        *bool    `json:"enabled,omitempty"`
	AllowInternal  *bool    `json:"allow_internal,omitempty"`
	IncludeSubject *bool    `json:"include_subject,omitempty"`
	MaxAttempts    int      `json:"max_attempts,omitempty"`
}

type webhookUpdateInput struct {
	Name               *string   `json:"name"`
	URL                *string   `json:"url"`
	Events             *[]string `json:"events"`
	CustomHeaders      *string   `json:"custom_headers"`
	ClearCustomHeaders bool      `json:"clear_custom_headers"`
	Enabled            *bool     `json:"enabled"`
	AllowInternal      *bool     `json:"allow_internal"`
	IncludeSubject     *bool     `json:"include_subject"`
	MaxAttempts        *int      `json:"max_attempts"`
}

type webhookCreateResponse struct {
	directory.WebhookSubscription
	Secret string `json:"secret,omitempty"`
}

func (s *Server) handleListWebhookEvents(w http.ResponseWriter, r *http.Request) {
	if !s.canReadAnyWebhook(claimsOf(r).UserID) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	writeJSON(w, map[string]any{
		"events":   directory.AllWebhookEventTypes(),
		"patterns": directory.AllWebhookPatterns(),
	})
}

func (s *Server) handleListWebhookSubscriptions(w http.ResponseWriter, r *http.Request) {
	uid := claimsOf(r).UserID
	if !s.canReadAnyWebhook(uid) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	all, domIDs := s.webhookReadScope(uid)
	subs, err := s.dir.ListWebhookSubscriptions(all, domIDs)
	if err != nil {
		s.fail(w, "could not list webhook subscriptions", err, http.StatusInternalServerError)
		return
	}
	for i := range subs {
		subs[i] = redactWebhookSubscription(subs[i])
	}
	writeJSON(w, subs)
}

func (s *Server) handleGetWebhookSubscription(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePositivePathID(r)
	if !ok {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	sub, found, err := s.dir.GetWebhookSubscription(id)
	if err != nil {
		s.fail(w, "could not read webhook subscription", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "webhook subscription not found", http.StatusNotFound)
		return
	}
	if !s.canReadWebhookSub(claimsOf(r).UserID, sub) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	writeJSON(w, redactWebhookSubscription(sub))
}

func (s *Server) handleCreateWebhookSubscription(w http.ResponseWriter, r *http.Request) {
	var in webhookCreateInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	sub, status, msg := s.prepareNewWebhookSub(claimsOf(r).UserID, in)
	if msg != "" {
		http.Error(w, msg, status)
		return
	}
	id, err := s.dir.CreateWebhookSubscription(sub)
	if err != nil {
		s.fail(w, "could not create webhook subscription", err, http.StatusBadRequest)
		return
	}
	created := s.reloadWebhookSubFallback(id, sub)
	s.auditSettingChangeReq(r, claimsOf(r).Login, "webhook.create", logging.Fields{
		"webhook_id": id, "scope_type": created.ScopeType, "domain": created.DomainName,
	})
	writeJSONStatus(w, http.StatusCreated, webhookCreateResponse{
		WebhookSubscription: redactWebhookSubscription(created),
		Secret:              sub.Secret,
	})
}

func (s *Server) reloadWebhookSubFallback(id int64, fallback directory.WebhookSubscription) directory.WebhookSubscription {
	created, found, err := s.dir.GetWebhookSubscription(id)
	if err != nil || !found {
		fallback.ID = id
		return fallback
	}
	return created
}

func (s *Server) prepareNewWebhookSub(uid int64, in webhookCreateInput) (directory.WebhookSubscription, int, string) {
	scope := normalizeWebhookScopeInput(in.ScopeType, in.DomainID, in.Domain)
	domID, domName, err := s.resolveWebhookDomain(scope, in.DomainID, in.Domain)
	if err != nil {
		return directory.WebhookSubscription{}, http.StatusBadRequest, err.Error()
	}
	allowInt := pickBool(in.AllowInternal, false)
	if status, msg := s.authorizeWebhookCreate(uid, scope, domID, allowInt); msg != "" {
		return directory.WebhookSubscription{}, status, msg
	}
	secret, err := pickOrGenerateWebhookSecret(in.Secret)
	if err != nil {
		return directory.WebhookSubscription{}, http.StatusInternalServerError, "could not generate signing secret"
	}
	sub := directory.WebhookSubscription{
		Name:           strings.TrimSpace(in.Name),
		ScopeType:      scope,
		DomainID:       domID,
		DomainName:     domName,
		URL:            strings.TrimSpace(in.URL),
		Secret:         secret,
		Events:         in.Events,
		CustomHeaders:  strings.TrimSpace(in.CustomHeaders),
		Enabled:        pickBool(in.Enabled, true),
		AllowInternal:  allowInt,
		IncludeSubject: pickBool(in.IncludeSubject, false),
		MaxAttempts:    in.MaxAttempts,
	}
	if err := webhooks.ValidateSubscriptionConfig(sub); err != nil {
		return directory.WebhookSubscription{}, http.StatusBadRequest, err.Error()
	}
	return sub, 0, ""
}

func normalizeWebhookScopeInput(scope string, domID int64, domName string) string {
	trimmed := strings.ToLower(strings.TrimSpace(scope))
	if trimmed != "" {
		return trimmed
	}
	if domID > 0 || strings.TrimSpace(domName) != "" {
		return directory.WebhookScopeDomain
	}
	return directory.WebhookScopeGlobal
}

func (s *Server) resolveWebhookDomain(scope string, domID int64, domRef string) (int64, string, error) {
	if scope == directory.WebhookScopeGlobal {
		return 0, "", nil
	}
	if scope != directory.WebhookScopeDomain {
		return 0, "", errors.New("invalid scope_type: must be global or domain")
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return 0, "", err
	}
	ref := strings.TrimSpace(domRef)
	for i := range domains {
		if (domID > 0 && domains[i].ID == domID) || (ref != "" && strings.EqualFold(domains[i].Name, ref)) {
			return domains[i].ID, domains[i].Name, nil
		}
	}
	return 0, "", errors.New("domain not found for webhook subscription")
}

func (s *Server) authorizeWebhookCreate(uid int64, scope string, domID int64, allowInternal bool) (int, string) {
	if allowInternal && !s.isSystemAdmin(uid) {
		return http.StatusForbidden, "forbidden: allow_internal requires a full system administrator"
	}
	if scope == directory.WebhookScopeGlobal && !s.isSystemAdmin(uid) {
		return http.StatusForbidden, "forbidden: global webhooks require a full system administrator"
	}
	if scope == directory.WebhookScopeDomain && !domainWriteAllowed(s.adminPerms(uid), domID) {
		return http.StatusForbidden, "forbidden: insufficient privileges for target domain"
	}
	return 0, ""
}

func pickOrGenerateWebhookSecret(raw string) (string, error) {
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		return trimmed, nil
	}
	return webhooks.GenerateSecret()
}

func (s *Server) handleUpdateWebhookSubscription(w http.ResponseWriter, r *http.Request) {
	id, cur, ok := s.loadWritableWebhookSub(w, r)
	if !ok {
		return
	}
	var in webhookUpdateInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	if in.AllowInternal != nil && *in.AllowInternal != cur.AllowInternal && !s.isSystemAdmin(claimsOf(r).UserID) {
		http.Error(w, "forbidden: allow_internal requires a full system administrator", http.StatusForbidden)
		return
	}
	next := mergeWebhookUpdate(cur, in)
	if err := webhooks.ValidateSubscriptionConfig(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := s.dir.UpdateWebhookSubscription(next); err != nil {
		s.fail(w, "could not update webhook subscription", err, http.StatusBadRequest)
		return
	}
	updated := s.reloadWebhookSubFallback(id, next)
	s.auditSettingChangeReq(r, claimsOf(r).Login, "webhook.update", logging.Fields{"webhook_id": id})
	writeJSON(w, redactWebhookSubscription(updated))
}

func mergeWebhookUpdate(cur directory.WebhookSubscription, in webhookUpdateInput) directory.WebhookSubscription {
	next := cur
	if in.Name != nil {
		next.Name = strings.TrimSpace(*in.Name)
	}
	if in.URL != nil {
		next.URL = strings.TrimSpace(*in.URL)
	}
	if in.Events != nil {
		next.Events = *in.Events
	}
	mergeWebhookHeaders(&next, in)
	mergeWebhookFlags(&next, in)
	return next
}

func mergeWebhookHeaders(next *directory.WebhookSubscription, in webhookUpdateInput) {
	if in.ClearCustomHeaders {
		next.CustomHeaders = ""
		next.CustomHeadersSet = false
		return
	}
	if in.CustomHeaders != nil {
		next.CustomHeaders = strings.TrimSpace(*in.CustomHeaders)
		next.CustomHeadersSet = next.CustomHeaders != ""
	}
}

func mergeWebhookFlags(next *directory.WebhookSubscription, in webhookUpdateInput) {
	if in.Enabled != nil {
		next.Enabled = *in.Enabled
	}
	if in.AllowInternal != nil {
		next.AllowInternal = *in.AllowInternal
	}
	if in.IncludeSubject != nil {
		next.IncludeSubject = *in.IncludeSubject
	}
	if in.MaxAttempts != nil {
		next.MaxAttempts = *in.MaxAttempts
	}
}

func (s *Server) handleDeleteWebhookSubscription(w http.ResponseWriter, r *http.Request) {
	id, cur, ok := s.loadWritableWebhookSub(w, r)
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteWebhookSubscription(id)
	if err != nil {
		s.fail(w, "could not delete webhook subscription", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "webhook.delete", logging.Fields{
		"webhook_id": id, "scope_type": cur.ScopeType,
	})
	writeJSON(w, map[string]any{"deleted": deleted, "id": id})
}

func (s *Server) handleRotateWebhookSecret(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.loadWritableWebhookSub(w, r)
	if !ok {
		return
	}
	var in struct {
		GraceHours *int `json:"grace_hours"`
	}
	if err := decodeOptionalJSON(r, &in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	graceHours := directory.DefaultWebhookSecretGraceHours
	if in.GraceHours != nil {
		graceHours = clampWebhookGraceHours(*in.GraceHours)
	}
	newSecret, err := webhooks.GenerateSecret()
	if err != nil {
		s.fail(w, "could not generate signing secret", err, http.StatusInternalServerError)
		return
	}
	now := time.Now().Unix()
	prevExpiresAt := now + int64(graceHours)*3600
	if _, err := s.dir.RotateWebhookSecret(id, newSecret, prevExpiresAt); err != nil {
		s.fail(w, "could not rotate webhook secret", err, http.StatusInternalServerError)
		return
	}
	updated, _, gerr := s.dir.GetWebhookSubscription(id)
	if gerr != nil {
		s.fail(w, "could not read updated webhook subscription", gerr, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "webhook.rotate_secret", logging.Fields{
		"webhook_id": id, "grace_hours": graceHours,
	})
	writeJSON(w, map[string]any{
		"id":              id,
		"secret":          newSecret,
		"prev_expires_at": prevExpiresAt,
		"subscription":    redactWebhookSubscription(updated),
	})
}

func clampWebhookGraceHours(h int) int {
	if h < 0 {
		return 0
	}
	if h > 168 {
		return 168
	}
	return h
}

func (s *Server) handlePauseWebhookSubscription(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.loadWritableWebhookSub(w, r)
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decodeOptionalJSON(r, &in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "paused by administrator"
	}
	if _, err := s.dir.SetWebhookPaused(id, true, reason); err != nil {
		s.fail(w, "could not pause webhook subscription", err, http.StatusInternalServerError)
		return
	}
	updated, _, gerr := s.dir.GetWebhookSubscription(id)
	if gerr != nil {
		s.fail(w, "could not read webhook subscription", gerr, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "webhook.pause", logging.Fields{"webhook_id": id, "reason": reason})
	writeJSON(w, redactWebhookSubscription(updated))
}

func (s *Server) handleResumeWebhookSubscription(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.loadWritableWebhookSub(w, r)
	if !ok {
		return
	}
	if _, err := s.dir.SetWebhookPaused(id, false, ""); err != nil {
		s.fail(w, "could not resume webhook subscription", err, http.StatusInternalServerError)
		return
	}
	updated, _, gerr := s.dir.GetWebhookSubscription(id)
	if gerr != nil {
		s.fail(w, "could not read webhook subscription", gerr, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "webhook.resume", logging.Fields{"webhook_id": id})
	writeJSON(w, redactWebhookSubscription(updated))
}

func (s *Server) handleTestWebhookSubscription(w http.ResponseWriter, r *http.Request) {
	id, sub, ok := s.loadWritableWebhookSub(w, r)
	if !ok {
		return
	}
	statusCode, preview, err := webhooks.SendTest(r.Context(), sub, time.Now().Unix())
	s.auditSettingChangeReq(r, claimsOf(r).Login, "webhook.test", logging.Fields{
		"webhook_id": id, "status_code": statusCode, "ok": err == nil,
	})
	resp := map[string]any{
		"ok":               err == nil,
		"status_code":      statusCode,
		"response_preview": preview,
	}
	if err != nil {
		resp["error"] = err.Error()
		writeJSONStatus(w, http.StatusBadGateway, resp)
		return
	}
	writeJSON(w, resp)
}

func (s *Server) handleListWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	uid := claimsOf(r).UserID
	if !s.canReadAnyWebhook(uid) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	flt, status, msg := s.parseDeliveryFilter(uid, r)
	if msg != "" {
		http.Error(w, msg, status)
		return
	}
	deliveries, err := s.dir.ListWebhookDeliveries(flt)
	if err != nil {
		s.fail(w, "could not list webhook deliveries", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, deliveries)
}

func (s *Server) parseDeliveryFilter(uid int64, r *http.Request) (directory.WebhookDeliveryFilter, int, string) {
	all, domIDs := s.webhookReadScope(uid)
	q := r.URL.Query()
	flt := directory.WebhookDeliveryFilter{
		DomainIDs: domIDs,
		All:       all,
		Status:    strings.TrimSpace(q.Get("status")),
		EventType: strings.TrimSpace(q.Get("event_type")),
		Limit:     parseQueryInt(q.Get("limit"), 100),
	}
	if subStr := strings.TrimSpace(q.Get("subscription_id")); subStr != "" {
		subID, err := strconv.ParseInt(subStr, 10, 64)
		if err != nil || subID <= 0 {
			return flt, http.StatusBadRequest, "invalid subscription_id"
		}
		sub, found, gerr := s.dir.GetWebhookSubscription(subID)
		if gerr != nil {
			return flt, http.StatusInternalServerError, "could not check webhook subscription"
		}
		if !found {
			return flt, http.StatusNotFound, "webhook subscription not found"
		}
		if !s.canReadWebhookSub(uid, sub) {
			return flt, http.StatusForbidden, "forbidden: insufficient privileges"
		}
		flt.SubscriptionID = subID
	}
	return flt, 0, ""
}

func (s *Server) handleReplayWebhookDelivery(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePositivePathID(r)
	if !ok {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	deliv, found, err := s.dir.GetWebhookDelivery(id)
	if err != nil {
		s.fail(w, "could not read webhook delivery", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "webhook delivery not found", http.StatusNotFound)
		return
	}
	sub, sFound, sErr := s.dir.GetWebhookSubscription(deliv.SubscriptionID)
	if sErr != nil {
		s.fail(w, "could not read webhook subscription", sErr, http.StatusInternalServerError)
		return
	}
	if !sFound || !s.canWriteWebhookSub(claimsOf(r).UserID, sub) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	replayed, err := s.dir.ReplayWebhookDelivery(id, time.Now().Unix())
	if err != nil {
		s.fail(w, "could not replay webhook delivery", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "webhook.replay_delivery", logging.Fields{"delivery_id": id})
	writeJSON(w, map[string]any{"replayed": replayed, "id": id})
}

func (s *Server) handleReplayWebhookDeadLetters(w http.ResponseWriter, r *http.Request) {
	id, _, ok := s.loadWritableWebhookSub(w, r)
	if !ok {
		return
	}
	count, err := s.dir.ReplaySubscriptionDeadLetters(id, time.Now().Unix())
	if err != nil {
		s.fail(w, "could not replay dead-letter deliveries", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "webhook.replay_dead_letters", logging.Fields{
		"webhook_id": id, "replayed_count": count,
	})
	writeJSON(w, map[string]any{"subscription_id": id, "replayed_count": count})
}

func (s *Server) handleDispatchWebhooksNow(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Limit int `json:"limit"`
	}
	if err := decodeOptionalJSON(r, &in); err != nil {
		http.Error(w, "malformed request", http.StatusBadRequest)
		return
	}
	if in.Limit <= 0 {
		in.Limit = 50
	}
	rep, err := webhooks.DispatchDue(r.Context(), s.dir, in.Limit, 4, time.Now().Unix())
	if err != nil {
		s.fail(w, "could not dispatch webhook outbox", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}

func (s *Server) loadWritableWebhookSub(w http.ResponseWriter, r *http.Request) (int64, directory.WebhookSubscription, bool) {
	id, ok := parsePositivePathID(r)
	if !ok {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return 0, directory.WebhookSubscription{}, false
	}
	sub, found, err := s.dir.GetWebhookSubscription(id)
	if err != nil {
		s.fail(w, "could not read webhook subscription", err, http.StatusInternalServerError)
		return 0, directory.WebhookSubscription{}, false
	}
	if !found {
		http.Error(w, "webhook subscription not found", http.StatusNotFound)
		return 0, directory.WebhookSubscription{}, false
	}
	if !s.canWriteWebhookSub(claimsOf(r).UserID, sub) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return 0, directory.WebhookSubscription{}, false
	}
	return id, sub, true
}

func parseQueryInt(raw string, def int) int {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v <= 0 {
		return def
	}
	return v
}
