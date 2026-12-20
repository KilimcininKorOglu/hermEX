package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/inboundroute"
	"hermex/internal/webhooks"
)

func (s *Server) registerInboundRouteRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/inbound-routes", s.protect(http.HandlerFunc(s.handleListInboundRoutes)))
	mux.Handle("POST /admin/inbound-routes", s.protect(http.HandlerFunc(s.handleCreateInboundRoute)))
	mux.Handle("GET /admin/inbound-routes/deliveries", s.protect(http.HandlerFunc(s.handleListInboundRouteDeliveries)))
	mux.Handle("POST /admin/inbound-routes/deliveries/{id}/replay", s.protect(http.HandlerFunc(s.handleReplayInboundRouteDelivery)))
	mux.Handle("POST /admin/inbound-routes/dispatch", s.protect(s.requireSystem(s.handleDispatchInboundRoutesNow)))
	mux.Handle("GET /admin/inbound-routes/{id}", s.protect(http.HandlerFunc(s.handleGetInboundRoute)))
	mux.Handle("PUT /admin/inbound-routes/{id}", s.protect(http.HandlerFunc(s.handleUpdateInboundRoute)))
	mux.Handle("DELETE /admin/inbound-routes/{id}", s.protect(http.HandlerFunc(s.handleDeleteInboundRoute)))
	mux.Handle("POST /admin/inbound-routes/{id}/rotate-secret", s.protect(http.HandlerFunc(s.handleRotateInboundRouteSecret)))
	mux.Handle("POST /admin/inbound-routes/{id}/pause", s.protect(http.HandlerFunc(s.handlePauseInboundRoute)))
	mux.Handle("POST /admin/inbound-routes/{id}/resume", s.protect(http.HandlerFunc(s.handleResumeInboundRoute)))
	mux.Handle("POST /admin/inbound-routes/{id}/test", s.protect(http.HandlerFunc(s.handleTestInboundRoute)))
	mux.Handle("POST /admin/inbound-routes/{id}/simulate", s.protect(http.HandlerFunc(s.handleSimulateInboundRoute)))
	mux.Handle("POST /admin/inbound-routes/{id}/replay-dead-letters", s.protect(http.HandlerFunc(s.handleReplayInboundRouteDLQ)))

	// Public HMAC-signed temporary attachment download endpoint (no admin cookie required).
	mux.HandleFunc("GET /inbound-attachments/{uid}", s.handleDownloadInboundAttachment)

	mux.HandleFunc("GET /admin/ui/inbound-routes", s.handleUIInboundRoutes)
	mux.HandleFunc("GET /admin/ui/inbound-routes/panel", s.handleUIInboundRoutesPanel)
	mux.HandleFunc("POST /admin/ui/inbound-routes", s.handleUICreateInboundRoute)
	mux.HandleFunc("POST /admin/ui/inbound-routes/rotate", s.handleUIRotateInboundRouteSecret)
	mux.HandleFunc("POST /admin/ui/inbound-routes/toggle-pause", s.handleUITogglePauseInboundRoute)
	mux.HandleFunc("POST /admin/ui/inbound-routes/test", s.handleUITestInboundRoute)
	mux.HandleFunc("POST /admin/ui/inbound-routes/replay-dlq", s.handleUIReplayInboundRouteDLQ)
	mux.HandleFunc("POST /admin/ui/inbound-routes/delete", s.handleUIDeleteInboundRoute)
	mux.HandleFunc("POST /admin/ui/inbound-routes/deliveries/replay", s.handleUIReplayInboundRouteDelivery)
	mux.HandleFunc("POST /admin/ui/inbound-routes/dispatch", s.handleUIDispatchInboundRoutes)
}

type inboundRouteCreateInput struct {
	DomainID          int64  `json:"domain_id"`
	Name              string `json:"name"`
	RecipientPattern  string `json:"recipient_pattern"`
	SenderPattern     string `json:"sender_pattern,omitempty"`
	SubjectPattern    string `json:"subject_pattern,omitempty"`
	RequireAttachment bool   `json:"require_attachment,omitempty"`
	DeliveryMode      string `json:"delivery_mode,omitempty"`
	SkipSpam          *bool  `json:"skip_spam,omitempty"`
	Priority          int    `json:"priority,omitempty"`
	StopProcessing    bool   `json:"stop_processing,omitempty"`
	TargetURL         string `json:"target_url"`
	Template          string `json:"template,omitempty"`
	TemplateConfig    string `json:"template_config,omitempty"`
	AttachmentMode    string `json:"attachment_mode,omitempty"`
	InlineMaxBytes    int    `json:"inline_max_bytes,omitempty"`
	SignedURLTTLSec   int    `json:"signed_url_ttl_sec,omitempty"`
	Secret            string `json:"secret,omitempty"`
	AuthHeader        string `json:"auth_header,omitempty"`
	CustomHeaders     string `json:"custom_headers,omitempty"`
	Enabled           *bool  `json:"enabled,omitempty"`
	AllowInternal     bool   `json:"allow_internal,omitempty"`
	MaxAttempts       int    `json:"max_attempts,omitempty"`
}

type inboundRouteUpdateInput struct {
	Name              *string `json:"name,omitempty"`
	RecipientPattern  *string `json:"recipient_pattern,omitempty"`
	SenderPattern     *string `json:"sender_pattern,omitempty"`
	SubjectPattern    *string `json:"subject_pattern,omitempty"`
	RequireAttachment *bool   `json:"require_attachment,omitempty"`
	DeliveryMode      *string `json:"delivery_mode,omitempty"`
	SkipSpam          *bool   `json:"skip_spam,omitempty"`
	Priority          *int    `json:"priority,omitempty"`
	StopProcessing    *bool   `json:"stop_processing,omitempty"`
	TargetURL         *string `json:"target_url,omitempty"`
	Template          *string `json:"template,omitempty"`
	TemplateConfig    *string `json:"template_config,omitempty"`
	AttachmentMode    *string `json:"attachment_mode,omitempty"`
	InlineMaxBytes    *int    `json:"inline_max_bytes,omitempty"`
	SignedURLTTLSec   *int    `json:"signed_url_ttl_sec,omitempty"`
	AuthHeader        *string `json:"auth_header,omitempty"`
	CustomHeaders     *string `json:"custom_headers,omitempty"`
	Enabled           *bool   `json:"enabled,omitempty"`
	AllowInternal     *bool   `json:"allow_internal,omitempty"`
	MaxAttempts       *int    `json:"max_attempts,omitempty"`
}

type inboundRouteSimulateInput struct {
	RawEML    string `json:"raw_eml"`
	From      string `json:"from,omitempty"`
	Recipient string `json:"recipient,omitempty"`
	IsSpam    bool   `json:"is_spam,omitempty"`
}

func redactInboundRoute(r directory.InboundRoute) directory.InboundRoute {
	r.SecretSet = r.SecretSet || r.Secret != ""
	r.Secret = ""
	r.PrevSecret = ""
	r.AuthHeaderSet = r.AuthHeaderSet || strings.TrimSpace(r.AuthHeader) != ""
	r.AuthHeader = ""
	r.CustomHeadersSet = r.CustomHeadersSet || strings.TrimSpace(r.CustomHeaders) != ""
	r.CustomHeaders = ""
	return r
}

func (s *Server) canReadAnyInboundRoute(userID int64) bool {
	return s.canReadAnyWebhook(userID)
}

func (s *Server) canWriteAnyInboundRoute(userID int64) bool {
	return s.canWriteAnyWebhook(userID)
}

func (s *Server) inboundRouteReadScope(userID int64) (bool, []int64) {
	return s.webhookReadScope(userID)
}

func (s *Server) handleListInboundRoutes(w http.ResponseWriter, r *http.Request) {
	all, domIDs := s.inboundRouteReadScope(claimsOf(r).UserID)
	list, err := s.dir.ListInboundRoutes(all, domIDs)
	if err != nil {
		s.fail(w, "could not list inbound routes", err, http.StatusInternalServerError)
		return
	}
	out := make([]directory.InboundRoute, 0, len(list))
	for i := range list {
		out = append(out, redactInboundRoute(list[i]))
	}
	writeJSON(w, out)
}

func (s *Server) handleGetInboundRoute(w http.ResponseWriter, r *http.Request) {
	route, ok := s.loadInboundRouteFor(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, redactInboundRoute(route))
}

func (s *Server) loadInboundRouteFor(w http.ResponseWriter, r *http.Request, write bool) (directory.InboundRoute, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid inbound route id", http.StatusBadRequest)
		return directory.InboundRoute{}, false
	}
	route, found, err := s.dir.GetInboundRoute(id)
	if err != nil {
		s.fail(w, "could not load inbound route", err, http.StatusInternalServerError)
		return directory.InboundRoute{}, false
	}
	if !found {
		http.Error(w, "inbound route not found", http.StatusNotFound)
		return directory.InboundRoute{}, false
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	allowed := domainReadAllowed(perms, route.DomainID)
	if write {
		allowed = domainWriteAllowed(perms, route.DomainID)
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return directory.InboundRoute{}, false
	}
	return route, true
}

func buildInboundRouteFromInput(in inboundRouteCreateInput) (directory.InboundRoute, error) {
	skipSpam := true
	if in.SkipSpam != nil {
		skipSpam = *in.SkipSpam
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	mode := in.DeliveryMode
	if mode == "" {
		mode = directory.InboundDeliveryModeCopy
	}
	tpl := in.Template
	if tpl == "" {
		tpl = directory.InboundTemplateGeneric
	}
	attMode := in.AttachmentMode
	if attMode == "" {
		attMode = directory.InboundAttachMetadataOnly
	}
	sec := strings.TrimSpace(in.Secret)
	if sec == "" {
		gen, err := webhooks.GenerateSecret()
		if err != nil {
			return directory.InboundRoute{}, err
		}
		sec = gen
	}
	return directory.InboundRoute{
		DomainID: in.DomainID, Name: in.Name, RecipientPattern: in.RecipientPattern,
		SenderPattern: in.SenderPattern, SubjectPattern: in.SubjectPattern,
		RequireAttachment: in.RequireAttachment, DeliveryMode: mode, SkipSpam: skipSpam,
		Priority: in.Priority, StopProcessing: in.StopProcessing, TargetURL: in.TargetURL,
		Template: tpl, TemplateConfig: in.TemplateConfig, AttachmentMode: attMode,
		InlineMaxBytes: in.InlineMaxBytes, SignedURLTTLSec: in.SignedURLTTLSec,
		Secret: sec, AuthHeader: in.AuthHeader, CustomHeaders: in.CustomHeaders,
		Enabled: enabled, AllowInternal: in.AllowInternal, MaxAttempts: in.MaxAttempts,
	}, nil
}

func (s *Server) handleCreateInboundRoute(w http.ResponseWriter, r *http.Request) {
	var in inboundRouteCreateInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	if !domainWriteAllowed(s.adminPerms(cl.UserID), in.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if in.AllowInternal && !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden: allow_internal requires system administrator", http.StatusForbidden)
		return
	}
	route, err := buildInboundRouteFromInput(in)
	if err != nil {
		s.fail(w, "could not prepare inbound route", err, http.StatusInternalServerError)
		return
	}
	if err = inboundroute.ValidateRouteConfig(route); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateInboundRoute(route)
	if err != nil {
		s.fail(w, "could not create inbound route", err, http.StatusBadRequest)
		return
	}
	created, _, err := s.dir.GetInboundRoute(id)
	if err != nil {
		s.fail(w, "could not load created inbound route", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "inbound_route", Action: "inbound_route.created", TargetType: "inbound_route", Target: created.Name,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"id": id, "domain_id": created.DomainID, "mode": created.DeliveryMode, "template": created.Template}),
	})
	writeJSONStatus(w, http.StatusCreated, map[string]any{"route": redactInboundRoute(created), "secret": route.Secret})
}

func applyInboundRouteUpdate(cur *directory.InboundRoute, in inboundRouteUpdateInput) {
	if in.Name != nil {
		cur.Name = *in.Name
	}
	if in.RecipientPattern != nil {
		cur.RecipientPattern = *in.RecipientPattern
	}
	if in.SenderPattern != nil {
		cur.SenderPattern = *in.SenderPattern
	}
	if in.SubjectPattern != nil {
		cur.SubjectPattern = *in.SubjectPattern
	}
	if in.RequireAttachment != nil {
		cur.RequireAttachment = *in.RequireAttachment
	}
	if in.DeliveryMode != nil {
		cur.DeliveryMode = *in.DeliveryMode
	}
	if in.SkipSpam != nil {
		cur.SkipSpam = *in.SkipSpam
	}
	if in.Priority != nil {
		cur.Priority = *in.Priority
	}
	if in.StopProcessing != nil {
		cur.StopProcessing = *in.StopProcessing
	}
	applyInboundRouteUpdateTarget(cur, in)
}

func applyInboundRouteUpdateTarget(cur *directory.InboundRoute, in inboundRouteUpdateInput) {
	if in.TargetURL != nil {
		cur.TargetURL = *in.TargetURL
	}
	if in.Template != nil {
		cur.Template = *in.Template
	}
	if in.TemplateConfig != nil {
		cur.TemplateConfig = *in.TemplateConfig
	}
	if in.AttachmentMode != nil {
		cur.AttachmentMode = *in.AttachmentMode
	}
	applyInboundRouteUpdateOptions(cur, in)
}

func applyInboundRouteUpdateOptions(cur *directory.InboundRoute, in inboundRouteUpdateInput) {
	if in.InlineMaxBytes != nil {
		cur.InlineMaxBytes = *in.InlineMaxBytes
	}
	if in.SignedURLTTLSec != nil {
		cur.SignedURLTTLSec = *in.SignedURLTTLSec
	}
	if in.AuthHeader != nil {
		cur.AuthHeader = *in.AuthHeader
	}
	if in.CustomHeaders != nil {
		cur.CustomHeaders = *in.CustomHeaders
	}
	if in.Enabled != nil {
		cur.Enabled = *in.Enabled
	}
	if in.MaxAttempts != nil {
		cur.MaxAttempts = *in.MaxAttempts
	}
}

func (s *Server) handleUpdateInboundRoute(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadInboundRouteFor(w, r, true)
	if !ok {
		return
	}
	var in inboundRouteUpdateInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if in.AllowInternal != nil && *in.AllowInternal != cur.AllowInternal {
		if !s.isSystemAdmin(claimsOf(r).UserID) {
			http.Error(w, "forbidden: allow_internal requires system administrator", http.StatusForbidden)
			return
		}
		cur.AllowInternal = *in.AllowInternal
	}
	applyInboundRouteUpdate(&cur, in)
	if err := inboundroute.ValidateRouteConfig(cur); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := s.dir.UpdateInboundRoute(cur); err != nil {
		s.fail(w, "could not update inbound route", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "inbound_route", Action: "inbound_route.updated", TargetType: "inbound_route", Target: cur.Name,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"id": cur.ID}),
	})
	writeJSON(w, redactInboundRoute(cur))
}

func (s *Server) handleDeleteInboundRoute(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadInboundRouteFor(w, r, true)
	if !ok {
		return
	}
	if _, err := s.dir.DeleteInboundRoute(cur.ID); err != nil {
		s.fail(w, "could not delete inbound route", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "inbound_route", Action: "inbound_route.deleted", TargetType: "inbound_route", Target: cur.Name,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"id": cur.ID}),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRotateInboundRouteSecret(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadInboundRouteFor(w, r, true)
	if !ok {
		return
	}
	var body struct {
		GraceHours int `json:"grace_hours"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && err.Error() != "EOF" {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
	}
	if body.GraceHours <= 0 {
		body.GraceHours = directory.DefaultWebhookSecretGraceHours
	}
	sec, err := webhooks.GenerateSecret()
	if err != nil {
		s.fail(w, "could not generate secret", err, http.StatusInternalServerError)
		return
	}
	exp := time.Now().Add(time.Duration(body.GraceHours) * time.Hour).Unix()
	if _, err = s.dir.RotateInboundRouteSecret(cur.ID, sec, exp); err != nil {
		s.fail(w, "could not rotate secret", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"id": cur.ID, "secret": sec, "prev_expires_at": exp})
}

func (s *Server) handlePauseInboundRoute(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadInboundRouteFor(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && err.Error() != "EOF" {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
	}
	if _, err := s.dir.SetInboundRoutePaused(cur.ID, true, body.Reason); err != nil {
		s.fail(w, "could not pause inbound route", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"id": cur.ID, "paused": true})
}

func (s *Server) handleResumeInboundRoute(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadInboundRouteFor(w, r, true)
	if !ok {
		return
	}
	if _, err := s.dir.SetInboundRoutePaused(cur.ID, false, ""); err != nil {
		s.fail(w, "could not resume inbound route", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"id": cur.ID, "paused": false})
}

func (s *Server) handleTestInboundRoute(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadInboundRouteFor(w, r, true)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	status, preview, err := inboundroute.SendTest(ctx, cur, time.Now().Unix())
	if err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]any{"status_code": status, "preview": preview, "error": "test delivery failed"})
		return
	}
	writeJSON(w, map[string]any{"status_code": status, "preview": preview, "ok": true})
}

func (s *Server) handleSimulateInboundRoute(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadInboundRouteFor(w, r, false)
	if !ok {
		return
	}
	var in inboundRouteSimulateInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	rcpt := in.Recipient
	if strings.TrimSpace(rcpt) == "" {
		rcpt = cur.RecipientPattern
	}
	from := in.From
	if strings.TrimSpace(from) == "" {
		from = "sender@example.com"
	}
	res, err := inboundroute.SimulateRoute(cur, []byte(in.RawEML), from, rcpt, in.IsSpam, time.Now().Unix())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, res)
}

func (s *Server) handleListInboundRouteDeliveries(w http.ResponseWriter, r *http.Request) {
	all, domIDs := s.inboundRouteReadScope(claimsOf(r).UserID)
	q := r.URL.Query()
	flt := directory.InboundRouteDeliveryFilter{
		All: all, DomainIDs: domIDs, Status: strings.TrimSpace(q.Get("status")),
	}
	if rawID := strings.TrimSpace(q.Get("route_id")); rawID != "" {
		if id, err := strconv.ParseInt(rawID, 10, 64); err == nil {
			flt.RouteID = id
		}
	}
	if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
		if lim, err := strconv.Atoi(rawLim); err == nil {
			flt.Limit = lim
		}
	}
	list, err := s.dir.ListInboundRouteDeliveries(flt)
	if err != nil {
		s.fail(w, "could not list inbound deliveries", err, http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []directory.InboundRouteDelivery{}
	}
	writeJSON(w, list)
}

func (s *Server) handleReplayInboundRouteDelivery(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid delivery id", http.StatusBadRequest)
		return
	}
	deliv, found, err := s.dir.GetInboundRouteDelivery(id)
	if err != nil || !found {
		http.Error(w, "delivery not found", http.StatusNotFound)
		return
	}
	if !domainWriteAllowed(s.adminPerms(claimsOf(r).UserID), deliv.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if _, err = s.dir.ReplayInboundRouteDelivery(id, time.Now().Unix()); err != nil {
		s.fail(w, "could not replay delivery", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"id": id, "status": directory.WebhookDeliveryPending})
}

func (s *Server) handleReplayInboundRouteDLQ(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadInboundRouteFor(w, r, true)
	if !ok {
		return
	}
	count, err := s.dir.ReplayInboundRouteDeadLetters(cur.ID, time.Now().Unix())
	if err != nil {
		s.fail(w, "could not replay dead letters", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"id": cur.ID, "replayed": count})
}

func (s *Server) handleDispatchInboundRoutesNow(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Limit int `json:"limit"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && err.Error() != "EOF" {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
	}
	rep, err := inboundroute.DispatchDue(r.Context(), s.dir, body.Limit, 4, time.Now().Unix())
	if err != nil {
		s.fail(w, "could not dispatch inbound routes", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}

func (s *Server) verifyInboundAttachmentRequest(r *http.Request) (string, int64, bool) {
	uid := strings.TrimSpace(r.PathValue("uid"))
	expRaw := strings.TrimSpace(r.URL.Query().Get("exp"))
	sig := strings.TrimSpace(r.URL.Query().Get("sig"))
	exp, err := strconv.ParseInt(expRaw, 10, 64)
	if uid == "" || err != nil || sig == "" {
		return "", 0, false
	}
	key, hasKey := s.dir.InboundAttachmentSigningKey()
	now := time.Now().Unix()
	if !hasKey || !inboundroute.VerifyAttachmentSig(key, uid, exp, sig, now) {
		return "", 0, false
	}
	return uid, now, true
}

func (s *Server) handleDownloadInboundAttachment(w http.ResponseWriter, r *http.Request) {
	uid, now, ok := s.verifyInboundAttachmentRequest(r)
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	att, found, gErr := s.dir.GetInboundRouteAttachment(uid)
	if gErr != nil || !found || att.ExpiresAt <= now {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	name := inboundroute.SanitizeFilename(att.Filename)
	ct := strings.TrimSpace(att.ContentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	if _, wErr := w.Write(att.Data); wErr != nil {
		return
	}
}
