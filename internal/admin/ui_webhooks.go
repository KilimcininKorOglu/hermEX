package admin

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/webhooks"
)

type webhookSubRow struct {
	directory.WebhookSubscription
	EventsSummary string
	CanWrite      bool
}

type webhookDeliveryRow struct {
	directory.WebhookDelivery
	When      stamp
	CanReplay bool
}

func (s *Server) handleUIWebhooks(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadAnyWebhook, w, r)
	if !ok {
		return
	}
	s.render(w, r, "webhooks.html", s.webhooksPageData(r, cl, panelNotice{}, "", ""))
}

func (s *Server) handleUIWebhooksPanel(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadAnyWebhook, w, r)
	if !ok {
		return
	}
	s.render(w, r, "webhooks-panel", s.webhooksPageData(r, cl, panelNotice{}, "", ""))
}

func (s *Server) webhooksPageData(r *http.Request, cl claims, notice panelNotice, newSecret, errDetail string) map[string]any {
	clk := requestClock(r)
	data := map[string]any{
		"Nav":              "webhooks",
		"CSRF":             csrfCookieValue(r),
		"Clock":            clk,
		"CanWrite":         s.canWriteAnyWebhook(cl.UserID),
		"CanGlobal":        s.isSystemAdmin(cl.UserID),
		"Notice":           notice,
		"ErrorDetail":      errDetail,
		"NewWebhookSecret": newSecret,
		"Patterns":         directory.AllWebhookPatterns(),
		"Domains":          s.uiWritableDomains(cl.UserID),
		"Subscriptions":    []webhookSubRow{},
		"Deliveries":       []webhookDeliveryRow{},
	}
	s.fillWebhooksData(cl.UserID, clk, data)
	return data
}

func (s *Server) uiWritableDomains(userID int64) []directory.DomainInfo {
	allDomains, err := s.dir.ListDomains()
	if err != nil {
		return nil
	}
	perms := s.adminPerms(userID)
	var out []directory.DomainInfo
	for i := range allDomains {
		if domainWriteAllowed(perms, allDomains[i].ID) {
			out = append(out, allDomains[i])
		}
	}
	return out
}

func (s *Server) fillWebhooksData(userID int64, clk clock, data map[string]any) {
	all, domIDs := s.webhookReadScope(userID)
	subs, sErr := s.dir.ListWebhookSubscriptions(all, domIDs)
	if sErr != nil {
		data["SubsError"] = "webhooks.actionFailed"
	} else {
		rows := make([]webhookSubRow, 0, len(subs))
		subWrite := make(map[int64]bool, len(subs))
		for i := range subs {
			canW := s.canWriteWebhookSub(userID, subs[i])
			subWrite[subs[i].ID] = canW
			rows = append(rows, webhookSubRow{
				WebhookSubscription: redactWebhookSubscription(subs[i]),
				EventsSummary:       strings.Join(subs[i].Events, ", "),
				CanWrite:            canW,
			})
		}
		data["Subscriptions"] = rows
		s.fillWebhookDeliveriesData(all, domIDs, subWrite, clk, data)
	}
}

func (s *Server) fillWebhookDeliveriesData(all bool, domIDs []int64, subWrite map[int64]bool, clk clock, data map[string]any) {
	delivs, dErr := s.dir.ListWebhookDeliveries(directory.WebhookDeliveryFilter{
		All:       all,
		DomainIDs: domIDs,
		Limit:     50,
	})
	if dErr != nil {
		data["DeliveriesError"] = "webhooks.actionFailed"
		return
	}
	rows := make([]webhookDeliveryRow, 0, len(delivs))
	for i := range delivs {
		rows = append(rows, webhookDeliveryRow{
			WebhookDelivery: delivs[i],
			When:            clk.unix(delivs[i].OccurredAt),
			CanReplay:       subWrite[delivs[i].SubscriptionID],
		})
	}
	data["Deliveries"] = rows
}

func (s *Server) renderWebhooksNotice(w http.ResponseWriter, r *http.Request, cl claims, notice panelNotice, newSecret, errDetail string) {
	s.render(w, r, "webhooks-panel", s.webhooksPageData(r, cl, notice, newSecret, errDetail))
}

func (s *Server) handleUICreateWebhook(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWebhook, w, r)
	if !ok {
		return
	}
	domID := parseFormInt64Zero(r.PostFormValue("domain_id"))
	maxAtt := parseFormIntOrDefault(r.PostFormValue("max_attempts"), directory.DefaultWebhookMaxAttempts)
	allowInt := r.PostFormValue("allow_internal") != ""
	en := r.PostFormValue("enabled") != ""
	incSub := r.PostFormValue("include_subject") != ""
	in := webhookCreateInput{
		Name:           r.PostFormValue("name"),
		ScopeType:      r.PostFormValue("scope_type"),
		DomainID:       domID,
		URL:            r.PostFormValue("url"),
		Events:         r.PostForm["events"],
		CustomHeaders:  r.PostFormValue("custom_headers"),
		Enabled:        &en,
		AllowInternal:  &allowInt,
		IncludeSubject: &incSub,
		MaxAttempts:    maxAtt,
	}
	sub, status, msg := s.prepareNewWebhookSub(cl.UserID, in)
	if msg != "" {
		key := "webhooks.invalidInput"
		if status == http.StatusForbidden {
			key = "webhooks.forbidden"
		}
		s.renderWebhooksNotice(w, r, cl, errorNotice(key), "", msg)
		return
	}
	id, err := s.dir.CreateWebhookSubscription(sub)
	if err != nil {
		s.renderWebhooksNotice(w, r, cl, s.failNotice("webhooks.actionFailed", err), "", "")
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "webhook.create", logging.Fields{"webhook_id": id, "scope_type": sub.ScopeType})
	s.renderWebhooksNotice(w, r, cl, okNotice("webhooks.created"), sub.Secret, "")
}

func (s *Server) uiLoadWritableWebhookSub(w http.ResponseWriter, r *http.Request, cl claims) (directory.WebhookSubscription, bool) {
	id := parseFormInt64Zero(r.PostFormValue("id"))
	if id <= 0 {
		s.renderWebhooksNotice(w, r, cl, errorNotice("webhooks.notFound"), "", "")
		return directory.WebhookSubscription{}, false
	}
	sub, found, err := s.dir.GetWebhookSubscription(id)
	if err != nil || !found {
		s.renderWebhooksNotice(w, r, cl, errorNotice("webhooks.notFound"), "", "")
		return directory.WebhookSubscription{}, false
	}
	if !s.canWriteWebhookSub(cl.UserID, sub) {
		s.renderWebhooksNotice(w, r, cl, errorNotice("webhooks.forbidden"), "", "")
		return directory.WebhookSubscription{}, false
	}
	return sub, true
}

func (s *Server) handleUIRotateWebhookSecret(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWebhook, w, r)
	if !ok {
		return
	}
	sub, found := s.uiLoadWritableWebhookSub(w, r, cl)
	if !found {
		return
	}
	sec, err := webhooks.GenerateSecret()
	if err != nil {
		s.renderWebhooksNotice(w, r, cl, errorNotice("webhooks.actionFailed"), "", err.Error())
		return
	}
	exp := time.Now().Unix() + int64(directory.DefaultWebhookSecretGraceHours)*3600
	if _, err := s.dir.RotateWebhookSecret(sub.ID, sec, exp); err != nil {
		s.renderWebhooksNotice(w, r, cl, s.failNotice("webhooks.actionFailed", err), "", "")
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "webhook.rotate_secret", logging.Fields{"webhook_id": sub.ID})
	s.renderWebhooksNotice(w, r, cl, okNotice("webhooks.rotated"), sec, "")
}

func (s *Server) handleUITogglePauseWebhook(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWebhook, w, r)
	if !ok {
		return
	}
	sub, found := s.uiLoadWritableWebhookSub(w, r, cl)
	if !found {
		return
	}
	nextPaused := !sub.Paused
	reason := ""
	key := "webhooks.resumedMsg"
	if nextPaused {
		reason = "paused by administrator"
		key = "webhooks.pausedMsg"
	}
	if _, err := s.dir.SetWebhookPaused(sub.ID, nextPaused, reason); err != nil {
		s.renderWebhooksNotice(w, r, cl, s.failNotice("webhooks.actionFailed", err), "", "")
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "webhook.toggle_pause", logging.Fields{"webhook_id": sub.ID, "paused": nextPaused})
	s.renderWebhooksNotice(w, r, cl, okNotice(key), "", "")
}

func (s *Server) handleUITestWebhook(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWebhook, w, r)
	if !ok {
		return
	}
	sub, found := s.uiLoadWritableWebhookSub(w, r, cl)
	if !found {
		return
	}
	if _, _, err := webhooks.SendTest(r.Context(), sub, time.Now().Unix()); err != nil {
		s.renderWebhooksNotice(w, r, cl, errorNotice("webhooks.testFailed"), "", err.Error())
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "webhook.test", logging.Fields{"webhook_id": sub.ID})
	s.renderWebhooksNotice(w, r, cl, okNotice("webhooks.testOK"), "", "")
}

func (s *Server) handleUIReplayWebhookDLQ(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWebhook, w, r)
	if !ok {
		return
	}
	sub, found := s.uiLoadWritableWebhookSub(w, r, cl)
	if !found {
		return
	}
	if _, err := s.dir.ReplaySubscriptionDeadLetters(sub.ID, time.Now().Unix()); err != nil {
		s.renderWebhooksNotice(w, r, cl, s.failNotice("webhooks.actionFailed", err), "", "")
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "webhook.replay_dead_letters", logging.Fields{"webhook_id": sub.ID})
	s.renderWebhooksNotice(w, r, cl, okNotice("webhooks.replayedDLQ"), "", "")
}

func (s *Server) handleUIDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWebhook, w, r)
	if !ok {
		return
	}
	sub, found := s.uiLoadWritableWebhookSub(w, r, cl)
	if !found {
		return
	}
	if _, err := s.dir.DeleteWebhookSubscription(sub.ID); err != nil {
		s.renderWebhooksNotice(w, r, cl, s.failNotice("webhooks.actionFailed", err), "", "")
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "webhook.delete", logging.Fields{"webhook_id": sub.ID})
	s.renderWebhooksNotice(w, r, cl, okNotice("webhooks.deleted"), "", "")
}

func (s *Server) handleUIReplayWebhookDelivery(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyWebhook, w, r)
	if !ok {
		return
	}
	delivID := parseFormInt64Zero(r.PostFormValue("id"))
	deliv, found, err := s.dir.GetWebhookDelivery(delivID)
	if err != nil || !found {
		s.renderWebhooksNotice(w, r, cl, errorNotice("webhooks.notFound"), "", "")
		return
	}
	sub, sFound, sErr := s.dir.GetWebhookSubscription(deliv.SubscriptionID)
	if sErr != nil || !sFound || !s.canWriteWebhookSub(cl.UserID, sub) {
		s.renderWebhooksNotice(w, r, cl, errorNotice("webhooks.forbidden"), "", "")
		return
	}
	if _, err := s.dir.ReplayWebhookDelivery(delivID, time.Now().Unix()); err != nil {
		s.renderWebhooksNotice(w, r, cl, s.failNotice("webhooks.actionFailed", err), "", "")
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "webhook.replay_delivery", logging.Fields{"delivery_id": delivID})
	s.renderWebhooksNotice(w, r, cl, okNotice("webhooks.replayed"), "", "")
}

func (s *Server) handleUIDispatchWebhooks(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiObservabilityWrite(w, r)
	if !ok {
		return
	}
	if _, err := webhooks.DispatchDue(r.Context(), s.dir, 50, 4, time.Now().Unix()); err != nil {
		s.renderWebhooksNotice(w, r, cl, s.failNotice("webhooks.actionFailed", err), "", "")
		return
	}
	s.renderWebhooksNotice(w, r, cl, okNotice("webhooks.dispatched"), "", "")
}

func parseFormInt64Zero(raw string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}
