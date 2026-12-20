package admin

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/inboundroute"
	"hermex/internal/webhooks"
)

type inboundRouteRow struct {
	directory.InboundRoute
	CanWrite bool
}

type inboundDeliveryRow struct {
	directory.InboundRouteDelivery
	When      stamp
	CanReplay bool
}

func (s *Server) handleUIInboundRoutes(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadAnyInboundRoute, w, r)
	if !ok {
		return
	}
	s.render(w, r, "inbound_routes.html", s.inboundRoutesPageData(r, cl, panelNotice{}, "", ""))
}

func (s *Server) handleUIInboundRoutesPanel(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadAnyInboundRoute, w, r)
	if !ok {
		return
	}
	s.render(w, r, "inbound-routes-panel", s.inboundRoutesPageData(r, cl, panelNotice{}, "", ""))
}

func (s *Server) inboundRoutesPageData(r *http.Request, cl claims, notice panelNotice, newSecret, errDetail string) map[string]any {
	clk := requestClock(r)
	data := map[string]any{
		"Nav":            "inboundroutes",
		"CSRF":           csrfCookieValue(r),
		"Clock":          clk,
		"CanWrite":       s.canWriteAnyInboundRoute(cl.UserID),
		"CanGlobal":      s.isSystemAdmin(cl.UserID),
		"Notice":         notice,
		"ErrorDetail":    errDetail,
		"NewRouteSecret": newSecret,
		"Domains":        s.uiWritableDomains(cl.UserID),
		"Routes":         []inboundRouteRow{},
		"Deliveries":     []inboundDeliveryRow{},
	}
	s.fillInboundRoutesData(cl.UserID, clk, data)
	return data
}

func (s *Server) fillInboundRoutesData(userID int64, clk clock, data map[string]any) {
	all, domIDs := s.inboundRouteReadScope(userID)
	routes, rErr := s.dir.ListInboundRoutes(all, domIDs)
	if rErr != nil {
		data["RoutesError"] = "inboundRoutes.actionFailed"
		return
	}
	perms := s.adminPerms(userID)
	rows := make([]inboundRouteRow, 0, len(routes))
	canWriteMap := make(map[int64]bool, len(routes))
	for i := range routes {
		canW := domainWriteAllowed(perms, routes[i].DomainID)
		canWriteMap[routes[i].ID] = canW
		rows = append(rows, inboundRouteRow{
			InboundRoute: redactInboundRoute(routes[i]),
			CanWrite:     canW,
		})
	}
	data["Routes"] = rows
	s.fillInboundDeliveriesData(all, domIDs, canWriteMap, clk, data)
}

func (s *Server) fillInboundDeliveriesData(all bool, domIDs []int64, canWriteMap map[int64]bool, clk clock, data map[string]any) {
	delivs, dErr := s.dir.ListInboundRouteDeliveries(directory.InboundRouteDeliveryFilter{
		All: all, DomainIDs: domIDs, Limit: 50,
	})
	if dErr != nil {
		data["DeliveriesError"] = "inboundRoutes.actionFailed"
		return
	}
	rows := make([]inboundDeliveryRow, 0, len(delivs))
	for i := range delivs {
		rows = append(rows, inboundDeliveryRow{
			InboundRouteDelivery: delivs[i],
			When:                 clk.unix(delivs[i].OccurredAt),
			CanReplay:            canWriteMap[delivs[i].RouteID],
		})
	}
	data["Deliveries"] = rows
}

func (s *Server) renderInboundRoutesNotice(w http.ResponseWriter, r *http.Request, cl claims, notice panelNotice, newSecret, errDetail string) {
	s.render(w, r, "inbound-routes-panel", s.inboundRoutesPageData(r, cl, notice, newSecret, errDetail))
}

func (s *Server) handleUICreateInboundRoute(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyInboundRoute, w, r)
	if !ok {
		return
	}
	domID, err := strconv.ParseInt(r.PostFormValue("domain_id"), 10, 64)
	if err != nil || !domainWriteAllowed(s.adminPerms(cl.UserID), domID) {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.forbidden", Kind: "error"}, "", "")
		return
	}
	allowInt := r.PostFormValue("allow_internal") == "1"
	if allowInt && !s.isSystemAdmin(cl.UserID) {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.forbidden", Kind: "error"}, "", "")
		return
	}
	sec, err := webhooks.GenerateSecret()
	if err != nil {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.actionFailed", Kind: "error"}, "", "")
		return
	}
	route := inboundRouteFromForm(r, domID, sec, allowInt)
	if vErr := inboundroute.ValidateRouteConfig(route); vErr != nil {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.badForm", Kind: "error"}, "", vErr.Error())
		return
	}
	if _, cErr := s.dir.CreateInboundRoute(route); cErr != nil {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.actionFailed", Kind: "error"}, "", "")
		return
	}
	s.renderInboundRoutesNotice(w, r, cl, okNotice("inboundRoutes.created"), sec, "")
}

func inboundRouteFromForm(r *http.Request, domID int64, sec string, allowInt bool) directory.InboundRoute {
	prio, pErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("priority")))
	if pErr != nil {
		prio = 100
	}
	maxAtt, mErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("max_attempts")))
	if mErr != nil {
		maxAtt = directory.DefaultInboundMaxAttempts
	}
	return directory.InboundRoute{
		DomainID: domID, Name: r.PostFormValue("name"),
		RecipientPattern:  r.PostFormValue("recipient_pattern"),
		SenderPattern:     r.PostFormValue("sender_pattern"),
		SubjectPattern:    r.PostFormValue("subject_pattern"),
		RequireAttachment: r.PostFormValue("require_attachment") == "1",
		DeliveryMode:      r.PostFormValue("delivery_mode"),
		SkipSpam:          r.PostFormValue("skip_spam") == "1",
		Priority:          prio,
		StopProcessing:    r.PostFormValue("stop_processing") == "1",
		TargetURL:         r.PostFormValue("target_url"),
		Template:          r.PostFormValue("template"),
		TemplateConfig:    r.PostFormValue("template_config"),
		AttachmentMode:    r.PostFormValue("attachment_mode"),
		Secret:            sec,
		AuthHeader:        r.PostFormValue("auth_header"),
		CustomHeaders:     r.PostFormValue("custom_headers"),
		Enabled:           r.PostFormValue("enabled") == "1",
		AllowInternal:     allowInt,
		MaxAttempts:       maxAtt,
	}
}

func (s *Server) loadUIInboundRoute(w http.ResponseWriter, r *http.Request, cl claims) (directory.InboundRoute, bool) {
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.badForm", Kind: "error"}, "", "")
		return directory.InboundRoute{}, false
	}
	route, found, gErr := s.dir.GetInboundRoute(id)
	if gErr != nil || !found || !domainWriteAllowed(s.adminPerms(cl.UserID), route.DomainID) {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.forbidden", Kind: "error"}, "", "")
		return directory.InboundRoute{}, false
	}
	return route, true
}

func (s *Server) handleUIRotateInboundRouteSecret(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyInboundRoute, w, r)
	if !ok {
		return
	}
	route, ok := s.loadUIInboundRoute(w, r, cl)
	if !ok {
		return
	}
	sec, err := webhooks.GenerateSecret()
	if err != nil {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.actionFailed", Kind: "error"}, "", "")
		return
	}
	exp := time.Now().Add(time.Duration(directory.DefaultWebhookSecretGraceHours) * time.Hour).Unix()
	if _, rErr := s.dir.RotateInboundRouteSecret(route.ID, sec, exp); rErr != nil {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.actionFailed", Kind: "error"}, "", "")
		return
	}
	s.renderInboundRoutesNotice(w, r, cl, okNotice("inboundRoutes.rotated"), sec, "")
}

func (s *Server) handleUITogglePauseInboundRoute(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyInboundRoute, w, r)
	if !ok {
		return
	}
	route, ok := s.loadUIInboundRoute(w, r, cl)
	if !ok {
		return
	}
	if _, err := s.dir.SetInboundRoutePaused(route.ID, !route.Paused, "paused by admin"); err != nil {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.actionFailed", Kind: "error"}, "", "")
		return
	}
	msgKey := "inboundRoutes.paused"
	if route.Paused {
		msgKey = "inboundRoutes.resumed"
	}
	s.renderInboundRoutesNotice(w, r, cl, okNotice(msgKey), "", "")
}

func (s *Server) handleUITestInboundRoute(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyInboundRoute, w, r)
	if !ok {
		return
	}
	route, ok := s.loadUIInboundRoute(w, r, cl)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	if _, _, err := inboundroute.SendTest(ctx, route, time.Now().Unix()); err != nil {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.testFailed", Kind: "error"}, "", "")
		return
	}
	s.renderInboundRoutesNotice(w, r, cl, okNotice("inboundRoutes.testOK"), "", "")
}

func (s *Server) handleUIReplayInboundRouteDLQ(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyInboundRoute, w, r)
	if !ok {
		return
	}
	route, ok := s.loadUIInboundRoute(w, r, cl)
	if !ok {
		return
	}
	if _, err := s.dir.ReplayInboundRouteDeadLetters(route.ID, time.Now().Unix()); err != nil {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.actionFailed", Kind: "error"}, "", "")
		return
	}
	s.renderInboundRoutesNotice(w, r, cl, okNotice("inboundRoutes.replayed"), "", "")
}

func (s *Server) handleUIDeleteInboundRoute(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyInboundRoute, w, r)
	if !ok {
		return
	}
	route, ok := s.loadUIInboundRoute(w, r, cl)
	if !ok {
		return
	}
	if _, err := s.dir.DeleteInboundRoute(route.ID); err != nil {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.actionFailed", Kind: "error"}, "", "")
		return
	}
	s.renderInboundRoutesNotice(w, r, cl, okNotice("inboundRoutes.deleted"), "", "")
}

func (s *Server) handleUIReplayInboundRouteDelivery(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyInboundRoute, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.badForm", Kind: "error"}, "", "")
		return
	}
	deliv, found, gErr := s.dir.GetInboundRouteDelivery(id)
	if gErr != nil || !found || !domainWriteAllowed(s.adminPerms(cl.UserID), deliv.DomainID) {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.forbidden", Kind: "error"}, "", "")
		return
	}
	if _, rErr := s.dir.ReplayInboundRouteDelivery(id, time.Now().Unix()); rErr != nil {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.actionFailed", Kind: "error"}, "", "")
		return
	}
	s.renderInboundRoutesNotice(w, r, cl, okNotice("inboundRoutes.replayed"), "", "")
}

func (s *Server) handleUIDispatchInboundRoutes(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.isSystemAdmin, w, r)
	if !ok {
		return
	}
	if _, err := inboundroute.DispatchDue(r.Context(), s.dir, 50, 4, time.Now().Unix()); err != nil {
		s.renderInboundRoutesNotice(w, r, cl, panelNotice{Text: "inboundRoutes.actionFailed", Kind: "error"}, "", "")
		return
	}
	s.renderInboundRoutesNotice(w, r, cl, okNotice("inboundRoutes.dispatched"), "", "")
}
