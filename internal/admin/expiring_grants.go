package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/expgrants"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

type objectstoreDelegateAccess = objectstore.DelegateAccess

const (
	objectstoreDelegateNone  = objectstore.DelegateNoAccess
	objectstoreDelegateRead  = objectstore.DelegateRead
	objectstoreDelegateWrite = objectstore.DelegateWrite
)

func loggingAdminSubsys() logging.Subsystem { return logging.Admin }

// ExpiringGrantStore is the optional directory surface for expiring forwards
// and temporary delegate/send-as/send-on-behalf grants.
type ExpiringGrantStore interface {
	GetExpiringGrantSettings() (directory.ExpiringGrantSettings, error)
	SetExpiringGrantSettings(s directory.ExpiringGrantSettings, actor string) error
	SetForwardWithOptions(username string, forwardType int, destination string, opts directory.ForwardOptions) (bool, error)
	ClearForwardIfMatches(username, target string, expectedExpiry int64) (bool, error)
	UpsertExpiringGrant(in directory.ExpiringGrant) (directory.ExpiringGrant, error)
	GetExpiringGrant(id int64) (directory.ExpiringGrant, bool, error)
	ListExpiringGrants(f directory.ExpiringGrantFilter) ([]directory.ExpiringGrant, error)
	ListDueExpiringGrants(nowUnix int64, limit int) ([]directory.ExpiringGrant, error)
	ListPreExpiryWarningGrants(nowUnix, windowEndUnix int64, limit int) ([]directory.ExpiringGrant, error)
	MarkExpiringGrantPreNotified(id, whenUnix int64) error
	MarkExpiringGrantExpired(id, whenUnix int64, notified bool) error
	MarkExpiringGrantError(id, whenUnix int64, msg string) error
	RevokeExpiringGrant(id int64, actor string, whenUnix int64) (bool, error)
	RevokeExpiringGrantsByMatch(owner, grantType, target, actor string, whenUnix int64) (int64, error)
	ExtendExpiringGrant(id, newExpiresAt, nowUnix int64) (directory.ExpiringGrant, bool, error)
	ReconcileRevokedGrants(owner, grantType string, keepTargets []string, actor string, nowUnix int64) error
}

// Store returns the admin server's mailbox store (ClusterMailboxStore in multi-node mode).
func (s *Server) Store() MailboxStore { return s.store }

// SetExpiringGrantSender attaches the MTA-backed notification mail sender.
func (s *Server) SetExpiringGrantSender(fn expgrants.MailFunc, fromAddr string) {
	s.expGrantSender = fn
	s.expGrantFrom = strings.TrimSpace(fromAddr)
}

func (s *Server) expiringGrantStore() (ExpiringGrantStore, bool) {
	st, ok := s.dir.(ExpiringGrantStore)
	return st, ok
}

func (s *Server) registerExpiringGrantRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/expiring-grants", s.protect(http.HandlerFunc(s.handleListExpiringGrants)))
	mux.Handle("POST /admin/expiring-grants", s.protect(http.HandlerFunc(s.handleCreateExpiringGrant)))
	mux.Handle("GET /admin/expiring-grants/settings", s.protect(http.HandlerFunc(s.handleGetExpiringGrantSettings)))
	mux.Handle("PUT /admin/expiring-grants/settings", s.protect(http.HandlerFunc(s.handleSetExpiringGrantSettings)))
	mux.Handle("POST /admin/expiring-grants/sweep", s.protect(http.HandlerFunc(s.handleRunExpiringGrantsSweep)))
	mux.Handle("GET /admin/expiring-grants/{id}", s.protect(http.HandlerFunc(s.handleGetExpiringGrant)))
	mux.Handle("POST /admin/expiring-grants/{id}/extend", s.protect(http.HandlerFunc(s.handleExtendExpiringGrant)))
	mux.Handle("POST /admin/expiring-grants/{id}/revoke", s.protect(http.HandlerFunc(s.handleRevokeExpiringGrant)))

	mux.HandleFunc("GET /admin/ui/expiring-grants", s.handleUIExpiringGrants)
	mux.HandleFunc("POST /admin/ui/expiring-grants", s.handleUICreateExpiringGrant)
	mux.HandleFunc("PUT /admin/ui/expiring-grants/settings", s.handleUISaveExpiringGrantSettings)
	mux.HandleFunc("POST /admin/ui/expiring-grants/sweep", s.handleUISweepExpiringGrants)
	mux.HandleFunc("POST /admin/ui/expiring-grants/{id}/extend", s.handleUIExtendExpiringGrant)
	mux.HandleFunc("POST /admin/ui/expiring-grants/{id}/revoke", s.handleUIRevokeExpiringGrant)
}

func (s *Server) expGrantDomainScope(userID int64) (all bool, ids []int64, readable bool) {
	all, idMap := s.scopedReadDomains(userID)
	if all {
		return true, nil, true
	}
	for id := range idMap {
		ids = append(ids, id)
	}
	return false, ids, len(ids) > 0
}

func (s *Server) canWriteExpiringGrantDomain(userID, domainID int64) bool {
	if s.isSystemAdmin(userID) {
		return true
	}
	if domainID <= 0 {
		return false
	}
	return domainWriteAllowed(s.adminPerms(userID), domainID)
}

func (s *Server) canReadExpiringGrantDomain(userID, domainID int64) bool {
	return domainReadAllowed(s.adminPerms(userID), domainID)
}

func (s *Server) isExternalForwardTarget(dest string) (bool, error) {
	at := strings.LastIndexByte(dest, '@')
	if at <= 0 || at == len(dest)-1 {
		return false, nil
	}
	dom := strings.ToLower(strings.TrimSpace(dest[at+1:]))
	local, err := s.isLocalDomainForPolicy(dom)
	if err != nil {
		return false, err
	}
	return !local, nil
}

func (s *Server) isLocalDomainForPolicy(dom string) (bool, error) {
	if chk, ok := s.dir.(directory.LocalDomains); ok {
		return chk.IsLocalDomain(dom)
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return false, err
	}
	for i := range domains {
		if strings.EqualFold(domains[i].Name, dom) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) validateForwardExpiryPolicy(dest string, expiresAt int64, selfService bool) error {
	st, ok := s.expiringGrantStore()
	if !ok {
		return nil
	}
	pol, err := st.GetExpiringGrantSettings()
	if err != nil {
		return err
	}
	ext, err := s.isExternalForwardTarget(dest)
	if err != nil {
		return err
	}
	return directory.ValidateExpiringGrantPolicy(pol, directory.GrantTypeForward, ext, expiresAt, time.Now().UTC().Unix(), selfService)
}

func (s *Server) handleGetExpiringGrantSettings(w http.ResponseWriter, r *http.Request) {
	st, ok := s.expiringGrantStore()
	if !ok {
		http.Error(w, "expiring grants unavailable", http.StatusNotImplemented)
		return
	}
	cl := claimsOf(r)
	if !hasPerm(s.adminPerms(cl.UserID), directory.PermSystemAdmin, "") && !hasPerm(s.adminPerms(cl.UserID), directory.PermSystemAdminRO, "") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	pol, err := st.GetExpiringGrantSettings()
	if err != nil {
		s.fail(w, "could not read settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, pol)
}

func (s *Server) handleSetExpiringGrantSettings(w http.ResponseWriter, r *http.Request) {
	st, ok := s.expiringGrantStore()
	if !ok {
		http.Error(w, "expiring grants unavailable", http.StatusNotImplemented)
		return
	}
	cl := claimsOf(r)
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var in directory.ExpiringGrantSettings
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := st.SetExpiringGrantSettings(in, cl.Login); err != nil {
		s.fail(w, "invalid settings", err, http.StatusBadRequest)
		return
	}
	out, err := st.GetExpiringGrantSettings()
	if err != nil {
		s.fail(w, "could not reload settings", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "expiring_grants.settings", expiringGrantSettingsFields(out))
	writeJSON(w, out)
}

func expiringGrantSettingsFields(pol directory.ExpiringGrantSettings) logging.Fields {
	return logging.Fields{
		"notifications_enabled":           pol.NotificationsEnabled,
		"pre_expiry_warning_hours":        pol.PreExpiryWarningHours,
		"max_forward_days":                pol.MaxForwardDays,
		"max_delegate_days":               pol.MaxDelegateDays,
		"require_expiry_external_forward": pol.RequireExpiryExternalForward,
		"allow_user_self_forward":         pol.AllowUserSelfForward,
		"allow_user_external_forward":     pol.AllowUserExternalForward,
	}
}

func (s *Server) handleListExpiringGrants(w http.ResponseWriter, r *http.Request) {
	st, ok := s.expiringGrantStore()
	if !ok {
		writeJSON(w, []directory.ExpiringGrant{})
		return
	}
	all, domIDs, readable := s.expGrantDomainScope(claimsOf(r).UserID)
	if !readable {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	f := directory.ExpiringGrantFilter{
		OwnerUsername: r.URL.Query().Get("owner"),
		GrantType:     r.URL.Query().Get("grant_type"),
		Status:        r.URL.Query().Get("status"),
	}
	if !all {
		f.DomainIDs = domIDs
	}
	rows, err := st.ListExpiringGrants(f)
	if err != nil {
		s.fail(w, "could not list expiring grants", err, http.StatusInternalServerError)
		return
	}
	if rows == nil {
		rows = []directory.ExpiringGrant{}
	}
	writeJSON(w, rows)
}

func (s *Server) handleGetExpiringGrant(w http.ResponseWriter, r *http.Request) {
	st, ok := s.expiringGrantStore()
	if !ok {
		http.Error(w, "expiring grants unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid grant id", http.StatusBadRequest)
		return
	}
	g, found, err := st.GetExpiringGrant(id)
	if err != nil {
		s.fail(w, "could not read expiring grant", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !s.canReadExpiringGrantDomain(claimsOf(r).UserID, g.DomainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	writeJSON(w, g)
}

type createExpiringGrantIn struct {
	OwnerUsername string `json:"owner_username"`
	GrantType     string `json:"grant_type"`
	Target        string `json:"target"`
	ForwardType   int    `json:"forward_type"`
	ExpiresAt     int64  `json:"expires_at"`
	Reason        string `json:"reason"`
	Access        string `json:"access"`
}

func (s *Server) handleCreateExpiringGrant(w http.ResponseWriter, r *http.Request) {
	st, ok := s.expiringGrantStore()
	if !ok {
		http.Error(w, "expiring grants unavailable", http.StatusNotImplemented)
		return
	}
	var in createExpiringGrantIn
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	created, status, msg := s.applyCreateExpiringGrant(st, cl, in)
	if status != 0 {
		http.Error(w, msg, status)
		return
	}
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) applyCreateExpiringGrant(st ExpiringGrantStore, cl claims, in createExpiringGrantIn) (directory.ExpiringGrant, int, string) {
	owner := strings.ToLower(strings.TrimSpace(in.OwnerUsername))
	target := strings.ToLower(strings.TrimSpace(in.Target))
	gt := strings.ToLower(strings.TrimSpace(in.GrantType))
	u, status, msg := s.authorizeCreateGrantOwner(cl, owner, target, gt, in.ExpiresAt)
	if status != 0 {
		return directory.ExpiringGrant{}, status, msg
	}
	if err := s.validateCreateGrantPolicy(st, gt, target, in.ExpiresAt); err != nil {
		return directory.ExpiringGrant{}, http.StatusBadRequest, err.Error()
	}
	if status, msg := s.provisionGrantTarget(st, u, cl.Login, gt, target, in); status != 0 {
		return directory.ExpiringGrant{}, status, msg
	}
	if gt == directory.GrantTypeForward {
		return s.latestActiveForwardGrant(st, owner)
	}
	g, err := st.UpsertExpiringGrant(directory.ExpiringGrant{
		OwnerUsername: owner, DomainID: u.DomainID, GrantType: gt,
		Target: target, Reason: in.Reason, ExpiresAt: in.ExpiresAt, CreatedBy: cl.Login,
	})
	if err != nil {
		return directory.ExpiringGrant{}, http.StatusBadRequest, err.Error()
	}
	return g, 0, ""
}

func (s *Server) authorizeCreateGrantOwner(cl claims, owner, target, gt string, expiresAt int64) (directory.UserDetail, int, string) {
	if owner == "" || target == "" || !directory.ValidGrantType(gt) || expiresAt <= 0 {
		return directory.UserDetail{}, http.StatusBadRequest, "invalid expiring grant parameters"
	}
	u, found, err := s.dir.GetUser(owner)
	if err != nil {
		return directory.UserDetail{}, http.StatusInternalServerError, "could not read owner"
	}
	if !found {
		return directory.UserDetail{}, http.StatusNotFound, "no such owner"
	}
	if !s.canWriteExpiringGrantDomain(cl.UserID, u.DomainID) {
		return directory.UserDetail{}, http.StatusForbidden, "forbidden"
	}
	return u, 0, ""
}

func (s *Server) validateCreateGrantPolicy(st ExpiringGrantStore, gt, target string, expiresAt int64) error {
	pol, err := st.GetExpiringGrantSettings()
	if err != nil {
		return err
	}
	ext := false
	if gt == directory.GrantTypeForward {
		ext, err = s.isExternalForwardTarget(target)
		if err != nil {
			return err
		}
	}
	return directory.ValidateExpiringGrantPolicy(pol, gt, ext, expiresAt, time.Now().UTC().Unix(), false)
}

func (s *Server) provisionGrantTarget(st ExpiringGrantStore, u directory.UserDetail, actor, gt, target string, in createExpiringGrantIn) (int, string) {
	if gt == directory.GrantTypeForward {
		if err := directory.ValidateForwardDestination(target); err != nil {
			return http.StatusBadRequest, "invalid forward destination"
		}
		if _, err := st.SetForwardWithOptions(u.Username, in.ForwardType, target, directory.ForwardOptions{
			ExpiresAt: in.ExpiresAt, Note: in.Reason, CreatedBy: actor,
		}); err != nil {
			return http.StatusBadRequest, err.Error()
		}
		return 0, ""
	}
	if refusal := s.orgRefusal(u.Username, []string{target}); refusal != "" {
		return http.StatusForbidden, "target must belong to the same organization"
	}
	if err := s.addMailboxGrant(u.Maildir, gt, target, in.Access); err != nil {
		return http.StatusInternalServerError, "could not grant mailbox permission"
	}
	return 0, ""
}

func (s *Server) addMailboxGrant(maildir, gt, target, rawAccess string) error {
	switch gt {
	case directory.GrantTypeDelegate:
		if err := appendUniqueGrant(s.store.GetDelegates, s.store.SetDelegates, maildir, target); err != nil {
			return err
		}
		acc := parseExpGrantDelegateAccess(rawAccess)
		return s.store.SetDelegateAccess(maildir, target, acc)
	case directory.GrantTypeSendAs:
		return appendUniqueGrant(s.store.GetSendAs, s.store.SetSendAs, maildir, target)
	default:
		return appendUniqueGrant(s.store.GetSendOnBehalf, s.store.SetSendOnBehalf, maildir, target)
	}
}

func parseExpGrantDelegateAccess(raw string) objectstoreDelegateAccess {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "write":
		return objectstoreDelegateWrite
	case "none":
		return objectstoreDelegateNone
	default:
		return objectstoreDelegateRead
	}
}

func appendUniqueGrant(get func(string) ([]string, error), set func(string, []string) error, maildir, target string) error {
	cur, err := get(maildir)
	if err != nil {
		return err
	}
	for _, existing := range cur {
		if strings.EqualFold(strings.TrimSpace(existing), target) {
			return nil
		}
	}
	return set(maildir, append(cur, target))
}

func (s *Server) latestActiveForwardGrant(st ExpiringGrantStore, owner string) (directory.ExpiringGrant, int, string) {
	rows, err := st.ListExpiringGrants(directory.ExpiringGrantFilter{
		OwnerUsername: owner, GrantType: directory.GrantTypeForward, Status: directory.GrantStatusActive, Limit: 1,
	})
	if err != nil || len(rows) == 0 {
		return directory.ExpiringGrant{}, http.StatusInternalServerError, "could not load created forward grant"
	}
	return rows[0], 0, ""
}

func (s *Server) handleExtendExpiringGrant(w http.ResponseWriter, r *http.Request) {
	st, ok := s.expiringGrantStore()
	if !ok {
		http.Error(w, "expiring grants unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid grant id", http.StatusBadRequest)
		return
	}
	var in struct {
		ExpiresAt int64 `json:"expires_at"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	updated, status, msg := s.applyExtendExpiringGrant(st, cl, id, in.ExpiresAt)
	if status != 0 {
		http.Error(w, msg, status)
		return
	}
	writeJSON(w, updated)
}

func (s *Server) applyExtendExpiringGrant(st ExpiringGrantStore, cl claims, id, newExpiresAt int64) (directory.ExpiringGrant, int, string) {
	g, found, err := st.GetExpiringGrant(id)
	if err != nil {
		return directory.ExpiringGrant{}, http.StatusInternalServerError, "could not read expiring grant"
	}
	if !found {
		return directory.ExpiringGrant{}, http.StatusNotFound, "not found"
	}
	if !s.canWriteExpiringGrantDomain(cl.UserID, g.DomainID) {
		return directory.ExpiringGrant{}, http.StatusForbidden, "forbidden"
	}
	if err := s.validateCreateGrantPolicy(st, g.GrantType, g.Target, newExpiresAt); err != nil {
		return directory.ExpiringGrant{}, http.StatusBadRequest, err.Error()
	}
	updated, ok, err := st.ExtendExpiringGrant(id, newExpiresAt, time.Now().UTC().Unix())
	if err != nil {
		return directory.ExpiringGrant{}, http.StatusBadRequest, err.Error()
	}
	if !ok {
		return directory.ExpiringGrant{}, http.StatusNotFound, "not found"
	}
	return updated, 0, ""
}

func (s *Server) handleRevokeExpiringGrant(w http.ResponseWriter, r *http.Request) {
	st, ok := s.expiringGrantStore()
	if !ok {
		http.Error(w, "expiring grants unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid grant id", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	status, msg := s.applyRevokeExpiringGrant(st, cl, id)
	if status != 0 {
		http.Error(w, msg, status)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) applyRevokeExpiringGrant(st ExpiringGrantStore, cl claims, id int64) (int, string) {
	g, found, err := st.GetExpiringGrant(id)
	if err != nil {
		return http.StatusInternalServerError, "could not read expiring grant"
	}
	if !found {
		return http.StatusNotFound, "not found"
	}
	if !s.canWriteExpiringGrantDomain(cl.UserID, g.DomainID) {
		return http.StatusForbidden, "forbidden"
	}
	if err := s.revokeGrantUnderlying(st, g); err != nil {
		return http.StatusInternalServerError, "could not revoke underlying permission"
	}
	if _, err := st.RevokeExpiringGrant(id, cl.Login, time.Now().UTC().Unix()); err != nil {
		return http.StatusInternalServerError, "could not mark grant revoked"
	}
	return 0, ""
}

func (s *Server) revokeGrantUnderlying(st ExpiringGrantStore, g directory.ExpiringGrant) error {
	if g.GrantType == directory.GrantTypeForward {
		_, err := st.ClearForwardIfMatches(g.OwnerUsername, g.Target, g.ExpiresAt)
		return err
	}
	u, ok, err := s.dir.GetUser(g.OwnerUsername)
	if err != nil || !ok || u.Maildir == "" {
		return err
	}
	return s.removeMailboxGrant(u.Maildir, g.GrantType, g.Target)
}

func (s *Server) removeMailboxGrant(maildir, gt, target string) error {
	switch gt {
	case directory.GrantTypeDelegate:
		if err := removeGrantFromList(s.store.GetDelegates, s.store.SetDelegates, maildir, target); err != nil {
			return err
		}
		if err := s.store.SetDelegateAccess(maildir, target, objectstoreDelegateNone); err != nil {
			return err
		}
		ds, err := s.store.GetDelegateSettings(maildir)
		if err != nil {
			return err
		}
		if ds.Flags != nil {
			delete(ds.Flags, strings.ToLower(strings.TrimSpace(target)))
		}
		return s.store.SetDelegateSettings(maildir, ds)
	case directory.GrantTypeSendAs:
		return removeGrantFromList(s.store.GetSendAs, s.store.SetSendAs, maildir, target)
	default:
		return removeGrantFromList(s.store.GetSendOnBehalf, s.store.SetSendOnBehalf, maildir, target)
	}
}

func removeGrantFromList(get func(string) ([]string, error), set func(string, []string) error, maildir, target string) error {
	cur, err := get(maildir)
	if err != nil {
		return err
	}
	out := make([]string, 0, len(cur))
	for _, a := range cur {
		if !strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(target)) {
			out = append(out, a)
		}
	}
	if len(out) == len(cur) {
		return nil
	}
	return set(maildir, out)
}

// RunExpiringGrantsSweep runs one immediate pre-expiry and expiration pass.
func (s *Server) RunExpiringGrantsSweep(ctx context.Context, now time.Time, limit int) (expgrants.SweepReport, error) {
	st, ok := s.expiringGrantStore()
	if !ok {
		return expgrants.SweepReport{}, nil
	}
	return expgrants.RunSweep(ctx, expgrants.Deps{
		Store:            expGrantSweepAdapter{ExpiringGrantStore: st, dir: s.dir},
		Mailbox:          s.store,
		SendMail:         s.expGrantSender,
		FromAddr:         s.expGrantFrom,
		FromForRecipient: s.notificationFromHeader,
		Hooks:            s.expGrantHooks(),
	}, now, limit)
}

type expGrantSweepAdapter struct {
	ExpiringGrantStore
	dir Directory
}

func (a expGrantSweepAdapter) GetUser(username string) (directory.UserDetail, bool, error) {
	return a.dir.GetUser(username)
}

func (a expGrantSweepAdapter) IsLocalDomain(domain string) (bool, error) {
	if chk, ok := a.dir.(directory.LocalDomains); ok {
		return chk.IsLocalDomain(domain)
	}
	domains, err := a.dir.ListDomains()
	if err != nil {
		return false, err
	}
	for i := range domains {
		if strings.EqualFold(domains[i].Name, domain) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) expGrantHooks() expgrants.EventHooks {
	return expgrants.EventHooks{
		Audit: func(action, outcome, target string, details map[string]any) {
			rec, ok := s.dir.(directory.AuditRecorder)
			if !ok {
				return
			}
			raw, err := json.Marshal(details)
			if err != nil {
				return
			}
			if _, rErr := rec.RecordAuditEvent(directory.AuditEvent{
				Source: directory.AuditSourceAdminAPI, Category: "mailbox",
				Actor: "system", ActorType: directory.AuditActorSystem, Action: action,
				Outcome: outcome, TargetType: "expiring_grant", Target: target,
				DetailsJSON: string(raw), OccurredAt: time.Now().UTC().Unix(),
			}); rErr != nil && s.logger != nil {
				s.logger.Warn(loggingAdminSubsys(), "expiring_grants.audit_failed", logging.Fields{"err": rErr.Error()})
			}
		},
		Webhook: func(eventType string, domainID int64, actor string, data map[string]any) {
			if em, ok := s.dir.(interface{ EmitWebhookEvent(directory.WebhookEvent) }); ok {
				em.EmitWebhookEvent(directory.WebhookEvent{
					EventType: eventType, DomainID: domainID, Actor: actor, Data: data,
				})
			}
		},
	}
}

func (s *Server) handleRunExpiringGrantsSweep(w http.ResponseWriter, r *http.Request) {
	if !s.isSystemAdmin(claimsOf(r).UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	rep, err := s.RunExpiringGrantsSweep(r.Context(), time.Now().UTC(), 200)
	if err != nil {
		s.fail(w, "sweep failed", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rep)
}
