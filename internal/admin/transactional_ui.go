package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

type txKeyRow struct {
	ID              int64
	Name            string
	Prefix          string
	ScopeLabel      string
	AllowedSenders  string
	QuotaLabel      string
	DefaultPriority int
	Enabled         bool
	Expires         stamp
	LastUsed        stamp
	CanManage       bool
}

func (s *Server) txEndpoints() (httpURL, smtpAddr string) {
	host := s.paths.ServerHostname()
	if host != "" {
		return "https://" + host + "/api/v1/transactional/send", host + ":587"
	}
	return "/api/v1/transactional/send", "mail-host:587"
}

func (s *Server) txViewData(r *http.Request, cl claims, createdKey, noticeKey, errKey string) map[string]any {
	c := requestClock(r)
	perms := s.adminPerms(cl.UserID)
	isSys := s.isSystemAdmin(cl.UserID)
	canWrite := isSys || hasAnyDomainWrite(perms)
	domains, orgs := s.scimSelectableScopes(cl, perms, isSys)
	rows, listErr := s.loadTxKeyRows(perms, c)
	httpURL, smtpAddr := s.txEndpoints()
	var notice panelNotice
	if noticeKey != "" {
		notice = panelNotice{Kind: "ok", Text: noticeKey}
	}
	return map[string]any{
		"Nav":          "transactional",
		"CSRF":         csrfCookieValue(r),
		"System":       isSys,
		"CanWrite":     canWrite,
		"HTTPEndpoint": httpURL,
		"SMTPEndpoint": smtpAddr,
		"Domains":      domains,
		"Orgs":         orgs,
		"Keys":         rows,
		"KeysError":    listErr,
		"CreatedKey":   createdKey,
		"Notice":       notice,
		"Error":        errKey,
	}
}

func (s *Server) loadTxKeyRows(perms []directory.Permission, c clock) ([]txKeyRow, string) {
	store, ok := s.txKeyStore()
	if !ok {
		return nil, "tx.unsupported"
	}
	items, err := store.ListTransactionalKeys()
	if err != nil {
		return nil, "tx.loadFailed"
	}
	rows := make([]txKeyRow, 0, len(items))
	for i := range items {
		it := items[i]
		if !s.txKeyAllowed(perms, it, false) {
			continue
		}
		rows = append(rows, buildTxKeyRow(it, s.txKeyAllowed(perms, it, true), c))
	}
	return rows, ""
}

func buildTxKeyRow(it directory.TransactionalKeyInfo, canManage bool, c clock) txKeyRow {
	var exp, used stamp
	if it.ExpiresAt > 0 {
		exp = c.at(time.Unix(it.ExpiresAt, 0))
	}
	if it.LastUsedAt > 0 {
		used = c.at(time.Unix(it.LastUsedAt, 0))
	}
	scopeLabel := fmt.Sprintf("%s: %s", it.ScopeType, it.ScopeName)
	if it.ScopeName == "" {
		scopeLabel = fmt.Sprintf("%s:%d", it.ScopeType, it.ScopeID)
	}
	return txKeyRow{
		ID:              it.ID,
		Name:            it.Name,
		Prefix:          it.Prefix,
		ScopeLabel:      scopeLabel,
		AllowedSenders:  strings.Join(it.AllowedSenders, ", "),
		QuotaLabel:      fmt.Sprintf("%d / %d", it.UsedThisHour, it.HourlyQuota),
		DefaultPriority: it.DefaultPriority,
		Enabled:         it.Enabled,
		Expires:         exp,
		LastUsed:        used,
		CanManage:       canManage,
	}
}

func (s *Server) handleUITransactionalPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	perms := s.adminPerms(cl.UserID)
	if !s.isSystemReadAdmin(cl.UserID) && !hasAnyDomainRead(perms) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.render(w, r, "transactional.html", s.txViewData(r, cl, "", "", ""))
}

func (s *Server) handleUICreateTransactionalKey(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.txKeyStore()
	if !ok {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.unsupported"))
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.badForm"))
		return
	}
	raw, errKey := s.createUITxKeyFromForm(r, cl, store)
	s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, raw, "", errKey))
}

func (s *Server) createUITxKeyFromForm(r *http.Request, cl claims, store TransactionalKeyStore) (string, string) {
	scopeType := r.FormValue("scope_type")
	scopeID := parseFormInt64(r.FormValue("domain_id"))
	if scopeType == directory.TransactionalScopeOrg {
		scopeID = parseFormInt64(r.FormValue("org_id"))
	}
	req := createTxKeyRequest{
		Name:            r.FormValue("name"),
		ScopeType:       scopeType,
		ScopeID:         scopeID,
		AllowedSenders:  splitCSVTrim(r.FormValue("allowed_senders")),
		HourlyQuota:     int(parseFormInt64(r.FormValue("hourly_quota"))),
		DefaultPriority: parseSignedFormInt(r.FormValue("default_priority")),
		ExpiresDays:     int(parseFormInt64(r.FormValue("expires_days"))),
	}
	if status, msg := s.validateTxKeyCreateScope(cl, &req); status != 0 {
		if msg != "" && status == http.StatusForbidden {
			return "", "tx.forbidden"
		}
		return "", "tx.invalidConfig"
	}
	exp, validDays := expiresAtFromDays(req.ExpiresDays)
	if !validDays {
		return "", "tx.invalidConfig"
	}
	raw, info, err := store.CreateTransactionalKey(directory.TransactionalKeyCreateInput{
		Name:            req.Name,
		ScopeType:       req.ScopeType,
		ScopeID:         req.ScopeID,
		AllowedSenders:  req.AllowedSenders,
		HourlyQuota:     req.HourlyQuota,
		DefaultPriority: req.DefaultPriority,
		CreatedBy:       cl.Login,
		ExpiresAt:       exp,
	})
	if err != nil || info.ID == 0 {
		if _, _, handled := mapTxKeyErr(err); handled {
			return "", "tx.invalidConfig"
		}
		return "", "tx.createFailed"
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "transactional_key.create", TargetType: "transactional_key", Target: strconv.FormatInt(info.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": info.Name, "prefix": info.Prefix, "scope_type": info.ScopeType, "scope_id": info.ScopeID, "hourly_quota": info.HourlyQuota}),
	})
	return raw, ""
}

func (s *Server) handleUIToggleTransactionalKey(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.txKeyStore()
	if !ok {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.unsupported"))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.badForm"))
		return
	}
	cur, found, gErr := store.GetTransactionalKey(id)
	if gErr != nil || !found || !s.txKeyAllowed(s.adminPerms(cl.UserID), cur, true) {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.forbidden"))
		return
	}
	enabled := r.FormValue("enabled") == "1"
	if _, uErr := store.SetTransactionalKeyEnabled(id, enabled); uErr != nil {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.updateFailed"))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "transactional_key.toggle", TargetType: "transactional_key", Target: strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": enabled}),
	})
	s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", ""))
}

func (s *Server) handleUIDeleteTransactionalKey(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.txKeyStore()
	if !ok {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.unsupported"))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.badForm"))
		return
	}
	cur, found, gErr := store.GetTransactionalKey(id)
	if gErr != nil || !found || !s.txKeyAllowed(s.adminPerms(cl.UserID), cur, true) {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.forbidden"))
		return
	}
	if _, dErr := store.DeleteTransactionalKey(id); dErr != nil {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.deleteFailed"))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "token", Action: "transactional_key.revoke", TargetType: "transactional_key", Target: strconv.FormatInt(id, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": cur.Name, "prefix": cur.Prefix, "scope_type": cur.ScopeType, "scope_id": cur.ScopeID}),
	})
	s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", ""))
}

func (s *Server) handleUIPruneTransactionalState(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) || !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	store, ok := s.txKeyStore()
	if !ok {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.unsupported"))
		return
	}
	if _, _, err := store.PruneTransactionalState(time.Now().UTC()); err != nil {
		s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "", "tx.updateFailed"))
		return
	}
	s.render(w, r, "transactional-keys-panel", s.txViewData(r, cl, "", "tx.prunedNotice", ""))
}

func splitCSVTrim(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseSignedFormInt(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	return n
}
