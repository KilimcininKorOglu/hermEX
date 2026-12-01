package admin

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"hermex/internal/directory"
)

type mcpTokenRow struct {
	ID       int64
	Username string
	Name     string
	Prefix   string
	Scope    string
	Created  stamp
	Expires  stamp
	LastUsed stamp
}

func (s *Server) mcpTokensViewData(r *http.Request, cl claims, createdToken, errKey string) map[string]any {
	c := requestClock(r)
	isSys := s.isSystemAdmin(cl.UserID)
	var rows []mcpTokenRow
	var listErr string

	if store, ok := s.mcpTokenStore(); ok {
		items, err := store.ListMCPTokens(cl.UserID, isSys)
		if err != nil {
			listErr = "mcpTokens.loadFailed"
		} else {
			rows = formatMCPTokenRows(items, c)
		}
	} else {
		listErr = "mcpTokens.unsupported"
	}

	endpoint := "https://" + s.paths.ServerHostname() + "/admin/mcp"
	if endpoint == "https:///admin/mcp" {
		endpoint = "/admin/mcp"
	}

	return map[string]any{
		"Nav":          "mcptokens",
		"CSRF":         csrfCookieValue(r),
		"System":       isSys,
		"Login":        cl.Login,
		"Endpoint":     endpoint,
		"Tokens":       rows,
		"TokensError":  listErr,
		"CreatedToken": createdToken,
		"Error":        errKey,
	}
}

func formatMCPTokenRows(items []directory.MCPTokenInfo, c clock) []mcpTokenRow {
	rows := make([]mcpTokenRow, 0, len(items))
	for _, it := range items {
		var exp stamp
		if it.ExpiresAt > 0 {
			exp = c.at(time.Unix(it.ExpiresAt, 0))
		}
		var used stamp
		if it.LastUsedAt > 0 {
			used = c.at(time.Unix(it.LastUsedAt, 0))
		}
		rows = append(rows, mcpTokenRow{
			ID:       it.ID,
			Username: it.Username,
			Name:     it.Name,
			Prefix:   it.Prefix,
			Scope:    it.Scope,
			Created:  c.at(time.Unix(it.CreatedAt, 0)),
			Expires:  exp,
			LastUsed: used,
		})
	}
	return rows
}

func (s *Server) handleUIMCPTokensPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, "mcp_tokens.html", s.mcpTokensViewData(r, cl, "", ""))
}

func (s *Server) handleUICreateMCPToken(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.mcpTokenStore()
	if !ok {
		s.render(w, r, "mcp-tokens-panel", s.mcpTokensViewData(r, cl, "", "mcpTokens.unsupported"))
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "mcp-tokens-panel", s.mcpTokensViewData(r, cl, "", "mcpTokens.badForm"))
		return
	}
	raw, errKey := s.createUIMCPTokenFromForm(r, cl, store)
	s.render(w, r, "mcp-tokens-panel", s.mcpTokensViewData(r, cl, raw, errKey))
}

func (s *Server) createUIMCPTokenFromForm(r *http.Request, cl claims, store MCPTokenStore) (string, string) {
	name := r.FormValue("name")
	scope := r.FormValue("scope")
	targetUser := r.FormValue("user")
	days, err := strconv.Atoi(r.FormValue("expires_days"))
	if err != nil {
		days = 0
	}
	if !directory.ValidMCPScope(scope) {
		return "", "mcpTokens.invalidScope"
	}
	exp, validDays := expiresAtFromDays(days)
	if !validDays {
		return "", "mcpTokens.invalidExpiry"
	}
	targetID, status, errMsg := s.resolveMCPTokenTarget(cl, targetUser)
	if status != 0 || errMsg != "" {
		return "", uiMCPTargetErrKey(status)
	}
	raw, info, err := store.CreateMCPToken(targetID, name, scope, exp)
	if errors.Is(err, directory.ErrTooManyMCPTokens) {
		return "", "mcpTokens.limitReached"
	}
	if err != nil || info.ID == 0 {
		return "", "mcpTokens.createFailed"
	}
	return raw, ""
}

func uiMCPTargetErrKey(status int) string {
	switch status {
	case http.StatusNotFound:
		return "mcpTokens.userNotFound"
	case http.StatusBadRequest:
		return "mcpTokens.userNotAdmin"
	case http.StatusForbidden:
		return "mcpTokens.forbidden"
	default:
		return "mcpTokens.createFailed"
	}
}

func (s *Server) handleUIDeleteMCPToken(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	store, ok := s.mcpTokenStore()
	if !ok {
		s.render(w, r, "mcp-tokens-panel", s.mcpTokensViewData(r, cl, "", "mcpTokens.unsupported"))
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "mcp-tokens-panel", s.mcpTokensViewData(r, cl, "", "mcpTokens.badForm"))
		return
	}
	deleted, err := store.DeleteMCPToken(id, cl.UserID, s.isSystemAdmin(cl.UserID))
	if err != nil || !deleted {
		s.render(w, r, "mcp-tokens-panel", s.mcpTokensViewData(r, cl, "", "mcpTokens.deleteFailed"))
		return
	}
	s.render(w, r, "mcp-tokens-panel", s.mcpTokensViewData(r, cl, "", ""))
}
