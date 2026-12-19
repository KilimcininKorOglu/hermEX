package webmailapi

import (
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
)

// ExpiringGrantsStore is the optional directory surface webmail uses to manage
// expiring forwards and temporary delegation records.
type ExpiringGrantsStore interface {
	GetExpiringGrantSettings() (directory.ExpiringGrantSettings, error)
	GetForward(address string) (directory.ForwardInfo, bool, error)
	SetForwardWithOptions(username string, forwardType int, destination string, opts directory.ForwardOptions) (bool, error)
	UpsertExpiringGrant(in directory.ExpiringGrant) (directory.ExpiringGrant, error)
	ListExpiringGrants(f directory.ExpiringGrantFilter) ([]directory.ExpiringGrant, error)
	RevokeExpiringGrantsByMatch(owner, grantType, target, actor string, whenUnix int64) (int64, error)
	IsLocalDomain(domain string) (bool, error)
}

// SetExpiringGrants wires an explicit expiring-grants store (tests); production
// falls back to type-asserting s.accounts or s.auth.
func (s *Server) SetExpiringGrants(st ExpiringGrantsStore) { s.expGrants = st }

func (s *Server) expiringGrantsStore() (ExpiringGrantsStore, bool) {
	if s.expGrants != nil {
		return s.expGrants, true
	}
	if st, ok := s.accounts.(ExpiringGrantsStore); ok {
		return st, true
	}
	if st, ok := s.auth.(ExpiringGrantsStore); ok {
		return st, true
	}
	return nil, false
}

type webmailForwardResp struct {
	Available             bool   `json:"available"`
	ForwardType           int    `json:"forwardType"`
	Destination           string `json:"destination"`
	ExpiresAt             int64  `json:"expiresAt"`
	Note                  string `json:"note"`
	AllowSelfForward      bool   `json:"allowSelfForward"`
	AllowExternalForward  bool   `json:"allowExternalForward"`
	RequireExpiryExternal bool   `json:"requireExpiryExternal"`
	MaxForwardDays        int    `json:"maxForwardDays"`
}

func (s *Server) handleGetForwardSettings(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	st, avail := s.expiringGrantsStore()
	if !avail {
		writeJSON(w, http.StatusOK, webmailForwardResp{Available: false})
		return
	}
	pol, err := st.GetExpiringGrantSettings()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load forwarding policy"})
		return
	}
	resp := webmailForwardResp{
		Available:             true,
		AllowSelfForward:      pol.AllowUserSelfForward,
		AllowExternalForward:  pol.AllowUserExternalForward,
		RequireExpiryExternal: pol.RequireExpiryExternalForward,
		MaxForwardDays:        pol.MaxForwardDays,
	}
	fi, has, fErr := st.GetForward(c.Email)
	if fErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load forwarding setting"})
		return
	}
	if has {
		resp.ForwardType = fi.Type
		resp.Destination = fi.Destination
		resp.ExpiresAt = fi.ExpiresAt
		resp.Note = fi.Note
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePutForwardSettings(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	st, avail := s.expiringGrantsStore()
	if !avail {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "forwarding unavailable"})
		return
	}
	var in struct {
		ForwardType int    `json:"forwardType"`
		Destination string `json:"destination"`
		ExpiresAt   int64  `json:"expiresAt"`
		Note        string `json:"note"`
	}
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	pol, err := st.GetExpiringGrantSettings()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load forwarding policy"})
		return
	}
	if !pol.AllowUserSelfForward {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "self-service forwarding is disabled"})
		return
	}
	dest := strings.ToLower(strings.TrimSpace(in.Destination))
	if dest != "" {
		if status, msg := validateWebmailForward(st, pol, c.Email, dest, in.ExpiresAt); status != 0 {
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
	}
	if _, err := st.SetForwardWithOptions(c.Email, in.ForwardType, dest, directory.ForwardOptions{
		ExpiresAt: in.ExpiresAt, Note: strings.TrimSpace(in.Note), CreatedBy: c.Email,
	}); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid forwarding setting"})
		return
	}
	s.recordWebmailAudit(r, c.Jti, c.Email, directory.AuditActorOwner, "mailbox.forward_set", directory.AuditOutcomeSuccess, dest, map[string]any{
		"forward_type": in.ForwardType, "expires_at": in.ExpiresAt,
	})
	s.handleGetForwardSettings(w, r)
}

func validateWebmailForward(st ExpiringGrantsStore, pol directory.ExpiringGrantSettings, owner, dest string, expiresAt int64) (int, string) {
	if err := directory.ValidateForwardDestination(dest); err != nil {
		return http.StatusBadRequest, "invalid forward destination"
	}
	if strings.EqualFold(owner, dest) {
		return http.StatusBadRequest, "cannot forward mailbox to itself"
	}
	local, err := st.IsLocalDomain(directory.AddressDomain(dest))
	if err != nil {
		return http.StatusInternalServerError, "could not validate destination domain"
	}
	ext := !local
	if ext && !pol.AllowUserExternalForward {
		return http.StatusForbidden, "external forwarding is disabled by policy"
	}
	if err := directory.ValidateExpiringGrantPolicy(pol, directory.GrantTypeForward, ext, expiresAt, time.Now().UTC().Unix(), true); err != nil {
		return http.StatusBadRequest, err.Error()
	}
	return 0, ""
}
