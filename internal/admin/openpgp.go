package admin

import (
	"net/http"
	"strings"
	"time"

	pgplib "hermex/internal/openpgp"
)

// UserOpenPGPStatus is the read-only OpenPGP status summary returned to admins.
// Private keys and client-sealed vaults are never exposed here.
type UserOpenPGPStatus struct {
	Email         string     `json:"email"`
	Configured    bool       `json:"configured"`
	Mode          string     `json:"mode,omitempty"`
	Fingerprint   string     `json:"fingerprint,omitempty"`
	KeyID         string     `json:"keyId,omitempty"`
	Algorithm     string     `json:"algorithm,omitempty"`
	Bits          int        `json:"bits,omitempty"`
	UserIDs       []string   `json:"userIds,omitempty"`
	Emails        []string   `json:"emails,omitempty"`
	CreatedAt     *time.Time `json:"createdAt,omitempty"`
	ExpiresAt     *time.Time `json:"expiresAt,omitempty"`
	Revoked       bool       `json:"revoked,omitempty"`
	HasRevocation bool       `json:"hasRevocation,omitempty"`
	WKDURL        string     `json:"wkdUrl,omitempty"`
}

func (s *Server) buildUserOpenPGPStatus(email, maildir string) (UserOpenPGPStatus, error) {
	out := UserOpenPGPStatus{Email: email, WKDURL: s.userWKDURL(email)}
	id, ok, err := s.store.GetOpenPGPIdentity(maildir)
	if err != nil {
		return out, err
	}
	if !ok || id.PublicKey == "" {
		return out, nil
	}
	out.Configured = true
	out.Mode = id.Mode
	out.HasRevocation = id.Revocation != ""
	ent, info, err := pgplib.ParsePublicKey(id.PublicKey)
	if err != nil || ent == nil {
		return out, nil
	}
	created := info.CreatedAt
	out.Fingerprint = info.Fingerprint
	out.KeyID = info.KeyID
	out.Algorithm = info.Algorithm
	out.Bits = info.Bits
	out.UserIDs = info.UserIDs
	out.Emails = info.Emails
	out.CreatedAt = &created
	out.ExpiresAt = info.ExpiresAt
	out.Revoked = info.Revoked
	return out, nil
}

func (s *Server) userWKDURL(email string) string {
	local, dom, hasAt := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	if !hasAt || local == "" || dom == "" || s.dir == nil {
		return ""
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return ""
	}
	for _, d := range domains {
		if d.Status == 0 && d.WKDEnabled && strings.EqualFold(d.Name, dom) {
			return "https://openpgpkey." + d.Name + "/.well-known/openpgpkey/" + d.Name + "/hu/" + pgplib.WKDHash(local) + "?l=" + local
		}
	}
	return ""
}

func (s *Server) handleGetUserOpenPGP(w http.ResponseWriter, r *http.Request) {
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	st, err := s.buildUserOpenPGPStatus(u.Username, u.Maildir)
	if err != nil {
		s.fail(w, "could not read user OpenPGP status", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleClearUserOpenPGP(w http.ResponseWriter, r *http.Request) {
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	if err := s.store.ClearOpenPGPIdentity(u.Maildir); err != nil {
		s.fail(w, "could not clear user OpenPGP key", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) addUserOpenPGP(data map[string]any, maildir, email string) {
	st, err := s.buildUserOpenPGPStatus(email, maildir)
	if err != nil {
		data["OpenPGPError"] = s.notice("userOpenPGP.unread", err)
		return
	}
	data["OpenPGP"] = st
}

func (s *Server) handleUIUserClearOpenPGP(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	email := r.PathValue("email")
	u, found, err := s.dir.GetUser(email)
	if err != nil {
		s.render(w, r, "user-openpgp", map[string]any{
			"Email":        email,
			"CSRF":         csrfCookieValue(r),
			"OpenPGPError": s.notice("userOpenPGP.clearFailed", err),
		})
		return
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	if err := s.store.ClearOpenPGPIdentity(u.Maildir); err != nil {
		data := map[string]any{
			"Email":        u.Username,
			"CSRF":         csrfCookieValue(r),
			"OpenPGPError": s.notice("userOpenPGP.clearFailed", err),
		}
		s.render(w, r, "user-openpgp", data)
		return
	}
	data := map[string]any{"Email": u.Username, "CSRF": csrfCookieValue(r)}
	s.addUserOpenPGP(data, u.Maildir, u.Username)
	s.render(w, r, "user-openpgp", data)
}
