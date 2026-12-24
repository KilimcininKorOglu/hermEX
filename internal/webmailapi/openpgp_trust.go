package webmailapi

import (
	"context"
	"net/http"
	"slices"
	"strings"

	pgplib "hermex/internal/openpgp"

	"hermex/internal/objectstore"
)

func (s *Server) publishedOpenPGPKey(address string) (string, bool) {
	addr := strings.ToLower(strings.TrimSpace(address))
	maildir, ok := s.accounts.Resolve(addr)
	if !ok {
		return "", false
	}
	if nodeID, remote := s.remoteUserNode(addr); remote {
		key, err := s.Bridge.GetOpenPGPKey(context.Background(), nodeID, addr)
		if err != nil || strings.TrimSpace(key) == "" {
			return "", false
		}
		return key, true
	}
	st, ok := openOtherMailbox(maildir, "openpgp-published-key", address)
	if !ok {
		return "", false
	}
	defer closeStore(st)
	id, ok, err := st.GetOpenPGPIdentity()
	if err != nil || !ok || id.PublicKey == "" {
		return "", false
	}
	return id.PublicKey, true
}

func callerKeyringKey(st *objectstore.Store, address string) (string, bool) {
	if st == nil {
		return "", false
	}
	pub, ok, err := st.GetOpenPGPKey(address)
	if err != nil || !ok || pub == "" {
		return "", false
	}
	return pub, true
}

func (s *Server) resolveRecipientOpenPGPKey(callerSt *objectstore.Store, address string) (string, bool) {
	addr := strings.ToLower(strings.TrimSpace(address))
	if pub, ok := callerKeyringKey(callerSt, addr); ok {
		return pub, true
	}
	if pub, ok := s.publishedOpenPGPKey(addr); ok {
		return pub, true
	}
	return s.autocryptPeerKey(callerSt, addr)
}

func openpgpInfoMatchesAddress(info pgplib.KeyInfo, address string) bool {
	if info.Revoked {
		return false
	}
	addr := strings.ToLower(strings.TrimSpace(address))
	if addr == "" {
		return false
	}
	for _, em := range info.Emails {
		if strings.EqualFold(em, addr) {
			return true
		}
	}
	return false
}

func (s *Server) openpgpKeyTrustedFor(callerSt *objectstore.Store, fingerprint, from string) bool {
	fp := strings.ToUpper(strings.TrimSpace(fingerprint))
	addr := strings.ToLower(strings.TrimSpace(from))
	if fp == "" || addr == "" {
		return false
	}
	candidates := s.trustedCandidateArmors(callerSt, addr)
	for _, arm := range candidates {
		ent, info, err := pgplib.ParsePublicKey(arm)
		if err != nil || ent == nil {
			continue
		}
		if strings.EqualFold(info.Fingerprint, fp) && openpgpInfoMatchesAddress(info, addr) {
			return true
		}
	}
	return false
}

func (s *Server) trustedCandidateArmors(callerSt *objectstore.Store, addr string) []string {
	var out []string
	if pub, ok := callerKeyringKey(callerSt, addr); ok {
		out = append(out, pub)
	}
	if pub, ok := s.publishedOpenPGPKey(addr); ok && !slices.Contains(out, pub) {
		out = append(out, pub)
	}
	return out
}

// handleVerifyOpenPGPSigner answers whether a verified signature's signer
// fingerprint matches a known trusted key (published local key or caller's
// personal keyring) for the message's claimed From address.
func (s *Server) handleVerifyOpenPGPSigner(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	var req struct {
		Fingerprint string `json:"fingerprint"`
		From        string `json:"from"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	if c.Email == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	trusted := s.openpgpKeyTrustedFor(st, req.Fingerprint, req.From)
	writeJSON(w, http.StatusOK, map[string]bool{"trusted": trusted})
}
