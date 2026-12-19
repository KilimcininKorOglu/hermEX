package webmailapi

import (
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/signature"
)

func (s *Server) centralSignatureDir() (signature.Directory, bool) {
	cands := []any{s.accounts, s.auth}
	for i := range cands {
		if d, ok := cands[i].(signature.Directory); ok && d != nil {
			return d, true
		}
	}
	return nil, false
}

func (s *Server) handleCentralSignaturePreview(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	cDir, hasDir := s.centralSignatureDir()
	if !hasDir {
		writeJSON(w, http.StatusOK, signature.PreviewResult{Direction: directory.SignatureDirectionExternal})
		return
	}
	wantFrom := strings.TrimSpace(r.URL.Query().Get("from"))
	representing, _, allowed := s.resolveSender(c.Email, wantFrom)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "you may not preview as this address"})
		return
	}
	direction := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("direction")))
	if direction != directory.SignatureDirectionInternal {
		direction = directory.SignatureDirectionExternal
	}
	photo := s.loadPreviewPhoto(c.Email, c.Mailbox, representing)
	prev, err := signature.Preview(cDir, representing, direction, time.Now(), photo)
	if err != nil {
		logError("central-signature-preview", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load central signature preview"})
		return
	}
	writeJSON(w, http.StatusOK, prev)
}

func (s *Server) loadPreviewPhoto(callerEmail, callerMailbox, targetEmail string) []byte {
	path := callerMailbox
	if !strings.EqualFold(callerEmail, targetEmail) && s.accounts != nil {
		resolved, ok := s.accounts.Resolve(targetEmail)
		if !ok || resolved == "" {
			return nil
		}
		path = resolved
	}
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		return nil
	}
	defer closeStore(st)
	raw, err := st.UserPhoto()
	if err != nil {
		return nil
	}
	return raw
}
