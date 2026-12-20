package webmailapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"hermex/internal/mailtips"
)

const maxMailTipsRecipients = 100

type mailTipsRequest struct {
	SendingAs  string   `json:"sending_as"`
	Recipients []string `json:"recipients"`
	Requested  []string `json:"requested"`
}

type mailTipsResponse struct {
	Items []mailtips.Result `json:"items"`
}

// handleMailTips evaluates MS-OXWMT MailTips for Webmail Compose using the
// same engine as EWS GetMailTips.
func (s *Server) handleMailTips(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req mailTipsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if len(req.Recipients) > maxMailTipsRecipients {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "too many recipients"})
		return
	}
	mask, err := mailtips.ParseRequestedList(req.Requested)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid requested mail tips"})
		return
	}
	sender := c.Email
	if strings.TrimSpace(req.SendingAs) != "" {
		_, resolved, allowed := s.resolveSender(c.Email, req.SendingAs)
		if !allowed {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "you may not send as this address"})
			return
		}
		sender = resolved
	}
	rcpts := normalizeMailTipsRecipients(req.Recipients)
	if len(rcpts) == 0 {
		writeJSON(w, http.StatusOK, mailTipsResponse{Items: []mailtips.Result{}})
		return
	}
	ev := mailtips.Evaluator{Accounts: s.accounts}
	if s.Bridge != nil {
		ev.Bridge = s.Bridge
	}
	items := ev.Evaluate(r.Context(), c.Email, sender, rcpts, mask, time.Now().Unix())
	writeJSON(w, http.StatusOK, mailTipsResponse{Items: items})
}

func normalizeMailTipsRecipients(in []string) []mailtips.Recipient {
	seen := make(map[string]bool, len(in))
	out := make([]mailtips.Recipient, 0, len(in))
	for i := range in {
		addr := strings.TrimSpace(in[i])
		key := strings.ToLower(addr)
		if addr == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, mailtips.Recipient{EmailAddress: addr, RoutingType: "SMTP"})
	}
	return out
}
