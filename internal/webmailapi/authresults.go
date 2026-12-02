package webmailapi

import (
	"bytes"
	"net/mail"
	"strings"

	"github.com/emersion/go-msgauth/authres"
)

type mailAuthJSON struct {
	DKIM       string `json:"dkim,omitempty"`
	DKIMDomain string `json:"dkimDomain,omitempty"`
	SPF        string `json:"spf,omitempty"`
	DMARC      string `json:"dmarc,omitempty"`
}

// extractMailAuth reads Authentication-Results headers authored by this server
// (matching authServID case-insensitively per RFC 8601) and extracts SPF,
// DKIM, and DMARC verdicts. Foreign headers are ignored so a sender cannot
// forge a verified badge.
func extractMailAuth(raw []byte, authServID string) *mailAuthJSON {
	target := strings.TrimSpace(authServID)
	if target == "" {
		return nil
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	for _, val := range msg.Header["Authentication-Results"] {
		servID, results, pErr := authres.Parse(val)
		if pErr != nil || !strings.EqualFold(strings.TrimSpace(servID), target) {
			continue
		}
		if out := collectMailAuth(results); out != nil {
			return out
		}
	}
	return nil
}

func collectMailAuth(results []authres.Result) *mailAuthJSON {
	var out mailAuthJSON
	for _, res := range results {
		applyAuthResult(&out, res)
	}
	if out == (mailAuthJSON{}) {
		return nil
	}
	return &out
}

func applyAuthResult(out *mailAuthJSON, res authres.Result) {
	switch r := res.(type) {
	case *authres.SPFResult:
		if out.SPF == "" {
			out.SPF = string(r.Value)
		}
	case *authres.DKIMResult:
		applyDKIMResult(out, r)
	case *authres.DMARCResult:
		if out.DMARC == "" {
			out.DMARC = string(r.Value)
		}
	}
}

func applyDKIMResult(out *mailAuthJSON, r *authres.DKIMResult) {
	val := string(r.Value)
	if out.DKIM == "" || (out.DKIM != string(authres.ResultPass) && val == string(authres.ResultPass)) {
		out.DKIM = val
		out.DKIMDomain = strings.TrimSpace(r.Domain)
	}
}
