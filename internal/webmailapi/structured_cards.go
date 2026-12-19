package webmailapi

import (
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mailcard"
	"hermex/internal/objectstore"
)

type structuredCardSettingsProvider interface {
	GetStructuredCardSettings() (directory.StructuredCardSettings, bool, error)
}

type mailStructuredCardsJSON struct {
	Cards                []mailcard.Card `json:"cards"`
	AuthVerified         bool            `json:"authVerified"`
	AllowExternalActions bool            `json:"allowExternalActions"`
}

func (s *Server) effectiveStructuredCardSettings() directory.StructuredCardSettings {
	providers := []any{s.accounts, s.auth}
	for i := range providers {
		p, ok := providers[i].(structuredCardSettingsProvider)
		if !ok || p == nil {
			continue
		}
		cfg, found, err := p.GetStructuredCardSettings()
		if err != nil {
			logError("structured-card-settings-read", err, logging.Fields{})
			return directory.DefaultStructuredCardSettings()
		}
		if found {
			return cfg
		}
		return directory.DefaultStructuredCardSettings()
	}
	return directory.DefaultStructuredCardSettings()
}

func readUserShowStructuredCards(st *objectstore.Store) bool {
	m, ok := sharedSettings(st)
	if !ok {
		return true
	}
	prefs := map[string]bool{}
	readSetting(m, "webmailPreferences", &prefs)
	if v, exists := prefs["showStructuredCards"]; exists {
		return v
	}
	return true
}

func isStructuredCardAuthVerified(d *mailDetailJSON) bool {
	if !d.External || d.SenderTrusted {
		return true
	}
	if d.Auth == nil {
		return false
	}
	return isAuthPass(d.Auth.DMARC) || isAuthPass(d.Auth.DKIM) || isAuthPass(d.Auth.SPF)
}

func isAuthPass(v string) bool {
	return strings.EqualFold(strings.TrimSpace(v), "pass")
}

func (s *Server) applyStructuredCards(d *mailDetailJSON, mb *mailboxCtx, folder string) {
	if d.BodyType != "html" || d.Body == "" {
		return
	}
	// Never surface rich interactive cards on spam or suspected BEC mail.
	if folder == "spam" || d.BECAlert != "" {
		return
	}
	policy := s.effectiveStructuredCardSettings()
	if !policy.Enabled || !readUserShowStructuredCards(mb.st) {
		return
	}
	authVerified := isStructuredCardAuthVerified(d)
	if policy.RequireAuthPass && !authVerified {
		return
	}
	cards := mailcard.Extract(d.Body, mailcard.Options{
		AllowJSONLD:          policy.AllowJSONLD,
		AllowMicrodata:       policy.AllowMicrodata,
		AllowExternalActions: policy.AllowExternalActions,
		MaxCards:             policy.MaxCardsPerMessage,
		MaxHTMLBytes:         policy.MaxHTMLBytes,
	})
	if len(cards) == 0 {
		return
	}
	d.StructuredCards = &mailStructuredCardsJSON{
		Cards:                cards,
		AuthVerified:         authVerified,
		AllowExternalActions: policy.AllowExternalActions,
	}
}
