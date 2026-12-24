package admin

import (
	"net/mail"
	"strings"

	"hermex/internal/directory"
)

func (s *Server) notificationFromHeader(recipient string) string {
	dom := strings.ToLower(strings.TrimSpace(directory.AddressDomain(recipient)))
	addr := s.resolveNotificationFromAddr(dom)
	appName := s.resolveNotificationAppName(dom)
	return (&mail.Address{Name: appName, Address: addr}).String()
}

func (s *Server) resolveNotificationFromAddr(dom string) string {
	if dom != "" && s.isLocalHostedDomain(dom) {
		return "notifications@" + dom
	}
	if fallback := strings.TrimSpace(s.expGrantFrom); fallback != "" {
		return fallback
	}
	return "notifications@localhost"
}

func (s *Server) resolveNotificationAppName(dom string) string {
	if s.dir != nil && dom != "" {
		if b, ok, err := s.dir.GetEffectiveDomainBranding(dom); err == nil && ok {
			if name := strings.TrimSpace(b.AppName); name != "" {
				return name
			}
		}
	}
	return "hermEX"
}

func (s *Server) isLocalHostedDomain(dom string) bool {
	if s.dir == nil || dom == "" {
		return false
	}
	if chk, ok := s.dir.(directory.LocalDomains); ok {
		local, err := chk.IsLocalDomain(dom)
		return err == nil && local
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return false
	}
	for i := range domains {
		if strings.EqualFold(domains[i].Name, dom) {
			return true
		}
	}
	return false
}

func (s *Server) notificationBaseURL() string {
	if base := s.systemEmailBaseURL(); base != "" {
		return strings.TrimRight(base, "/")
	}
	host := strings.TrimSpace(directory.AddressDomain(s.expGrantFrom))
	if host != "" && !strings.EqualFold(host, "localhost") {
		return "https://" + host
	}
	return ""
}

func (s *Server) notificationUserLangAndTZ(email string) (lang, tz string) {
	if ps, ok := s.dir.(directory.UserPrefsStore); ok {
		if prefs, found, err := ps.GetUserPrefs(email); err == nil && found {
			lang = strings.TrimSpace(prefs.Lang)
			tz = strings.TrimSpace(prefs.Timezone)
		}
	}
	if lang == "" {
		lang = s.domainDefaultLang(directory.AddressDomain(email))
	}
	if lang == "" {
		lang = "en"
	}
	if tz == "" && strings.EqualFold(lang, "tr") {
		tz = "Europe/Istanbul"
	}
	return lang, tz
}

func (s *Server) domainDefaultLang(dom string) string {
	if s.dir == nil || dom == "" {
		return ""
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return ""
	}
	for i := range domains {
		if strings.EqualFold(domains[i].Name, dom) {
			if rd, dErr := s.dir.EffectiveUserDefaults(domains[i].ID); dErr == nil {
				return strings.TrimSpace(rd.Lang)
			}
			return ""
		}
	}
	return ""
}
