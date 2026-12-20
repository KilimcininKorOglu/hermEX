package admin

import (
	"log"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mta"
	"hermex/internal/systpl"
)

// SendWelcomeEmail delivers a branded welcome email into the newly created
// mailbox's Inbox when welcome_auto_send is enabled and the welcome template is active.
func (s *Server) SendWelcomeEmail(email, displayName string) {
	if !s.welcomeAutoSendEnabled() {
		return
	}
	addr := strings.ToLower(strings.TrimSpace(email))
	if !strings.Contains(addr, "@") {
		return
	}
	s.deliverWelcomeMessage(addr, displayName)
}

func (s *Server) welcomeAutoSendEnabled() bool {
	if s == nil || s.dir == nil || s.paths == nil {
		return false
	}
	settings, found, err := s.dir.GetSystemEmailSettings()
	return err == nil && found && settings.WelcomeAutoSend
}

func (s *Server) deliverWelcomeMessage(addr, displayName string) {
	now := time.Now()
	rendered, useTpl, rErr := systpl.RenderWelcome(s.dir, addr, displayName, s.systemEmailBaseURL(), now)
	if rErr != nil {
		log.Printf("admin: welcome email render failed for %s: %v", addr, rErr)
		return
	}
	if !useTpl {
		return
	}
	from := "postmaster@" + directory.AddressDomain(addr)
	raw, bErr := systpl.BuildMultipartEmail(from, addr, rendered.Subject, rendered.Text, rendered.HTML, "auto-generated", "", now)
	if bErr != nil {
		log.Printf("admin: welcome email build failed for %s: %v", addr, bErr)
		return
	}
	if _, dErr := mta.DeliverDirect(s.dir, from, []string{addr}, raw, now); dErr != nil {
		log.Printf("admin: welcome email delivery failed for %s: %v", addr, dErr)
	}
}

func (s *Server) systemEmailBaseURL() string {
	if dCfg, found, err := s.dir.GetDigestSettings(); err == nil && found && strings.TrimSpace(dCfg.BaseURL) != "" {
		return strings.TrimSpace(dCfg.BaseURL)
	}
	return ""
}
