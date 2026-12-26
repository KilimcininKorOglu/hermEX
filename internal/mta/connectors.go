package mta

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/relay"
	"hermex/internal/smtp"
)

// ConnectorQuotaStore tracks per-connector hourly Direct Send message quotas.
type ConnectorQuotaStore interface {
	ConsumeSMTPConnectorQuota(id int64, limit int, now time.Time) (bool, error)
}

type smtpConnectorSnapshot struct {
	inboundPartner []directory.SMTPConnector
	directSend     []directory.SMTPConnector
}

var smtpConnectors atomic.Pointer[smtpConnectorSnapshot]

// SetSMTPConnectors installs active inbound_partner and direct_send connectors dynamically.
func SetSMTPConnectors(all []directory.SMTPConnector) {
	snap := &smtpConnectorSnapshot{
		inboundPartner: make([]directory.SMTPConnector, 0),
		directSend:     make([]directory.SMTPConnector, 0),
	}
	for i := range all {
		if !all[i].Enabled {
			continue
		}
		switch all[i].ConnectorType {
		case directory.ConnectorInboundPartner:
			snap.inboundPartner = append(snap.inboundPartner, all[i])
		case directory.ConnectorDirectSend:
			snap.directSend = append(snap.directSend, all[i])
		}
	}
	smtpConnectors.Store(snap)
}

func currentSMTPConnectors() *smtpConnectorSnapshot {
	return smtpConnectors.Load()
}

func matchAnyConnectorDomain(patterns []string, domain string) bool {
	for _, p := range patterns {
		if directory.MatchConnectorDomain(p, domain) {
			return true
		}
	}
	return false
}

func senderMatchesConnectorList(allowed []string, from string) bool {
	norm := strings.ToLower(strings.TrimSpace(from))
	dom := domainPart(norm)
	for _, entry := range allowed {
		e := strings.ToLower(strings.TrimSpace(entry))
		if strings.HasPrefix(e, "@") && dom == strings.TrimPrefix(e, "@") {
			return true
		}
		if e == norm {
			return true
		}
	}
	return false
}

func matchesInboundPartner(c directory.SMTPConnector, ipStr, fromDom string) bool {
	if ipStr != "" && directory.MatchConnectorCIDR(c.SourceCIDRs, ipStr) {
		return true
	}
	return matchAnyConnectorDomain(c.MatchDomains, fromDom)
}

func (s *session) enforceInboundPartnerConnector(from string) error {
	snap := currentSMTPConnectors()
	if snap == nil || len(snap.inboundPartner) == 0 {
		return nil
	}
	ipStr := ""
	if ip := clientIP(s.remoteAddr); ip != nil {
		ipStr = ip.String()
	}
	fromDom := domainPart(from)
	for i := range snap.inboundPartner {
		c := snap.inboundPartner[i]
		if !matchesInboundPartner(c, ipStr, fromDom) {
			continue
		}
		if len(c.AllowedSenders) > 0 && !senderMatchesConnectorList(c.AllowedSenders, from) {
			return &smtp.PermError{Message: "5.7.1 sender not allowed by inbound partner connector"}
		}
		return s.checkConnectorSecurity(c)
	}
	return nil
}

func (s *session) checkConnectorSecurity(c directory.SMTPConnector) error {
	if (c.RequireTLS || c.RequireCert) && !s.tlsActive {
		return &smtp.PermError{Code: 530, Message: "5.7.0 Must issue a STARTTLS command first"}
	}
	if c.RequireAuth && s.authUser == "" {
		return &smtp.PermError{Code: 530, Message: "5.7.0 Authentication required by connector"}
	}
	if c.RequireCert {
		if err := directory.VerifyPinnedCertificate(s.tlsPeerCerts, c.CertFingerprints, c.CertSANs, true); err != nil {
			return &smtp.PermError{Message: "5.7.1 client certificate rejected by connector policy"}
		}
	}
	return nil
}

func (s *session) validateDirectSendMatch(c directory.SMTPConnector, from string) error {
	if err := s.checkConnectorSecurity(c); err != nil {
		return err
	}
	if len(c.AllowedSenders) > 0 && !senderMatchesConnectorList(c.AllowedSenders, from) {
		return &smtp.PermError{Message: "5.7.1 sender not permitted by Direct Send connector"}
	}
	if c.DomainName != "" && !strings.EqualFold(c.DomainName, domainPart(from)) {
		return &smtp.PermError{Message: "5.7.1 sender domain outside Direct Send connector scope"}
	}
	return nil
}

func (s *session) matchDirectSendConnector(from string) (directory.SMTPConnector, bool, error) {
	snap := currentSMTPConnectors()
	if snap == nil || len(snap.directSend) == 0 {
		return directory.SMTPConnector{}, false, nil
	}
	ip := clientIP(s.remoteAddr)
	if ip == nil {
		return directory.SMTPConnector{}, false, nil
	}
	for i := range snap.directSend {
		c := snap.directSend[i]
		if c.RequireAuth || !directory.MatchConnectorCIDR(c.SourceCIDRs, ip.String()) {
			continue
		}
		return c, true, s.validateDirectSendMatch(c, from)
	}
	return directory.SMTPConnector{}, false, nil
}

func (s *session) checkDirectSendLocalScope(to string) error {
	if s.directSendConnector == nil || s.directSendConnector.DomainName == "" {
		return nil
	}
	c := *s.directSendConnector
	toDom := domainPart(to)
	if strings.EqualFold(c.DomainName, toDom) || matchAnyConnectorDomain(c.AllowedRecipients, toDom) {
		return nil
	}
	return &smtp.PermError{Message: fmt.Sprintf("5.7.1 recipient <%s> is outside Direct Send connector scope", to)}
}

func (s *session) routeDirectSendExternal(to, notify, orcpt string) (bool, error) {
	if s.directSendConnector == nil {
		return false, nil
	}
	c := *s.directSendConnector
	if !c.AllowExternalRelay || !matchAnyConnectorDomain(c.AllowedRecipients, domainPart(to)) {
		return true, &smtp.PermError{Message: fmt.Sprintf("5.7.1 recipient <%s> not permitted by Direct Send connector", to)}
	}
	if s.spool == nil {
		return true, &smtp.PermError{Message: fmt.Sprintf("relay denied for <%s>", to)}
	}
	s.relayTargets = append(s.relayTargets, relay.DSNRecipient{Addr: to, Notify: notify, ORCPT: orcpt})
	return true, nil
}

func (s *session) checkDirectSendQuota(now time.Time) error {
	if s.directSendConnector == nil || s.directSendConnector.HourlyQuota <= 0 {
		return nil
	}
	if s.connectorQuota == nil {
		return &smtp.TempError{Message: "4.7.1 Direct Send quota store unavailable"}
	}
	allowed, err := s.connectorQuota.ConsumeSMTPConnectorQuota(s.directSendConnector.ID, s.directSendConnector.HourlyQuota, now)
	if err != nil {
		return &smtp.TempError{Message: "4.7.1 Direct Send quota check failed, retry later"}
	}
	if !allowed {
		return &smtp.TempError{Message: "4.7.1 Direct Send hourly quota exceeded"}
	}
	return nil
}
