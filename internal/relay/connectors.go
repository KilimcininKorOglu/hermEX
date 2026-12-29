package relay

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
)

type connectorList struct {
	outbound []directory.SMTPConnector
}

func (w *Worker) connectorStorePtr() *atomic.Pointer[connectorList] {
	return &w.connectors
}

// SetConnectors installs the active outbound_partner connector snapshot atomically.
func (w *Worker) SetConnectors(all []directory.SMTPConnector) {
	out := make([]directory.SMTPConnector, 0, len(all))
	for i := range all {
		if all[i].Enabled && all[i].ConnectorType == directory.ConnectorOutboundPartner {
			out = append(out, all[i])
		}
	}
	w.connectorStorePtr().Store(&connectorList{outbound: out})
}

// partnerConnectorFor returns the highest-priority enabled outbound_partner connector
// matching rcptDomain (and optional sender domain/address scope).
func (w *Worker) partnerConnectorFor(from, rcptDomain string) (directory.SMTPConnector, bool) {
	snap := w.connectorStorePtr().Load()
	if snap == nil || len(snap.outbound) == 0 {
		return directory.SMTPConnector{}, false
	}
	senderDom := domainPart(from)
	for i := range snap.outbound {
		c := snap.outbound[i]
		if !connectorMatchesAnyDomain(c.MatchDomains, rcptDomain) {
			continue
		}
		if c.DomainName != "" && !strings.EqualFold(c.DomainName, senderDom) {
			continue
		}
		if len(c.AllowedSenders) > 0 && !connectorMatchesSender(c.AllowedSenders, from) {
			continue
		}
		return c, true
	}
	return directory.SMTPConnector{}, false
}

func connectorMatchesAnyDomain(patterns []string, domain string) bool {
	for _, p := range patterns {
		if directory.MatchConnectorDomain(p, domain) {
			return true
		}
	}
	return false
}

func connectorMatchesSender(allowed []string, from string) bool {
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

func (w *Worker) connectorTLSConfig(serverName string, c directory.SMTPConnector) *tls.Config {
	// Pin-by-fingerprint allows private/self-signed partner certs while strictly verifying the
	// SHA-256 leaf digest and optional SANs; SAN-only pinning keeps full CA chain verification.
	skipCA := c.RequireCert && len(c.CertFingerprints) > 0
	return &tls.Config{
		ServerName:       serverName,
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: w.outboundCurvePreferences(),
		RootCAs:          w.RootCAs,
		// #nosec G402 -- skipCA is only true with RequireCert and pinned CertFingerprints verified by VerifyConnection
		InsecureSkipVerify: skipCA,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if !skipCA && len(cs.PeerCertificates) > 0 {
				if err := verifyPeerCert(cs.PeerCertificates, serverName, w.RootCAs); err != nil {
					return err
				}
			}
			return directory.VerifyPinnedCertificate(cs.PeerCertificates, c.CertFingerprints, c.CertSANs, c.RequireCert)
		},
	}
}

func (w *Worker) deliverViaPartnerConnector(conn directory.SMTPConnector, domain string, it Item) (deliverOutcome, error) {
	if conn.SmarthostHost != "" {
		return w.sendViaConnector(conn, it)
	}
	hosts, err := w.mailExchangers(domain)
	if err != nil {
		return deliverOutcome{}, err
	}
	return w.deliverMXWithConnector(hosts, it, conn)
}

func (w *Worker) deliverMXWithConnector(hosts []string, it Item, conn directory.SMTPConnector) (deliverOutcome, error) {
	var lastOut deliverOutcome
	var lastErr error
	for _, host := range hosts {
		out, err := w.sendMXConnector(host, it, conn)
		if err == nil {
			return out, nil
		}
		lastOut = out
		lastErr = err
	}
	return lastOut, lastErr
}

func (w *Worker) sendMXConnector(host string, it Item, pc directory.SMTPConnector) (out deliverOutcome, err error) {
	out = deliverOutcome{host: host, tlsPolicy: "connector"}
	sel, err := w.selectEgressForItem(host, it)
	if err != nil {
		return out, err
	}
	out.egressIP = sel.IPSpec.IP
	raw, err := w.dialHostForEgress(host, sel.IPSpec.IP)
	if err != nil {
		w.recordEgressOutcome(it, sel, err)
		return out, err
	}
	out.remoteIP = peerIPString(raw.RemoteAddr())
	if err := raw.SetDeadline(time.Now().Add(sessionTimeout)); err != nil {
		err = errors.Join(err, raw.Close())
		w.recordEgressOutcome(it, sel, err)
		return out, err
	}
	wrapped := &turnCapConn{Conn: raw}
	c, err := smtp.NewClient(wrapped, host)
	if err != nil {
		err = errors.Join(err, wrapped.Close())
		w.recordEgressOutcome(it, sel, err)
		return out, err
	}
	defer func() {
		closeSession(c, &err)
		w.recordEgressOutcome(it, sel, err)
	}()
	return w.runConnectorClientSession(c, wrapped, host, it, pc, false, "", "", out)
}

func (w *Worker) sendViaConnector(pc directory.SMTPConnector, it Item) (out deliverOutcome, err error) {
	out = deliverOutcome{host: pc.SmarthostHost, tlsPolicy: "connector"}
	addr := net.JoinHostPort(pc.SmarthostHost, strconv.Itoa(pc.SmarthostPort))
	raw, err := w.dialGateway(addr)
	if err != nil {
		return out, err
	}
	out.remoteIP = peerIPString(raw.RemoteAddr())
	if err := raw.SetDeadline(time.Now().Add(sessionTimeout)); err != nil {
		return out, errors.Join(err, raw.Close())
	}
	conn := net.Conn(&turnCapConn{Conn: raw})
	implicitTLS := pc.SmarthostEncrypt == directory.GatewayImplicitTLS
	if implicitTLS {
		tlsConn := tls.Client(conn, w.connectorTLSConfig(pc.SmarthostHost, pc))
		if err := tlsConn.Handshake(); err != nil {
			return out, errors.Join(err, conn.Close())
		}
		conn = tlsConn
	}
	c, err := smtp.NewClient(conn, pc.SmarthostHost)
	if err != nil {
		return out, errors.Join(err, conn.Close())
	}
	defer closeSession(c, &err)
	return w.runConnectorClientSession(c, conn, pc.SmarthostHost, it, pc, implicitTLS, pc.SmarthostUsername, pc.SmarthostPassword, out)
}

func (w *Worker) runConnectorClientSession(
	c *smtp.Client,
	conn net.Conn,
	host string,
	it Item,
	pc directory.SMTPConnector,
	implicitTLS bool,
	user, pass string,
	out deliverOutcome,
) (deliverOutcome, error) {
	if err := c.Hello(w.heloName(conn.LocalAddr())); err != nil {
		out.smtpCode = smtpCodeOf(err)
		return out, err
	}
	if err := w.ensureConnectorTLS(c, host, pc, implicitTLS, it.RequireTLS); err != nil {
		populateClientTLS(c, &out)
		out.smtpCode = smtpCodeOf(err)
		return out, err
	}
	populateClientTLS(c, &out)
	if err := connectorAuth(c, host, user, pass); err != nil {
		out.smtpCode = smtpCodeOf(err)
		return out, err
	}
	remoteDSN, remoteDB, err := w.sendMessageWithWorker(c, it, host)
	out.remoteDSN = remoteDSN
	out.remoteDeliverBy = remoteDB
	out.smtpCode = smtpCodeOf(err)
	return out, err
}

func (w *Worker) ensureConnectorTLS(c *smtp.Client, host string, pc directory.SMTPConnector, implicitTLS, msgReqTLS bool) error {
	if implicitTLS {
		return checkConnectorRequireTLSExt(c, host, pc.Name, msgReqTLS)
	}
	if !pc.RequireTLS && !pc.RequireCert && pc.SmarthostEncrypt != directory.GatewaySTARTTLS && !msgReqTLS {
		return nil
	}
	if !hasExt(c, "STARTTLS") {
		return connectorMissingStartTLSErr(pc.Name, host, msgReqTLS)
	}
	if err := c.StartTLS(w.connectorTLSConfig(host, pc)); err != nil {
		return mapConnectorStartTLSErr(pc.Name, err, msgReqTLS)
	}
	return checkConnectorRequireTLSExt(c, host, pc.Name, msgReqTLS)
}

func connectorMissingStartTLSErr(name, host string, msgReqTLS bool) error {
	if msgReqTLS {
		return &RequireTLSError{Reason: fmt.Sprintf("requiretls: partner %s does not offer STARTTLS", host)}
	}
	return fmt.Errorf("smtp connector %s: %s does not offer STARTTLS", name, host)
}

func mapConnectorStartTLSErr(name string, err error, msgReqTLS bool) error {
	if errors.Is(err, directory.ErrSMTPConnectorCertRejected) {
		return &RequireTLSError{Reason: err.Error()}
	}
	if msgReqTLS {
		return &RequireTLSError{Reason: fmt.Sprintf("requiretls: connector %s TLS failed: %v", name, err)}
	}
	return err
}

func checkConnectorRequireTLSExt(c *smtp.Client, host, name string, msgReqTLS bool) error {
	if msgReqTLS && !hasExt(c, "REQUIRETLS") {
		return &RequireTLSError{Reason: fmt.Sprintf("requiretls: connector %s (%s) does not advertise REQUIRETLS", name, host)}
	}
	return nil
}

func connectorAuth(c *smtp.Client, host, user, pass string) error {
	if user == "" && pass == "" {
		return nil
	}
	return c.Auth(smtp.PlainAuth("", user, pass, host))
}
