package smimelife

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
)

// ManagerDirectory declares the directory operations needed for S/MIME lifecycle automation.
type ManagerDirectory interface {
	GetSMIMEIssuerProfile(id int64) (directory.SMIMEIssuerProfile, bool, error)
	ResolveEffectiveSMIMEIssuer(domainID int64) (directory.SMIMEIssuerProfile, bool, error)
	UpdateSMIMEIssuerProfile(p directory.SMIMEIssuerProfile) (directory.SMIMEIssuerProfile, bool, error)
	GetSMIMEUserCertByUsername(username string) (directory.SMIMEUserCert, bool, error)
	UpsertSMIMEUserCert(c directory.SMIMEUserCert) (directory.SMIMEUserCert, error)
	FindPendingACMEChallenge(username, challengeFrom string) (directory.SMIMEUserCert, bool, error)
	ListDueSMIMERenewals(now int64, limit int) ([]directory.SMIMEUserCert, error)
}

// Manager orchestrates user S/MIME certificate enrollment, renewal, and RFC 8823 replies.
type Manager struct {
	Dir            ManagerDirectory
	Accounts       directory.Accounts
	WebmailSecret  []byte
	Now            func() time.Time
	OnEnrollMetric func(protocol, outcome string)
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) metric(proto, outcome string) {
	if m.OnEnrollMetric != nil {
		m.OnEnrollMetric(proto, outcome)
	}
}

// EnrollUser enrolls or renews a user's S/MIME certificate via the configured issuer profile.
// Existing browser-vault identities are preserved unless force is true.
func (m *Manager) EnrollUser(ctx context.Context, username string, domainID, profileID int64, force bool) (directory.SMIMEUserCert, error) {
	addr := strings.ToLower(strings.TrimSpace(username))
	if m.Dir == nil || m.Accounts == nil || len(m.WebmailSecret) == 0 {
		return directory.SMIMEUserCert{}, errors.New("smimelife: manager is not fully configured")
	}
	maildir, ok := m.Accounts.Resolve(addr)
	if !ok || maildir == "" {
		return directory.SMIMEUserCert{}, fmt.Errorf("smimelife: mailbox not found for %s", addr)
	}
	prof, err := m.resolveProfile(domainID, profileID)
	if err != nil {
		return directory.SMIMEUserCert{}, err
	}
	if skipped, serr := m.checkBrowserVault(maildir, addr, domainID, prof.ID, force); skipped || serr != nil {
		return m.recordSkippedOrErr(addr, domainID, prof, serr)
	}
	return m.dispatchEnroll(ctx, addr, domainID, maildir, prof, force)
}

func (m *Manager) resolveProfile(domainID, profileID int64) (directory.SMIMEIssuerProfile, error) {
	if profileID > 0 {
		p, found, err := m.Dir.GetSMIMEIssuerProfile(profileID)
		if err != nil {
			return directory.SMIMEIssuerProfile{}, err
		}
		if !found {
			return directory.SMIMEIssuerProfile{}, errors.New("smimelife: issuer profile not found")
		}
		return p, nil
	}
	p, found, err := m.Dir.ResolveEffectiveSMIMEIssuer(domainID)
	if err != nil {
		return directory.SMIMEIssuerProfile{}, err
	}
	if !found {
		return directory.SMIMEIssuerProfile{}, errors.New("smimelife: no enabled S/MIME issuer profile")
	}
	return p, nil
}

func (m *Manager) checkBrowserVault(maildir, addr string, domainID, profileID int64, force bool) (bool, error) {
	if force {
		return false, nil
	}
	der, hasCert := ReadPublishedCertDER(maildir)
	if !hasCert || len(der) == 0 {
		return false, nil
	}
	if _, _, isServer := UnlockServerIdentity(maildir, m.WebmailSecret); isServer {
		return false, nil
	}
	return domainID >= 0 && profileID >= 0 && addr != "", nil
}

func (m *Manager) recordSkippedOrErr(addr string, domainID int64, prof directory.SMIMEIssuerProfile, checkErr error) (directory.SMIMEUserCert, error) {
	if checkErr != nil {
		return directory.SMIMEUserCert{}, checkErr
	}
	m.metric(prof.Protocol, directory.SMIMECertSkippedBrowser)
	return m.Dir.UpsertSMIMEUserCert(directory.SMIMEUserCert{
		DomainID:      domainID,
		Username:      addr,
		ProfileID:     prof.ID,
		Status:        directory.SMIMECertSkippedBrowser,
		LastError:     "browser vault identity preserved; pass force=true to replace",
		LastAttemptAt: m.now().Unix(),
	})
}

func (m *Manager) dispatchEnroll(ctx context.Context, addr string, domainID int64, maildir string, prof directory.SMIMEIssuerProfile, force bool) (directory.SMIMEUserCert, error) {
	switch prof.Protocol {
	case directory.SMIMEProtocolEST:
		return m.enrollEST(ctx, addr, domainID, maildir, prof, force)
	case directory.SMIMEProtocolSCEP:
		return m.enrollSCEP(ctx, addr, domainID, maildir, prof, force)
	case directory.SMIMEProtocolACMEEmail:
		return m.enrollACMEStart(ctx, addr, domainID, prof)
	default:
		return directory.SMIMEUserCert{}, fmt.Errorf("smimelife: unsupported protocol %q", prof.Protocol)
	}
}

func (m *Manager) enrollEST(ctx context.Context, addr string, domainID int64, maildir string, prof directory.SMIMEIssuerProfile, force bool) (directory.SMIMEUserCert, error) {
	key, keyPEM, csrDER, err := GenerateUserKeyAndCSR(addr, prof.KeyAlgorithm, prof.KeyUsageMode)
	if err != nil {
		return m.recordFailure(addr, domainID, prof, err)
	}
	if len(keyPEM) == 0 {
		return m.recordFailure(addr, domainID, prof, errors.New("empty generated key"))
	}
	cur, exists, gerr := m.Dir.GetSMIMEUserCertByUsername(addr)
	if gerr != nil {
		return directory.SMIMEUserCert{}, gerr
	}
	reenroll := exists && cur.Status == directory.SMIMECertActive
	cert, err := ESTEnroll(ctx, prof, csrDER, reenroll)
	if err != nil {
		return m.recordFailure(addr, domainID, prof, err)
	}
	return m.installAndSave(addr, domainID, maildir, prof, key, cert, force)
}

func (m *Manager) enrollSCEP(ctx context.Context, addr string, domainID int64, maildir string, prof directory.SMIMEIssuerProfile, force bool) (directory.SMIMEUserCert, error) {
	res, key, keyPEM, err := SCEPEnroll(ctx, prof, addr)
	if err != nil {
		return m.recordFailure(addr, domainID, prof, err)
	}
	if res.Pending {
		m.metric(prof.Protocol, directory.SMIMECertPendingSCEP)
		return m.Dir.UpsertSMIMEUserCert(directory.SMIMEUserCert{
			DomainID:      domainID,
			Username:      addr,
			ProfileID:     prof.ID,
			Status:        directory.SMIMECertPendingSCEP,
			PendingKeyPEM: keyPEM,
			PendingTxID:   res.TxID,
			LastAttemptAt: m.now().Unix(),
		})
	}
	return m.installAndSave(addr, domainID, maildir, prof, key, res.Cert, force)
}

func (m *Manager) enrollACMEStart(ctx context.Context, addr string, domainID int64, prof directory.SMIMEIssuerProfile) (directory.SMIMEUserCert, error) {
	privKey, keyPEM, csrDER, err := GenerateUserKeyAndCSR(addr, prof.KeyAlgorithm, prof.KeyUsageMode)
	if err != nil || privKey == nil {
		return m.recordFailure(addr, domainID, prof, err)
	}
	start, err := ACMEStartEmailOrder(ctx, prof, addr)
	if err != nil {
		return m.recordFailure(addr, domainID, prof, err)
	}
	if strings.TrimSpace(prof.ACMEAccountKeyPEM) == "" && start.AccountKeyPEM != "" {
		prof.ACMEAccountKeyPEM = start.AccountKeyPEM
		if updated, found, uerr := m.Dir.UpdateSMIMEIssuerProfile(prof); uerr != nil || !found || updated.ID == 0 {
			return m.recordFailure(addr, domainID, prof, fmt.Errorf("smimelife: persist ACME account key: %v", uerr))
		}
	}
	m.metric(prof.Protocol, directory.SMIMECertPendingACME)
	return m.Dir.UpsertSMIMEUserCert(directory.SMIMEUserCert{
		DomainID:             domainID,
		Username:             addr,
		ProfileID:            prof.ID,
		Status:               directory.SMIMECertPendingACME,
		PendingOrderURL:      start.OrderURL,
		PendingAuthzURL:      start.AuthzURL,
		PendingChallengeURL:  start.ChallengeURL,
		PendingChallengeFrom: start.ChallengeFrom,
		PendingTokenPart2:    start.TokenPart2,
		PendingCSRDERB64:     base64.StdEncoding.EncodeToString(csrDER),
		PendingKeyPEM:        keyPEM,
		LastAttemptAt:        m.now().Unix(),
	})
}

func (m *Manager) installAndSave(addr string, domainID int64, maildir string, prof directory.SMIMEIssuerProfile, key crypto.PrivateKey, cert *x509.Certificate, force bool) (directory.SMIMEUserCert, error) {
	skipped, err := InstallServerIdentity(maildir, m.WebmailSecret, key, cert, force)
	if err != nil {
		return m.recordFailure(addr, domainID, prof, err)
	}
	if skipped {
		return m.recordSkippedOrErr(addr, domainID, prof, nil)
	}
	nowUnix := m.now().Unix()
	m.metric(prof.Protocol, directory.SMIMECertActive)
	return m.Dir.UpsertSMIMEUserCert(directory.SMIMEUserCert{
		DomainID:          domainID,
		Username:          addr,
		ProfileID:         prof.ID,
		Status:            directory.SMIMECertActive,
		Subject:           cert.Subject.String(),
		Issuer:            cert.Issuer.String(),
		SerialNumber:      cert.SerialNumber.Text(16),
		FingerprintSHA256: CertFingerprintSHA256(cert),
		NotBefore:         cert.NotBefore.Unix(),
		NotAfter:          cert.NotAfter.Unix(),
		CertPEM:           EncodeCertPEM(cert),
		LastAttemptAt:     nowUnix,
		RenewedAt:         nowUnix,
	})
}

func (m *Manager) recordFailure(addr string, domainID int64, prof directory.SMIMEIssuerProfile, cause error) (directory.SMIMEUserCert, error) {
	m.metric(prof.Protocol, directory.SMIMECertFailed)
	saved, err := m.Dir.UpsertSMIMEUserCert(directory.SMIMEUserCert{
		DomainID:      domainID,
		Username:      addr,
		ProfileID:     prof.ID,
		Status:        directory.SMIMECertFailed,
		LastError:     cause.Error(),
		LastAttemptAt: m.now().Unix(),
	})
	if err != nil {
		return directory.SMIMEUserCert{}, errors.Join(cause, err)
	}
	return saved, cause
}

// HandleInboundACMEChallenge intercepts an RFC 8823 challenge email matching a pending order,
// sends the signed response via sendReply, completes the order, and installs the certificate.
func (m *Manager) HandleInboundACMEChallenge(ctx context.Context, raw []byte, rcpt string, sendReply func(from, to string, replyRaw []byte) error) (bool, error) {
	tok1, fromAddr, replyTo, msgID, ok := ParseACMEChallengeEmail(raw)
	if !ok || m.Dir == nil || m.Accounts == nil {
		return false, nil
	}
	addr := strings.ToLower(strings.TrimSpace(rcpt))
	pending, found, err := m.Dir.FindPendingACMEChallenge(addr, fromAddr)
	if err != nil || !found {
		return false, err
	}
	prof, found, err := m.Dir.GetSMIMEIssuerProfile(pending.ProfileID)
	if err != nil || !found {
		return true, m.failPending(pending, prof, errors.New("smimelife: issuer profile missing for ACME order"))
	}
	digest, err := ComputeACMEKeyAuthDigest(tok1, pending.PendingTokenPart2, prof.ACMEAccountKeyPEM)
	if err != nil {
		return true, m.failPending(pending, prof, err)
	}
	replyRaw := BuildACMEResponseEmail(addr, replyTo, msgID, tok1, digest)
	if serr := sendReply(addr, replyTo, replyRaw); serr != nil {
		return true, m.failPending(pending, prof, serr)
	}
	return true, m.finalizePendingACME(ctx, addr, pending, prof)
}

func (m *Manager) finalizePendingACME(ctx context.Context, addr string, pending directory.SMIMEUserCert, prof directory.SMIMEIssuerProfile) error {
	csrDER, err := base64.StdEncoding.DecodeString(pending.PendingCSRDERB64)
	if err != nil {
		return m.failPending(pending, prof, err)
	}
	key, err := ParsePrivateKeyPEM(pending.PendingKeyPEM)
	if err != nil {
		return m.failPending(pending, prof, err)
	}
	cert, err := ACMECompleteEmailOrder(ctx, prof, pending, csrDER)
	if err != nil {
		return m.failPending(pending, prof, err)
	}
	maildir, ok := m.Accounts.Resolve(addr)
	if !ok || maildir == "" {
		return m.failPending(pending, prof, errors.New("smimelife: mailbox missing during ACME completion"))
	}
	saved, ierr := m.installAndSave(addr, pending.DomainID, maildir, prof, key, cert, true)
	if ierr != nil || saved.Status == "" {
		return ierr
	}
	return nil
}

func (m *Manager) failPending(pending directory.SMIMEUserCert, prof directory.SMIMEIssuerProfile, cause error) error {
	saved, uerr := m.recordFailure(pending.Username, pending.DomainID, prof, cause)
	if uerr != nil && saved.ID == 0 {
		return errors.Join(cause, uerr)
	}
	return cause
}

// RenewDue checks active certificates entering their renew_before_days window and triggers renewal.
func (m *Manager) RenewDue(ctx context.Context, now time.Time) (int, error) {
	if m.Dir == nil {
		return 0, nil
	}
	due, err := m.Dir.ListDueSMIMERenewals(now.Unix(), 50)
	if err != nil {
		return 0, err
	}
	var count int
	var errs []error
	for _, c := range due {
		if _, rerr := m.EnrollUser(ctx, c.Username, c.DomainID, c.ProfileID, false); rerr != nil {
			errs = append(errs, rerr)
			continue
		}
		count++
	}
	return count, errors.Join(errs...)
}
