package mta

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/relay"
	"hermex/internal/smtp"
	"hermex/internal/verp"
)

// VERPBounceStore defines the directory operations backing VERP bounce hygiene.
type VERPBounceStore interface {
	GetVERPBounceSettings() (directory.VERPBounceSettings, bool, error)
	CreateVERPEnvelope(env directory.VERPEnvelope) (directory.VERPEnvelope, error)
	GetVERPEnvelope(id int64) (directory.VERPEnvelope, bool, error)
	RecordVERPBounce(in directory.VERPBounceInput) (directory.VERPBounceResult, error)
}

type verpConfig struct {
	store    VERPBounceStore
	secret   []byte
	hostname string
	logger   *logging.Logger
	accounts directory.Accounts
	spool    *relay.Spool
}

var verpCtx atomic.Pointer[verpConfig]

// EnableVERP installs the VERP bounce token signer and DSN ingestion hook across MTA paths.
// Passing nil or an empty masterSecret disables VERP.
func EnableVERP(store VERPBounceStore, masterSecret []byte, hostname string, logger *logging.Logger) {
	if store == nil || len(masterSecret) == 0 {
		verpCtx.Store(nil)
		return
	}
	key, err := verp.DeriveKey(masterSecret)
	if err != nil {
		logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "verp.init.fail", Err: err.Error()})
		verpCtx.Store(nil)
		return
	}
	verpCtx.Store(&verpConfig{
		store:    store,
		secret:   key,
		hostname: strings.ToLower(strings.TrimSpace(hostname)),
		logger:   logger,
	})
}

// SetVERPDelivery attaches the directory accounts and relay spool used to send
// null-sender owner hygiene summary reports after outbound relay give-ups.
func SetVERPDelivery(accounts directory.Accounts, spool *relay.Spool) {
	cfg := verpCtx.Load()
	if cfg == nil {
		return
	}
	next := *cfg
	next.accounts = accounts
	next.spool = spool
	verpCtx.Store(&next)
}

// SendAndRelayWithVERP delivers a message like SendAndRelayWithDLP while tagging
// external recipients with a VERP envelope belonging to the given source.
func SendAndRelayWithVERP(accounts directory.Accounts, spool *relay.Spool, from string, recipients []string, raw []byte, received time.Time, opts DLPSendOptions, sourceType, sourceAddr string) (unresolved []string, keepOwnCopy bool, err error) {
	sOpts := submissionOpts{
		dlp:            opts,
		verpSourceType: strings.ToLower(strings.TrimSpace(sourceType)),
		verpSourceAddr: strings.ToLower(strings.TrimSpace(sourceAddr)),
	}
	res, err := deliverAndRelayWithOptions(accounts, spool, from, from, recipients, raw, received, sOpts)
	if err != nil {
		return res.unresolved, true, err
	}
	only := fileRepresentedCopy(accounts, from, res.localRaw, received)
	recordSenderAutocomplete(accounts, from, recipients, raw)
	return res.unresolved, !only, nil
}

func (s *session) recordVERPSource(listAddr string, leaves []string) {
	orig := strings.ToLower(strings.TrimSpace(listAddr))
	if orig == "" || len(leaves) == 0 {
		return
	}
	if s.verpSources == nil {
		s.verpSources = make(map[string]string, len(leaves))
	}
	for _, leaf := range leaves {
		low := strings.ToLower(strings.TrimSpace(leaf))
		if low != "" && s.verpSources[low] == "" {
			s.verpSources[low] = orig
		}
	}
}

func (s *session) onlyVERPBounces() bool {
	return len(s.verpEnvelopes) > 0 && len(s.targets) == 0 && len(s.relayTargets) == 0 && len(s.forwards) == 0
}

func (s *session) verpBounce(to string) (handled bool, err error) {
	cfg := verpCtx.Load()
	if cfg == nil || len(cfg.secret) == 0 || !verp.IsVERP(to) {
		return false, nil
	}
	external, lerr := isExternalDomain(s.accounts, to)
	if lerr != nil {
		return true, s.tempRouteFailure(to, lerr)
	}
	if external {
		return false, nil
	}
	if s.from != "" {
		return true, &smtp.PermError{Message: fmt.Sprintf("5.7.1 <%s> accepts only delivery status notifications", to)}
	}
	return s.acceptVERPBounceRecipient(cfg, to)
}

func (s *session) acceptVERPBounceRecipient(cfg *verpConfig, to string) (bool, error) {
	maxAge := verpMaxAge(cfg)
	envID, dom, verr := verp.Verify(to, cfg.secret, time.Now().UTC(), maxAge)
	if verr != nil {
		return true, &smtp.PermError{Message: fmt.Sprintf("5.1.1 <%s> is not a valid return address", to)}
	}
	env, found, gerr := cfg.store.GetVERPEnvelope(envID)
	if gerr != nil {
		return true, s.tempRouteFailure(to, gerr)
	}
	if !found || !strings.EqualFold(env.Domain, dom) || verpEnvelopeExpired(env, time.Now().UTC()) {
		return true, &smtp.PermError{Message: fmt.Sprintf("5.1.1 <%s> is not a valid return address", to)}
	}
	s.verpEnvelopes = append(s.verpEnvelopes, env)
	return true, nil
}

func (s *session) processVERPBounces(raw []byte, received time.Time) {
	if len(s.verpEnvelopes) == 0 {
		return
	}
	cfg := verpCtx.Load()
	if cfg == nil || cfg.store == nil {
		return
	}
	dsn := verp.ParseDSNStatus(raw)
	if !dsn.Found {
		dsn.Diagnostic = "unstructured bounce notification"
		dsn.IsHard = false
	}
	for _, env := range s.verpEnvelopes {
		processOneVERPBounce(cfg, s.accounts, s.spool, env, dsn, received)
	}
}

// HandleRelayGiveUpVERP ingests an outbound relay permanent or exhausted failure
// whose envelope sender is a VERP address. It returns true whenever from carries
// the VERP prefix so the caller never attempts to bounce back to a synthetic token.
func HandleRelayGiveUpVERP(from string, cause error, now time.Time) bool {
	if !verp.IsVERP(from) {
		return false
	}
	cfg := verpCtx.Load()
	if cfg == nil || cfg.store == nil || len(cfg.secret) == 0 {
		return true
	}
	envID, dom, err := verp.Verify(from, cfg.secret, now.UTC(), verpMaxAge(cfg))
	if err != nil {
		cfg.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "verp.giveup.invalid_token", Fields: logging.Fields{"from": from}, Err: err.Error()})
		return true
	}
	env, found, gerr := cfg.store.GetVERPEnvelope(envID)
	if gerr != nil || !found || !strings.EqualFold(env.Domain, dom) {
		return true
	}
	diag := ""
	if cause != nil {
		diag = cause.Error()
	}
	code, enh, isHard := verp.ParseSMTPReplyStatus(diag)
	status := verp.DSNStatus{SMTPCode: code, EnhancedStatus: enh, IsHard: isHard, Diagnostic: diag, Found: true}
	processOneVERPBounce(cfg, cfg.accounts, cfg.spool, env, status, now)
	return true
}

func processOneVERPBounce(cfg *verpConfig, accounts directory.Accounts, spool *relay.Spool, env directory.VERPEnvelope, dsn verp.DSNStatus, when time.Time) {
	res, err := cfg.store.RecordVERPBounce(directory.VERPBounceInput{
		EnvelopeID:     env.ID,
		SourceType:     env.SourceType,
		SourceAddr:     env.SourceAddr,
		Recipient:      env.Recipient,
		SMTPCode:       dsn.SMTPCode,
		EnhancedStatus: dsn.EnhancedStatus,
		IsHard:         dsn.IsHard,
		Diagnostic:     dsn.Diagnostic,
		Now:            when,
	})
	if err != nil {
		cfg.logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.MTA, Name: "verp.record.fail", Fields: logging.Fields{"envelope_id": env.ID, "source": env.SourceAddr, "recipient": env.Recipient}, Err: err.Error()})
		return
	}
	cfg.logger.Emit(logging.Event{Level: logging.LevelInfo, Subsystem: logging.MTA, Name: "verp.bounce.recorded", Fields: logging.Fields{"source": env.SourceAddr, "recipient": env.Recipient, "is_hard": dsn.IsHard, "action": res.ActionTaken}})
	if res.NotifyOwner && res.OwnerAddr != "" {
		sendVERPOwnerReport(cfg, accounts, spool, env, res, when)
	}
}

func sendVERPOwnerReport(cfg *verpConfig, accounts directory.Accounts, spool *relay.Spool, env directory.VERPEnvelope, res directory.VERPBounceResult, when time.Time) {
	if accounts == nil {
		return
	}
	report := buildVERPOwnerReport(env, res, when)
	if err := EmitDSNReport(accounts, spool, res.OwnerAddr, report, when); err != nil {
		cfg.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "verp.owner_report.fail", Fields: logging.Fields{"owner": res.OwnerAddr, "source": env.SourceAddr}, Err: err.Error()})
	}
}

func buildVERPOwnerReport(env directory.VERPEnvelope, res directory.VERPBounceResult, when time.Time) []byte {
	dom := env.Domain
	if dom == "" {
		dom = domainPart(res.OwnerAddr)
	}
	if dom == "" {
		dom = "localhost"
	}
	body := fmt.Sprintf(
		"VERP bounce hygiene report for %s (%s)\r\n\r\n"+
			"Recipient: %s\r\n"+
			"Hard bounces in window: %d\r\n"+
			"Last status: %s\r\n"+
			"Action taken: %s\r\n"+
			"Diagnostic: %s\r\n",
		env.SourceAddr, env.SourceType, env.Recipient,
		res.Member.HardBounceCount, res.Member.LastStatus, res.ActionTaken, res.Member.LastReason,
	)
	hdr := fmt.Sprintf(
		"From: Mail Delivery System <mailer-daemon@%s>\r\n"+
			"To: <%s>\r\n"+
			"Subject: VERP Bounce Hygiene Report: %s\r\n"+
			"Date: %s\r\n"+
			"Auto-Submitted: auto-generated\r\n"+
			"MIME-Version: 1.0\r\n"+
			"Content-Type: text/plain; charset=utf-8\r\n\r\n",
		dom, res.OwnerAddr, env.SourceAddr, when.UTC().Format(time.RFC1123Z),
	)
	return []byte(hdr + body)
}

func mintVERPAddress(sourceType, sourceAddr, rcpt, domain, origSender string, now time.Time) (string, bool) {
	cfg := verpCtx.Load()
	if cfg == nil || cfg.store == nil || len(cfg.secret) == 0 {
		return "", false
	}
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		dom = strings.ToLower(strings.TrimSpace(domainPart(sourceAddr)))
	}
	if dom == "" {
		return "", false
	}
	settings, _, err := cfg.store.GetVERPBounceSettings()
	if err != nil || !settings.Enabled {
		return "", false
	}
	ttl := time.Duration(settings.TokenTTLDays) * 24 * time.Hour
	env, err := cfg.store.CreateVERPEnvelope(directory.VERPEnvelope{
		SourceType: sourceType,
		SourceAddr: strings.ToLower(strings.TrimSpace(sourceAddr)),
		Recipient:  strings.ToLower(strings.TrimSpace(rcpt)),
		Domain:     dom,
		OrigSender: strings.ToLower(strings.TrimSpace(origSender)),
		CreatedAt:  now.UTC().Unix(),
		ExpiresAt:  now.UTC().Add(ttl).Unix(),
	})
	if err != nil {
		cfg.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "verp.envelope.fail", Fields: logging.Fields{"source": sourceAddr, "recipient": rcpt}, Err: err.Error()})
		return "", false
	}
	addr, err := verp.Format(env.ID, dom, cfg.secret, now)
	if err != nil {
		return "", false
	}
	return addr, true
}

func verpMaxAge(cfg *verpConfig) time.Duration {
	if cfg != nil && cfg.store != nil {
		if st, _, err := cfg.store.GetVERPBounceSettings(); err == nil && st.TokenTTLDays > 0 {
			return time.Duration(st.TokenTTLDays) * 24 * time.Hour
		}
	}
	return 14 * 24 * time.Hour
}

func verpEnvelopeExpired(env directory.VERPEnvelope, now time.Time) bool {
	return env.ExpiresAt > 0 && now.Unix() > env.ExpiresAt
}

func splitVERPTargets(targets []relay.DSNRecipient, sources map[string]string) (verpRcpts, plainRcpts []relay.DSNRecipient) {
	if len(sources) == 0 {
		return nil, targets
	}
	for _, r := range targets {
		if sources[strings.ToLower(strings.TrimSpace(r.Addr))] != "" {
			verpRcpts = append(verpRcpts, r)
		} else {
			plainRcpts = append(plainRcpts, r)
		}
	}
	return verpRcpts, plainRcpts
}
