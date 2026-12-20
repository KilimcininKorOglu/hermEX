package mta

import (
	"context"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/observability"
	"hermex/internal/relay"
	"hermex/internal/smimelife"
)

// SMIMELifecycleDirectory combines directory interfaces used by MTA hooks.
type SMIMELifecycleDirectory interface {
	smimelife.ManagerDirectory
	smimelife.GatewayDirectory
	ListDomains() ([]directory.DomainInfo, error)
}

type smimeGatewayConfig struct {
	dir           SMIMELifecycleDirectory
	accounts      directory.Accounts
	webmailSecret []byte
	logger        *logging.Logger
}

var smimeGatewayCtx atomic.Pointer[smimeGatewayConfig]

// EnableSMIMELifecycle installs automated RFC 8823 challenge handling and outbound
// gateway S/MIME/OpenPGP encryption. A nil dir disables both hooks.
func EnableSMIMELifecycle(dir SMIMELifecycleDirectory, accounts directory.Accounts, webmailSecret []byte, logger *logging.Logger) {
	if dir == nil {
		smimeGatewayCtx.Store(nil)
		return
	}
	smimeGatewayCtx.Store(&smimeGatewayConfig{
		dir:           dir,
		accounts:      accounts,
		webmailSecret: webmailSecret,
		logger:        logger,
	})
}

func resolveSenderDomainID(dir SMIMELifecycleDirectory, sender string) int64 {
	dom := strings.ToLower(domainPart(sender))
	if dom == "" || dir == nil {
		return 0
	}
	doms, err := dir.ListDomains()
	if err != nil {
		return 0
	}
	for _, d := range doms {
		if strings.EqualFold(d.Name, dom) {
			return d.ID
		}
	}
	return 0
}

func interceptACMEChallenges(spool *relay.Spool, targets []target, raw []byte, received time.Time) map[string]bool {
	cfg := smimeGatewayCtx.Load()
	if cfg == nil || spool == nil || len(targets) == 0 {
		return nil
	}
	mgr := &smimelife.Manager{
		Dir:            cfg.dir,
		Accounts:       cfg.accounts,
		WebmailSecret:  cfg.webmailSecret,
		OnEnrollMetric: observability.RecordSMIMEEnrollment,
	}
	var consumed map[string]bool
	for _, t := range targets {
		addr := strings.ToLower(strings.TrimSpace(t.addr))
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		hit, err := mgr.HandleInboundACMEChallenge(ctx, raw, addr, func(from, to string, replyRaw []byte) error {
			return spool.Enqueue(from, []string{to}, replyRaw, received)
		})
		cancel()
		if err != nil && cfg.logger != nil {
			cfg.logger.Emit(logging.Event{
				Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "smime.acme_reply.fail",
				Fields: logging.Fields{"recipient": addr}, Err: err.Error(),
			})
		}
		if hit {
			if consumed == nil {
				consumed = map[string]bool{}
			}
			consumed[addr] = true
		}
	}
	return consumed
}

func filterConsumedTargets(targets []target, consumed map[string]bool) []target {
	if len(consumed) == 0 {
		return targets
	}
	kept := make([]target, 0, len(targets))
	for _, t := range targets {
		if !consumed[strings.ToLower(strings.TrimSpace(t.addr))] {
			kept = append(kept, t)
		}
	}
	return kept
}

func applyGatewayEncryptionForBatch(sender string, recipients []string, raw []byte) ([]byte, error) {
	cfg := smimeGatewayCtx.Load()
	if cfg == nil || len(recipients) == 0 {
		return raw, nil
	}
	domID := resolveSenderDomainID(cfg.dir, sender)
	deps := smimelife.GatewayDeps{
		Dir:           cfg.dir,
		Accounts:      cfg.accounts,
		WebmailSecret: cfg.webmailSecret,
		OnEvent: func(ev directory.GatewayEncryptionEvent) {
			observability.RecordGatewayEncryption(ev.Protocol, ev.Outcome)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, evs, err := smimelife.ApplyGatewayEncryption(ctx, deps, sender, domID, recipients, raw)
	if err != nil && cfg.logger != nil {
		cfg.logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "gateway.encrypt.reject",
			Fields: logging.Fields{"sender": sender, "recipients": len(recipients), "events": len(evs)}, Err: err.Error(),
		})
	}
	return out, err
}

func enqueueRelayTargetsEncrypted(sender string, targets []relay.DSNRecipient, raw []byte, sendOne func(batch []relay.DSNRecipient, body []byte) error) error {
	cfg := smimeGatewayCtx.Load()
	if cfg == nil || len(targets) == 0 {
		return sendOne(targets, raw)
	}
	domID := resolveSenderDomainID(cfg.dir, sender)
	var plainTargets []relay.DSNRecipient
	for _, t := range targets {
		addr := strings.ToLower(strings.TrimSpace(t.Addr))
		_, matched, err := cfg.dir.MatchGatewayEncryptionRule(domID, addr)
		if err != nil || !matched {
			plainTargets = append(plainTargets, t)
			continue
		}
		encBody, encErr := applyGatewayEncryptionForBatch(sender, []string{addr}, raw)
		if encErr != nil {
			return encErr
		}
		if serr := sendOne([]relay.DSNRecipient{t}, encBody); serr != nil {
			return serr
		}
	}
	if len(plainTargets) == 0 {
		return nil
	}
	return sendOne(plainTargets, raw)
}

func enqueueExternalEncrypted(sender string, external []string, raw []byte, sendOne func(batch []string, body []byte) error) error {
	cfg := smimeGatewayCtx.Load()
	if cfg == nil || len(external) == 0 {
		return sendOne(external, raw)
	}
	domID := resolveSenderDomainID(cfg.dir, sender)
	var plain []string
	for _, rcpt := range external {
		addr := strings.ToLower(strings.TrimSpace(rcpt))
		_, matched, err := cfg.dir.MatchGatewayEncryptionRule(domID, addr)
		if err != nil || !matched {
			plain = append(plain, rcpt)
			continue
		}
		encBody, encErr := applyGatewayEncryptionForBatch(sender, []string{addr}, raw)
		if encErr != nil {
			return encErr
		}
		if serr := sendOne([]string{rcpt}, encBody); serr != nil {
			return serr
		}
	}
	if len(plain) == 0 {
		return nil
	}
	return sendOne(plain, raw)
}
