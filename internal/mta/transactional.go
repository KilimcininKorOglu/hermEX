package mta

import (
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/relay"
	"hermex/internal/smtp"
)

// TransactionalKeyStore is the optional directory capability backing scoped
// transactional mail API keys on both SMTP submission and HTTP Send API.
type TransactionalKeyStore interface {
	AuthenticateTransactionalKey(rawKey string) (directory.TransactionalKeyAuth, bool, error)
	ConsumeTransactionalKeyQuota(keyID int64, count int, now time.Time) (remaining int, allowed bool, err error)
	RefundTransactionalKeyQuota(keyID int64, count int, now time.Time) error
}

// TransactionalSendOptions carries per-message submission flags for HTTP Send API.
type TransactionalSendOptions struct {
	Priority    int
	PrioritySet bool
}

type submissionOpts struct {
	dlp               DLPSendOptions
	skipMailboxChecks bool
	priority          int
	prioritySet       bool
	verpSourceType    string
	verpSourceAddr    string
}

func (s *session) tryAuthTransactionalKey(username, password string) (handled, ok bool) {
	if !strings.EqualFold(strings.TrimSpace(username), directory.TransactionalSMTPUser) {
		return false, false
	}
	if !strings.HasPrefix(strings.TrimSpace(password), directory.TransactionalKeyPrefix) {
		return false, false
	}
	if s.limiter != nil && !s.limiter.Allowed(s.remoteAddr, directory.TransactionalSMTPUser) {
		return true, false
	}
	store, hasStore := s.accounts.(TransactionalKeyStore)
	if !hasStore {
		return true, false
	}
	auth, found, err := store.AuthenticateTransactionalKey(password)
	if err != nil || !found {
		directory.RecordProtocolLogin(s.accounts, directory.LoginEventInput{
			Email:      directory.TransactionalSMTPUser,
			Protocol:   "smtp",
			AuthMethod: "api_key",
			Outcome:    directory.LoginOutcomeFailure,
			ClientIP:   s.remoteAddr,
		})
		if s.limiter != nil {
			s.limiter.Fail(s.remoteAddr, directory.TransactionalSMTPUser)
		}
		s.logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "auth.txkey.fail", RemoteAddr: s.remoteAddr})
		return true, false
	}
	directory.RecordProtocolLogin(s.accounts, directory.LoginEventInput{
		Email:      "txkey:" + auth.Prefix,
		Protocol:   "smtp",
		AuthMethod: "api_key",
		Outcome:    directory.LoginOutcomeSuccess,
		ClientIP:   s.remoteAddr,
	})
	if s.limiter != nil {
		s.limiter.Succeed(s.remoteAddr, directory.TransactionalSMTPUser)
	}
	s.txKey = &auth
	s.authUser = "txkey:" + auth.Prefix
	s.authMailbox = ""
	return true, true
}

func (s *session) checkTransactionalRecipientQuota() error {
	if s.txKey == nil {
		return nil
	}
	store, ok := s.accounts.(TransactionalKeyStore)
	if !ok {
		return &smtp.TempError{Code: 451, Message: "4.3.0 quota service unavailable"}
	}
	_, allowed, err := store.ConsumeTransactionalKeyQuota(s.txKey.ID, 1, time.Now())
	if err != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelError, Subsystem: logging.MTA, Name: "txkey.quota.fail",
			User: s.authUser, RemoteAddr: s.remoteAddr, Err: err.Error(),
		})
		return &smtp.TempError{Code: 451, Message: "4.3.0 temporary quota failure, please retry later"}
	}
	if !allowed {
		return &smtp.TempError{Code: 452, Message: "4.7.4 transactional hourly quota exceeded"}
	}
	return nil
}

func (s *session) transactionalQueuePriority(raw []byte) int {
	if s.txKey != nil && !s.mtPrioritySet && s.txKey.DefaultPriority != 0 {
		return relay.ClampPriority(s.txKey.DefaultPriority)
	}
	return ResolveOutboundPriority(s.from, s.authUser != "", s.mtPriority, s.mtPrioritySet, s.matrixRelayPrio, raw)
}

// SendTransactional delivers an authorized transactional message without requiring
// a local mailbox for from, skipping per-mailbox send quota and per-account abuse
// caps while keeping size, AV, DLP, transport rules, central signatures, DKIM,
// message trace, and priority lane routing intact.
func SendTransactional(accounts directory.Accounts, spool *relay.Spool, from string, recipients []string, raw []byte, received time.Time, opts TransactionalSendOptions) ([]string, error) {
	res, err := deliverAndRelayWithOptions(accounts, spool, from, from, recipients, raw, received, submissionOpts{
		skipMailboxChecks: true,
		priority:          opts.Priority,
		prioritySet:       opts.PrioritySet,
	})
	return res.unresolved, err
}
