package mta

import (
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/smtp"
)

type maskedEmailStateChecker interface {
	MaskedEmailState(address string) (state string, found bool, err error)
}

type maskedEmailDeliveryRecorder interface {
	RecordMaskedEmailMessage(address string, receivedAt int64) error
}

// maskedEmailReject returns (true, err) when addr is a muted or deleted masked
// email (so it is permanently refused with 550 5.1.1 before catch-all fallback),
// or when looking up its state fails transiently.
func (s *session) maskedEmailReject(to string) (bool, error) {
	checker, ok := s.accounts.(maskedEmailStateChecker)
	if !ok {
		return false, nil
	}
	addr := strings.ToLower(strings.TrimSpace(to))
	state, found, err := checker.MaskedEmailState(addr)
	if err != nil {
		return true, s.tempRouteFailure(to, err)
	}
	if !found {
		return false, nil
	}
	if state == directory.MaskedEmailStateDisabled || state == directory.MaskedEmailStateDeleted {
		return true, &smtp.PermError{Message: fmt.Sprintf("5.1.1 recipient <%s> is disabled", to)}
	}
	return false, nil
}

func recordMaskedEmailDelivery(accounts directory.Accounts, rcptAddr string, received time.Time) {
	rec, ok := accounts.(maskedEmailDeliveryRecorder)
	if !ok {
		return
	}
	if err := rec.RecordMaskedEmailMessage(rcptAddr, received.Unix()); err != nil {
		defaultLogger.Load().Emit(logging.Event{
			Level:     logging.LevelWarn,
			Subsystem: logging.MTA,
			Name:      "masked_email.record_fail",
			User:      rcptAddr,
			Err:       err.Error(),
		})
	}
}
