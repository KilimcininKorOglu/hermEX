package relay

import (
	"errors"
	"fmt"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"hermex/internal/logging"
)

// DeliverByExpiredError reports an RFC 2852 delivery deadline expiration.
// Mode "R" yields permanent status 5.4.7; mode "N" yields delayed status 4.4.7.
type DeliverByExpiredError struct {
	Mode        string
	DeliverByAt time.Time
	Reason      string
}

func (e *DeliverByExpiredError) Error() string { return e.Reason }

// Status returns the RFC 3463 enhanced status code for this expiration.
func (e *DeliverByExpiredError) Status() string {
	if e.Mode == "R" {
		return "5.4.7"
	}
	return "4.4.7"
}

// DeliverByRelayError reports a permanent inability to relay an RFC 2852 mode-R
// message because no next-hop MX supports DELIVERBY with an acceptable min-by-time.
type DeliverByRelayError struct {
	DeliverByAt time.Time
	Reason      string
}

func (e *DeliverByRelayError) Error() string { return e.Reason }

func parseRemoteDeliverBy(c *smtp.Client) (supported bool, minByTime int64) {
	ok, param := c.Extension("DELIVERBY")
	if !ok {
		return false, 0
	}
	tok := strings.TrimSpace(param)
	if comma := strings.IndexByte(tok, ','); comma >= 0 {
		tok = strings.TrimSpace(tok[:comma])
	}
	if tok == "" {
		return true, 0
	}
	n, err := strconv.ParseInt(tok, 10, 64)
	if err != nil || n < 0 {
		return true, 0
	}
	return true, n
}

func (w *Worker) checkAndBuildDeliverByParam(c *smtp.Client, it Item, host string) (param string, hasRemoteDB bool, err error) {
	if it.DeliverByAt.IsZero() {
		return "", false, nil
	}
	hasRemoteDB, remoteMin := parseRemoteDeliverBy(c)
	remaining := int64(it.DeliverByAt.Sub(w.currentTime()).Seconds())
	if it.DeliverByMode == "R" {
		if rErr := validateDeliverByModeR(it, host, hasRemoteDB, remoteMin, remaining); rErr != nil {
			return "", hasRemoteDB, rErr
		}
	}
	if !hasRemoteDB {
		return "", false, nil
	}
	trace := ""
	if it.DeliverByTrace {
		trace = "T"
	}
	return fmt.Sprintf(" BY=%d;%s%s", remaining, it.DeliverByMode, trace), true, nil
}

func validateDeliverByModeR(it Item, host string, hasRemoteDB bool, remoteMin, remaining int64) error {
	if !hasRemoteDB {
		return &DeliverByRelayError{
			DeliverByAt: it.DeliverByAt,
			Reason:      fmt.Sprintf("deliverby: %s does not advertise DELIVERBY for mode R", host),
		}
	}
	if remaining <= 0 {
		return &DeliverByExpiredError{
			Mode:        "R",
			DeliverByAt: it.DeliverByAt,
			Reason:      "delivery time expired",
		}
	}
	if remoteMin > remaining {
		return &DeliverByRelayError{
			DeliverByAt: it.DeliverByAt,
			Reason:      fmt.Sprintf("deliverby: %s requires min-by-time %ds, only %ds remaining", host, remoteMin, remaining),
		}
	}
	return nil
}

func deliverByNotifyValue(notify string, mode string, remoteDeliverBy bool) string {
	if mode != "N" || remoteDeliverBy {
		return notify
	}
	trimmed := strings.TrimSpace(notify)
	if trimmed == "" {
		return "FAILURE,DELAY"
	}
	if strings.EqualFold(trimmed, "NEVER") {
		return trimmed
	}
	for elem := range strings.SplitSeq(trimmed, ",") {
		if strings.EqualFold(strings.TrimSpace(elem), "DELAY") {
			return trimmed
		}
	}
	return trimmed + ",DELAY"
}

func (w *Worker) handleDeliverByExpiry(it Item, now time.Time) (stop bool, err error) {
	if it.DeliverByAt.IsZero() || now.Before(it.DeliverByAt) {
		return false, nil
	}
	expErr := &DeliverByExpiredError{
		Mode:        it.DeliverByMode,
		DeliverByAt: it.DeliverByAt,
		Reason:      "delivery time expired",
	}
	if it.DeliverByMode == "R" {
		if ce := w.Spool.ClearStarted(it.RecipientID); ce != nil {
			return true, ce
		}
		return true, w.settleGiveUp(it, now, expErr)
	}
	if !it.DeliverByNotified && w.OnDelayed != nil && it.From != "" {
		if derr := w.OnDelayed(it, expErr); derr != nil {
			w.log(logging.LevelWarn, "relay.deliverby_delay_dsn.fail", it, derr)
		} else if merr := w.Spool.MarkDeliverByNotified(it.RecipientID); merr != nil {
			w.log(logging.LevelWarn, "relay.deliverby_mark.fail", it, merr)
		}
	}
	return false, nil
}

func (w *Worker) notifyRelayed(it Item, out deliverOutcome) {
	if w.OnRelayed == nil || it.From == "" {
		return
	}
	if strings.EqualFold(strings.TrimSpace(it.Notify), "NEVER") {
		return
	}
	if !it.DeliverByTrace && (it.DeliverByMode != "N" || out.remoteDeliverBy) {
		return
	}
	if err := w.OnRelayed(it, out.host, out.remoteDeliverBy); err != nil {
		w.log(logging.LevelWarn, "relay.relayed_dsn.fail", it, err)
	}
}

func isDeliverByPermanent(err error) bool {
	if dErr, ok := errors.AsType[*DeliverByRelayError](err); ok && dErr != nil {
		return true
	}
	if expErr, ok := errors.AsType[*DeliverByExpiredError](err); ok && expErr != nil && expErr.Mode == "R" {
		return true
	}
	return false
}
