package mta

import (
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/relay"
)

// NotifyFailureWanted reports whether a failure delivery-status notification
// should be generated for a recipient, given its RFC 3461 NOTIFY value as
// received on RCPT TO (e.g. "NEVER" or "SUCCESS,DELAY"). A failure DSN is wanted
// when NOTIFY was absent (empty), in which case the pre-DSN default is to bounce
// on failure, or when the value explicitly lists FAILURE. It is suppressed for
// NEVER and for any value that omits FAILURE (e.g. SUCCESS,DELAY): the sender
// asked for no failure notice, and emitting one anyway is backscatter. Matching
// is case-insensitive.
func NotifyFailureWanted(notify string) bool {
	if strings.TrimSpace(notify) == "" {
		return true
	}
	return notifyHasToken(notify, "FAILURE")
}

// NotifySuccessWanted reports whether RFC 3461 NOTIFY explicitly asks for a
// positive delivery status notification (SUCCESS and not NEVER).
func NotifySuccessWanted(notify string) bool {
	return notifyHasToken(notify, "SUCCESS") && !notifyHasToken(notify, "NEVER")
}

// NotifyDelayWanted reports whether RFC 3461 NOTIFY explicitly asks for a
// delayed delivery status notification (DELAY and not NEVER).
func NotifyDelayWanted(notify string) bool {
	return notifyHasToken(notify, "DELAY") && !notifyHasToken(notify, "NEVER")
}

func notifyHasToken(notify, want string) bool {
	for elem := range strings.SplitSeq(notify, ",") {
		if strings.EqualFold(strings.TrimSpace(elem), want) {
			return true
		}
	}
	return false
}

// EmitDSNReport delivers a built RFC 3464 DSN to sender locally when possible
// and falls back to the outbound relay spool when sender is remote.
func EmitDSNReport(accounts directory.Accounts, spool *relay.Spool, sender string, report []byte, when time.Time) error {
	return EmitDSNReportWithPriority(accounts, spool, sender, report, when, 0)
}

// EmitDSNReportWithPriority delivers a built RFC 3464 DSN using the source
// message's resolved MT-PRIORITY when spooled for outbound relay.
func EmitDSNReportWithPriority(accounts directory.Accounts, spool *relay.Spool, sender string, report []byte, when time.Time, priority int) error {
	if sender == "" {
		return nil
	}
	unresolved, err := Deliver(accounts, "", []string{sender}, report, when)
	if err != nil {
		return err
	}
	if len(unresolved) > 0 && spool != nil {
		rcpts := make([]relay.DSNRecipient, len(unresolved))
		for i := range unresolved {
			rcpts[i] = relay.DSNRecipient{Addr: unresolved[i]}
		}
		return spool.EnqueueDSNWithOptions("", "", "", rcpts, report, when, relay.EnqueueOptions{
			MTPriority: relay.ClampPriority(priority),
		})
	}
	return nil
}
