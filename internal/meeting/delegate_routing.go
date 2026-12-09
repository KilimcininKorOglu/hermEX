package meeting

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
)

const delegateRoutedHeader = "X-Hermex-Delegate-Routed"

func delegateRoutingHook(logger *logging.Logger) func(*objectstore.Store, directory.Accounts, string, string, objectstore.MessageInfo, []byte) error {
	return func(st *objectstore.Store, accounts directory.Accounts, sender, recipient string, info objectstore.MessageInfo, raw []byte) error {
		err := routeMeetingToDelegates(st, accounts, sender, recipient, info, raw)
		if err != nil && logger != nil {
			logger.Emit(logging.Event{
				Level:     logging.LevelError,
				Subsystem: logging.MTA,
				Name:      "meeting.delegate_route.fail",
				User:      recipient,
				Err:       err.Error(),
			})
		}
		return err
	}
}

func routeMeetingToDelegates(st *objectstore.Store, accounts directory.Accounts, sender, recipient string, info objectstore.MessageInfo, raw []byte) error {
	if hasDelegateRoutedHeader(raw) || st == nil || accounts == nil {
		return nil
	}
	if !isRoutableMeetingMessage(st, info.ID) {
		return nil
	}
	ds, err := st.GetDelegateSettings()
	if err != nil {
		return err
	}
	if ds.DeliverMeetingRequests == objectstore.DeliverNoForward {
		return nil
	}
	targets, err := meetingCopyTargets(st, recipient, ds)
	if err != nil || len(targets) == 0 {
		return err
	}
	routedRaw := prependDelegateRoutedHeader(raw, recipient)
	if err := deliverToDelegates(accounts, sender, targets, routedRaw); err != nil {
		return err
	}
	return applyPrincipalMeetingScope(st, info.ID, ds.DeliverMeetingRequests)
}

func deliverToDelegates(accounts directory.Accounts, sender string, targets []string, routedRaw []byte) error {
	unresolved, err := mta.Deliver(accounts, sender, targets, routedRaw, time.Now().UTC())
	if err != nil {
		return err
	}
	if len(unresolved) > 0 {
		return fmt.Errorf("meeting: unresolved delegates: %s", strings.Join(unresolved, ", "))
	}
	return nil
}

func isRoutableMeetingMessage(st *objectstore.Store, msgID int64) bool {
	props, err := st.GetMessageProperties(msgID, mapi.PrMessageClass)
	if err != nil {
		return false
	}
	cls := propStr(props, mapi.PrMessageClass)
	return cls == requestClass || cls == cancelClass
}

func meetingCopyTargets(st *objectstore.Store, recipient string, ds objectstore.DelegateSettings) ([]string, error) {
	delegates, err := st.GetDelegates()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(delegates))
	var targets []string
	for i := range delegates {
		addr := strings.TrimSpace(delegates[i])
		low := strings.ToLower(addr)
		if low == "" || strings.EqualFold(addr, recipient) || seen[low] {
			continue
		}
		if ds.Flags[low].ReceiveCopiesOfMeetingMessages {
			seen[low] = true
			targets = append(targets, addr)
		}
	}
	return targets, nil
}

func applyPrincipalMeetingScope(st *objectstore.Store, msgID int64, mode string) error {
	switch mode {
	case objectstore.DeliverDelegatesAndSendInfo:
		return st.ModifyMessageProperties(msgID, mapi.PropertyValues{
			{Tag: mapi.PrMessageClass, Value: "IPM.Note"},
		})
	case objectstore.DeliverDelegatesOnly:
		fid, uid, ok, err := st.MessageIndexLocation(msgID)
		if err != nil || !ok || fid != int64(mapi.PrivateFIDInbox) {
			return err
		}
		return st.SoftDeleteMessage(fid, uid)
	default:
		return nil
	}
}

func hasDelegateRoutedHeader(raw []byte) bool {
	head := raw
	if idx := bytes.Index(head, []byte("\r\n\r\n")); idx >= 0 {
		head = head[:idx]
	} else if idx := bytes.Index(head, []byte("\n\n")); idx >= 0 {
		head = head[:idx]
	}
	lines := strings.Split(string(head), "\n")
	for i := range lines {
		trimmed := strings.TrimRight(lines[i], "\r")
		if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
			if strings.EqualFold(strings.TrimSpace(trimmed[:colon]), delegateRoutedHeader) {
				return true
			}
		}
	}
	return false
}

func prependDelegateRoutedHeader(raw []byte, owner string) []byte {
	hdr := fmt.Sprintf("%s: 1\r\nX-Hermex-Delegated-Mailbox: %s\r\n", delegateRoutedHeader, owner)
	out := make([]byte, 0, len(hdr)+len(raw))
	out = append(out, hdr...)
	out = append(out, raw...)
	return out
}
