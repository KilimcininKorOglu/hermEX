package mta

import (
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/relay"
)

// SafetyNetStore persists post-delivery recovery copies into the shared relay spool.
type SafetyNetStore interface {
	RecordSafetyNet(in relay.SafetyNetRecordInput) (int64, error)
}

// SafetyNetPolicy controls post-delivery retention and size bounds without restart.
type SafetyNetPolicy struct {
	Enabled         bool
	Retention       time.Duration
	MaxMessageBytes int64
	MaxStorageBytes int64
}

type safetyNetRuntime struct {
	store  SafetyNetStore
	nodeID int
	logger *logging.Logger
}

var (
	safetyNetRT  atomic.Pointer[safetyNetRuntime]
	safetyNetPol atomic.Pointer[SafetyNetPolicy]
)

// DefaultSafetyNetPolicy returns the built-in post-delivery Safety Net policy (48h, 25 MiB/msg, 2 GiB total).
func DefaultSafetyNetPolicy() SafetyNetPolicy {
	return SafetyNetPolicy{
		Enabled:         true,
		Retention:       time.Duration(directory.DefaultSafetyNetRetentionHours) * time.Hour,
		MaxMessageBytes: int64(directory.DefaultSafetyNetMaxMessageMB) * 1024 * 1024,
		MaxStorageBytes: int64(directory.DefaultSafetyNetMaxStorageMB) * 1024 * 1024,
	}
}

func isNilSafetyNetStore(store SafetyNetStore) bool {
	if store == nil {
		return true
	}
	v := reflect.ValueOf(store)
	return (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface) && v.IsNil()
}

// EnableSafetyNet installs the shared Safety Net store for local and relay captures.
func EnableSafetyNet(store SafetyNetStore, nodeID int, logger *logging.Logger) {
	if isNilSafetyNetStore(store) {
		safetyNetRT.Store(nil)
		return
	}
	safetyNetRT.Store(&safetyNetRuntime{store: store, nodeID: nodeID, logger: logger})
	if safetyNetPol.Load() == nil {
		def := DefaultSafetyNetPolicy()
		safetyNetPol.Store(&def)
	}
}

// DisableSafetyNet clears the installed Safety Net store.
func DisableSafetyNet() {
	safetyNetRT.Store(nil)
}

// UpdateSafetyNetPolicy swaps the live-polled retention and storage caps atomically.
func UpdateSafetyNetPolicy(pol SafetyNetPolicy) {
	if pol.Retention <= 0 {
		pol.Retention = time.Duration(directory.DefaultSafetyNetRetentionHours) * time.Hour
	}
	if pol.MaxMessageBytes <= 0 {
		pol.MaxMessageBytes = int64(directory.DefaultSafetyNetMaxMessageMB) * 1024 * 1024
	}
	if pol.MaxStorageBytes <= 0 {
		pol.MaxStorageBytes = int64(directory.DefaultSafetyNetMaxStorageMB) * 1024 * 1024
	}
	safetyNetPol.Store(&pol)
}

func currentSafetyNetPolicy() SafetyNetPolicy {
	if p := safetyNetPol.Load(); p != nil {
		return *p
	}
	return DefaultSafetyNetPolicy()
}

func captureSafetyNet(kind, from, recipient string, body []byte, targetHost string, queueID int64, deliveredAt time.Time) {
	rt := safetyNetRT.Load()
	if rt == nil || len(body) == 0 {
		return
	}
	pol := currentSafetyNetPolicy()
	if !pol.Enabled {
		return
	}
	if pol.MaxMessageBytes > 0 && int64(len(body)) > pol.MaxMessageBytes {
		return
	}
	_, err := rt.store.RecordSafetyNet(relay.SafetyNetRecordInput{
		Kind:            kind,
		NodeID:          rt.nodeID,
		EnvelopeFrom:    from,
		Recipient:       recipient,
		Body:            body,
		TargetHost:      targetHost,
		SourceQueueID:   queueID,
		DeliveredAt:     deliveredAt,
		Retention:       pol.Retention,
		MaxMessageBytes: pol.MaxMessageBytes,
		MaxStorageBytes: pol.MaxStorageBytes,
	})
	if err != nil && rt.logger != nil {
		rt.logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "safety_net.capture_failed",
			User: recipient, Err: err.Error(), Fields: logging.Fields{"kind": kind, "size": len(body)},
		})
	}
}

// CaptureLocalSafetyNet records a successfully filed local mailbox message copy (fail-open).
func CaptureLocalSafetyNet(from, recipient string, raw []byte, deliveredAt time.Time) {
	captureSafetyNet(relay.SafetyNetKindLocal, from, recipient, raw, "", 0, deliveredAt)
}

// CaptureRelaySafetyNet records a successfully relayed outbound message copy (fail-open).
func CaptureRelaySafetyNet(it relay.Item, targetHost string, deliveredAt time.Time) {
	captureSafetyNet(relay.SafetyNetKindRelay, it.From, it.Recipient, it.Body, targetHost, it.RecipientID, deliveredAt)
}

// DeliverSafetyNetReplay re-delivers a recovered message into a local mailbox without recapturing it.
func DeliverSafetyNetReplay(accounts directory.Accounts, from, recipient string, raw []byte, received time.Time, skipExisting bool) (skipped bool, unresolved bool, err error) {
	path, ok := accounts.Resolve(recipient)
	if !ok || path == "" {
		return false, true, nil
	}
	msgID := extractSimpleMessageID(raw)
	if skipExisting && msgID != "" && mailboxHasMessageID(path, msgID) {
		return true, false, nil
	}
	err = fileDeliveryWithMeta(accounts, from, recipient, path, raw, withReturnPath(raw, from), received, int64(mapi.PrivateFIDInbox), deliveryMeta{skipSafetyNet: true})
	return false, false, err
}

func extractSimpleMessageID(raw []byte) string {
	text := string(raw)
	if end := strings.Index(text, "\r\n\r\n"); end >= 0 {
		text = text[:end]
	} else if end := strings.Index(text, "\n\n"); end >= 0 {
		text = text[:end]
	}
	for _, line := range strings.Split(text, "\n") {
		if len(line) > 11 && strings.EqualFold(line[:11], "message-id:") {
			return strings.TrimSpace(line[11:])
		}
	}
	return ""
}

func mailboxHasMessageID(path, msgID string) bool {
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		return false
	}
	defer func() {
		if cerr := closeMailbox(st); cerr != nil {
			logStoreCloseFailure("safety-net-dedup", path, cerr)
		}
	}()
	_, found, err := st.FindObjectByProperty(int64(mapi.PrivateFIDInbox), mapi.PrInternetMessageID, msgID)
	return err == nil && found
}
