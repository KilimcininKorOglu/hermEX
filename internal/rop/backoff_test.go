package rop

import (
	"errors"
	"testing"
	"time"

	"hermex/internal/ext"
	"hermex/internal/mapi"
)

func TestBackoffPolicyTriggersOnRateAndHaltsBatch(t *testing.T) {
	dir := provisionedDir(t)
	policy := NewRateBackoffPolicy(2, time.Minute, 1500)
	sess := NewSession(dir, nil, "alice@hermex.test", WithBackoffPolicy(policy))
	defer sess.Close()

	// Two permitted ROPs succeed within limit=2.
	logonH := dispatchOK(t, sess, logonRequest(0, 0x01), ropLogon, "Logon1", 0xFFFFFFFF)[0]
	inboxEID := uint64(mapi.MakeEIDEx(1, mapi.PrivateFIDInbox))
	dispatchOK(t, sess, buildOpenFolder(0, 1, inboxEID), ropOpenFolder, "OpenInbox", logonH, 0xFFFFFFFF)

	// Batch of two more ROPs: the very first triggers RopBackoff and stops the batch.
	batch := ext.NewPush(ext.FlagUTF16)
	batch.Raw(buildOpenFolder(0, 1, inboxEID))
	batch.Raw(buildOpenFolder(0, 2, inboxEID))
	resp, outHandles := sess.Dispatch(batch.Bytes(), []uint32{logonH, 0xFFFFFFFF, 0xFFFFFFFF})
	if outHandles[1] != 0xFFFFFFFF || outHandles[2] != 0xFFFFFFFF {
		t.Fatalf("throttled batch mutated output handles: %#x", outHandles)
	}
	verifyBackoffWire(t, resp, 0, 1500, ropOpenFolder, 1500)
}

func TestWriteStoreErrEmitsBackoffOnSQLiteBusy(t *testing.T) {
	sess := NewSession(provisionedDir(t), nil, "alice@hermex.test")
	defer sess.Close()
	sess.logonID = 2

	busyOut := ext.NewPush(ext.FlagUTF16)
	sess.writeStoreErr(busyOut, ropGetContentsTable, 1, errors.New("SQLITE_BUSY: database is locked"))
	if sess.busyBackoff == nil {
		t.Fatal("busyBackoff not armed after SQLITE_BUSY")
	}
	verifyBackoffWire(t, busyOut.Bytes(), 2, 5000, ropGetContentsTable, 5000)

	plainOut := ext.NewPush(ext.FlagUTF16)
	sess.busyBackoff = nil
	sess.writeStoreErr(plainOut, ropGetContentsTable, 1, errors.New("disk failure"))
	if sess.busyBackoff != nil {
		t.Fatal("busyBackoff armed for non-busy error")
	}
	wantEC(t, plainOut.Bytes(), ropGetContentsTable, ecError, "non-busy store error")
}

func wantEqual[T comparable](t *testing.T, got, want T, label string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s = %v, want %v", label, got, want)
	}
}

func verifyBackoffWire(t *testing.T, raw []byte, wantLogon uint8, wantDur uint32, wantRop uint8, wantRopDur uint32) {
	t.Helper()
	p := ext.NewPull(raw, ext.FlagUTF16)
	wantEqual(t, mustU8(t, p, "RopId"), ropBackoff, "RopId")
	wantEqual(t, mustU8(t, p, "LogonId"), wantLogon, "LogonId")
	wantEqual(t, mustU32(t, p, "Duration"), wantDur, "Duration")
	wantEqual(t, mustU8(t, p, "BackoffRopCount"), uint8(1), "BackoffRopCount")
	wantEqual(t, mustU8(t, p, "BackoffRopId"), wantRop, "BackoffRopId")
	wantEqual(t, mustU32(t, p, "BackoffRopDuration"), wantRopDur, "BackoffRopDuration")
	wantEqual(t, mustU16(t, p, "AdditionalDataSize"), uint16(0), "AdditionalDataSize")
	wantEqual(t, p.Remaining(), 0, "trailing backoff bytes")
}
