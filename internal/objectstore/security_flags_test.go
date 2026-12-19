package objectstore

import (
	"testing"
	"time"

	"hermex/internal/mapi"
)

func TestSecurityFlagsOfBatchRead(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	extID, intID := seedSecurityFlagMessages(t, st)
	assertSecurityFlagResults(t, st, extID, intID)
}

func seedSecurityFlagMessages(t *testing.T, st *Store) (extID, intID int64) {
	t.Helper()
	now := time.Now().UTC()
	rawExt := "X-Hermex-External: true\r\nX-Hermex-BEC-Alert: vip_impersonation\r\nX-Hermex-BEC-Reason: Display name matches CEO\r\nFrom: CEO <evil@outside.test>\r\nTo: alice@acme.test\r\nSubject: Wire\r\n\r\nPay now\r\n"
	infoExt, err := st.AppendMessage(mapi.PrivateFIDInbox, []byte(rawExt), now, 0)
	if err != nil || infoExt.ID <= 0 {
		t.Fatalf("append ext: info=%+v err=%v", infoExt, err)
	}
	rawInt := "From: bob@acme.test\r\nTo: alice@acme.test\r\nSubject: Hi\r\n\r\nInternal message\r\n"
	infoInt, err := st.AppendMessage(mapi.PrivateFIDInbox, []byte(rawInt), now, 0)
	if err != nil || infoInt.ID <= 0 {
		t.Fatalf("append int: info=%+v err=%v", infoInt, err)
	}
	return infoExt.ID, infoInt.ID
}

func assertSecurityFlagResults(t *testing.T, st *Store, extID, intID int64) {
	t.Helper()
	flags, fErr := st.SecurityFlagsOf([]int64{extID, intID})
	if fErr != nil {
		t.Fatalf("SecurityFlagsOf: %v", fErr)
	}
	got, ok := flags[extID]
	if !ok || !got.External || got.BECAlert != "vip_impersonation" || got.BECReason != "Display name matches CEO" {
		t.Fatalf("ext flags = (%+v, %t), want External+vip_impersonation", got, ok)
	}
	if intFlags, hasInt := flags[intID]; hasInt {
		t.Fatalf("expected no flags for internal message, got %+v", intFlags)
	}
	empty, eErr := st.SecurityFlagsOf(nil)
	if eErr != nil || len(empty) != 0 {
		t.Fatalf("SecurityFlagsOf(nil) = (%+v, %v)", empty, eErr)
	}
}
