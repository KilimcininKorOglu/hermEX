package jmap

import (
	"testing"

	"hermex/internal/objectstore"
)

func TestBuildQuotasIncludesRFC9425WarnAndSoftLimits(t *testing.T) {
	base, aliceMbox, bobMbox := newFakeJMAPDir(t)
	if bobMbox == "" {
		t.Fatal("expected bob mailbox dir")
	}
	srv := NewServer(base, base, base, "mail.test.example")
	st, err := objectstore.OpenExisting(aliceMbox)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	if err := st.SetQuota(objectstore.QuotaLimits{
		StorageKB: 800,
		SendKB:    900,
		ReceiveKB: 1000,
	}); err != nil {
		t.Fatal(err)
	}
	acctID := AccountIDFor("alice@test.example")
	res := jmapCall(t, srv, "alice@test.example", "pw-alice", [][]any{
		{"Quota/get", map[string]any{"accountId": acctID, "ids": []string{"q-mail"}}, "qt0"},
	})
	mailQ := extractSingleQuota(t, res)
	if mailQ["warnLimit"] != float64(800*1024) || mailQ["softLimit"] != float64(900*1024) || mailQ["hardLimit"] != float64(1000*1024) {
		t.Fatalf("unexpected RFC 9425 limits: %+v", mailQ)
	}
}

func extractSingleQuota(t *testing.T, res Response) map[string]any {
	t.Helper()
	respMap, ok := res.MethodResponses[0][1].(map[string]any)
	if !ok {
		t.Fatalf("unexpected Quota/get payload: %+v", res.MethodResponses[0])
	}
	rawList, ok := respMap["list"].([]any)
	if !ok || len(rawList) != 1 {
		t.Fatalf("expected 1 quota entry, got: %+v", respMap["list"])
	}
	mailQ, ok := rawList[0].(map[string]any)
	if !ok {
		t.Fatalf("unexpected quota item: %+v", rawList[0])
	}
	return mailQ
}
