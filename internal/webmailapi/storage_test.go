package webmailapi

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type storageOverviewResp struct {
	UsedBytes           int64 `json:"usedBytes"`
	EffectiveLimitBytes int64 `json:"effectiveLimitBytes"`
	Percent             int   `json:"percent"`
	WarningTier         int   `json:"warningTier"`
	TotalMessages       int64 `json:"totalMessages"`
	TrashMessages       int64 `json:"trashMessages"`
}

type storageCleanupResp struct {
	OK             bool     `json:"ok"`
	Processed      int      `json:"processed"`
	Skipped        int      `json:"skipped"`
	Errors         []string `json:"errors"`
	ReclaimedBytes int64    `json:"reclaimedBytes"`
	UsedBytes      int64    `json:"usedBytes"`
	WarningTier    int      `json:"warningTier"`
}

func makeStorageTestEML(subj, filename, payload string) []byte {
	b64 := base64.StdEncoding.EncodeToString([]byte(payload))
	return []byte("From: sender@example.test\r\n" +
		"To: alice@hermex.test\r\n" +
		"Subject: " + subj + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"WMSTOR\"\r\n\r\n" +
		"--WMSTOR\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n" +
		"--WMSTOR\r\nContent-Type: application/pdf\r\n" +
		"Content-Disposition: attachment; filename=\"" + filename + "\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + b64 + "\r\n--WMSTOR--\r\n")
}

func TestStorageAssistantEndpointsAndSecurity(t *testing.T) {
	do, dir := apiHarness(t)
	st := openMailbox(t, dir)
	old := time.Now().Add(-180 * 24 * time.Hour).UTC()
	m1, err := st.AppendMessage(mapi.PrivateFIDInbox, makeStorageTestEML("Big File", "report.pdf", strings.Repeat("A", 30*1024)), old, 0)
	mustNoErr(t, "append m1", err)
	m2, err := st.AppendMessage(mapi.PrivateFIDInbox, makeStorageTestEML("Signed Big", "signed.pdf", strings.Repeat("S", 20*1024)), old, 0)
	mustNoErr(t, "append m2", err)
	mustNoErr(t, "mark smime", st.SetMessageProperties(m2.ID, mapi.PropertyValues{{Tag: mapi.PrSmimeOriginal, Value: []byte("sig")}}))
	_, err = st.AppendMessage(mapi.PrivateFIDDeletedItems, makeStorageTestEML("Trash Item", "t.bin", strings.Repeat("T", 10*1024)), old, 0)
	mustNoErr(t, "append trash", err)
	mustNoErr(t, "set quota", st.SetQuota(objectstore.QuotaLimits{StorageKB: 75, ReceiveKB: 100}))

	// Cross-account owner override must be rejected with 403.
	wantStatus(t, "cross owner forbidden", do(http.MethodGet, "/api/v1/storage/overview?owner=other@hermex.test", ""), http.StatusForbidden)
	wantStatus(t, "invalid action rejected", do(http.MethodPost, "/api/v1/storage/cleanup", `{"action":"drop_all"}`), http.StatusBadRequest)
	wantStatus(t, "invalid limit rejected", do(http.MethodGet, "/api/v1/storage/largest-messages?limit=999", ""), http.StatusBadRequest)

	ov := okBody[storageOverviewResp](t, "overview", do(http.MethodGet, "/api/v1/storage/overview", ""))
	if ov.EffectiveLimitBytes != 75*1024 || ov.TotalMessages != 3 || ov.TrashMessages != 1 || ov.WarningTier < 80 {
		t.Fatalf("unexpected overview: %+v", ov)
	}
	prof := okBody[map[string]any](t, "profile quota", do(http.MethodGet, "/api/v1/profile", ""))
	if prof["quota_limit"] == nil || prof["quota_warning_tier"] == nil {
		t.Fatalf("profile missing quota fields: %+v", prof)
	}

	verifyStorageCleanupActions(t, do, m1.UID, m2.UID)
}

func verifyStorageCleanupActions(t *testing.T, do func(method, path, body string) *httptest.ResponseRecorder, uidNormal, uidSmime uint32) {
	t.Helper()
	// Strip attachment on S/MIME message is skipped while normal message succeeds and reclaims bytes.
	stripBody := `{"action":"strip_attachments","attachments":[{"id":"inbox:` + uintToStr(uidSmime) + `","attachNum":0},{"id":"inbox:` + uintToStr(uidNormal) + `","attachNum":0}]}`
	stripRes := okBody[storageCleanupResp](t, "strip attachments", do(http.MethodPost, "/api/v1/storage/cleanup", stripBody))
	if stripRes.Processed != 1 || stripRes.Skipped != 1 || stripRes.ReclaimedBytes <= 0 {
		t.Fatalf("unexpected strip result: %+v", stripRes)
	}

	trashRes := okBody[storageCleanupResp](t, "empty trash", do(http.MethodPost, "/api/v1/storage/cleanup", `{"action":"empty_trash"}`))
	if trashRes.Processed != 1 || trashRes.ReclaimedBytes <= 0 {
		t.Fatalf("unexpected empty trash result: %+v", trashRes)
	}

	delRes := okBody[storageCleanupResp](t, "permanent delete", do(http.MethodPost, "/api/v1/storage/cleanup", `{"action":"delete_permanent","ids":["inbox:`+uintToStr(uidNormal)+`"]}`))
	if delRes.Processed != 1 || delRes.ReclaimedBytes <= 0 {
		t.Fatalf("unexpected permanent delete result: %+v", delRes)
	}
}

func uintToStr(u uint32) string {
	return strconv.FormatUint(uint64(u), 10)
}
