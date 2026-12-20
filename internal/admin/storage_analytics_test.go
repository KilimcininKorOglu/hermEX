package admin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/storageanalytics"
)

func seedStorageAnalyticsFixture() (*fakeDir, *fakeStore) {
	old := time.Now().UTC().AddDate(0, 0, -120).Unix()
	d := &fakeDir{
		authOK: true,
		uid:    7,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
		orgs:   map[int64]directory.OrgInfo{4: {ID: 4, Name: "=HermesDNS"}},
		domains: []directory.DomainInfo{
			{ID: 1, Name: "hermesdns.com", OrgID: 4},
		},
		storageUserActivity: []directory.StorageUserActivity{
			{UserID: 1, UserEmail: "alice@hermesdns.com", DomainID: 1, DomainName: "hermesdns.com", OrgID: 4, Maildir: "/mb/alice", AccountKind: "user", LastLoginAt: old},
		},
		storageMailVolume: []directory.DomainMailVolume{
			{DomainID: 1, OrgID: 4, SentCount: 1500, SentBytes: 500000, ReceivedCount: 200, ReceivedBytes: 120000},
		},
	}
	st := &fakeStore{
		storageAnalytics: map[string]objectstore.StoreStorageAnalytics{
			"/mb/alice": {
				UsedBytes: 1024 * 1024 * 1024 * 6, QuotaBytes: 1024 * 1024 * 1024 * 10,
				MessageCount: 20, AttachmentBytes: 4096, AttachmentCount: 2, LastMessageAt: old,
				AttachmentTypes: []objectstore.AttachmentTypeStat{{FileType: "pdf", MimeType: "application/pdf", TotalBytes: 4096, ItemCount: 2}},
			},
		},
	}
	return d, st
}

func TestStorageAnalyticsAuthAndRBAC(t *testing.T) {
	d, st := seedStorageAnalyticsFixture()
	ts := adminServerStore(t, d, st)

	unauth, err := http.Get(ts.URL + "/admin/storage-analytics/overview")
	mustNoErr(t, err, "unauth overview")
	wantStatus(t, unauth, http.StatusUnauthorized, "unauth overview")

	roDir, roStore := seedStorageAnalyticsFixture()
	roDir.roles = []directory.AdminRole{{Role: "Auditor"}}
	roDir.perms = []directory.Permission{{Name: directory.PermSystemAdminRO}}
	roTS := adminServerStore(t, roDir, roStore)
	roSess, roCSRF := loginCookies(t, roTS)

	wantStatus(t, authedGET(t, roTS, "/admin/storage-analytics/overview", roSess), http.StatusOK, "auditor overview")
	wantStatus(t, authedGET(t, roTS, "/admin/storage-analytics/chargeback", roSess), http.StatusOK, "auditor chargeback")
	wantStatus(t, authedGET(t, roTS, "/admin/storage-analytics/rates", roSess), http.StatusOK, "auditor rates")
	wantStatus(t, authedGET(t, roTS, "/admin/storage-analytics/settings", roSess), http.StatusOK, "auditor settings")

	wantStatus(t, authedReq(t, roTS, http.MethodGet, "/admin/storage-analytics/overview?live=1", roSess, roCSRF, ""), http.StatusForbidden, "auditor live snapshot")
	wantStatus(t, authedReq(t, roTS, http.MethodPost, "/admin/storage-analytics/snapshot", roSess, roCSRF, "{}"), http.StatusForbidden, "auditor snapshot write")
	wantStatus(t, authedReq(t, roTS, http.MethodPut, "/admin/storage-analytics/rates/0", roSess, roCSRF, `{"currency":"USD"}`), http.StatusForbidden, "auditor rate write")

	assertDomainAdminNoOrgChargebackLeak(t)
}

func assertDomainAdminNoOrgChargebackLeak(t *testing.T) {
	t.Helper()
	domDir, domStore := seedStorageAnalyticsFixture()
	domDir.orgs[99] = directory.OrgInfo{ID: 99, Name: "OtherTenantOrg"}
	domDir.domains = append(domDir.domains, directory.DomainInfo{ID: 2, Name: "other.test", OrgID: 99})
	domDir.storageMailVolume = append(domDir.storageMailVolume, directory.DomainMailVolume{
		DomainID: 2, OrgID: 99, SentCount: 77, SentBytes: 7700, ReceivedCount: 88, ReceivedBytes: 8800,
	})
	domDir.roles = []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}
	domTS := adminServerStore(t, domDir, domStore)
	domSess, domCSRF := loginCookies(t, domTS)

	wantStatus(t, authedReq(t, domTS, http.MethodGet, "/admin/storage-analytics/chargeback", domSess, domCSRF, ""), http.StatusForbidden, "domain-only admin chargeback")

	page := wantBody(t, authedGET(t, domTS, "/admin/ui/storage-analytics", domSess), http.StatusOK, "domain-only admin ui")
	if strings.Contains(page, "OtherTenantOrg") || strings.Contains(page, `value="4"`) {
		t.Fatalf("domain-only admin UI leaked unauthorized organization")
	}
	if strings.Contains(page, "/admin/storage-analytics/chargeback?format=csv") || strings.Contains(page, "Chargeback report") {
		t.Fatalf("domain-only admin UI exposed chargeback section or CSV link")
	}
}

func TestStorageAnalyticsSnapshotOverviewChargebackAndCSV(t *testing.T) {
	d, st := seedStorageAnalyticsFixture()
	ts := adminServerStore(t, d, st)
	sess, csrf := loginCookies(t, ts)

	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/storage-analytics/rates/0", sess, csrf, `{"currency":"US"}`), http.StatusBadRequest, "invalid currency")
	wantStatus(t, authedGET(t, ts, "/admin/storage-analytics/overview?account_kind=bogus", sess), http.StatusBadRequest, "invalid account_kind")

	rateBody := `{"currency":"USD","price_per_mailbox_cents":500,"price_per_shared_cents":200,"included_gib_per_mailbox":5,"price_per_gib_cents":100,"price_per_1k_outbound_cents":50}`
	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/storage-analytics/rates/0", sess, csrf, rateBody), http.StatusOK, "save global rate")
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/storage-analytics/snapshot", sess, csrf, `{}`), http.StatusOK, "run snapshot")

	ovBody := wantBody(t, authedGET(t, ts, "/admin/storage-analytics/overview?days=30&inactive_days=90", sess), http.StatusOK, "overview")
	var ov storageanalytics.OverviewReport
	mustNoErr(t, json.Unmarshal([]byte(ovBody), &ov), "decode overview")
	if ov.TotalMailboxes != 1 || len(ov.TopAttachments) != 1 || len(ov.InactiveMailboxes) != 1 {
		t.Fatalf("unexpected overview: %+v", ov)
	}

	cbBody := wantBody(t, authedGET(t, ts, "/admin/storage-analytics/chargeback?org_id=4&days=30", sess), http.StatusOK, "chargeback json")
	var cb storageanalytics.ChargebackReport
	mustNoErr(t, json.Unmarshal([]byte(cbBody), &cb), "decode chargeback")
	if len(cb.Rows) != 1 || cb.Rows[0].TotalChargeCents != 675 {
		t.Fatalf("unexpected chargeback rows: %+v", cb.Rows)
	}

	csvResp := authedGET(t, ts, "/admin/storage-analytics/chargeback?org_id=4&days=30&format=csv", sess)
	if !strings.HasPrefix(csvResp.Header.Get("Content-Type"), "text/csv") {
		t.Fatalf("csv content-type = %q", csvResp.Header.Get("Content-Type"))
	}
	csvBody := wantBody(t, csvResp, http.StatusOK, "chargeback csv")
	if !strings.Contains(csvBody, "'=HermesDNS") {
		t.Fatalf("expected formula-neutralized org name in CSV, got %q", csvBody)
	}

	wantStatus(t, authedReq(t, ts, http.MethodDelete, "/admin/storage-analytics/rates/0", sess, csrf, ""), http.StatusNoContent, "delete rate")
}

func TestStorageAnalyticsUIAndSettingsValidation(t *testing.T) {
	d, st := seedStorageAnalyticsFixture()
	ts := adminServerStore(t, d, st)
	sess, csrf := loginCookies(t, ts)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/storage-analytics", sess), http.StatusOK, "ui page")
	wantContains(t, page, "/admin/ui/storage-analytics/settings", "settings form present")

	wantStatus(t, authedReq(t, ts, http.MethodPut, "/admin/storage-analytics/settings", sess, csrf, `{"enabled":true,"snapshot_hour_utc":99,"inactive_days_default":90,"retention_days":365}`), http.StatusBadRequest, "bad hour")

	form := url.Values{
		"_csrf":                 {csrf},
		"enabled":               {"1"},
		"snapshot_hour_utc":     {"4"},
		"inactive_days_default": {"45"},
		"retention_days":        {"180"},
	}
	saveReq := newRequest(t, http.MethodPost, ts.URL+"/admin/ui/storage-analytics/settings", strings.NewReader(form.Encode()))
	saveReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	saveReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	saveReq.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	saveResp, err := noRedirectClient().Do(saveReq)
	mustNoErr(t, err, "ui save settings")
	closeBody(t, saveResp.Body)
	if saveResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("ui save settings = %d, want 303", saveResp.StatusCode)
	}
	gotSet, found, sErr := d.GetStorageAnalyticsSettings()
	mustNoErr(t, sErr, "get saved settings")
	if !found || gotSet.SnapshotHourUTC != 4 || gotSet.InactiveDaysDefault != 45 || gotSet.RetentionDays != 180 {
		t.Fatalf("unexpected saved settings: %+v", gotSet)
	}
}
